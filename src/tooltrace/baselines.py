"""Real baselines for the evaluation: a timeline tool and a conversation-recovery tool.

The proposal compares ToolTrace with a standard Autopsy timeline and with
LangurTrace. Neither can be run from here, so ToolTrace reads what an examiner
exports from them and scores it against the same ground truth.

Timeline (Autopsy, Plaso/Timesketch, or any CSV with a time and a file column)
  An examiner holding a timeline and the agent's transcript can only pair each
  tool call with the file events in its time window, or with those whose file
  name also appears in the call's arguments. ``timeline_baselines`` builds
  exactly those two pairings from the exported timeline and scores them with
  ``evaluate.score``, so they are comparable with ToolTrace's own links.

Artifact lists (LangurTrace or any other tool)
  ``compare_artifacts`` compares the application record files ToolTrace read
  with the files another tool reported, per application. Any text or CSV export
  works: every Windows path found in it is taken as a reported file.
"""
from __future__ import annotations

import csv
import re
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from .evidence import norm_path, parse_timestamp
from .model import HostEvent, Link

TIME_COLUMNS = ("datetime", "date/time", "date_time", "date time", "timestamp", "time", "utc time")
PATH_COLUMNS = ("full path", "file path", "path", "filename", "file name", "display_name", "display name")
TEXT_COLUMNS = ("description", "message", "desc", "short", "event description")
WIN_PATH = re.compile(r"(?<![A-Za-z])[A-Za-z]:\\[^\t\r\n\"|<>*?]+")
# Plaso writes NTFS paths without a drive, e.g. "NTFS:\Users\..." or "OS:/Users/...".
DRIVELESS = re.compile(r"(?:NTFS|OS|TSK):\s*([\\/][^\t\r\n\"|<>*?]+)")
USN_NAME = re.compile(r"^\s*([^\\/:*?\"<>|\r\n]+?\.[A-Za-z0-9]{1,8})\s+File reference", re.I)
KIND_WORDS = (("delete", ("file_delete", "filedelete", "deleted", "deletion")),
              ("rename", ("rename",)),
              ("create", ("file_create", "filecreate", "creation", "created", "file created")),
              ("modify", ("data_extend", "data_overwrite", "data_truncation", "modif", "content modification",
                          "dataextend", "dataoverwrite")))


def _col(header: list[str], names) -> str | None:
    low = {h.strip().lower(): h for h in header}
    return next((low[n] for n in names if n in low), None)


def _strip_path(p: str) -> str:
    p = p.strip()
    # Autopsy appends the data source or a trailing description after the path in some exports.
    return re.split(r"\s{2,}|\s+\(", p)[0].rstrip(" .,;")


def _path_from(row: dict, path_col: str | None, text_cols: list[str]) -> str | None:
    cells = ([row.get(path_col) or ""] if path_col else []) + [row.get(c) or "" for c in text_cols]
    for cell in cells:
        for found in [_strip_path(m.group(0)) for m in WIN_PATH.finditer(cell)] + \
                     ["C:" + _strip_path(m.group(1)).replace("/", "\\") for m in DRIVELESS.finditer(cell)]:
            # NTFS metadata files ($UsnJrnl, $MFT) are where Plaso read the event, not the file that changed.
            if "\\$" not in found:
                return found
    for cell in cells:
        m = USN_NAME.search(cell)
        if m:
            return m.group(1)
    if path_col and row.get(path_col) and "\\" not in row[path_col] and "/" not in row[path_col]:
        return row[path_col].strip() or None
    return None


def _kind(text: str) -> str:
    t = text.lower()
    for kind, words in KIND_WORDS:
        if any(w in t for w in words):
            return kind
    return "modify"


def _time(row: dict, time_col: str | None, header: list[str]) -> datetime | None:
    if time_col:
        ts = parse_timestamp((row.get(time_col) or "").strip())
        if ts is not None:
            return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        raw = (row.get(time_col) or "").strip()
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
            try:
                return datetime.strptime(raw[:26], fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    # Plaso l2tcsv: separate date (MM/DD/YYYY) and time columns, in the zone given by "timezone".
    d, t = _col(header, ("date",)), _col(header, ("time",))
    if d and t and row.get(d) and row.get(t):
        tz = (row.get(_col(header, ("timezone",)) or "") or "UTC").strip().upper()
        if tz not in ("UTC", "GMT", ""):
            raise ValueError(f"timeline is in time zone {tz}; export it in UTC")
        try:
            return datetime.strptime(f"{row[d]} {row[t]}", "%m/%d/%Y %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def parse_timeline(path: str) -> list[HostEvent]:
    """File events from an Autopsy, Plaso (l2tcsv or dynamic) or other CSV timeline, times in UTC."""
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        sample = f.read(8192)
        f.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(f, dialect=dialect)
        header = reader.fieldnames or []
        time_col = _col(header, TIME_COLUMNS)
        if time_col and time_col.strip().lower() == "time" and _col(header, ("date",)):
            time_col = None                                  # l2tcsv: use date + time together
        path_col = _col(header, PATH_COLUMNS)
        text_cols = [c for c in (_col(header, (n,)) for n in TEXT_COLUMNS) if c]
        type_cols = [c for c in header if c and c.strip().lower() in
                     ("event type", "type", "macb", "timestamp_desc", "sourcetype", "source_long")]
        if not (time_col or _col(header, ("date",))) or not (path_col or text_cols):
            raise ValueError(f"{path}: no time column or no file column found in {header}")
        out = []
        for n, row in enumerate(reader, start=2):
            ts = _time(row, time_col, header)
            p = _path_from(row, path_col, text_cols)
            if ts is None or not p:
                continue
            text = " ".join((row.get(c) or "") for c in type_cols + text_cols)
            name = re.split(r"[\\/]", p)[-1]
            full = p if re.match(r"^[A-Za-z]:\\", p) else None
            out.append(HostEvent(id=f"timeline:{n}", timestamp=ts, kind=_kind(text), path=full, name=name,
                                 source=path, source_offset=n))
    out.sort(key=lambda e: e.timestamp)
    return out


def timeline_baselines(case, timeline_events: list[HostEvent], truth: list[dict], tolerance: float = 60.0,
                       window: float = 30.0) -> dict[str, dict]:
    """Score the two pairings an examiner can make with a timeline, using ToolTrace's own call list."""
    from .bench import baseline_pairs
    from .evaluate import score
    view = SimpleNamespace(events=timeline_events, calls=case.calls)
    results = {}
    for label, names in (("timeline: time window", False), ("timeline: time window + file name", True)):
        pairs = baseline_pairs(view, window=window, names=names)
        links = [Link(c, e, 0.0, "baseline", {}) for c, e in pairs]
        s = score(replace(case, events=timeline_events, links=links), truth, tolerance)
        results[label] = s.__dict__ | {"links": len(links)}
    return results


# -- artifact lists ---------------------------------------------------------------------------------
APP_PATTERNS = (("claude_code", (r"\\.claude\\", r"\\.claude.json")),
                ("cowork", (r"local-agent-mode-sessions", r"\\cowork")),
                ("claude_desktop", (r"\\claude\\", r"claude-data", r"\\packages\\claude")),
                ("chatgpt", (r"\\.codex\\", r"openai", r"chatgpt")))


def app_of(path: str) -> str:
    p = path.lower()
    for app, pats in APP_PATTERNS:
        if any(re.search(x, p) for x in pats):
            return app
    return "other"


def read_path_list(path: str) -> set[str]:
    """Every Windows path in a text or CSV export, normalised."""
    text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    found = set()
    for row in csv.reader(text.splitlines()):          # a plain text list reads as one cell per line
        for cell in row:
            for m in WIN_PATH.finditer(cell):
                p = norm_path(_strip_path(m.group(0)))
                if p:
                    found.add(p)
    return found


def compare_artifacts(case_manifest, other: set[str]) -> dict[str, dict]:
    """Per application: files only ToolTrace read, only the other tool reported, and both."""
    mine = {norm_path(a.path) for a in case_manifest}
    out: dict[str, dict] = {}
    for p in mine | other:
        row = out.setdefault(app_of(p), {"both": 0, "tooltrace_only": 0, "other_only": 0,
                                         "examples_other_only": []})
        if p in mine and p in other:
            row["both"] += 1
        elif p in mine:
            row["tooltrace_only"] += 1
        else:
            row["other_only"] += 1
            if len(row["examples_other_only"]) < 5:
                row["examples_other_only"].append(p)
    return dict(sorted(out.items()))
