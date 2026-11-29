"""Importers for CSV output from Eric Zimmerman's tools.

MFTECmd resolves change-journal entries to full paths using $MFT, which the
native USN parser cannot always do. PECmd decodes compressed Windows 10/11
Prefetch files. Column names are matched case-insensitively so small changes
between tool versions do not break import.
"""
from __future__ import annotations

import csv
from datetime import timedelta

from ..evidence import parse_timestamp
from ..model import HostEvent
from .usn import kind_from_reasons


# Accepted names for the MFTECmd $J columns, matched case-insensitively (also used to recognise the file).
TIME_COLS = ("UpdateTimestamp", "Timestamp")
NAME_COLS = ("Name", "FileName")
REASON_COLS = ("UpdateReasons", "Reasons")


def is_mftecmd_header(line: str) -> bool:
    """True if a CSV header line has the columns parse_mftecmd_j needs."""
    cols = {c.strip().strip('"').lower() for c in next(csv.reader([line]), [])}
    return all(any(n.lower() in cols for n in group) for group in (TIME_COLS, NAME_COLS, REASON_COLS))


def _rows(path: str):
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader, 2):
            yield i, {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}


def _get(row: dict, *names: str) -> str:
    for n in names:
        if row.get(n.lower()):
            return row[n.lower()]
    return ""


def parse_mftecmd_j(path: str, collapse_seconds: float = 1.0) -> list[HostEvent]:
    events: list[HostEvent] = []
    open_ops: dict[str, HostEvent] = {}
    for line, row in _rows(path):
        ts = parse_timestamp(_get(row, *TIME_COLS))
        name = _get(row, *NAME_COLS)
        if ts is None or not name:
            continue
        attrs = _get(row, "FileAttributes").lower()
        if "directory" in attrs:
            continue
        reasons = [r.strip() for r in _get(row, *REASON_COLS).replace(",", "|").split("|") if r.strip()]
        parent = _get(row, "ParentPath")
        if parent.startswith(".\\"):
            parent = "C:\\" + parent[2:]
        elif parent == ".":
            parent = "C:"
        full = f"{parent.rstrip(chr(92))}\\{name}" if parent else name
        key = _get(row, "EntryNumber") or full
        prev = open_ops.get(key)
        if (prev is not None and prev.name == name
                and ts - prev.timestamp <= timedelta(seconds=collapse_seconds)
                and "Close" not in prev.reasons):
            prev.reasons = sorted(set(prev.reasons) | set(reasons))
            prev.kind = kind_from_reasons(prev.reasons)
            continue
        ev = HostEvent(id=f"j:{_get(row, 'UpdateSequenceNumber', 'Usn') or line}", timestamp=ts,
                       kind=kind_from_reasons(reasons), path=full, name=name, reasons=reasons,
                       source=path, source_offset=line)
        events.append(ev)
        open_ops[key] = ev
    return events


def parse_pecmd_timeline(path: str) -> list[HostEvent]:
    """PECmd *_Timeline.csv (RunTime, ExecutableName) or main output (LastRun, PreviousRun0..6)."""
    events: list[HostEvent] = []
    for line, row in _rows(path):
        exe = _get(row, "ExecutableName", "Executable")
        if not exe:
            continue
        times = []
        if row.get("runtime"):
            times.append(row["runtime"])
        else:
            times.append(_get(row, "LastRun"))
            times.extend(row.get(f"previousrun{i}", "") for i in range(8))
        for j, t in enumerate(times):
            ts = parse_timestamp(t)
            if ts is None:
                continue
            events.append(HostEvent(id=f"pf:{line}:{j}", timestamp=ts, kind="process",
                                    process=exe, name=exe.split("\\")[-1],
                                    reasons=["PrefetchRun"], source=path, source_offset=line))
    return events
