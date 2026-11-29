"""Run the three ToolTrace stages: collection, correlation, consistency."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import approval, consistency
from .apps import chatgpt, claude_code, claude_desktop, cowork
from .apps.base import AppResult
from .correlate import Settings, correlate
from .evidence import Evidence, parse_timestamp
from .host import eztools, fsutil, sysmon, usn
from .model import ApprovalContext, Finding, HostEvent, Link, ToolCall

COLLECTORS = {"claude_desktop": claude_desktop.collect, "cowork": cowork.collect,
              "claude_code": claude_code.collect, "chatgpt": chatgpt.collect}


@dataclass
class HostInputs:
    usn_j: list[str] = field(default_factory=list)
    mftecmd_j: list[str] = field(default_factory=list)
    pecmd: list[str] = field(default_factory=list)
    sysmon: list[str] = field(default_factory=list)
    fsutil_usn: list[str] = field(default_factory=list)
    tz: str = "local"          # time zone of the machine that ran fsutil


@dataclass
class Case:
    root: str
    generated: datetime
    apps: list[AppResult]
    calls: list[ToolCall]
    events: list[HostEvent]
    links: list[Link]
    approvals: list[ApprovalContext]
    findings: list[Finding]
    context: dict
    manifest: list
    host_sources: dict[str, int]


def journal_kind(path: str) -> str | None:
    """Which change journal export a file is: 'fsutil' CSV, 'mftecmd' CSV, raw 'usn' $J stream, or None."""
    with open(path, "rb") as f:
        head = f.read(65536)
    for enc in ("utf-8", "utf-16"):
        text = head.decode(enc, errors="replace")
        lines = text.lstrip("\ufeff").splitlines()
        if any(line.startswith("Usn,") and "Reason" in line for line in lines[:40]):
            return "fsutil"
        # The MFTECmd importer reads UTF-8 (what MFTECmd writes), so only a UTF-8 header counts.
        if enc == "utf-8" and lines and eztools.is_mftecmd_header(lines[0]):
            return "mftecmd"
    if head and (head.count(0) > len(head) // 4):     # binary: the raw $J stream (often zero-filled at the start)
        return "usn"
    return None


def _readable_file(path) -> bool:
    """is_file, but False rather than an error for a file Windows will not let us look at."""
    try:
        return path.is_file()
    except OSError:
        return False


def load_host(ev: Evidence | None, inputs: HostInputs,
              notes: list[str] | None = None) -> tuple[list[HostEvent], dict[str, int]]:
    """notes, if given, receives warnings about sources that were only partly read."""
    events: list[HostEvent] = []
    counts: dict[str, int] = {}

    def add(kind, path, parsed):
        counts[f"{kind}: {path}"] = len(parsed)
        events.extend(parsed)

    for p in inputs.usn_j:
        add("usn", p, usn.parse_usn(p))
    for p in inputs.fsutil_usn:
        zone = ("this computer's local time" if fsutil.is_local(inputs.tz)
                else inputs.tz if "/" in inputs.tz
                else datetime.now(fsutil.parse_tz(inputs.tz)).strftime('UTC%z'))
        info: dict = {}
        parsed = fsutil.parse_fsutil_csv(p, inputs.tz, info=info)
        add(f"fsutil-usn (times read as {zone}; dates read as {info.get('dates', 'unknown')})", p, parsed)
    for p in inputs.mftecmd_j:
        add("mftecmd-j", p, eztools.parse_mftecmd_j(p))
    for p in inputs.pecmd:
        add("pecmd", p, eztools.parse_pecmd_timeline(p))
    for p in inputs.sysmon:
        add("sysmon", p, sysmon.parse_sysmon_evtx(p, notes))
    # Auto-discover the journal and Sysmon log inside a KAPE-style collection.
    if ev is not None and not (inputs.usn_j or inputs.mftecmd_j or inputs.fsutil_usn):
        for cand in (ev.drive_root / "$Extend" / "$UsnJrnl%3A$J", ev.drive_root / "$Extend" / "$J",
                     ev.drive_root / "$Extend" / "$UsnJrnl$J"):
            if _readable_file(cand):
                try:
                    add("usn (auto)", str(cand), usn.parse_usn(str(cand)))
                except OSError as e:   # the live volume's own $J, which Windows keeps locked
                    counts[f"usn (skipped): {cand}: {e.strerror or e}"] = 0
                break
    if ev is not None and not inputs.sysmon:
        cand = ev.drive_root / "Windows" / "System32" / "winevt" / "Logs" / "Microsoft-Windows-Sysmon%4Operational.evtx"
        if _readable_file(cand):
            try:
                add("sysmon (auto)", str(cand), sysmon.parse_sysmon_evtx(str(cand), notes))
            except (RuntimeError, OSError) as e:   # OSError: the live system's log, which Windows keeps open
                counts[f"sysmon (skipped): {e}"] = 0
    events.sort(key=lambda e: e.timestamp)
    return events, counts


# The proposal treats Claude (Desktop, Cowork, Code) as one application and the
# ChatGPT desktop app as the second.
APP_GROUPS = {"claude": ["claude_desktop", "cowork", "claude_code"], "chatgpt": ["chatgpt"]}


def expand_apps(only: list[str] | None) -> list[str] | None:
    """Accept group names (claude, chatgpt) as well as individual collectors."""
    if not only:
        return None
    out: list[str] = []
    for name in only:
        for key in APP_GROUPS.get(name, [name]):
            if key not in out:
                out.append(key)
    return out


def load_file_times(path) -> dict[str, datetime]:
    """Current modification times of the user's files, listed by collect_artifacts.ps1 (Path, LastWriteTimeUtc)."""
    import csv
    from pathlib import Path as _P
    if not _P(path).is_file():
        return {}
    out = {}
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        for row in csv.DictReader(f):
            ts = parse_timestamp(row.get("LastWriteTimeUtc") or "")
            if row.get("Path") and ts:
                out[row["Path"]] = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    return out


def collect_apps(ev: Evidence, only: list[str] | None = None) -> list[AppResult]:
    only = expand_apps(only)
    out = []
    for name, fn in COLLECTORS.items():
        if only and name not in only:
            continue
        try:
            out.append(fn(ev))
        except OSError as e:
            # A folder this account may not read must not stop the whole analysis.
            out.append(AppResult(app=name, notes=[f"stopped early: {e}. Run as an administrator to read "
                                                  f"every profile"]))
    for res in out[:1]:
        for prof in ev.unreadable:
            res.notes.append(f"profile {prof} could not be read with this account's rights, so its records were "
                             f"not searched. Run as an administrator to include it")
    return out


def run(root: str, inputs: HostInputs, apps_filter: list[str] | None = None,
        snapshots: list[tuple[datetime, str, str]] | None = None,
        settings: Settings | None = None, extra_events: list[HostEvent] | None = None) -> Case:
    """Run all stages. extra_events adds host events parsed elsewhere (used by the benchmark)."""
    ev = Evidence(root)
    apps = collect_apps(ev, apps_filter)
    calls = sorted((c for r in apps for c in r.tool_calls),
                   key=lambda c: (c.timestamp is None, c.timestamp or datetime.min))
    host_notes: list[str] = []
    events, host_counts = load_host(ev, inputs, host_notes)
    if extra_events:
        events = sorted(events + list(extra_events), key=lambda e: e.timestamp)
        host_counts["supplied events"] = len(extra_events)

    snap_results = []
    for snap_time, label, snap_root in snapshots or []:
        sev = Evidence(snap_root)
        for r in collect_apps(sev, apps_filter):
            snap_results.append((snap_time, label, r))

    links, context = correlate(calls, events, apps, ev, settings)
    manifest_mtimes = {a.path: a.mtime for a in ev.manifest.values()}
    approvals = approval.reconstruct(calls, apps, events, manifest_mtimes, snap_results)
    findings = consistency.run_all(calls, events, links, apps, context.get("mcp_processes", {}),
                                   manifest_mtimes, load_file_times(ev.root / "host" / "file_times.csv"))
    for note in host_notes:
        findings.append(Finding("host_source_damaged", "warning", note))
    if not events:
        findings.append(Finding("no_host_evidence", "info",
                                "No host evidence was loaded, so links and consistency checks were skipped. "
                                "Provide --fsutil-usn, --usn, --mftecmd-j, or --sysmon."))
    return Case(root=str(ev.root), generated=datetime.now().astimezone(),
                apps=apps, calls=calls, events=events, links=links, approvals=approvals,
                findings=findings, context=context, manifest=list(ev.manifest.values()),
                host_sources=host_counts)
