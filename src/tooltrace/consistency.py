"""Check application records against independent host evidence.

Application transcripts and logs are ordinary user-writable files, so they
are treated as untrusted. Each check below produces findings, never verdicts.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta

from .apps.base import AppResult, is_app_ui_call, is_read_only_command, is_write_tool
from .model import Finding, HostEvent, Link, ToolCall

# File names of application records that should only ever grow.
RECORD_PATTERNS = [
    (re.compile(r"^rollout-.*\.jsonl$", re.I), "chatgpt"),
    (re.compile(r"^mcp(-server-.+)?\d*\.log$", re.I), "claude_desktop"),
    (re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.jsonl$", re.I), "claude_code"),
    (re.compile(r"^audit\.jsonl$", re.I), "cowork"),
    (re.compile(r"^local_.+\.json$", re.I), "cowork"),
]
# File changes in the agents' own data folders are bookkeeping, not user-facing activity.
APP_DATA_MARKERS = ("\\appdata\\", "\\.claude\\", "\\.codex\\", "\\.cache\\",
                    "\\temp\\", "\\tmp\\")
DESTRUCTIVE = {"FileDelete", "DataTruncation", "DataOverwrite"}


def _record_app(name: str | None, path: str | None = None) -> str | None:
    if name and re.match(r"^local_.+\.json$", name, re.I) and path and "claude-code-sessions" in path.lower():
        return "claude_code"
    for rx, app in RECORD_PATTERNS:
        if name and rx.match(name):
            return app
    return None


def _elsewhere(event_path: str | None, locations: set[str]) -> bool:
    """The event is on a different file of the same name: its known path matches none of the record's locations.

    Journal paths may be partial ("?\\runs\\case\\x.jsonl" when a folder could not be resolved), so the known
    part must end one of the locations. A copy made while collecting evidence (C:\\runs\\...\\Users\\...) does not.
    """
    from .evidence import norm_path
    ep = norm_path(event_path)
    if not ep or not locations:
        return False
    known = ep if re.match(r"^[a-z]:\\", ep) else ep.lstrip("?\\")
    return not any(loc == known or loc.endswith("\\" + known) for loc in locations)


RECYCLED_RE = re.compile(r"^\$R[A-Z0-9]{6}", re.I)   # Recycle Bin's copy; its $I twin keeps the old path


def _renamed_away(e: HostEvent, app: str, new_names: list[HostEvent]) -> Finding:
    """A record file renamed to another name and absent at acquisition: sent to the Recycle Bin, or moved."""
    near = [n for n in new_names if abs((n.timestamp - e.timestamp).total_seconds()) <= 2]
    near.sort(key=lambda n: (abs((n.timestamp - e.timestamp).total_seconds()),
                             abs((n.source_offset or 0) - (e.source_offset or 0))))
    recycled = next((n for n in near if RECYCLED_RE.match(n.name or "")), None)
    if recycled:
        return Finding("record_deleted", "alert",
                       f"{app} record file {e.name} was moved to the Recycle Bin as {recycled.name} and is not "
                       f"present at its original location. Recover it from the $Recycle.Bin folder of that drive",
                       [e.id, recycled.id], timestamp=e.timestamp)
    to = f" (new name probably {near[0].name})" if near else ""
    return Finding("record_moved", "warning",
                   f"{app} record file {e.name} was renamed or moved{to} and is not present at its original "
                   f"location", [e.id] + [near[0].id] if near else [e.id], timestamp=e.timestamp)


def check_record_tampering(events: list[HostEvent], apps: list[AppResult],
                           existing: dict[str, str] | None = None,
                           locations: dict[str, set[str]] | None = None) -> list[Finding]:
    """Flag deleted or shortened agent records.

    Some apps save a record by writing a new copy and deleting the old one, so a
    delete in the journal is only an alert when the file is absent at
    acquisition. Records that still exist are summarised as rewrites.
    existing maps lower-case file name -> (app) for record files present now.
    """
    existing = existing or {}
    locations = locations or {}
    installed = {r.app for r in apps if r.installed}
    rewrites: dict[str, list[HostEvent]] = defaultdict(list)
    new_names = [e for e in events if e.kind == "rename" and "RenameNewName" in e.reasons]
    out = []
    for e in events:
        name = (e.name or "").lower()
        app = existing.get(name) or _record_app(e.name, e.path)
        if app is None or app not in installed or _elsewhere(e.path, locations.get(name, set())):
            continue
        if e.kind == "rename" and "RenameOldName" in e.reasons and name not in existing:
            out.append(_renamed_away(e, app, new_names))
            continue
        bad = DESTRUCTIVE & set(e.reasons)
        if not (e.kind == "delete" or bad):
            continue
        if name in existing:
            rewrites[name].append(e)
            continue
        if e.kind == "delete" or "FileDelete" in bad:
            out.append(Finding("record_deleted", "alert",
                               f"{app} record file {e.name} was deleted and is not present on the disk",
                               [e.id], timestamp=e.timestamp))
        elif "DataTruncation" in bad:
            out.append(Finding("record_truncated", "alert",
                               f"{app} record file {e.name} was truncated, but append-only records should only grow",
                               [e.id], timestamp=e.timestamp))
        elif "DataOverwrite" in bad and app not in ("cowork", "claude_code"):
            out.append(Finding("record_overwritten", "warning",
                               f"{app} record file {e.name} was overwritten in place rather than appended to",
                               [e.id], timestamp=e.timestamp))
    for name, evs in rewrites.items():
        evs.sort(key=lambda e: e.timestamp)
        appendonly = name.endswith(".jsonl") or name.endswith(".log")
        out.append(Finding("record_rewritten", "warning" if appendonly else "info",
                           f"record file {evs[0].name} was replaced or rewritten {len(evs)} time(s) between "
                           f"{evs[0].timestamp.isoformat()} and {evs[-1].timestamp.isoformat()}, and the current "
                           f"copy is on the disk"
                           + (". Append-only records should not be rewritten, so compare with earlier copies"
                              if appendonly else ". This matches the app saving by replacing the file"),
                           [e.id for e in evs[:20]], timestamp=evs[-1].timestamp))
    return out


def check_orphan_activity(events: list[HostEvent], links: list[Link],
                          mcp_procs: dict[str, tuple[str, str | None]]) -> list[Finding]:
    """File changes by MCP server processes that no recorded tool call explains."""
    if not mcp_procs:
        return []
    linked = {l.event_id for l in links}
    groups: dict[tuple, list[HostEvent]] = defaultdict(list)
    for e in events:
        if e.kind in {"create", "modify", "delete", "rename"} and e.process_guid in mcp_procs \
                and e.id not in linked \
                and not any(m in (e.path or "").lower() for m in APP_DATA_MARKERS):
            groups[mcp_procs[e.process_guid]].append(e)
    out = []
    for (app, server), evs in groups.items():
        evs.sort(key=lambda e: e.timestamp)
        out.append(Finding("orphan_mcp_activity", "alert",
                           f"{len(evs)} file change(s) by {app} MCP server '{server or '?'}' match no recorded "
                           f"tool call, so records may have been deleted or edited "
                           f"({evs[0].timestamp.isoformat()} to {evs[-1].timestamp.isoformat()})",
                           [e.id for e in evs[:50]], timestamp=evs[0].timestamp))
    return out


# Claude Desktop saves files atomically: it writes ".<name>.<process id>.<random>.tmp" and renames it to <name>.
# The process id in the temporary name identifies the writer, even in an fsutil export with no process data.
ATOMIC_TMP_RE = re.compile(r"^\.(?P<base>.+)\.(?P<pid>\d{1,7})\.(?P<rand>[a-z0-9]{4,10})\.tmp$", re.I)
# Claude Desktop's own state files, written by its main process (seen on version 6, Nov 2026).
CLAUDE_DESKTOP_OWN = {"last-good-load.json", "plan-usage-history.json", "window-state.json",
                      "remote-control-state.json", "dump-organizations.json", "queue-purge-owed",
                      "git-worktrees.json", "ccd-session-presets.json", "claude_desktop_config.json",
                      "ssh-remote-server-state.json", "remote-file-download-parts.json",
                      "cowork-memory-resets.json", "artifact-apps-installed-win32.json"}
CLAUDE_DATA_DIR_RE = re.compile(r"(^|\\)(claude_[a-z0-9]{13}|claude-data)(\\|$)|\\roaming\\claude\\", re.I)


def _claude_desktop_intervals(temps: list[tuple[HostEvent, re.Match]]) -> list[tuple[str, datetime, datetime | None]]:
    """When each Claude Desktop main process ran: from its first own-file write until another one's first."""
    first: dict[str, datetime] = {}
    for e, m in temps:
        if m["base"].lower() in CLAUDE_DESKTOP_OWN or CLAUDE_DATA_DIR_RE.search(e.path or ""):
            first.setdefault(m["pid"], e.timestamp)
    starts = sorted(first.items(), key=lambda kv: kv[1])
    return [(pid, start, starts[i + 1][1] if i + 1 < len(starts) else None)
            for i, (pid, start) in enumerate(starts)]


def check_unrecorded_agent_writes(events: list[HostEvent], links: list[Link]) -> list[Finding]:
    """Files Claude Desktop's own process saved outside its data folder that no recorded tool call explains.

    Ordinary Claude chats keep their steps at Anthropic, so when such a chat uses Claude's access to the
    user's files, the journal is the only local record of the write.
    """
    temps = [(e, m) for e in events if e.kind == "create" and e.name
             and (m := ATOMIC_TMP_RE.match(e.name))]
    if not temps:
        return []
    intervals = _claude_desktop_intervals(temps)
    renames: dict[str, list[HostEvent]] = defaultdict(list)
    for e in events:
        if e.kind == "rename" and "RenameNewName" in e.reasons and e.name:
            renames[e.name.lower()].append(e)
    linked = {l.event_id for l in links}
    slack = timedelta(seconds=2)
    groups: dict[str, list[HostEvent]] = defaultdict(list)
    for e, m in temps:
        base = m["base"]
        path = (e.path or "").lower()
        if base.lower() in CLAUDE_DESKTOP_OWN or CLAUDE_DATA_DIR_RE.search(path) \
                or any(mk in path for mk in APP_DATA_MARKERS):
            continue
        if not any(pid == m["pid"] and start - slack <= e.timestamp and (end is None or e.timestamp < end)
                   for pid, start, end in intervals):
            continue
        final = next((r for r in renames.get(base.lower(), [])
                      if timedelta(0) <= r.timestamp - e.timestamp <= slack), None)
        if e.id in linked or (final is not None and final.id in linked):
            continue
        groups[m["pid"]].append(final or e)
    out = []
    for pid, evs in groups.items():
        evs.sort(key=lambda e: e.timestamp)
        names = ", ".join(dict.fromkeys(e.path or e.name for e in evs[:5])) + (", ..." if len(evs) > 5 else "")
        when = f"at {evs[0].timestamp.isoformat()}" if len(evs) == 1 else \
            f"from {evs[0].timestamp.isoformat()} to {evs[-1].timestamp.isoformat()}"
        what = "a file" if len(evs) == 1 else f"{len(evs)} files"
        out.append(Finding("unrecorded_agent_write", "warning",
                           f"Claude Desktop (process {pid}) saved {what} outside its data folder {when} that "
                           f"no tool call recorded on this computer explains: {names}. Ordinary Claude "
                           f"chats keep their steps at Anthropic, so this is expected when a chat used Claude's "
                           f"access to these files. Otherwise the local records may be incomplete",
                           [e.id for e in evs[:50]], timestamp=evs[0].timestamp))
    return out


def journal_coverage(events: list[HostEvent]) -> tuple[datetime, datetime] | None:
    """First and last file-change times in the host evidence. Older changes have been overwritten."""
    times = [e.timestamp for e in events if e.kind in {"create", "modify", "delete", "rename"}]
    return (min(times), max(times)) if times else None


def no_effect_reason(call: ToolCall, coverage: tuple[datetime, datetime] | None) -> str:
    """Why a call has no linked change on disk, in words for the examiner."""
    from .correlate import can_change_files
    from .model import iso
    if coverage is None:
        return "No change journal was given, so what this call did on disk was not checked."
    if not can_change_files(call) or is_app_ui_call(call):
        return "This call only reads files, so no change on disk is expected."
    if call.is_error:
        return "No matching change was found on disk. The call failed, so it may have changed nothing."
    first, last = coverage
    if call.timestamp and call.timestamp < first - timedelta(minutes=1):
        return (f"This call is older than the oldest change left in the change journal ({iso(first)}), so the "
                f"journal cannot show what it did. Windows overwrites the oldest records as the journal fills.")
    if call.timestamp and call.timestamp > last + timedelta(minutes=1):
        return (f"This call is newer than the last change in the journal export ({iso(last)}). Export the journal "
                f"again to check it.")
    return (f"No matching change was found on disk, although the change journal covers this time "
            f"({iso(first)} to {iso(last)}).")


def check_unconfirmed_effects(calls: list[ToolCall], links: list[Link], events: list[HostEvent]) -> list[Finding]:
    coverage = journal_coverage(events)
    if coverage is None:
        return []
    first, last = coverage[0] - timedelta(minutes=1), coverage[1] + timedelta(minutes=1)
    linked = {l.tool_call_id for l in links}
    out = []
    for c in calls:
        if c.id in linked or c.is_error or not is_write_tool(c.tool):
            continue
        if is_app_ui_call(c):
            continue
        # A call outside the journal's time span cannot be checked against it.
        if c.timestamp is None or not first <= c.timestamp <= last:
            continue
        if is_read_only_command(c.arguments):
            continue
        out.append(Finding("unconfirmed_effect", "warning",
                           f"{c.app} tool call {c.tool} looks like it changes files but no matching host "
                           f"event was found", related=[c.id], timestamp=c.timestamp))
    return out


def check_sequences(apps: list[AppResult]) -> list[Finding]:
    """JSON-RPC request ids in MCP logs should rise by one, so jumps suggest removed lines."""
    out = []
    for r in apps:
        for key, seq in r.log_sequences.items():
            for (l1, a), (l2, b) in zip(seq, seq[1:]):
                if b > a + 1:
                    out.append(Finding("sequence_gap", "warning",
                                       f"request ids jump from {a} to {b} between lines {l1} and {l2} of "
                                       f"{key.split('::')[0]} ({key.split('::')[-1]}), so lines may be missing",
                                       [f"{key}:{l1}-{l2}"]))
    return out


def check_chains(apps: list[AppResult]) -> list[Finding]:
    """Claude Code and Cowork entries name their parent entry, so a missing parent suggests removed lines."""
    out = []
    for r in apps:
        by_file: dict[str, list[tuple[int, str]]] = defaultdict(list)
        for f, line, parent in r.chain_breaks:
            by_file[f].append((line, parent))
        for f, items in by_file.items():
            lines = ", ".join(str(l) for l, _ in items[:10])
            out.append(Finding("chain_break", "warning",
                               f"{len(items)} entr{'y' if len(items) == 1 else 'ies'} in {f} point to a parent "
                               f"entry that is not in the file (line {lines}), so entries may have been removed",
                               [f"{f}:{l}" for l, _ in items[:20]]))
    return out


def check_agent_outputs(apps: list[AppResult], events: list[HostEvent]) -> list[Finding]:
    """Report files an agent left in its output folders, with host journal times when available.

    For cloud Cowork sessions these files and the session registry are the main local evidence,
    since the transcript is held by the vendor.
    """
    from .evidence import basename, norm_path
    by_name: dict[str, list[HostEvent]] = defaultdict(list)
    for e in events:
        if e.kind in {"create", "modify", "rename"} and (e.path or e.name):
            by_name[basename(e.path or e.name)].append(e)

    def matching(target: str) -> list[HostEvent]:
        t = norm_path(target)
        hits = []
        for e in by_name.get(basename(target), []):
            ep = norm_path(e.path)
            if ep is None or ep == t or (ep.startswith("?\\") and t.endswith(ep[1:])):
                hits.append(e)
        return hits
    coverage = journal_coverage(events)
    out = []
    for r in apps:
        for t in r.trusted_folders:
            out.append(Finding("trusted_folder", "info",
                               f"user trusted {r.app} with folder {t['path']} (setting in {t['source']}, "
                               f"file last changed {t['config_modified'].isoformat() if t['config_modified'] else '?'})",
                               [t["source"]], timestamp=t["config_modified"]))
        for s in r.sessions:
            out.append(Finding("agent_session", "info",
                               f"{r.app} {s['mode']} session {s['id']} had access to "
                               f"{', '.join(s['folders']) or 'no folders'}"
                               + (" (transcript held by the vendor, not on this disk)" if s["mode"] == "remote" else ""),
                               [s["source"]], timestamp=s.get("registry_modified")))
        for o in r.outputs:
            evs = sorted(matching(o["path"]), key=lambda e: e.timestamp)
            when = evs[0].timestamp if evs else o["created"]
            if evs:
                basis = f"journal {evs[0].kind} at {evs[0].timestamp.isoformat()}"
            elif coverage:
                basis = (f"file system timestamps only (no journal entry found; the journal covers "
                         f"{coverage[0].isoformat()} to {coverage[1].isoformat()})")
            else:
                basis = "file system timestamps only (no journal loaded)"
            out.append(Finding("agent_output", "info",
                               f"{r.app} output file {o['path']} ({o['size']} bytes), {basis}"
                               + (f", session {o['session']}" if o.get("session") else ""),
                               [e.id for e in evs[:5]] or [o["path"]], timestamp=when))
    return out


def check_timestamps(calls: list[ToolCall], manifest_mtimes: dict[str, datetime]) -> list[Finding]:
    out = []
    by_source: dict[str, list[ToolCall]] = defaultdict(list)
    for c in calls:
        by_source[c.source].append(c)
    for src, cs in by_source.items():
        mtime = manifest_mtimes.get(src)
        exact = [c for c in cs if c.timestamp and c.timestamp_quality == "exact"]
        if mtime:
            late = [c for c in exact if c.timestamp - mtime > timedelta(seconds=5)]
            # While a program keeps a file open, Windows can keep showing the time of its first write. Then
            # the modified time sits just before every record in the file, as when the app is still running.
            still_open = exact and all(c.timestamp >= mtime for c in exact) \
                and min(c.timestamp for c in exact) - mtime <= timedelta(minutes=2)
            if late and still_open:
                out.append(Finding("record_after_mtime", "warning",
                                   f"{len(late)} record(s) in {src} are dated after the file was last modified "
                                   f"({mtime.isoformat()}), which is just before its first record. Windows shows "
                                   f"this while the application still has the file open, so quit it and analyse "
                                   f"again. If this remains, the timestamps or the file may have been altered",
                                   related=[c.id for c in late[:20]]))
            elif late:
                out.append(Finding("record_after_mtime", "alert",
                                   f"{len(late)} record(s) in {src} are dated after the file was last modified "
                                   f"({mtime.isoformat()}), so timestamps or the file may have been altered",
                                   related=[c.id for c in late[:20]]))
        ordered = sorted((c for c in exact if c.source_offset is not None), key=lambda c: c.source_offset)
        back = [(a, b) for a, b in zip(ordered, ordered[1:])
                if b.timestamp < a.timestamp - timedelta(seconds=1)]
        if back:
            out.append(Finding("timestamps_out_of_order", "warning",
                               f"{len(back)} record(s) in {src} are earlier than the record before them",
                               related=[b.id for _, b in back[:20]]))
    return out


CONTENT_REASONS = {"DataOverwrite", "DataExtend", "DataTruncation", "FileCreate", "RenameNewName"}


def agent_folders(apps: list[AppResult], calls: list[ToolCall]) -> set[str]:
    """Folders the agents worked in: session folders, trusted folders and working directories."""
    from .evidence import norm_path
    out = set()
    for r in apps:
        for sess in r.sessions:
            out.update(sess.get("folders") or [])
        out.update(t.get("path") for t in r.trusted_folders)
    for c in calls:
        out.add(c.cwd)
        if isinstance(c.arguments, dict):
            out.add(c.arguments.get("workdir") if isinstance(c.arguments.get("workdir"), str) else None)
    return {f for f in (norm_path(x) for x in out if x) if f and re.match(r"^[a-z]:\\.+", f)}


def _in_folder(event_path: str | None, folders: set[str]) -> str | None:
    """The agent folder holding the event's file. A partial journal path ("?\\user\\docs\\tt\\a.txt") must
    agree with at least the folder's last two components."""
    from .evidence import norm_path
    ep = norm_path(event_path)
    if not ep:
        return None
    for f in sorted(folders, key=len, reverse=True):
        if re.match(r"^[a-z]:\\", ep):
            if ep.startswith(f + "\\"):
                return f
            continue
        known = ep.lstrip("?\\")
        parts = f.split("\\")
        for i in range(1, len(parts) - 1):
            if known.startswith("\\".join(parts[i:]) + "\\"):
                return f
    return None


def check_time_changes(events: list[HostEvent], apps: list[AppResult], calls: list[ToolCall],
                       file_times: dict[str, datetime] | None = None) -> list[Finding]:
    """Flag files in the agents' folders whose times were changed without a change to their content.

    Setting a file's modification time (timestomping, e.g. (Get-Item f).LastWriteTime = '2026-01-01') leaves
    only a "Basic info change" record in the change journal. Saving or copying a file writes that record together
    with content changes, so a lone one is unusual for a document. Attribute changes leave the same record,
    so on the journal alone this is a warning. When the case lists the files' current times
    (host\\file_times.csv from collect_artifacts.ps1) and a file's modification time is earlier than its last
    content change in the journal, the backdating is confirmed and the finding is an alert.
    Verified on a Windows 11 test VM (Nov 2026): only the backdated file was flagged in the agents' folders.
    """
    from .evidence import norm_path
    folders = agent_folders(apps, calls)
    if not folders:
        return []
    by_file: dict[str, list[HostEvent]] = defaultdict(list)
    for e in events:
        if e.kind in ("create", "modify", "meta", "rename") and (e.path or e.name):
            by_file[norm_path(e.path or e.name)].append(e)
    times = {norm_path(k): v for k, v in (file_times or {}).items()}
    out = []
    for key, evs in by_file.items():
        if any(m in key for m in APP_DATA_MARKERS) or "\\.git\\" in key:
            continue
        folder = _in_folder(key, folders)
        if folder is None:
            continue
        evs.sort(key=lambda e: e.timestamp)
        content = [e for e in evs if CONTENT_REASONS & set(e.reasons)]
        for e in evs:
            if "BasicInfoChange" not in e.reasons or CONTENT_REASONS & set(e.reasons):
                continue
            if any(abs((c.timestamp - e.timestamp).total_seconds()) <= 5 for c in content):
                continue
            last = max((c for c in content if c.timestamp < e.timestamp), key=lambda c: c.timestamp, default=None)
            known = key.lstrip("?\\")
            mtime = next((t for p, t in times.items() if p == key or p.endswith("\\" + known)), None)
            shown = e.path or e.name
            if mtime and last and mtime < last.timestamp - timedelta(seconds=2):
                out.append(Finding("file_time_changed", "alert",
                                   f"{shown} in {folder} was backdated: its modification time is {mtime.isoformat()}, "
                                   f"earlier than its last content change in the change journal "
                                   f"({last.timestamp.isoformat()}). Its times were set at {e.timestamp.isoformat()} "
                                   f"without any change to its content", [e.id, last.id], timestamp=e.timestamp))
            else:
                since = f"; its last content change in the journal was at {last.timestamp.isoformat()}" if last else ""
                check = (f" Its modification time now is {mtime.isoformat()}" if mtime else
                         " Compare the file's modification time with that (collect_artifacts.ps1 lists it in "
                         "host\\file_times.csv)")
                out.append(Finding("file_time_changed", "warning",
                                   f"the times or attributes of {shown} in {folder} were changed at "
                                   f"{e.timestamp.isoformat()} without any change to its content{since}. Setting a "
                                   f"file's modification time (timestomping) leaves this record, and so does a "
                                   f"change of attributes.{check}", [e.id] + ([last.id] if last else []),
                                   timestamp=e.timestamp))
    return out


def run_all(calls, events, links, apps, mcp_procs, manifest_mtimes, file_times=None) -> list[Finding]:
    findings = []
    from .evidence import basename, norm_path
    existing, locations = {}, defaultdict(set)
    for r in apps:
        for p in list(r.record_files) + [s["source"] for s in r.sessions if s.get("source")]:
            existing[basename(p)] = r.app
            if norm_path(p):
                locations[basename(p)].add(norm_path(p))
    findings += check_record_tampering(events, apps, existing, locations)
    findings += check_orphan_activity(events, links, mcp_procs)
    findings += check_unrecorded_agent_writes(events, links)
    findings += check_unconfirmed_effects(calls, links, events)
    findings += check_sequences(apps)
    findings += check_chains(apps)
    findings += check_agent_outputs(apps, events)
    findings += check_timestamps(calls, manifest_mtimes)
    findings += check_time_changes(events, apps, calls, file_times)
    order = {"alert": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: (order.get(f.severity, 3), f.timestamp is None,
                                 f.timestamp.timestamp() if f.timestamp else 0))
    return findings
