"""Link recorded tool calls to the host events they most likely caused.

The NTFS journal does not record which process changed a file, so unless
Sysmon is present the writer is inferred from four signals:

  time     how close the event is to the call (inside [call, result] scores 1)
  path     agreement between tool arguments and the event's path
  process  whether the acting process belongs to an MCP server launch chain
  content  SHA-256 of content in the arguments vs the file in the image

Signals that are unavailable are left out and the remaining weights are
renormalised, so a link built without Sysmon is scored on what exists rather
than penalised for what does not. Every link records its signals and notes.

Two refinements then apply across all calls ("exclusive attribution"):

  * a host event has one cause. When an event falls inside the execution
    window of one call that names its path, links to it from calls for which
    it falls outside their window are halved.
  * a call changes a file once. When a call already has an event on a path
    inside its execution window, its other events on that path outside the
    window are halved (and, when no result time is recorded, later events on
    the path inside the window are reduced).

Changes inside the agents' own data folders (transcripts, caches, settings)
are not considered unless the tool's arguments name them, since every agent
writes there continuously while it works.
"""
from __future__ import annotations

import hashlib
import math
import re
import shlex
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from datetime import timedelta

from .apps.base import SHELL_TOOLS, AppResult, is_read_only_command
from .evidence import Evidence, basename, norm_path
from .host.sysmon import ProcessTree
from .model import HostEvent, Link, ToolCall

WEIGHTS = {"time": 0.30, "path": 0.40, "process": 0.20, "content": 0.10}
LAUNCHERS = {"node.exe", "npx.exe", "npx", "npx.cmd", "python.exe", "uv.exe", "uvx.exe",
             "docker.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "deno.exe", "bun.exe"}
FILE_KINDS = {"create", "modify", "delete", "rename"}
# Tool calls from these apps are carried out by processes of the listed family.
APP_FAMILY = {"claude_desktop": "claude_desktop", "cowork": "claude_desktop",
              "claude_code": "claude_code", "chatgpt": "chatgpt"}
# Apps whose built-in file tools write from the host process itself, not a child MCP server.
AGENT_HOST_WRITES = {"cowork", "claude_code", "chatgpt"}
# Folders where agents keep their own state. Changes there are bookkeeping unless a tool names them.
AGENT_DATA_MARKERS = ("\\appdata\\", "\\.claude\\", "\\.codex\\", "\\.cache\\")
# Tools that only read or report. Their arguments often name a file (a search pattern, a summary of what was
# done), so without this they were linked to the change another call made (seen on a test VM, Nov 2026:
# Claude Code's Glob before a Write, and a closing summary after it).
READ_ONLY_TOOLS = {"glob", "grep", "read", "ls", "notebookread", "webfetch", "websearch", "todowrite", "todoread",
                   "update_plan", "wrap_up", "mark_chapter", "toolsearch", "askuserquestion",
                   "read_file", "read_text_file", "read_media_file", "read_multiple_files", "list_directory",
                   "list_directory_with_sizes", "directory_tree", "search_files", "get_file_info",
                   "list_allowed_directories"}
READ_ONLY_PREFIXES = ("read_", "list_", "get_", "search_", "find_", "view_")
# Names accepted in Settings.disabled besides the signal names, for ablation.
REFINEMENTS = ("exclusive", "agent_data", "read_only")


def can_change_files(call: ToolCall) -> bool:
    """False for tools that only read files or report, which cannot have caused a change.

    A shell call counts as read-only when every command in it only reads (Get-Content, ls, git status ...):
    in a run on Windows a ChatGPT Get-Content of a file was otherwise linked to the user's copy of that file.
    """
    name = (call.tool or "").lower()
    if name in READ_ONLY_TOOLS or name.startswith(READ_ONLY_PREFIXES):
        return False
    return not (name in SHELL_TOOLS and is_read_only_command(call.arguments or {}))


def classify_host(image: str | None, command_line: str | None = None) -> str | None:
    """Which application family a process image belongs to, if any."""
    if not image:
        return None
    img = image.lower().replace("/", "\\")
    name = img.rsplit("\\", 1)[-1]
    if name == "claude.exe":
        if "\\.local\\bin\\" in img or "claude-code" in img or "\\.claude\\" in img:
            return "claude_code"
        return "claude_desktop"
    if name in {"chatgpt.exe", "codex.exe"}:
        return "chatgpt"
    if name == "node.exe" and "claude-code" in (command_line or "").lower():
        return "claude_code"
    return None


PATHLIKE = re.compile(r"([A-Za-z]:[\\/]|\\\\|\.{0,2}[\\/])?[\w .\-()\[\]~$@+]+([\\/][\w .\-()\[\]~$@+]+)*\.\w{1,8}$"
                      r"|^[A-Za-z]:[\\/]")


@dataclass
class Settings:
    window: float = 30.0          # seconds after the call when no result time exists
    slack: float = 2.0            # clock slack before/after
    approx_window: float = 900.0  # window for calls with approximate timestamps
    min_score: float = 0.45
    max_links_per_call: int = 10
    disabled: frozenset = frozenset()   # signal or refinement names switched off (ablation)


def extract_paths(args, out=None) -> list[str]:
    out = [] if out is None else out
    if isinstance(args, dict):
        for k, v in args.items():
            if k in {"content", "text", "body", "data", "script", "patch"}:
                continue
            extract_paths(v, out)
    elif isinstance(args, list):
        for v in args:
            extract_paths(v, out)
    elif isinstance(args, str):
        s = args.strip()
        if " " in s and not re.match(r"^[A-Za-z]:[\\/]", s):
            try:
                tokens = shlex.split(s, posix=False)
            except ValueError:
                tokens = s.split()
            for t in tokens:
                # Drop quotes and the shell punctuation that can stick to a path (a.txt; or (b.txt)).
                t = t.strip("'\"").rstrip(";,)|&").lstrip("(").strip("'\"")
                if PATHLIKE.search(t):
                    out.append(t)
        elif PATHLIKE.search(s) and len(s) < 400:
            out.append(s)
    return out


# Files saved atomically are written under a temporary name in the same folder, then renamed. Sysmon logs
# the temporary file's creation but not the rename, so read these names as writes to the real file:
#   Claude Code (seen on 2.1.x):  vss_check.txt.tmp.2548.76552825ba22
#   Claude Desktop:               .cowork_check.txt.8672.xm33d8.tmp
ATOMIC_TEMP = (re.compile(r"^(?P<base>.+)\.tmp\.\d{1,7}\.[0-9a-f]{6,16}$", re.I),
               re.compile(r"^\.(?P<base>.+)\.\d{1,7}\.[a-z0-9]{4,10}\.tmp$", re.I))


def atomic_target(path: str | None) -> str | None:
    """The real path of a temporary file written for an atomic save, or None."""
    if not path:
        return None
    folder, _, name = path.replace("/", "\\").rpartition("\\")
    for rx in ATOMIC_TEMP:
        m = rx.match(name)
        if m:
            return f"{folder}\\{m.group('base')}" if folder else m.group("base")
    return None


def path_score(arg_paths: list[str], event: HostEvent) -> float:
    target = atomic_target(event.path or event.name)
    if target:   # a little below a direct match: the rename itself is not in this record
        renamed = HostEvent(id=event.id, timestamp=event.timestamp, kind=event.kind, path=target if event.path else None,
                            name=basename(target))
        return 0.9 * path_score(arg_paths, renamed)
    ep, en = norm_path(event.path), basename(event.path or event.name)
    best = 0.0
    for a in arg_paths:
        ap, an = norm_path(a), basename(a)
        if ep and ap and ep == ap:
            return 1.0
        if ep and ap and not re.match(r"^[a-z]:", ap) and ep.endswith("\\" + ap.lstrip(".\\")):
            best = max(best, 0.8)
        elif ep and ap and ep.startswith("?\\") and ap.endswith(ep[1:]):
            best = max(best, 0.8)   # journal path only partly rebuilt
        elif en and an and en == an:
            best = max(best, 0.5)
    return best


def time_score(call: ToolCall, event: HostEvent, s: Settings) -> float:
    if call.timestamp is None:
        return 0.0
    if call.timestamp_quality != "exact":
        return 0.3
    start = call.timestamp - timedelta(seconds=s.slack)
    end = (call.result_timestamp or call.timestamp + timedelta(seconds=s.window)) + timedelta(seconds=s.slack)
    t = event.timestamp
    if start <= t <= end:
        return 1.0
    dist = (start - t).total_seconds() if t < start else (t - end).total_seconds()
    return math.exp(-dist / 10.0)


def identify_mcp_processes(events: list[HostEvent], apps: list[AppResult]) -> dict[str, tuple[str, str | None]]:
    """Map Sysmon process GUID -> (app family, MCP server or "<host>") for AI agent processes.

    Covers the host application itself (whose built-in tools write directly,
    as Cowork and Claude Code do), MCP servers it launched, and their children.
    """
    tree = ProcessTree(events)
    servers = [(APP_FAMILY.get(r.app, r.app), s) for r in apps for s in r.servers]
    found: dict[str, tuple[str, str | None]] = {}
    for guid, proc in tree.by_guid.items():
        chain = tree.ancestors(guid)
        own = classify_host(proc.process, proc.command_line)
        if own:
            found[guid] = (own, "<host>")
            continue
        family = next((f for anc in chain[1:] if (f := classify_host(anc.process, anc.command_line))), None)
        if not family:
            continue
        server = None
        for anc in chain:
            cmd_a = (anc.command_line or "").lower()
            for sfam, cfg in servers:
                needles = [a.lower() for a in cfg.args if len(a) > 3]
                if sfam == family and needles and any(n in cmd_a for n in needles):
                    server = cfg.name
                    break
            if server:
                break
        found[guid] = (family, server)
    return found


def content_score(call: ToolCall, event: HostEvent, ev: Evidence | None) -> float | None:
    if ev is None or event.kind not in {"create", "modify"} or not event.path:
        return None
    content = None
    for key in ("content", "text", "data", "body"):
        if isinstance(call.arguments.get(key), str):
            content = call.arguments[key]
            break
    if content is None:
        return None
    fp = ev.resolve_windows_path(event.path)
    if fp is None:
        return None
    try:
        # On a live system or a copy with Windows permissions, some files cannot even be looked at.
        if not fp.is_file() or fp.stat().st_size > 50_000_000:
            return None
        digest = hashlib.sha256(fp.read_bytes()).hexdigest()
    except OSError:
        return None
    for enc in (content.encode("utf-8"), content.replace("\n", "\r\n").encode("utf-8")):
        if hashlib.sha256(enc).hexdigest() == digest:
            return 1.0
    return None   # mismatch is not evidence against: the file may have changed later


def correlate(calls: list[ToolCall], events: list[HostEvent], apps: list[AppResult],
              ev: Evidence | None = None, settings: Settings | None = None) -> tuple[list[Link], dict]:
    s = settings or Settings()
    file_events = sorted((e for e in events if e.kind in FILE_KINDS), key=lambda e: e.timestamp)
    times = [e.timestamp for e in file_events]
    have_process_info = any(e.process for e in file_events)
    mcp_procs = identify_mcp_processes(events, apps) if have_process_info else {}
    prefetch = [e for e in events if e.kind == "process" and "PrefetchRun" in e.reasons]
    call_context: dict[str, list[str]] = {}
    per_call: list[tuple[ToolCall, list[list]]] = []

    for call in calls:
        if call.timestamp is None or ("read_only" not in s.disabled and not can_change_files(call)):
            continue
        span = s.approx_window if call.timestamp_quality != "exact" else s.window + 60
        lo = bisect_left(times, call.timestamp - timedelta(seconds=span))
        hi = bisect_right(times, (call.result_timestamp or call.timestamp) + timedelta(seconds=span))
        arg_paths = extract_paths(call.arguments)
        candidates: list[list] = []      # [score, event, signals, notes]
        for event in file_events[lo:hi]:
            sig: dict[str, float] = {}
            notes: list[str] = []
            if "time" not in s.disabled:
                sig["time"] = time_score(call, event, s)
            if "path" not in s.disabled:
                sig["path"] = path_score(arg_paths, event)
            if "agent_data" not in s.disabled and not sig.get("path") \
                    and any(m in (event.path or "").lower() for m in AGENT_DATA_MARKERS):
                continue     # the agent's own bookkeeping, not an effect of this call
            proc_match = None
            if "process" not in s.disabled and event.process_guid:
                owner = mcp_procs.get(event.process_guid)
                family = APP_FAMILY.get(call.app, call.app)
                host_ok = owner and owner[1] == "<host>" and call.app in AGENT_HOST_WRITES and not call.server
                server_ok = owner and owner[1] != "<host>" and (owner[1] in (None, call.server) or call.server is None)
                if owner and owner[0] == family and (host_ok or server_ok):
                    sig["process"] = proc_match = 1.0
                elif owner:
                    sig["process"] = proc_match = 0.5
                    notes.append(f"written by an AI agent process ({owner[0]}, {owner[1] or 'child'})")
                else:
                    sig["process"] = proc_match = 0.0
                    notes.append(f"written by {basename(event.process)}, not an MCP server process")
            if "content" not in s.disabled:
                c = content_score(call, event, ev)
                if c is not None:
                    sig["content"] = c
            # An event must match on path or on process to be considered at all.
            if sig.get("path", 0) == 0 and not proc_match:
                continue
            total_w = sum(WEIGHTS[k] for k in sig)
            score = sum(WEIGHTS[k] * v for k, v in sig.items()) / total_w if total_w else 0.0
            if proc_match == 0.0:
                score *= 0.5
            if event.process is None:
                notes.append("no process information, writer inferred from time and path")
            if call.timestamp_quality != "exact":
                notes.append("tool call time is approximate")
            candidates.append([score, event, sig, notes])

        # Overlap: another process touching the same file in the window lowers confidence.
        for cand in candidates:
            score, event, sig, notes = cand
            rivals = [e for sc, e, sg, _ in candidates
                      if e is not event and norm_path(e.path) == norm_path(event.path)
                      and sg.get("process") == 0.0]
            if rivals and sig.get("process") != 0.0:
                cand[0] = score * 0.8
                notes.append(f"{len(rivals)} other process(es) changed this file in the same window")
        per_call.append((call, candidates))

        # Prefetch context: was the MCP server's launcher run shortly before this call?
        if prefetch:
            launchers = LAUNCHERS | {basename(c.command) for r in apps for c in r.servers
                                     if r.app == call.app and c.command}
            runs = [p for p in prefetch
                    if (basename(p.process) or "").lower() in launchers
                    and timedelta(0) <= call.timestamp - p.timestamp <= timedelta(hours=1)]
            if runs:
                call_context[call.id] = [f"{basename(p.process)} ran at {p.timestamp.isoformat()}"
                                         for p in runs[-3:]]

    if "exclusive" not in s.disabled:
        _exclusive_attribution(per_call)

    links: list[Link] = []
    for call, candidates in per_call:
        candidates.sort(key=lambda c: -c[0])
        for score, event, sig, notes in candidates[: s.max_links_per_call]:
            if score < s.min_score:
                continue
            level = "high" if score >= 0.8 else "medium" if score >= 0.6 else "low"
            links.append(Link(tool_call_id=call.id, event_id=event.id, score=round(score, 3),
                              level=level, signals={k: round(v, 3) for k, v in sig.items()},
                              notes=notes))

    context = {"call_context": call_context, "have_process_info": have_process_info, "mcp_process_count": len(mcp_procs),
               "mcp_processes": mcp_procs, "prefetch_runs": len(prefetch)}
    return links, context


def _in_window(sig: dict) -> bool:
    """The event falls inside the call's execution window and names a path the call used."""
    return sig.get("time") == 1.0 and sig.get("path", 0) > 0


def _exclusive_attribution(per_call: list[tuple[ToolCall, list[list]]]) -> None:
    """Apply "one cause per event" and "one change per file per call" across all calls."""
    explained: dict[str, set[str]] = {}
    for call, candidates in per_call:
        for _, event, sig, _ in candidates:
            if _in_window(sig):
                explained.setdefault(event.id, set()).add(call.id)
    for call, candidates in per_call:
        inside: dict[str, list] = {}
        for cand in sorted(candidates, key=lambda c: c[1].timestamp):
            if _in_window(cand[2]):
                inside.setdefault(norm_path(cand[1].path) or "", []).append(cand)
        for cand in candidates:
            _, event, sig, notes = cand
            if _in_window(sig):
                continue
            others = explained.get(event.id, set()) - {call.id}
            if others:
                cand[0] *= 0.5
                notes.append(f"falls inside the execution window of another call ({sorted(others)[0]})")
            elif norm_path(event.path) in inside:
                cand[0] *= 0.5
                notes.append("this call's change to the file was already found inside its execution window")
        if call.result_timestamp is None:
            # No recorded end: later changes to the same file within the window are less likely the tool's.
            for group in inside.values():
                for cand in group[1:]:
                    cand[0] *= 0.75
                    cand[3].append("an earlier change to this file in the call's window is the more likely effect")
