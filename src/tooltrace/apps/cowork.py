r"""Claude Cowork parser.

Cowork tasks run inside Claude Desktop. Community tools report that each task
is kept under ...\\Claude\\local-agent-mode-sessions\\ with:

  local_<id>.json   task metadata (title, model, dates, initial brief,
                    userSelectedFolders, archive flag, ...)
  <task>\\audit.jsonl  the task transcript in Claude Agent SDK message format
  <task>\\uploads, outputs  user uploads and generated files

Cowork's sandbox sees connected folders under mount paths such as
/sessions/<name>/mnt/<FolderName>/..., while the files actually change in the
user's folder on the host. Tool arguments are therefore translated back to
host paths using userSelectedFolders before correlation.

Cloud sessions (the default for new deployments since July 2026) keep no
transcript locally. Verified on Claude Desktop (Microsoft Store build,
September 2026), they leave instead:

  local-agent-mode-sessions\<account>\<org>\remote-session-spaces.json
      {"entries": [{"sessionId": "session_...", "folders": [...], "memoryEnabled": ...}]}
      linking each cloud session to the host folders it could reach
  claude_desktop_config.json  preferences.localAgentModeTrustedFolders
      the folders the user trusted Cowork with (a standing permission)
  <folder>\Claude outputs\...   the files Cowork wrote on the host

Local-session layouts (local_<id>.json, audit.jsonl) come from community
sources and are still unconfirmed.

From 16 September 2026 Anthropic merged Cowork into ordinary Claude chats
("Claude Cowork and chat are now one Claude"). There is no separate Cowork
mode any more, but earlier Cowork tasks carry over and Claude still uses Cowork
for work on the user's files. The layouts above were verified on builds from
before the merge. Records written by later builds are parsed the same way, but
that layout has not yet been confirmed, so a note says so.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from datetime import datetime, timezone

from ..evidence import Evidence, parse_timestamp
from .base import AppResult
from .claude_code import EntryParser
from .claude_desktop import candidate_dirs

APP = "cowork"
MOUNT_RE = re.compile(r"^/(?:sessions/[^/]+/)?mnt/([^/]+)(/.*)?$")


def make_path_map(folders: list[str]):
    by_name = {}
    for f in folders:
        name = re.split(r"[\\/]", f.rstrip("\\/"))[-1]
        by_name[name.lower()] = f.rstrip("\\/")

    def translate(value):
        if isinstance(value, dict):
            return {k: translate(v) for k, v in value.items()}
        if isinstance(value, list):
            return [translate(v) for v in value]
        if isinstance(value, str):
            m = MOUNT_RE.match(value.strip())
            if m and m.group(1).lower() in by_name:
                rest = (m.group(2) or "").replace("/", "\\")
                return by_name[m.group(1).lower()] + rest
        return value
    return translate


def _meta_value(meta: dict, *keys):
    for k in keys:
        if k in meta:
            return meta[k]
    return None


def _is_scheduled(meta: dict) -> bool:
    for k, v in meta.items():
        if "schedul" in k.lower() or k.lower() in {"trigger", "triggeredby", "cron"}:
            if v not in (None, False, "", [], {}):
                return True
    return False


def parse_task(ev: Evidence, meta_path: Path | None, transcript: Path, res: AppResult) -> None:
    meta: dict = {}
    if meta_path is not None:
        try:
            meta = json.loads(ev.read_text(meta_path, APP, "task metadata"))
        except json.JSONDecodeError:
            res.notes.append(f"{ev.display(meta_path)}: not valid JSON")
    folders = _meta_value(meta, "userSelectedFolders", "selectedFolders", "folders") or []
    folders = [f if isinstance(f, str) else (f.get("path") or "") for f in folders]
    initiated = "scheduled" if _is_scheduled(meta) else ("user" if meta else None)
    created = parse_timestamp(_meta_value(meta, "createdAt", "created_at", "startedAt"))
    text = ev.read_text(transcript, APP, "session")
    res.record_files.append(ev.display(transcript))
    session = str(_meta_value(meta, "id", "taskId", "sessionId") or transcript.parent.name)
    parser = EntryParser(APP, ev.display(transcript), session,
                         path_map=make_path_map([f for f in folders if f]), initiated_by=initiated)
    seen_lines: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line in seen_lines:      # Windows audit logs may repeat records
            continue
        seen_lines.add(line)
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not obj.get("timestamp"):
            for k in ("_audit_timestamp", "time", "ts", "created_at"):
                if obj.get(k):
                    obj = {**obj, "timestamp": obj[k]}
                    break
        parser.feed(obj, lineno, fallback_ts=created)
    res.tool_calls.extend(parser.calls.values())
    res.chain_breaks.extend((ev.display(transcript), ln, p) for ln, p in parser.breaks)
    if folders:
        res.notes.append(f"task {session}: connected folders {', '.join(folders)}")
    if initiated == "scheduled":
        res.notes.append(f"task {session} was started by a schedule, not interactively")


OUTPUT_DIR_NAMES = ("claude outputs",)


def _mtime(path: Path):
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    except OSError:
        return None


def parse_remote_sessions(ev: Evidence, path: Path, res: AppResult) -> None:
    try:
        data = json.loads(ev.read_text(path, APP, "session registry"))
    except (json.JSONDecodeError, OSError):
        res.notes.append(f"{ev.display(path)}: not valid JSON")
        return
    res.config_files.append(ev.display(path))
    when = _mtime(path)
    for e in data.get("entries") or []:
        if not isinstance(e, dict):
            continue
        res.sessions.append({
            "id": e.get("sessionId"), "mode": "remote",
            "folders": [str(f) for f in e.get("folders") or []],
            "memory_enabled": e.get("memoryEnabled"),
            "source": ev.display(path), "registry_modified": when,
        })


def parse_trusted_folders(ev: Evidence, config: Path, res: AppResult) -> None:
    try:
        data = json.loads(ev.read_text(config, APP, "config"))
    except (json.JSONDecodeError, OSError):
        return
    prefs = data.get("preferences") or {}
    for f in prefs.get("localAgentModeTrustedFolders") or []:
        res.trusted_folders.append({"path": str(f), "source": ev.display(config),
                                    "config_modified": _mtime(config)})
    if ev.display(config) not in res.config_files:
        res.config_files.append(ev.display(config))


def find_outputs(ev: Evidence, res: AppResult) -> None:
    """List files in each connected folder's "Claude outputs" subfolder."""
    folders: dict[str, str | None] = {}
    for sess in res.sessions:
        for f in sess["folders"]:
            folders.setdefault(f, sess["id"])
    for t in res.trusted_folders:
        folders.setdefault(t["path"], None)
    seen = set()
    for folder, session in folders.items():
        local = ev.resolve_windows_path(folder)
        if local is None or not local.is_dir():
            continue
        for sub in local.iterdir():
            if not (sub.is_dir() and sub.name.lower() in OUTPUT_DIR_NAMES):
                continue
            for f in sorted(sub.rglob("*")):
                if not f.is_file() or f in seen:
                    continue
                seen.add(f)
                st = f.stat()
                res.outputs.append({
                    "path": ev.display(f), "size": st.st_size, "session": session,
                    "folder": folder,
                    "modified": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc),
                    # st_ctime is the creation time on Windows, the metadata change time elsewhere
                    "created": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc),
                })


def collect(ev: Evidence) -> AppResult:
    res = AppResult(app=APP)
    for profile in ev.user_profiles():
        for d in candidate_dirs(profile):
            base = d / "local-agent-mode-sessions"
            if not base.is_dir():
                continue
            res.installed = True
            res.locations.append(ev.display(base))
            metas = {p.stem.removeprefix("local_"): p for p in base.rglob("local_*.json")}
            for transcript in sorted(base.rglob("audit.jsonl")):
                meta = None
                for part in reversed(transcript.relative_to(base).parts[:-1]):
                    key = part.removeprefix("local_")
                    if key in metas:
                        meta = metas[key]
                        break
                if meta is None:
                    sib = sorted(transcript.parent.parent.glob("local_*.json"))
                    meta = sib[0] if len(sib) == 1 else None
                parse_task(ev, meta, transcript, res)
            # Native transcripts written by the agent inside the task folder (reported on macOS).
            for transcript in sorted(base.rglob(".claude/projects/*/*.jsonl")):
                parse_task(ev, None, transcript, res)
            # Cloud sessions: registry linking session ids to host folders.
            for reg in sorted(base.rglob("remote-session-spaces.json")):
                parse_remote_sessions(ev, reg, res)
        for d in candidate_dirs(profile):
            cfg = d / "claude_desktop_config.json"
            if cfg.is_file():
                parse_trusted_folders(ev, cfg, res)
    find_outputs(ev, res)
    remote = [s for s in res.sessions if s["mode"] == "remote"]
    if remote:
        res.notes.append(f"{len(remote)} Cowork session(s) ran in the cloud, and their transcripts are held by "
                         f"Anthropic, so evidence here is the session registry, trusted folders and output files")
    if res.tool_calls or res.sessions:
        res.notes.append("Cowork was merged into ordinary Claude chats from 16 Sep 2026. Its record layout was "
                         "verified on earlier Claude Desktop builds, so check the Claude version found for records "
                         "written after the merge")
    if res.installed:
        from .versions import from_app_dirs, from_store_packages
        from_store_packages(ev, res, ("Claude",))
        for profile in ev.user_profiles():
            from_app_dirs(ev, res, profile / "AppData" / "Local" / "AnthropicClaude")
    return res

