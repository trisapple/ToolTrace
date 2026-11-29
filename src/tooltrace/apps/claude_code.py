"""Claude Code parser.

Claude Code keeps one JSONL transcript per session under
%USERPROFILE%\\.claude\\projects\\<encoded working directory>\\<session id>.jsonl.
Each line is an entry with a uuid, the parentUuid of the entry before it, a
timestamp, the working directory (cwd), and a message. Assistant messages
contain tool_use blocks (Write, Edit, Bash, mcp__server__tool, ...), and the
following user entry carries the matching tool_result.

Permissions come from settings.json files at user level (~/.claude) and project
level (<project>/.claude/settings.json and settings.local.json), with allow,
deny and ask rules and a default mode.

The same message format is used by the Claude Agent SDK, so this module's
entry parser is reused for Claude Cowork transcripts (Cowork tasks, now part of
ordinary Claude chats).
"""
from __future__ import annotations

import json
from pathlib import Path

from ..evidence import Evidence, parse_timestamp
from ..model import McpServerConfig, ToolCall
from .base import AppResult, parse_arguments, split_tool_name

APP = "claude_code"


# Tools that finish at once, so a long wait for their result means someone was asked.
FAST_TOOLS = {"edit", "multiedit", "write", "notebookedit"}
PROMPT_GAP = 2.0   # seconds; a person cannot read a prompt and answer it faster


def read_permission_decision(call, decision: dict, lineno: int) -> None:
    """Apply the permissionDecision Claude Code writes with a tool result (seen on 2.1.x in Claude Desktop):
    who let the call run, or who refused it. It is recorded at the time, so it outranks any setting.

    A decision naming a rule (reasonType 'rule') was made by an allow rule. Claude Code records a rule
    from a settings file as source 'user_permanent', the same as when the user answers a prompt with
    "don't ask again", which saves a rule. For a file edit, the time to the result tells them apart."""
    verdict, source = str(decision.get("decision") or ""), str(decision.get("source") or "")
    reason = str(decision.get("reasonType") or decision.get("reasonCode") or "")
    where = f"line {lineno}"
    gap = None
    if call.timestamp and getattr(call, "result_timestamp", None):
        gap = (call.result_timestamp - call.timestamp).total_seconds()
    if verdict == "reject":
        call.recorded_denial = f"refused by {source or 'unknown'} ({reason or 'no reason given'}), {where}"
    elif verdict != "accept":
        return
    elif reason == "rule" and source in ("config", "user_permanent"):
        rule_from = decision.get("ruleSource") or "source not recorded"
        if source == "user_permanent" and call.tool.lower() in FAST_TOOLS and gap is not None and gap >= PROMPT_GAP:
            call.recorded_approval = (f"the user approved this call when asked and saved an allow rule for it "
                                      f"({rule_from}): its result came {gap:.0f}s after the call, {where}")
        else:
            timing = f", result {gap:.1f}s after the call" if gap is not None else ""
            call.recorded_auto_approval = f"allowed by an allow rule ({rule_from}) without asking{timing}, {where}"
    elif source == "user_temporary":
        call.recorded_approval = f"the user approved this call when asked ({decision.get('grantScope') or 'once'}), {where}"
    elif source == "user_permanent":
        call.recorded_approval = (f"the user approved this call when asked and allowed the same for the "
                                  f"{decision.get('grantScope') or 'session'}, {where}")
    elif source == "config":
        why = {"mode": "the permission mode", "classifier": "auto mode's safety classifier"}.get(
            reason, reason or "the configuration")
        call.recorded_auto_approval = f"allowed by {why} without asking, {where}"
    else:
        call.recorded_auto_approval = f"allowed by {source} without asking, {where}"


class EntryParser:
    """Turns Claude-style message entries into ToolCall records."""

    def __init__(self, app: str, source: str, session: str, path_map=None, initiated_by=None):
        self.app, self.source, self.session = app, source, session
        self.path_map = path_map
        self.initiated_by = initiated_by
        self.calls: dict[str, ToolCall] = {}
        self.uuids: set[str] = set()
        self.breaks: list[tuple[int, str]] = []
        # Claude Code writes the permission mode on each user entry (seen on 2.1.x), so the mode
        # of a turn is the one on the latest user entry before its tool calls.
        self.mode: str | None = None
        self.mode_line: int | None = None

    def feed(self, obj: dict, lineno: int, fallback_ts=None) -> None:
        if obj.get("type") == "user" and isinstance(obj.get("permissionMode"), str):
            self.mode, self.mode_line = obj["permissionMode"], lineno
        uid, parent = obj.get("uuid"), obj.get("parentUuid")
        if parent and parent not in self.uuids and not obj.get("logicalParentUuid"):
            self.breaks.append((lineno, str(parent)))
        if uid:
            self.uuids.add(uid)
        ts = parse_timestamp(obj.get("timestamp")) or fallback_ts
        msg = obj.get("message") if isinstance(obj.get("message"), dict) else obj
        content = msg.get("content")
        if not isinstance(content, list):
            return
        for block in content:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype in ("tool_use", "server_tool_use"):
                cid = str(block.get("id") or f"{self.session}:{lineno}")
                server, tool = split_tool_name(str(block.get("name", "?")))
                args = parse_arguments(block.get("input"))
                if self.path_map:
                    args = self.path_map(args)
                if cid not in self.calls:
                    self.calls[cid] = ToolCall(
                        id=f"{self.app}:{cid}", app=self.app, tool=tool, server=server,
                        arguments=args, timestamp=ts, session=self.session, source=self.source,
                        source_offset=lineno, cwd=obj.get("cwd"), initiated_by=self.initiated_by,
                        timestamp_quality="exact" if parse_timestamp(obj.get("timestamp")) else "approximate",
                        permission_mode=self.mode, permission_mode_line=self.mode_line)
            elif btype == "tool_result":
                call = self.calls.get(str(block.get("tool_use_id")))
                if call is not None:
                    call.result_timestamp = ts
                    res = block.get("content")
                    call.result = (res if isinstance(res, str) else json.dumps(res, default=str))[:2000] \
                        if res is not None else None
                    call.is_error = bool(block.get("is_error"))
                    if isinstance(obj.get("permissionDecision"), dict):
                        read_permission_decision(call, obj["permissionDecision"], lineno)


def parse_settings(ev: Evidence, path: Path, scope: str, res: AppResult) -> None:
    try:
        data = json.loads(ev.read_text(path, APP, "config"))
    except (json.JSONDecodeError, OSError) as e:
        res.notes.append(f"Could not parse {ev.display(path)}: {e}")
        return
    res.config_files.append(ev.display(path))
    perms = data.get("permissions") or {}
    res.permission_rules.append({
        "scope": scope, "source": ev.display(path),
        "allow": [str(r) for r in perms.get("allow", [])],
        "deny": [str(r) for r in perms.get("deny", [])],
        "ask": [str(r) for r in perms.get("ask", [])],
        "mode": perms.get("defaultMode") or data.get("defaultMode"),
    })


def parse_claude_json(ev: Evidence, path: Path, res: AppResult) -> None:
    """~/.claude.json keeps per-project allowedTools from older versions."""
    try:
        data = json.loads(ev.read_text(path, APP, "settings"))
    except (json.JSONDecodeError, OSError):
        return
    for proj, cfg in (data.get("projects") or {}).items():
        if isinstance(cfg, dict) and cfg.get("allowedTools"):
            res.permission_rules.append({"scope": proj, "source": ev.display(path),
                                         "allow": [str(t) for t in cfg["allowedTools"]],
                                         "deny": [], "ask": [], "mode": None})
    for name, cfg in (data.get("mcpServers") or {}).items():
        if isinstance(cfg, dict):
            res.servers.append(McpServerConfig(app=APP, name=name, command=cfg.get("command") or cfg.get("url"),
                                               args=[str(a) for a in cfg.get("args", [])],
                                               env_keys=sorted((cfg.get("env") or {}).keys()),
                                               approval_default=None, tool_approvals={}, app_approval=None,
                                               source=ev.display(path)))


def parse_transcript(ev: Evidence, path: Path, res: AppResult) -> set[str]:
    text = ev.read_text(path, APP, "session")
    res.record_files.append(ev.display(path))
    parser = EntryParser(APP, ev.display(path), path.stem)
    cwds: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            res.notes.append(f"{ev.display(path)} line {lineno}: not valid JSON")
            continue
        if obj.get("cwd"):
            cwds.add(obj["cwd"])
        if obj.get("version"):
            from .versions import add_version
            add_version(res, obj["version"], "transcripts")
        parser.feed(obj, lineno)
    res.tool_calls.extend(parser.calls.values())
    res.chain_breaks.extend((ev.display(path), ln, p) for ln, p in parser.breaks)
    return cwds


def parse_desktop_sessions(ev: Evidence, profile: Path, res: AppResult) -> None:
    """Sessions started from the Code tab in Claude Desktop.

    Verified (Microsoft Store build, September 2026): ...\\Claude\\claude-code-sessions\\<account>\\<org>\\
    local_<id>.json holds per-session metadata. cliSessionId equals the transcript file name
    under ~/.claude/projects, and permissionMode records the session's permission mode.
    """
    from .claude_desktop import candidate_dirs
    folder_modes: dict[str, tuple[str, str, object]] = {}
    for d in candidate_dirs(profile):
        cfg = d / "claude_desktop_config.json"
        if cfg.is_file():
            try:
                prefs = json.loads(ev.read_text(cfg, APP, "config")).get("preferences") or {}
            except (json.JSONDecodeError, OSError):
                prefs = {}
            # Verified: preferences.epitaxyPrefs["epitaxy-folder-permission-mode.<account>"] = {folder: mode}
            for key, val in (prefs.get("epitaxyPrefs") or {}).items():
                if key.startswith("epitaxy-folder-permission-mode") and isinstance(val, dict):
                    mtime = ev.manifest[str(cfg)].mtime
                    for folder, mode in val.items():
                        folder_modes[folder.lower().rstrip("\\")] = (str(mode), ev.display(cfg), mtime)
    for d in candidate_dirs(profile):
        base = d / "claude-code-sessions"
        if not base.is_dir():
            continue
        res.locations.append(ev.display(base))
        for f in sorted(base.rglob("local_*.json")):
            try:
                m = json.loads(ev.read_text(f, APP, "desktop session"))
            except (json.JSONDecodeError, OSError):
                res.notes.append(f"{ev.display(f)}: not valid JSON")
                continue
            res.sessions.append({
                "id": m.get("cliSessionId") or m.get("sessionId"), "desktop_id": m.get("sessionId"),
                "mode": "local (Claude Desktop Code tab)", "folders": [m["cwd"]] if m.get("cwd") else [],
                "permission_mode": m.get("permissionMode"),
                "session_permission_updates": m.get("sessionPermissionUpdates") or [],
                "always_allowed_reasons": m.get("alwaysAllowedReasons") or [],
                "classifier": m.get("classifierSummaryEnabled"),
                "auto_chosen_in_app": m.get("autoChosenInApp"),
                "title": m.get("title"), "model": m.get("model"),
                "created": parse_timestamp(m.get("createdAt")),
                "last_activity": parse_timestamp(m.get("lastActivityAt")),
                "archived": m.get("isArchived"), "source": ev.display(f),
                "registry_modified": parse_timestamp(m.get("createdAt")),
            })
            saved = folder_modes.get((m.get("cwd") or "").lower().rstrip("\\"))
            if saved:
                res.sessions[-1]["folder_saved_mode"] = {"mode": saved[0], "source": saved[1],
                                                         "modified": saved[2]}


def collect(ev: Evidence) -> AppResult:
    res = AppResult(app=APP)
    for profile in ev.user_profiles():
        parse_desktop_sessions(ev, profile, res)
        if res.sessions:
            res.installed = True
        home = profile / ".claude"
        if not home.is_dir():
            continue
        res.installed = True
        res.locations.append(ev.display(home))
        for name in ("settings.json", "settings.local.json"):
            if (home / name).is_file():
                parse_settings(ev, home / name, "user", res)
        if (profile / ".claude.json").is_file():
            parse_claude_json(ev, profile / ".claude.json", res)
        cwds: set[str] = set()
        projects = home / "projects"
        if projects.is_dir():
            for f in sorted(projects.rglob("*.jsonl")):
                cwds |= parse_transcript(ev, f, res)
        # Project-level settings live in each working directory that appears in the transcripts.
        for cwd in sorted(cwds):
            local = ev.resolve_windows_path(cwd)
            if local is None:
                continue
            for name in ("settings.json", "settings.local.json"):
                p = local / ".claude" / name
                if p.is_file():
                    parse_settings(ev, p, cwd, res)
    return res
