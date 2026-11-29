"""Claude Desktop parser.

Configuration is claude_desktop_config.json with an "mcpServers" map. The
standard install keeps it under %APPDATA%\\Claude, while MSIX-packaged installs keep
it under %LOCALAPPDATA%\\Packages\\Claude_*\\LocalCache\\Roaming\\Claude. From version 6
(Microsoft Store build, November 2026) the app moves that folder to
%LOCALAPPDATA%\\Claude-Data\\claude_<publisher id>, leaving behind only a marker file
.user-data-left.claude_<publisher id> (and possibly older files) in %APPDATA%\\Claude. MCP
traffic is logged per server in logs\\mcp-server-<name>.log (and logs\\mcp.log).
Conversations are held on Anthropic's servers, so the MCP logs are the main
local record of tool calls.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..evidence import Evidence, parse_timestamp
from ..model import McpServerConfig, ToolCall
from .base import AppResult, parse_arguments, scan_permissions

APP = "claude_desktop"

LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ][\d:.]+Z?)\s+\[(?P<level>[^\]]+)\]\s+"
    r"(?:\[(?P<server>[^\]]+)\]\s+)?Message from (?P<dir>client|server):\s*(?P<rest>\{.*)$")


def candidate_dirs(profile: Path) -> list[Path]:
    # Current location first: some readers keep only the first copy of a file name.
    moved = profile / "AppData" / "Local" / "Claude-Data"
    dirs = sorted(d for d in moved.iterdir() if d.is_dir() and d.name.lower().startswith("claude")) \
        if moved.is_dir() else []
    dirs.append(profile / "AppData" / "Roaming" / "Claude")
    packages = profile / "AppData" / "Local" / "Packages"
    if packages.is_dir():
        for pkg in packages.glob("Claude*"):
            dirs.append(pkg / "LocalCache" / "Roaming" / "Claude")
    return [d for d in dirs if d.is_dir()]


def parse_config(ev: Evidence, path: Path, res: AppResult) -> None:
    try:
        data = json.loads(ev.read_text(path, APP, "config"))
    except json.JSONDecodeError as e:
        res.notes.append(f"Could not parse {ev.display(path)}: {e}")
        return
    res.config_files.append(ev.display(path))
    for name, cfg in (data.get("mcpServers") or {}).items():
        if not isinstance(cfg, dict):
            continue
        res.servers.append(McpServerConfig(
            app=APP, name=name, command=cfg.get("command") or cfg.get("url"),
            args=[str(a) for a in cfg.get("args", [])],
            env_keys=sorted((cfg.get("env") or {}).keys()),
            approval_default=None, tool_approvals={}, app_approval=None,
            source=ev.display(path)))


def parse_log(ev: Evidence, path: Path, res: AppResult) -> None:
    text = ev.read_text(path, APP, "log")
    res.record_files.append(ev.display(path))
    m = re.match(r"mcp-server-(.+)\.log$", path.name)
    file_server = m.group(1) if m else None
    pending: dict[tuple[str, object], ToolCall] = {}
    decoder = json.JSONDecoder()
    for lineno, line in enumerate(text.splitlines(), 1):
        lm = LINE_RE.match(line)
        if not lm:
            continue
        try:
            msg, _ = decoder.raw_decode(lm.group("rest"))
        except json.JSONDecodeError:
            continue
        ts = parse_timestamp(lm.group("ts"))
        server = lm.group("server") or file_server or "?"
        rid = msg.get("id")
        if lm.group("dir") == "client":
            if isinstance(rid, int):
                res.log_sequences.setdefault(f"{ev.display(path)}::{server}", []).append((lineno, rid))
            if msg.get("method") != "tools/call":
                continue
            params = msg.get("params") or {}
            call = ToolCall(id=f"{APP}:{path.name}:{lineno}", app=APP, server=server,
                            tool=str(params.get("name", "?")),
                            arguments=parse_arguments(params.get("arguments")),
                            timestamp=ts, session=path.name, source=ev.display(path),
                            source_offset=lineno)
            res.tool_calls.append(call)
            pending[(server, rid)] = call
        else:
            call = pending.pop((server, rid), None)
            if call is not None:
                call.result_timestamp = ts
                result = msg.get("result") or msg.get("error")
                call.result = json.dumps(result, default=str)[:2000] if result is not None else None
                call.is_error = "error" in msg or bool((msg.get("result") or {}).get("isError"))


def parse_extensions(ev: Evidence, d: Path, res: AppResult) -> None:
    """One-click desktop extensions (.mcpb) are local MCP servers installed from
    Settings > Extensions. They are not listed in claude_desktop_config.json.
    The storage layout is assumed (folders named like "Claude Extensions" with
    one manifest.json per extension) and must be confirmed on a real install."""
    for folder in d.iterdir():
        if not folder.is_dir() or "extension" not in folder.name.lower():
            continue
        for manifest in sorted(folder.glob("*/manifest.json")):
            try:
                data = json.loads(ev.read_text(manifest, APP, "extension manifest"))
            except json.JSONDecodeError:
                continue
            server = data.get("server") or {}
            mcp = server.get("mcp_config") or {}
            res.servers.append(McpServerConfig(
                app=APP, name=str(data.get("name") or manifest.parent.name),
                command=mcp.get("command") or server.get("entry_point"),
                args=[str(a) for a in mcp.get("args", [])], env_keys=sorted((mcp.get("env") or {}).keys()),
                approval_default=None, tool_approvals={}, app_approval=None,
                source=ev.display(manifest)))
            res.config_files.append(ev.display(manifest))


def collect(ev: Evidence) -> AppResult:
    from .versions import from_app_dirs, from_store_packages
    res = AppResult(app=APP)
    seen_logs: set[str] = set()
    for profile in ev.user_profiles():
        for d in candidate_dirs(profile):
            res.installed = True
            res.locations.append(ev.display(d))
            cfg = d / "claude_desktop_config.json"
            if cfg.is_file():
                parse_config(ev, cfg, res)
            parse_extensions(ev, d, res)
            logs = d / "logs"
            if logs.is_dir():
                # Per-server logs first, because mcp.log may duplicate their content.
                files = sorted(logs.glob("mcp-server-*.log")) + sorted(logs.glob("mcp*.log"))
                for f in files:
                    if f.name == "mcp.log" and any(n.startswith("mcp-server-") for n in seen_logs):
                        continue
                    if f.name in seen_logs:
                        continue
                    seen_logs.add(f.name)
                    parse_log(ev, f, res)
            res.permission_hints.extend(scan_permissions(ev, d, APP, skip=("local-agent-mode-sessions",)))
    if res.installed:
        from_store_packages(ev, res, ("Claude",))
        for profile in ev.user_profiles():
            from_app_dirs(ev, res, profile / "AppData" / "Local" / "AnthropicClaude")
    return res
