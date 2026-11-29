"""Helpers shared by the application parsers."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..evidence import Evidence
from ..model import McpServerConfig, ToolCall

WRITE_WORDS = ("write", "edit", "create", "move", "rename", "delete", "remove",
               "mkdir", "append", "replace", "patch", "update", "exec", "run",
               "shell", "command", "save", "upload")


@dataclass
class AppResult:
    app: str
    installed: bool = False
    locations: list[str] = field(default_factory=list)
    servers: list[McpServerConfig] = field(default_factory=list)
    tool_calls: list[ToolCall] = field(default_factory=list)
    permission_hints: list[dict] = field(default_factory=list)
    config_files: list[str] = field(default_factory=list)   # display paths
    record_files: list[str] = field(default_factory=list)   # display paths of transcripts/logs
    notes: list[str] = field(default_factory=list)
    log_sequences: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    # Permission rule sets (Claude Code style): {"scope", "source", "allow", "deny", "ask", "mode"}
    permission_rules: list[dict] = field(default_factory=list)
    # Transcript entries whose parent entry is missing: (file, line, parent id)
    chain_breaks: list[tuple[str, int, str]] = field(default_factory=list)
    # Agent sessions whose transcript may not be local: {"id", "mode", "folders", "source", "time", ...}
    sessions: list[dict] = field(default_factory=list)
    # Folders the user trusted the agent with: {"path", "source", "time"}
    trusted_folders: list[dict] = field(default_factory=list)
    # Files the agent left in its output folders: {"path", "created", "modified", "size", "session"}
    outputs: list[dict] = field(default_factory=list)
    # Application versions found on the disk: {"version", "source"}
    versions: list[dict] = field(default_factory=list)


def normalise_approval(value) -> str | None:
    """Map app-specific approval vocabulary to auto / prompt / prompt_writes."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "auto" if value else "prompt"
    v = str(value).strip().lower().replace("-", "_")
    if v in {"auto", "always", "always_allow", "allow", "allowed", "never", "yolo",
             "full_auto", "bypass", "true", "danger_full_access"}:
        return "auto"
    if v in {"prompt", "ask", "approve", "untrusted", "on_request", "on_failure",
             "manual", "require_approval", "false", "confirm"}:
        return "prompt"
    if v in {"writes", "prompt_writes", "on_write"}:
        return "prompt_writes"
    return None


# MCP servers built into the Claude app that drive its own window (task list, end-of-turn summary, panes,
# sessions). Their calls are the agent's statements about its work, not actions on files.
APP_UI_SERVER_PREFIXES = ("ccd_",)


def is_app_ui_call(call: ToolCall) -> bool:
    return bool(call.server) and call.server.lower().startswith(APP_UI_SERVER_PREFIXES)


def is_write_tool(tool: str) -> bool:
    t = tool.lower()
    return any(w in t for w in WRITE_WORDS)


SHELL_TOOLS = {"bash", "powershell", "shell", "local_shell_call", "exec", "run_command", "terminal"}
READ_ONLY_VERBS = {
    "get-childitem", "gci", "ls", "dir", "get-content", "gc", "cat", "type", "head", "tail", "more",
    "less", "pwd", "get-location", "echo", "write-output", "select-string", "sls", "grep", "rg", "find",
    "findstr", "where", "which", "get-command", "get-item", "gi", "test-path", "tree", "wc", "whoami",
    "hostname", "git status", "git log", "git diff", "git show", "git branch", "node --version",
    "python --version", "npm list", "get-process", "ps",
}


def is_read_only_command(arguments: dict) -> bool:
    """True when a shell tool call only runs read-only commands (e.g. Get-ChildItem, ls, git status)."""
    cmd = arguments.get("command") or arguments.get("cmd")
    if isinstance(cmd, list):
        cmd = " ".join(str(c) for c in cmd)
    if not isinstance(cmd, str) or not cmd.strip():
        return False
    if re.search(r"(^|[^2])>|>>|\bout-file\b|\bset-content\b|\badd-content\b|\bremove-item\b|\brm\b|"
                 r"\bdel\b|\bmove-item\b|\bcopy-item\b|\bnew-item\b|\bmkdir\b|\bni\b", cmd, re.I):
        return False
    # Split at the shell separators |, & and the semicolon (written \x3b).
    for part in re.split(r"[|&\x3b]+", cmd):
        part = part.strip().lower()
        if not part:
            continue
        if not any(part == v or part.startswith(v + " ") for v in READ_ONLY_VERBS):
            return False
    return True


def split_tool_name(name: str) -> tuple[str | None, str]:
    """Split namespaced tool names such as mcp__server__tool or server__tool."""
    if name.startswith("mcp__"):
        parts = name.split("__")
        if len(parts) >= 3:
            return parts[1], "__".join(parts[2:])
    if "__" in name:
        server, _, tool = name.partition("__")
        return server, tool
    return None, name


def parse_arguments(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            v = json.loads(raw)
            return v if isinstance(v, dict) else {"value": v}
        except json.JSONDecodeError:
            return {"raw": raw}
    return {} if raw is None else {"value": raw}


PERMISSION_WORDS = ("approv", "allow", "permission", "trust", "autoaccept", "auto_accept",
                    "confirm")


def scan_permissions(ev: Evidence, folder: Path, app: str, max_files: int = 200,
                     max_bytes: int = 5_000_000, skip: tuple[str, ...] = ()) -> list[dict]:
    """Find JSON keys that look like tool-permission settings.

    Used where an application's permission store is not documented. Results are
    reported as hints for the examiner and for the feasibility study, not as
    findings.
    """
    hints: list[dict] = []
    if not folder.is_dir():
        return hints
    count = 0
    for p in folder.rglob("*.json"):
        if count >= max_files:
            break
        if any(s in p.parts for s in skip):
            continue
        try:
            if p.stat().st_size > max_bytes:
                continue
            data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        count += 1
        found = []

        def walk(obj, path):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    kp = f"{path}.{k}" if path else str(k)
                    if any(w in str(k).lower() for w in PERMISSION_WORDS):
                        found.append({"key": kp, "value": _short(v)})
                    walk(v, kp)
            elif isinstance(obj, list):
                for i, v in enumerate(obj[:500]):
                    walk(v, f"{path}[{i}]")
        walk(data, "")
        if found:
            ev.register(p, app, "settings")
            for f in found[:50]:
                f["file"] = ev.display(p)
                hints.append(f)
    return hints


def _short(v, n=200):
    s = json.dumps(v, default=str)
    return s if len(s) <= n else s[:n] + "..."
