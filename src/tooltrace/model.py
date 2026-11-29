"""Core data model shared by all ToolTrace stages.

All timestamps are timezone-aware UTC datetimes. Every record keeps a pointer
back to the file (and, where possible, the line or byte offset) it came from,
so any finding in a report can be traced to its source evidence.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat().replace("+00:00", "Z") if dt else None


@dataclass
class ToolCall:
    """One tool invocation requested by a model, as recorded by an application."""
    id: str
    app: str                      # "chatgpt", "claude_desktop", "claude_code", "cowork"
    tool: str
    arguments: dict[str, Any]
    timestamp: datetime | None
    server: str | None = None     # MCP server name, when known
    result_timestamp: datetime | None = None
    result: str | None = None
    is_error: bool = False
    session: str | None = None
    source: str = ""
    source_offset: int | None = None  # line number (text) or byte offset
    recorded_approval: str | None = None  # approval evidence found in the record itself
    recorded_auto_approval: str | None = None  # record shows the call ran without asking a person, and why
    recorded_denial: str | None = None    # record shows the call was refused (by a person, rule or hook), and how
    timestamp_quality: str = "exact"      # "exact" or "approximate"
    initiated_by: str | None = None       # "user", "scheduled", or None when unknown
    cwd: str | None = None                # agent working directory, when recorded
    permission_mode: str | None = None    # mode recorded with the prompt that started this call's turn
    permission_mode_line: int | None = None


@dataclass
class HostEvent:
    """One file-system or process event recorded by the operating system."""
    id: str
    timestamp: datetime
    kind: str                     # create, modify, delete, rename, process, meta
    path: str | None = None       # full path when known (lower-case not enforced)
    name: str | None = None       # file name
    process: str | None = None    # image path of the acting process, when known
    process_guid: str | None = None
    pid: int | None = None
    command_line: str | None = None
    parent_process: str | None = None
    parent_guid: str | None = None
    reasons: list[str] = field(default_factory=list)
    source: str = ""
    source_offset: int | None = None


@dataclass
class McpServerConfig:
    app: str
    name: str
    command: str | None
    args: list[str]
    env_keys: list[str]           # names only, values are not copied into reports
    approval_default: str | None  # normalised: "auto", "prompt", "prompt_writes", None
    tool_approvals: dict[str, str]
    app_approval: str | None
    source: str
    raw_approval: dict[str, Any] = field(default_factory=dict)


@dataclass
class ArtifactFile:
    path: str
    app: str
    kind: str                     # config, session, log, conversation, settings
    sha256: str
    size: int
    mtime: datetime | None


@dataclass
class Link:
    tool_call_id: str
    event_id: str
    score: float
    level: str                    # high, medium, low
    signals: dict[str, float]
    notes: list[str] = field(default_factory=list)


@dataclass
class ApprovalContext:
    tool_call_id: str
    label: str                    # approved_individually, auto_approved, denied, scheduled, undetermined
    basis: str                    # human-readable explanation
    policy: str | None = None
    confidence: str = "low"


@dataclass
class Finding:
    kind: str
    severity: str                 # info, warning, alert
    message: str
    evidence: list[str] = field(default_factory=list)
    related: list[str] = field(default_factory=list)
    timestamp: datetime | None = None


def to_jsonable(obj: Any) -> Any:
    if hasattr(obj, "__dataclass_fields__"):
        return to_jsonable(asdict(obj))
    if isinstance(obj, dict):
        return {k: to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, datetime):
        return iso(obj)
    return obj
