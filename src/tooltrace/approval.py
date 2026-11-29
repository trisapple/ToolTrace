"""Reconstruct the approval policy in force at the time of each tool call.

A configuration file found in an image shows the policy at acquisition time,
not at the time of an earlier call. ToolTrace builds a small history for each
configuration file:

  * the current file is known to be valid from its last modification onward
    (latest of the file's mtime and any change-journal write to it),
  * each snapshot (for example a Volume Shadow Copy mounted by the examiner)
    is valid between the modification before and after the snapshot time.

A call is evaluated against the policy state whose validity interval contains
it. If none does, the approval context is "undetermined". A policy is never
guessed across an unexplained configuration change.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from datetime import datetime

from .apps.base import AppResult, is_app_ui_call, is_write_tool
from .evidence import basename, norm_path
from .model import ApprovalContext, HostEvent, McpServerConfig, ToolCall, iso

# Defaults used only when a configuration names no policy. Marked as assumed.
ASSUMED_DEFAULTS = {"claude_desktop": "prompt", "chatgpt": None,
                    "claude_code": "prompt", "cowork": None}
# Claude Code tools that never ask for permission.
READ_ONLY_TOOLS = {"read", "glob", "grep", "ls", "todowrite", "todoread", "notebookread", "task"}
EDIT_TOOLS = {"edit", "multiedit", "write", "notebookedit"}


@dataclass
class PolicyState:
    app: str
    servers: list[McpServerConfig]
    rules: list[dict]
    valid_from: datetime | None
    valid_to: datetime | None
    origin: str                     # "current" or "snapshot <label>"


def config_modifications(config_path: str, events: list[HostEvent]) -> list[datetime]:
    target, name = norm_path(config_path), basename(config_path)
    out = []
    for e in events:
        if e.kind not in {"create", "modify", "rename"}:
            continue
        ep = norm_path(e.path)
        if ep == target or (ep and ep.startswith("?\\") and target.endswith(ep[1:])) \
                or (ep is None and basename(e.name) == name):
            out.append(e.timestamp)
    return sorted(out)


def build_states(res: AppResult, events: list[HostEvent], manifest_mtimes: dict[str, datetime],
                 snapshots: list[tuple[datetime, str, AppResult]]) -> list[PolicyState]:
    mods: list[datetime] = []
    for cfg in res.config_files:
        mods.extend(config_modifications(cfg, events))
        if manifest_mtimes.get(cfg):
            mods.append(manifest_mtimes[cfg])
    mods = sorted(set(mods))
    states = []
    if res.config_files:
        states.append(PolicyState(res.app, res.servers, res.permission_rules, mods[-1] if mods else None,
                                  None, "current"))
    elif not snapshots:
        # No settings file exists, so nothing could have changed, and defaults apply throughout.
        states.append(PolicyState(res.app, res.servers, res.permission_rules, None, None,
                                  "current (no settings file)"))
    for snap_time, label, snap_res in snapshots:
        if snap_res.app != res.app or not snap_res.config_files:
            continue
        before = [m for m in mods if m <= snap_time]
        after = [m for m in mods if m > snap_time]
        states.append(PolicyState(res.app, snap_res.servers, snap_res.permission_rules,
                                  before[-1] if before else None,
                                  after[0] if after else None, f"snapshot '{label}'"))
    return states


def _rule_matches(rule: str, call: ToolCall, kind: str = "allow") -> bool:
    """Match a Claude Code permission rule such as Write, Edit(src/**) or Bash(npm test:*)."""
    m = re.match(r"^\s*([^()]+?)\s*(?:\((.*)\))?\s*$", rule)
    if not m:
        return False
    name, spec = m.group(1), m.group(2)
    full = f"mcp__{call.server}__{call.tool}" if call.server else call.tool
    if name.startswith("mcp__"):
        if not (full == name or (full.startswith(name + "__") and name.count("__") == 1)):
            return False
    elif name.lower() != call.tool.lower() and not (
            # Claude Code applies Edit rules to every built-in tool that edits files, Write included.
            name.lower() == "edit" and call.tool.lower() in EDIT_TOOLS and not call.server):
        return False
    if kind == "allow" and name.lower() == "write" and spec and spec not in ("*", "**"):
        # Claude Code 2.1 does not allow a write by a Write rule with a path: on real runs it asked for a
        # write under Write(src/**) and let one through under Edit(src/**). Deny and ask rules are still
        # matched, since letting through what a deny rule might block is the worse mistake.
        return False
    if not spec or spec in ("*", "**"):
        return True
    target = str(call.arguments.get("command") or call.arguments.get("file_path")
                 or call.arguments.get("path") or "")
    pattern = spec[:-2] + "*" if spec.endswith(":*") else spec
    t = target.replace("\\", "/")
    return fnmatch.fnmatch(t, pattern) or fnmatch.fnmatch(t, "*/" + pattern.lstrip("/"))


SESSION_MODES = {"auto": "auto", "bypasspermissions": "auto", "dontask": "auto"}


def _session_mode(call: ToolCall, sessions: list[dict] | None) -> tuple[str, str, dict | None]:
    """The permission mode for this call and where it was recorded.

    The mode written with the prompt that started the call's turn is preferred: the session file
    holds only the session's latest mode, which may have changed since the call.
    """
    session = next((s for s in sessions or [] if s.get("id") and s["id"] == call.session), None)
    if call.permission_mode:
        where = (f"permissionMode '{call.permission_mode}' recorded with the prompt for this turn in {call.source}"
                 + (f" (line {call.permission_mode_line})" if call.permission_mode_line else ""))
        if session and session.get("permission_mode") and session["permission_mode"] != call.permission_mode:
            where += f". The session later used '{session['permission_mode']}' ({session['source']})"
        return call.permission_mode, where, None
    mode = (session or {}).get("permission_mode") or ""
    if not mode:
        return "", "", None
    where = (f"session permissionMode '{mode}' in {session['source']} (the session's latest mode; the "
             f"transcript records no mode per prompt)")
    if session.get("auto_chosen_in_app") is False:
        where += " (chosen by the user, autoChosenInApp false)"
    saved = session.get("folder_saved_mode")
    if saved:
        when = saved["modified"].isoformat() if saved.get("modified") else "?"
        where += f". The saved mode for this folder is '{saved['mode']}' in {saved['source']} (file last changed {when})"
    return mode, where, session


def _claude_code_policy(call: ToolCall, rules: list[dict], sessions: list[dict] | None = None,
                        use_mode: bool = True) -> tuple[str | None, str]:
    if is_app_ui_call(call):
        return "auto", "a tool of the Claude app itself (task list, summary), which never asks for permission"
    if call.tool.lower() in READ_ONLY_TOOLS and not call.server:
        return "auto", "read-only tool that never asks for permission"
    mode, where, session = _session_mode(call, sessions) if use_mode else ("", "", None)
    if mode:
        # Deny and ask rules still apply in any mode, so check them first.
        for kind, policy in (("deny", "deny"), ("ask", "prompt")):
            for r in rules:
                for rule in r.get(kind, []):
                    if _rule_matches(rule, call, kind):
                        return policy, f"{kind} rule '{rule}' in {r['source']}"
        m = mode.lower()
        if m in SESSION_MODES:
            note = " (actions approved automatically, and this mode may use a safety classifier)" if m == "auto" else ""
            if session and session.get("auto_chosen_in_app"):
                note += ". The app chose this mode itself (autoChosenInApp), so it is not evidence that the user " \
                        "deliberately turned off prompts"
            return "auto", where + note
        if m == "acceptedits" and call.tool.lower() in EDIT_TOOLS:
            return "auto", where
        if m in ("default", "plan", "acceptedits"):
            allow, allow_where = _claude_code_policy(call, rules, None, use_mode=False)
            if allow == "auto":
                return allow, allow_where
            return "prompt", where
    cwd = (call.cwd or "").lower()
    # Project settings override user settings. Deny, then ask, then allow.
    relevant = sorted((r for r in rules if r["scope"] == "user" or (cwd and cwd.startswith(r["scope"].lower()))),
                      key=lambda r: 0 if r["scope"] != "user" else 1)
    for kind, policy in (("deny", "deny"), ("ask", "prompt"), ("allow", "auto")):
        for r in relevant:
            for rule in r.get(kind, []):
                if _rule_matches(rule, call, kind):
                    return policy, f"{kind} rule '{rule}' in {r['source']}"
    for r in relevant:
        mode = (r.get("mode") or "").lower()
        if mode == "bypasspermissions":
            return "auto", f"defaultMode bypassPermissions in {r['source']}"
        if mode == "acceptedits" and call.tool.lower() in EDIT_TOOLS:
            return "auto", f"defaultMode acceptEdits in {r['source']}"
        if mode in ("default", "plan", "acceptedits"):
            return "prompt", f"defaultMode {r.get('mode')} in {r['source']}"
    return None, ""


def _policy_for(call: ToolCall, servers: list[McpServerConfig], rules: list[dict] | None = None,
                sessions: list[dict] | None = None) -> tuple[str | None, str]:
    if call.app == "claude_code":
        return _claude_code_policy(call, rules or [], sessions)
    cfg = next((s for s in servers if s.name == call.server), None)
    if cfg is not None:
        if call.tool in cfg.tool_approvals:
            return cfg.tool_approvals[call.tool], f"tool setting for {cfg.name}.{call.tool}"
        if cfg.approval_default:
            return cfg.approval_default, f"server setting for {cfg.name}"
        if cfg.app_approval:
            return cfg.app_approval, "application-wide setting"
    app_level = next((s.app_approval for s in servers if s.app_approval), None)
    if app_level:
        return app_level, "application-wide setting"
    return None, ""


def reconstruct(calls: list[ToolCall], apps: list[AppResult], events: list[HostEvent],
                manifest_mtimes: dict[str, datetime],
                snapshots: list[tuple[datetime, str, AppResult]] | None = None) -> list[ApprovalContext]:
    snapshots = snapshots or []
    by_app = {r.app: r for r in apps}
    states_by_app = {r.app: build_states(r, events, manifest_mtimes, snapshots) for r in apps}
    out: list[ApprovalContext] = []
    for call in calls:
        if call.initiated_by == "scheduled":
            out.append(ApprovalContext(call.id, "scheduled",
                                       "the task was started by a schedule, so no one approved this call when it ran. "
                                       "The schedule itself was set up by a user", confidence="medium"))
            continue
        if call.recorded_denial:
            out.append(ApprovalContext(call.id, "denied", f"recorded in the transcript: {call.recorded_denial}",
                                       confidence="high"))
            continue
        if call.recorded_auto_approval:
            out.append(ApprovalContext(call.id, "auto_approved",
                                       f"recorded in the transcript: {call.recorded_auto_approval}",
                                       policy="auto", confidence="high"))
            continue
        if call.recorded_approval:
            out.append(ApprovalContext(call.id, "approved_individually", f"approval recorded in the transcript ({call.recorded_approval})",
                                       confidence="high"))
            continue
        res = by_app.get(call.app)
        states = states_by_app.get(call.app, [])
        t = call.timestamp
        state = None
        if t is not None:
            for st in states:
                if (st.valid_from is None or st.valid_from <= t) and (st.valid_to is None or t < st.valid_to):
                    state = st
                    break
        if state is None:
            changes = [iso(s.valid_from) for s in states if s.valid_from]
            basis = ("configuration changed after this call" + (f" (last change {changes[0]})" if changes else "")
                     + " and no earlier copy of it was available")
            if call.app == "claude_code":
                # The permission mode is recorded per prompt or per session, not in the settings file, so it
                # still applies. Only a mode or tool that never asks decides the call: under other modes an
                # allow rule in the unknown earlier settings could have approved it without asking.
                policy, where = _claude_code_policy(call, [], res.sessions if res else None)
                if policy == "auto":
                    out.append(ApprovalContext(
                        call.id, "auto_approved",
                        f"{where}. The settings changed after this call, so a deny or ask rule in force then "
                        f"cannot be ruled out", policy=policy, confidence="medium"))
                    continue
                mode = _session_mode(call, res.sessions if res else None)[1]
                if mode:
                    basis += f". {mode}, which still asks unless a rule in those earlier settings allowed the tool"
            out.append(ApprovalContext(call.id, "undetermined", basis))
            continue
        policy, where = _policy_for(call, state.servers, state.rules, res.sessions if res else None)
        confidence = "medium"
        if policy is None:
            policy = ASSUMED_DEFAULTS.get(call.app)
            where = "application default (assumed, not recorded)"
            confidence = "low"
        hints = res.permission_hints if res else []
        if policy is None:
            out.append(ApprovalContext(call.id, "undetermined",
                                       "no approval setting found for this tool" +
                                       (f". There are {len(hints)} permission-like settings, see the report" if hints else "")))
            continue
        if policy == "prompt_writes":
            policy = "prompt" if is_write_tool(call.tool) else "auto"
            where += " (writes require approval)"
        if policy == "deny":
            out.append(ApprovalContext(call.id, "undetermined",
                                       f"{where} denies this tool, yet the call is recorded, so the rule may have "
                                       f"been added after the call", policy=policy, confidence="low"))
            continue
        label = "auto_approved" if policy == "auto" else "approved_individually"
        if where.startswith(("permissionMode", "session permissionMode")):
            basis = where
        else:
            basis = f"{where} was '{policy}' in the {state.origin} configuration"
        if label == "approved_individually":
            basis += ". The call ran, so a user approved it"
        if hints and confidence == "low":
            basis += f". There are {len(hints)} unverified permission-like settings that may override this"
        out.append(ApprovalContext(call.id, label, basis, policy=policy, confidence=confidence))
    return out
