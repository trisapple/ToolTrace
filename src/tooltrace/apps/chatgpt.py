"""ChatGPT desktop app (Codex host) parser.

OpenAI documents that the ChatGPT desktop app, Codex CLI and IDE extension
share MCP configuration in config.toml (default ~/.codex/config.toml).
Session transcripts are expected as JSONL "rollout" files under
~/.codex/sessions/. The session record layout is not formally documented, so
this parser accepts several shapes and records anything it cannot interpret
as a note for the feasibility study.
"""
from __future__ import annotations

import json
import re
import tomllib
from datetime import timedelta
from pathlib import Path

from ..evidence import Evidence, parse_timestamp
from ..model import McpServerConfig, ToolCall
from .base import AppResult, normalise_approval, parse_arguments, split_tool_name

APP = "chatgpt"


def candidate_homes(profile: Path) -> list[Path]:
    homes = [profile / ".codex"]
    # Other locations to check during the feasibility study.
    for base in (profile / "AppData" / "Roaming", profile / "AppData" / "Local"):
        if base.is_dir():
            for d in base.iterdir():
                if d.is_dir() and d.name.lower() in {"codex", "openai", "chatgpt"}:
                    homes.append(d)
                    homes.extend(x for x in d.glob("*") if x.is_dir() and x.name.lower() in {".codex", "codex"})
    packages = profile / "AppData" / "Local" / "Packages"
    if packages.is_dir():
        for pkg in packages.glob("OpenAI*"):
            homes.extend(pkg.glob("LocalCache/*/.codex"))
            homes.extend(pkg.glob("LocalCache/Roaming/*"))
    seen, out = set(), []
    for h in homes:
        if h.is_dir() and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def parse_config(ev: Evidence, path: Path, res: AppResult) -> None:
    try:
        data = tomllib.loads(ev.read_text(path, APP, "config"))
    except tomllib.TOMLDecodeError as e:
        res.notes.append(f"Could not parse {ev.display(path)}: {e}")
        return
    res.config_files.append(ev.display(path))
    app_policy = normalise_approval(data.get("approval_policy"))
    for name, cfg in (data.get("mcp_servers") or {}).items():
        if not isinstance(cfg, dict):
            continue
        raw = {k: v for k, v in cfg.items() if "approv" in k.lower()}
        default = None
        for v in raw.values():
            default = normalise_approval(v) or default
        tool_approvals = {}
        for tname, tcfg in (cfg.get("tools") or {}).items():
            if isinstance(tcfg, dict):
                for k, v in tcfg.items():
                    if "approv" in k.lower() and normalise_approval(v):
                        tool_approvals[tname] = normalise_approval(v)
                        raw[f"tools.{tname}.{k}"] = v
        res.servers.append(McpServerConfig(
            app=APP, name=name, command=cfg.get("command") or cfg.get("url"),
            args=[str(a) for a in cfg.get("args", [])],
            env_keys=sorted((cfg.get("env") or {}).keys()),
            approval_default=default, tool_approvals=tool_approvals,
            app_approval=app_policy, source=ev.display(path), raw_approval=raw))


_JS_CALL_RE = re.compile(r"tools\.(?P<name>[A-Za-z_][\w]*)\s*\(\s*(?P<open>[{\"'`])")
# Lines of an apply_patch patch that name a file: "*** Add File: a.txt", "*** Update File: ...", "*** Move to: ..."
_PATCH_FILE_RE = re.compile(r"^\*\*\* (?:(?P<op>Add|Update|Delete) File|(?P<move>Move to)):\s*(?P<path>.+?)\s*$", re.M)
# Keys may be bare (cmd: ...) or quoted ("workdir": ...); ChatGPT 0.171 writes both in one call.
_JS_KEY_RE = re.compile(r"""\s*,?\s*(?P<q>["']?)(?P<key>[A-Za-z_][\w]*)(?P=q)\s*:\s*""")


def _js_value(src: str, i: int):
    """Read one JSON-like value (string, number, array, true/false/null) at src[i]. Returns (value, end)."""
    dec = json.JSONDecoder()
    try:
        return dec.raw_decode(src, i)
    except json.JSONDecodeError:
        # Not JSON (a variable, template string, ...): keep the text up to the next top-level comma.
        depth, j = 0, i
        while j < len(src) and not (depth == 0 and src[j] in ",}"):
            depth += src[j] in "([{"
            depth -= src[j] in ")]}"
            j += 1
        return src[i:j].strip(), j


def parse_js_tool_call(src: str) -> tuple[str, dict] | None:
    """The first tools.<name>({key: value, ...}) call in code the ChatGPT app's exec tool ran.

    Verified on ChatGPT desktop (Codex 0.171, Nov 2026): commands are sent as a small script such as
    const r = await tools.exec_command({cmd: "...", sandbox_permissions: "require_escalated",
    justification: "...", max_output_tokens: 2000}); text(r.output);
    """
    m = _JS_CALL_RE.search(src or "")
    if not m:
        return None
    if m.group("open") != "{":
        # A single string argument, as in tools.apply_patch("*** Begin Patch\n...") (ChatGPT 0.171, Nov 2026).
        value, _ = _js_value(src, m.start("open"))
        return m.group("name"), {"input": value}
    args, i = {}, m.end()
    while i < len(src):
        km = _JS_KEY_RE.match(src, i)
        if not km:
            break
        value, i = _js_value(src, km.end())
        args[km.group("key")] = value
    return m.group("name"), args


def patch_files(patch: str) -> list[tuple[str, str]]:
    """(operation, path) for each file an apply_patch patch adds, updates, deletes or moves to."""
    return [("move" if m.group("move") else m.group("op").lower(), m.group("path"))
            for m in _PATCH_FILE_RE.finditer(patch or "")]


def _writable(d: dict) -> list[str]:
    """Folders the turn's permission profile lets commands write to (none in read-only mode)."""
    pp = d.get("permission_profile")
    entries = pp.get("file_system", {}).get("entries", []) if isinstance(pp, dict) else []
    return [e["path"]["path"] for e in entries if isinstance(e, dict) and e.get("access") == "write"
            and isinstance(e.get("path"), dict) and e["path"].get("type") == "path" and e["path"].get("path")]


def _inside(path: str, folders: list[str]) -> bool:
    p = path.replace("/", "\\").lower().rstrip("\\")
    return any(p == f.lower().rstrip("\\") or p.startswith(f.lower().rstrip("\\") + "\\") for f in folders)


def _expand_profile(command: str, profile: str | None) -> str:
    """Resolve the user-profile variables a shell would expand, so paths in the command can be matched."""
    if not profile:
        return command
    out = re.sub(r"\$env:USERPROFILE", lambda _: profile, command, flags=re.I)
    out = re.sub(r"%USERPROFILE%", lambda _: profile, out, flags=re.I)
    return out


def _is_guardian(meta: dict) -> bool:
    src = meta.get("source")
    return meta.get("thread_source") == "guardian_review" or \
        (isinstance(src, dict) and isinstance(src.get("subagent"), dict) and src["subagent"].get("other") == "guardian")


def parse_session(ev: Evidence, path: Path, res: AppResult, reviews: list[dict] | None = None,
                  escalations: list[tuple[ToolCall, dict]] | None = None) -> None:
    text = ev.read_text(path, APP, "session")
    res.record_files.append(ev.display(path))
    calls: dict[str, ToolCall] = {}
    session_id = path.stem
    unknown_types: set[str] = set()
    profile = _profile_of(path)
    context: dict = {}          # approval settings of the current turn (turn_context)
    guardian: dict | None = None
    pending_exec: list[ToolCall] = []
    pending_patch: list[ToolCall] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            res.notes.append(f"{ev.display(path)} line {lineno}: not valid JSON")
            continue
        ts = parse_timestamp(obj.get("timestamp"))
        payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
        ptype = str(payload.get("type") or obj.get("type") or "")
        if ptype == "session_meta":
            session_id = payload.get("id") or session_id
            from .versions import add_version
            add_version(res, payload.get("cli_version") or payload.get("version"), "transcripts")
            if _is_guardian(payload):
                guardian = {"id": session_id, "parent": payload.get("parent_thread_id"), "start": ts,
                            "source": ev.display(path), "decision": None}
            continue
        if ptype == "turn_context":
            context = {**_turn_settings(payload), "cwd": payload.get("cwd") or context.get("cwd"),
                       "writable": _writable(payload)}
            continue
        if ptype == "thread_settings_applied" and isinstance(payload.get("thread_settings"), dict):
            # The app records a change of reviewer or permissions made during a turn (e.g. turning on
            # "Approve for me") here, not in a new turn_context (verified on ChatGPT 0.171, Nov 2026).
            ts_ = payload["thread_settings"]
            context = {**_turn_settings(ts_), "cwd": ts_.get("cwd") or context.get("cwd"), "writable": _writable(ts_)}
            continue
        if ptype == "item_completed" and isinstance(payload.get("item"), dict) \
                and payload["item"].get("type") == "FileChange":
            # The files a patch changed, with full paths (ChatGPT 0.171, Nov 2026).
            item = payload["item"]
            if pending_patch:
                call = pending_patch.pop(0)
                changed = list((item.get("changes") or {}).keys())
                if changed:
                    call.arguments["files"] = changed
                call.is_error = item.get("status") == "failed"
            continue
        if ptype == "item_completed" and isinstance(payload.get("item"), dict) \
                and payload["item"].get("type") == "CommandExecution":
            item = payload["item"]
            cmd = item.get("command")
            shown = cmd[-1] if isinstance(cmd, list) and cmd else cmd
            call = next((c for c in pending_exec if shown and str(shown) in str(c.arguments.get("command", ""))),
                        pending_exec[0] if pending_exec else None)
            if call is not None:
                pending_exec.remove(call)
                code = item.get("exit_code")
                call.is_error = item.get("status") == "failed" or (isinstance(code, int) and code != 0)
                call.arguments.setdefault("exit_code", code)
                out = item.get("aggregated_output")
                if out:
                    call.result = str(out)[:2000]
            continue
        if guardian is not None and ptype == "message" and payload.get("role") == "assistant":
            text = " ".join(c.get("text", "") for c in payload.get("content") or [] if isinstance(c, dict))
            try:
                decision = json.loads(text)
            except json.JSONDecodeError:
                decision = None
            if isinstance(decision, dict) and "outcome" in decision:
                guardian["decision"] = decision
                guardian["decided"] = ts
            continue
        if ptype in {"function_call", "custom_tool_call", "local_shell_call"}:
            cid = payload.get("call_id") or payload.get("id") or f"{path.stem}:{lineno}"
            name = payload.get("name") or ptype
            server, tool = split_tool_name(name)
            args = parse_arguments(payload.get("arguments") or payload.get("input") or payload.get("action"))
            js = parse_js_tool_call(args["raw"]) if isinstance(args.get("raw"), str) else None
            if js:
                inner, jargs = js
                args = {**{("command" if k == "cmd" else k): v for k, v in jargs.items()},
                        "via": f"tools.{inner}", "script": args["raw"]}
                if inner == "apply_patch" and isinstance(args.get("input"), str):
                    args["patch"] = args.pop("input")
                    cwd = context.get("cwd")
                    args["files"] = [p if re.match(r"^[A-Za-z]:[\\/]", p) or not cwd else f"{cwd.rstrip(chr(92))}\\{p}"
                                     for _, p in patch_files(args["patch"])]
                if isinstance(args.get("command"), str):
                    expanded = _expand_profile(args["command"], profile)
                    if expanded != args["command"]:
                        args["command_expanded"] = expanded
            call = calls.get(cid)
            if call is None:
                call = calls[cid] = ToolCall(id=f"{APP}:{cid}", app=APP, tool=tool, server=server,
                                             arguments=args, timestamp=ts, session=session_id,
                                             source=ev.display(path), source_offset=lineno)
                if js and "command" in args:
                    pending_exec.append(call)
                    _note_context(call, args, context, escalations)
                elif js and "patch" in args:
                    pending_patch.append(call)
                    _note_patch_context(call, args, context, escalations)
            continue
        if ptype in {"function_call_output", "custom_tool_call_output"}:
            cid = payload.get("call_id")
            if cid in calls:
                calls[cid].result_timestamp = ts
                calls[cid].result = _result_text(payload.get("output"))
            continue
        if ptype == "mcp_tool_call_begin" or ptype == "mcp_tool_call_end":
            cid = payload.get("call_id") or f"{path.stem}:{lineno}"
            inv = payload.get("invocation") or {}
            call = calls.get(cid)
            if call is None:
                call = ToolCall(id=f"{APP}:{cid}", app=APP, tool=inv.get("tool", "?"),
                                server=inv.get("server"), arguments=parse_arguments(inv.get("arguments")),
                                timestamp=ts, session=session_id, source=ev.display(path),
                                source_offset=lineno)
                calls[cid] = call
            else:
                call.server = call.server or inv.get("server")
                if inv.get("tool"):
                    call.tool = inv["tool"]
            if ptype.endswith("end"):
                call.result_timestamp = ts
                result = payload.get("result")
                call.result = _result_text(result)
                call.is_error = isinstance(result, dict) and "Err" in result
            continue
        if "approval" in ptype:
            cid = payload.get("call_id")
            decision = payload.get("decision") or payload.get("approved")
            if cid in calls:
                calls[cid].recorded_approval = str(decision or ptype)
            continue
        if ptype:
            unknown_types.add(ptype)
    res.tool_calls.extend(calls.values())
    if guardian is not None and reviews is not None:
        reviews.append(guardian)
    known_noise = {"message", "reasoning", "turn_context", "event_msg", "response_item",
                   "token_count", "agent_message", "user_message", "agent_reasoning",
                   "task_started", "task_complete", "turn_aborted", "additional_tools", "item_completed",
                   "thread_settings_applied", "token_usage_record", "world_state"}
    leftovers = sorted(unknown_types - known_noise)
    if leftovers:
        res.notes.append(f"{ev.display(path)}: record types not interpreted: {', '.join(leftovers[:15])}")


def _profile_of(path: Path) -> str | None:
    """C:\\Users\\<name> for a record under that profile, as the user-profile variable would expand there."""
    # The profile is the one holding .codex. The evidence itself may sit inside another profile, such as the
    # examiner's (C:\\Users\\examiner\\Desktop\\case\\Users\\suspect\\.codex\\...), so the first "Users" is not it.
    parts = path.parts
    for i in range(len(parts) - 2, 0, -1):
        if parts[i].lower() == ".codex" and parts[i - 2].lower() == "users":
            return "C:\\Users\\" + parts[i - 1]
    users = [i for i, part in enumerate(parts[:-1]) if part.lower() == "users"]
    return "C:\\Users\\" + parts[users[-1] + 1] if users else None


# Permission profiles that replaced sandbox_policy in ChatGPT 0.171, by the sandbox mode they stand for.
_PROFILE_SANDBOX = {"read-only": "read-only", "workspace": "workspace-write", "full-access": "danger-full-access",
                    "danger-full-access": "danger-full-access"}


def _turn_settings(d: dict) -> dict:
    """Approval policy, reviewer and sandbox mode from a turn_context or thread_settings record."""
    out = {k: d.get(k) for k in ("approval_policy", "approvals_reviewer")}
    sp = d.get("sandbox_policy")
    sandbox = sp.get("type") if isinstance(sp, dict) else sp
    if not sandbox and isinstance(d.get("active_permission_profile"), dict):
        pid = str(d["active_permission_profile"].get("id") or "").lstrip(":")
        sandbox = _PROFILE_SANDBOX.get(pid, pid or None)
    out["sandbox"] = sandbox
    return out


def _note_context(call: ToolCall, args: dict, context: dict, escalations: list | None) -> None:
    """Record how the approval settings of the turn apply to a command (decided once reviews are known)."""
    policy, reviewer = context.get("approval_policy"), context.get("approvals_reviewer")
    setting = f"approval_policy '{policy}', approvals_reviewer '{reviewer}', sandbox '{context.get('sandbox')}' " \
              f"in the record's turn settings"
    if args.get("sandbox_permissions") == "require_escalated":
        if escalations is not None:
            escalations.append((call, {"policy": policy, "reviewer": reviewer, "setting": setting,
                                       "justification": args.get("justification")}))
    elif policy in ("on-request", "on-failure", "untrusted", "never") and context.get("sandbox") != "danger-full-access":
        call.recorded_auto_approval = (f"ran inside ChatGPT's sandbox without asking, as {setting} allow; "
                                       f"only commands that leave the sandbox are put up for approval")


def _note_patch_context(call: ToolCall, args: dict, context: dict, escalations: list | None) -> None:
    """A patch is put up for approval when the sandbox would not let it write its files.

    Verified on ChatGPT desktop (0.171, Nov 2026): apply_patch calls carry no sandbox_permissions; in read-only
    mode the user was asked for a patch inside the working folder, and for one on the Desktop.
    """
    policy, reviewer, sandbox = context.get("approval_policy"), context.get("approvals_reviewer"), context.get("sandbox")
    setting = f"approval_policy '{policy}', approvals_reviewer '{reviewer}', sandbox '{sandbox}' in the record's turn settings"
    files = args.get("files") or []
    writable = context.get("writable") or []
    if sandbox == "danger-full-access" or policy == "never":
        call.recorded_auto_approval = f"patch applied without asking, as {setting} allow"
        return
    if sandbox == "workspace-write" and files and all(_inside(f, writable) for f in files):
        call.recorded_auto_approval = (f"patch inside the folders the sandbox may write ({', '.join(writable)}), "
                                       f"applied without asking, as {setting} allow")
        return
    if policy in ("on-request", "on-failure", "untrusted") and escalations is not None:
        where = "in read-only mode" if sandbox == "read-only" else "outside the folders the sandbox may write"
        escalations.append((call, {"policy": policy, "reviewer": reviewer, "setting": setting,
                                   "justification": f"patch to {', '.join(files) or 'files'} {where}"}))


def _decide_escalations(escalations: list[tuple[ToolCall, dict]], reviews: list[dict]) -> None:
    """Match each request to leave the sandbox with the review that answered it."""
    # A reviewer session starts right after the request it answers, so each review goes to the latest request
    # before it. Taking the first request instead gave a review to an earlier request that the user answered
    # (verified on ChatGPT desktop, Nov 2026: a user-approved write, then a reviewed one 2 minutes later).
    # Requests made while the user was the reviewer never go to the automatic reviewer.
    assigned: dict[int, dict] = {}
    for r in sorted((r for r in reviews if r.get("start")), key=lambda r: r["start"]):
        cands = [(call, info) for call, info in escalations
                 if id(call) not in assigned and call.session == r.get("parent") and call.timestamp
                 and info.get("reviewer") != "user"
                 and timedelta(0) <= r["start"] - call.timestamp <= timedelta(minutes=10)]
        if cands:
            assigned[id(max(cands, key=lambda e: e[0].timestamp)[0])] = r
    for call, info in escalations:
        review = assigned.get(id(call))
        why = f'request to leave the sandbox ("{info.get("justification") or "no justification"}") under {info["setting"]}'
        if review and review.get("decision"):
            d = review["decision"]
            verdict = (f'ChatGPT\'s automatic reviewer (guardian session {review["id"]}, {review["source"]}) answered '
                       f'"{d.get("outcome")}" with risk {d.get("risk_level")} and user authorization '
                       f'{d.get("user_authorization")}: "{d.get("rationale", "")}"')
            if str(d.get("outcome")).lower() in ("allow", "approve", "approved"):
                call.recorded_auto_approval = f"{why}. {verdict}. No person was asked"
            else:
                call.recorded_approval = None
                call.arguments.setdefault("review", verdict)
        elif info.get("reviewer") in (None, "user") and not call.is_error:
            call.recorded_approval = f"{why}, which asks the user, and the command ran"


def _result_text(v) -> str | None:
    if v is None:
        return None
    s = v if isinstance(v, str) else json.dumps(v, default=str)
    return s[:2000]


def collect(ev: Evidence) -> AppResult:
    from .versions import from_store_packages
    res = AppResult(app=APP)
    for profile in ev.user_profiles():
        for home in candidate_homes(profile):
            res.installed = True
            res.locations.append(ev.display(home))
            cfg = home / "config.toml"
            if cfg.is_file():
                parse_config(ev, cfg, res)
            reviews: list[dict] = []
            escalations: list[tuple[ToolCall, dict]] = []
            for sub in ("sessions", "archived_sessions"):
                for f in sorted((home / sub).rglob("*.jsonl")) if (home / sub).is_dir() else []:
                    parse_session(ev, f, res, reviews, escalations)
            _decide_escalations(escalations, reviews)
    from_store_packages(ev, res, ("OpenAI.ChatGPT", "OpenAI.Codex"))
    if res.versions:
        res.installed = True
    return res

