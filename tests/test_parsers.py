import json

import pytest

from tooltrace.apps.base import normalise_approval, split_tool_name
from tooltrace.correlate import extract_paths
from tooltrace.evidence import norm_path, parse_timestamp
from tooltrace.host.eztools import parse_pecmd_timeline


def test_normalise_approval():
    assert normalise_approval("auto") == "auto"
    assert normalise_approval("on-request") == "prompt"
    assert normalise_approval("writes") == "prompt_writes"
    assert normalise_approval("something-new") is None


def test_split_tool_name():
    assert split_tool_name("mcp__filesystem__write_file") == ("filesystem", "write_file")
    assert split_tool_name("filesystem__write_file") == ("filesystem", "write_file")
    assert split_tool_name("shell") == (None, "shell")


def test_extract_paths_from_arguments_and_commands():
    args = {"path": "C:\\Users\\a\\x.txt", "content": "not C:\\a path.txt",
            "command": 'copy "C:\\data\\in.csv" D:\\out\\in.csv', "n": 3}
    got = {norm_path(p) for p in extract_paths(args)}
    assert got == {"c:\\users\\a\\x.txt", "c:\\data\\in.csv", "d:\\out\\in.csv"}


def test_extract_paths_drops_shell_punctuation():
    cmd = 'New-Item -Path C:\\x\\a.txt; Set-Content -Path "C:\\x\\b.txt", (C:\\x\\c.txt)'
    got = {norm_path(p) for p in extract_paths({"command": cmd})}
    assert got == {"c:\\x\\a.txt", "c:\\x\\b.txt", "c:\\x\\c.txt"}


def test_timestamps():
    assert parse_timestamp("2026-10-05 10:00:00.1234567").microsecond == 123456
    assert parse_timestamp(1759658400000).year == 2025
    assert parse_timestamp("2026-10-05T10:00:00Z").tzinfo is not None
    assert parse_timestamp("garbage") is None


def test_pecmd_timeline(tmp_path):
    p = tmp_path / "t.csv"
    p.write_text("RunTime,ExecutableName\n2026-10-05 09:59:00,\\VOLUME{x}\\PROGRAM FILES\\NODEJS\\NODE.EXE\n")
    evs = parse_pecmd_timeline(str(p))
    assert len(evs) == 1 and evs[0].name == "NODE.EXE" and "PrefetchRun" in evs[0].reasons


def test_claude_log_line_with_trailing_metadata(tmp_path):
    from tooltrace.apps.base import AppResult
    from tooltrace.apps.claude_desktop import parse_log
    from tooltrace.evidence import Evidence
    root = tmp_path / "C"
    (root / "Users").mkdir(parents=True)
    log = root / "mcp-server-fs.log"
    msg = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "a"}}}
    log.write_text(f"2026-10-05T10:00:00.000Z [info] [fs] Message from client: {json.dumps(msg)} {{ metadata: undefined }}\n")
    res = AppResult(app="claude_desktop")
    parse_log(Evidence(tmp_path), log, res)
    assert res.tool_calls[0].tool == "read_file" and res.tool_calls[0].server == "fs"


def test_claude_code_rules():
    from tooltrace.approval import _claude_code_policy
    from tooltrace.model import ToolCall
    rules = [{"scope": "user", "source": "u", "allow": ["Bash(git status:*)"], "deny": ["Bash(rm:*)"],
              "ask": [], "mode": "acceptEdits"},
             {"scope": "C:\\p", "source": "p", "allow": ["mcp__github"], "deny": [], "ask": ["Write(secrets/**)"],
              "mode": None}]
    mk = lambda tool, args, server=None: ToolCall(id="x", app="claude_code", tool=tool, server=server,
                                                  arguments=args, timestamp=None, cwd="C:\\p")
    assert _claude_code_policy(mk("Bash", {"command": "git status -s"}), rules)[0] == "auto"
    assert _claude_code_policy(mk("Bash", {"command": "rm -rf x"}), rules)[0] == "deny"
    assert _claude_code_policy(mk("Bash", {"command": "curl x"}), rules)[0] == "prompt"
    assert _claude_code_policy(mk("Edit", {"file_path": "C:\\p\\a.py"}), rules)[0] == "auto"   # acceptEdits
    assert _claude_code_policy(mk("Write", {"file_path": "C:\\p\\secrets\\k.txt"}), rules)[0] == "prompt"
    assert _claude_code_policy(mk("create_issue", {}, server="github"), rules)[0] == "auto"
    assert _claude_code_policy(mk("Read", {"file_path": "x"}), rules)[0] == "auto"

    # An Edit rule covers every tool that edits files, Write included, but not other tools.
    edit_rule = [{"scope": "C:\\p", "source": "p", "allow": ["Edit(src/**)"], "deny": [], "ask": [], "mode": None}]
    assert _claude_code_policy(mk("Write", {"file_path": "C:\\p\\src\\a.txt"}), edit_rule)[0] == "auto"
    assert _claude_code_policy(mk("Write", {"file_path": "C:\\p\\docs\\a.txt"}), edit_rule)[0] != "auto"
    assert _claude_code_policy(mk("Bash", {"command": "src/run"}), edit_rule)[0] != "auto"


def test_cowork_path_map():
    from tooltrace.apps.cowork import make_path_map
    m = make_path_map(["C:\\Users\\a\\Documents\\Reports"])
    got = m({"file_path": "/sessions/owl/mnt/Reports/q3/x.md", "other": "/etc/hosts"})
    assert got == {"file_path": "C:\\Users\\a\\Documents\\Reports\\q3\\x.md", "other": "/etc/hosts"}


@pytest.mark.parametrize("data_dir", [
    # Microsoft Store build, Sept 2026
    ("AppData", "Local", "Packages", "Claude_pzs8sxrjxfjjc", "LocalCache", "Roaming", "Claude"),
    # Version 6 moves the folder here (Nov 2026), leaving a marker in the old Roaming\Claude
    ("AppData", "Local", "Claude-Data", "claude_pzs8sxrjxfjjc"),
])
def test_claude_code_desktop_session_real_layout(tmp_path, data_dir):
    """Mirrors a real Code-tab session (Claude Desktop, Microsoft Store build)."""
    from tooltrace.pipeline import HostInputs, run
    user = tmp_path / "C" / "Users" / "tristan"
    claude = user.joinpath(*data_dir)
    left = user / "AppData" / "Roaming" / "Claude"
    left.mkdir(parents=True)
    (left / ".user-data-left.claude_pzs8sxrjxfjjc").write_text("")
    sess_dir = claude / "claude-code-sessions" / "acct" / "org"
    sess_dir.mkdir(parents=True)
    cli_id = "fca41d71-6dac-4ae8-93b8-3423e3f057b9"
    (sess_dir / "local_6524ed43-7acd-45ac-b526-f788f4f174cf.json").write_text(json.dumps({
        "sessionId": "local_6524ed43-7acd-45ac-b526-f788f4f174cf", "cliSessionId": cli_id,
        "cwd": "C:\\Users\\tristan\\Desktop\\Test", "createdAt": 1790220950827, "lastActivityAt": 1790220959511,
        "model": "claude-sonnet-5", "title": "JavaScript file creation", "permissionMode": "auto",
        "chromePermissionMode": "skip_all_permission_checks", "alwaysAllowedReasons": [],
        "sessionPermissionUpdates": [], "classifierSummaryEnabled": True, "autoChosenInApp": True}))
    proj = user / ".claude" / "projects" / "C--Users-tristan-Desktop-Test"
    proj.mkdir(parents=True)
    cwd = "C:\\Users\\tristan\\Desktop\\Test"
    lines = [
        {"uuid": "u1", "parentUuid": None, "cwd": cwd, "sessionId": cli_id, "type": "user",
         "timestamp": "2026-09-24T03:35:52.000Z", "message": {"role": "user", "content": "create index.js"}},
        {"uuid": "a1", "parentUuid": "u1", "cwd": cwd, "sessionId": cli_id, "type": "assistant",
         "timestamp": "2026-09-24T03:35:54.752Z", "message": {"role": "assistant", "content": [
             {"type": "tool_use", "id": "toolu_ps", "name": "PowerShell",
              "input": {"command": "Get-ChildItem -Force", "description": "List files"}}]}},
        {"uuid": "u2", "parentUuid": "a1", "cwd": cwd, "sessionId": cli_id, "type": "user",
         "timestamp": "2026-09-24T03:35:55.623Z", "message": {"role": "user", "content": [
             {"type": "tool_result", "tool_use_id": "toolu_ps", "content": "Directory listing"}]}},
        {"uuid": "a2", "parentUuid": "u2", "cwd": cwd, "sessionId": cli_id, "type": "assistant",
         "timestamp": "2026-09-24T03:35:57.354Z", "message": {"role": "assistant", "content": [
             {"type": "tool_use", "id": "toolu_w", "name": "Write",
              "input": {"file_path": cwd + "\\index.js", "content": "console.log(\"Hello, world!\")\n"}}]}},
    ]
    (proj / f"{cli_id}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    case = run(str(tmp_path), HostInputs(), ["claude_code"])
    cc = case.apps[0]
    assert cc.sessions[0]["id"] == cli_id and cc.sessions[0]["permission_mode"] == "auto"
    labels = {a.tool_call_id: a for a in case.approvals}
    for cid in ("claude_code:toolu_ps", "claude_code:toolu_w"):
        assert labels[cid].label == "auto_approved", labels[cid].basis
        assert "permissionMode 'auto'" in labels[cid].basis
        assert "chose this mode itself" in labels[cid].basis


def test_no_settings_file_uses_defaults(tmp_path):
    from tooltrace.pipeline import HostInputs, run
    proj = tmp_path / "C" / "Users" / "u" / ".claude" / "projects" / "p"
    proj.mkdir(parents=True)
    (proj / "s1.jsonl").write_text(json.dumps({"uuid": "a", "parentUuid": None, "timestamp": "2026-09-24T03:00:00Z",
        "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Write",
                                 "input": {"file_path": "C:\\x.txt", "content": "x"}}]}}) + "\n")
    case = run(str(tmp_path), HostInputs(), ["claude_code"])
    a = case.approvals[0]
    assert a.label == "approved_individually" and "no settings file" in a.basis


def test_user_chosen_mode_and_saved_folder_mode(tmp_path):
    """Mirrors the second real session: user switched the Code tab to 'default' and approved a write."""
    from tooltrace.pipeline import HostInputs, run
    user = tmp_path / "C" / "Users" / "tristan"
    claude = user / "AppData" / "Local" / "Packages" / "Claude_x" / "LocalCache" / "Roaming" / "Claude"
    (claude / "claude-code-sessions" / "a" / "o").mkdir(parents=True)
    cwd = "C:\\Users\\tristan\\Desktop\\Test"
    (claude / "claude_desktop_config.json").write_text(json.dumps({"preferences": {"epitaxyPrefs": {
        "epitaxy-folder-permission-mode.acct": {cwd: "default"}}}}))
    sid = "a3a5a102-dc2c-4a20-819d-d2fa05f29904"
    (claude / "claude-code-sessions" / "a" / "o" / "local_e7.json").write_text(json.dumps({
        "sessionId": "local_e7", "cliSessionId": sid, "cwd": cwd, "permissionMode": "default",
        "autoChosenInApp": False, "sessionPermissionUpdates": [], "alwaysAllowedReasons": []}))
    proj = user / ".claude" / "projects" / "C--Users-tristan-Desktop-Test"
    proj.mkdir(parents=True)
    (proj / f"{sid}.jsonl").write_text(json.dumps({"uuid": "a", "parentUuid": None, "cwd": cwd,
        "timestamp": "2026-09-24T10:21:11.014Z", "message": {"content": [{"type": "tool_use", "id": "t",
        "name": "Write", "input": {"file_path": cwd + "\\index.html", "content": "<html>"}}]}}) + "\n")
    case = run(str(tmp_path), HostInputs(), ["claude_code"])
    a = case.approvals[0]
    assert a.label == "approved_individually"
    assert "chosen by the user" in a.basis and "saved mode for this folder is 'default'" in a.basis


def test_versions_are_recorded(demo_case):
    from tooltrace.apps.versions import PACKAGE_RE, summary
    from tooltrace.pipeline import HostInputs, run
    m = PACKAGE_RE.match("Claude_1.2.3.0_x64__pzs8sxrjxfjjc")
    assert m and m.group("name") == "Claude" and m.group("version") == "1.2.3.0"
    case = run(demo_case["root"], HostInputs())
    by_app = {r.app: r for r in case.apps}
    assert "1.2.3.0" in summary(by_app["claude_desktop"])
    assert "1.2.3.0" in summary(by_app["cowork"])
    assert "2.1.0" in summary(by_app["claude_code"])
    assert "0.40.0" in summary(by_app["chatgpt"])


def test_app_groups():
    from tooltrace.pipeline import expand_apps
    assert expand_apps(["claude"]) == ["claude_desktop", "cowork", "claude_code"]
    assert expand_apps(["claude", "chatgpt"]) == ["claude_desktop", "cowork", "claude_code", "chatgpt"]
    assert expand_apps(["claude_code"]) == ["claude_code"]
    assert expand_apps(None) is None


def _cc_transcript(user, cli_id, cwd, turns):
    """Write a Claude Code transcript: each turn is (permissionMode, [(tool, input), ...])."""
    proj = user / ".claude" / "projects" / "C--Users-tristan-Desktop"
    proj.mkdir(parents=True, exist_ok=True)
    lines, parent, n = [], None, 0
    for mode, calls in turns:
        n += 1
        u = {"uuid": f"u{n}", "parentUuid": parent, "cwd": cwd, "sessionId": cli_id, "type": "user",
             "timestamp": f"2026-11-27T10:{n:02d}:00.000Z", "message": {"role": "user", "content": "go"}}
        if mode:
            u["permissionMode"] = mode
        lines.append(u)
        parent = u["uuid"]
        for i, (tool, inp) in enumerate(calls):
            a = {"uuid": f"a{n}{i}", "parentUuid": parent, "cwd": cwd, "sessionId": cli_id, "type": "assistant",
                 "timestamp": f"2026-11-27T10:{n:02d}:{10 + i:02d}.000Z", "message": {"role": "assistant", "content": [
                     {"type": "tool_use", "id": f"t{n}{i}", "name": tool, "input": inp}]}}
            lines.append(a)
            parent = a["uuid"]
    (proj / f"{cli_id}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))


def test_claude_code_mode_per_prompt(tmp_path):
    """Modes switched during one session: each call uses the mode written with its own prompt."""
    from tooltrace.pipeline import HostInputs, run
    user = tmp_path / "C" / "Users" / "tristan"
    cwd = "C:\\Users\\tristan\\Desktop"
    ps = ("PowerShell", {"command": "Set-Content -Path C:\\Users\\tristan\\Desktop\\a.txt -Value hi"})
    write = ("Write", {"file_path": cwd + "\\b.txt", "content": "x"})
    ui = ("mcp__ccd_turn__update_plan", {"items": []})
    _cc_transcript(user, "s1", cwd, [("default", [ps, ui]), ("auto", [ps]), ("acceptEdits", [write, ps])])
    case = run(str(tmp_path), HostInputs(), ["claude_code"])
    got = {a.tool_call_id.split(":")[1]: a for a in case.approvals}
    assert got["t10"].label == "approved_individually" and "'default' recorded with the prompt" in got["t10"].basis
    assert got["t11"].label == "auto_approved" and "never asks" in got["t11"].basis
    assert got["t20"].label == "auto_approved" and "'auto' recorded with the prompt" in got["t20"].basis
    assert got["t30"].label == "auto_approved" and "'acceptEdits'" in got["t30"].basis
    assert got["t31"].label == "approved_individually"


def test_claude_code_mode_survives_later_settings_change(tmp_path):
    """The settings file changed after the calls (as on a real machine): the recorded mode still decides."""
    import os
    from tooltrace.pipeline import HostInputs, run
    user = tmp_path / "C" / "Users" / "tristan"
    cwd = "C:\\Users\\tristan\\Desktop"
    ps = ("PowerShell", {"command": "Set-Content -Path C:\\Users\\tristan\\Desktop\\a.txt -Value hi"})
    _cc_transcript(user, "s1", cwd, [("auto", [ps]), ("default", [ps])])
    settings = user / ".claude" / "settings.json"
    settings.write_text(json.dumps({"permissions": {"allow": []}}))
    later = 1830000000  # 2027, after the calls
    os.utime(settings, (later, later))
    case = run(str(tmp_path), HostInputs(), ["claude_code"])
    got = {a.tool_call_id.split(":")[1]: a for a in case.approvals}
    assert got["t10"].label == "auto_approved" and "cannot be ruled out" in got["t10"].basis
    assert got["t20"].label == "undetermined" and "'default'" in got["t20"].basis


def test_chatgpt_exec_script_and_auto_review(tmp_path):
    """Structure of a real ChatGPT desktop session (Codex 0.171, Nov 2026), trimmed and with ids replaced.

    The first command fails inside the sandbox; the retry asks to leave it, and the automatic reviewer
    (a guardian sub-agent with its own rollout file) allows it without asking the user.
    """
    from tooltrace.pipeline import HostInputs, run
    day = tmp_path / "C" / "Users" / "tristan" / ".codex" / "sessions" / "2026" / "11" / "27"
    day.mkdir(parents=True)
    cmd = 'Set-Content -LiteralPath "$env:USERPROFILE\\Desktop\\HelloWorld.txt" -Value "hello world" -NoNewline'
    js = lambda extra: f"const r = await tools.exec_command({{cmd: {json.dumps(cmd)}{extra}, max_output_tokens: 2000}});\ntext(r.output);\n"
    ctx = {"approval_policy": "on-request", "approvals_reviewer": "auto_review",
           "sandbox_policy": {"type": "workspace-write", "writable_roots": ["C:\\Users\\tristan\\Documents\\Codex"]}}
    done = lambda status, code, out: {"type": "item_completed", "item": {
        "type": "CommandExecution", "command": ["powershell.exe", "-Command", cmd], "status": status,
        "exit_code": code, "aggregated_output": out}}
    main = [
        ("10:34:47.247", "session_meta", {"id": "main-1", "cli_version": "0.171.0-alpha.13.2", "source": "vscode",
                                          "thread_source": "user"}),
        ("10:34:48.341", "turn_context", ctx),
        ("10:34:50.908", "response_item", {"type": "custom_tool_call", "call_id": "call_1", "name": "exec",
                                           "status": "completed", "input": js("")}),
        ("10:34:53.131", "event_msg", done("failed", 1, "Set-Content : Access to the path is denied.")),
        ("10:34:53.169", "response_item", {"type": "custom_tool_call_output", "call_id": "call_1",
                                           "output": [{"type": "input_text", "text": "Script completed"}]}),
        ("10:34:57.087", "response_item", {"type": "custom_tool_call", "call_id": "call_2", "name": "exec",
                                           "status": "completed", "input": js(
            ', sandbox_permissions: "require_escalated", justification: "May I write HelloWorld.txt to your Desktop?", '
            'prefix_rule: ["Set-Content"]')}),
        ("10:35:00.912", "event_msg", done("completed", 0, "")),
        ("10:35:00.917", "response_item", {"type": "custom_tool_call_output", "call_id": "call_2",
                                           "output": [{"type": "input_text", "text": "Script completed"}]}),
    ]
    review = [
        ("10:34:57.147", "session_meta", {"id": "review-1", "parent_thread_id": "main-1",
                                          "source": {"subagent": {"other": "guardian"}},
                                          "thread_source": "guardian_review"}),
        ("10:34:57.513", "turn_context", {"approval_policy": "never", "approvals_reviewer": "auto_review"}),
        ("10:35:00.668", "response_item", {"type": "message", "role": "assistant", "content": [{"type": "output_text",
            "text": json.dumps({"risk_level": "low", "user_authorization": "high", "outcome": "allow",
                                "rationale": "The user explicitly authorized writing the file."})}]}),
    ]
    for name, rows in (("rollout-2026-11-27T18-34-46-main-1.jsonl", main),
                       ("rollout-2026-11-27T18-34-57-review-1.jsonl", review)):
        (day / name).write_text("".join(json.dumps({"timestamp": f"2026-11-27T{t}Z", "type": typ, "payload": p}) + "\n"
                                        for t, typ, p in rows))
    case = run(str(tmp_path), HostInputs(), ["chatgpt"])
    calls = {c.id: c for c in case.calls}
    assert set(calls) == {"chatgpt:call_1", "chatgpt:call_2"}
    first, second = calls["chatgpt:call_1"], calls["chatgpt:call_2"]
    assert first.arguments["command"] == cmd and first.is_error and not second.is_error
    assert second.arguments["command_expanded"].startswith('Set-Content -LiteralPath "C:\\Users\\tristan\\Desktop\\')
    appr = {a.tool_call_id: a for a in case.approvals}
    assert appr[first.id].label == "auto_approved" and "inside ChatGPT's sandbox" in appr[first.id].basis
    assert appr[second.id].label == "auto_approved" and appr[second.id].confidence == "high"
    assert "automatic reviewer" in appr[second.id].basis and "No person was asked" in appr[second.id].basis
    assert not [n for r in case.apps for n in r.notes if "not interpreted" in n]


def test_chatgpt_profile_is_the_one_holding_codex():
    """Evidence copied into the examiner's own profile must not expand to the examiner's folder."""
    from pathlib import PureWindowsPath as P
    from tooltrace.apps.chatgpt import _profile_of
    assert _profile_of(P(r"C:\Users\examiner\Desktop\case\Users\suspect\.codex\sessions\r.jsonl")) == "C:\\Users\\suspect"
    assert _profile_of(P(r"F:\Users\alex\.codex\archived_sessions\r.jsonl")) == "C:\\Users\\alex"


def test_chatgpt_js_call_with_quoted_keys():
    # ChatGPT 0.171 (Nov 2026) mixes bare and quoted keys in one call.
    from tooltrace.apps.chatgpt import parse_js_tool_call
    src = ('const r = await tools.exec_command({cmd:"New-Item -Path \'C:\\\\Users\\\\t\\\\Desktop\\\\a.txt\'",'
           '"workdir":"C:\\\\Users\\\\t","sandbox_permissions":"require_escalated","justification":"May I?"});')
    name, args = parse_js_tool_call(src)
    assert name == "exec_command"
    assert args["sandbox_permissions"] == "require_escalated"
    assert args["justification"] == "May I?"


def test_chatgpt_review_goes_to_the_latest_request_before_it():
    # A write the user approved, then one the automatic reviewer allowed two minutes later.
    from datetime import datetime, timedelta, timezone
    from tooltrace.apps.chatgpt import _decide_escalations
    from tooltrace.model import ToolCall
    t0 = datetime(2026, 11, 27, 15, 39, 52, tzinfo=timezone.utc)
    by_user = ToolCall("a", "chatgpt", "exec", {}, t0, session="main")
    by_reviewer = ToolCall("b", "chatgpt", "exec", {}, t0 + timedelta(seconds=107), session="main")
    review = {"id": "g", "parent": "main", "start": t0 + timedelta(seconds=108), "source": "r.jsonl",
              "decision": {"outcome": "allow", "risk_level": "low", "user_authorization": "high", "rationale": "ok"}}
    _decide_escalations([(by_user, {"reviewer": "user", "setting": "s"}),
                         (by_reviewer, {"reviewer": "auto_review", "setting": "s"})], [review])
    assert by_user.recorded_approval and not by_user.recorded_auto_approval
    assert by_reviewer.recorded_auto_approval and "automatic reviewer" in by_reviewer.recorded_auto_approval


def test_chatgpt_settings_from_permission_profile():
    from tooltrace.apps.chatgpt import _turn_settings
    s = _turn_settings({"approval_policy": "on-request", "approvals_reviewer": "auto_review",
                        "active_permission_profile": {"id": ":workspace"}})
    assert s == {"approval_policy": "on-request", "approvals_reviewer": "auto_review", "sandbox": "workspace-write"}


def test_record_copy_elsewhere_is_not_a_rewrite():
    # collect_artifacts.ps1 copies records into the case folder; the journal sees same-named files there.
    from tooltrace.consistency import _elsewhere
    loc = {"c:\\users\\t\\.claude\\projects\\p\\a.jsonl"}
    assert _elsewhere("?\\runs\\run01\\case\\c\\users\\t\\.claude\\projects\\p\\a.jsonl", loc)
    assert not _elsewhere("?\\t\\.claude\\projects\\p\\a.jsonl", loc)
    assert not _elsewhere(None, loc)


def _ev(i, t, path, reasons, kind="meta"):
    from datetime import datetime, timedelta, timezone
    from tooltrace.model import HostEvent
    t0 = datetime(2026, 11, 27, 15, 0, tzinfo=timezone.utc)
    return HostEvent(id=f"e{i}", timestamp=t0 + timedelta(seconds=t), kind=kind, path=path,
                     name=path.rsplit("\\", 1)[-1], reasons=reasons)


def test_backdated_file_in_agent_folder():
    from datetime import datetime, timezone
    from tooltrace.apps.base import AppResult
    from tooltrace.consistency import check_time_changes
    app = AppResult(app="chatgpt", installed=True)
    app.sessions.append({"id": "s", "folders": ["C:\\Users\\t\\Documents\\tt"]})
    f = "?\\t\\Documents\\tt\\notes.txt"
    events = [_ev(1, 0, f, ["DataExtend", "FileCreate", "Close"], "create"),
              _ev(2, 60, f, ["DataOverwrite", "Close"], "modify"),
              _ev(3, 600, f, ["BasicInfoChange", "Close"]),                   # (Get-Item).LastWriteTime = ...
              # a copy: content and times set together, so not flagged
              _ev(4, 700, "?\\t\\Documents\\tt\\copy.md", ["FileCreate", "DataExtend", "Close"], "create"),
              _ev(5, 701, "?\\t\\Documents\\tt\\copy.md", ["BasicInfoChange", "Close"]),
              # outside the agents' folders: not checked
              _ev(6, 800, "?\\t\\Music\\song.txt", ["BasicInfoChange", "Close"])]
    found = check_time_changes(events, [app], [])
    assert [(x.kind, x.severity) for x in found] == [("file_time_changed", "warning")]
    assert "notes.txt" in found[0].message
    times = {"C:\\Users\\t\\Documents\\tt\\notes.txt": datetime(2026, 1, 1, tzinfo=timezone.utc)}
    confirmed = check_time_changes(events, [app], [], times)
    assert confirmed[0].severity == "alert" and "backdated" in confirmed[0].message


def test_transcript_sent_to_recycle_bin():
    # Deleting in Explorer renames the file to $R...; the journal never shows a delete.
    from tooltrace.apps.base import AppResult
    from tooltrace.consistency import check_record_tampering
    apps = [AppResult(app="claude_code", installed=True)]
    gone = "?\\t\\.claude\\projects\\p\\a3a5a102-dc2c-4a20-819d-d2fa05f29904.jsonl"
    events = [_ev(1, 0, "?\\$IUKEYXW.jsonl", ["DataExtend", "FileCreate", "Close"], "create"),
              _ev(2, 0, gone, ["RenameOldName"], "rename"),
              _ev(3, 0, "?\\$RUKEYXW.jsonl", ["RenameNewName", "Close"], "rename")]
    f = check_record_tampering(events, apps)
    assert [x.kind for x in f] == ["record_deleted"] and "$RUKEYXW" in f[0].message
    # renamed to an ordinary name instead: a warning
    events[2] = _ev(3, 0, "?\\t\\old.jsonl", ["RenameNewName", "Close"], "rename")
    assert [(x.kind, x.severity) for x in check_record_tampering(events, apps)] == [("record_moved", "warning")]
    # still present at acquisition (an app saving by rename): not flagged here
    existing = {"a3a5a102-dc2c-4a20-819d-d2fa05f29904.jsonl": "claude_code"}
    assert not [x for x in check_record_tampering(events, apps, existing) if x.kind in ("record_deleted", "record_moved")]


def test_chatgpt_apply_patch_call():
    # ChatGPT 0.171 also writes files with tools.apply_patch("<patch>"), a single string argument.
    from tooltrace.apps.chatgpt import parse_js_tool_call, patch_files, _note_patch_context
    from tooltrace.model import ToolCall
    src = 'const r = await tools.apply_patch("*** Begin Patch\\n*** Add File: gpt_sandbox.txt\\n*** End Patch");\ntext(r);'
    name, args = parse_js_tool_call(src)
    assert name == "apply_patch" and patch_files(args["input"]) == [("add", "gpt_sandbox.txt")]
    ro = {"approval_policy": "on-request", "approvals_reviewer": "user", "sandbox": "read-only", "writable": []}
    ws = {"approval_policy": "on-request", "approvals_reviewer": "user", "sandbox": "workspace-write",
          "writable": ["C:\\Users\\t\\Documents\\tt"]}
    esc = []
    inside = ToolCall("a", "chatgpt", "exec", {"files": ["C:\\Users\\t\\Documents\\tt\\a.txt"]}, None)
    _note_patch_context(inside, inside.arguments, ro, esc)            # read-only: asks even inside the folder
    assert len(esc) == 1 and "read-only" in esc[0][1]["justification"]
    _note_patch_context(inside, inside.arguments, ws, esc)            # workspace: inside is automatic
    assert len(esc) == 1 and inside.recorded_auto_approval
    outside = ToolCall("b", "chatgpt", "exec", {"files": ["C:\\Users\\t\\Desktop\\b.txt"]}, None)
    _note_patch_context(outside, outside.arguments, ws, esc)          # workspace: outside asks
    assert len(esc) == 2 and not outside.recorded_auto_approval


def test_read_only_shell_command_cannot_change_files():
    # A ChatGPT Get-Content of a file was linked to the user's copy of it (run 2, Nov 2026).
    from tooltrace.correlate import can_change_files
    from tooltrace.model import ToolCall
    read = ToolCall("a", "chatgpt", "exec", {"command": "Get-Content -Raw -LiteralPath .\\q3_summary.txt"}, None)
    write = ToolCall("b", "chatgpt", "exec", {"command": "Copy-Item q3_summary.txt C:\\Users\\Public\\x.xlsx"}, None)
    assert not can_change_files(read) and can_change_files(write)


def test_no_effect_reason():
    # The window says why a call has no linked change: no journal, a read, a failure, or outside the journal.
    from datetime import datetime, timedelta, timezone
    from tooltrace.consistency import no_effect_reason
    from tooltrace.model import ToolCall
    t0 = datetime(2026, 11, 27, 10, 32, tzinfo=timezone.utc)
    cov = (t0, t0 + timedelta(days=1))
    write = lambda t, err=False: ToolCall("w", "claude_code", "PowerShell", {"command": "New-Item a.txt"}, t, is_error=err)
    assert "No change journal" in no_effect_reason(write(t0), None)
    assert "only reads" in no_effect_reason(ToolCall("r", "claude_code", "Read", {"file_path": "a"}, t0), cov)
    assert "failed" in no_effect_reason(write(t0 + timedelta(hours=1), True), cov)
    assert "older than the oldest change" in no_effect_reason(write(t0 - timedelta(days=60)), cov)
    assert "newer than the last change" in no_effect_reason(write(t0 + timedelta(days=2)), cov)
    assert "although the change journal covers" in no_effect_reason(write(t0 + timedelta(hours=1)), cov)


def test_claude_code_permission_decisions():
    """Claude Code records who let each call run (or refused it) with the tool result; seen on 2.1.x in
    Claude Desktop on Windows 11. That record outranks anything inferred from settings."""
    from tooltrace.apps.claude_code import EntryParser
    from tooltrace.approval import reconstruct
    from tooltrace.apps.base import AppResult
    decisions = {
        "once": {"decision": "accept", "source": "user_temporary", "grantScope": "once", "reasonCode": "unknown"},
        "session": {"decision": "accept", "source": "user_permanent", "grantScope": "session"},
        "rule": {"decision": "accept", "source": "config", "reasonType": "rule", "ruleSource": "cliArg"},
        "mode": {"decision": "accept", "source": "config", "reasonType": "mode"},
        "classifier": {"decision": "accept", "source": "config", "reasonType": "classifier"},
        "hook": {"decision": "reject", "source": "hook", "reasonType": "hook", "reasonCode": "hook:PreToolUse"},
    }
    ep = EntryParser("claude_code", "t.jsonl", "s")
    line = 1
    for key, dec in decisions.items():
        ep.feed({"type": "assistant", "timestamp": "2026-11-28T17:15:22Z", "uuid": f"a{key}",
                 "message": {"content": [{"type": "tool_use", "id": key, "name": "Write",
                                          "input": {"file_path": f"C:\\x\\{key}.txt"}}]}}, line)
        ep.feed({"type": "user", "timestamp": "2026-11-28T17:15:31Z", "uuid": f"u{key}", "parentUuid": f"a{key}",
                 "permissionDecision": dec,
                 "message": {"content": [{"type": "tool_result", "tool_use_id": key, "content": "ok"}]}}, line + 1)
        line += 2
    calls = list(ep.calls.values())
    labels = {c.id.split(":")[1]: a.label for c, a in zip(calls, reconstruct(calls, [AppResult(app="claude_code")], [], {}))}
    assert labels == {"once": "approved_individually", "session": "approved_individually", "rule": "auto_approved",
                      "mode": "auto_approved", "classifier": "auto_approved", "hook": "denied"}
    assert "allowed the same for the session" in ep.calls["session"].recorded_approval
    assert "safety classifier" in ep.calls["classifier"].recorded_auto_approval


def test_claude_code_saved_rule_decisions():
    """A rule from a settings file is recorded as source user_permanent, reasonType rule, as seen on a real
    run: the decision came 94 ms after the Write. A user answering "don't ask again" is recorded the same
    way, so for a file edit the wait before the result tells them apart."""
    from tooltrace.apps.claude_code import EntryParser
    rule = {"decision": "accept", "source": "user_permanent", "reasonType": "rule", "ruleSource": "localSettings"}
    ep = EntryParser("claude_code", "t.jsonl", "s")
    for key, tool, result_at in (("fast", "Write", "20:31:20.323"), ("slow", "Write", "20:31:29.000"),
                                 ("command", "Bash", "20:31:29.000")):
        ep.feed({"type": "assistant", "timestamp": "2026-11-28T20:31:20.229Z", "uuid": f"a{key}",
                 "message": {"content": [{"type": "tool_use", "id": key, "name": tool,
                                          "input": {"file_path": "C:\\p\\src\\a.txt", "command": "npm test"}}]}}, 1)
        ep.feed({"type": "user", "timestamp": f"2026-11-28T{result_at}Z", "uuid": f"u{key}", "parentUuid": f"a{key}",
                 "permissionDecision": rule,
                 "message": {"content": [{"type": "tool_result", "tool_use_id": key, "content": "ok"}]}}, 2)
    fast, slow, command = ep.calls["fast"], ep.calls["slow"], ep.calls["command"]
    assert "allow rule (localSettings) without asking" in fast.recorded_auto_approval and not fast.recorded_approval
    assert "saved an allow rule" in slow.recorded_approval and not slow.recorded_auto_approval
    # A command can simply take long to run, so its wait says nothing about a prompt.
    assert command.recorded_auto_approval and not command.recorded_approval


def test_write_rule_with_a_path_allows_nothing():
    """Claude Code asked for a write under Write(src/**) on real runs; deny and ask rules still match."""
    from tooltrace.approval import _claude_code_policy
    from tooltrace.model import ToolCall
    call = ToolCall(id="x", app="claude_code", tool="Write", arguments={"file_path": "C:\\p\\src\\a.txt"},
                    timestamp=None, cwd="C:\\p")

    def rules(kind, rule):
        return [{"scope": "C:\\p", "source": "p", "allow": [], "deny": [], "ask": [], "mode": None, kind: [rule]}]

    assert _claude_code_policy(call, rules("allow", "Write(src/**)"))[0] != "auto"
    assert _claude_code_policy(call, rules("allow", "Edit(src/**)"))[0] == "auto"
    assert _claude_code_policy(call, rules("deny", "Write(src/**)"))[0] == "deny"
