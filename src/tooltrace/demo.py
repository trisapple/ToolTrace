"""Build a small synthetic case for demos and tests.

The layouts written here follow the formats ToolTrace expects. They are
synthetic: they exercise the pipeline end to end but are NOT a substitute for
artifacts collected from real application installs.
"""
from __future__ import annotations

import csv
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

T0 = datetime(2026, 10, 5, 10, 0, 0, tzinfo=timezone.utc)


def _t(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _touch(path: Path, when: datetime) -> None:
    ts = when.timestamp()
    os.utime(path, (ts, ts))


def _write(path: Path, text: str, when: datetime | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    if when:
        _touch(path, when)
    return path


CODEX_CONFIG_OLD = """approval_policy = "on-request"

[mcp_servers.filesystem]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "C:\\\\Users\\\\alex\\\\Documents"]
default_tools_approval_mode = "prompt"
"""

CODEX_CONFIG_NEW = """approval_policy = "on-request"

[mcp_servers.filesystem]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "C:\\\\Users\\\\alex\\\\Documents"]
default_tools_approval_mode = "auto"

[mcp_servers.filesystem.tools.delete_file]
approval_mode = "prompt"
"""


def build(out: str) -> dict[str, str]:
    base = Path(out)
    root = base / "evidence" / "C"
    user = root / "Users" / "alex"
    docs = user / "Documents"

    # --- ChatGPT desktop (Codex host) ---------------------------------------------------
    _write(user / ".codex" / "config.toml", CODEX_CONFIG_NEW, _t(20))
    sess = [
        {"timestamp": _iso(_t(4.9)), "type": "session_meta", "payload": {"id": "0199-demo-session", "cli_version": "0.40.0"}},
        {"timestamp": _iso(_t(4.95)), "type": "response_item",
         "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Save my meeting notes"}]}},
        {"timestamp": _iso(_t(5)), "type": "response_item",
         "payload": {"type": "function_call", "name": "filesystem__write_file", "call_id": "call_a1",
                     "arguments": json.dumps({"path": "C:\\Users\\alex\\Documents\\notes.txt",
                                              "content": "meeting notes\n"})}},
        {"timestamp": _iso(_t(5) + timedelta(seconds=1)), "type": "response_item",
         "payload": {"type": "function_call_output", "call_id": "call_a1", "output": "Successfully wrote"}},
        {"timestamp": _iso(_t(25)), "type": "event_msg",
         "payload": {"type": "mcp_tool_call_begin", "call_id": "call_b2",
                     "invocation": {"server": "filesystem", "tool": "move_file",
                                    "arguments": {"source": "C:\\Users\\alex\\Documents\\notes.txt",
                                                  "destination": "C:\\Users\\alex\\Documents\\Archive\\notes.txt"}}}},
        {"timestamp": _iso(_t(25) + timedelta(seconds=1)), "type": "event_msg",
         "payload": {"type": "mcp_tool_call_end", "call_id": "call_b2", "result": {"Ok": {"content": []}}}},
        {"timestamp": _iso(_t(26)), "type": "event_msg",
         "payload": {"type": "mcp_tool_call_begin", "call_id": "call_c3",
                     "invocation": {"server": "filesystem", "tool": "delete_file",
                                    "arguments": {"path": "C:\\Users\\alex\\Documents\\draft.docx"}}}},
        {"timestamp": _iso(_t(26) + timedelta(seconds=1)), "type": "event_msg",
         "payload": {"type": "mcp_tool_call_end", "call_id": "call_c3", "result": {"Ok": {"content": []}}}},
    ]
    _write(user / ".codex" / "sessions" / "2026" / "10" / "05" / "rollout-2026-10-05T10-04-54-0199demo.jsonl",
           "".join(json.dumps(x) + "\n" for x in sess), _t(26.5))

    # Snapshot (e.g. a mounted Volume Shadow Copy) taken at 10:00 with the older policy.
    snap_user = base / "snapshot_1000" / "C" / "Users" / "alex"
    _write(snap_user / ".codex" / "config.toml", CODEX_CONFIG_OLD, _t(-60))

    # --- Claude Desktop -----------------------------------------------------------------
    claude = user / "AppData" / "Roaming" / "Claude"
    _write(claude / "claude_desktop_config.json", json.dumps({
        "mcpServers": {"filesystem": {"command": "npx", "args": [
            "-y", "@modelcontextprotocol/server-filesystem", "C:\\Users\\alex\\Documents"]}},
        "preferences": {"localAgentModeTrustedFolders": ["C:\\Users\\alex\\Desktop\\Test"]}}, indent=2), _t(-120))
    log = []

    def line(ts, direction, msg):
        log.append(f"{_iso(ts)} [info] [filesystem] Message from {direction}: {json.dumps(msg)} {{ metadata: undefined }}")
    line(_t(39.9), "client", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    line(_t(39.9), "server", {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}})
    line(_t(40), "client", {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "write_file", "arguments": {"path": "C:\\Users\\alex\\Documents\\report.md", "content": "# Q3 report\n"}}})
    line(_t(40) + timedelta(seconds=1), "server", {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "ok"}]}})
    line(_t(41), "client", {"jsonrpc": "2.0", "id": 6, "method": "tools/list"})   # ids 3-5 missing
    _write(claude / "logs" / "mcp-server-filesystem.log", "\n".join(log) + "\n", _t(41.5))

    # --- Claude Code --------------------------------------------------------------------
    cc = user / ".claude"
    _write(cc / "settings.json", json.dumps({"permissions": {
        "allow": ["Read", "Bash(git status:*)"], "defaultMode": "default"}}, indent=2), _t(-300))
    proj = user / "Projects" / "site"
    _write(proj / ".claude" / "settings.local.json", json.dumps({"permissions": {
        "allow": ["Edit", "Write(src/**)"]}}, indent=2), _t(-250))
    cwd = "C:\\Users\\alex\\Projects\\site"
    sid = "5f0c2a1e-8d4b-4c1a-9e7f-2b6d3c9a1e44"

    def entry(uid, parent, minutes, etype, content):
        return {"parentUuid": parent, "isSidechain": False, "userType": "external", "cwd": cwd,
                "sessionId": sid, "version": "2.1.0", "type": etype, "uuid": uid,
                "timestamp": _iso(_t(minutes)), "message": {"role": etype, "content": content}}
    cc_lines = [
        entry("u1", None, 179.9, "user", [{"type": "text", "text": "Add a homepage and remove old.txt"}]),
        entry("a1", "u1", 180, "assistant", [{"type": "tool_use", "id": "toolu_w1", "name": "Write", "input": {
            "file_path": cwd + "\\src\\index.html", "content": "<h1>Hi</h1>\n"}}]),
        entry("u2", "a1", 180 + 1 / 60, "user", [{"type": "tool_result", "tool_use_id": "toolu_w1", "content": "File created"}]),
        entry("a2", "u2", 182, "assistant", [{"type": "tool_use", "id": "toolu_b2", "name": "Bash", "input": {
            "command": "del " + cwd + "\\old.txt"}}]),
        entry("u3", "a2", 182 + 1 / 60, "user", [{"type": "tool_result", "tool_use_id": "toolu_b2", "content": ""}]),
        # Entry "a3" and its result were removed from the file, but the next entry still points to it.
        entry("a4", "u4", 190, "assistant", [{"type": "text", "text": "Done."}]),
    ]
    _write(cc / "projects" / "C--Users-alex-Projects-site" / f"{sid}.jsonl",
           "".join(json.dumps(x) + "\n" for x in cc_lines), _t(190.5))
    _write(proj / "src" / "index.html", "<h1>Hi</h1>\n", _t(180))

    # --- Claude Cowork (scheduled task writing into a connected folder) ------------------------
    sessions = claude / "local-agent-mode-sessions" / "acct-1" / "org-1"
    _write(sessions / "local_abc123.json", json.dumps({
        "id": "abc123", "title": "Weekly summary", "model": "claude-sonnet-5",
        "createdAt": _iso(_t(239.9)), "userSelectedFolders": ["C:\\Users\\alex\\Documents\\Reports"],
        "scheduledTaskId": "weekly-monday-0900"}, indent=2), _t(239.9))
    cw = [
        {"type": "user", "uuid": "c1", "parentUuid": None, "timestamp": _iso(_t(239.95)),
         "message": {"role": "user", "content": [{"type": "text", "text": "Write this week's summary"}]}},
        {"type": "assistant", "uuid": "c2", "parentUuid": "c1", "timestamp": _iso(_t(240)),
         "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_cw1", "name": "Write",
                                                        "input": {"file_path": "/sessions/brave-owl/mnt/Reports/summary.md",
                                                                  "content": "# Weekly summary\n"}}]}},
        {"type": "user", "uuid": "c3", "parentUuid": "c2", "timestamp": _iso(_t(240) + timedelta(seconds=1)),
         "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_cw1", "content": "ok"}]}},
    ]
    _write(sessions / "local_abc123" / "audit.jsonl", "".join(json.dumps(x) + "\n" for x in cw), _t(241))
    _write(docs / "Reports" / "summary.md", "# Weekly summary\n", _t(240))

    # --- Claude Cowork cloud session (layout verified on a real install) ------------------------
    _write(claude / "local-agent-mode-sessions" / "acct-1" / "org-1" / "remote-session-spaces.json",
           json.dumps({"entries": [{"sessionId": "session_01DemoCloudSession", "folders": [
               "C:\\Users\\alex\\Desktop\\Test"], "memoryEnabled": False}]}, indent=2), _t(299))
    _write(user / "Desktop" / "Test" / "Claude outputs" / "plan.docx", "binary-ish demo content", _t(303))

    # --- Microsoft Store package folders (application versions) ----------------------------
    (root / "Program Files" / "WindowsApps" / "Claude_1.2.3.0_x64__pzs8sxrjxfjjc").mkdir(parents=True, exist_ok=True)

    # --- Files on disk (for content hashing) ----------------------------------------------
    _write(docs / "Archive" / "notes.txt", "meeting notes\n", _t(25))
    _write(docs / "report.md", "# Q3 report\nEdited by hand\n", _t(40) + timedelta(seconds=20))

    # --- Host evidence: MFTECmd-style $J export --------------------------------------------
    j = base / "host" / "mftecmd_J.csv"
    j.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        (_t(5) + timedelta(seconds=0.5), "notes.txt", ".\\Users\\alex\\Documents", "FileCreate|DataExtend|Close", 101),
        (_t(20), "config.toml", ".\\Users\\alex\\.codex", "DataOverwrite|DataTruncation|Close", 102),
        (_t(25) + timedelta(seconds=0.4), "notes.txt", ".\\Users\\alex\\Documents\\Archive", "RenameNewName|Close", 101),
        (_t(40) + timedelta(seconds=0.6), "report.md", ".\\Users\\alex\\Documents", "FileCreate|DataExtend|Close", 103),
        (_t(40) + timedelta(seconds=20), "report.md", ".\\Users\\alex\\Documents", "DataExtend|Close", 103),
        (_t(52), "budget.xlsx", ".\\Users\\alex\\Documents", "DataOverwrite|Close", 104),
        (_t(180) + timedelta(seconds=1), "index.html", ".\\Users\\alex\\Projects\\site\\src",
         "FileCreate|DataExtend|Close", 107),
        (_t(182) + timedelta(seconds=0.5), "old.txt", ".\\Users\\alex\\Projects\\site", "FileDelete|Close", 108),
        (_t(240) + timedelta(seconds=0.7), "summary.md", ".\\Users\\alex\\Documents\\Reports",
         "FileCreate|DataExtend|Close", 109),
        (_t(303), "plan.docx", ".\\Users\\alex\\Desktop\\Test\\Claude outputs", "FileCreate|DataExtend|Close", 110),
        (_t(90), "rollout-2026-10-04T18-12-01-0198old.jsonl", ".\\Users\\alex\\.codex\\sessions\\2026\\10\\04",
         "FileDelete|Close", 106),
    ]
    with open(j, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Name", "Extension", "EntryNumber", "SequenceNumber", "ParentEntryNumber", "ParentPath",
                    "UpdateSequenceNumber", "UpdateTimestamp", "UpdateReasons", "FileAttributes", "SourceFile"])
        for i, (ts, name, parent, reasons, entry) in enumerate(rows):
            w.writerow([name, "." + name.rsplit(".", 1)[-1], entry, 1, 5, parent, 1000 + i,
                        ts.strftime("%Y-%m-%d %H:%M:%S.%f") + "0", reasons, "Archive", "$J"])

    # --- Ground truth for `tooltrace evaluate` ------------------------------------------
    truth = base / "ground_truth.csv"
    with open(truth, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["step", "timestamp", "actor", "app", "tool", "path", "expected_approval"])
        w.writerow([1, _iso(_t(5)), "tool", "chatgpt", "write_file", "C:\\Users\\alex\\Documents\\notes.txt", "approved_individually"])
        w.writerow([2, _iso(_t(25)), "tool", "chatgpt", "move_file", "C:\\Users\\alex\\Documents\\Archive\\notes.txt", "auto_approved"])
        w.writerow([3, _iso(_t(40)), "tool", "claude_desktop", "write_file", "C:\\Users\\alex\\Documents\\report.md", "approved_individually"])
        w.writerow(["3b", _iso(_t(40) + timedelta(seconds=20)), "human", "", "", "C:\\Users\\alex\\Documents\\report.md", ""])
        w.writerow([4, _iso(_t(52)), "human", "", "", "C:\\Users\\alex\\Documents\\budget.xlsx", ""])
        w.writerow([6, _iso(_t(180)), "tool", "claude_code", "Write", "C:\\Users\\alex\\Projects\\site\\src\\index.html", "auto_approved"])
        w.writerow([7, _iso(_t(182)), "tool", "claude_code", "Bash", "C:\\Users\\alex\\Projects\\site\\old.txt", "approved_individually"])
        w.writerow([8, _iso(_t(240)), "tool", "cowork", "Write", "C:\\Users\\alex\\Documents\\Reports\\summary.md", "scheduled"])

    return {"root": str(base / "evidence"), "mftecmd_j": str(j), "truth": str(truth),
            "snapshot": f"{base / 'snapshot_1000'}@{_iso(_t(0))}"}
