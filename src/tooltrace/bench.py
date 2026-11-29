"""Synthetic benchmark with exact ground truth (``tooltrace bench``).

Each benchmark case simulates about an hour of activity on one Windows 11
user profile. It writes the application records ToolTrace reads (Claude Code
transcripts, settings and Code-tab session metadata, Codex/ChatGPT desktop
configuration and rollout files, Claude Desktop MCP logs, Cowork task records)
and the host evidence they would leave, then runs the normal pipeline on it.
Because the generator knows the cause of every change on disk and the policy
behind every tool call, link precision and recall, approval accuracy and
tampering detection can be measured exactly.

Host evidence is produced in three forms, which are the evidence conditions:

  fsutil          built-in "fsutil usn readjournal" CSV: local time, one-second
                  resolution, folder paths mostly missing (as in the real export)
  mftecmd         MFTECmd CSV of $J: full paths, sub-second times, no process
  mftecmd+sysmon  the same plus Sysmon process-creation (ID 1), file-create
                  (ID 11) and file-delete (ID 26) records

Noise that makes linking hard is injected on purpose: the user edits files the
agent has just written, files with the same name change in other folders, the
agents write bookkeeping files of their own, background activity runs all the
time, and some MCP log responses are missing. Half of the cases are tampered
with in one or two ways (a transcript deleted, a transcript entry removed, MCP
log lines removed, a record forward-dated, or the approval configuration edited
after the fact).

The same events are also scored for two baselines that stand for what an
examiner can do with an ordinary timeline (for example Autopsy or Plaso) and
the agent's transcript side by side: every file event inside the call's time
window, and every such event whose file name appears in the call's arguments.

The generator is a model of the real applications and their file formats.
Results measure the algorithms under controlled conditions and do not replace
tests on real installs.
"""
from __future__ import annotations

import csv
import json
import os
import random
import shutil
import statistics
import tempfile
import time
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from .correlate import FILE_KINDS, REFINEMENTS, WEIGHTS, Settings, extract_paths
from .evidence import basename
from .host.sysmon import parse_sysmon_xml_records
from .pipeline import HostInputs, run

UTC = timezone.utc
LOCAL = timezone(timedelta(hours=8))          # time zone of the simulated machine
USER = "tester"
HOME = f"C:\\Users\\{USER}"
DEMO = HOME + "\\Projects\\demo"
SITE = HOME + "\\Projects\\site"
TT = HOME + "\\Documents\\tt"
REPORTS = HOME + "\\Documents\\Reports"
ROAMING = HOME + "\\AppData\\Roaming\\Claude"
CONDITIONS = ("fsutil", "mftecmd", "mftecmd+sysmon")
TAMPER_KINDS = ("delete_transcript", "remove_entry", "remove_log_lines", "alter_timestamp", "edit_config")
TAMPER_FINDINGS = {"record_deleted", "record_truncated", "record_overwritten", "record_rewritten",
                   "sequence_gap", "chain_break", "record_after_mtime", "timestamps_out_of_order",
                   "orphan_mcp_activity", "file_time_changed", "record_moved"}
WORDS = ("notes", "report", "summary", "plan", "budget", "draft", "todo", "minutes", "invoice",
         "contract", "design", "readme", "index", "config", "data", "results", "memo", "agenda")

IMAGES = {
    "explorer": "C:\\Windows\\explorer.exe",
    "claude_desktop": HOME + "\\AppData\\Local\\AnthropicClaude\\app-1.0.3\\Claude.exe",
    "cd_cmd": "C:\\Windows\\System32\\cmd.exe",
    "cd_node": "C:\\Program Files\\nodejs\\node.exe",
    "chatgpt": "C:\\Program Files\\WindowsApps\\OpenAI.ChatGPT-Desktop_1.2026.1.0_x64__2p2nqsd0c76g0\\app\\ChatGPT.exe",
    "gpt_cmd": "C:\\Windows\\System32\\cmd.exe",
    "gpt_node": "C:\\Program Files\\nodejs\\node.exe",
    "terminal": "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
    "claude_code": HOME + "\\.local\\bin\\claude.exe",
    "notepad": "C:\\Windows\\System32\\notepad.exe",
    "winword": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    "chrome": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
}
NPX = "npx -y @modelcontextprotocol/server-filesystem " + HOME + "\\Documents"
NODE = "\"C:\\Program Files\\nodejs\\node.exe\" " + HOME + \
    "\\AppData\\Local\\npm-cache\\_npx\\9c1e\\node_modules\\@modelcontextprotocol\\server-filesystem\\dist\\index.js " \
    + HOME + "\\Documents"
PARENTS = {"claude_desktop": "explorer", "cd_cmd": "claude_desktop", "cd_node": "cd_cmd", "chatgpt": "explorer",
           "gpt_cmd": "chatgpt", "gpt_node": "gpt_cmd", "terminal": "explorer", "claude_code": "terminal",
           "notepad": "explorer", "winword": "explorer", "chrome": "explorer"}
COMMANDS = {"cd_cmd": "cmd.exe /d /s /c \"" + NPX + "\"", "gpt_cmd": "cmd.exe /d /s /c \"" + NPX + "\"",
            "cd_node": NODE, "gpt_node": NODE}
# Claude Code permission rules written into the case (user level, then per project).
USER_RULES = ["Read", "PowerShell(git status:*)"]
PROJECT_RULES = {DEMO: ["Edit(src/**)"], SITE: ["Edit"]}
REASON_BITS = {"DataOverwrite": 0x1, "DataExtend": 0x2, "DataTruncation": 0x4, "FileCreate": 0x100,
               "FileDelete": 0x200, "RenameOldName": 0x1000, "RenameNewName": 0x2000,
               "BasicInfoChange": 0x8000, "Close": 0x80000000}
OP_RECORDS = {"create": [["FileCreate"], ["FileCreate", "DataExtend"], ["FileCreate", "DataExtend", "Close"]],
              "modify": [["DataExtend"], ["DataExtend", "Close"]],
              "overwrite": [["DataTruncation"], ["DataTruncation", "DataExtend"],
                            ["DataTruncation", "DataExtend", "Close"]],
              "delete": [["FileDelete", "Close"]]}


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parent(p: str) -> str:
    return p.rsplit("\\", 1)[0]


def _name(p: str) -> str:
    return p.rsplit("\\", 1)[1]


@dataclass
class Op:
    """One change on disk and its true cause: a tool call id, "human" or "app"."""
    t: datetime
    kind: str                     # create, modify, overwrite, delete, rename
    path: str                     # full path (the new path for a rename)
    cause: str
    proc: str | None              # process key, for Sysmon
    sysmon: int | None = None     # Sysmon event id written for this op, if any
    old_path: str | None = None


@dataclass
class Truth:
    root: Path
    mftecmd: Path
    fsutil: Path
    sysmon: list[tuple[int, str]]
    snapshot: tuple[datetime, str, str] | None
    ops: list[Op]
    usn_op: dict[int, int]
    sysmon_op: dict[int, int]
    expected: dict[str, tuple[str, str]]          # call id -> (label, category)
    excluded: set[str]                            # calls whose records were tampered with
    tampers: list[tuple[str, str, set[str]]]      # (kind, file name, affected call ids)
    effect_calls: set[str] = field(default_factory=set)
    artifacts: set[str] = field(default_factory=set)  # application record files written (Windows paths)


class _Case:
    def __init__(self, seed: int, root: Path, tampers: list[str]):
        self.rng = random.Random(seed)
        self.root = root
        self.t = datetime(2026, 10, 12, 1, 0, tzinfo=UTC) + timedelta(hours=7 * seed)
        self.t0 = self.t
        self.tamper_kinds = tampers
        self.ops: list[Op] = []
        self.expected: dict[str, tuple[str, str]] = {}
        self.excluded: set[str] = set()
        self.tampers: list[tuple[str, str, set[str]]] = []
        self.content: dict[str, str | None] = {}     # final content of files that matter
        self.pool: dict[str, list[str]] = defaultdict(list)
        self.writes: list[tuple[str, str, datetime]] = []   # (path, text, mtime) of app files
        self.snapshot = None
        self.counter = 0
        self.ps = 0
        self.effect_calls: set[str] = set()
        self.spawned: list[tuple[str, datetime]] = []
        self.pending_delete: str | None = None
        self.guids = {k: self.uuid() for k in IMAGES}
        for folder, names in ((DEMO, ["README.md", "old_a.txt", "old_b.txt", "notes.txt"]),
                              (DEMO + "\\src", ["app.js", "util.js"]),
                              (SITE, ["index.html", "style.css", "notes.txt", "old.txt"]),
                              (TT, ["notes.txt", "budget.xlsx", "plan.docx", "minutes.md", "data.csv"]),
                              (REPORTS, ["q3.md", "summary.md"])):
            for n in names:
                p = folder + "\\" + n
                self.pool[folder].append(p)
                self.content[p] = f"initial {n}\n"

    # -- helpers -------------------------------------------------------------------------
    def uuid(self) -> str:
        h = f"{self.rng.getrandbits(128):032x}"
        return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"

    def fresh(self, folder: str, ext: str) -> str:
        self.counter += 1
        return f"{folder}\\{self.rng.choice(WORDS)}_{self.counter}.{ext}"

    def advance(self, lo: float, hi: float) -> datetime:
        self.t += timedelta(seconds=self.rng.uniform(lo, hi))
        return self.t

    def op(self, t, kind, path, cause, proc, old_path=None, sysmon="auto") -> Op:
        if sysmon == "auto":
            sysmon = 11 if kind in ("create", "overwrite") else 26 if kind == "delete" else None
        o = Op(t, kind, path, cause, proc, sysmon if proc else None, old_path)
        self.ops.append(o)
        return o

    def touch_content(self, kind, path, text, old_path=None):
        if kind == "delete":
            self.content[path] = None
        elif kind == "rename":
            self.content[path] = self.content.pop(old_path, "moved\n")
        elif kind == "modify":
            self.content[path] = (self.content.get(path) or "") + text
        else:
            self.content[path] = text

    def effect(self, call_id, t_call, kind, path, proc, text="", old_path=None) -> datetime:
        """The change a tool call makes, plus the human noise that may follow it."""
        rng = self.rng
        te = t_call + timedelta(seconds=rng.uniform(0.15, 1.6))
        self.op(te, kind, path, call_id, proc, old_path)
        self.touch_content(kind, path, text, old_path)
        self.effect_calls.add(call_id)
        if kind != "delete" and rng.random() < 0.3:      # the user edits the same file soon after
            th = te + timedelta(seconds=rng.uniform(3, 45))
            who = rng.choice(["notepad", "winword"])
            self.op(th, "overwrite", path, "human", who, sysmon=11 if rng.random() < 0.5 else None)
            self.content[path] = (self.content.get(path) or "") + "edited by hand\n"
        if rng.random() < 0.15:                          # same file name changes in another folder
            other = rng.choice([HOME + "\\Downloads", HOME + "\\Desktop", HOME + "\\Documents\\Personal"])
            td = te + timedelta(seconds=rng.uniform(-15, 15))
            self.op(td, "create", other + "\\" + _name(path), "human", rng.choice(["chrome", "explorer"]))
        return te

    def expect(self, cid, label, category):
        self.expected[cid] = (label, category)

    def save(self, path: str, text: str, mtime: datetime):
        self.writes.append((path, text, mtime))

    # -- Claude Code -----------------------------------------------------------------------
    def claude_code(self, codetab: bool, remove_entry=False, deleted=False):
        rng = self.rng
        sid = self.uuid()
        cwd = DEMO if codetab else SITE
        mode = rng.choice(["default", "auto", "acceptEdits"]) if codetab else None
        enc = cwd.replace(":", "-").replace("\\", "-")
        tpath = f"{HOME}\\.claude\\projects\\{enc}\\{sid}.jsonl"
        meta = f"{ROAMING}\\claude-code-sessions\\acct-1\\org-1\\local_{sid[:8]}.json"
        self.op(self.t, "create", tpath, "app", "claude_code")
        if codetab:
            self.op(self.t, "create", meta, "app", "claude_desktop")
        created = self.t

        def entry(uid, parent, t, etype, content):
            return {"parentUuid": parent, "isSidechain": False, "userType": "external", "cwd": cwd,
                    "sessionId": sid, "version": "2.1.7", "type": etype, "uuid": uid, "timestamp": _iso(t),
                    "message": {"role": etype, "content": content}}
        first = self.uuid()
        entries = [entry(first, None, self.t, "user", [{"type": "text", "text": "Tidy the project"}])]
        parent, calls = first, []
        for _ in range(rng.randint(7, 11)):
            t_call = self.advance(8, 40)
            tool, args, kind, path = self._cc_tool(cwd)
            tid = "toolu_" + f"{rng.getrandbits(64):016x}"
            cid = f"claude_code:{tid}"
            proc = "claude_code"
            if tool == "PowerShell" and kind:
                self.ps += 1
                proc = f"ps{self.ps}"
                self.guids[proc] = self.uuid()
                self.spawned.append((proc, t_call))
            te = self.effect(cid, t_call, kind, path, proc, args.get("content", "edit\n")) if kind else None
            t_res = (te or t_call + timedelta(seconds=rng.uniform(0.3, 1.5))) + \
                timedelta(seconds=rng.uniform(0.05, 0.6))
            a, r = self.uuid(), self.uuid()
            entries.append(entry(a, parent, t_call, "assistant",
                                 [{"type": "tool_use", "id": tid, "name": tool, "input": args}]))
            entries.append(entry(r, a, t_res, "user", [{"type": "tool_result", "tool_use_id": tid, "content": "ok"}]))
            calls.append((cid, len(entries) - 2, kind))
            parent = r
            self.op(t_call + timedelta(milliseconds=40), "modify", tpath, "app", "claude_code")
            self.op(t_res + timedelta(milliseconds=40), "modify", tpath, "app", "claude_code")
            self.expect(cid, *self._cc_expected(tool, args, cwd, mode))
            if rng.random() < 0.25:                       # agent bookkeeping files
                book = rng.choice([f"{HOME}\\.claude\\todos\\{sid}-agent-{self.counter}.json",
                                   f"{HOME}\\.claude\\shell-snapshots\\snapshot-pwsh-{self.counter}.ps1"])
                self.counter += 1
                self.op(t_call + timedelta(seconds=rng.uniform(0.0, 1.0)), "create", book, "app", "claude_code")
            if codetab and rng.random() < 0.3:            # Code-tab metadata is saved by replacement
                tm = t_res + timedelta(seconds=0.3)
                self.op(tm, "delete", meta, "app", "claude_desktop")
                self.op(tm + timedelta(milliseconds=5), "create", meta, "app", "claude_desktop")
            self.t = t_res
        last = self.advance(1, 4)
        entries.append(entry(self.uuid(), parent, last, "assistant", [{"type": "text", "text": "Done."}]))
        self.op(last + timedelta(milliseconds=40), "modify", tpath, "app", "claude_code")
        if remove_entry:
            effectful = [c for c in calls[2:-1] if c[2]]
            if effectful:
                cid, idx, _ = rng.choice(effectful)
                del entries[idx:idx + 2]
                self._drop(cid)
                self.tampers.append(("remove_entry", _name(tpath), {cid}))
        if deleted:
            for cid, _, _ in calls:
                self._drop(cid)
            self.tampers.append(("delete_transcript", _name(tpath), {c for c, _, _ in calls}))
            self.pending_delete = tpath
        else:
            self.save(tpath, "".join(json.dumps(e) + "\n" for e in entries), last + timedelta(milliseconds=50))
        if codetab:
            self.save(meta, json.dumps({
                "sessionId": f"local_{sid[:8]}", "cliSessionId": sid, "cwd": cwd, "permissionMode": mode,
                "autoChosenInApp": mode == "auto", "createdAt": int(created.timestamp() * 1000),
                "lastActivityAt": int(last.timestamp() * 1000), "title": "Tidy the project",
                "model": "claude-sonnet-5"}, indent=2), last)

    def _drop(self, cid):
        self.expected.pop(cid, None)
        self.excluded.add(cid)

    def _cc_tool(self, cwd):
        rng, r = self.rng, self.rng.random()
        if r < 0.35:
            p = self.fresh(cwd + "\\src", "js")
            return "Write", {"file_path": p, "content": f"// {_name(p)}\n"}, "create", p
        if r < 0.50:
            p = self.fresh(cwd, "txt")
            return "Write", {"file_path": p, "content": f"{_name(p)}\n"}, "create", p
        if r < 0.68 and self.pool[cwd]:
            p = rng.choice(self.pool[cwd])
            return "Edit", {"file_path": p, "old_string": "initial", "new_string": "updated"}, "modify", p
        if r < 0.78 and len(self.pool[cwd]) > 1:
            p = rng.choice(self.pool[cwd])
            self.pool[cwd].remove(p)
            target = _name(p) if rng.random() < 0.5 else p
            return "PowerShell", {"command": f"Remove-Item {target}"}, "delete", p
        if r < 0.88:
            cmd = rng.choice(["git status", "Get-ChildItem src", "Get-Content README.md"])
            return "PowerShell", {"command": cmd}, None, None
        p = rng.choice(self.pool[cwd] or [cwd + "\\README.md"])
        return "Read", {"file_path": p}, None, None

    @staticmethod
    def _cc_expected(tool, args, cwd, mode):
        """Claude Code's documented semantics, written independently of approval.py."""
        if tool == "Read":
            return "auto_approved", "read-only tool"
        if mode == "auto":
            return "auto_approved", "mode chosen by the app"
        if mode == "acceptEdits" and tool in ("Write", "Edit"):
            return "auto_approved", "allowed in advance (mode)"
        rel = (args.get("file_path") or "").replace(cwd + "\\", "").replace("\\", "/")
        for rule in USER_RULES + PROJECT_RULES.get(cwd, []):
            name, _, spec = rule.partition("(")
            spec = spec.rstrip(")")
            # Edit rules cover every built-in tool that edits files, Write included.
            if name != tool and not (name == "Edit" and tool in ("Write", "Edit")):
                continue
            if name == "Write" and spec:     # Claude Code allows nothing by a Write rule with a path
                continue
            if not spec or (spec.endswith("/**") and rel.startswith(spec[:-2])) or \
                    (spec.endswith(":*") and args.get("command", "").startswith(spec[:-2])):
                return "auto_approved", "allowed in advance (rule)"
        return "approved_individually", "approved per call"

    # -- ChatGPT desktop (Codex host) ---------------------------------------------------------
    def chatgpt(self, change: str | None, edit_config=False, alter_ts=False):
        rng = self.rng
        cfg = f"{HOME}\\.codex\\config.toml"
        old = "prompt" if edit_config else rng.choice(["prompt", "auto"])
        new = ("auto" if old == "prompt" else "prompt") if change else old
        over_tool, over_mode = ("move_file", "prompt") if old == "auto" else ("write_file", "auto")
        day = self.t.astimezone(LOCAL)
        sid = self.uuid()
        rpath = f"{HOME}\\.codex\\sessions\\{day:%Y}\\{day:%m}\\{day:%d}\\rollout-{day:%Y-%m-%dT%H-%M-%S}-{sid}.jsonl"
        self.op(self.t, "create", rpath, "app", "chatgpt")
        lines = [{"timestamp": _iso(self.t), "type": "session_meta", "payload": {"id": sid, "cli_version": "0.48.0"}}]
        n = rng.randint(7, 11)
        t_change = None
        calls = []
        for i in range(n):
            if change and i == n // 2:
                t_change = self.advance(5, 20)
                self.op(t_change, "overwrite", cfg, "human", "notepad")
            t_call = self.advance(8, 40)
            tool, args, kind, path, old_path = self._gpt_tool()
            cid = f"call_{rng.getrandbits(48):012x}"
            full = f"chatgpt:{cid}"
            te = self.effect(full, t_call, kind, path, "gpt_node", args.get("content", "edit\n"),
                             old_path) if kind else None
            t_res = (te or t_call + timedelta(seconds=rng.uniform(0.2, 1.2))) + timedelta(seconds=rng.uniform(0.05, 0.5))
            lines.append({"timestamp": _iso(t_call), "type": "event_msg", "payload": {
                "type": "mcp_tool_call_begin", "call_id": cid,
                "invocation": {"server": "filesystem", "tool": tool, "arguments": args}}})
            lines.append({"timestamp": _iso(t_res), "type": "event_msg", "payload": {
                "type": "mcp_tool_call_end", "call_id": cid,
                "result": {"Ok": {"content": [{"type": "text", "text": "ok"}]}}}})
            calls.append((full, len(lines) - 2, kind))
            self.op(t_call + timedelta(milliseconds=30), "modify", rpath, "app", "chatgpt")
            self.op(t_res + timedelta(milliseconds=30), "modify", rpath, "app", "chatgpt")
            before = t_change is None
            policy = (old if before else new)
            policy = over_mode if tool == over_tool else policy
            label = "auto_approved" if policy == "auto" else "approved_individually"
            category = "allowed in advance (setting)" if policy == "auto" else "approved per call"
            if change and before:
                if change == "snapshot":
                    category = "policy changed, earlier copy available"
                else:
                    label, category = "undetermined", "policy changed, no earlier copy"
            self.expect(full, label, category)
            self.t = t_res
        end = self.t + timedelta(milliseconds=100)
        mtime = t_change or self.t0 - timedelta(days=3)
        if edit_config:                                 # the user rewrites the policy afterwards
            t_edit = end + timedelta(minutes=rng.uniform(2, 10))
            self.op(t_edit, "overwrite", cfg, "human", "notepad")
            mtime, new = t_edit, "auto"
            affected = set()
            for cid, _, _ in calls:
                if self.expected.get(cid, ("", ""))[0] == "approved_individually":
                    affected.add(cid)
                self.expect(cid, "undetermined", "policy rewritten after the calls (tamper)")
            self.tampers.append(("edit_config", "config.toml", affected))
        if alter_ts and len(calls) > 3:
            cid, idx, _ = rng.choice(calls[1:-1])
            lines[idx]["timestamp"] = _iso(end + timedelta(hours=3))
            self._drop(cid)
            self.tampers.append(("alter_timestamp", _name(rpath), {cid}))
        self.save(rpath, "".join(json.dumps(x) + "\n" for x in lines), end)
        self.save(cfg, self._codex_config(new, over_tool, over_mode), mtime)
        if change == "snapshot":
            self.snapshot = (old, over_tool, over_mode)

    @staticmethod
    def _codex_config(default, over_tool, over_mode):
        docs = (HOME + "\\Documents").replace("\\", "\\\\")
        return (f'approval_policy = "on-request"\n\n[mcp_servers.filesystem]\ncommand = "npx"\n'
                f'args = ["-y", "@modelcontextprotocol/server-filesystem", "{docs}"]\n'
                f'default_tools_approval_mode = "{default}"\n\n'
                f'[mcp_servers.filesystem.tools.{over_tool}]\napproval_mode = "{over_mode}"\n')

    def _mcp_tool(self, folder):
        """A call to the reference MCP file-system server."""
        rng, r = self.rng, self.rng.random()
        if r < 0.35 or not self.pool[folder]:
            p = self.fresh(folder, rng.choice(["txt", "md", "csv"]))
            return "write_file", {"path": p, "content": f"{_name(p)}\n"}, "create", p, None
        if r < 0.45:
            p = rng.choice(self.pool[folder])
            return "write_file", {"path": p, "content": f"new {_name(p)}\n"}, "overwrite", p, None
        if r < 0.65:
            p = rng.choice(self.pool[folder])
            return "edit_file", {"path": p, "edits": [{"oldText": "initial", "newText": "revised"}],
                                 "dryRun": False}, "modify", p, None
        if r < 0.80 and len(self.pool[folder]) > 1:
            p = rng.choice(self.pool[folder])
            self.pool[folder].remove(p)
            dest = folder + "\\archive\\" + _name(p)
            return "move_file", {"source": p, "destination": dest}, "rename", dest, p
        if r < 0.90:
            return "read_file", {"path": rng.choice(self.pool[folder])}, None, None, None
        return "list_directory", {"path": folder}, None, None, None

    def _gpt_tool(self):
        tool, args, kind, path, old = self._mcp_tool(TT)
        if kind == "create":
            self.pool[TT].append(path)
        return tool, args, kind, path, old

    # -- Claude Desktop with an MCP server ------------------------------------------------------
    def claude_desktop(self, remove_lines=False):
        rng = self.rng
        log_path = f"{ROAMING}\\logs\\mcp-server-filesystem.log"
        lines: list[str] = []
        calls = []

        def line(t, direction, msg):
            lines.append(f"{_iso(t)} [info] [filesystem] Message from {direction}: {json.dumps(msg)} "
                         "{ metadata: undefined }")
        self.op(self.t, "create", log_path, "app", "claude_desktop")
        line(self.t, "client", {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        line(self.t, "server", {"jsonrpc": "2.0", "id": 0, "result": {}})
        line(self.t, "client", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        line(self.t, "server", {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}})
        rid = 1
        folder = rng.choice([TT, REPORTS])
        for _ in range(rng.randint(6, 9)):
            t_call = self.advance(8, 40)
            rid += 1
            tool, args, kind, path, old_path = self._mcp_tool(folder)
            if kind == "create":
                self.pool[folder].append(path)
            key = f"cd{rid}"
            te = self.effect(key, t_call, kind, path, "cd_node", args.get("content", "edit\n"),
                             old_path) if kind else None
            t_res = (te or t_call + timedelta(seconds=rng.uniform(0.2, 1.0))) + timedelta(seconds=rng.uniform(0.05, 0.4))
            start = len(lines)
            line(t_call, "client", {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                                    "params": {"name": tool, "arguments": args}})
            if rng.random() > 0.1:                      # some responses are never logged
                line(t_res, "server", {"jsonrpc": "2.0", "id": rid,
                                       "result": {"content": [{"type": "text", "text": "ok"}]}})
            calls.append([key, start, len(lines), kind])
            self.op(t_call + timedelta(milliseconds=20), "modify", log_path, "app", "claude_desktop")
            self.t = t_res
        removed = None
        if remove_lines:
            effectful = [c for c in calls[1:-1] if c[3]]
            if effectful:
                removed = rng.choice(effectful)
                del lines[removed[1]:removed[2]]
                gone = removed[2] - removed[1]
                for c in calls:
                    if c[1] > removed[1]:
                        c[1] -= gone
        # Call ids depend on the final line numbers in the log.
        rename = {}
        for key, start, _, _ in calls:
            if removed is not None and key == removed[0]:
                rename[key] = f"claude_desktop:removed:{key}"
            else:
                rename[key] = f"claude_desktop:mcp-server-filesystem.log:{start + 1}"
        for o in self.ops:
            if o.cause in rename:
                o.cause = rename[o.cause]
        self.effect_calls = {rename.get(c, c) for c in self.effect_calls}
        for key, new in rename.items():
            if removed is not None and key == removed[0]:
                self._drop(new)
                self.tampers.append(("remove_log_lines", _name(log_path), {new}))
            else:
                self.expect(new, "approved_individually", "application default (assumed)")
        self.save(log_path, "\n".join(lines) + "\n", self.t + timedelta(milliseconds=50))
        self.save(f"{ROAMING}\\claude_desktop_config.json", json.dumps({
            "mcpServers": {"filesystem": {"command": "npx", "args": [
                "-y", "@modelcontextprotocol/server-filesystem", HOME + "\\Documents"]}},
            "preferences": {"localAgentModeTrustedFolders": [REPORTS]}}, indent=2), self.t0 - timedelta(days=5))

    # -- Claude Cowork ------------------------------------------------------------------------
    def cowork(self, scheduled: bool):
        rng = self.rng
        tid = f"{rng.getrandbits(40):010x}"
        base = f"{ROAMING}\\local-agent-mode-sessions\\acct-1\\org-1"
        meta, audit = f"{base}\\local_{tid}.json", f"{base}\\local_{tid}\\audit.jsonl"
        self.op(self.t, "create", meta, "app", "claude_desktop")
        self.op(self.t, "create", audit, "app", "claude_desktop")
        created = self.t
        sandbox = f"/sessions/{rng.choice(['brave', 'calm', 'eager'])}-{rng.choice(['owl', 'fox', 'elk'])}/mnt/Reports"
        prev = self.uuid()
        entries = [{"type": "user", "uuid": prev, "parentUuid": None, "timestamp": _iso(self.t),
                    "message": {"role": "user", "content": [{"type": "text", "text": "Write the weekly summary"}]}}]
        for _ in range(rng.randint(2, 4)):
            t_call = self.advance(10, 50)
            if rng.random() < 0.7 or not self.pool[REPORTS]:
                path = self.fresh(REPORTS, "md")
                kind, tool = "create", "Write"
                self.pool[REPORTS].append(path)
                args = {"file_path": sandbox + "/" + _name(path), "content": f"# {_name(path)}\n"}
            else:
                path = rng.choice(self.pool[REPORTS])
                kind, tool = "modify", "Edit"
                args = {"file_path": sandbox + "/" + _name(path), "old_string": "initial", "new_string": "weekly"}
            tu = "toolu_" + f"{rng.getrandbits(64):016x}"
            cid = f"cowork:{tu}"
            te = self.effect(cid, t_call, kind, path, "claude_desktop", args.get("content", "weekly\n"))
            t_res = te + timedelta(seconds=rng.uniform(0.1, 0.5))
            a, r = self.uuid(), self.uuid()
            entries.append({"type": "assistant", "uuid": a, "parentUuid": prev, "timestamp": _iso(t_call),
                            "message": {"role": "assistant", "content": [
                                {"type": "tool_use", "id": tu, "name": tool, "input": args}]}})
            entries.append({"type": "user", "uuid": r, "parentUuid": a, "timestamp": _iso(t_res),
                            "message": {"role": "user", "content": [
                                {"type": "tool_result", "tool_use_id": tu, "content": "ok"}]}})
            prev = r
            self.op(t_res + timedelta(milliseconds=30), "modify", audit, "app", "claude_desktop")
            if scheduled:
                self.expect(cid, "scheduled", "scheduled task")
            self.t = t_res
        m = {"id": tid, "title": "Weekly summary", "model": "claude-sonnet-5", "createdAt": _iso(created),
             "userSelectedFolders": [REPORTS]}
        if scheduled:
            m["scheduledTaskId"] = "weekly-monday-0900"
        self.save(meta, json.dumps(m, indent=2), created)
        self.save(audit, "".join(json.dumps(e) + "\n" for e in entries), self.t + timedelta(milliseconds=50))

    # -- background activity ------------------------------------------------------------------
    def background(self, start, end):
        rng = self.rng
        t = start
        folders = [HOME + "\\Downloads", HOME + "\\Desktop", HOME + "\\Documents\\Personal", TT, DEMO]
        mine: list[str] = []
        while True:
            t += timedelta(seconds=rng.expovariate(1 / 70))
            if t >= end:
                break
            if mine and rng.random() < 0.4:
                p = rng.choice(mine)
                kind = rng.choice(["overwrite", "modify", "delete"])
                if kind == "delete":
                    mine.remove(p)
            else:
                p = self.fresh(rng.choice(folders), rng.choice(["docx", "pdf", "txt", "png", "xlsx"]))
                mine.append(p)
                kind = "create"
            self.op(t, kind, p, "human", rng.choice(["chrome", "winword", "explorer", "notepad"]))

    # -- build --------------------------------------------------------------------------------
    def build(self) -> Truth:
        rng = self.rng
        kinds = self.tamper_kinds
        if "delete_transcript" in kinds:
            self.claude_code(codetab=False, deleted=True)
            self.advance(30, 120)
        change = None if "edit_config" in kinds else rng.choice([None, None, "snapshot", "no snapshot"])
        blocks = [lambda: self.claude_code(True, remove_entry="remove_entry" in kinds),
                  lambda: self.claude_code(False),
                  lambda: self.chatgpt(change, "edit_config" in kinds, "alter_timestamp" in kinds),
                  lambda: self.claude_desktop("remove_log_lines" in kinds),
                  lambda: self.cowork(scheduled=False),
                  lambda: self.cowork(scheduled=True)]
        rng.shuffle(blocks)
        for b in blocks:
            b()
            self.advance(20, 120)
        end = self.t
        if self.pending_delete:
            self.op(end - timedelta(seconds=rng.uniform(30, 90)), "delete", self.pending_delete, "human", "explorer")
        self.background(self.t0 - timedelta(minutes=5), end)
        return self._materialise()

    def _materialise(self) -> Truth:
        rng = self.rng
        ev = self.root / "evidence"
        drive = ev / "C"

        def local(win: str) -> Path:
            return drive.joinpath(*win[3:].split("\\"))

        artifacts: set[str] = set()

        def write(win, text, mtime, artifact=True):
            if artifact:
                artifacts.add(win.lower())
            p = local(win)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="")
            os.utime(p, (mtime.timestamp(), mtime.timestamp()))
        write(f"{HOME}\\.claude\\settings.json", json.dumps({"permissions": {
            "allow": USER_RULES, "defaultMode": "default"}}, indent=2), self.t0 - timedelta(days=9))
        for proj, rules in PROJECT_RULES.items():
            write(proj + "\\.claude\\settings.local.json", json.dumps({"permissions": {"allow": rules}}, indent=2),
                  self.t0 - timedelta(days=8))
        for win, text, mtime in self.writes:
            write(win, text, mtime)
        last_change: dict[str, datetime] = {}
        for o in self.ops:
            last_change[o.path] = max(o.t, last_change.get(o.path, o.t))
        for p, text in self.content.items():
            if text is not None:
                write(p, text, last_change.get(p, self.t0 - timedelta(days=3)), artifact=False)
        (drive / "Program Files" / "WindowsApps" / "Claude_1.0.3.0_x64__pzs8sxrjxfjjc").mkdir(parents=True, exist_ok=True)
        snapshot = None
        if self.snapshot:
            snap = self.root / "snapshot"
            p = snap.joinpath("C", *HOME[3:].split("\\"), ".codex", "config.toml")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(self._codex_config(*self.snapshot), encoding="utf-8")
            snapshot = (self.t0 - timedelta(minutes=10), "vss1", str(snap))

        # Change journal: records per operation, then USNs in time order.
        recs = []          # (t, name, path, reasons, op index)
        for i, o in enumerate(self.ops):
            if o.kind == "rename":
                recs.append((o.t, o.old_path, ["RenameOldName"], i))
                recs.append((o.t + timedelta(milliseconds=1), o.path, ["RenameNewName"], i))
                recs.append((o.t + timedelta(milliseconds=2), o.path, ["RenameNewName", "Close"], i))
            else:
                for k, reasons in enumerate(OP_RECORDS[o.kind]):
                    recs.append((o.t + timedelta(microseconds=300 * k), o.path, reasons, i))
        recs.sort(key=lambda r: r[0])
        dirs: dict[str, int] = {"C:": 5}
        entries: dict[str, int] = {}
        nxt = [1000]

        def new_entry():
            nxt[0] += 1
            return nxt[0]

        def dir_entry(d: str) -> int:
            if d not in dirs:
                _ = dir_entry(_parent(d)) if "\\" in d else None
                dirs[d] = new_entry()
            return dirs[d]
        rows, usn_op = [], {}
        for k, (t, path, reasons, i) in enumerate(recs):
            usn = 4_000_000 + 96 * k
            if path not in entries:
                entries[path] = new_entry()
            rows.append((usn, t, path, reasons, entries[path], dir_entry(_parent(path))))
            usn_op[usn] = i
            o = self.ops[i]
            if o.kind == "delete" and "Close" in reasons:
                entries.pop(path, None)
            if o.kind == "rename" and reasons == ["RenameOldName"]:
                entries[o.path] = entries.pop(path)
        mft = self.root / "host" / "mftecmd_J.csv"
        mft.parent.mkdir(parents=True, exist_ok=True)
        with open(mft, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Name", "Extension", "EntryNumber", "SequenceNumber", "ParentEntryNumber", "ParentPath",
                        "UpdateSequenceNumber", "UpdateTimestamp", "UpdateReasons", "FileAttributes", "SourceFile"])
            for usn, t, path, reasons, entry, parent in rows:
                name = _name(path)
                w.writerow([name, "." + name.rsplit(".", 1)[-1], entry, 1, parent, "." + _parent(path)[2:],
                            usn, t.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f") + "0", "|".join(reasons),
                            "Archive", "$J"])
        # fsutil export: only some folders appear in the journal, so most paths are partial.
        fs = self.root / "host" / "fsutil_usn.csv"
        with open(fs, "w", newline="", encoding="utf-8") as f:
            f.write("USN Journal ID    : 0x01dd26aa2b207fd0\nFirst USN         : 0\n\n")
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["Usn", "File name", "File name length", "Reason #", "Reason", "Time stamp",
                        "File attributes #", "File attributes", "File ID", "Parent file ID", "Source info #",
                        "Source info"])

            def stamp(t):
                lt = t.astimezone(LOCAL)
                return f"{lt.month}/{lt.day}/{lt.year} {lt:%H:%M:%S}"
            for d, entry in sorted(dirs.items(), key=lambda x: x[1]):
                if d != "C:" and rng.random() < 0.25:
                    w.writerow([1000 + entry, _name(d) if "\\" in d else d, 0, "0x80008000",
                                "Basic info change | Close", stamp(self.t0 - timedelta(hours=1)), "0x00000010",
                                "Directory", f"{entry:032x}", f"{dirs.get(_parent(d), 5):032x}", "0x0", "*NONE*"])
            for usn, t, path, reasons, entry, parent in rows:
                mask = sum(REASON_BITS[r] for r in reasons)
                w.writerow([usn, _name(path), len(_name(path)) * 2, f"0x{mask:08x}", " | ".join(reasons), stamp(t),
                            "0x00000020", "Archive", f"{entry:032x}", f"{parent:032x}", "0x00000000", "*NONE*"])
        # Sysmon: process tree, then file events from the processes that made them.
        ns = "http://schemas.microsoft.com/win/2004/08/events/event"
        xml, sysmon_op = [], {}

        def rec(eid, t, **data):
            d = "".join(f'<Data Name="{k}">{escape(str(v))}</Data>' for k, v in data.items())
            xml.append((len(xml) + 1, f'<Event xmlns="{ns}"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>{eid}</EventID>'
                                      f'<TimeCreated SystemTime="{_iso(t)}"/></System><EventData>{d}</EventData></Event>'))

        def utc_time(t):
            return t.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        spawned = dict(self.spawned)
        order = ["explorer", "claude_desktop", "cd_cmd", "cd_node", "chatgpt", "gpt_cmd", "gpt_node", "terminal",
                 "claude_code", "notepad", "winword", "chrome"] + list(spawned)
        for k in order:
            image = IMAGES.get(k) or "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
            parent = PARENTS.get(k) or ("claude_code" if k in spawned else None)
            t = spawned.get(k, self.t0 - timedelta(minutes=30)) - timedelta(milliseconds=200)
            rec(1, t, UtcTime=utc_time(t), ProcessGuid="{" + self.guids[k] + "}", ProcessId=1000 + len(xml),
                Image=image, CommandLine=COMMANDS.get(k, f'"{image}"'),
                ParentProcessGuid="{" + self.guids[parent] + "}" if parent else "", ParentImage=IMAGES.get(parent, ""))
        for i, o in sorted(enumerate(self.ops), key=lambda x: x[1].t):
            if o.sysmon is None or o.proc is None:
                continue
            image = IMAGES.get(o.proc) or "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
            rec(o.sysmon, o.t, UtcTime=utc_time(o.t), ProcessGuid="{" + self.guids[o.proc] + "}",
                ProcessId=4000, Image=image, TargetFilename=o.path)
            sysmon_op[len(xml)] = i
        return Truth(root=ev, mftecmd=mft, fsutil=fs, sysmon=xml, snapshot=snapshot, ops=self.ops, usn_op=usn_op,
                     sysmon_op=sysmon_op, expected=self.expected, excluded=self.excluded, tampers=self.tampers,
                     effect_calls=self.effect_calls, artifacts=artifacts - {p.lower() for p in self.content})


def generate(seed: int, out: Path, tampered: bool) -> Truth:
    rng = random.Random(seed * 7919 + 1)
    kinds = rng.sample(TAMPER_KINDS, rng.choice([1, 2])) if tampered else []
    return _Case(seed, out, kinds).build()


# -- scoring --------------------------------------------------------------------------------------
@dataclass
class Tally:
    links: int = 0
    correct: int = 0
    ops: int = 0
    found: int = 0

    def add(self, other: "Tally"):
        self.links += other.links
        self.correct += other.correct
        self.ops += other.ops
        self.found += other.found

    @property
    def precision(self):
        return self.correct / self.links if self.links else 0.0

    @property
    def recall(self):
        return self.found / self.ops if self.ops else 0.0

    @property
    def f1(self):
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    def row(self):
        return {"links": self.links, "correct": self.correct, "effects": self.ops, "found": self.found,
                "precision": round(self.precision, 3), "recall": round(self.recall, 3), "f1": round(self.f1, 3)}


def _cause(truth: Truth, event_id: str) -> tuple[int | None, str | None]:
    prefix, _, num = event_id.partition(":")
    try:
        n = int(num)
    except ValueError:
        return None, None
    i = truth.sysmon_op.get(n) if prefix == "sysmon" else truth.usn_op.get(n)
    return (i, truth.ops[i].cause) if i is not None else (None, None)


def score_pairs(truth: Truth, pairs: list[tuple[str, str]]) -> Tally:
    target = {i for i, o in enumerate(truth.ops) if o.cause in truth.effect_calls and o.cause not in truth.excluded}
    found = set()
    t = Tally(links=len(pairs), ops=len(target))
    for call_id, event_id in pairs:
        i, cause = _cause(truth, event_id)
        if cause == call_id:
            t.correct += 1
            found.add(i)
    t.found = len(found & target)
    return t


def baseline_pairs(case, window=30.0, slack=2.0, names=False) -> list[tuple[str, str]]:
    """Every file event in the call's time window, optionally only those whose name is in the arguments."""
    events = sorted((e for e in case.events if e.kind in FILE_KINDS), key=lambda e: e.timestamp)
    times = [e.timestamp for e in events]
    out = []
    for c in case.calls:
        if c.timestamp is None:
            continue
        lo = bisect_left(times, c.timestamp - timedelta(seconds=slack))
        hi = bisect_right(times, (c.result_timestamp or c.timestamp + timedelta(seconds=window))
                          + timedelta(seconds=slack))
        wanted = {basename(p) for p in extract_paths(c.arguments)} if names else None
        for e in events[lo:hi]:
            if wanted is None or basename(e.path or e.name) in wanted:
                out.append((c.id, e.id))
    return out


def _analyse(truth: Truth, condition: str, settings: Settings | None = None):
    snaps = [truth.snapshot] if truth.snapshot else []
    if condition == "fsutil":
        return run(str(truth.root), HostInputs(fsutil_usn=[str(truth.fsutil)], tz="+08:00"), None, snaps, settings)
    extra = parse_sysmon_xml_records(truth.sysmon, "sysmon (synthetic)") if condition.endswith("sysmon") else None
    return run(str(truth.root), HostInputs(mftecmd_j=[str(truth.mftecmd)]), None, snaps, settings, extra)


def _artifact_kind(path: str) -> str:
    """A short label for a missed file: its folder under the profile, without session-specific names."""
    parts = path.split("\\")[3:]
    return "\\".join(parts[:2]) + ("\\..." if len(parts) > 2 else "")


def score_artifacts(truth: Truth, case) -> tuple[int, int, list[str]]:
    """Application record files the generator wrote, how many ToolTrace listed, and the ones it missed."""
    listed = {a.path.lower() for a in case.manifest}
    missed = sorted(p for p in truth.artifacts if p not in listed)
    return len(truth.artifacts), len(truth.artifacts) - len(missed), missed


def _tamper_detected(kind, name, affected, case) -> bool:
    if kind == "edit_config":
        labels = {a.tool_call_id: a.label for a in case.approvals}
        return all(labels.get(c) != "auto_approved" for c in affected)
    wanted = {"delete_transcript": {"record_deleted"}, "remove_entry": {"chain_break"},
              "remove_log_lines": {"sequence_gap"},
              "alter_timestamp": {"record_after_mtime", "timestamps_out_of_order"}}[kind]
    return any(f.kind in wanted and (name in f.message or kind == "remove_log_lines") for f in case.findings)


def _orphan_corroborated(truth: Truth, affected: set[str], case) -> bool:
    ids = {e for f in case.findings if f.kind == "orphan_mcp_activity" for e in f.evidence}
    for eid in ids:
        _, cause = _cause(truth, eid)
        if cause in affected:
            return True
    return False


def run_bench(cases: int = 40, seed: int = 1, keep: str | None = None, ablation: bool = True,
              progress=None) -> dict:
    tmp = Path(keep) if keep else Path(tempfile.mkdtemp(prefix="tooltrace_bench_"))
    tally: dict[str, Tally] = defaultdict(Tally)
    approvals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    tamper: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])   # injected, detected, orphan-corroborated
    false_alarms: dict[str, int] = defaultdict(int)
    clean_with_alarm: dict[str, int] = defaultdict(int)
    per_case_f1: dict[str, list[float]] = defaultdict(list)
    counts = defaultdict(int)
    missed_kinds: dict[str, int] = defaultdict(int)
    times: dict[str, list[float]] = defaultdict(list)
    try:
        for n in range(cases):
            s = seed + n
            tampered = n % 2 == 1
            truth = generate(s, tmp / f"case{s:03d}", tampered)
            counts["cases"] += 1
            counts["tampered cases"] += tampered
            counts["host operations"] += len(truth.ops)
            counts["tool-caused operations"] += sum(o.cause in truth.effect_calls for o in truth.ops)
            counts["human operations"] += sum(o.cause == "human" for o in truth.ops)
            for cond in CONDITIONS:
                t0 = time.perf_counter()
                case = _analyse(truth, cond)
                times[cond].append(time.perf_counter() - t0)
                if cond == "mftecmd":
                    counts["tool calls recovered"] += len(case.calls)
                    written, found, missed = score_artifacts(truth, case)
                    counts["artifact files written"] += written
                    counts["artifact files found"] += found
                    for m in missed:
                        missed_kinds[_artifact_kind(m)] += 1
                pairs = [(l.tool_call_id, l.event_id) for l in case.links]
                t = score_pairs(truth, pairs)
                tally[f"{cond}|ToolTrace"].add(t)
                per_case_f1[cond].append(t.f1)
                for level in ("high", "medium", "low"):
                    tally[f"{cond}|ToolTrace {level}"].add(
                        score_pairs(truth, [(l.tool_call_id, l.event_id) for l in case.links if l.level == level]))
                tally[f"{cond}|ToolTrace high only"].add(
                    score_pairs(truth, [(l.tool_call_id, l.event_id) for l in case.links if l.level == "high"]))
                tally[f"{cond}|Baseline: time window"].add(score_pairs(truth, baseline_pairs(case)))
                tally[f"{cond}|Baseline: time window + file name"].add(
                    score_pairs(truth, baseline_pairs(case, names=True)))
                labels = {a.tool_call_id: a.label for a in case.approvals}
                for cid, (label, category) in truth.expected.items():
                    a = approvals[f"{cond}|{category}"]
                    a[1] += 1
                    a[0] += labels.get(cid) == label
                for kind, name, affected in truth.tampers:
                    rec = tamper[f"{cond}|{kind}"]
                    rec[0] += 1
                    rec[1] += _tamper_detected(kind, name, affected, case)
                    rec[2] += _orphan_corroborated(truth, affected, case)
                if not tampered:
                    bad = [f for f in case.findings if f.kind in TAMPER_FINDINGS and f.severity in ("alert", "warning")]
                    false_alarms[cond] += len(bad)
                    clean_with_alarm[cond] += bool(bad)
                    false_alarms[f"{cond}|unconfirmed_effect"] += sum(f.kind == "unconfirmed_effect"
                                                                      for f in case.findings)
                if ablation and cond != "fsutil":
                    for sig in list(WEIGHTS) + list(REFINEMENTS):
                        c2 = _analyse(truth, cond, Settings(disabled=frozenset({sig})))
                        tally[f"{cond}|without {sig}"].add(
                            score_pairs(truth, [(l.tool_call_id, l.event_id) for l in c2.links]))
            if progress:
                progress(n + 1, cases)
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)
    out = {"cases": dict(counts), "artifacts_missed": dict(missed_kinds), "linking": {}, "approval": {}, "tampering": {}, "false_alarms": {},
           "seconds_per_case": {c: round(statistics.mean(v), 3) for c, v in times.items()},
           "per_case_f1": {c: {"mean": round(statistics.mean(v), 3), "stdev": round(statistics.pstdev(v), 3)}
                           for c, v in per_case_f1.items()}}
    for key, t in tally.items():
        cond, method = key.split("|")
        out["linking"].setdefault(cond, {})[method] = t.row()
    for key, (ok, total) in approvals.items():
        cond, cat = key.split("|")
        out["approval"].setdefault(cond, {})[cat] = {"correct": ok, "total": total}
    for cond in CONDITIONS:
        ok = sum(v["correct"] for v in out["approval"].get(cond, {}).values())
        tot = sum(v["total"] for v in out["approval"].get(cond, {}).values())
        out["approval"].setdefault(cond, {})["all"] = {"correct": ok, "total": tot}
    for key, (inj, det, orph) in tamper.items():
        cond, kind = key.split("|")
        out["tampering"].setdefault(cond, {})[kind] = {"injected": inj, "detected": det, "orphan_alert": orph}
    clean = counts["cases"] - counts["tampered cases"]
    for cond in CONDITIONS:
        out["false_alarms"][cond] = {"clean_cases": clean, "tamper_findings": false_alarms[cond],
                                     "clean_cases_with_any": clean_with_alarm[cond],
                                     "unconfirmed_effect_warnings": false_alarms[f"{cond}|unconfirmed_effect"]}
    return out


def format_results(r: dict) -> str:
    lines = []
    c = r["cases"]
    lines.append(f"{c['cases']} cases ({c['tampered cases']} tampered), {c.get('tool calls recovered', 0)} tool calls, "
                 f"{c['host operations']} host operations ({c['tool-caused operations']} by tools, "
                 f"{c['human operations']} by the user)\n")
    if c.get("artifact files written"):
        lines.append(f"Application record files found: {c['artifact files found']}/{c['artifact files written']}"
                     + "".join(f"\n  missed {k}: {v}" for k, v in sorted(r.get("artifacts_missed", {}).items()))
                     + "\n")
    lines.append("Linking tool calls to host events (micro-averaged over all cases)")
    lines.append(f"  {'condition':16} {'method':36} {'links':>6} {'prec':>6} {'recall':>6} {'F1':>6}")
    order = ["ToolTrace", "ToolTrace high only", "Baseline: time window", "Baseline: time window + file name"]
    for cond in CONDITIONS:
        rows = r["linking"].get(cond, {})
        for m in order + sorted(k for k in rows if k.startswith("without")):
            if m in rows:
                x = rows[m]
                lines.append(f"  {cond:16} {m:36} {x['links']:>6} {x['precision']:>6.3f} {x['recall']:>6.3f} "
                             f"{x['f1']:>6.3f}")
        lines.append("")
    lines.append("Approval context (mftecmd condition)")
    for cat, v in sorted(r["approval"].get("mftecmd", {}).items()):
        lines.append(f"  {cat:44} {v['correct']:>4}/{v['total']:<4}")
    lines.append("\nTampering detected (detected/injected, orphan alerts with Sysmon)")
    for kind in TAMPER_KINDS:
        cells = []
        for cond in CONDITIONS:
            v = r["tampering"].get(cond, {}).get(kind)
            if v:
                cells.append(f"{cond}: {v['detected']}/{v['injected']}"
                             + (f" (orphan {v['orphan_alert']})" if cond.endswith("sysmon") else ""))
        lines.append(f"  {kind:18} " + "   ".join(cells))
    lines.append("\nFalse tampering alarms in clean cases")
    for cond, v in r["false_alarms"].items():
        lines.append(f"  {cond:16} {v['tamper_findings']} finding(s) in {v['clean_cases_with_any']}/{v['clean_cases']} "
                     f"clean cases, {v['unconfirmed_effect_warnings']} unconfirmed-effect warning(s)")
    lines.append("\nSeconds per case: " + ", ".join(f"{k} {v}" for k, v in r["seconds_per_case"].items()))
    return "\n".join(lines)


def scale_test(sizes: list[int], seed: int = 1, keep: str | None = None) -> list[dict]:
    """Time the pipeline on one case whose journal is padded with unrelated background records."""
    tmp = Path(keep) if keep else Path(tempfile.mkdtemp(prefix="tooltrace_scale_"))
    out = []
    try:
        truth = generate(seed, tmp / "case", tampered=False)
        base = truth.mftecmd.read_text(encoding="utf-8").splitlines()
        header, rows = base[0], base[1:]
        first = datetime(2026, 10, 12, 1, 0, tzinfo=UTC) + timedelta(hours=7 * seed) - timedelta(hours=6)
        rng = random.Random(seed)
        for n in sizes:
            padded = tmp / f"mftecmd_{n}.csv"
            with open(padded, "w", encoding="utf-8", newline="") as f:
                f.write(header + "\n")
                f.write("\n".join(rows) + "\n")
                w = csv.writer(f)
                for k in range(n):
                    t = first + timedelta(seconds=rng.uniform(0, 12 * 3600))
                    w.writerow([f"bg_{k}.tmp", ".tmp", 200000 + k, 1, 5, ".\\Users\\tester\\AppData\\Local\\Temp\\bg",
                                9_000_000 + k, t.strftime("%Y-%m-%d %H:%M:%S.%f") + "0",
                                rng.choice(["FileCreate|Close", "DataExtend|Close", "FileDelete|Close"]),
                                "Archive", "$J"])
            t0 = time.perf_counter()
            case = run(str(truth.root), HostInputs(mftecmd_j=[str(padded)]))
            secs = time.perf_counter() - t0
            out.append({"journal_records": n + len(rows), "host_events": len(case.events), "tool_calls": len(case.calls),
                        "links": len(case.links), "seconds": round(secs, 2),
                        "records_per_second": round((n + len(rows)) / secs)})
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)
    return out
