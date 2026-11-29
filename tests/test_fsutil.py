"""Uses lines copied from a real 'fsutil usn readjournal C: csv' export (Windows 11, Sept 2026)."""
from datetime import datetime, timedelta, timezone

import pytest

from tooltrace.apps.base import AppResult
from tooltrace.correlate import correlate
from tooltrace.host.fsutil import parse_fsutil_csv, parse_tz
from tooltrace.model import ToolCall

REAL = """USN Journal ID    : 0x01dd26aa2b207fd0
First USN         : 285212672
Next USN          : 319017440
Start USN         : 0
Min major version : Supported=2, requested=2
Max major version : Supported=4, requested=4

Usn,File name,File name length,Reason #,Reason,Time stamp,File attributes #,File attributes,File ID,Parent file ID,Source info #,Source info,Security ID,Major version,Minor version,Record length,Number of extents,Remaining extents,Extent,Offset,Length
294865016,"index.html",20,0x00000100,"File create","9/23/2026 18:15:04",0x00000020,"Archive",0000000000000000000100000003ceba,0000000000000000000100000003ceb9,0x00000000,"*NONE*",0,3,0,96
294865096,"index.html",20,0x00000102,"Data extend | File create","9/23/2026 18:15:04",0x00000020,"Archive",0000000000000000000100000003ceba,0000000000000000000100000003ceb9,0x00000000,"*NONE*",0,3,0,96
294865176,"index.html",20,0x80000102,"Data extend | File create | Close","9/23/2026 18:15:04",0x00000020,"Archive",0000000000000000000100000003ceba,0000000000000000000100000003ceb9,0x00000000,"*NONE*",0,3,0,96
"""


def test_real_fsutil_lines(tmp_path):
    p = tmp_path / "usn.csv"
    p.write_text(REAL, encoding="utf-8")
    evs = parse_fsutil_csv(str(p), "+08:00")
    assert len(evs) == 1                                   # three records collapse into one operation
    e = evs[0]
    assert e.kind == "create" and e.name == "index.html"
    assert set(e.reasons) == {"FileCreate", "DataExtend", "Close"}
    assert e.timestamp == datetime(2026, 9, 23, 10, 15, 4, tzinfo=timezone.utc)   # local SGT -> UTC
    assert e.path == "?\\index.html"                       # parent folder not in this excerpt


def test_utf16_export_from_powershell_redirect(tmp_path):
    p = tmp_path / "usn16.csv"
    p.write_text(REAL, encoding="utf-16")                  # what Windows PowerShell's ">" produces
    assert len(parse_fsutil_csv(str(p), "+08:00")) == 1


def test_tz_parsing():
    assert parse_tz("+08:00").utcoffset(None) == timedelta(hours=8)
    assert parse_tz("-0530").utcoffset(None) == -timedelta(hours=5, minutes=30)
    assert parse_tz("UTC").utcoffset(None) == timedelta(0)
    assert parse_tz("+8").utcoffset(None) == timedelta(hours=8)
    assert parse_tz("UTC+05:45").utcoffset(None) == timedelta(hours=5, minutes=45)


@pytest.mark.parametrize("bad", ["SGT", "+8:0x", "+25:00", "+08:75", "Mars/Olympus"])
def test_tz_rejects_unknown_values(bad):
    with pytest.raises(ValueError, match="offset such as \\+08:00"):
        parse_tz(bad)


def test_cli_rejects_unknown_tz(capsys):
    from tooltrace.cli import main
    with pytest.raises(SystemExit):
        main(["analyze", ".", "--tz", "SGT"])
    assert "not a time zone" in capsys.readouterr().err


def test_links_tool_call_without_sysmon(tmp_path):
    p = tmp_path / "usn.csv"
    p.write_text(REAL, encoding="utf-8")
    evs = parse_fsutil_csv(str(p), "+08:00")
    call = ToolCall(id="c", app="claude_code", tool="Write",
                    arguments={"file_path": "C:\\Users\\tristan\\Desktop\\Test\\index.html"},
                    timestamp=datetime(2026, 9, 23, 10, 15, 3, 500000, tzinfo=timezone.utc))
    links, _ = correlate([call], evs, [AppResult(app="claude_code")])
    assert links and links[0].level == "high"
    assert "no process information" in " ".join(links[0].notes)


def test_rewritten_session_files_are_not_deletion_alerts():
    """Real behaviour: Claude Desktop saves claude-code-sessions/local_*.json by replacing the file."""
    from tooltrace.consistency import check_record_tampering
    from tooltrace.model import HostEvent
    t = datetime(2026, 9, 24, 3, 35, 55, tzinfo=timezone.utc)
    name = "local_6524ed43-7acd-45ac-b526-f788f4f174cf.json"
    evs = [HostEvent(id=f"e{i}", timestamp=t + timedelta(seconds=i), kind="delete", name=name,
                     path="?\\" + name, reasons=["FileDelete", "Close"]) for i in range(3)]
    gone = HostEvent(id="g", timestamp=t, kind="delete", name="audit.jsonl", path="?\\audit.jsonl",
                     reasons=["FileDelete"])
    apps = [AppResult(app="claude_code", installed=True), AppResult(app="cowork", installed=True)]
    out = check_record_tampering(evs + [gone], apps, existing={name.lower(): "claude_code"})
    kinds = sorted(f.kind for f in out)
    assert kinds == ["record_deleted", "record_rewritten"]
    rew = next(f for f in out if f.kind == "record_rewritten")
    assert rew.severity == "info" and "3 time(s)" in rew.message


def test_read_only_shell_commands():
    from tooltrace.apps.base import is_read_only_command
    assert is_read_only_command({"command": "Get-ChildItem -Force"})
    assert is_read_only_command({"command": "git status && git log -1"})
    assert not is_read_only_command({"command": "Get-ChildItem | Remove-Item"})
    assert not is_read_only_command({"command": "echo hi > out.txt"})
    assert not is_read_only_command({"command": "npm install"})


def test_agent_output_matches_partial_journal_path():
    from tooltrace.consistency import check_agent_outputs
    from tooltrace.model import HostEvent
    app = AppResult(app="cowork", installed=True)
    app.outputs.append({"path": "C:\\Users\\tristan\\Desktop\\Test\\Claude outputs\\Document2.docx",
                        "size": 8456, "session": "s", "created": datetime(2026, 9, 23, 13, 54, 29, tzinfo=timezone.utc),
                        "modified": datetime(2026, 9, 23, 13, 54, 29, tzinfo=timezone.utc)})
    ev = HostEvent(id="j1", timestamp=datetime(2026, 9, 23, 13, 54, 28, tzinfo=timezone.utc), kind="create",
                   name="Document2.docx", path="?\\Claude outputs\\Document2.docx", reasons=["FileCreate"])
    f = next(x for x in check_agent_outputs([app], [ev]) if x.kind == "agent_output")
    assert "journal create" in f.message and f.evidence == ["j1"]


# Lines from a real export (Claude Desktop 6, Nov 2026): process 5024 saves its own state, then a normal chat
# makes it save test-note.txt on the Desktop. Claude restarts as process 7840. The last two lines are made up:
# 5024's id reused after the restart, and another program using the same temporary-file naming.
CLAUDE_WRITES = REAL.split("Usn,")[0] + "Usn," + REAL.split("Usn,")[1].splitlines()[0] + """
521803040,".dump-organizations.json.5024.58dunm.tmp",80,0x00000100,"File create","11/27/2026 16:18:03",0x00000020,"Archive",00000000000000000005000000032651,0000000000000000000300000003859e,0x00000000,"*NONE*",0,3,0,160
522640304,".test-note.txt.5024.2mzkh9.tmp",60,0x00000100,"File create","11/27/2026 16:19:19",0x00000020,"Archive",0000000000000000001100000001320a,00000000000000000005000000025a1c,0x00000000,"*NONE*",0,3,0,136
522640424,".test-note.txt.5024.2mzkh9.tmp",60,0x80000100,"File create | Close","11/27/2026 16:19:19",0x00000020,"Archive",0000000000000000001100000001320a,00000000000000000005000000025a1c,0x00000000,"*NONE*",0,3,0,136
522640544,".test-note.txt.5024.2mzkh9.tmp",60,0x00001000,"Rename: old name","11/27/2026 16:19:19",0x00000020,"Archive",0000000000000000001100000001320a,00000000000000000005000000025a1c,0x00000000,"*NONE*",0,3,0,136
522640664,"test-note.txt",26,0x00002000,"Rename: new name","11/27/2026 16:19:19",0x00000020,"Archive",0000000000000000001100000001320a,00000000000000000005000000025a1c,0x00000000,"*NONE*",0,3,0,104
522640752,"test-note.txt",26,0x80002000,"Rename: new name | Close","11/27/2026 16:19:19",0x00000020,"Archive",0000000000000000001100000001320a,00000000000000000005000000025a1c,0x00000000,"*NONE*",0,3,0,104
523109136,".dump-organizations.json.7840.js76o0.tmp",80,0x00000100,"File create","11/27/2026 16:23:34",0x00000020,"Archive",00000000000000000004000000034938,0000000000000000000300000003859e,0x00000000,"*NONE*",0,3,0,160
523200000,".later.txt.5024.abc123.tmp",52,0x00000100,"File create","11/27/2026 16:30:00",0x00000020,"Archive",00000000000000000001000000040001,00000000000000000005000000025a1c,0x00000000,"*NONE*",0,3,0,136
523200100,".other.txt.999.def456.tmp",50,0x00000100,"File create","11/27/2026 16:31:00",0x00000020,"Archive",00000000000000000001000000040002,00000000000000000005000000025a1c,0x00000000,"*NONE*",0,3,0,136
"""


def test_unrecorded_claude_desktop_write(tmp_path):
    from tooltrace.consistency import check_unrecorded_agent_writes
    from tooltrace.model import Link
    p = tmp_path / "usn.csv"
    p.write_text(CLAUDE_WRITES)
    events = parse_fsutil_csv(str(p), "+08:00")
    found = check_unrecorded_agent_writes(events, [])
    assert len(found) == 1, [f.message for f in found]
    f = found[0]
    assert f.kind == "unrecorded_agent_write" and f.severity == "warning"
    assert "process 5024" in f.message and "test-note.txt" in f.message
    assert "later.txt" not in f.message and "other.txt" not in f.message
    final = next(e for e in events if e.id in f.evidence)
    assert final.kind == "rename" and final.timestamp == datetime(2026, 11, 27, 8, 19, 19, tzinfo=timezone.utc)
    # Once a tool call explains the write, there is nothing to report.
    link = Link(tool_call_id="x", event_id=final.id, score=0.9, level="high", signals={}, notes=[])
    assert check_unrecorded_agent_writes(events, [link]) == []


def test_unconfirmed_effect_only_inside_journal_span():
    """From a real case: September Writes predate the journal, and update_plan is the Claude app's task list."""
    from tooltrace.consistency import check_unconfirmed_effects
    from tooltrace.model import HostEvent
    t0 = datetime(2026, 11, 26, 4, 38, tzinfo=timezone.utc)
    events = [HostEvent(id="a", timestamp=t0, kind="create", name="x.tmp", path="?\\x.tmp"),
              HostEvent(id="b", timestamp=t0 + timedelta(days=1), kind="modify", name="y.log", path="?\\y.log")]
    old = ToolCall(id="old", app="claude_code", tool="Write", timestamp=datetime(2026, 9, 24, 3, 35, 57, tzinfo=timezone.utc),
                   arguments={"file_path": "C:\\Users\\t\\Desktop\\Test\\index.js"})
    ui = ToolCall(id="ui", app="claude_code", tool="update_plan", server="ccd_turn", timestamp=t0 + timedelta(hours=2),
                  arguments={"items": [{"content": "Create test-note-2.txt", "status": "in_progress"}]})
    new = ToolCall(id="new", app="claude_code", tool="Write", timestamp=t0 + timedelta(hours=3),
                   arguments={"file_path": "C:\\Users\\t\\Desktop\\z.txt"})
    found = check_unconfirmed_effects([old, ui, new], [], events)
    assert [f.related for f in found] == [["new"]]


def test_agent_output_wording_when_journal_does_not_reach():
    from tooltrace.consistency import check_agent_outputs
    from tooltrace.model import HostEvent
    app = AppResult(app="cowork", installed=True)
    when = datetime(2026, 9, 23, 13, 54, 29, tzinfo=timezone.utc)
    app.outputs.append({"path": "C:\\Users\\t\\Desktop\\Test\\Claude outputs\\Document.txt", "size": 0,
                        "session": "s", "created": when, "modified": when})
    ev = HostEvent(id="j", timestamp=datetime(2026, 11, 26, 4, 38, tzinfo=timezone.utc), kind="create",
                   name="other.txt", path="?\\other.txt")
    f = next(x for x in check_agent_outputs([app], [ev]) if x.kind == "agent_output")
    assert "no journal entry found; the journal covers 2026-11-26" in f.message
    f = next(x for x in check_agent_outputs([app], []) if x.kind == "agent_output")
    assert "no journal loaded" in f.message


def test_record_after_mtime_open_file_is_a_warning():
    """From a real case: ChatGPT still had its record open, so Windows showed the time of its first write."""
    from tooltrace.consistency import check_timestamps
    mtime = datetime(2026, 11, 27, 10, 34, 47, 246000, tzinfo=timezone.utc)
    mk = lambda cid, sec: ToolCall(id=cid, app="chatgpt", tool="exec", arguments={}, source="r.jsonl",
                                   timestamp=mtime + timedelta(seconds=sec), source_offset=int(sec))
    open_file = check_timestamps([mk("a", 3.7), mk("b", 9.8)], {"r.jsonl": mtime})
    assert [(f.kind, f.severity) for f in open_file] == [("record_after_mtime", "warning")]
    assert "still has the file open" in open_file[0].message
    # A record written before the modified time shows the file was not just left open: still an alert.
    edited = check_timestamps([mk("a", -600), mk("b", 9.8)], {"r.jsonl": mtime})
    assert [(f.kind, f.severity) for f in edited] == [("record_after_mtime", "alert")]


@pytest.mark.skipif(not hasattr(__import__("time"), "tzset"), reason="needs time.tzset to switch zones")
def test_local_zone_applies_daylight_saving_per_date(tmp_path, monkeypatch):
    import time
    monkeypatch.setenv("TZ", "Europe/London")
    time.tzset()
    try:
        head = REAL.split("294865016")[0]
        row = REAL.splitlines()[-1]
        rows = [row.replace("9/23/2026 18:15:04", "1/15/2026 12:00:00").replace("294865176", "1"),
                row.replace("9/23/2026 18:15:04", "7/15/2026 12:00:00").replace("294865176", "2")
                   .replace("3ceba", "3cebb")]
        p = tmp_path / "usn.csv"
        p.write_text(head + "\n".join(rows) + "\n", encoding="utf-8")
        times = sorted(e.timestamp for e in parse_fsutil_csv(str(p), "local"))
        assert times == [datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc),    # GMT in winter
                         datetime(2026, 7, 15, 11, 0, tzinfo=timezone.utc)]    # BST in summer
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


def _journal(tmp_path, stamps):
    """An fsutil export with one file-create record per stamp, in USN order."""
    head = REAL.split("294865016")[0]
    row = REAL.splitlines()[-1]
    lines = [row.replace("9/23/2026 18:15:04", st).replace("294865176", str(1000 + i))
                .replace("3ceba,", f"{0x3ceba + i:x},") for i, st in enumerate(stamps)]
    p = tmp_path / "usn.csv"
    p.write_text(head + "\n".join(lines) + "\n", encoding="utf-8")
    return str(p)


def _times(path, tz="UTC"):
    info = {}
    return [e.timestamp for e in parse_fsutil_csv(path, tz, collapse_seconds=0, info=info)], info["dates"]


def test_day_first_export_is_read_day_first(tmp_path):
    # A UK-style export: 23/09 can only be day-first, so 03/10 is 3 October, not 10 March.
    times, how = _times(_journal(tmp_path, ["23/09/2026 18:00:00", "03/10/2026 09:00:00"]))
    assert times == [datetime(2026, 9, 23, 18, tzinfo=timezone.utc), datetime(2026, 10, 3, 9, tzinfo=timezone.utc)]
    assert how.startswith("day/month/year")


def test_ambiguous_dates_follow_journal_order(tmp_path):
    # Both dates fit both readings. Day-first runs forwards (12 Jan, 1 Feb); month-first would jump
    # back from 1 December to 2 January.
    times, how = _times(_journal(tmp_path, ["12/01/2026 10:00:00", "01/02/2026 10:00:00"]))
    assert [(t.month, t.day) for t in times] == [(1, 12), (2, 1)] and "time order" in how
    # A UK journal covering 5-6 November runs forwards both ways; month-first would span May to June.
    times, how = _times(_journal(tmp_path, ["05/11/2026 09:00:00", "05/11/2026 17:00:00", "06/11/2026 10:00:00"]))
    assert [(t.month, t.day) for t in times] == [(11, 5), (11, 5), (11, 6)] and "close together" in how
    # The same for a US journal covering 5-6 November.
    times, how = _times(_journal(tmp_path, ["11/05/2026 09:00:00", "11/06/2026 10:00:00"]))
    assert [(t.month, t.day) for t in times] == [(11, 5), (11, 6)] and "close together" in how
    # One date only: nothing settles it, so month/day is assumed and the report says so.
    times, how = _times(_journal(tmp_path, ["05/11/2026 09:00:00", "05/11/2026 17:00:00"]))
    assert [(t.month, t.day) for t in times] == [(5, 11), (5, 11)] and "assumed" in how


def test_dotted_and_twelve_hour_dates(tmp_path):
    times, _ = _times(_journal(tmp_path, ["23.09.2026 18:15:04"]))
    assert times == [datetime(2026, 9, 23, 18, 15, 4, tzinfo=timezone.utc)]
    # Dots mean day-first even when every date would fit both readings (a German export of 5 November).
    times, how = _times(_journal(tmp_path, ["05.11.2026 10:00:00", "05.11.2026 11:00:00"]))
    assert [(t.month, t.day) for t in times] == [(11, 5), (11, 5)] and "dots" in how
    times, _ = _times(_journal(tmp_path, ["9/23/2026 6:15:04 PM"]))
    assert times == [datetime(2026, 9, 23, 18, 15, 4, tzinfo=timezone.utc)]


def test_place_name_zone_and_repeated_hour(tmp_path):
    # London clocks went back at 02:00 BST on 25 October 2026, so 01:30 happened twice.
    p = _journal(tmp_path, ["10/25/2026 00:30:00", "10/25/2026 01:30:00", "10/25/2026 01:10:00",
                            "10/25/2026 01:40:00", "7/15/2026 12:00:00".replace("7/15", "12/15")])
    times, _ = _times(p, "Europe/London")
    utc = timezone.utc
    assert times == [datetime(2026, 10, 24, 23, 30, tzinfo=utc),   # BST
                     datetime(2026, 10, 25, 0, 30, tzinfo=utc),    # first 01:30 (BST)
                     datetime(2026, 10, 25, 1, 10, tzinfo=utc),    # after the change (GMT)
                     datetime(2026, 10, 25, 1, 40, tzinfo=utc),
                     datetime(2026, 12, 15, 12, 0, tzinfo=utc)]    # GMT in winter
    assert parse_tz("Europe/London").utcoffset(datetime(2026, 7, 1)) == timedelta(hours=1)


def test_journal_kind(tmp_path):
    from tooltrace.pipeline import journal_kind
    cases = {"fsutil8.csv": REAL.encode("utf-8"), "fsutil16.csv": REAL.encode("utf-16"),
             "mft.csv": b"Name,Extension,EntryNumber,ParentPath,UpdateTimestamp,UpdateReasons\nx,.txt,1,.,2026,Close\n",
             "J": b"\x00" * 4096 + b"\x60\x00\x00\x00\x02\x00" + b"\x00" * 90,
             "mft_short.csv": b'"name","timestamp","reasons","ParentPath"\nx.txt,2026-10-05 10:05:00,FileCreate|Close,.\\Users\n',
             "other.csv": b"Name,Timestamp,Size\nx.txt,2026-10-05,3\n",
             "notes.txt": b"just some text\n"}
    for name, data in cases.items():
        (tmp_path / name).write_bytes(data)
    assert {n: journal_kind(str(tmp_path / n)) for n in cases} == {
        "fsutil8.csv": "fsutil", "fsutil16.csv": "fsutil", "mft.csv": "mftecmd", "J": "usn",
        "mft_short.csv": "mftecmd", "other.csv": None, "notes.txt": None}
    # What the window recognises as MFTECmd, the importer reads.
    from tooltrace.host.eztools import parse_mftecmd_j
    evs = parse_mftecmd_j(str(tmp_path / "mft_short.csv"))
    assert [(e.path, e.kind) for e in evs] == [("C:\\Users\\x.txt", "create")]


def test_export_that_changes_format_partway(tmp_path):
    # Seen on Windows 11: an export made just after switching the region to English (UK) had 67 rows in the
    # US format among 391,000 day-first ones. Both kinds must be read to the right date.
    stamps = ["27/11/2026 16:16:34", "28/11/2026 09:00:00", "11/28/2026 09:00:01", "29/11/2026 00:38:52",
              "05/11/2026 08:00:00".replace("05/11", "27/11")]
    times, how = _times(_journal(tmp_path, stamps))
    assert sorted((t.month, t.day) for t in times) == [(11, 27), (11, 27), (11, 28), (11, 28), (11, 29)]
    assert how.startswith("day/month/year") and "1 row(s) written the other way" in how
    # The same in a German export: dots mean day-first, and a US-style row among them is still read.
    times, _ = _times(_journal(tmp_path, ["27.11.2026 16:16:34", "11/28/2026 09:00:01"]))
    assert sorted((t.month, t.day) for t in times) == [(11, 27), (11, 28)]
