from datetime import datetime, timedelta, timezone

from tooltrace.apps.base import AppResult
from tooltrace.consistency import check_orphan_activity
from tooltrace.correlate import correlate, identify_mcp_processes
from tooltrace.host.sysmon import parse_sysmon_xml_records
from tooltrace.model import HostEvent, McpServerConfig, ToolCall

T = datetime(2026, 10, 5, 10, 0, tzinfo=timezone.utc)
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def xml(eid, **data):
    d = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return (f'<Event xmlns="{NS}"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>{eid}</EventID>'
            f'<TimeCreated SystemTime="2026-10-05T10:00:00Z"/></System><EventData>{d}</EventData></Event>')


def test_parse_sysmon_records():
    recs = [(1, xml(1, UtcTime="2026-10-05 10:00:01.000", ProcessGuid="{A}", ProcessId="10",
                    Image="C:\\Program Files\\nodejs\\node.exe", CommandLine="node server-filesystem",
                    ParentImage="C:\\x\\Claude.exe", ParentProcessGuid="{P}")),
            (2, xml(11, UtcTime="2026-10-05 10:00:05.000", ProcessGuid="{A}", ProcessId="10",
                    Image="C:\\Program Files\\nodejs\\node.exe", TargetFilename="C:\\Users\\alex\\a.txt")),
            (3, xml(4, UtcTime="2026-10-05 10:00:05.000"))]
    evs = parse_sysmon_xml_records(recs, "sysmon.evtx")
    assert [e.kind for e in evs] == ["process", "create"]
    assert evs[0].parent_guid == "p" and evs[1].process_guid == "a"


def _proc(guid, image, parent, cmd=""):
    return HostEvent(id=f"p:{guid}", timestamp=T, kind="process", process=image, process_guid=guid,
                     parent_guid=parent, command_line=cmd, reasons=["ProcessCreate"])


def test_process_attribution_and_orphans():
    events = [
        _proc("app", "C:\\Claude\\Claude.exe", None),
        _proc("npx", "C:\\Windows\\System32\\cmd.exe", "app", "cmd /c npx -y @modelcontextprotocol/server-filesystem"),
        _proc("node", "C:\\nodejs\\node.exe", "npx", "node server-filesystem C:\\Users\\alex"),
        _proc("word", "C:\\Office\\WINWORD.EXE", None),
        HostEvent(id="f1", timestamp=T + timedelta(seconds=3), kind="create", path="C:\\Users\\alex\\a.txt",
                  process="C:\\nodejs\\node.exe", process_guid="node"),
        HostEvent(id="f2", timestamp=T + timedelta(seconds=4), kind="modify", path="C:\\Users\\alex\\a.txt",
                  process="C:\\Office\\WINWORD.EXE", process_guid="word"),
        HostEvent(id="f3", timestamp=T + timedelta(minutes=30), kind="delete", path="C:\\Users\\alex\\secret.txt",
                  process="C:\\nodejs\\node.exe", process_guid="node"),
    ]
    app = AppResult(app="claude_desktop", installed=True, servers=[McpServerConfig(
        app="claude_desktop", name="filesystem", command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem"], env_keys=[], approval_default=None,
        tool_approvals={}, app_approval=None, source="cfg")])
    procs = identify_mcp_processes(events, [app])
    assert procs["node"] == ("claude_desktop", "filesystem")
    assert "word" not in procs
    assert procs["app"] == ("claude_desktop", "<host>")   # the host app itself (Cowork writes from here)

    call = ToolCall(id="c1", app="claude_desktop", server="filesystem", tool="write_file",
                    arguments={"path": "C:\\Users\\alex\\a.txt"}, timestamp=T + timedelta(seconds=2),
                    result_timestamp=T + timedelta(seconds=5))
    links, ctx = correlate([call], events, [app])
    by_event = {l.event_id: l for l in links}
    assert by_event["f1"].level == "high" and by_event["f1"].signals["process"] == 1.0
    assert "f2" not in by_event or by_event["f2"].score < by_event["f1"].score
    orphans = check_orphan_activity(events, links, ctx["mcp_processes"])
    assert len(orphans) == 1 and orphans[0].evidence == ["f3"]


def test_classify_host():
    from tooltrace.correlate import classify_host
    assert classify_host("C:\\Users\\a\\AppData\\Local\\AnthropicClaude\\Claude.exe") == "claude_desktop"
    assert classify_host("C:\\Users\\a\\.local\\bin\\claude.exe") == "claude_code"
    assert classify_host("C:\\nodejs\\node.exe", "node C:\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js") == "claude_code"
    assert classify_host("C:\\nodejs\\node.exe", "node server.js") is None


def test_cowork_write_by_host_process_is_attributed():
    events = [
        _proc("app", "C:\\Claude\\Claude.exe", None),
        HostEvent(id="w", timestamp=T + timedelta(seconds=1), kind="create", path="C:\\Users\\alex\\r.md",
                  process="C:\\Claude\\Claude.exe", process_guid="app"),
    ]
    call = ToolCall(id="cw", app="cowork", tool="Write", arguments={"file_path": "C:\\Users\\alex\\r.md"},
                    timestamp=T, result_timestamp=T + timedelta(seconds=2))
    links, _ = correlate([call], events, [AppResult(app="cowork", installed=True)])
    assert links[0].signals["process"] == 1.0 and links[0].level == "high"


def test_unreadable_evtx_gives_clear_error(tmp_path):
    import pytest
    pytest.importorskip("Evtx")
    from tooltrace.host.sysmon import parse_sysmon_evtx
    bad = tmp_path / "bogus.evtx"
    bad.write_bytes(b"not an event log")
    with pytest.raises(RuntimeError, match="could not be read as a Windows event log"):
        parse_sysmon_evtx(str(bad))


def _other(eid, provider):
    return (f'<Event xmlns="{NS}"><System><Provider Name="{provider}"/><EventID>{eid}</EventID>'
            f'<TimeCreated SystemTime="2026-10-05T10:00:00Z"/></System><EventData>'
            f'<Data Name="TargetFilename">C:\\x.txt</Data></EventData></Event>')


def test_records_from_other_providers_are_ignored():
    recs = [(1, _other(1, "Microsoft-Windows-Kernel-General")),
            (2, xml(11, UtcTime="2026-10-05 10:00:05.000", ProcessGuid="{A}", TargetFilename="C:\\a.txt"))]
    evs = parse_sysmon_xml_records(recs, "mixed.evtx")
    assert [e.id for e in evs] == ["sysmon:2"]


def test_log_without_sysmon_events_is_refused():
    import pytest
    recs = [(1, _other(1, "Microsoft-Windows-Kernel-General")), (2, _other(11, "Service Control Manager"))]
    with pytest.raises(RuntimeError, match="has no Sysmon events.*Kernel-General"):
        parse_sysmon_xml_records(recs, "System.evtx")
    assert parse_sysmon_xml_records([], "empty.evtx") == []


def fake_log(chunks, chunk_count=None):
    """A stand-in for python-evtx's Evtx: a header with a chunk count, and chunks of records."""
    class Header:
        def chunk_count(self):
            return len(chunks) if chunk_count is None else chunk_count

    class Log:
        def __init__(self, path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get_file_header(self):
            return Header()

        def chunks(self):
            yield from chunks
    return Log


def test_damaged_log_keeps_records_before_the_damage(monkeypatch):
    import pytest
    evtx = pytest.importorskip("Evtx.Evtx")
    from tooltrace.host.sysmon import parse_sysmon_evtx

    class Rec:
        def __init__(self, n):
            self.n = n

        def record_num(self):
            return self.n

        def xml(self):
            return xml(11, UtcTime="2026-10-05 10:00:05.000", ProcessGuid="{A}", TargetFilename=f"C:\\f{self.n}.txt")

    class Chunk:
        def records(self):
            yield Rec(1)
            yield Rec(2)
            raise ValueError("bad chunk")

    monkeypatch.setattr(evtx, "Evtx", fake_log([Chunk()]))
    notes = []
    evs = parse_sysmon_evtx("cut.evtx", notes)
    assert [e.path for e in evs] == ["C:\\f1.txt", "C:\\f2.txt"]
    assert "damaged after record 2" in notes[0] and "bad chunk" in notes[0]
    with pytest.raises(RuntimeError, match="after 2 records"):
        parse_sysmon_evtx("cut.evtx")                # without notes it still refuses


def test_undecodable_records_are_skipped_and_empty_logs_noted(monkeypatch):
    import pytest
    evtx = pytest.importorskip("Evtx.Evtx")
    from tooltrace.host.sysmon import parse_sysmon_evtx

    class Rec:
        def __init__(self, n, ok=True):
            self.n, self.ok = n, ok

        def record_num(self):
            return self.n

        def xml(self):
            if not self.ok:
                raise KeyError(132)                # what python-evtx raised on a real System.evtx
            return xml(11, UtcTime="2026-10-05 10:00:05.000", ProcessGuid="{A}", TargetFilename=f"C:\\f{self.n}.txt")

    def log_of(recs):
        class Chunk:
            def records(self):
                yield from recs
        return fake_log([Chunk()] if recs else [], chunk_count=1 if recs else 0)

    monkeypatch.setattr(evtx, "Evtx", log_of([Rec(1), Rec(2, ok=False), Rec(3)]))
    notes = []
    evs = parse_sysmon_evtx("some.evtx", notes)
    assert [e.path for e in evs] == ["C:\\f1.txt", "C:\\f3.txt"]        # reading went on past record 2
    assert "1 of 3 records could not be decoded" in notes[0] and "KeyError" in notes[0]

    monkeypatch.setattr(evtx, "Evtx", log_of([]))
    notes = []
    assert parse_sysmon_evtx("empty.evtx", notes) == []
    assert "no records at all" in notes[0] and "Sysmon64a.exe" in notes[0]


def test_atomic_temp_files_link_to_the_real_file():
    """Seen on Windows 11 with Sysmon: Claude Code writes vss_check.txt.tmp.<pid>.<hex> and renames it, and
    Sysmon logs only the temporary file's creation. That is still the write to vss_check.txt."""
    from tooltrace.correlate import atomic_target, path_score
    assert atomic_target("C:\\p\\src\\vss_check.txt.tmp.2548.76552825ba22") == "C:\\p\\src\\vss_check.txt"
    assert atomic_target("C:\\d\\tt\\.cowork_check.txt.8672.xm33d8.tmp") == "C:\\d\\tt\\cowork_check.txt"
    assert atomic_target("C:\\d\\notes.tmp") is None and atomic_target("C:\\d\\a.txt") is None
    ev = HostEvent(id="s", timestamp=T, kind="create", path="C:\\p\\src\\vss_check.txt.tmp.2548.76552825ba22",
                   name="vss_check.txt.tmp.2548.76552825ba22")
    assert path_score(["C:\\p\\src\\vss_check.txt"], ev) == 0.9
    assert path_score(["C:\\p\\src\\other.txt"], ev) == 0.0
    call = ToolCall(id="w", app="claude_code", tool="Write", arguments={"file_path": "C:\\p\\src\\vss_check.txt"},
                    timestamp=T, result_timestamp=T + timedelta(seconds=9))
    ev.timestamp = T + timedelta(seconds=8)
    links, _ = correlate([call], [ev], [AppResult(app="claude_code", installed=True)])
    assert links and links[0].tool_call_id == "w"


def test_log_cut_short_is_reported(monkeypatch):
    """Seen with a real Sysmon log cut partway: python-evtx read 85 of 200 events and raised nothing.
    The header's chunk count shows the rest is missing."""
    import pytest
    evtx = pytest.importorskip("Evtx.Evtx")
    from tooltrace.host.sysmon import parse_sysmon_evtx

    class Rec:
        def record_num(self):
            return 1

        def xml(self):
            return xml(11, UtcTime="2026-10-05 10:00:05.000", ProcessGuid="{A}", TargetFilename="C:\\a.txt")

    class Chunk:
        def records(self):
            yield Rec()

    monkeypatch.setattr(evtx, "Evtx", fake_log([Chunk(), Chunk()], chunk_count=5))
    notes = []
    assert len(parse_sysmon_evtx("cut.evtx", notes)) == 2
    assert "ends after chunk 2 of the 5" in notes[0]
