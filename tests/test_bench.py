"""Exclusive attribution, the agent-data filter, and a small run of the synthetic benchmark."""
from datetime import datetime, timedelta, timezone

from tooltrace.apps.base import AppResult
from tooltrace.bench import generate, run_bench, score_pairs
from tooltrace.correlate import Settings, correlate
from tooltrace.model import HostEvent, ToolCall

T = datetime(2026, 10, 5, 10, 0, tzinfo=timezone.utc)


def _call(cid, seconds, path, result=1.0):
    return ToolCall(id=cid, app="chatgpt", server="filesystem", tool="write_file", arguments={"path": path},
                    timestamp=T + timedelta(seconds=seconds),
                    result_timestamp=T + timedelta(seconds=seconds + result))


def test_event_inside_another_calls_window_is_not_claimed():
    p = "C:\\Users\\alex\\Documents\\notes.txt"
    first, second = _call("a", 0, p), _call("b", 25, p)
    events = [HostEvent(id="e1", timestamp=T + timedelta(seconds=0.5), kind="create", path=p),
              HostEvent(id="e2", timestamp=T + timedelta(seconds=25.5), kind="modify", path=p)]
    links, _ = correlate([first, second], events, [])
    got = {(l.tool_call_id, l.event_id): l for l in links}
    assert got[("a", "e1")].level == "high" and got[("b", "e2")].level == "high"
    assert ("a", "e2") not in got and ("b", "e1") not in got
    old, _ = correlate([first, second], events, [], settings=Settings(disabled=frozenset({"exclusive"})))
    assert {(l.tool_call_id, l.event_id) for l in old} >= {("a", "e2"), ("b", "e1")}


def test_later_change_to_same_file_is_downgraded():
    p = "C:\\Users\\alex\\Documents\\notes.txt"
    events = [HostEvent(id="tool", timestamp=T + timedelta(seconds=0.4), kind="create", path=p),
              HostEvent(id="human", timestamp=T + timedelta(seconds=6), kind="modify", path=p)]
    links, _ = correlate([_call("a", 0, p)], events, [])
    assert [l.event_id for l in links] == ["tool"]


def test_agent_bookkeeping_is_ignored():
    proc = HostEvent(id="p", timestamp=T - timedelta(minutes=1), kind="process", process="C:\\Users\\a\\.local\\bin\\claude.exe",
                     process_guid="cc", reasons=["ProcessCreate"])
    book = HostEvent(id="todo", timestamp=T + timedelta(seconds=0.5), kind="create",
                     path="C:\\Users\\a\\.claude\\todos\\x.json", process=proc.process, process_guid="cc")
    call = ToolCall(id="w", app="claude_code", tool="Write", arguments={"file_path": "C:\\Users\\a\\p\\x.py"},
                    timestamp=T, result_timestamp=T + timedelta(seconds=1))
    app = AppResult(app="claude_code", installed=True)
    assert correlate([call], [proc, book], [app])[0] == []
    with_book, _ = correlate([call], [proc, book], [app], settings=Settings(disabled=frozenset({"agent_data"})))
    assert [l.event_id for l in with_book] == ["todo"]


def test_generator_ground_truth(tmp_path):
    truth = generate(3, tmp_path / "c", tampered=False)
    assert truth.expected and truth.effect_calls and not truth.tampers
    assert all(o.cause in truth.effect_calls | {"human", "app"} for o in truth.ops)
    assert score_pairs(truth, []).found == 0


def test_small_benchmark_run(tmp_path):
    r = run_bench(cases=4, seed=11, keep=str(tmp_path / "bench"), ablation=False)
    assert r["cases"]["cases"] == 4 and r["cases"]["tampered cases"] == 2
    for cond in ("fsutil", "mftecmd", "mftecmd+sysmon"):
        high = r["linking"][cond]["ToolTrace high only"]
        assert high["precision"] >= 0.9 and high["recall"] >= 0.9
        assert r["approval"][cond]["all"]["correct"] == r["approval"][cond]["all"]["total"]
        assert r["false_alarms"][cond]["tamper_findings"] == 0
        for kind, v in r["tampering"][cond].items():
            assert v["detected"] == v["injected"], kind
    # Every application record file the generator wrote is read.
    c = r["cases"]
    assert c["artifact files written"] > 0 and c["artifact files found"] == c["artifact files written"]
