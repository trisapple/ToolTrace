from datetime import datetime

from tooltrace.evaluate import load_truth, score
from tooltrace.evidence import parse_timestamp
from tooltrace.pipeline import HostInputs, run
from tooltrace.report import write_all


def _snap(demo):
    path, _, when = demo["snapshot"].rpartition("@")
    return [(parse_timestamp(when), "vss1", path)]


def _run(demo, snapshots=True):
    return run(demo["root"], HostInputs(mftecmd_j=[demo["mftecmd_j"]]), None,
               _snap(demo) if snapshots else [])


def test_collects_all_three_apps(demo_case):
    case = _run(demo_case)
    assert {r.app for r in case.apps if r.installed} == {"chatgpt", "claude_desktop", "cowork",
                                                          "claude_code"}
    tools = sorted((c.app, c.tool) for c in case.calls)
    assert tools == [("chatgpt", "delete_file"), ("chatgpt", "move_file"), ("chatgpt", "write_file"),
                     ("claude_code", "Bash"), ("claude_code", "Write"),
                     ("claude_desktop", "write_file"), ("cowork", "Write")]
    codex = next(r for r in case.apps if r.app == "chatgpt")
    assert codex.servers[0].approval_default == "auto"
    assert codex.servers[0].tool_approvals == {"delete_file": "prompt"}


def test_links_and_confidence(demo_case):
    case = _run(demo_case)
    events = {e.id: e for e in case.events}
    by_call = {}
    for l in case.links:
        by_call.setdefault(l.tool_call_id, []).append(l)
    move = next(c for c in case.calls if c.tool == "move_file")
    assert events[by_call[move.id][0].event_id].kind == "rename"
    claude = next(c for c in case.calls if c.app == "claude_desktop")
    levels = sorted(l.level for l in by_call[claude.id])
    assert levels == ["high"]      # the later human edit falls outside the call's window: not linked


def test_approval_history_uses_snapshot(demo_case):
    first = lambda case: next(a for a in case.approvals if a.tool_call_id == "chatgpt:call_a1")
    with_snap = _run(demo_case, snapshots=True)
    assert first(with_snap).label == "approved_individually"
    assert "snapshot" in first(with_snap).basis
    without = _run(demo_case, snapshots=False)
    assert first(without).label == "undetermined"
    labels = {a.tool_call_id: a.label for a in with_snap.approvals}
    assert labels["chatgpt:call_b2"] == "auto_approved"
    assert labels["chatgpt:call_c3"] == "approved_individually"
    assert labels["claude_code:toolu_w1"] == "auto_approved"         # allow rule Write(src/**)
    assert labels["claude_code:toolu_b2"] == "approved_individually" # defaultMode default
    assert labels["cowork:toolu_cw1"] == "scheduled"


def test_consistency_findings(demo_case):
    kinds = {f.kind for f in _run(demo_case).findings}
    assert {"record_deleted", "unconfirmed_effect", "sequence_gap", "chain_break"} <= kinds


def test_report_and_evaluation(demo_case, tmp_path):
    case = _run(demo_case)
    paths = write_all(case, str(tmp_path))
    html = open(paths["html"], encoding="utf-8").read()
    assert "ToolTrace report" in html and "move_file" in html
    s = score(case, load_truth(demo_case["truth"]))
    assert (s.tp, s.fp, s.fn) == (6, 0, 0)
    assert s.approval_correct == s.approval_total == 6


def test_cowork_sandbox_paths_are_mapped_to_host(demo_case):
    case = _run(demo_case)
    cw = next(c for c in case.calls if c.app == "cowork")
    assert cw.arguments["file_path"] == "C:\\Users\\alex\\Documents\\Reports\\summary.md"
    assert cw.initiated_by == "scheduled"
    assert any(l.tool_call_id == cw.id and l.level == "high" for l in case.links)


def test_no_host_evidence_is_reported(demo_case):
    case = run(demo_case["root"], HostInputs())
    assert not case.links
    assert any(f.kind == "no_host_evidence" for f in case.findings)
    assert isinstance(case.generated, datetime)


def test_cowork_cloud_session_layout(demo_case):
    case = _run(demo_case)
    cw = next(r for r in case.apps if r.app == "cowork")
    assert cw.sessions[0]["id"] == "session_01DemoCloudSession" and cw.sessions[0]["mode"] == "remote"
    assert cw.trusted_folders[0]["path"] == "C:\\Users\\alex\\Desktop\\Test"
    assert cw.outputs[0]["path"].endswith("Claude outputs\\plan.docx")
    out = next(f for f in case.findings if f.kind == "agent_output" and "plan.docx" in f.message)
    assert "journal create" in out.message and out.evidence == ["j:1009"]
    assert any(f.kind == "agent_session" and "vendor" in f.message for f in case.findings)


def test_step_results_agree_with_scores(demo_case):
    from tooltrace.evaluate import step_results
    case = _run(demo_case)
    truth = load_truth(demo_case["truth"])
    steps = step_results(case, truth)
    assert len(steps) == len(truth)
    # The demo case scores 6/6 with every approval right, so every tool step passes.
    tools = [r for r in steps if r["actor"] == "tool"]
    assert len(tools) == 6 and all(r["result"] == "pass" for r in tools)
    assert all(r["detail"] for r in steps)


def test_unreadable_profile_is_skipped_with_a_note(tmp_path):
    # On a live system a normal user may not read other profiles, such as ChatGPT's CodexSandboxOffline.
    import os
    import sys
    import pytest
    from tooltrace.evidence import Evidence
    from tooltrace.pipeline import collect_apps
    if sys.platform == "win32" or os.geteuid() == 0:
        pytest.skip("needs POSIX permissions and a non-root user")
    (tmp_path / "Users" / "alex" / "AppData" / "Local").mkdir(parents=True)
    closed = tmp_path / "Users" / "CodexSandboxOffline" / "AppData" / "Local"
    (closed / "Packages").mkdir(parents=True)
    closed.chmod(0)
    try:
        ev = Evidence(tmp_path)
        apps = collect_apps(ev)
        assert [p.name for p in ev.user_profiles()] == ["alex"]
        assert any("CodexSandboxOffline" in n and "administrator" in n for n in apps[0].notes)
    finally:
        closed.chmod(0o755)


def test_protected_file_does_not_stop_the_analysis(tmp_path, monkeypatch):
    """On a live system Windows refuses even to look at some files (WinError 5): skip them, do not crash."""
    from datetime import datetime, timezone
    from pathlib import Path

    from tooltrace.correlate import content_score
    from tooltrace.evidence import Evidence
    from tooltrace.model import HostEvent, ToolCall

    (tmp_path / "Users").mkdir()
    (tmp_path / "Windows").mkdir()
    real_is_file = Path.is_file

    def is_file(self):
        if self.name == "locked.etl":
            raise PermissionError(13, "Access is denied", str(self))
        return real_is_file(self)

    monkeypatch.setattr(Path, "is_file", is_file)
    t = datetime(2026, 11, 29, tzinfo=timezone.utc)
    call = ToolCall(id="c", app="claude_code", tool="Write", arguments={"file_path": "x", "content": "hi"},
                    timestamp=t)
    event = HostEvent(id="e", timestamp=t, kind="modify", path="C:\\Windows\\locked.etl")
    assert content_score(call, event, Evidence(tmp_path)) is None
