import os
import sys

import pytest

tk = pytest.importorskip("tkinter")


def test_target_formatting():
    from tooltrace.gui import _target
    assert _target({"file_path": "C:\\a.txt", "content": "x"}) == "C:\\a.txt"
    assert _target({"command": "x" * 100}).endswith("...")
    assert _target({}) == ""


def test_time_zone_list():
    from tooltrace.gui import _tz_choices, _tz_value
    from tooltrace.host.fsutil import parse_tz
    choices = _tz_choices()
    assert choices[0].startswith("local (UTC") and "+08:00" in choices and "UTC" in choices
    for c in choices:
        parse_tz(_tz_value(c))                   # every entry is a zone the analysis accepts
    assert _tz_value(choices[0]) == "local" and _tz_value("+05:45") == "+05:45"


@pytest.mark.skipif(os.name != "nt" and sys.platform != "darwin" and not os.environ.get("DISPLAY"),
                    reason="needs a display")
def test_window_analyzes_demo(tmp_path):
    from tooltrace.demo import build
    from tooltrace.gui import ToolTraceApp
    demo = build(str(tmp_path / "demo"))
    root = tk.Tk()
    try:
        app = ToolTraceApp(root)
        app.root_var.set(demo["root"])
        app.out_var.set(str(tmp_path / "report"))
        app._analyze()
        for _ in range(200):
            root.update()
            if app.case is not None:
                break
            root.after(50)
        assert app.case is not None
        assert len(app.calls_tree.get_children()) == len(app.case.calls)
        # The Claude app's own UI calls are hidden by default and come back when the box is unticked.
        from tooltrace.model import ToolCall
        n = len(app.case.calls)
        app.case.calls.append(ToolCall(id="ui", app="claude_code", tool="update_plan", server="ccd_turn",
                                       arguments={"items": []}, timestamp=app.case.calls[-1].timestamp))
        app._fill_calls()
        assert len(app.calls_tree.get_children()) == n
        assert app.hide_ui_check.cget("text") == "Hide app UI calls (1)"
        app.hide_ui_var.set(False)
        app._fill_calls()
        assert len(app.calls_tree.get_children()) == n + 1
        ui_row = app.calls_tree.get_children()[-1]
        app.calls_tree.selection_set(ui_row)
        root.update()
        assert "changes no files" in app.details.get("1.0", "end")
        app.case.calls.pop()
        app._fill_calls()
        first = app.calls_tree.get_children()[0]
        app.calls_tree.selection_set(first)
        root.update()
        assert "Approval" in app.details.get("1.0", "end")
        # A call that was allowed but then failed says so, apart from its approval.
        app.case.calls.append(ToolCall(id="fail", app="chatgpt", tool="exec", arguments={"command": "x", "exit_code": 1},
                                       timestamp=app.case.calls[-1].timestamp, is_error=True,
                                       result="Access to the path is denied."))
        app._fill_calls()
        fail_row = app.calls_tree.get_children()[-1]
        assert "failed" in app.calls_tree.item(fail_row, "tags")
        app.calls_tree.selection_set(fail_row)
        root.update()
        text = app.details.get("1.0", "end")
        assert "Failed (exit 1)" in text and "Access to the path is denied." in text
        app.case.calls.pop()
        app._fill_calls()
        first = app.calls_tree.get_children()[0]
        # Analyze writes nothing; Save report does.
        assert not (tmp_path / "report").exists()
        app._save_report()
        for _ in range(200):
            root.update()
            if app.report_path:
                break
            root.after(50)
        assert (tmp_path / "report" / "report.html").is_file()
        # Cut-off text ends in "..." and fits its column.
        tree = app.calls_tree
        tree.column("target", width=120)
        app._render_rows(tree)
        shown = tree.item(first, "values")[list(tree["columns"]).index("target")]
        assert shown.endswith("...") and app._text_w(shown) <= 120
    finally:
        root.destroy()


def test_theme_override(monkeypatch):
    from tooltrace.gui import _prefers_dark
    monkeypatch.setenv("TOOLTRACE_THEME", "dark")
    assert _prefers_dark() is True
    monkeypatch.setenv("TOOLTRACE_THEME", "light")
    assert _prefers_dark() is False


def test_theme_pixel_sizes_scale():
    from fractions import Fraction
    from tooltrace.gui import _scale_tcl_pixels
    script = "image $I(x) -width 26 -border {0 3} -padding {8 2 8 3} -borderwidth 1 -width $w -size -12"
    assert _scale_tcl_pixels(script, Fraction(3, 2)) == (
        "image $I(x) -width 39 -border {0 4} -padding {12 3 12 4} -borderwidth 1 -width $w -size -12")
