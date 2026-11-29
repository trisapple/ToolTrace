"""ToolTrace command-line interface."""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
import sys
from pathlib import Path

from .correlate import WEIGHTS, Settings
from .evidence import Evidence, parse_timestamp
from .host.fsutil import parse_tz
from .pipeline import COLLECTORS, HostInputs, collect_apps, run


def _tz_arg(spec: str) -> str:
    try:
        parse_tz(spec)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None
    return spec


def _host_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("host evidence (all optional, repeatable)")
    g.add_argument("--fsutil-usn", action="append", default=[], metavar="CSV",
                   help="change journal from Windows' built-in 'fsutil usn readjournal C: csv' (no extra software)")
    g.add_argument("--tz", default="local", metavar="ZONE", type=_tz_arg,
                   help="time zone of the machine that ran fsutil: 'local' (default), 'UTC', or an offset like +08:00")
    g.add_argument("--usn", action="append", default=[], metavar="FILE",
                   help="raw $UsnJrnl:$J stream extracted from the image")
    g.add_argument("--mftecmd-j", action="append", default=[], metavar="CSV",
                   help="MFTECmd CSV export of $J (gives full paths)")
    g.add_argument("--pecmd", action="append", default=[], metavar="CSV",
                   help="PECmd CSV (timeline or main output) for Prefetch run times")
    g.add_argument("--sysmon", action="append", default=[], metavar="EVTX",
                   help="Sysmon Operational .evtx (needs python-evtx)")
    p.add_argument("--apps", help="comma-separated applications: claude, chatgpt "
                                  f"(or individual parts: {', '.join(COLLECTORS)})")
    p.add_argument("--snapshot", action="append", default=[], metavar="DIR@TIME",
                   help="earlier copy of the volume (e.g. mounted shadow copy) and when it was taken, "
                        "for approval-policy history")
    p.add_argument("--window", type=float, default=30.0,
                   help="seconds after a call to look for effects when no result time exists (default 30)")


def _inputs(a) -> HostInputs:
    return HostInputs(usn_j=a.usn, mftecmd_j=a.mftecmd_j, pecmd=a.pecmd, sysmon=a.sysmon,
                      fsutil_usn=a.fsutil_usn, tz=a.tz)


def _snapshots(a) -> list:
    out = []
    for spec in a.snapshot:
        path, sep, when = spec.rpartition("@")
        if not sep:
            raise SystemExit(f"--snapshot needs DIR@TIME, got {spec!r}")
        ts = parse_timestamp(when)
        if ts is None:
            raise SystemExit(f"could not parse snapshot time {when!r}")
        out.append((ts, Path(path).name, path))
    return out


def _run(a, settings: Settings | None = None):
    apps = [x.strip() for x in a.apps.split(",")] if a.apps else None
    return run(a.root, _inputs(a), apps, _snapshots(a), settings or Settings(window=a.window))


def cmd_analyze(a) -> int:
    from .report import write_all
    case = _run(a)
    paths = write_all(case, a.out)
    linked = len({l.tool_call_id for l in case.links})
    print(f"Tool calls: {len(case.calls)}  linked to host: {linked}  host events: {len(case.events)}  "
          f"findings: {len(case.findings)}")
    for k, v in paths.items():
        print(f"  {k:5} {v}")
    return 0


def format_locate(ev: Evidence, apps) -> str:
    """Text listing of which artifacts exist (shared by the command line and the window)."""
    out = []
    profiles = ev.user_profiles()
    out.append(f"Evidence root: {ev.root}\nDrive root:    {ev.drive_root}\n"
               f"User profiles: {', '.join(p.name for p in profiles) or 'none found'}\n")
    for r in apps:
        out.append(f"== {r.app}: {'FOUND' if r.installed else 'not found'}")
        if r.installed:
            from .apps.versions import summary
            out.append(f"   version    {summary(r)}")
        for loc in r.locations:
            out.append(f"   location   {loc}")
        for c in r.config_files:
            out.append(f"   config     {c}")
        for s in r.servers:
            approval = s.approval_default or s.app_approval or "-"
            out.append(f"   server     {s.name}: {s.command} {' '.join(s.args)} (approval: {approval}"
                       f"{', tool overrides: ' + json.dumps(s.tool_approvals) if s.tool_approvals else ''})")
        out.append(f"   records    {len(r.record_files)} file(s), {len(r.tool_calls)} tool call(s)")
        for s in r.sessions:
            extra = f", permission mode {s['permission_mode']}" if s.get("permission_mode") else ""
            out.append(f"   session    {s['id']} ({s['mode']}{extra}) folders: {', '.join(s['folders'])}")
        for t in r.trusted_folders:
            out.append(f"   trusted    {t['path']}")
        for o in r.outputs:
            out.append(f"   output     {o['path']} ({o['size']} bytes, modified {o['modified']:%Y-%m-%d %H:%M:%S} UTC)")
        for h in r.permission_hints[:10]:
            out.append(f"   permission {h['file']} :: {h['key']} = {h['value']}")
        for n in r.notes:
            out.append(f"   note       {n}")
        out.append("")
    out.append("Files read (SHA-256):")
    for m in ev.manifest.values():
        out.append(f"   {m.sha256[:16]}...  {m.path}")
    return "\n".join(out)


def cmd_locate(a) -> int:
    """Report which artifacts exist. Intended for the feasibility study."""
    ev = Evidence(a.root)
    apps = collect_apps(ev, [x.strip() for x in a.apps.split(",")] if a.apps else None)
    print(format_locate(ev, apps))
    return 0


def cmd_gui(a) -> int:
    from .gui import main as gui_main
    return gui_main()


def cmd_evaluate(a) -> int:
    from .evaluate import load_truth, score
    truth = load_truth(a.truth)
    runs = [("full", Settings(window=a.window))]
    if a.ablation:
        runs += [(f"without {k}", Settings(window=a.window, disabled=frozenset({k}))) for k in WEIGHTS]
    print(f"{'configuration':18} {'TP':>3} {'FP':>3} {'FN':>3} {'prec':>6} {'recall':>6} {'F1':>6} {'approval':>9}")
    results = {}
    for name, st in runs:
        case = _run(a, st)
        s = score(case, truth, a.tolerance)
        results[name] = s.__dict__ | {"approval_accuracy": round(s.approval_accuracy, 3)}
        print(f"{name:18} {s.tp:>3} {s.fp:>3} {s.fn:>3} {s.precision:>6} {s.recall:>6} {s.f1:>6} "
              f"{s.approval_correct:>4}/{s.approval_total:<4}")
        if name == "full":
            full_case_all = replace(case, links=list(case.links))
            case.links = [l for l in case.links if l.level == "high"]
            h = score(case, truth, a.tolerance)
            results["full (high only)"] = h.__dict__
            print(f"{'  high links only':18} {h.tp:>3} {h.fp:>3} {h.fn:>3} {h.precision:>6} {h.recall:>6} {h.f1:>6}")
            full_case = case
    from .evaluate import step_results
    steps = step_results(full_case_all, truth, a.tolerance)
    results["steps"] = steps
    judged = [r for r in steps if r["result"] != "skipped"]
    print(f"\nSteps: {sum(r['result'] == 'pass' for r in judged)} of {len(judged)} pass"
          + (f", {len(steps) - len(judged)} skipped" if len(steps) > len(judged) else ""))
    for r in steps:
        print(f"  {r['step']:>3} {r['result'].upper():7} {r['actor']:6} {r['app'] or '-':12} {r['detail']}")
    if a.timeline:
        from .baselines import parse_timeline, timeline_baselines
        events = [e for t in a.timeline for e in parse_timeline(t)]
        print(f"\nTimeline baseline ({len(events)} file events from {', '.join(a.timeline)}), "
              f"using the {len(full_case.calls)} tool calls ToolTrace recovered")
        for name, r in timeline_baselines(full_case, events, truth, a.tolerance, a.window).items():
            results[name] = r
            print(f"{name:34} {r['tp']:>3} {r['fp']:>3} {r['fn']:>3} {r['precision']:>6} {r['recall']:>6} {r['f1']:>6}")
    if a.json:
        Path(a.json).write_text(json.dumps(results, indent=2))
    return 0


def cmd_compare_artifacts(a) -> int:
    from .baselines import compare_artifacts, read_path_list
    ev = Evidence(a.root)
    collect_apps(ev, [x.strip() for x in a.apps.split(",")] if a.apps else None)
    other = read_path_list(a.other)
    rows = compare_artifacts(ev.manifest.values(), other)
    print(f"Application record files: ToolTrace read {len(ev.manifest)}, {a.name} reported {len(other)}\n")
    print(f"{'application':16} {'both':>6} {'ToolTrace only':>15} {a.name + ' only':>18}")
    for app, r in rows.items():
        print(f"{app:16} {r['both']:>6} {r['tooltrace_only']:>15} {r['other_only']:>18}")
        for ex in r["examples_other_only"]:
            print(f"    {a.name} only: {ex}")
    if a.json:
        Path(a.json).write_text(json.dumps({"tooltrace": len(ev.manifest), a.name: len(other), "apps": rows},
                                           indent=2))
    return 0


def cmd_demo(a) -> int:
    from .demo import build
    from .report import write_all
    built = build(a.out)
    ns = argparse.Namespace(root=built["root"], usn=[], mftecmd_j=[built["mftecmd_j"]], pecmd=[], sysmon=[],
                            fsutil_usn=[], tz="local",
                            apps=None, snapshot=[built["snapshot"]], window=30.0)
    case = _run(ns)
    paths = write_all(case, str(Path(a.out) / "output"))
    print(f"Demo evidence: {built['root']}")
    print(f"Tool calls: {len(case.calls)}  links: {len(case.links)}  findings: {len(case.findings)}")
    print(f"Report: {paths['html']}")
    print("\nTry evaluation against the demo ground truth:")
    print(f'  tooltrace evaluate "{built["root"]}" --mftecmd-j "{built["mftecmd_j"]}" '
          f'--snapshot "{built["snapshot"]}" --truth "{built["truth"]}" --ablation')
    return 0


def cmd_bench(a) -> int:
    from .bench import format_results, run_bench, scale_test
    if a.scale:
        sizes = [int(x) for x in a.scale.split(",")]
        rows = scale_test(sizes, a.seed, a.keep)
        print(f"{'journal records':>16} {'host events':>12} {'tool calls':>10} {'links':>6} {'seconds':>8} {'records/s':>10}")
        for r in rows:
            print(f"{r['journal_records']:>16} {r['host_events']:>12} {r['tool_calls']:>10} {r['links']:>6} "
                  f"{r['seconds']:>8} {r['records_per_second']:>10}")
        if a.json:
            Path(a.json).write_text(json.dumps(rows, indent=2))
        return 0

    def progress(i, n):
        print(f"\r  case {i}/{n}", end="", file=sys.stderr, flush=True)
    results = run_bench(a.cases, a.seed, a.keep, not a.no_ablation, None if a.quiet else progress)
    if not a.quiet:
        print(file=sys.stderr)
    print(format_results(results))
    if a.json:
        Path(a.json).write_text(json.dumps(results, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tooltrace", description="Post-hoc forensic recovery of AI tool use "
                                "from desktop LLM applications.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("analyze", help="run the full pipeline and write a report")
    s.add_argument("root", help="mounted image root or KAPE-style collection folder")
    s.add_argument("-o", "--out", default="tooltrace_out", help="output folder (default tooltrace_out)")
    _host_args(s)
    s.set_defaults(func=cmd_analyze)

    s = sub.add_parser("locate", help="list which application artifacts exist (feasibility check)")
    s.add_argument("root")
    s.add_argument("--apps", help="comma-separated applications: claude, chatgpt")
    s.set_defaults(func=cmd_locate)

    s = sub.add_parser("evaluate", help="score output against a ground-truth CSV")
    s.add_argument("root")
    s.add_argument("--truth", required=True, help="ground-truth CSV")
    s.add_argument("--tolerance", type=float, default=60.0, help="seconds (default 60)")
    s.add_argument("--ablation", action="store_true", help="also run with each correlation signal removed")
    s.add_argument("--json", help="write scores to this JSON file")
    s.add_argument("--timeline", action="append", default=[], metavar="CSV",
                   help="also score a timeline exported from Autopsy, Plaso or Timesketch (times in UTC) "
                        "as the baseline an examiner would have without ToolTrace")
    _host_args(s)
    s.set_defaults(func=cmd_evaluate)

    s = sub.add_parser("compare-artifacts",
                       help="compare the record files ToolTrace reads with another tool's export (e.g. LangurTrace)")
    s.add_argument("root")
    s.add_argument("--other", required=True, metavar="FILE",
                   help="text or CSV export of the other tool; every Windows path in it counts as a reported file")
    s.add_argument("--name", default="other", help="the other tool's name for the table (e.g. LangurTrace)")
    s.add_argument("--apps", help="comma-separated applications: claude, chatgpt")
    s.add_argument("--json", help="write the comparison to this JSON file")
    s.set_defaults(func=cmd_compare_artifacts)

    s = sub.add_parser("gui", help="open the ToolTrace window")
    s.set_defaults(func=cmd_gui)

    s = sub.add_parser("demo", help="build a synthetic case and analyse it")
    s.add_argument("-o", "--out", default="tooltrace_demo")
    s.set_defaults(func=cmd_demo)

    s = sub.add_parser("bench", help="run the synthetic benchmark with exact ground truth")
    s.add_argument("--cases", type=int, default=40, help="number of generated cases (default 40)")
    s.add_argument("--seed", type=int, default=1, help="first random seed (default 1)")
    s.add_argument("--json", help="write all scores to this JSON file")
    s.add_argument("--keep", metavar="DIR", help="keep the generated evidence in this folder")
    s.add_argument("--no-ablation", action="store_true", help="skip the runs with one signal switched off")
    s.add_argument("--quiet", action="store_true", help="do not print progress")
    s.add_argument("--scale", metavar="N,N,...", help="instead, time one case padded with N unrelated journal records")
    s.set_defaults(func=cmd_bench)
    return p


def _hide_own_console() -> None:
    """Hide the console window if it was opened just for this program (double-clicked).

    tooltrace.exe is a console program so that it works from a command prompt. When it
    is double-clicked, Windows opens a console window for it, and this hides it. A console
    shared with a shell (started from cmd or PowerShell) is left alone.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes
        import os
        kernel32 = ctypes.windll.kernel32
        hwnd = kernel32.GetConsoleWindow()
        if not hwnd:
            return
        pids = (ctypes.c_uint32 * 16)()
        n = kernel32.GetConsoleProcessList(pids, 16)
        # The one-file executable runs as two processes: a launcher and its child.
        own = {os.getpid(), os.getppid()}
        if 0 < n <= 16 and all(pids[i] in own for i in range(n)):
            ctypes.windll.user32.ShowWindow(hwnd, 0)  # SW_HIDE
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    if argv is None and len(sys.argv) == 1:
        # Started with no arguments (e.g. double-clicked): open the window if possible.
        try:
            from .gui import main as gui_main
        except ImportError:
            pass
        else:
            _hide_own_console()
            return gui_main()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
