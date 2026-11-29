"""Grade a folder written by verify_real_evidence.ps1: PASS, FAIL or SKIP for each real-evidence check.

    python scripts/check_real_evidence.py cases/verify01

Runs on any computer with this repository (Sysmon checks need python-evtx). Every check compares what
ToolTrace reads with what the Windows script recorded at the time: the marker files it wrote and when,
the shadow copy it took, and the writes you made in Claude. Writes results.md and a full report into
the folder, and exits with 1 if any check fails.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from tooltrace.apps import claude_code, versions  # noqa: E402
from tooltrace.apps.base import is_app_ui_call  # noqa: E402
from tooltrace.evidence import parse_timestamp  # noqa: E402
from tooltrace.host import eztools, fsutil, sysmon, usn  # noqa: E402
from tooltrace.pipeline import HostInputs, journal_kind, run  # noqa: E402

SLACK = timedelta(seconds=3)   # marker time is recorded just after the write; fsutil keeps whole seconds


class Report:
    def __init__(self):
        self.rows: list[tuple[str, str, str]] = []

    def add(self, check: str, status: str, detail: str):
        self.rows.append((check, status, detail))
        print(f"{status:5} {check}: {detail}")

    def markdown(self) -> str:
        out = ["| Check | Result | Detail |", "|---|---|---|"]
        out += [f"| {c} | {s} | {d.replace('|', '/')} |" for c, s, d in self.rows]
        return "\n".join(out) + "\n"


def match_markers(events, markers, need_path=False, process=None):
    """For each marker, the time ToolTrace gives its creation, or why none matched."""
    found = []
    for m in markers:
        path = m["path"].lower()
        name = path.rsplit("\\", 1)[-1]
        when = parse_timestamp(m["written_utc"])
        cands = [e for e in events if e.kind in ("create", "modify") and (e.name or "").lower() == name
                 and (not need_path or (e.path or "").lower() == path)
                 and (process is None or (e.process or "").lower().endswith(process))]
        near = [e for e in cands if when - SLACK - timedelta(seconds=2) <= e.timestamp <= when + SLACK]
        if near:
            found.append((name, min(near, key=lambda e: abs(e.timestamp - when)).timestamp - when, None))
        else:
            got = ", ".join(sorted({e.timestamp.isoformat() for e in cands})[:3]) or "no record of it"
            found.append((name, None, f"expected about {when.isoformat()}, found {got}"))
    return found


def summarise(found) -> tuple[bool, str]:
    ok = all(d is not None for _, d, _ in found)
    parts = [f"{n} {d.total_seconds():+.1f}s" if d is not None else f"{n}: {why}" for n, d, why in found]
    return ok, "; ".join(parts)


def first_stamp(path: Path) -> str:
    """The raw 'Time stamp' text of the last record, to show the date format fsutil wrote.

    The last record, not the first: fsutil can write its first rows in the old format when the
    region changes as the export starts, so the end of the file shows the region it settled on.
    """
    import csv
    data = path.read_bytes()
    wide = b"\x00" in data[:200]
    enc = "utf-16" if wide else "utf-8-sig"
    head = data[:200000].decode(enc, errors="replace").splitlines()
    start = next((i for i, line in enumerate(head) if line.startswith("Usn,")), None)
    if start is None:
        return "?"
    columns = next(csv.reader([head[start]]))
    if "Time stamp" not in columns:
        return "?"
    tail = data[-200000:]
    if wide and len(tail) % 2:
        tail = tail[1:]
    lines = tail.decode("utf-16-le" if wide else "utf-8", errors="replace").splitlines()[1:]
    at = columns.index("Time stamp")
    # Data rows can be shorter than the header (no extent columns), so only the Usn is checked.
    for row in csv.reader(reversed([line for line in lines if line.strip()])):
        if len(row) > at and row[0].strip().isdigit():
            return row[at]
    return "?"


def check_regions(base: Path, info: dict, rep: Report):
    exports = info.get("fsutil_exports") or []
    if not exports:
        return rep.add("fsutil regions", "SKIP", info.get("steps", {}).get("regions", "not run"))
    tz = info["time_zone"]["offset_now"]
    times_by_export, formats = {}, {}
    for ex in exports:
        p = base / "extra" / ex["file"]
        name = f"fsutil {ex['culture']}"
        if not p.is_file() or p.stat().st_size == 0:
            rep.add(name, "FAIL", f"{p.name} is missing or empty")
            continue
        kind = journal_kind(str(p))
        meta = {}
        evs = fsutil.parse_fsutil_csv(str(p), tz, info=meta)
        formats[ex["culture"]] = first_stamp(p)
        ok, detail = summarise(match_markers(evs, info["markers"]))
        times_by_export[ex["culture"]] = [e.timestamp for e in evs if (e.name or "").startswith("verify_marker_")]
        rep.add(name, "PASS" if ok and kind == "fsutil" else "FAIL",
                f"written as '{formats[ex['culture']]}', recognised as {kind}, dates read as {meta.get('dates')}; "
                f"markers {detail}")
    if len(set(formats.values())) > 1:
        rep.add("fsutil follows the region", "INFO", "yes: " + ", ".join(f"{c} '{f}'" for c, f in formats.items()))
    elif formats:
        rep.add("fsutil follows the region", "INFO",
                "no: every export used the same format, so day-first dates may not occur in practice "
                "(or the region change needed a sign-out)")
    same = {tuple(v) for v in times_by_export.values()}
    if len(times_by_export) > 1:
        rep.add("fsutil exports agree", "PASS" if len(same) == 1 else "FAIL",
                "every region gives the same marker times" if len(same) == 1 else "marker times differ by region")


def check_journals(base: Path, info: dict, rep: Report):
    case = base / "case"
    mft = case / "host" / "mftecmd_J.csv"
    kape = case / "kape"
    raw = next((p for p in kape.rglob("*") if p.is_file() and p.name in ("$J", "$UsnJrnl%3A$J", "$UsnJrnl$J")),
               None) if kape.is_dir() else None
    if raw is None:
        rep.add("raw $J", "SKIP", info.get("steps", {}).get("kape", "no $J in case/kape"))
    else:
        kind = journal_kind(str(raw))
        t = time.time()
        try:
            import resource
            before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        except ImportError:
            resource = None
        evs = usn.parse_usn(str(raw))
        mem = ""
        if resource:
            peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            scale = 1 if sys.platform == "darwin" else 1024
            mem = f", peak memory {peak * scale / 1024**2:.0f} MB (was {before * scale / 1024**2:.0f} MB)"
        ok, detail = summarise(match_markers(evs, info["markers"]))
        how = ((info.get("raw_copy") or {}).get("$J") or {}).get("method")
        how = f"copied by copy_ntfs_files.py ({how}), " if how else "copied by KAPE, "
        rep.add("raw $J", "PASS" if ok and kind == "usn" else "FAIL",
                f"{how}{raw.stat().st_size / 1024**2:.0f} MB read in {time.time() - t:.1f}s{mem}, recognised as "
                f"{kind}, {len(evs)} events; markers {detail}")
    if not mft.is_file():
        rep.add("MFTECmd CSV", "SKIP", info.get("steps", {}).get("kape", "no case/host/mftecmd_J.csv"))
    else:
        kind = journal_kind(str(mft))
        evs = eztools.parse_mftecmd_j(str(mft))
        ok, detail = summarise(match_markers(evs, info["markers"], need_path=True))
        rep.add("MFTECmd CSV", "PASS" if ok and kind == "mftecmd" else "FAIL",
                f"recognised as {kind}, {len(evs)} events; markers with full paths {detail}")


def check_sysmon(base: Path, info: dict, rep: Report):
    log = base / "case" / "host" / "sysmon.evtx"
    if not log.is_file():
        return rep.add("Sysmon log", "SKIP", info.get("steps", {}).get("sysmon", "no case/host/sysmon.evtx"))
    notes: list[str] = []
    try:
        evs = sysmon.parse_sysmon_evtx(str(log), notes)
    except RuntimeError as e:
        return rep.add("Sysmon log", "FAIL", str(e))
    if not evs and any("no records at all" in n for n in notes):
        rep.add("Sysmon log", "FAIL", notes[0] + f" (VM: {info.get('architecture', 'architecture not recorded')}, "
                f"script said: {info.get('steps', {}).get('sysmon')})")
    else:
        procs = sum(e.kind == "process" for e in evs)
        ok, detail = summarise(match_markers(evs, info["markers"], need_path=True, process="powershell.exe"))
        hint = ""
        if not ok and evs and not any(e.kind != "process" for e in evs):
            hint = (" The log has no file events at all: its Sysmon configuration may not log .txt files under "
                    "Documents. Reinstall with scripts/sysmon_verify.xml (Sysmon64.exe -c sysmon_verify.xml).")
        rep.add("Sysmon log", "PASS" if ok else "FAIL",
                f"{len(evs)} events ({procs} process starts); markers written by powershell.exe {detail}{hint}"
                + (f" Note: {notes[0][:160]}" if notes else ""))

    other = base / "extra" / "System.evtx"
    if other.is_file():
        try:
            n = len(sysmon.parse_sysmon_evtx(str(other), []))     # with notes, as the analysis reads it
            rep.add("non-Sysmon log refused", "FAIL", f"System.evtx was accepted with {n} events")
        except RuntimeError as e:
            rep.add("non-Sysmon log refused", "PASS" if "has no Sysmon events" in str(e) else "FAIL",
                    str(e).replace(str(other), other.name)[:220])

    # Cut the log partway through a chunk, as a damaged copy would be. The file is preallocated, so count
    # the chunks in use (from the header), not the file size.
    import Evtx.Evtx as evtx
    with evtx.Evtx(str(log)) as f:
        chunks = f.get_file_header().chunk_count()
    if chunks < 2:
        return rep.add("damaged Sysmon log", "SKIP", f"the log has {chunks} chunk(s), too few to cut")
    with tempfile.TemporaryDirectory() as tmp:
        cut = Path(tmp) / "cut.evtx"
        with open(log, "rb") as src, open(cut, "wb") as dst:
            dst.write(src.read(4096 + 65536 * (chunks // 2) + 30000))
        notes: list[str] = []
        try:
            part = sysmon.parse_sysmon_evtx(str(cut), notes)
        except RuntimeError as e:
            return rep.add("damaged Sysmon log", "FAIL", f"refused instead of read in part: {e}")
    ok = notes and 0 < len(part) < len(evs)
    rep.add("damaged Sysmon log", "PASS" if ok else "FAIL",
            f"{len(part)} of {len(evs)} events kept; note: {notes[0][:160] if notes else 'none (damage not reported)'}")


def _host_inputs(base: Path, info: dict) -> HostInputs:
    host = base / "case" / "host"
    mft, fs, sm = host / "mftecmd_J.csv", host / "fsutil_usn.csv", host / "sysmon.evtx"
    return HostInputs(mftecmd_j=[str(mft)] if mft.is_file() else [],
                      fsutil_usn=[str(fs)] if fs.is_file() and not mft.is_file() else [],
                      sysmon=[str(sm)] if sm.is_file() else [], tz=info["time_zone"]["offset_now"])


def _call_for(case, name: str, apps: tuple[str, ...], after=None):
    """The latest call that wrote the file (after a time, if given): not the Claude app's own task list or
    summary, which only mention it, and not a write from an earlier run."""
    calls = [c for c in case.calls if c.app in apps and not is_app_ui_call(c) and name in json.dumps(c.arguments).lower()
             and (after is None or (c.timestamp and c.timestamp >= after))]
    writes = [c for c in calls if name in str(c.arguments.get("file_path", "")).lower()]
    return (writes or calls or [None])[-1]


@contextlib.contextmanager
def without_recorded_decisions():
    """Analyse as if the transcript held no permissionDecision, as older Claude Code versions write it,
    so the approval has to come from the settings and the earlier copy."""
    saved = claude_code.read_permission_decision
    claude_code.read_permission_decision = lambda *a, **k: None
    try:
        yield
    finally:
        claude_code.read_permission_decision = saved


def check_shadow_and_cowork(base: Path, info: dict, rep: Report):
    inputs = _host_inputs(base, info)
    shadow = info.get("shadow") or {}
    snap_dir = base / "snapshot"
    plain = run(str(base / "case"), inputs)

    if info.get("steps", {}).get("shadow") != "done" or not snap_dir.is_dir():
        rep.add("approval from a shadow copy", "SKIP", info.get("steps", {}).get("shadow", "not run"))
    else:
        taken = parse_timestamp(shadow["taken_utc"])
        with_snap = run(str(base / "case"), inputs, snapshots=[(taken, "vss_verify", str(snap_dir))])
        call = _call_for(with_snap, "vss_check.txt", ("claude_code",), after=taken)
        if call is None:
            rep.add("approval from a shadow copy", "FAIL", "no Claude Code call writing vss_check.txt was found")
        else:
            a = next(x for x in with_snap.approvals if x.tool_call_id == call.id)
            linked = any(link.tool_call_id == call.id for link in with_snap.links)
            if shadow.get("asked_for_approval"):
                rep.add("approval from a shadow copy", "SKIP",
                        "Claude asked for approval even with the allow rule in place, so the earlier copy could "
                        "not decide anything")
                rep.add("approval you gave", "PASS" if a.label == "approved_individually" else "FAIL",
                        f"you approved the write when asked; ToolTrace says {a.label}: {a.basis[:160]}")
            elif "permissionmode" in a.basis.lower().replace(" ", ""):
                rep.add("approval from a shadow copy", "SKIP",
                        "the Code tab's permission mode, recorded in the transcript, decided this write, so the "
                        "allow rule and the earlier copy did not matter. Set the Code tab to Ask permissions and "
                        f"run again. ToolTrace says {a.label}: {a.basis[:120]}")
            else:
                # The transcript records what let the write through, which outranks any setting.
                rule = shadow.get("rule") or info.get("shadow_rule") or "the allow rule"
                ok = a.label == "auto_approved" and "allow rule" in a.basis
                rep.add("rule recorded in the transcript", "PASS" if ok else "FAIL",
                        f"Claude did not ask, and ToolTrace says {a.label}: {a.basis[:160]}")
                # Without that record (older Claude Code), only the earlier copy still holds the rule.
                with without_recorded_decisions():
                    a2 = next(x for x in run(str(base / "case"), inputs,
                                             snapshots=[(taken, "vss_verify", str(snap_dir))]).approvals
                              if x.tool_call_id == call.id)
                    b2 = next(x for x in run(str(base / "case"), inputs).approvals if x.tool_call_id == call.id)
                ok = (a2.label == "auto_approved" and "snapshot" in a2.basis and rule in a2.basis
                      and not (b2.label == "auto_approved" and rule in b2.basis))
                rep.add("approval from a shadow copy", "PASS" if ok else "FAIL",
                        f"with the transcript's record ignored. With the copy: {a2.label}, {a2.basis[:160]}. "
                        f"Without it: {b2.label}, {b2.basis[:160]}")
            rep.add("Code tab write linked to disk", "PASS" if linked else "FAIL",
                    "linked to disk activity" if linked else "no link to disk activity")

    if info.get("steps", {}).get("cowork") != "done":
        rep.add("Cowork record", "SKIP", info.get("steps", {}).get("cowork", "not run"))
        return
    call = _call_for(plain, "cowork_check.txt", ("cowork", "claude_desktop"))
    desktop = next((r for r in plain.apps if r.app == "claude_desktop"), None)
    version = f"Claude Desktop {versions.summary(desktop)}" if desktop else "Claude Desktop not found"
    if call is not None:
        linked = any(link.tool_call_id == call.id for link in plain.links)
        rep.add("Cowork record", "PASS", f"found as {call.app}.{call.tool} at {call.timestamp}, "
                f"{'linked' if linked else 'not linked'} to disk activity; {version}")
    else:
        # An ordinary chat keeps its steps at Anthropic: ToolTrace should still report Claude Desktop's write.
        flagged = next((f for f in plain.findings if f.kind == "unrecorded_agent_write"
                        and "cowork_check.txt" in f.message), None)
        if flagged:
            rep.add("Cowork record", "PASS", "no transcript on disk (the chat's steps are kept at Anthropic), "
                    f"and ToolTrace reported the write: {flagged.message[:150]}; {version}")
        else:
            notes = [n for r in plain.apps if r.app in ("cowork", "claude_desktop") for n in r.notes]
            rep.add("Cowork record", "FAIL", "neither a call nor an unrecorded-write finding for cowork_check.txt; "
                    "notes: " + "; ".join(notes[:3]))
    # Claude Desktop also caches claude.ai's data locally; say whether the chat is in that cache.
    cache = [p for p in (base / "case" / "C" / "Users").glob("*/AppData/Local/Claude-Data/*/IndexedDB/**/*")
             if p.is_file() and b"cowork_check.txt" in p.read_bytes()]
    rep.add("chat in Claude Desktop's cache", "INFO",
            f"the request and its Write call are in {cache[0].relative_to(base)} (ToolTrace does not read this cache)"
            if cache else "not found in Claude Desktop's IndexedDB cache")


def check_window(base: Path, info: dict, rep: Report):
    answers = info.get("window")
    if not answers:
        return rep.add("window on Windows 11", "SKIP", info.get("steps", {}).get("window", "not run"))
    shots = len(list((base / "screens").glob("*"))) if (base / "screens").is_dir() else 0
    for k, v in answers.items():
        v = (v or "").strip()
        status = "PASS" if v.lower() == "y" else "FAIL" if v.lower() == "n" else "NOTE"
        rep.add(f"window: {k.replace('_', ' ')}", status, v if status == "NOTE" else f"answered {v}")
    rep.add("window screenshots", "INFO", f"{shots} file(s) in screens")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("folder", help="the -Out folder of verify_real_evidence.ps1")
    a = ap.parse_args(argv)
    base = Path(a.folder)
    info = json.loads((base / "verify.json").read_text(encoding="utf-8-sig"))
    print(f"{info.get('windows')}, time zone {info['time_zone']['id']} ({info['time_zone']['offset_now']}), "
          f"region {info.get('culture')}\n")
    rep = Report()
    for check in (check_regions, check_journals, check_sysmon, check_shadow_and_cowork, check_window):
        try:
            check(base, info, rep)
        except Exception as e:   # one broken check should not hide the others
            rep.add(check.__name__.removeprefix("check_"), "FAIL", f"the check itself failed: {type(e).__name__}: {e}")

    # A full report from everything collected, for reading alongside the table.
    from tooltrace.cli import main as cli
    host = _host_inputs(base, info)
    args = ["analyze", str(base / "case"), "-o", str(base / "report"), "--tz", host.tz]
    for flag, paths in (("--mftecmd-j", host.mftecmd_j), ("--fsutil-usn", host.fsutil_usn), ("--sysmon", host.sysmon)):
        for p in paths:
            args += [flag, p]
    if (info.get("shadow") or {}).get("taken_utc") and (base / "snapshot").is_dir():
        args += ["--snapshot", f"{base / 'snapshot'}@{info['shadow']['taken_utc']}"]
    print()
    cli(args)

    (base / "results.md").write_text(f"# Real-evidence checks\n\n{info.get('windows')}, time zone "
                                     f"{info['time_zone']['id']}, region {info.get('culture')}\n\n"
                                     + rep.markdown(), encoding="utf-8")
    failed = [r for r in rep.rows if r[1] == "FAIL"]
    print(f"\n{len(failed)} failed, {sum(r[1] == 'PASS' for r in rep.rows)} passed. Table in {base / 'results.md'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
