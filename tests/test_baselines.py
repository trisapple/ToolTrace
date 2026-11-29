"""Real-baseline scoring: exported timelines, other tools' artifact lists, and path matching."""
import csv
import subprocess
import sys
from pathlib import Path

from tooltrace.baselines import compare_artifacts, parse_timeline, read_path_list, timeline_baselines
from tooltrace.evaluate import load_truth, same_file, score
from tooltrace.evidence import Evidence, parse_timestamp
from tooltrace.pipeline import HostInputs, collect_apps, run

ROOT = Path(__file__).resolve().parent.parent


def _run(demo):
    path, _, when = demo["snapshot"].rpartition("@")
    return run(demo["root"], HostInputs(mftecmd_j=[demo["mftecmd_j"]]), None, [(parse_timestamp(when), "v", path)])


def _journal(demo):
    return list(csv.DictReader(open(demo["mftecmd_j"], encoding="utf-8")))


def test_same_file_matches_known_end_of_path():
    truth = "c:\\users\\alex\\documents\\notes.txt"
    assert same_file("C:\\Users\\alex\\Documents\\notes.txt", truth)
    assert same_file("?\\Documents\\notes.txt", truth) and same_file("notes.txt", truth)
    assert not same_file("C:\\Users\\alex\\Desktop\\notes.txt", truth)
    assert not same_file("tes.txt", truth) and not same_file(None, truth)
    # The temporary file of an atomic save is the file it becomes (Claude Code on a real run).
    assert same_file("?\\Documents\\notes.txt.tmp.12636.10178169143b", truth)
    assert not same_file("?\\Documents\\other.txt.tmp.12636.10178169143b", truth)


def test_plaso_l2tcsv_and_dynamic_and_autopsy(demo_case, tmp_path):
    rows = _journal(demo_case)
    l2t = tmp_path / "l2t.csv"
    with open(l2t, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow("date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,"
                   "inode,notes,format,extra".split(","))
        for r in rows:
            d, t = r["UpdateTimestamp"].split(" ")
            y, m, dd = d.split("-")
            p = "C:" + r["ParentPath"][1:] + "\\" + r["Name"]
            w.writerow([f"{m}/{dd}/{y}", t[:8], "UTC", "M...", "FILE", "NTFS USN", "x", "-", "-", p,
                        p + " " + r["UpdateReasons"], "2", p, "", "", "usnjrnl", ""])
    dyn = tmp_path / "dynamic.csv"
    with open(dyn, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["datetime", "timestamp_desc", "source", "source_long", "message", "parser", "display_name", "tag"])
        for r in rows:
            w.writerow([r["UpdateTimestamp"][:23].replace(" ", "T") + "+00:00", "Content Modification Time", "FILE",
                        "NTFS USN change", f"{r['Name']} File reference: 1-1 Parent file reference: 5-1 "
                        "Update reason: USN_REASON_FILE_CREATE", "usnjrnl", "NTFS:\\$Extend\\$UsnJrnl", ""])
    auto = tmp_path / "autopsy.csv"
    with open(auto, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Date/Time", "Event Type", "Description"])
        for r in rows:
            w.writerow([r["UpdateTimestamp"][:19], "File Created",
                        "C:" + r["ParentPath"][1:] + "\\" + r["Name"]])
    a, b, c = parse_timeline(str(l2t)), parse_timeline(str(dyn)), parse_timeline(str(auto))
    assert len(a) == len(b) == len(c) == len(rows)
    assert a[0].path and a[0].path.lower().startswith("c:\\users\\alex")
    assert b[0].path is None and b[0].name == a[0].name and b[0].kind == "create"
    assert c[0].kind == "create" and a[0].timestamp.replace(microsecond=0) == c[0].timestamp


def test_timeline_baseline_scores_against_truth(demo_case, tmp_path):
    rows = _journal(demo_case)
    tl = tmp_path / "t.csv"
    with open(tl, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["datetime", "display_name", "message"])
        for r in rows:
            w.writerow([r["UpdateTimestamp"][:23].replace(" ", "T") + "+00:00",
                        "OS:C:" + r["ParentPath"][1:] + "\\" + r["Name"], r["UpdateReasons"]])
    case = _run(demo_case)
    truth = load_truth(demo_case["truth"])
    res = timeline_baselines(case, parse_timeline(str(tl)), truth)
    window, named = res["timeline: time window"], res["timeline: time window + file name"]
    assert named["links"] <= window["links"] and named["tp"] >= 1
    assert score(case, truth).f1 >= named["f1"]


def test_compare_artifacts(demo_case, tmp_path):
    ev = Evidence(demo_case["root"])
    collect_apps(ev)
    first = next(iter(ev.manifest.values())).path
    other = tmp_path / "other.csv"
    other.write_text(f'path,status\n"{first}",ok\nC:\\Users\\alex\\.codex\\x.json,ok\n')
    listed = read_path_list(str(other))
    assert len(listed) == 2
    rows = compare_artifacts(ev.manifest.values(), listed)
    assert sum(r["both"] for r in rows.values()) == 1
    assert rows["chatgpt"]["other_only"] == 1


def test_sanitised_copy_scores_the_same(demo_case, tmp_path):
    base = Path(demo_case["root"]).parent
    out = tmp_path / "pub"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "sanitise_case.py"), str(base), str(out),
                    "--user", "alex"], check=True, capture_output=True)
    for f in out.rglob("*"):
        if f.is_file() and f.name != "sanitise_log.txt":
            assert "alex" not in f.read_text(encoding="utf-8").lower(), f
            assert "alex" not in str(f.relative_to(out)).lower()
    snap = demo_case["snapshot"].replace(str(base), str(out))
    pub = {"root": str(out / "evidence"), "mftecmd_j": str(out / "host" / Path(demo_case["mftecmd_j"]).name),
           "snapshot": snap}
    before = score(_run(demo_case), load_truth(demo_case["truth"]))
    after = score(_run(pub), load_truth(str(out / "ground_truth.csv")))
    assert (before.tp, before.fp, before.approval_correct) == (after.tp, after.fp, after.approval_correct)
