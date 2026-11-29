#!/usr/bin/env python3
"""Record ground truth while an operator performs a scripted scenario.

Reads a scenario CSV (step, actor, app, tool, path, expected_approval,
instruction), shows each instruction, and records the UTC time when the
operator presses Enter at the moment of the action (e.g. when submitting the
prompt, or when saving a file by hand). Writes a ground-truth CSV for
`tooltrace evaluate`. Run it on the test VM so its clock matches the evidence.

The scenarios are written for a user called "tester". The logger puts the
Windows user running it in place of that name, in the paths it records and in
the instructions it shows, so the scenarios work on any profile. Use --user to
name a different profile.

  python gt_logger.py ../scenarios/basic.csv ground_truth.csv
  python gt_logger.py ../scenarios/basic.csv ground_truth.csv --user alex

Each step is saved as soon as it is recorded, so nothing is lost if the run is
stopped. A skipped step is kept with the actor "skipped", no time and its note
(for example that the agent refused), so the run log shows it; scoring ignores it.

For a tool step that expects an approval, the logger then asks how the write
was approved (Enter = as expected, a = you approved a prompt, n = no prompt),
and records what happened, with the expected value in the note when it differs.
"""
import argparse
import csv
import getpass
import os
import re
from datetime import datetime, timezone

APPROVALS = {"a": "approved_individually", "n": "auto_approved"}
FIELDS = ["step", "timestamp", "actor", "app", "tool", "path", "expected_approval", "expected_finding", "note"]

SCENARIO_USER = "tester"


def localise(text: str, user: str) -> str:
    """Put the real profile name in place of the scenarios' "tester"."""
    text = re.sub(r"(?i)(\\Users\\)" + SCENARIO_USER + r"(?=\\|$)", lambda m: m.group(1) + user, text or "")
    # Claude Code's transcript folder names (C--Users-tester-Projects-demo)
    return re.sub(r"(?i)(-Users-)" + SCENARIO_USER + r"(?=-)", lambda m: m.group(1) + user, text)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("scenario")
    p.add_argument("out")
    p.add_argument("--user", default=getpass.getuser(),
                   help="Windows user name of the test profile (default: the user running this)")
    a = p.parse_args()
    with open(a.scenario, newline="", encoding="utf-8-sig") as f:
        steps = list(csv.DictReader(f))
    folder = os.path.dirname(os.path.abspath(a.out))
    os.makedirs(folder, exist_ok=True)
    out = open(a.out, "w", newline="", encoding="utf-8")
    w = csv.DictWriter(out, fieldnames=FIELDS)
    w.writeheader()
    out.flush()
    recorded = 0
    print(f"{len(steps)} steps, profile C:\\Users\\{a.user}. "
          "Press Enter at the moment you perform each action, 's' to skip, 'q' to quit.\n")
    for s in steps:
        print(f"[{s['step']}] ({s['actor']}) {localise(s.get('instruction', ''), a.user)}")
        if s.get("path"):
            print(f"   path: {localise(s['path'], a.user)}")
        ans = input("   Enter when done > ").strip().lower()
        if ans == "q":
            break
        ts = "" if ans == "s" else datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        note = input("   why skipped (optional) > " if ans == "s" else "   note (optional) > ").strip()
        row = {k: s.get(k, "") for k in ("step", "actor", "app", "tool", "path", "expected_approval", "expected_finding")}
        row["path"] = localise(row["path"], a.user)
        if ans == "s":
            row["actor"], row["expected_approval"], row["expected_finding"] = "skipped", "", ""
        elif row["actor"] == "tool" and row["expected_approval"] in APPROVALS.values():
            # Record what happened, not what the step expected: agents pick other tools, apps reset settings.
            got = input(f"   approval: Enter = as expected ({row['expected_approval']}), "
                        "a = you approved a prompt, n = no prompt > ").strip().lower()
            if got in APPROVALS and APPROVALS[got] != row["expected_approval"]:
                note = "; ".join(x for x in (note, f"expected {row['expected_approval']}, was {APPROVALS[got]}") if x)
                row["expected_approval"] = APPROVALS[got]
        w.writerow(row | {"timestamp": ts, "note": note})
        out.flush()
        if ts:
            recorded += 1
            print(f"   recorded {ts}\n")
        else:
            print("   skipped\n")
    out.close()
    print(f"Recorded {recorded} steps in {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
