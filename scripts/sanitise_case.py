#!/usr/bin/env python3
"""Copy a collected test case with personal details removed, so it can be published.

The proposal releases the tests, answer files and sanitised sample data with the
code. This makes the sanitised copy of a case collected by collect_artifacts.ps1
(and scored by run_vm_eval.ps1) on a test VM:

  * the Windows user name is replaced by a neutral one, in folder names and inside
    every text file (forward and backslash forms, and JSON-escaped forms),
  * the computer name, e-mail addresses, Windows SIDs and any extra strings given
    with --replace are replaced the same way,
  * values protected with Windows DPAPI (starting "djEw") are blanked,
  * sign-in files (credentials, tokens, cookies, browser state) are left out,
  * binary files (browser caches, LevelDB, the Sysmon .evtx) are left out unless
    --keep-binary is given, because they cannot be cleaned reliably,
  * modification times are kept, because ToolTrace's checks depend on them,
  * a new SHA-256 manifest and a log of everything left out are written.

Every replacement is the same across files, so ToolTrace still links calls and
events in the copy. Review the copy before publishing it: this removes the
details it knows about, not every personal detail an agent may have written.

  python sanitise_case.py E:\\case01 E:\\case01_public --user alex --computer DESKTOP-1234
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import re
import shutil
import sys
from pathlib import Path

DROP_NAMES = re.compile(r"(credential|auth\.json|token|cookies|login data|web data|local state|\.key$|secret)", re.I)
SKIP_DIRS = {"Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache", "Crashpad",
             "blob_storage", "Session Storage", "Local Storage", "IndexedDB", "Service Worker", "Network"}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SID = re.compile(r"S-1-5-21-\d+-\d+-\d+(?:-\d+)?")
DPAPI = re.compile(r"djEw[A-Za-z0-9+/=]{8,}")


def variants(old: str, new: str) -> list[tuple[str, str]]:
    """A replacement in every form a path or name takes in the records."""
    pairs = [(old, new)]
    for sep_old, sep_new in (("\\", "\\\\"), ("/", "/")):
        if sep_old in old:
            pairs.append((old.replace("\\", sep_new), new.replace("\\", sep_new)))
    return pairs


def build_rules(a) -> list[tuple[re.Pattern, str]]:
    rules: list[tuple[str, str]] = []
    if a.user:
        for prefix in ("Users\\", "Users/", "Users\\\\"):
            rules.append((prefix + a.user, prefix + a.new_user))
        rules.append((a.user, a.new_user))
    if a.computer:
        rules.append((a.computer, "TESTVM"))
    for spec in a.replace:
        old, _, new = spec.partition("=")
        if old:
            rules.append((old, new or "redacted"))
    out = []
    for old, new in sorted(rules, key=lambda r: -len(r[0])):
        for o, n in variants(old, new):
            # Whole-word for bare names, so "alex" does not change "alexa" or "lexicon".
            pat = re.escape(o) if not o.isalnum() else r"(?<![A-Za-z0-9])" + re.escape(o) + r"(?![A-Za-z0-9])"
            out.append((re.compile(pat, re.I), n))
    return out


def clean_text(text: str, rules) -> str:
    for pat, new in rules:
        text = pat.sub(new.replace("\\", "\\\\"), text)
    text = EMAIL.sub("tester@example.com", text)
    text = SID.sub("S-1-5-21-0-0-0-1001", text)
    return DPAPI.sub("djEw[removed]", text)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("case", help="folder written by collect_artifacts.ps1")
    p.add_argument("out", help="new folder for the sanitised copy (must not exist)")
    p.add_argument("--user", required=True, help="Windows user name used on the VM")
    p.add_argument("--new-user", default="tester", help="name to use instead (default tester)")
    p.add_argument("--computer", help="computer name to replace")
    p.add_argument("--replace", action="append", default=[], metavar="OLD=NEW",
                   help="any other string to replace, e.g. an organisation name (repeatable)")
    p.add_argument("--keep-binary", action="store_true", help="copy binary files unchanged (review them yourself)")
    a = p.parse_args()

    src, dst = Path(a.case), Path(a.out)
    if dst.exists():
        print(f"{dst} already exists; choose a new folder", file=sys.stderr)
        return 1
    rules = build_rules(a)
    left_out, copied = [], []
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS or left_out.append((os.path.join(dirpath, d),
                                                                                       "cache or browser storage"))]
        for name in filenames:
            f = Path(dirpath) / name
            rel = f.relative_to(src)
            if rel.parts and rel.parts[0] == "manifest.csv":
                continue
            if DROP_NAMES.search(name):
                left_out.append((str(f), "sign-in or secret file"))
                continue
            raw = f.read_bytes()
            try:
                text = raw.decode("utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8")
                is_text = "\x00" not in text
            except UnicodeDecodeError:
                is_text = False
            if not is_text and not a.keep_binary:
                left_out.append((str(f), "binary"))
                continue
            out = dst / Path(*[clean_text(part, rules) for part in rel.parts])
            out.parent.mkdir(parents=True, exist_ok=True)
            if is_text:
                out.write_text(clean_text(text, rules), encoding="utf-8", newline="")
            else:
                shutil.copyfile(f, out)
            st = f.stat()
            os.utime(out, ns=(st.st_atime_ns, st.st_mtime_ns))
            copied.append(out)

    with open(dst / "manifest.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sha256", "path"])
        for f in sorted(copied):
            w.writerow([hashlib.sha256(f.read_bytes()).hexdigest(), str(f.relative_to(dst))])
    with open(dst / "sanitise_log.txt", "w", encoding="utf-8") as fh:
        fh.write(f"Sanitised copy of a ToolTrace test case. {len(copied)} files copied, {len(left_out)} left out.\n"
                 "File contents and folder names were rewritten; modification times are the originals.\n\n")
        for path, why in left_out:
            fh.write(f"left out ({why}): {clean_text(str(Path(path).relative_to(src)), rules)}\n")
    print(f"Copied {len(copied)} files to {dst}, left out {len(left_out)} (see sanitise_log.txt). "
          "Review the copy before publishing it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
