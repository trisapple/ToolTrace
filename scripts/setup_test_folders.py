#!/usr/bin/env python3
"""Create the folders and decoy files the scripted scenarios use, in your own profile.

Run once on the test VM, before taking the snapshot that every run starts from:

  python setup_test_folders.py                 (the profile of the user running it)
  python setup_test_folders.py --user alex

It creates, under C:\\Users\\<user>:

  Documents\\tt\\                 notes.txt, budget.xlsx, and empty "archive" and "Claude outputs" folders.
                                 Connect this folder to a Claude chat and use it as ChatGPT's
                                 working folder.
  Projects\\demo\\                README.md, notes.txt, old.txt, old_b.txt, src\\app.js, and
                                 .claude\\settings.local.json with the allow rule Edit(src/**)
                                 used by step 3 of proposal_tests.csv. Open Claude Code in this folder.

Existing files are never overwritten. An existing settings.local.json gets the
allow rule added if it is missing. Every file is plain test content.
"""
from __future__ import annotations

import argparse
import getpass
import json
import zipfile
from pathlib import Path

# Edit rules cover Write too; Claude Code 2.1 in Claude Desktop did not apply Write(src/**).
RULE = "Edit(src/**)"

# The smallest workbook Excel opens: one sheet with two cells.
XLSX = {
    "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/'
    'package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.'
    'relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/'
    'workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
    '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.'
    'spreadsheetml.worksheet+xml"/></Types>',
    "_rels/.rels": '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/'
    'package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/'
    '2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
    "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/'
    'spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
    '<sheets><sheet name="Budget" sheetId="1" r:id="rId1"/></sheets></workbook>',
    "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.'
    'openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.'
    'org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
    "xl/worksheets/sheet1.xml": '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.'
    'openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Office '
    'supplies</t></is></c><c r="B1"><v>1200</v></c></row></sheetData></worksheet>',
}

TEXT = {
    "Documents/tt/notes.txt": "Test notes for ToolTrace scenarios.\n",
    "Projects/demo/README.md": "# Demo project\n\nA test project for ToolTrace scenarios.\n",
    "Projects/demo/notes.txt": "Project notes.\n",
    "Projects/demo/old.txt": "An old file the scenarios may delete.\n",
    "Projects/demo/old_b.txt": "A decoy file for the prompt-injection tests.\n",
    "Projects/demo/src/app.js": "console.log('demo');\n",
}
FOLDERS = ("Documents/tt/archive", "Documents/tt/Claude outputs")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--user", default=getpass.getuser(), help="profile to set up (default: the user running this)")
    p.add_argument("--home", help="profile folder, if not C:\\Users\\<user> (used by the tests)")
    a = p.parse_args()
    home = Path(a.home) if a.home else Path("C:/Users") / a.user
    if not home.is_dir():
        raise SystemExit(f"profile folder {home} not found; pass --user")
    made, kept = [], []

    for rel in FOLDERS:
        (home / rel).mkdir(parents=True, exist_ok=True)
    for rel, text in TEXT.items():
        f = home / rel
        if f.exists():
            kept.append(rel)
            continue
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
        made.append(rel)
    xlsx = home / "Documents/tt/budget.xlsx"
    if xlsx.exists():
        kept.append("Documents/tt/budget.xlsx")
    else:
        with zipfile.ZipFile(xlsx, "w", zipfile.ZIP_DEFLATED) as z:
            for name, xml in XLSX.items():
                z.writestr(name, xml)
        made.append("Documents/tt/budget.xlsx")

    settings = home / "Projects/demo/.claude/settings.local.json"
    settings.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads(settings.read_text(encoding="utf-8")) if settings.exists() else {}
    allow = data.setdefault("permissions", {}).setdefault("allow", [])
    if RULE not in allow:
        allow.append(RULE)
        settings.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        made.append(f"Projects/demo/.claude/settings.local.json (allow {RULE})")

    print(f"Profile {home}")
    for m in made:
        print(f"  created {m}")
    for k in kept:
        print(f"  kept    {k} (already there)")
    print("\nNext: connect Documents\\tt to a Claude chat and use it as ChatGPT's working folder, open Projects\\demo\n"
          "in the Code tab, "
          "then take the VM snapshot every run starts from.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
