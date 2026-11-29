#!/usr/bin/env python3
"""Record the layout of the agents' data folders without their contents.

Some layouts ToolTrace reads are still assumed rather than confirmed on a real
install: one-click desktop extensions (.mcpb), local (non-cloud) Cowork sessions,
and Cowork records written after Cowork merged into ordinary chats. Run this on
a test VM after exercising those features, and compare the output with what the
parsers expect (see the notes in apps/claude_desktop.py and apps/cowork.py).

For every file under the Claude, Claude Code and ChatGPT/Codex folders it writes
the path (with the user name replaced), size and modification time. For JSON and
JSON Lines files it adds the structure: key names and value types, never values.
Nothing it writes contains message text, file contents or settings values.

  python layout_inventory.py C:\\ --user alex -o layout.txt
  python layout_inventory.py E:\\case01 --user alex -o layout.txt      (a collected case)
"""
from __future__ import annotations

import argparse
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

FOLDERS = (".claude", ".codex", "AppData/Roaming/Claude", "AppData/Local/Claude-Data", "AppData/Local/AnthropicClaude",
           "AppData/Local/Packages")
PACKAGE = re.compile(r"^(Claude|OpenAI)", re.I)
SKIP = {"Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache", "Crashpad",
        "blob_storage", "node_modules", "vm_bundles", "IndexedDB", "Local Storage", "Session Storage"}
MAX_LINES = 400          # JSON Lines records sampled per file


def _key(k: str) -> str:
    if re.search(r"[\\/:]", k):
        return "<path>"
    if re.fullmatch(r"[0-9a-f-]{16,}|[A-Za-z]+[-_][0-9a-f-]{8,}", k, re.I):
        return "<id>"
    if "@" in k:
        return "<email>"
    return k


def shape(v, depth=0):
    """Key names and value types of a JSON value, never the values themselves."""
    if isinstance(v, dict):
        if depth > 4:
            return "{...}"
        out = {}
        for k, x in sorted(v.items()):
            out.setdefault(_key(k), shape(x, depth + 1))     # keys that are paths or ids keep only their kind
        return out
    if isinstance(v, list):
        kinds = []
        for x in v[:20]:
            s = shape(x, depth + 1)
            if s not in kinds:
                kinds.append(s)
        return kinds[:3]
    return type(v).__name__


def describe(f: Path) -> list[str]:
    out = []
    try:
        if f.suffix == ".json":
            out.append("  json " + json.dumps(shape(json.loads(f.read_text(encoding="utf-8-sig")))))
        elif f.suffix == ".jsonl":
            seen = {}
            with open(f, encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh):
                    if i >= MAX_LINES:
                        break
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    t = str(rec.get("type", "?")) if isinstance(rec, dict) else "?"
                    if isinstance(rec, dict) and isinstance(rec.get("payload"), dict):
                        t += "/" + str(rec["payload"].get("type", "?"))
                    seen.setdefault(t, shape(rec))
            for t, s in seen.items():
                out.append(f"  record {t}: " + json.dumps(s))
    except (OSError, ValueError):
        out.append("  (could not be read as JSON)")
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("root", help="drive root (C:\\) or a collected case folder")
    p.add_argument("--user", required=True, help="Windows user name to inventory (replaced by <user> in the output)")
    p.add_argument("-o", "--out", default="layout.txt")
    a = p.parse_args()

    root = Path(a.root)
    users = root / "Users" if (root / "Users").is_dir() else root / "C" / "Users"
    home = users / a.user
    if not home.is_dir():
        raise SystemExit(f"no profile folder {home}")
    lines = [f"ToolTrace layout inventory, {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC", ""]
    for rel in FOLDERS:
        base = home / rel
        if not base.is_dir():
            lines.append(f"[missing] <user>\\{rel}")
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP
                                 and not (rel.endswith("Packages") and Path(dirpath) == base and not PACKAGE.match(d)))
            for name in sorted(filenames):
                f = Path(dirpath) / name
                st = f.stat()
                shown = "<user>\\" + str(f.relative_to(home)).replace("/", "\\")
                shown = re.sub(re.escape(a.user), "<user>", shown, flags=re.I)
                mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                lines.append(f"{shown}  {st.st_size} bytes  {mtime}")
                lines.extend(describe(f))
    text = "\n".join(lines) + "\n"
    text = re.sub(re.escape(a.user), "<user>", text, flags=re.I)
    Path(a.out).write_text(text, encoding="utf-8")
    print(f"Wrote {len(lines)} lines to {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
