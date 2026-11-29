"""Record which application version produced the evidence.

The applications update themselves, so formats can change between versions.
Every report therefore states the versions it found, taken from:

  * Microsoft Store package folders, C:\\Program Files\\WindowsApps\\<Name>_<version>_<arch>__<publisher>
    (readable in a disk image, and on a live system only as administrator)
  * versioned install folders such as %LOCALAPPDATA%\\AnthropicClaude\\app-<version>
  * version fields written into transcripts (Claude Code "version", Codex "cli_version")
"""
from __future__ import annotations

import re
from pathlib import Path

from ..evidence import Evidence
from .base import AppResult

PACKAGE_RE = re.compile(r"^(?P<name>[^_]+)_(?P<version>\d+(?:\.\d+){1,3})_[^_]*__[^_]+$")
APP_DIR_RE = re.compile(r"^app-(?P<version>\d+(?:\.\d+){1,3})$", re.I)


def add_version(res: AppResult, version: str | None, source: str) -> None:
    if not version:
        return
    version = str(version).strip()
    if version and not any(v["version"] == version and v["source"] == source for v in res.versions):
        res.versions.append({"version": version, "source": source})


def from_store_packages(ev: Evidence, res: AppResult, prefixes: tuple[str, ...]) -> None:
    """Versions of Microsoft Store packages whose name starts with one of the prefixes."""
    apps_dir = ev.drive_root / "Program Files" / "WindowsApps"
    try:
        entries = list(apps_dir.iterdir()) if apps_dir.is_dir() else []
    except (PermissionError, OSError):
        res.notes.append("could not list C:\\Program Files\\WindowsApps to read the installed version. "
                         "Run as administrator or analyse a disk image")
        return
    for d in entries:
        m = PACKAGE_RE.match(d.name)
        if m and any(m.group("name").lower().startswith(p.lower()) for p in prefixes):
            add_version(res, m.group("version"), f"store package {d.name}")


def from_app_dirs(ev: Evidence, res: AppResult, base: Path) -> None:
    """Versions from app-<version> folders of Squirrel-style installers."""
    try:
        entries = list(base.iterdir()) if base.is_dir() else []
    except (PermissionError, OSError):
        return
    for d in entries:
        m = APP_DIR_RE.match(d.name)
        if m and d.is_dir():
            add_version(res, m.group("version"), f"install folder {ev.display(d)}")


def summary(res: AppResult) -> str:
    """Short version text for reports, e.g. '1.2.3 (store package), 2.1.0 (transcripts)'."""
    if not res.versions:
        # The app's records were found, only its version was not (often WindowsApps needs administrator).
        return "found, version not known" + (" (run as administrator to read it)"
                                              if any("WindowsApps" in n for n in res.notes) else "")
    by_version: dict[str, set[str]] = {}
    for v in res.versions:
        kind = v["source"].split(" ")[0]
        by_version.setdefault(v["version"], set()).add(kind)
    return ", ".join(f"{ver} ({'/'.join(sorted(kinds))})" for ver, kinds in sorted(by_version.items()))
