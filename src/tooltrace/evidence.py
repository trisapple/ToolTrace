"""Read-only access to a mounted image or triage collection.

ToolTrace never writes inside the evidence root. Every file it parses is
hashed with SHA-256 and recorded in a manifest that goes into the report.
"""
from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from .model import ArtifactFile, utc

SKIP_PROFILES = {"public", "default", "default user", "all users", "defaultapppool"}


def _readable(profile: Path) -> bool:
    """Whether this account may list the profile and its AppData\\Local folder, where the agents keep data.

    On a live system other accounts' profiles are closed to a normal user, such as the
    CodexSandboxOffline account that the ChatGPT app's sandbox creates.
    """
    try:
        os.listdir(profile)
        local = profile / "AppData" / "Local"
        if os.path.isdir(local):
            os.listdir(local)
        return True
    except OSError:
        return False


class Evidence:
    def __init__(self, root: str | os.PathLike):
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise FileNotFoundError(f"Evidence root not found: {self.root}")
        self.drive_root = self._find_drive_root()
        self.manifest: dict[str, ArtifactFile] = {}
        self.unreadable: list[str] = []    # profiles skipped because this account may not read them

    def _find_drive_root(self) -> Path:
        """Accept a drive root (with Users/) or a KAPE-style folder (C/Users/)."""
        if (self.root / "Users").is_dir():
            return self.root
        for child in sorted(self.root.iterdir()):
            if child.is_dir() and (child / "Users").is_dir():
                return child
        return self.root

    def user_profiles(self) -> list[Path]:
        users = self.drive_root / "Users"
        if not users.is_dir():
            return []
        out = []
        for p in sorted(users.iterdir()):
            if not p.is_dir() or p.name.lower() in SKIP_PROFILES:
                continue
            if _readable(p):
                out.append(p)
            elif self.display(p) not in self.unreadable:
                self.unreadable.append(self.display(p))
        return out

    def register(self, path: Path, app: str, kind: str) -> ArtifactFile:
        key = str(path)
        if key in self.manifest:
            return self.manifest[key]
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        st = path.stat()
        art = ArtifactFile(path=self.display(path), app=app, kind=kind,
                           sha256=h.hexdigest(), size=st.st_size,
                           mtime=datetime.fromtimestamp(st.st_mtime, tz=timezone.utc))
        self.manifest[key] = art
        return art

    def read_text(self, path: Path, app: str, kind: str) -> str:
        self.register(path, app, kind)
        return path.read_text(encoding="utf-8", errors="replace")

    def display(self, path: Path) -> str:
        """Path as it would appear on the original Windows system."""
        try:
            rel = path.resolve().relative_to(self.drive_root)
            return "C:\\" + str(rel).replace("/", "\\")
        except ValueError:
            return str(path)

    def resolve_windows_path(self, win_path: str) -> Path | None:
        """Map a path from the original system (C:\\Users\\...) into the evidence root."""
        m = re.match(r"^[A-Za-z]:[\\/](.*)$", win_path.strip().strip('"'))
        if not m:
            return None
        return self.drive_root / Path(*re.split(r"[\\/]+", m.group(1)))


def parse_timestamp(value) -> datetime | None:
    """Parse ISO-8601 strings, epoch seconds, or epoch milliseconds."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e14:      # microseconds
            v /= 1e6
        elif v > 1e11:    # milliseconds
            v /= 1e3
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip()
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return parse_timestamp(float(s))
    s = s.replace("Z", "+00:00")
    # Trim fractional seconds beyond microseconds (e.g. .1234567 from .NET tools)
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    for candidate in (s, s.replace(" ", "T", 1)):
        try:
            return utc(datetime.fromisoformat(candidate))
        except ValueError:
            continue
    return None


FILETIME_EPOCH_DIFF = 116444736000000000


def filetime_to_dt(ft: int) -> datetime | None:
    if ft <= 0:
        return None
    try:
        return datetime.fromtimestamp((ft - FILETIME_EPOCH_DIFF) / 1e7, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def norm_path(p: str | None) -> str | None:
    if not p:
        return None
    p = p.strip().strip('"').replace("/", "\\")
    p = re.sub(r"^\\\\\?\\", "", p)          # strip \\?\ prefix
    p = re.sub(r"\\+", r"\\", p)
    if re.match(r"^[a-zA-Z]:$", p):
        p += "\\"
    return p.rstrip("\\").lower() if len(p) > 3 else p.lower()


def basename(p: str | None) -> str | None:
    if not p:
        return None
    return re.split(r"[\\/]", p.rstrip("\\/"))[-1].lower() or None
