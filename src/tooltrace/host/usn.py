"""Native parser for the NTFS change journal ($Extend\\$UsnJrnl:$J).

Supports USN_RECORD_V2 and USN_RECORD_V3. The $J stream is sparse, so long
runs of zero bytes are skipped. The journal records file names and parent
file-reference numbers but not full paths or the acting process. Full paths
are rebuilt as far as possible from directory records in the journal itself.
For complete paths, export the journal with MFTECmd and use --mftecmd-j.
"""
from __future__ import annotations

import re
import struct
from datetime import timedelta

from ..evidence import filetime_to_dt
from ..model import HostEvent

REASONS = {
    0x00000001: "DataOverwrite", 0x00000002: "DataExtend", 0x00000004: "DataTruncation",
    0x00000010: "NamedDataOverwrite", 0x00000020: "NamedDataExtend",
    0x00000040: "NamedDataTruncation", 0x00000100: "FileCreate", 0x00000200: "FileDelete",
    0x00000400: "EaChange", 0x00000800: "SecurityChange", 0x00001000: "RenameOldName",
    0x00002000: "RenameNewName", 0x00004000: "IndexableChange", 0x00008000: "BasicInfoChange",
    0x00010000: "HardLinkChange", 0x00020000: "CompressionChange",
    0x00040000: "EncryptionChange", 0x00080000: "ObjectIdChange",
    0x00100000: "ReparsePointChange", 0x00200000: "StreamChange",
    0x80000000: "Close",
}
DIRECTORY = 0x10
NONZERO = re.compile(rb"[^\x00]")


def decode_reasons(mask: int) -> list[str]:
    return [name for bit, name in REASONS.items() if mask & bit]


def kind_from_reasons(reasons: list[str]) -> str:
    r = set(reasons)
    if "FileDelete" in r:
        return "delete"
    if "FileCreate" in r:
        return "create"
    if "RenameNewName" in r or "RenameOldName" in r:
        return "rename"
    if r & {"DataOverwrite", "DataExtend", "DataTruncation", "NamedDataOverwrite",
            "NamedDataExtend", "NamedDataTruncation"}:
        return "modify"
    return "meta"


def iter_records(data: bytes):
    """Yield raw record dicts from a $J stream."""
    yield from _scan(data, len(data))


def _scan(data: bytes, stop: int):
    """Yield records starting before stop; return the offset to resume from."""
    n = len(data)
    off = 0
    while off + 8 <= n and off < stop:
        if data[off:off + 8] == b"\x00" * 8:
            m = NONZERO.search(data, off, stop)
            if m is None:
                return stop & ~7
            off = m.start() & ~7
            continue
        rec_len, major, minor = struct.unpack_from("<IHH", data, off)
        if rec_len < 60 or rec_len > 0x10000 or off + rec_len > n or major not in (2, 3):
            off += 8
            continue
        try:
            if major == 2:
                frn, pfrn, usn, ts, reason, _src, _sec, attrs, nlen, noff = struct.unpack_from(
                    "<QQqqIIIIHH", data, off + 8)
                entry, pentry = frn & 0xFFFFFFFFFFFF, pfrn & 0xFFFFFFFFFFFF
            else:
                frn = int.from_bytes(data[off + 8:off + 24], "little")
                pfrn = int.from_bytes(data[off + 24:off + 40], "little")
                usn, ts, reason, _src, _sec, attrs, nlen, noff = struct.unpack_from(
                    "<qqIIIIHH", data, off + 40)
                entry, pentry = frn & 0xFFFFFFFFFFFF, pfrn & 0xFFFFFFFFFFFF
            if noff + nlen > rec_len:
                raise ValueError
            name = data[off + noff:off + noff + nlen].decode("utf-16-le", errors="replace")
        except (struct.error, ValueError):
            off += 8
            continue
        yield {"offset": off, "usn": usn, "entry": entry, "parent": pentry,
               "ts": filetime_to_dt(ts), "reason": reason, "attrs": attrs, "name": name}
        off += (rec_len + 7) & ~7
    return off


MAX_RECORD = 0x10000
CHUNK = 16 * 1024 * 1024


def iter_file_records(f, chunk: int = CHUNK):
    """Yield records from an open $J file, reading it in pieces so memory stays small however large it is.
    Each piece keeps the last MAX_RECORD bytes back, so a record across the boundary is read whole next time."""
    if chunk <= MAX_RECORD or chunk % 8:
        raise ValueError("chunk must be a multiple of 8 larger than MAX_RECORD")
    base, carry = 0, b""
    zeros = bytes(chunk)
    while True:
        block = f.read(chunk)
        if not carry and block == zeros[:len(block)] and len(block) == chunk:
            base += chunk                       # a run of zeros, as at the start of most copied $J files
            continue
        data = carry + block
        last = len(block) < chunk
        stop = len(data) if last else len(data) - MAX_RECORD
        scan = _scan(data, stop)
        while True:
            try:
                r = next(scan)
            except StopIteration as done:
                resume = done.value if done.value is not None else stop
                break
            r["offset"] += base
            yield r
        if last:
            return
        resume = min(resume, len(data))
        base += resume
        carry = data[resume:]


def build_events(records: list[dict], label: str, collapse_seconds: float = 1.0,
                 id_prefix: str = "usn") -> list[HostEvent]:
    """Turn journal records into host events.

    Each record is a dict with usn, entry, parent, ts, reason, attrs, name and offset.
    Paths are rebuilt from directory records in the journal itself, and consecutive
    records for the same file within collapse_seconds become one event.
    """
    dirs: dict[int, tuple[str, int]] = {}
    for r in records:
        if r["attrs"] & DIRECTORY and not (r["reason"] & 0x1000):  # skip RenameOldName
            dirs[r["entry"]] = (r["name"], r["parent"])

    def build_path(parent: int, name: str) -> str:
        parts = [name]
        seen = set()
        cur = parent
        while cur in dirs and cur not in seen and len(parts) < 64:
            seen.add(cur)
            dname, cur = dirs[cur]
            parts.append(dname)
        if cur == 5:      # MFT entry 5 is the volume root
            return "C:\\" + "\\".join(reversed(parts))
        return "?\\" + "\\".join(reversed(parts))

    events: list[HostEvent] = []
    open_ops: dict[int, HostEvent] = {}
    for r in records:
        if r["attrs"] & DIRECTORY:
            continue
        reasons = decode_reasons(r["reason"])
        prev = open_ops.get(r["entry"])
        if (prev is not None and prev.name == r["name"]
                and r["ts"] - prev.timestamp <= timedelta(seconds=collapse_seconds)
                and "Close" not in prev.reasons):
            prev.reasons = sorted(set(prev.reasons) | set(reasons))
            prev.kind = kind_from_reasons(prev.reasons)
            continue
        ev = HostEvent(id=f"{id_prefix}:{r['usn']}", timestamp=r["ts"], kind=kind_from_reasons(reasons),
                       path=build_path(r["parent"], r["name"]), name=r["name"],
                       reasons=reasons, source=label, source_offset=r["offset"])
        events.append(ev)
        open_ops[r["entry"]] = ev
    return events


def parse_usn(path: str, source_label: str | None = None, collapse_seconds: float = 1.0) -> list[HostEvent]:
    # Read in pieces: a $J copied from an image often starts with gigabytes of zeros.
    with open(path, "rb") as f:
        records = [r for r in iter_file_records(f) if r["ts"] is not None]
    return build_events(records, source_label or path, collapse_seconds)
