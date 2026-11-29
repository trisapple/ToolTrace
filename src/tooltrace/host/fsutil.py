"""Parser for the change journal exported with Windows' built-in fsutil.

    fsutil usn readjournal C: csv > usn.csv

This needs no extra software, only an administrator prompt. Verified on
Windows 11 (September 2026): a few "Name : value" lines, a blank line, then a
CSV header:

    Usn,File name,File name length,Reason #,Reason,Time stamp,File attributes #,
    File attributes,File ID,Parent file ID,Source info #,Source info,...

Reason # and File attributes # are hex masks, File ID and Parent file ID are
128-bit hex values whose low 48 bits are the MFT entry number. Time stamp is
written in the exporting machine's LOCAL time with one-second resolution
(e.g. "9/23/2026 18:15:04"), so the time zone of that machine must be known. The date follows that
machine's regional format; the day/month order is worked out from the file (see date_order).
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..model import HostEvent
from .usn import build_events

# "9/23/2026 18:15:04", "23.09.2026 18:15:04", "2026-09-23 18:15:04", "9/23/2026 6:15:04 PM": the date
# follows the exporting machine's regional format, so the day/month order is worked out per file.
_STAMP = re.compile(r"(\d{1,4})[/.-](\d{1,2})[/.-](\d{1,4})[ T]+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([AP]M)?",
                    re.IGNORECASE)
ORDERS = {"mdy": "month/day/year", "dmy": "day/month/year", "ymd": "year-month-day"}


def is_local(spec: str | None) -> bool:
    return not spec or spec.strip().lower() == "local"


def parse_tz(spec: str | None) -> tzinfo:
    """'local' (analysing machine), 'UTC', an offset such as +08:00 / -0500, or a place such as Europe/London."""
    if is_local(spec):
        return datetime.now().astimezone().tzinfo
    spec = spec.strip()
    if spec.upper() in ("UTC", "Z", "GMT"):
        return timezone.utc
    error = ValueError(f"'{spec}' is not a time zone ToolTrace understands. Use local, UTC, an offset such as "
                       "+08:00 or -05:00, or a place such as Europe/London.")
    if "/" in spec:
        try:
            return ZoneInfo(spec)
        except (ZoneInfoNotFoundError, ValueError):
            raise error from None
    m = re.fullmatch(r"(?:UTC|GMT)?([+-]?)(\d{1,2})(?::?(\d{2}))?", spec, re.IGNORECASE)
    hours, minutes = (int(m.group(2)), int(m.group(3) or 0)) if m else (99, 0)
    if hours > 14 or minutes > 59:
        raise error
    sign = -1 if m.group(1) == "-" else 1
    return timezone(sign * timedelta(hours=hours, minutes=minutes))


def _fields(value: str) -> tuple[int, ...] | None:
    m = _STAMP.fullmatch((value or "").strip())
    if not m:
        return None
    a, b, c, h, mi, sec, ampm = m.groups()
    h = int(h)
    if ampm:
        h = h % 12 + (12 if ampm.upper() == "PM" else 0)
    return int(a), int(b), int(c), h, int(mi), int(sec or 0)


def _naive(f: tuple[int, ...], order: str, fold: int = 0) -> datetime | None:
    a, b, c, h, mi, sec = f
    y, mo, d = {"ymd": (a, b, c), "mdy": (c, a, b), "dmy": (c, b, a)}[order]
    try:
        return datetime(y, mo, d, h, mi, sec, fold=fold)
    except ValueError:
        return None


def date_order(rows: list[tuple[int, tuple[int, ...]]], dotted: bool = False) -> tuple[str, str]:
    """Work out the day/month order from (usn, fields) rows. Returns the order and how it was decided.
    dotted: the dates are written like 23.09.2026, which only day-first regions do."""
    if rows and all(f[0] > 31 for _, f in rows):
        return "ymd", "the year comes first"
    if dotted:
        return "dmy", "the dates use dots, which only day-first regions write"
    # Rows that can only be read one way. fsutil can change format partway through an export (seen when the
    # region changed while it ran), so go by the majority; parse_fsutil_csv reads the others the other way.
    day_first = sum(1 for _, f in rows if 12 < f[0] <= 31 and f[1] <= 12)
    month_first = sum(1 for _, f in rows if 12 < f[1] <= 31 and f[0] <= 12)
    if day_first and month_first:
        order = "dmy" if day_first >= month_first else "mdy"
        minority = min(day_first, month_first)
        return order, (f"most dates can only be read this way; {minority} row(s) written the other way, "
                       "as when the region changes during the export, were read that way")
    if day_first or month_first:
        return ("dmy" if day_first else "mdy"), "a date in the file can only be read this way"
    # Both readings are valid: the change journal is written in order, so the right one runs forwards.
    ordered = [f for _, f in sorted(rows)]

    def backwards(order):
        times = [t for t in (_naive(f, order) for f in ordered) if t]
        return sum(1 for x, y in zip(times, times[1:]) if y < x - timedelta(hours=2))
    back_mdy, back_dmy = backwards("mdy"), backwards("dmy")
    if back_mdy != back_dmy:
        return ("mdy" if back_mdy < back_dmy else "dmy"), "only this reading keeps the journal in time order"
    # A journal running 13 days or more has a day above 12, so an undecided file covers under 12 days. Read the
    # right way its dates are close together; read the wrong way they jump a month for every day.
    def span(order):
        times = [t for t in (_naive(f, order) for f in ordered) if t]
        return max(times) - min(times) if times else timedelta(0)
    span_mdy, span_dmy = span("mdy"), span("dmy")
    if span_mdy != span_dmy:
        return ("mdy" if span_mdy < span_dmy else "dmy"), "only this reading keeps the dates close together"
    return "mdy", "assumed, as the dates do not show the order (month/day is fsutil's US default)"


def _to_utc(f: tuple[int, ...], order: str, tz: tzinfo | None, fold: int) -> datetime | None:
    naive = _naive(f, order, fold)
    if naive is None:
        return None
    local = naive.astimezone() if tz is None else naive.replace(tzinfo=tz)
    return local.astimezone(timezone.utc)


def _hex(value: str) -> int:
    value = (value or "").strip()
    try:
        return int(value, 16)
    except ValueError:
        return 0


def parse_fsutil_csv(path: str, tz_spec: str | None = "local", collapse_seconds: float = 1.0,
                     info: dict | None = None) -> list[HostEvent]:
    """info, if given, receives "dates": the day/month order used and why."""
    tz = None if is_local(tz_spec) else parse_tz(tz_spec)
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        text = f.read()
    if "\x00" in text[:200]:                       # PowerShell's ">" writes UTF-16
        with open(path, encoding="utf-16", errors="replace") as f:
            text = f.read()
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if l.startswith("Usn,") and "Reason" in l), None)
    if start is None:
        raise RuntimeError(f"{path}: no 'Usn,...' header found. Is this fsutil usn readjournal csv output?")
    reader = csv.DictReader(io.StringIO("\n".join(lines[start:])))
    rows = []
    for i, row in enumerate(reader, start + 2):
        f = _fields(row.get("Time stamp", ""))
        try:
            usn = int(row.get("Usn") or 0)
        except ValueError:
            continue
        if f is not None:
            rows.append((usn, i, f, row))
    dotted = any(re.match(r"\s*\d{1,2}\.\d{1,2}\.\d{4}", r.get("Time stamp") or "") for _, _, _, r in rows[:100])
    order, why = date_order([(usn, f) for usn, _, f, _ in rows], dotted)
    records, latest, switched = [], None, 0
    for usn, i, f, row in sorted(rows, key=lambda r: r[0]):
        row_order = order
        ts = _to_utc(f, order, tz, 0)
        if ts is None and order in ("mdy", "dmy"):     # a row written the other way (see date_order)
            row_order = "dmy" if order == "mdy" else "mdy"
            ts = _to_utc(f, row_order, tz, 0)
            switched += ts is not None
        if ts is None:
            continue
        # In the hour repeated when clocks go back, journal order says which of the two it was.
        later = _to_utc(f, row_order, tz, 1)
        if later != ts and latest is not None and ts < latest - timedelta(seconds=2):
            ts = later
        latest = ts if latest is None else max(latest, ts)
        records.append({"offset": i, "usn": usn, "name": row.get("File name", ""),
                        "entry": _hex(row.get("File ID", "")) & 0xFFFFFFFFFFFF,
                        "parent": _hex(row.get("Parent file ID", "")) & 0xFFFFFFFFFFFF,
                        "ts": ts, "reason": _hex(row.get("Reason #", "")),
                        "attrs": _hex(row.get("File attributes #", ""))})
    if info is not None:
        info["dates"] = f"{ORDERS[order]}: {why}"
        if switched and "written the other way" not in why:
            info["dates"] += f"; {switched} row(s) written the other way were read that way"
    return build_events(records, path, collapse_seconds, id_prefix="fsutil")
