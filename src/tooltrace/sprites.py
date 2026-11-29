"""Smooth checkbox images for the Sun Valley theme at display scales above 100%.

Sun Valley draws its controls from one small sprite sheet made for 100%. Tk can only resize a
photo image by whole-pixel zoom and subsample, which turns the thin tick in a checked box into
a staircase at 125% or 150%. For the checked boxes, this module resamples the box by area
averaging and draws the tick again as an anti-aliased line at the target size. It reads the
sheet with zlib alone, so it adds no dependency.
"""
from __future__ import annotations

import base64
import math
import re
import struct
import zlib
from pathlib import Path

# The tick in Sun Valley's 20 x 20 checkbox, in pixel coordinates (centre line), measured from the sheet.
TICK = ((5.6, 10.0), (8.4, 12.8), (14.6, 6.6))
TICK_WIDTH = 1.5
FILL_AT = (3, 10)      # a pixel of the box fill, clear of the tick
TICK_AT = (8, 12)      # a pixel on the tick
CLEAR = (4, 5, 16, 15)  # box interior that holds the tick and nothing else: x0, y0, x1, y1


def read_png(path) -> tuple[int, int, bytes]:
    """Decode an 8-bit RGBA, non-interlaced PNG to (width, height, RGBA bytes)."""
    data = Path(path).read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG file")
    pos, idat, w, h = 8, bytearray(), 0, 0
    while pos + 8 <= len(data):
        n = int.from_bytes(data[pos:pos + 4], "big")
        kind, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + n]
        pos += 12 + n
        if kind == b"IHDR":
            w, h, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", body)
            if (depth, ctype, interlace) != (8, 6, 0):
                raise ValueError("only 8-bit RGBA, non-interlaced PNG files are supported")
        elif kind == b"IDAT":
            idat += body
        elif kind == b"IEND":
            break
    raw = zlib.decompress(bytes(idat))
    stride = w * 4
    if len(raw) != h * (stride + 1):
        raise ValueError("PNG data has the wrong length")
    out = bytearray(h * stride)
    prev = bytearray(stride)
    for y in range(h):
        start = y * (stride + 1)
        f = raw[start]
        line = bytearray(raw[start + 1:start + 1 + stride])
        if f == 1:
            for i in range(4, stride):
                line[i] = (line[i] + line[i - 4]) & 255
        elif f == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 255
        elif f == 3:
            for i in range(stride):
                left = line[i - 4] if i >= 4 else 0
                line[i] = (line[i] + (left + prev[i]) // 2) & 255
        elif f == 4:
            for i in range(stride):
                a = line[i - 4] if i >= 4 else 0
                b = prev[i]
                c = prev[i - 4] if i >= 4 else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        elif f != 0:
            raise ValueError(f"unknown PNG filter {f}")
        out[y * stride:(y + 1) * stride] = line
        prev = line
    return w, h, bytes(out)


def png_base64(w: int, h: int, rgba: bytes) -> str:
    """Encode RGBA bytes as a PNG, base64 encoded for a Tk photo image."""
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    stride = w * 4
    raw = b"".join(b"\x00" + rgba[y * stride:(y + 1) * stride] for y in range(h))
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
    return base64.b64encode(png).decode("ascii")


def sprite_info(path) -> dict[str, tuple[int, int, int, int]]:
    """Name -> (x, y, width, height) from a Sun Valley sprites_<theme>.tcl file."""
    text = Path(path).read_text(encoding="utf-8")
    return {m[0]: (int(m[1]), int(m[2]), int(m[3]), int(m[4]))
            for m in re.findall(r"^\s*([\w-]+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", text, re.M)}


def _area_weights(n_src: int, n_dst: int) -> list[list[tuple[int, float]]]:
    """For each destination pixel, the source pixels it covers and their share of it."""
    s = n_src / n_dst
    out = []
    for d in range(n_dst):
        lo, hi = d * s, (d + 1) * s
        out.append([(i, (min(hi, i + 1) - max(lo, i)) / s)
                    for i in range(math.floor(lo), math.ceil(hi)) if min(hi, i + 1) - max(lo, i) > 1e-9])
    return out


def resample(sheet: tuple[int, int, bytes], box: tuple[int, int, int, int], nw: int, nh: int) -> bytearray:
    """Scale the region box = (x, y, w, h) of the sheet to nw x nh by area averaging (premultiplied alpha)."""
    sw, _, px = sheet
    x0, y0, w, h = box
    wx, wy = _area_weights(w, nw), _area_weights(h, nh)
    out = bytearray(nw * nh * 4)
    for oy in range(nh):
        for ox in range(nw):
            r = g = b = a = 0.0
            for sy, fy in wy[oy]:
                row = (y0 + sy) * sw + x0
                for sx, fx in wx[ox]:
                    k = (row + sx) * 4
                    al = px[k + 3] * fx * fy
                    r += px[k] * al
                    g += px[k + 1] * al
                    b += px[k + 2] * al
                    a += al
            if a > 0:
                o = (oy * nw + ox) * 4
                out[o:o + 4] = bytes((min(255, round(r / a)), min(255, round(g / a)),
                                      min(255, round(b / a)), min(255, round(a))))
    return out


def _segment_distance(px: float, py: float, a: tuple[float, float], b: tuple[float, float]) -> float:
    dx, dy = b[0] - a[0], b[1] - a[1]
    t = max(0.0, min(1.0, ((px - a[0]) * dx + (py - a[1]) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - a[0] - t * dx, py - a[1] - t * dy)


def checked_box(sheet: tuple[int, int, bytes], box: tuple[int, int, int, int], scale: float) -> tuple[int, int, bytes]:
    """A checked-box sprite at scale: the box resampled, and the tick redrawn as a smooth line."""
    sw, _, px = sheet
    x0, y0, w, h = box
    nw, nh = round(w * scale), round(h * scale)
    out = resample(sheet, box, nw, nh)

    def colour(at):
        k = ((y0 + at[1]) * sw + x0 + at[0]) * 4
        return px[k:k + 3]
    fill, tick = colour(FILL_AT), colour(TICK_AT)
    sx, sy = nw / w, nh / h
    pts = [(x * sx, y * sy) for x, y in TICK]
    half = TICK_WIDTH * min(sx, sy) / 2
    n = 4  # samples per pixel side
    cx0, cy0, cx1, cy1 = (math.floor(CLEAR[0] * sx), math.floor(CLEAR[1] * sy),
                          math.ceil(CLEAR[2] * sx), math.ceil(CLEAR[3] * sy))
    for y in range(cy0, min(cy1, nh)):
        for x in range(cx0, min(cx1, nw)):
            hits = 0
            for j in range(n):
                for i in range(n):
                    qx, qy = x + (i + 0.5) / n, y + (j + 0.5) / n
                    if min(_segment_distance(qx, qy, pts[0], pts[1]),
                           _segment_distance(qx, qy, pts[1], pts[2])) <= half:
                        hits += 1
            c = hits / (n * n)
            o = (y * nw + x) * 4
            out[o:o + 3] = bytes(round(fill[k] * (1 - c) + tick[k] * c) for k in range(3))
    return nw, nh, bytes(out)


def is_checked_box(name: str) -> bool:
    """The sprites that show a tick: check-rest, check-hover and so on, not the unticked or dash ones."""
    return name.startswith("check-") and not name.startswith(("check-unsel", "check-tri"))
