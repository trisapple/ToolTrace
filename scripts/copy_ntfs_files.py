#!/usr/bin/env python3
"""Copy the raw change journal ($J) and $MFT from a live NTFS volume, without KAPE.

Run on Windows as an administrator (Python 3.9 or later, nothing to install):

  python copy_ntfs_files.py OUTDIR             (volume C:)
  python copy_ntfs_files.py OUTDIR --volume D:

Writes OUTDIR\\$MFT and OUTDIR\\$Extend\\$J, the layout KAPE uses, plus OUTDIR\\copy_ntfs_files.json saying
how each file was copied. Windows keeps both files open, so they cannot be copied like other files.
Instead the script asks Windows where each file's clusters are on the volume
(FSCTL_GET_RETRIEVAL_POINTERS) and reads those clusters straight from \\\\.\\C:, as KAPE's raw copier does.

$J is sparse: Windows frees its oldest part as the journal grows, so it can be gigabytes long and mostly
empty. Only the clusters that hold data are written, in order. Records never span a freed range, so
ToolTrace and MFTECmd read the result as they read KAPE's copy.

If Windows refuses to locate $J's clusters, the journal is read through FSCTL_READ_USN_JOURNAL instead.
That returns the same records in the same binary format (USN_RECORD_V2), but without the freed ranges
and padding of the file itself; copy_ntfs_files.json records which method was used.

Nothing on the volume is changed: every handle is opened for reading only.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from pathlib import Path

FSCTL_GET_RETRIEVAL_POINTERS = 0x00090073
FSCTL_QUERY_USN_JOURNAL = 0x000900F4
FSCTL_READ_USN_JOURNAL = 0x000900BB
ERROR_MORE_DATA = 234
ERROR_HANDLE_EOF = 38
SPARSE = -1
PIECE = 4 * 1024 * 1024  # bytes read from the volume at a time


def parse_retrieval_pointers(buf: bytes, count_hint: int | None = None) -> tuple[int, list[tuple[int, int]]]:
    """RETRIEVAL_POINTERS_BUFFER: (StartingVcn, [(NextVcn, Lcn), ...]). Lcn -1 marks a sparse run."""
    count = struct.unpack_from("<I", buf, 0)[0] if count_hint is None else count_hint
    start = struct.unpack_from("<q", buf, 8)[0]   # 4 bytes of padding after ExtentCount
    extents = [struct.unpack_from("<qq", buf, 16 + 16 * i) for i in range(count)]
    return start, extents


def runs_from_extents(start_vcn: int, extents: list[tuple[int, int]]) -> list[tuple[int, int, int]]:
    """Turn (NextVcn, Lcn) pairs into (vcn, lcn, clusters) runs."""
    runs, vcn = [], start_vcn
    for next_vcn, lcn in extents:
        runs.append((vcn, lcn, next_vcn - vcn))
        vcn = next_vcn
    return runs


def copy_runs(runs, cluster: int, size: int, read_at, out, keep_sparse: bool) -> dict:
    """Write the file's data from its cluster runs. read_at(offset, length) reads the volume.

    Sparse runs are written as zeros when keep_sparse is set, and left out otherwise. The last run is
    cut at the file's size, since the final cluster is only partly used."""
    written = skipped = 0
    for vcn, lcn, clusters in runs:
        begin = vcn * cluster
        if begin >= size:
            break
        length = min(clusters * cluster, size - begin)
        if lcn == SPARSE:
            if keep_sparse:
                zeros = bytes(min(length, PIECE))
                left = length
                while left:
                    n = min(left, len(zeros))
                    out.write(zeros[:n])
                    left -= n
                written += length
            else:
                skipped += length
            continue
        done = 0
        while done < length:
            # Raw volume reads must be whole sectors, so read whole clusters and cut the tail.
            want = min(PIECE, length - done)
            aligned = -(-want // cluster) * cluster
            data = read_at(lcn * cluster + done, aligned)
            if len(data) < want:
                raise OSError(f"short read from the volume at cluster {lcn + done // cluster}")
            out.write(data[:want])
            done += want
        written += length
    return {"bytes_written": written, "sparse_bytes_left_out": skipped}


# ---------------------------------------------------------------- Windows calls

def _win():
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                              wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.DeviceIoControl.restype = wintypes.BOOL
    k.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                  wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    k.GetFileSizeEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_longlong)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.GetDiskFreeSpaceW.argtypes = [wintypes.LPCWSTR] + [ctypes.POINTER(wintypes.DWORD)] * 4
    return ctypes, wintypes, k


def _open(k, ctypes, path: str, access: int):
    FILE_SHARE_ALL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS = 7, 3, 0x02000000
    h = k.CreateFileW(path, access, FILE_SHARE_ALL, None, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, None)
    if h in (None, ctypes.c_void_p(-1).value):
        raise OSError(ctypes.get_last_error(), f"cannot open {path}: {ctypes.FormatError(ctypes.get_last_error())}")
    return h


def _ioctl(k, ctypes, wintypes, h, code: int, inbuf: bytes, out_size: int) -> tuple[int, bytes]:
    """Returns (Windows error code, output). Error 0 means success."""
    src = ctypes.create_string_buffer(inbuf, len(inbuf))
    dst = ctypes.create_string_buffer(out_size)
    got = wintypes.DWORD(0)
    ok = k.DeviceIoControl(h, code, src, len(inbuf), dst, out_size, ctypes.byref(got), None)
    err = 0 if ok else ctypes.get_last_error()
    return err, dst.raw[:got.value]


def file_runs(k, ctypes, wintypes, path: str) -> tuple[list[tuple[int, int, int]], int]:
    """The cluster runs and size of a file, from FSCTL_GET_RETRIEVAL_POINTERS."""
    FILE_READ_ATTRIBUTES = 0x80
    h = _open(k, ctypes, path, FILE_READ_ATTRIBUTES)
    try:
        size = ctypes.c_longlong(0)
        if not k.GetFileSizeEx(h, ctypes.byref(size)):
            raise OSError(ctypes.get_last_error(), f"cannot read the size of {path}")
        runs, vcn = [], 0
        while True:
            err, out = _ioctl(k, ctypes, wintypes, h, FSCTL_GET_RETRIEVAL_POINTERS, struct.pack("<q", vcn), 1 << 20)
            if err == ERROR_HANDLE_EOF:
                break
            if err not in (0, ERROR_MORE_DATA):
                raise OSError(err, f"cannot locate the clusters of {path}: {ctypes.FormatError(err)}")
            start, extents = parse_retrieval_pointers(out)
            runs += runs_from_extents(start, extents)
            if err == 0 or not extents:
                break
            vcn = extents[-1][0]
        return runs, size.value
    finally:
        k.CloseHandle(h)


def read_journal_api(k, ctypes, wintypes, volume_path: str, out) -> dict:
    """Every record still in the journal, from FSCTL_READ_USN_JOURNAL, written as USN_RECORD_V2 records."""
    GENERIC_READ = 0x80000000
    h = _open(k, ctypes, volume_path, GENERIC_READ)
    try:
        err, q = _ioctl(k, ctypes, wintypes, h, FSCTL_QUERY_USN_JOURNAL, b"", 80)
        if err:
            raise OSError(err, f"cannot query the change journal: {ctypes.FormatError(err)}")
        journal_id, first_usn, next_usn = struct.unpack_from("<Qqq", q, 0)
        usn, written, records = first_usn, 0, 0
        while usn < next_usn:
            # READ_USN_JOURNAL_DATA_V0: StartUsn, ReasonMask, ReturnOnlyOnClose, Timeout, BytesToWaitFor, UsnJournalID
            req = struct.pack("<qIIqqQ", usn, 0xFFFFFFFF, 0, 0, 0, journal_id)
            err, buf = _ioctl(k, ctypes, wintypes, h, FSCTL_READ_USN_JOURNAL, req, 1 << 20)
            if err == ERROR_HANDLE_EOF or len(buf) <= 8:
                break
            if err:
                raise OSError(err, f"reading the change journal failed: {ctypes.FormatError(err)}")
            out.write(buf[8:])
            written += len(buf) - 8
            off = 8
            while off + 4 <= len(buf):
                n = struct.unpack_from("<I", buf, off)[0]
                if n == 0:
                    break
                records += 1
                off += n
            usn = struct.unpack_from("<q", buf, 0)[0]
        return {"bytes_written": written, "records": records, "journal_id": f"0x{journal_id:016x}",
                "first_usn": first_usn, "next_usn": next_usn}
    finally:
        k.CloseHandle(h)


def raw_copy(k, ctypes, wintypes, volume: str, path: str, dest: Path, keep_sparse: bool) -> dict:
    sectors, nbytes, free, total = (wintypes.DWORD() for _ in range(4))
    if not k.GetDiskFreeSpaceW(volume + "\\", ctypes.byref(sectors), ctypes.byref(nbytes),
                               ctypes.byref(free), ctypes.byref(total)):
        raise OSError(ctypes.get_last_error(), f"cannot read the cluster size of {volume}")
    cluster = sectors.value * nbytes.value
    runs, size = file_runs(k, ctypes, wintypes, path)
    with open("\\\\.\\" + volume, "rb", buffering=0) as vol, open(dest, "wb") as out:
        def read_at(offset, length):
            vol.seek(offset)
            return vol.read(length)
        result = copy_runs(runs, cluster, size, read_at, out, keep_sparse)
    result.update(method="raw clusters (FSCTL_GET_RETRIEVAL_POINTERS)", logical_size=size,
                  cluster_size=cluster, runs=len(runs))
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("outdir")
    ap.add_argument("--volume", default="C:")
    args = ap.parse_args(argv)
    if os.name != "nt":
        print("This copies files from a live Windows volume, so it runs only on Windows.", file=sys.stderr)
        return 2
    volume = args.volume.rstrip("\\").upper()
    out = Path(args.outdir)
    (out / "$Extend").mkdir(parents=True, exist_ok=True)
    ctypes, wintypes, k = _win()
    report, failed = {"volume": volume}, False

    try:
        report["$MFT"] = raw_copy(k, ctypes, wintypes, volume, volume + "\\$MFT", out / "$MFT", keep_sparse=True)
        print(f"$MFT: {report['$MFT']['bytes_written'] / 1024**2:.0f} MB")
    except OSError as e:
        report["$MFT"] = {"error": str(e)}
        failed = True
        print(f"$MFT not copied: {e}", file=sys.stderr)

    j = out / "$Extend" / "$J"
    try:
        report["$J"] = raw_copy(k, ctypes, wintypes, volume, volume + "\\$Extend\\$UsnJrnl:$J", j, keep_sparse=False)
    except OSError as e:
        print(f"Windows would not locate $J's clusters ({e}); reading the journal through the API instead")
        try:
            with open(j, "wb") as f:
                report["$J"] = read_journal_api(k, ctypes, wintypes, "\\\\.\\" + volume, f)
            report["$J"].update(method="FSCTL_READ_USN_JOURNAL (records only, not the file itself)",
                                raw_copy_error=str(e))
        except OSError as e2:
            report["$J"] = {"error": f"{e}; then {e2}"}
            failed = True
            print(f"$J not copied: {e2}", file=sys.stderr)
    if "error" not in report["$J"]:
        r = report["$J"]
        print(f"$J: {r['bytes_written'] / 1024**2:.0f} MB by {r['method']}"
              + (f", {r['sparse_bytes_left_out'] / 1024**2:.0f} MB of freed space left out"
                 if r.get("sparse_bytes_left_out") else ""))
    (out / "copy_ntfs_files.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
