"""The cluster logic of scripts/copy_ntfs_files.py, against a made-up volume (the Windows calls need a VM)."""
import importlib.util
import io
import struct
from datetime import timedelta
from pathlib import Path

from tooltrace.host.usn import parse_usn

from test_usn import T, v2

spec = importlib.util.spec_from_file_location(
    "copy_ntfs_files", Path(__file__).resolve().parent.parent / "scripts" / "copy_ntfs_files.py")
cnf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cnf)

CLUSTER = 4096


def journal_file(n_records=600, sparse_clusters=5):
    """A $J as Windows keeps it: freed (zero) clusters, then whole clusters of records."""
    data, cluster = b"", b""
    for i in range(n_records):
        r = v2(100 + i, 5, 1000 + i, T + timedelta(seconds=i), 0x100, f"file_{i}.txt")
        if len(cluster) + len(r) > CLUSTER:          # Windows pads to the next cluster instead of splitting
            data += cluster + b"\0" * (CLUSTER - len(cluster))
            cluster = b""
        cluster += r
    tail = cluster                                   # the last cluster is only partly used
    return b"\0" * (sparse_clusters * CLUSTER) + data + tail, sparse_clusters


def scatter(data: bytes, sparse: int, lcns):
    """Place the file's allocated clusters on a fake volume in the given order, and return its runs."""
    n = -(-len(data) // CLUSTER)
    volume = bytearray(CLUSTER * (max(lcns) + n + 4))
    runs = [(0, -1, sparse)]
    pieces = [(sparse, sparse + 3), (sparse + 3, n - 2), (n - 2, n)]
    for (a, b), lcn in zip(pieces, lcns):
        chunk = data[a * CLUSTER:b * CLUSTER]
        volume[lcn * CLUSTER:lcn * CLUSTER + len(chunk)] = chunk
        runs.append((a, lcn, b - a))
    return bytes(volume), runs


def read_from(volume):
    def read_at(offset, length):
        assert offset % CLUSTER == 0 and length % CLUSTER == 0   # raw volume reads are whole sectors
        return volume[offset:offset + length]
    return read_at


def test_retrieval_pointers_buffer():
    buf = struct.pack("<IIq", 3, 0, 0) + struct.pack("<qqqqqq", 5, -1, 8, 1000, 20, 50)
    start, extents = cnf.parse_retrieval_pointers(buf)
    assert start == 0 and extents == [(5, -1), (8, 1000), (20, 50)]
    assert cnf.runs_from_extents(start, extents) == [(0, -1, 5), (5, 1000, 3), (8, 50, 12)]


def test_trimmed_copy_reads_like_the_whole_file(tmp_path):
    data, sparse = journal_file()
    volume, runs = scatter(data, sparse, lcns=[900, 40, 300])
    out = io.BytesIO()
    got = cnf.copy_runs(runs, CLUSTER, len(data), read_from(volume), out, keep_sparse=False)
    assert got == {"bytes_written": len(data) - sparse * CLUSTER, "sparse_bytes_left_out": sparse * CLUSTER}
    assert out.getvalue() == data[sparse * CLUSTER:]        # cut at the file's size, not the cluster

    whole, trimmed = tmp_path / "whole", tmp_path / "trimmed"
    whole.write_bytes(data)
    trimmed.write_bytes(out.getvalue())
    a, b = parse_usn(str(whole)), parse_usn(str(trimmed))
    assert len(a) == 600 and [(e.timestamp, e.name) for e in a] == [(e.timestamp, e.name) for e in b]


def test_copy_keeps_sparse_runs_as_zeros_and_reads_in_pieces(monkeypatch):
    monkeypatch.setattr(cnf, "PIECE", 2 * CLUSTER)
    data, sparse = journal_file()
    volume, runs = scatter(data, sparse, lcns=[10, 500, 200])
    out = io.BytesIO()
    cnf.copy_runs(runs, CLUSTER, len(data), read_from(volume), out, keep_sparse=True)
    assert out.getvalue() == data


def test_short_volume_read_is_an_error():
    data, sparse = journal_file()
    volume, runs = scatter(data, sparse, lcns=[10, 500, 200])
    try:
        cnf.copy_runs(runs, CLUSTER, len(data), lambda o, n: b"", io.BytesIO(), keep_sparse=False)
    except OSError as e:
        assert "short read" in str(e)
    else:
        raise AssertionError("a short read was accepted")


def test_refuses_to_run_off_windows(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cnf.os, "name", "posix")
    assert cnf.main([str(tmp_path)]) == 2
    assert "only on Windows" in capsys.readouterr().err
