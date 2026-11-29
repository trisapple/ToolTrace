import struct
from datetime import datetime, timezone

from tooltrace.host.usn import decode_reasons, iter_records, kind_from_reasons, parse_usn

EPOCH = 116444736000000000


def ft(dt):
    return int(dt.timestamp() * 1e7) + EPOCH


def v2(entry, parent, usn, dt, reason, name, attrs=0x20):
    n = name.encode("utf-16-le")
    length = (60 + len(n) + 7) & ~7
    body = struct.pack("<IHHQQqqIIIIHH", length, 2, 0, entry | (1 << 48), parent | (1 << 48), usn,
                       ft(dt), reason, 0, 0, attrs, len(n), 60) + n
    return body + b"\0" * (length - len(body))


def v3(entry, parent, usn, dt, reason, name, attrs=0x20):
    n = name.encode("utf-16-le")
    length = (76 + len(n) + 7) & ~7
    body = (struct.pack("<IHH", length, 3, 0) + entry.to_bytes(16, "little") + parent.to_bytes(16, "little")
            + struct.pack("<qqIIIIHH", usn, ft(dt), reason, 0, 0, attrs, len(n), 76) + n)
    return body + b"\0" * (length - len(body))


T = datetime(2026, 10, 5, 10, 0, 0, tzinfo=timezone.utc)


def test_reasons():
    assert decode_reasons(0x80000102) == ["DataExtend", "FileCreate", "Close"]
    assert kind_from_reasons(["FileCreate", "DataExtend"]) == "create"
    assert kind_from_reasons(["DataOverwrite"]) == "modify"
    assert kind_from_reasons(["RenameNewName"]) == "rename"


def test_parse_sparse_journal_with_paths(tmp_path):
    data = b"\0" * 8192   # sparse prefix
    data += v2(40, 5, 100, T, 0x100, "Users", attrs=0x10)
    data += v2(41, 40, 101, T, 0x100, "alex", attrs=0x10)
    data += v2(50, 41, 102, T, 0x100, "notes.txt")
    data += v2(50, 41, 103, T, 0x2, "notes.txt")
    data += v2(50, 41, 104, T, 0x80000002, "notes.txt")
    data += b"\0" * 4096
    data += v3(60, 41, 105, T.replace(minute=5), 0x80000200, "old.txt")
    p = tmp_path / "J"
    p.write_bytes(data)
    assert len(list(iter_records(data))) == 6
    events = parse_usn(str(p))
    assert [e.kind for e in events] == ["create", "delete"]
    assert events[0].path == "C:\\Users\\alex\\notes.txt"
    assert set(events[0].reasons) == {"FileCreate", "DataExtend", "Close"}
    assert events[1].name == "old.txt" and events[1].timestamp.minute == 5


def test_garbage_is_skipped():
    junk = b"\xff" * 64 + v2(50, 5, 1, T, 0x100, "a.txt")
    assert [r["name"] for r in iter_records(junk)] == ["a.txt"]


def test_empty_journal_file(tmp_path):
    p = tmp_path / "J"
    p.write_bytes(b"")
    assert parse_usn(str(p)) == []


def test_reading_in_pieces_finds_the_same_records():
    import io
    import random
    from tooltrace.host.usn import MAX_RECORD, iter_file_records
    rnd = random.Random(7)
    parts = [bytes(3 * MAX_RECORD)]                 # zeros first, as in a copied $J
    for i in range(3000):
        make = v2 if i % 2 else v3
        parts.append(make(100 + i, 5, 1000 + i, T, 0x100, f"file{i}" + "x" * rnd.randrange(0, 60) + ".txt"))
        if rnd.random() < 0.1:
            parts.append(bytes(8 * rnd.randrange(1, 4000)))   # gaps of zeros
        if rnd.random() < 0.05:
            parts.append(bytes(rnd.randrange(1, 256) for _ in range(8 * rnd.randrange(1, 20))))  # junk
    data = b"".join(parts)
    whole = [(r["offset"], r["name"]) for r in iter_records(data)]
    for chunk in (MAX_RECORD + 8, 3 * MAX_RECORD, 1 << 20):
        pieces = [(r["offset"], r["name"]) for r in iter_file_records(io.BytesIO(data), chunk)]
        assert pieces == whole, chunk
    assert len(whole) >= 3000
