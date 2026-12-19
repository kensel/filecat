"""NTFS $MFT walk: file count and newest file of a volume, through a fragmented $MFT."""
from __future__ import annotations

import struct
from datetime import datetime, timezone

from filecat.probe import mftwalk

REC = 1024
CLUSTER = 4096
FS = {"mft_record_size": REC, "bytes_per_sector": 512, "sectors_per_cluster": 8, "mft_cluster": 10}


def _ft(text: str) -> int:
    when = datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return int((when - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000


def _attr(atype: int, value: bytes) -> bytes:
    hdr = bytearray(24)
    struct.pack_into("<IIBBHHHIH", hdr, 0, atype, 24 + len(value) + (-(24 + len(value)) % 8), 0, 0, 0, 0, 0,
                     len(value), 24)
    return bytes(hdr) + value + bytes(-(24 + len(value)) % 8)


def _si(ft: int) -> bytes:
    v = bytearray(48)
    struct.pack_into("<QQ", v, 0, ft, ft)
    return _attr(0x10, bytes(v))


def _fn(parent: int, name: str) -> bytes:
    v = bytearray(0x42) + name.encode("utf-16-le")
    struct.pack_into("<Q", v, 0, parent)
    v[0x40], v[0x41] = len(name), 1
    return _attr(0x30, bytes(v))


def _data_runs(runs: list[tuple[int, int]]) -> bytes:
    rl, prev = bytearray(), 0
    for lcn, count in runs:
        delta = lcn - prev
        prev = lcn
        rl += bytes([0x11 if -128 <= delta < 128 else 0x21]) + bytes([count]) + \
            delta.to_bytes(1 if -128 <= delta < 128 else 2, "little", signed=True)
    rl += b"\0"
    hdr = bytearray(0x40)
    length = 0x40 + len(rl) + (-(0x40 + len(rl)) % 8)
    struct.pack_into("<IIBB", hdr, 0, 0x80, length, 1, 0)
    struct.pack_into("<H", hdr, 0x20, 0x40)
    return bytes(hdr) + bytes(rl) + bytes(length - 0x40 - len(rl))


def _record(attrs: bytes, flags: int = 1, base: int = 0) -> bytes:
    r = bytearray(REC)
    r[0:4] = b"FILE"
    struct.pack_into("<HH", r, 4, 0x30, 3)
    struct.pack_into("<H", r, 0x14, 0x38)
    struct.pack_into("<H", r, 0x16, flags)
    struct.pack_into("<Q", r, 0x20, base)
    body = attrs + struct.pack("<I", 0xFFFFFFFF)
    r[0x38:0x38 + len(body)] = body
    r[0x30:0x32] = b"\x01\x00"                    # update sequence number
    r[0x32:0x36] = bytes(r[510:512]) + bytes(r[1022:1024])
    r[510:512] = r[1022:1024] = b"\x01\x00"
    return bytes(r)


class Vol:
    def __init__(self) -> None:
        self.b = bytearray(64 * CLUSTER)

    def read(self, off: int, n: int) -> bytes:
        return bytes(self.b[off:off + n])


def test_walk_follows_the_runs_and_finds_the_newest_file():
    runs = [(10, 4), (30, 4)]                       # 16 records, then 16 more elsewhere
    recs: dict[int, bytes] = {
        0: _record(_fn(5, "$MFT") + _data_runs(runs)),
        5: _record(_fn(5, "."), flags=3),
        25: _record(_fn(5, "Users"), flags=3),
        26: _record(_si(_ft("2024-01-01 10:00:00")) + _fn(25, "a.txt")),
        27: _record(_si(_ft("2099-01-01 00:00:00")) + _fn(25, "deleted.txt"), flags=0),
        28: _record(_si(_ft("2099-01-01 00:00:00")) + _fn(25, "ext"), base=26),
        30: _record(_si(_ft("2025-06-01 12:00:00")) + _fn(25, "new.log")),
        3: _record(_si(_ft("2099-01-01 00:00:00")) + _fn(5, "$Volume")),        # metadata: not counted
    }
    v = Vol()
    for no, data in recs.items():
        lcn, idx = (10, no) if no < 16 else (30, no - 16)
        off = lcn * CLUSTER + idx * REC
        v.b[off:off + REC] = data
    w = mftwalk.walk(v, 0, FS)
    assert w["files"] == 2
    assert w["newest"] == "2025-06-01T12:00:00Z" and w["newest_path"] == "\\Users\\new.log"
    assert mftwalk.newer_than(w["mtimes"], "2024-06-01T00:00:00Z") == 1
    assert mftwalk.newer_than(w["mtimes"], "2025-06-01T12:00:00Z") == 0
    assert mftwalk.newer_than(w["mtimes"], None) == 2


def test_walk_rejects_a_volume_without_mft():
    assert mftwalk.walk(Vol(), 0, FS) is None


def test_extend_files_are_left_out():
    runs = [(10, 8)]
    recs = {
        0: _record(_fn(5, "$MFT") + _data_runs(runs)),
        11: _record(_fn(5, "$Extend"), flags=3),
        24: _record(_fn(11, "$RmMetadata"), flags=3),
        25: _record(_si(_ft("2099-01-01 00:00:00")) + _fn(24, "$TxfLog.blf")),
        26: _record(_si(_ft("2024-03-03 03:03:03")) + _fn(5, "real.txt")),
    }
    v = Vol()
    for no, data in recs.items():
        off = 10 * CLUSTER + no * REC
        v.b[off:off + REC] = data
    w = mftwalk.walk(v, 0, FS)
    assert w["files"] == 1 and w["newest_path"] == "\\real.txt" and w["newest"] == "2024-03-03T03:03:03Z"


def test_future_dated_files_do_not_count_as_newest():
    recs = {0: _record(_fn(5, "$MFT") + _data_runs([(10, 8)])),
            24: _record(_si(_ft("2031-02-19 23:18:21")) + _fn(5, "camera.jpg")),
            25: _record(_si(_ft("2026-12-01 08:00:00")) + _fn(5, "today.txt"))}
    v = Vol()
    for no, data in recs.items():
        off = 10 * CLUSTER + no * REC
        v.b[off:off + REC] = data
    w = mftwalk.walk(v, 0, FS, now=datetime(2026, 12, 18, tzinfo=timezone.utc))
    assert w["future"] == 1 and w["files"] == 1 and w["newest_path"] == "\\today.txt"
