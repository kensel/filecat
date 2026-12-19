"""Every file of an NTFS volume from its $MFT alone: count, modification
times and the newest file, without dissect and without mounting the volume.

$MFT is followed through its own data runs (record 0's non-resident $DATA),
so a fragmented MFT is read whole. A file's time is $STANDARD_INFORMATION's
modification time, the one Explorer shows. Records 0-23 (NTFS metadata) and
folders are not counted.
"""
from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone
from typing import Any

from .diskscan import _apply_fixups, _file_name

_CHUNK = 4 * 1024 * 1024
_FIRST_USER = 24
_ROOT = 5
_EXTEND = 11
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _runs(rec: bytes) -> list[tuple[int, int]] | None:
    """(start cluster, cluster count) of the non-resident $DATA in an MFT record."""
    pos = struct.unpack_from("<H", rec, 0x14)[0]
    while pos + 24 <= len(rec):
        atype, alen = struct.unpack_from("<II", rec, pos)
        if atype == 0xFFFFFFFF or alen < 24:
            return None
        if atype == 0x80 and rec[pos + 8] == 1 and rec[pos + 9] == 0:      # unnamed, non-resident
            off = pos + struct.unpack_from("<H", rec, pos + 0x20)[0]
            out, lcn = [], 0
            while off < pos + alen and rec[off]:
                hdr = rec[off]
                nlen, olen = hdr & 0x0F, hdr >> 4
                count = int.from_bytes(rec[off + 1:off + 1 + nlen], "little")
                delta = int.from_bytes(rec[off + 1 + nlen:off + 1 + nlen + olen], "little", signed=True)
                off += 1 + nlen + olen
                if olen == 0:            # sparse run: no clusters on disk
                    continue
                lcn += delta
                out.append((lcn, count))
            return out
        pos += alen
    return None


def _mtime(rec: bytes) -> int | None:
    """$STANDARD_INFORMATION's modification FILETIME."""
    pos = struct.unpack_from("<H", rec, 0x14)[0]
    while pos + 24 <= len(rec):
        atype, alen = struct.unpack_from("<II", rec, pos)
        if atype == 0xFFFFFFFF or alen < 24:
            return None
        if atype == 0x10 and rec[pos + 8] == 0:
            voff = struct.unpack_from("<H", rec, pos + 0x14)[0]
            if pos + voff + 16 <= len(rec):
                return struct.unpack_from("<Q", rec, pos + voff + 8)[0]
        pos += alen
    return None


def filetime_iso(ft: int) -> str:
    return (_EPOCH + timedelta(microseconds=ft // 10)).strftime("%Y-%m-%dT%H:%M:%SZ")


def walk(g: Any, off: int, fs: dict[str, Any], now: datetime | None = None) -> dict[str, Any] | None:
    """{"files", "newest", "newest_path", "mtimes"} of the NTFS volume at `off`
    (fs: the probe's NTFS boot-sector facts); "mtimes" is every file's
    FILETIME, sorted, for comparing two volumes. Files under \\$Extend (NTFS's
    own logs and metadata) are left out, and so are files dated more than a
    day after `now` (a camera's wrong clock), counted as "future" instead.
    None when $MFT is unreadable."""
    rec_size = fs.get("mft_record_size", 0)
    cluster = fs["bytes_per_sector"] * fs["sectors_per_cluster"]
    if not 256 <= rec_size <= 65536 or not cluster:
        return None
    first = bytearray(g.read(off + fs["mft_cluster"] * cluster, rec_size))
    if first[:4] != b"FILE" or not _apply_fixups(first):
        return None
    runs = _runs(bytes(first))
    if not runs:
        return None
    dirs: dict[int, tuple[int, str]] = {}
    files: list[tuple[int, int, int]] = []       # (filetime, parent record, record)
    recno = 0
    for lcn, count in runs:
        start, length = off + lcn * cluster, count * cluster
        pos = 0
        while pos < length:
            data = g.read(start + pos, min(_CHUNK, length - pos))
            if not data:
                break
            n = len(data) // rec_size
            for i in range(n):
                no = recno + i
                rec = bytearray(data[i * rec_size:(i + 1) * rec_size])
                if rec[:4] != b"FILE" or not _apply_fixups(rec):
                    continue
                flags = struct.unpack_from("<H", rec, 0x16)[0]
                if not flags & 1 or struct.unpack_from("<Q", rec, 0x20)[0]:   # free, or an extension record
                    continue
                fn = _file_name(bytes(rec))
                if flags & 2:
                    if fn:
                        dirs[no] = fn
                    continue
                if no < _FIRST_USER or not fn:
                    continue
                t = _mtime(bytes(rec))
                if t is not None:
                    files.append((t, fn[0], no))
            recno += n
            pos += n * rec_size

    hidden: dict[int, bool] = {}

    def under_extend(d: int) -> bool:
        chain = []
        while d not in hidden:
            if d == _EXTEND:
                hidden[d] = True
                break
            if d == _ROOT or d not in dirs or len(chain) > 256:
                hidden[d] = False
                break
            chain.append(d)
            d = dirs[d][0]
        for c in chain:
            hidden[c] = hidden[d]
        return hidden[d]

    limit = int(((now or datetime.now(timezone.utc)) + timedelta(days=1) - _EPOCH).total_seconds()) * 10_000_000
    kept = [f for f in files if not under_extend(f[1])]
    future = sum(1 for f in kept if f[0] > limit)
    kept = [f for f in kept if f[0] <= limit]
    mtimes = sorted(f[0] for f in kept)
    if not kept:
        return {"files": 0, "future": future, "newest": None, "newest_path": None, "mtimes": []}
    t, parent, no = max(kept)
    name = _name_of(g, off, runs, cluster, rec_size, no) or f"record {no}"
    parts, p, guard = [name], parent, 0
    while p != _ROOT and p in dirs and guard < 256:
        p, part = dirs[p]
        parts.append(part)
        guard += 1
    return {"files": len(mtimes), "future": future, "newest": filetime_iso(t),
            "newest_path": "\\" + "\\".join(reversed(parts)), "mtimes": mtimes}


def _name_of(g: Any, off: int, runs: list[tuple[int, int]], cluster: int, rec_size: int, no: int) -> str | None:
    """Read MFT record `no` again (through the runs) for its file name."""
    base = no * rec_size
    for lcn, count in runs:
        if base < count * cluster:
            rec = bytearray(g.read(off + lcn * cluster + base, rec_size))
            if rec[:4] == b"FILE" and _apply_fixups(rec):
                fn = _file_name(bytes(rec))
                return fn[1] if fn else None
            return None
        base -= count * cluster
    return None


def newer_than(mtimes: list[int], iso: str | None) -> int:
    """How many of the sorted FILETIMEs are later than `iso` (filetime_iso's form)."""
    if not iso:
        return len(mtimes)
    when = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    ft = int((when - _EPOCH).total_seconds()) * 10_000_000 + 9_999_999
    import bisect
    return len(mtimes) - bisect.bisect_right(mtimes, ft)
