"""`filecat dupes --images`: disk images that are copies of each other, whatever
their size or container format, found from the identifiers the scan's disk
probe recorded (probe/disk.py). Nothing is read for this; the catalog is enough.

A copy of a disk keeps the identifiers written inside it, while its file size
depends on the container (raw, fixed or dynamic VHD, VHDX, sparse VMDK, qcow2,
VDI) and on its history. So images are linked by what they hold:

* disk level: the GPT disk GUID, the MBR disk signature, a VHD's unique id;
* volume level: the GPT unique partition GUID, the NTFS volume serial (64-bit),
  ext / Btrfs / LUKS UUIDs, the BitLocker volume GUID, the LVM PV UUID.
  FAT and exFAT serials (32-bit) are shown but never link two images.

Images that share any of them form a cluster. Its verdict:

* "same disk": every image shares a disk identifier and the same volume IDs;
* "same disk, volumes differ": a disk identifier is shared, but a partition was
  reformatted, added or removed since;
* "shares volumes": only partitions are shared, e.g. a volume cloned onto
  another disk, or a P2V conversion.

An identifier says where a disk came from, not that it is unchanged: a copy
that was booted afterwards keeps its GUIDs. `--dissect` settles that: each
image's file listing is read (dissect's target-query, imagelist.py), and
the cluster shows each copy's file count, newest file and whether the
listings are identical. Those results are kept in the record
(probe.listing, valid while the file's size and mtime stay the same), since
reading a listing takes minutes to hours over SMB.

Separately, images whose names differ only by a disk-image extension
(`x.vhdx` and `x.vmdk`) are listed, as conversions often keep the name.
"""
from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from . import imagelist
from .summary import _human_bytes

DISK_SUFFIXES = imagelist.IMAGE_SUFFIXES + (".qcow", ".hdd")
_TAIL = re.compile(r"(?:-flat|-s\d{3}|-f\d{3}|-delta|-\d{6})$", re.I)
_FS_UUID = {"ext": "ext UUID", "btrfs": "Btrfs UUID", "luks": "LUKS UUID"}


def stem(name: str) -> tuple[str, str] | None:
    """(stem, extension) of a disk image name, case folded, with VMware's
    extent tails (-flat, -s001, -000001) taken off; None for other names."""
    low = name.lower()
    for suf in DISK_SUFFIXES:
        if low.endswith(suf):
            return _TAIL.sub("", low[:-len(suf)]), suf
    return None


def disk_keys(probe: dict[str, Any]) -> list[tuple[str, str]]:
    keys = []
    if probe.get("disk_guid"):
        keys.append(("disk GUID", probe["disk_guid"]))
    if probe.get("mbr_signature"):
        keys.append(("MBR signature", probe["mbr_signature"]))
    if probe.get("format") == "vhd" and probe.get("unique_id"):
        keys.append(("VHD id", probe["unique_id"].upper()))
    return keys


def volume_keys(probe: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(location, kind, value) of every linking volume identifier."""
    out = []
    for p in probe.get("partitions") or []:
        if p.get("guid"):
            out.append((p["location"], "partition GUID", p["guid"]))
    for fs in probe.get("filesystems") or []:
        loc, t = fs.get("location", "?"), fs.get("type")
        if t == "ntfs" and fs.get("volume_serial"):
            out.append((loc, "NTFS serial", fs["volume_serial"]))
        elif t in _FS_UUID and fs.get("uuid"):
            out.append((loc, _FS_UUID[t], str(fs["uuid"]).upper()))
        elif t == "bitlocker" and fs.get("volume_guid"):
            out.append((loc, "BitLocker volume GUID", fs["volume_guid"].upper()))
        elif t == "lvm" and fs.get("pv_uuid"):
            out.append((loc, "LVM PV UUID", fs["pv_uuid"]))
    return out


def _when(ns: Any) -> str:
    if not isinstance(ns, int):
        return "?"
    return datetime.fromtimestamp(ns / 1e9, timezone.utc).strftime("%Y-%m-%d %H:%M")


def _image(d: dict[str, Any]) -> dict[str, Any]:
    p = d.get("probe") or {}
    return {"root": d["root"], "rel_path": d["rel_path"], "size": d.get("size"),
            "mtime": _when(d.get("mtime_ns")), "mtime_ns": d.get("mtime_ns"),
            "format": "-".join(x for x in (p.get("format"), p.get("variant")) if x) or "?",
            "virtual_size": p.get("virtual_size"), "partition_table": p.get("partition_table"),
            "disk_ids": [f"{k} {v}" for k, v in disk_keys(p)],
            "volume_ids": [f"{loc}: {k} {v}" for loc, k, v in volume_keys(p)],
            **({"listing": p["listing"]} if _listing_current(d) else {})}


def _listing_current(d: dict[str, Any]) -> bool:
    lst = (d.get("probe") or {}).get("listing")
    return bool(lst) and lst.get("size") == d.get("size") and lst.get("mtime_ns") == d.get("mtime_ns")


def find_image_copies(docs: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Clusters of disk-image records that share a disk or volume identifier,
    largest first. Each: {"images": [...], "shared": [...], "verdict": str,
    "bytes": total file size}; the records themselves under "_docs"."""
    docs = [d for d in docs if d.get("probe")]
    parent = list(range(len(docs)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    holders: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, d in enumerate(docs):
        p = d["probe"]
        for k in disk_keys(p):
            holders[k].append(i)
        for _loc, kind, value in volume_keys(p):
            holders[(kind, value)].append(i)
    for idx in holders.values():
        for j in idx[1:]:
            parent[find(j)] = find(idx[0])

    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(docs)):
        groups[find(i)].append(i)
    out = []
    for idx in groups.values():
        if len(idx) < 2:
            continue
        members = [docs[i] for i in idx]
        out.append(_describe(members, holders, idx))
    out.sort(key=lambda c: (-c["bytes"], c["images"][0]["rel_path"]))
    return out


def _describe(members: list[dict[str, Any]], holders: dict[tuple[str, str], list[int]],
              idx: list[int]) -> dict[str, Any]:
    n = len(members)
    inside = set(idx)
    shared = []
    for (kind, value), who in holders.items():
        common = [i for i in dict.fromkeys(who) if i in inside]
        if len(common) > 1:
            shared.append(f"{kind} {value}" + ("" if len(common) == n else f" ({len(common)} of {n})"))
    disk_sets = [set(disk_keys(d["probe"])) for d in members]
    vol_sets = [{(k, v) for _l, k, v in volume_keys(d["probe"])} for d in members]
    if set.intersection(*disk_sets):
        verdict = "same disk" if all(v == vol_sets[0] for v in vol_sets) else "same disk, volumes differ"
    else:
        verdict = "shares volumes"
    sizes = {d["probe"].get("virtual_size") for d in members} - {None}
    if len(sizes) > 1:
        verdict += ", virtual sizes differ (resized?)"
    return {"verdict": verdict, "images": sorted((_image(d) for d in members),
                                                 key=lambda m: (m["root"], m["rel_path"])),
            "shared": sorted(shared), "bytes": sum(d.get("size") or 0 for d in members),
            "_docs": members}


def same_names(docs: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Disk images whose names differ only in their disk-image extension
    (`x.vhdx`, `x.vmdk`): {"stem", "images": [{root, rel_path, size}]}."""
    by_stem: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in docs:
        s = stem(d.get("name") or d["rel_path"].rsplit("/", 1)[-1])
        if s:
            by_stem[s[0]].append({"root": d["root"], "rel_path": d["rel_path"], "size": d.get("size"),
                                  "ext": s[1]})
    out = [{"stem": k, "images": sorted(v, key=lambda m: (m["root"], m["rel_path"]))}
           for k, v in by_stem.items() if len({m["ext"] for m in v}) > 1]
    out.sort(key=lambda g: -sum(m["size"] or 0 for m in g["images"]))
    return out


# --- file listings (dissect) -------------------------------------------

def add_listings(exe: str, cluster: dict[str, Any], local_path: Callable[[str, str], str],
                 backend: Any, say: Callable[[str], None]) -> None:
    """Fill each image's "listing" ({files, newest, newest_path, digest}) from a
    full walk, unless the record already holds one for the file as it is now;
    a new one is written back to the record. Sets cluster["listings"]."""
    for img, doc in zip(cluster["images"], _by_image(cluster)):
        if "listing" in img:
            continue
        path = local_path(img["root"], img["rel_path"])
        say(f"dupes: listing {img['root']} {img['rel_path']} ...")
        try:
            summary = imagelist.summarize(exe, path)
        except (imagelist.ListingError, OSError) as exc:
            img["listing"] = {"error": str(exc)}
            continue
        img["listing"] = {**summary, "size": doc.get("size"), "mtime_ns": doc.get("mtime_ns")}
        fresh = backend.get(doc["root"], doc["rel_path"])
        if fresh is not None and fresh.get("size") == doc.get("size") \
                and fresh.get("mtime_ns") == doc.get("mtime_ns"):
            fresh.setdefault("probe", {})["listing"] = img["listing"]
            backend.put(fresh)
    digests = {(img.get("listing") or {}).get("digest") for img in cluster["images"]}
    if None in digests:
        cluster["listings"] = "incomplete"
    else:
        cluster["listings"] = "identical" if len(digests) == 1 else "differ"


def _by_image(cluster: dict[str, Any]) -> list[dict[str, Any]]:
    docs = {(d["root"], d["rel_path"]): d for d in cluster["_docs"]}
    return [docs[(i["root"], i["rel_path"])] for i in cluster["images"]]


# --- report --------------------------------------------------------------

def _size(n: Any) -> str:
    return _human_bytes(n) if isinstance(n, int) else "?"


def print_cluster(c: dict[str, Any]) -> None:
    print(f"{len(c['images'])} images  {_size(c['bytes'])}  [{c['verdict']}]")
    for s in c["shared"]:
        print(f"    shared: {s}")
    if "listings" in c:
        print(f"    file listings: {c['listings']}")
    for m in c["images"]:
        print(f"  {m['root']}  {m['rel_path']}")
        print(f"      {m['format']}, file {_size(m['size'])}, disk {_size(m['virtual_size'])}, "
              f"{m['partition_table'] or 'no partition table'}, modified {m['mtime']}")
        lst = m.get("listing")
        if lst and "error" in lst:
            print(f"      listing unavailable: {lst['error']}")
        elif lst:
            print(f"      {lst['files']} files, newest {lst['newest']}  {lst.get('newest_path', '')}")


def run(args: Any, backend: Any, local_path: Callable[[str, str], str]) -> int:
    roots = args.root
    docs = [d for r in roots for d in backend.list(kind="disk", root=r)] if roots \
        else list(backend.list(kind="disk"))
    clusters = find_image_copies(docs)
    shown = clusters[:args.top] if args.top else clusters
    for c in shown:
        if args.dissect:
            add_listings(args.dissect, c, local_path, backend,
                         lambda s: print(s, file=sys.stderr, flush=True))
        c.pop("_docs", None)
        for m in c["images"]:
            m.pop("mtime_ns", None)
        if args.json:
            print(json.dumps(c, ensure_ascii=False))
        else:
            print_cluster(c)
        sys.stdout.flush()
    names = same_names(docs)
    if args.json:
        for g in names:
            print(json.dumps({"same_name": g}, ensure_ascii=False))
    elif names:
        print("== same name, other disk-image extension")
        for g in names[:args.top] if args.top else names:
            print(f"  {g['stem']}")
            for m in g["images"]:
                print(f"      {m['root']}  {m['rel_path']}  {_size(m['size'])}")
    if hasattr(backend, "flush"):
        backend.flush()
    print(f"dupes: {len(docs)} disk images, {len(clusters)} clusters by disk or volume ID, "
          f"{len(names)} names in more than one format", file=sys.stderr)
    return 0
