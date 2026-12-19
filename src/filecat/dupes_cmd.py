"""`filecat dupes`: likely duplicates among big files, without reading them whole.

Files above 64 MiB carry no full SHA-256 (hashing.py), only sha256_partial,
which also mixes in mtime, so copies with different mtimes never match on it.
This groups the catalog's files by exact size, a --bands size band at a time
(largest first; MongoDB selects each band by an indexed range), then
hashes a few windows of each file: the start, --samples - 2 evenly spaced
interior windows and the end. Files of one size whose windows all match form
a cluster of probable copies. A sparse match is strong evidence, not proof:
a change between the windows goes unseen. `--full` settles it with a full
SHA-256 of every file in a cluster, up to --full-max.

The catalog is only read; the files themselves are read through the scan's
aliases and --path-map, as `enrich` does.

Hard links. Several names can be one file (a package cache hard-linked into
each virtual environment, a library folder of hard links to downloads): they
take the space once and are not duplicates. A record carries the file's
identity, `ino` and `dev`: through an agent the inode and device, on an SMB
or local scan (0.2.7 and later) the file id and volume serial number Windows
reports for the opened file. Names with one identity on one server, and the
same size and mtime, are one file: it is read once, and a cluster counts it as
one copy with several names. A cluster that is only names of one file is not
reported as wasted space (`hardlinks_only`). Records without an identity
(scanned before 0.2.7, or never opened: backup data listed only) cannot be told
apart and count as copies; the cluster says how many (`no_file_id`).
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterable

from . import imagelist, neterrors
from .aliases import source_path
from .backends import open_backend
from .enrich import parse_path_map
from .hashing import _sha256_full
from .options import MiB
from .record import is_file_kind, join_root
from .summary import _human_bytes

ALIGN = 4096        # interior windows start on a 4 KiB boundary


def sample_ranges(size: int, samples: int, window: int) -> list[tuple[int, int]]:
    """(offset, length) of each window: first, evenly spaced interior ones, last.
    A file no longer than the windows together is one range, the whole file."""
    if size <= samples * window:
        return [(0, size)]
    last = size - window
    return [(i * last // (samples - 1) // ALIGN * ALIGN if i < samples - 1 else last, window)
            for i in range(samples)]


def sparse_digests(path: str, size: int, samples: int, window: int) -> tuple[str, ...]:
    out = []
    with open(path, "rb") as f:
        for offset, length in sample_ranges(size, samples, window):
            f.seek(offset)
            out.append(hashlib.sha256(f.read(length)).hexdigest())
    return tuple(out)


def _in_backup(d: dict[str, Any]) -> bool:
    """Is the file backup data a scan recorded from the listing (probe.backup_data)?"""
    return bool((d.get("probe") or {}).get("backup_data"))


def _server(root: str) -> str:
    return root.replace("/", "\\").lstrip("\\").split("\\", 1)[0].casefold()


def identity(d: dict[str, Any]) -> tuple | None:
    """What makes two records one file: (server, dev, ino, size, mtime_ns), else None.
    The size and mtime guard against a file id reused on another file system below one
    share (an SMB file id is the inode number on the server)."""
    ino = d.get("ino")
    if not ino:
        return None
    return (_server(d.get("root") or ""), d.get("dev") or 0, ino, d.get("size"), d.get("mtime_ns"))


def find_duplicates(docs: Iterable[dict[str, Any]], local_path: Callable[[str, str], str], *,
                    min_size: int, samples: int, window: int, full: bool = False,
                    full_max: int = 1024 * MiB, workers: int = 4,
                    progress: Callable[[int, int], None] | None = None,
                    include_backups: bool = False,
                    ) -> tuple[list[dict[str, Any]], list[str]]:
    """(clusters, errors). A cluster is files of one size whose windows match;
    `confirmed` is "full" (equal SHA-256), "sparse" (windows only), or
    "sparse (over --full-max)" when --full left it unread for size. Names of one
    file (hard links, `identity`) are read once and count as one copy; a cluster
    made only of them has `hardlinks_only` and no wasted bytes.

    Backup data copies itself by design (every generation of a profile copy,
    every copy of a job folder), so unless `include_backups` a cluster made
    only of backup data is dropped, and a size group with no file outside a
    backup is never read; a backup file that matches a file elsewhere stays."""
    by_size: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for d in docs:
        size = d.get("size")
        if is_file_kind(d.get("kind")) and isinstance(size, int) and size >= min_size:
            by_size[size].append(d)
    candidates = [d for group in by_size.values() if len(group) > 1
                  and (include_backups or not all(_in_backup(x) for x in group)) for d in group]
    errors: list[str] = []
    done = 0
    todo: list[dict[str, Any]] = []

    def measure(d: dict[str, Any], digest: Callable[[str], Any]) -> Any:
        nonlocal done
        path = local_path(d["root"], d["rel_path"])
        try:
            return digest(path)
        except OSError as exc:
            # with the Windows code: open() reports a wrong password as "[Errno 22] Invalid argument"
            errors.append(f"{d['root']} {d['rel_path']}: {neterrors.describe(exc, path)}")
            return None
        finally:
            done += 1
            if progress:
                progress(done, len(todo))

    def read_once(pool: ThreadPoolExecutor, group: list[dict[str, Any]],
                  digest: Callable[[dict[str, Any]], Callable[[str], Any]]) -> list[Any]:
        """digest of each record, each file read once: the other names of a hard-linked file
        take the result of its first name."""
        nonlocal done, todo
        first: dict[tuple, dict[str, Any]] = {}
        todo = []
        for d in group:
            key = identity(d)
            if key is None or first.setdefault(key, d) is d:
                todo.append(d)
        done = 0
        got = {id(d): r for d, r in zip(todo, pool.map(lambda d: measure(d, digest(d)), todo))}
        return [got[id(first[identity(d)] if identity(d) else d)] for d in group]

    def keep(group: list[dict[str, Any]]) -> bool:
        return len(group) > 1 and (include_backups or not all(_in_backup(d) for d in group))

    with ThreadPoolExecutor(max(1, workers)) as pool:
        prints = read_once(pool, candidates, lambda d: lambda p: sparse_digests(p, d["size"], samples, window))
        clusters_by_key: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
        for d, fp in zip(candidates, prints):
            if fp is not None:
                clusters_by_key[(d["size"], fp)].append(d)
        found = [(k[0], g) for k, g in clusters_by_key.items() if keep(g)]

        out: list[dict[str, Any]] = []
        for size, group in found:
            if not full:
                out.append(_cluster(size, group, "sparse"))
            elif size > full_max:
                out.append(_cluster(size, group, "sparse (over --full-max)"))
            else:
                sums = read_once(pool, group, lambda d: _sha256_full)
                by_sum: dict[str, list[dict[str, Any]]] = defaultdict(list)
                for d, s in zip(group, sums):
                    if s is not None:
                        by_sum[s].append(d)
                out += [_cluster(size, g, "full") for g in by_sum.values() if keep(g)]
    out.sort(key=lambda c: (-c["wasted_bytes"], -c["copies"], c["paths"][0]["rel_path"]))
    return out, errors


def _cluster(size: int, group: list[dict[str, Any]], confirmed: str) -> dict[str, Any]:
    """One cluster. `copies` counts files, `names` every path; paths that are names of one
    file share a `file` number (only when some file has several names)."""
    files: dict[Any, int] = {}
    for d in sorted(group, key=lambda d: (d["root"], d["rel_path"])):
        files.setdefault(identity(d) or ("path", d["root"], d["rel_path"]), len(files) + 1)
    copies = len(files)
    linked = copies < len(group)
    no_id = sum(1 for d in group if identity(d) is None)
    out: dict[str, Any] = {
        "size": size, "copies": copies, "names": len(group), "wasted_bytes": size * (copies - 1),
        "confirmed": confirmed,
        "paths": sorted(({"root": d["root"], "rel_path": d["rel_path"],
                          **({"file": files[identity(d) or ("path", d["root"], d["rel_path"])]} if linked else {}),
                          **({"backup": d["probe"]["backup_data"]} if _in_backup(d) else {})}
                         for d in group),
                        key=lambda p: (p["root"], p["rel_path"]))}
    if copies == 1:
        out["hardlinks_only"] = True
    if no_id:
        out["no_file_id"] = no_id
    return out


def rollups_not_examined(backend: Any, roots: list[str] | None = None) -> dict[str, Any]:
    """What dupes cannot look at: the rollup folders of the catalog (their files
    are counted, not listed), {"folders", "files", "bytes", "by_tag": {tag: {...}}}."""
    by_tag: dict[str, dict[str, int]] = {}
    for root, rows in backend.rollup_totals().items():
        if roots and root not in roots:
            continue
        for r in rows:
            t = by_tag.setdefault(r["tag"], {"folders": 0, "files": 0, "bytes": 0})
            t["folders"] += r["folders"]
            t["files"] += r["total_files"]
            t["bytes"] += r["size"]
    return {"folders": sum(t["folders"] for t in by_tag.values()),
            "files": sum(t["files"] for t in by_tag.values()),
            "bytes": sum(t["bytes"] for t in by_tag.values()), "by_tag": by_tag}


def _compare_images(exe: str, cluster: dict[str, Any], local_path: Callable[[str, str], str]) -> None:
    """Add cluster["listing"]: each copy's file listing (path, size, mtime) from
    dissect's target-query, walked in step with the first copy's and stopped at
    the first difference. Images only."""
    paths = cluster["paths"]
    if not all(p["rel_path"].lower().endswith(imagelist.IMAGE_SUFFIXES) for p in paths):
        return
    first = local_path(paths[0]["root"], paths[0]["rel_path"])
    try:
        results = [imagelist.compare_streams(exe, first, local_path(p["root"], p["rel_path"]))
                   for p in paths[1:]]
    except (imagelist.ListingError, OSError) as exc:
        cluster["listing"] = f"unavailable: {exc}"
        return
    cluster["listing"] = ("identical" if all(r["identical"] for r in results) else "differs")
    cluster["listing_detail"] = results


def run(args: Any) -> int:
    if args.samples < 2:
        print("filecat dupes: --samples must be at least 2", file=sys.stderr)
        return 2
    try:
        path_map = parse_path_map(args.path_map)
    except ValueError as exc:
        print(f"filecat dupes: {exc}", file=sys.stderr)
        return 2
    aliases = getattr(args, "aliases", None) or {}

    def local_path(root: str, rel_path: str) -> str:
        return join_root(path_map.get(root) or source_path(root, aliases), rel_path)

    last = [0.0]

    def progress(n: int, total: int) -> None:
        if time.monotonic() - last[0] >= 5 or n == total:
            last[0] = time.monotonic()
            print(f"dupes: read {n}/{total} files", file=sys.stderr)

    try:
        floors = sorted({int(float(b) * 1024 * MiB) for b in args.bands.split(",")}, reverse=True)
    except ValueError:
        print(f"filecat dupes: --bands wants GiB numbers like 100,50,20,10,1, got {args.bands!r}",
              file=sys.stderr)
        return 2
    started = time.monotonic()
    total = wasted = bad = 0
    linked_files = linked_names = no_id = 0
    if getattr(args, "watch", False) and not getattr(args, "disk", None):
        print("filecat dupes: --watch goes with --disk", file=sys.stderr)
        return 2
    if getattr(args, "disk", None):
        from . import drives
        with open_backend(args.backend, args.out, args.dsn) as backend:
            return drives.run(args, backend)
    if getattr(args, "images", False):
        from . import image_dupes
        with open_backend(args.backend, args.out, args.dsn) as backend:
            code = image_dupes.run(args, backend, local_path)
        print(f"dupes: in {time.monotonic() - started:.1f}s", file=sys.stderr)
        return code
    with open_backend(args.backend, args.out, args.dsn) as backend:
        # one band at a time, largest first: files of one size share a band
        for i, floor in enumerate(floors):
            ceiling = floors[i - 1] if i else None
            label = (f"{_human_bytes(floor)} < size" if ceiling is None else
                     f"{_human_bytes(floor)} < size <= {_human_bytes(ceiling)}")
            docs = (d for r in args.root for d in backend.list_sized(floor, ceiling, root=r)) \
                if args.root else backend.list_sized(floor, ceiling)
            clusters, errors = find_duplicates(
                docs, local_path, min_size=floor + 1, samples=args.samples,
                window=int(args.window * MiB), full=args.full, full_max=int(args.full_max * MiB),
                workers=args.workers, progress=progress,
                include_backups=getattr(args, "include_backups", False))
            linked = [c for c in clusters if c.get("hardlinks_only")]
            clusters = [c for c in clusters if not c.get("hardlinks_only")]
            linked_files += len(linked)
            linked_names += sum(c["names"] for c in linked)
            no_id += sum(c.get("no_file_id", 0) for c in clusters)
            total += len(clusters)
            wasted += sum(c["wasted_bytes"] for c in clusters)
            bad += len(errors)
            if not args.json:
                print(f"== {label}: {len(clusters)} clusters")
            if args.json and getattr(args, "hardlinks", False):
                for c in linked:
                    print(json.dumps({**c, "band": label}, ensure_ascii=False))
            for c in clusters[:args.top] if args.top else clusters:
                if args.dissect and c["confirmed"] != "full":
                    _compare_images(args.dissect, c, local_path)
                if args.json:
                    print(json.dumps({**c, "band": label}, ensure_ascii=False))
                    continue
                names = (f" ({c['names']} names: hard links share a [file N])"
                         if c["names"] > c["copies"] else "")
                print(f"{_human_bytes(c['size']):>10}  x{c['copies']}{names}  wasted "
                      f"{_human_bytes(c['wasted_bytes'])}  [{c['confirmed']}]"
                      + (f"  [{c['no_file_id']} without a file id]" if c.get("no_file_id") else ""))
                for p in c["paths"]:
                    print(f"    {p['root']}  {p['rel_path']}" + (f"  [file {p['file']}]" if "file" in p else "")
                          + (f"  [backup: {p['backup']}]" if p.get("backup") else ""))
                if "listing" in c:
                    print(f"    file listings: {c['listing']}")
                    for r in c.get("listing_detail") or []:
                        if r["identical"]:
                            print(f"      {r['files']} files, newest {r['newest']}  {r['newest_path'] or ''}")
                            break
            if not args.json and getattr(args, "hardlinks", False):
                for c in linked:
                    print(f"{_human_bytes(c['size']):>10}  one file, {c['names']} names (hard links, not wasted)")
                    for p in c["paths"]:
                        print(f"    {p['root']}  {p['rel_path']}")
            for e in errors[:20]:
                print(f"dupes: {e}", file=sys.stderr)
            sys.stdout.flush()
        skipped = rollups_not_examined(backend, args.root)
    if skipped["folders"]:
        if args.json:
            print(json.dumps({"rollups_not_examined": skipped}, ensure_ascii=False))
        else:
            tags = ", ".join(f"{tag} {_human_bytes(t['bytes'])}" for tag, t in sorted(skipped["by_tag"].items()))
            print(f"dupes: not examined: {skipped['folders']} rollup folders, {_human_bytes(skipped['bytes'])} "
                  f"in {skipped['files']} files ({tags})", file=sys.stderr)
    if linked_files:
        print(f"dupes: {linked_files} hard-linked files ({linked_names} names) are one file each, "
              "not counted as wasted" + ("" if getattr(args, "hardlinks", False) else "; --hardlinks lists them"),
              file=sys.stderr)
    if no_id:
        print(f"dupes: {no_id} files in clusters have no file id (scanned before 0.2.7, or listed without "
              "being opened): hard links among them cannot be told from copies; a --force rescan records it",
              file=sys.stderr)
    print(f"dupes: {total} clusters, {_human_bytes(wasted)} wasted, {bad} unreadable, "
          f"in {time.monotonic() - started:.1f}s", file=sys.stderr)
    return 0
