"""`filecat dupes --disk`: is a physical drive already imaged somewhere in the catalog?

A drive carries the same identifiers as an image made of it (image_dupes.py):
the GPT disk GUID or MBR disk signature, the GPT partition GUIDs and the volume
serials / UUIDs. They are read in one of two ways:

* from the drive itself (`\\\\.\\PhysicalDriveN`, `/dev/sdX`), through the same
  disk probe a scan runs on an image: needs an elevated prompt (root). Gives
  everything an image's record has, including 64-bit NTFS serials;
* otherwise from the operating system, without elevation: Windows' Get-Disk,
  Get-Partition and Win32_Volume (disk GUID or signature, partition GUIDs and
  32-bit volume serials, the low half of an NTFS serial), or Linux's lsblk
  (also full NTFS serials and ext / Btrfs / LUKS UUIDs).

Each disk image in the catalog that shares an identifier with the drive is
listed with how it relates (`same disk`, `same disk, volumes differ`, `shares
volumes`, or `32-bit serial only`), and the drive gets a verdict: imaged,
partly imaged, or not found (back it up before wiping).

Drives are remembered by serial number in drives.json next to filecat.toml.
The first `--disk` run (`--disk new`, the default) only registers the drives
that are attached; a later run checks the drives that were not there before,
so plugging in one or more drives and running it again (or leaving `--watch`
running) checks exactly those. `--disk all` checks every attached drive,
`--disk N` or `--disk DEVICE` one.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from . import image_dupes, termcolor
from .summary import _human_bytes

_WEAK = "volume serial (32-bit)"


@dataclass
class Drive:
    key: str                    # the registry key: serial number, else the OS's unique id
    device: str                 # \\.\PhysicalDrive2, /dev/sdb
    number: int | None
    model: str
    serial: str | None
    size: int
    bus: str | None = None
    boot: bool = False
    probe: dict[str, Any] = field(default_factory=dict)   # an image record's probe shape
    source: str = "os"          # "device" (read from the drive) or "os"
    tried: bool = False         # read_device() ran
    os_probe: dict[str, Any] = field(default_factory=dict)   # what the OS reported, kept after a device read
    notes: list[str] = field(default_factory=list)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _guid(text: Any) -> str | None:
    if not text:
        return None
    return str(text).strip().strip("{}").upper() or None


# --- Windows --------------------------------------------------------------

_PS = ("$d = @(Get-Disk | Select-Object Number,SerialNumber,FriendlyName,Size,PartitionStyle,Guid,"
       "Signature,BusType,IsBoot,UniqueId); "
       "$p = @(Get-Partition | Select-Object DiskNumber,PartitionNumber,Offset,Size,Guid,GptType,MbrType,"
       "AccessPaths); "
       "$v = @(Get-CimInstance Win32_Volume | Select-Object DeviceID,SerialNumber,FileSystem); "
       "@{disks=$d; partitions=$p; volumes=$v} | ConvertTo-Json -Depth 4 -Compress")


def _run_powershell() -> str:
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS],
                          capture_output=True, text=True, timeout=60, check=True).stdout


def parse_windows(text: str) -> list[Drive]:
    """Drives from the JSON of _PS (Get-Disk, Get-Partition, Win32_Volume)."""
    data = json.loads(text)
    vols = {str(v.get("DeviceID") or "").lower(): v for v in data.get("volumes") or []}
    parts_by_disk: dict[int, list[dict[str, Any]]] = {}
    for p in data.get("partitions") or []:
        parts_by_disk.setdefault(p.get("DiskNumber"), []).append(p)
    out = []
    for d in data.get("disks") or []:
        n = d.get("Number")
        serial = (d.get("SerialNumber") or "").strip() or None
        style = (d.get("PartitionStyle") or "").upper()
        probe: dict[str, Any] = {"virtual_size": d.get("Size")}
        if style in ("GPT", "MBR"):
            probe["partition_table"] = style
        if style == "GPT" and _guid(d.get("Guid")):
            probe["disk_guid"] = _guid(d.get("Guid"))
        if style == "MBR" and d.get("Signature"):
            probe["mbr_signature"] = f"{int(d['Signature']):08X}"
        partitions, filesystems = [], []
        for p in sorted(parts_by_disk.get(n, []), key=lambda p: p.get("Offset") or 0):
            loc = f"partition{p.get('PartitionNumber')}"
            row: dict[str, Any] = {"location": loc, "start": p.get("Offset"), "size": p.get("Size"),
                                   "type": _guid(p.get("GptType")) or
                                   (f"0x{int(p['MbrType']):02x}" if p.get("MbrType") is not None else None)}
            if style == "GPT" and _guid(p.get("Guid")):
                row["guid"] = _guid(p.get("Guid"))
            vol = next((str(a) for a in p.get("AccessPaths") or [] if str(a).startswith("\\\\?\\Volume")), None)
            if vol:
                row["volume_path"] = vol       # mounted: Windows reads it decrypted (BitLocker)
            partitions.append(row)
            for path in p.get("AccessPaths") or []:
                v = vols.get(str(path).lower())
                if v and v.get("SerialNumber") is not None:
                    filesystems.append({"location": loc, "type": str(v.get("FileSystem") or "").lower(),
                                        "volume_serial32": f"{int(v['SerialNumber']) & 0xFFFFFFFF:08X}"})
                    break
        probe["partitions"] = partitions
        probe["filesystems"] = filesystems
        out.append(Drive(key=serial or str(d.get("UniqueId") or f"disk{n}"), device=rf"\\.\PhysicalDrive{n}",
                         number=n, model=(d.get("FriendlyName") or "").strip(), serial=serial,
                         size=int(d.get("Size") or 0), bus=d.get("BusType"), boot=bool(d.get("IsBoot")),
                         probe=probe))
    out.sort(key=lambda x: (x.number is None, x.number))
    return out


# --- Linux ------------------------------------------------------------------

_LSBLK = ["lsblk", "-J", "-b", "-o",
          "NAME,PATH,TYPE,SERIAL,WWN,MODEL,SIZE,TRAN,PTTYPE,PTUUID,PARTUUID,PARTTYPE,PARTN,START,UUID,FSTYPE"]


def _run_lsblk() -> str:
    return subprocess.run(_LSBLK, capture_output=True, text=True, timeout=60, check=True).stdout


def parse_lsblk(text: str) -> list[Drive]:
    out = []
    for i, d in enumerate(json.loads(text).get("blockdevices") or []):
        if d.get("type") != "disk":
            continue
        serial = (d.get("serial") or "").strip() or None
        pt = (d.get("pttype") or "").lower()
        probe: dict[str, Any] = {"virtual_size": d.get("size")}
        if pt == "gpt":
            probe["partition_table"] = "GPT"
            if d.get("ptuuid"):
                probe["disk_guid"] = _guid(d["ptuuid"])
        elif pt == "dos":
            probe["partition_table"] = "MBR"
            if d.get("ptuuid"):
                probe["mbr_signature"] = str(d["ptuuid"]).upper()
        partitions, filesystems = [], []
        for c in d.get("children") or []:
            if c.get("type") != "part":
                continue
            loc = f"partition{c.get('partn') or len(partitions) + 1}"
            start = c.get("start")
            row: dict[str, Any] = {"location": loc, "start": start * 512 if isinstance(start, int) else None,
                                   "size": c.get("size"), "type": _guid(c.get("parttype"))}
            if pt == "gpt" and c.get("partuuid"):
                row["guid"] = _guid(c["partuuid"])
            partitions.append(row)
            fs = _lsblk_fs(c.get("fstype"), c.get("uuid"))
            if fs:
                filesystems.append({"location": loc, **fs})
        probe["partitions"] = partitions
        probe["filesystems"] = filesystems
        out.append(Drive(key=serial or str(d.get("wwn") or d.get("name")), device=d.get("path") or f"/dev/{d['name']}",
                         number=i, model=(d.get("model") or "").strip(), serial=serial,
                         size=int(d.get("size") or 0), bus=d.get("tran"), probe=probe))
    return out


def _lsblk_fs(fstype: Any, uuid: Any) -> dict[str, Any] | None:
    if not fstype or not uuid:
        return None
    u = str(uuid)
    if fstype == "ntfs":
        return {"type": "ntfs", "volume_serial": u.upper()}
    if fstype in ("ext2", "ext3", "ext4"):
        return {"type": "ext", "uuid": u}
    if fstype == "btrfs":
        return {"type": "btrfs", "uuid": u}
    if fstype == "crypto_LUKS":
        return {"type": "luks", "uuid": u}
    if fstype in ("vfat", "exfat"):
        return {"type": fstype, "volume_serial32": u.replace("-", "").upper()}
    return None


def list_drives(windows: Callable[[], str] = _run_powershell,
                linux: Callable[[], str] = _run_lsblk) -> list[Drive]:
    if sys.platform == "win32":
        return parse_windows(windows())
    return parse_lsblk(linux())


# --- reading the drive itself ---------------------------------------------

class _Aligned:
    """A raw device opened for reading only takes whole sectors: seek and
    read here at any offset, reading the enclosing 4 KiB blocks."""
    BLOCK = 4096

    def __init__(self, f: Any, size: int) -> None:
        self.f, self.size, self.pos = f, size, 0

    def seek(self, off: int, whence: int = 0) -> int:
        self.pos = off if whence == 0 else (self.pos + off if whence == 1 else self.size + off)
        return self.pos

    def tell(self) -> int:
        return self.pos

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            n = self.size - self.pos
        n = max(0, min(n, self.size - self.pos))
        if not n:
            return b""
        b = self.BLOCK
        start = self.pos - self.pos % b
        end = min(-(-(self.pos + n) // b) * b, self.size)
        self.f.seek(start)
        data = self.f.read(end - start)
        out = data[self.pos - start:self.pos - start + n]
        self.pos += len(out)
        return out


def read_device(drive: Drive, opener: Callable[[str], Any] | None = None) -> None:
    """Replace drive.probe with the disk probe's reading of the drive itself;
    on a permission or read error keep the OS's and add a note."""
    from .options import ScanOptions
    from .probe import disk
    if drive.tried:
        return
    drive.tried = True
    try:
        f = (opener or (lambda p: open(p, "rb", buffering=0)))(drive.device)
    except OSError as exc:
        drive.notes.append(f"the drive itself was not read ({exc.strerror or exc}); IDs as the OS reports "
                           "them" + (": run as administrator for the full probe" if sys.platform == "win32"
                                     else ": run as root for the full probe"))
        return
    try:
        rep = disk.inspect_open(_Aligned(f, drive.size), drive.size, drive.device, ScanOptions())
    except Exception as exc:  # a read error part-way, or a layout the probe rejects
        drive.notes.append(f"reading the drive failed ({type(exc).__name__}: {exc}); IDs as the OS reports them")
        return
    finally:
        f.close()
    if rep:
        drive.os_probe, drive.probe, drive.source = drive.probe, rep, "device"


# --- matching -------------------------------------------------------------

def _weak(probe: dict[str, Any]) -> set[str]:
    """32-bit volume serials: the OS's, a FAT / exFAT serial, and the low half
    of an NTFS serial (what Windows reports for NTFS)."""
    out = set()
    for fs in probe.get("filesystems") or []:
        if fs.get("volume_serial32"):
            out.add(fs["volume_serial32"].upper())
        serial = str(fs.get("volume_serial") or "")
        if serial and fs.get("type") in ("ntfs", "fat12", "fat16", "fat32", "fat", "exfat"):
            out.add(serial[-8:].upper())
    return out


def match(drive_probe: dict[str, Any], docs: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Catalog disk images sharing an identifier with the drive, best first:
    {"verdict", "shared": [...], "image": image_dupes record summary}."""
    dk = set(image_dupes.disk_keys(drive_probe))
    vk = {(k, v) for _l, k, v in image_dupes.volume_keys(drive_probe)}
    kinds = {k for k, _v in vk}
    wk = _weak(drive_probe)
    out = []
    for d in docs:
        p = d.get("probe") or {}
        idk = set(image_dupes.disk_keys(p))
        ivk = {(k, v) for _l, k, v in image_dupes.volume_keys(p)}
        iwk = _weak(p)
        sd, sv, sw = dk & idk, vk & ivk, wk & iwk
        if not (sd or sv or sw):
            continue
        # compare only the kinds of ID both readings have (the OS gives no 64-bit NTFS serials)
        common = kinds & {k for k, _v in ivk}
        same_vols = ({x for x in vk if x[0] in common} == {x for x in ivk if x[0] in common}
                     and (not wk or not iwk or wk == iwk))
        if sd and not (sv or sw) and (vk or wk) and (ivk or iwk):
            # a copied partition table (or GUID) over other contents: not a copy of any volume
            verdict = "disk ID only, no volume shared"
        elif sd:
            verdict = "same disk" if same_vols else "same disk, volumes differ"
        elif sv:
            verdict = "shares volumes"
        else:
            verdict = "32-bit serial only"
        shared = [f"{k} {v}" for k, v in sorted(sd)] + [f"{k} {v}" for k, v in sorted(sv)] \
            + [f"{_WEAK} {v}" for v in sorted(sw)]
        m = {"verdict": verdict, "shared": shared, "image": image_dupes._image(d)}
        if d.get("_drive") is not None:
            m["drive"] = d["_drive"]
        out.append(m)
    rank = {"same disk": 0, "same disk, volumes differ": 1, "shares volumes": 2, "32-bit serial only": 3,
            "disk ID only, no volume shared": 4}
    out.sort(key=lambda m: (rank[m["verdict"]], m["image"]["root"], m["image"]["rel_path"]))
    return out


def stale(docs: Iterable[dict[str, Any]]) -> int:
    """Images with a partition table but no `partitions` list: probed before
    the disk and partition GUIDs were recorded."""
    return sum(1 for d in docs if (d.get("probe") or {}).get("partition_table")
               and "partitions" not in d["probe"])


def verdict(matches: list[dict[str, Any]]) -> str:
    if any(m["verdict"] == "same disk" for m in matches):
        return "imaged"
    if any(m["verdict"] in ("same disk, volumes differ", "shares volumes") for m in matches):
        return "partly imaged"
    if any(m["verdict"] == "32-bit serial only" for m in matches):
        return "possibly imaged (32-bit volume serials only)"
    return "not found"


# --- registry ---------------------------------------------------------------

def registry_path(explicit_config: str | None = None) -> Path:
    """drives.json next to the filecat.toml in use (else the user's config folder)."""
    from . import config
    try:
        found = config.find(explicit_config)
    except Exception:
        found = None
    return (found or config.user_path()).with_name("drives.json")


def load_registry(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def save_registry(path: Path, reg: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(reg, indent=1, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _remember(reg: dict[str, Any], drive: Drive, **extra: Any) -> None:
    entry = reg.setdefault("drives", {}).setdefault(drive.key, {"first_seen": _now()})
    entry.update({"model": drive.model, "serial": drive.serial, "size": drive.size, "bus": drive.bus,
                  "last_seen": _now(), "last_device": drive.device, **extra})


# --- command ----------------------------------------------------------------

def _select(spec: str, drives: list[Drive], reg: dict[str, Any] | None) -> list[Drive]:
    if spec == "all":
        return drives
    if spec == "new":
        known = (reg or {}).get("drives") or {}
        return [d for d in drives if d.key not in known]
    low = spec.lower()
    return [d for d in drives if str(d.number) == spec or d.device.lower() == low
            or (d.serial or "").lower() == low]


def as_doc(drive: Drive) -> dict[str, Any]:
    """An attached drive in the shape of a catalog record, so it matches like an image."""
    return {"root": "attached drive", "rel_path": f"{drive.device} {drive.model} S/N {drive.serial}".strip(),
            "size": drive.size, "probe": {"format": "drive", **drive.probe}, "_drive": drive}


def check(drive: Drive, docs: list[dict[str, Any]], read: bool = True,
          others: Iterable[Drive] = (), newest: bool = False) -> dict[str, Any]:
    """The drive against the catalog's disk images and the other attached drives.
    `newest`: also walk the NTFS volumes of the drive and of each attached drive
    it matches (reading them needs elevation) for file counts and newest files."""
    if read:
        read_device(drive)
    others = [o for o in others if o.key != drive.key]
    found = match(drive.probe, list(docs) + [as_doc(o) for o in others])
    if read and drive.source == "device":
        # elevated: the matched drives are read too, for their full IDs, and matched again
        hit = {m["drive"].key for m in found if "drive" in m}
        for o in others:
            if o.key in hit:
                read_device(o)
        found = match(drive.probe, list(docs) + [as_doc(o) for o in others])
    volumes: list[dict[str, Any]] = []
    if newest:
        volumes = compare_volumes(drive, [m.pop("drive") for m in found if "drive" in m])
    for m in found:
        m.pop("drive", None)
    return {"volumes": volumes, "device": drive.device, "model": drive.model, "serial": drive.serial, "size": drive.size,
            "bus": drive.bus, "boot": drive.boot, "ids_from": drive.source, "notes": drive.notes,
            "partition_table": drive.probe.get("partition_table"),
            "disk_ids": [f"{k} {v}" for k, v in image_dupes.disk_keys(drive.probe)],
            "verdict": verdict(found), "matches": found}


# --- newest files (NTFS $MFT, read from the drives) ---------------------------

def _volumes(drive: Drive) -> list[dict[str, Any]]:
    """Each NTFS volume of a drive read from the device: {location, serial,
    partition_guid, bitlocker_guid, via, files, newest, newest_path, _mtimes};
    a volume that cannot be listed has "unreadable" instead of the counts.
    NTFS is read from the drive; a BitLocker volume that Windows has mounted
    (and so unlocked) is read through its volume device, which Windows
    decrypts; a locked one is reported as such."""
    from .probe import diskfs, diskio, mftwalk
    read_device(drive)
    if drive.source != "device":
        return []
    fs_at = {fs.get("location"): fs for fs in drive.probe.get("filesystems") or []}
    os_parts = {p.get("start"): p for p in (drive.os_probe or {}).get("partitions") or []}
    out = []
    try:
        f = open(drive.device, "rb", buffering=0)
    except OSError as exc:
        drive.notes.append(f"volumes not read: {exc}")
        return []
    try:
        g = diskio.RawGuest(diskio.Io(_Aligned(f, drive.size), drive.size), drive.size)
        for part in drive.probe.get("partitions") or []:
            loc, fs = part["location"], fs_at.get(part["location"])
            row: dict[str, Any] = {"location": loc, "partition_guid": part.get("guid"),
                                   "serial": (fs or {}).get("volume_serial"),
                                   "bitlocker_guid": (fs or {}).get("volume_guid")}
            try:
                mounted = os_parts.get(part["start"], {}).get("volume_path")
                if fs and fs.get("type") == "ntfs":
                    w, row["via"] = mftwalk.walk(g, part["start"], fs), "drive"
                elif mounted and (not fs or fs.get("type") == "bitlocker"):
                    w = _walk_mounted(mounted, part["size"], row)
                    if w is None:
                        row.setdefault("unreadable", "mounted, but not NTFS: not listed")
                        out.append(row)
                        continue
                elif fs and fs.get("type") == "bitlocker":
                    row["unreadable"] = "BitLocker, locked (not mounted): its files cannot be listed"
                    out.append(row)
                    continue
                else:
                    row["unreadable"] = (f"{fs.get('filesystem') or fs.get('type')}: not listed (NTFS only)" if fs
                                         else _no_filesystem(part))
                    out.append(row)
                    continue
            except OSError as exc:
                row["unreadable"] = f"$MFT not read: {exc}"
                out.append(row)
                continue
            if w:
                row.update({"files": w["files"], "future": w.get("future", 0), "newest": w["newest"],
                            "newest_path": w["newest_path"], "_mtimes": w["mtimes"]})
            else:
                row["unreadable"] = "NTFS, but its $MFT could not be read"
            out.append(row)
    finally:
        f.close()
    return out


# partitions that hold no filesystem by design
_NO_FS = {"E3C9E316-0B5C-4DB8-817D-F92DF00215AE": "Microsoft Reserved (MSR): no filesystem by design, "
                                                  "and Disk Management does not show it",
          "21686148-6449-6E6F-744E-656564454649": "BIOS boot: no filesystem by design"}


def _no_filesystem(part: dict[str, Any]) -> str:
    """Why a partition has nothing to list: its type by name, not its raw ID."""
    from .probe import diskfs
    t = str(part.get("type") or "")
    size = _human_bytes(part.get("size") or 0)
    if t.upper() in _NO_FS:
        return f"{_NO_FS[t.upper()]} ({size})"
    name = diskfs.GPT_TYPES.get(t.lower())
    if not name and t.startswith("0x"):
        try:
            name = diskfs.MBR_TYPES.get(int(t, 16))
        except ValueError:
            name = None
    return f"{name or 'type ' + t}, {size}: no filesystem recognised"


def _walk_mounted(volume_path: str, size: int, row: dict[str, Any]) -> dict[str, Any] | None:
    """Walk a mounted NTFS volume through the volume device (Volume{...}): what Windows serves
    there is decrypted, so this reaches an unlocked BitLocker volume."""
    from .probe import diskfs, diskio, mftwalk
    dev = "\\\\.\\" + volume_path.rstrip("\\").split("\\")[-1]
    with open(dev, "rb", buffering=0) as vf:
        vg = diskio.RawGuest(diskio.Io(_Aligned(vf, size), size), size)
        fs = diskfs.detect_filesystem(vg, 0)
        if not fs or fs.get("type") != "ntfs":
            return None
        row["serial"], row["via"] = fs.get("volume_serial"), "mounted volume"
        return mftwalk.walk(vg, 0, fs)


def compare_volumes(drive: Drive, copies: list[Drive]) -> list[dict[str, Any]]:
    """The drive's NTFS volumes, each with the matching volume (same partition
    GUID, else same serial) on every attached copy: its count and newest file
    and how many of this drive's files are newer than the copy's newest."""
    from .probe import mftwalk
    mine = _volumes(drive)
    theirs = [(c, _volumes(c)) for c in copies]
    for v in mine:
        v["copies"] = []
    unmatched = [(c, o) for c, vols in theirs for o in vols]
    for v in mine:
        for c, vols in theirs:
            other = next((o for o in vols if any(v.get(k) and o.get(k) == v[k]
                                                 for k in ("partition_guid", "serial", "bitlocker_guid"))), None)
            if other is None:
                continue
            if "files" not in v or "files" not in other:
                v["copies"].append({"device": c.device, "model": c.model, "location": other["location"],
                                    "unreadable": other.get("unreadable") or v.get("unreadable")})
                continue
            v["copies"].append({"device": c.device, "model": c.model, "location": other["location"],
                                "files": other["files"], "newest": other["newest"],
                                "newest_path": other["newest_path"],
                                "newer_here": mftwalk.newer_than(v["_mtimes"], other["newest"]),
                                "newer_there": mftwalk.newer_than(other["_mtimes"], v["newest"])})
    paired = {(cp["device"], cp["location"]) for v in mine for cp in v.get("copies") or []}
    for c, o in unmatched:
        if (c.device, o["location"]) not in paired:
            mine.append({"location": f"{c.device} {o['location']}", "copy_only": True,
                         **{k: o.get(k) for k in ("serial", "bitlocker_guid", "files", "future", "newest",
                                                  "newest_path", "unreadable", "via")},
                         "copies": []})
    for c, vols in theirs:
        if not vols:
            mine.append({"location": c.device, "copy_only": True, "copies": [],
                         "unreadable": "; ".join(c.notes) or "no partitions found on the drive"})
    for v in mine:
        v.pop("_mtimes", None)
    return mine


_ADVICE = {
    "imaged": "IMAGED: a copy of this disk exists; compare the newest files (--newest) before wiping",
    "partly imaged": "PARTLY IMAGED: only some of it has a copy; back up the rest before wiping",
    "possibly imaged (32-bit volume serials only)":
        "POSSIBLY IMAGED: only 32-bit volume serials match; confirm before wiping",
    "not found": "NOT FOUND in the catalog's disk images or attached drives: back it up before wiping",
}


def print_check(r: dict[str, Any], paint: "termcolor.Paint | None" = None) -> None:
    """The drive (one colour), its volumes and their copies (another) and the
    verdict with its advice (coloured by what it means), so the parts stand
    apart however the terminal wraps the lines."""
    from . import termcolor
    c = paint or termcolor.Paint(False)
    head = f"{r['device']}  {r['model']}"
    if r["serial"]:
        head += f"  S/N {r['serial']}"
    head += f"  {_human_bytes(r['size'])}"
    if r["bus"]:
        head += f"  {r['bus']}"
    if r["boot"]:
        head += "  (boot disk)"
    print(c.drive(head))
    print(c.drive(f"    {r['partition_table'] or 'no partition table'}"
                  + (f", {', '.join(r['disk_ids'])}" if r["disk_ids"] else "")
                  + f"; IDs read from {'the drive' if r['ids_from'] == 'device' else 'the OS'}"))
    for n in r["notes"]:
        print(c.note(f"    note: {n}"))
    print(c.verdict(f"    {_ADVICE.get(r['verdict'], r['verdict'])}", r["verdict"]))
    for m in r["matches"]:
        img = m["image"]
        print(c.match(f"      [{m['verdict']}]  {img['root']}  {img['rel_path']}"))
        if img["root"] == "attached drive":
            print(f"          shared: {', '.join(m['shared'])}")
        else:
            print(f"          {img['format']}, file {_human_bytes(img['size'] or 0)}, modified {img['mtime']}; "
                  f"shared: {', '.join(m['shared'])}")
        lst = img.get("listing")
        if lst and "files" in lst:
            print(f"          image holds {lst['files']} files, newest {lst['newest']}")
    for v in r.get("volumes") or []:
        label = f"    {'only on the copy ' if v.get('copy_only') else ''}{v['location']}"
        pick = c.copy if v.get("copy_only") else c.part
        if v.get("unreadable"):
            print(pick(f"{label}: {v['unreadable']}"))
        else:
            bl = f", BitLocker {v['bitlocker_guid']}" if v.get("bitlocker_guid") else ""
            print(pick(f"{label} (NTFS {v['serial']}{bl}, read from the {v.get('via', 'drive')}): "
                       f"{v['files']} files, newest {v['newest']}  {v['newest_path'] or ''}"))
            if v.get("future"):
                print(c.note(f"        {v['future']} files dated in the future left out of 'newest' (a wrong clock)"))
        for cp in v["copies"]:
            if cp.get("unreadable"):
                print(c.copy(f"      copy on {cp['device']} {cp['model']} {cp['location']}: {cp['unreadable']}"))
                continue
            print(c.copy(f"      copy on {cp['device']} {cp['model']} {cp['location']}: {cp['files']} files, "
                         f"newest {cp['newest']}"))
            line = (f"        {cp['newer_here']} files here are newer than anything on the copy; "
                    f"{cp['newer_there']} files on the copy are newer than anything here")
            print(c.verdict(line, "partly imaged" if cp["newer_here"] else "imaged"))


def run(args: Any, backend: Any) -> int:
    from . import termcolor
    spec = str(args.disk)
    paint = termcolor.Paint(termcolor.enabled(sys.stdout, getattr(args, "color", "auto")))
    path = registry_path(getattr(args, "config", None))
    reg = load_registry(path)
    docs: list[dict[str, Any]] | None = None

    def catalog() -> list[dict[str, Any]]:
        nonlocal docs
        if docs is None:
            docs = [d for d in backend.list(kind="disk") if d.get("probe")]
            old = stale(docs)
            if old:
                print(f"dupes: note: {old} of {len(docs)} disk images in the catalog were probed before "
                      "disk and partition GUIDs were recorded, so a drive can match them only on volume "
                      "serials; re-probe them first: filecat enrich --what probe --force --kind disk",
                      file=sys.stderr)
        return docs

    def do(drives: list[Drive]) -> None:
        for drv in drives:
            r = check(drv, catalog(), others=attached, newest=getattr(args, "newest", False))
            if args.json:
                print(json.dumps(r, ensure_ascii=False, default=str))
            else:
                print_check(r, paint)
            _remember(reg, drv, last_checked=_now(), verdict=r["verdict"],
                      matches=[f"{m['verdict']}: {m['image']['root']} {m['image']['rel_path']}"
                               for m in r["matches"]][:20])
            sys.stdout.flush()

    try:
        drives = list_drives()
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"filecat dupes --disk: could not list the drives: {exc}", file=sys.stderr)
        return 2
    attached = drives
    if reg is None and spec == "new":
        reg = {"created": _now(), "drives": {}}
        for drv in drives:
            _remember(reg, drv)
        save_registry(path, reg)
        print(f"dupes: registered {len(drives)} attached drives in {path}; attach a drive and run "
              "`filecat dupes --disk` again (or leave `--disk --watch` running) to check it", file=sys.stderr)
        if not getattr(args, "watch", False):
            return 0
        drives_now = drives
    else:
        if reg is None:     # first run, for one drive or all: the others are known from now on
            reg = {"created": _now(), "drives": {}}
            for drv in drives:
                _remember(reg, drv)
        targets = _select(spec, drives, reg)
        if not targets and spec not in ("new",):
            print(f"filecat dupes --disk: no attached drive matches {spec!r}", file=sys.stderr)
            return 2
        if not targets:
            print("dupes: no new drives (`--disk all` checks every attached drive)", file=sys.stderr)
        do(targets)
        checked = {d.key for d in targets}
        for drv in drives:
            if drv.key in reg.get("drives", {}) and drv.key not in checked:
                _remember(reg, drv)
        save_registry(path, reg)
        drives_now = drives
    if not getattr(args, "watch", False):
        return 0
    print(f"dupes: watching for new drives every {args.watch_interval:g}s (Ctrl+C stops)", file=sys.stderr)
    present = {d.key for d in drives_now}
    try:
        while True:
            time.sleep(args.watch_interval)
            try:
                drives = list_drives()
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                print(f"dupes: could not list the drives: {exc}", file=sys.stderr)
                continue
            keys = {d.key for d in drives}
            attached = drives
            arrived = [d for d in drives if d.key not in present]
            new = [d for d in arrived if d.key not in reg.get("drives", {})]
            for d in arrived:
                if d.key not in {x.key for x in new}:
                    print(f"dupes: known drive attached: {d.device} {d.model} S/N {d.serial} "
                          f"(last verdict: {reg['drives'][d.key].get('verdict', 'not checked')})", file=sys.stderr)
                    _remember(reg, d)
            if new:
                do(new)
            if arrived:
                save_registry(path, reg)
            present = keys
    except KeyboardInterrupt:
        return 0
