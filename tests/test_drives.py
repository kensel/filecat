"""`filecat dupes --disk`: physical drives against the catalog's disk images."""
from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest

from filecat import drives

WIN = {
    "disks": [
        {"Number": 2, "SerialNumber": "   JR100 ", "FriendlyName": "HGST HTS7", "Size": 1000, "PartitionStyle": "GPT",
         "Guid": "{bd26b918-8060-46cb-8dff-2739b24ff542}", "Signature": None, "BusType": "SATA", "IsBoot": False,
         "UniqueId": "5000CC"},
        {"Number": 0, "SerialNumber": None, "FriendlyName": "Old MBR", "Size": 500, "PartitionStyle": "MBR",
         "Guid": None, "Signature": 2712847316, "BusType": "USB", "IsBoot": True, "UniqueId": "USBSTOR-1"},
    ],
    "partitions": [
        {"DiskNumber": 2, "PartitionNumber": 2, "Offset": 16777216, "Size": 900,
         "Guid": "{2a25a112-d7f4-4e14-ac6a-4da34dae6123}", "GptType": "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}",
         "MbrType": None, "AccessPaths": ["D:\\", "\\\\?\\Volume{2a25a112-d7f4-4e14-ac6a-4da34dae6123}\\"]},
        {"DiskNumber": 2, "PartitionNumber": 1, "Offset": 17408, "Size": 16, "Guid": "{b282ebf2-8857-4d32-b853-671113b89239}",
         "GptType": "{e3c9e316-0b5c-4db8-817d-f92df00215ae}", "MbrType": None, "AccessPaths": None},
        {"DiskNumber": 0, "PartitionNumber": 1, "Offset": 1048576, "Size": 400, "Guid": None, "GptType": None,
         "MbrType": 7, "AccessPaths": ["\\\\?\\Volume{aaaa}\\"]},
    ],
    "volumes": [
        {"DeviceID": "\\\\?\\Volume{2a25a112-d7f4-4e14-ac6a-4da34dae6123}\\", "SerialNumber": 2190935122,
         "FileSystem": "NTFS"},
        {"DeviceID": "\\\\?\\Volume{aaaa}\\", "SerialNumber": 0x6AF389FE, "FileSystem": "NTFS"},
    ],
}


def test_parse_windows():
    d0, d2 = drives.parse_windows(json.dumps(WIN))
    assert (d2.key, d2.serial, d2.device, d2.bus) == ("JR100", "JR100", r"\\.\PhysicalDrive2", "SATA")
    assert d2.probe["disk_guid"] == "BD26B918-8060-46CB-8DFF-2739B24FF542"
    assert [p["location"] for p in d2.probe["partitions"]] == ["partition1", "partition2"]   # by offset
    assert d2.probe["partitions"][1]["guid"] == "2A25A112-D7F4-4E14-AC6A-4DA34DAE6123"
    assert d2.probe["filesystems"] == [{"location": "partition2", "type": "ntfs", "volume_serial32": "82970452"}]
    assert d0.key == "USBSTOR-1" and d0.boot and d0.probe["mbr_signature"] == "A1B2C3D4"
    assert d0.probe["partitions"][0]["type"] == "0x07" and "guid" not in d0.probe["partitions"][0]


def test_parse_lsblk():
    text = json.dumps({"blockdevices": [
        {"name": "sdb", "path": "/dev/sdb", "type": "disk", "serial": "S1", "model": "Disk ", "size": 1000,
         "tran": "usb", "pttype": "gpt", "ptuuid": "bd26b918-8060-46cb-8dff-2739b24ff542", "children": [
             {"name": "sdb1", "type": "part", "partn": 1, "start": 2048, "size": 900, "parttype": "x",
              "partuuid": "2a25a112-d7f4-4e14-ac6a-4da34dae6123", "fstype": "ntfs", "uuid": "b46af3cd6af389fe"},
             {"name": "sdb2", "type": "part", "partn": 2, "start": 4096, "size": 9, "fstype": "vfat",
              "uuid": "D2D2-CEED"}]},
        {"name": "loop0", "type": "loop"}]})
    (d,) = drives.parse_lsblk(text)
    assert d.device == "/dev/sdb" and d.probe["disk_guid"] == "BD26B918-8060-46CB-8DFF-2739B24FF542"
    assert d.probe["partitions"][0]["start"] == 2048 * 512
    assert d.probe["filesystems"] == [{"location": "partition1", "type": "ntfs", "volume_serial": "B46AF3CD6AF389FE"},
                                      {"location": "partition2", "type": "vfat", "volume_serial32": "D2D2CEED"}]


def _img(rel, **probe):
    return {"root": "\\\\nas\\b", "rel_path": rel, "size": 10, "mtime_ns": 0, "kind": "disk",
            "probe": {"format": "raw", **probe}}


def test_match_with_os_ids_and_verdicts():
    drive = {"disk_guid": "D1", "partitions": [{"location": "partition2", "guid": "P2"}],
             "filesystems": [{"location": "partition2", "type": "ntfs", "volume_serial32": "6AF389FE"}]}
    same = _img("same.img", disk_guid="D1", partitions=[{"location": "partition2", "guid": "P2"}],
                filesystems=[{"location": "partition2", "type": "ntfs", "volume_serial": "B46AF3CD6AF389FE"}])
    changed = _img("changed.img", disk_guid="D1", partitions=[{"location": "partition2", "guid": "PX"}],
                   filesystems=[{"location": "partition2", "type": "ntfs", "volume_serial": "11111111" "6AF389FE"}])
    old = _img("old.img", filesystems=[{"location": "partition1", "type": "ntfs", "volume_serial": "000000006AF389FE"}])
    other = _img("other.img", disk_guid="D9")
    found = drives.match(drive, [other, old, changed, same])
    assert [(m["verdict"], m["image"]["rel_path"]) for m in found] == [
        ("same disk", "same.img"), ("same disk, volumes differ", "changed.img"), ("32-bit serial only", "old.img")]
    assert "partition GUID P2" in found[0]["shared"] and "volume serial (32-bit) 6AF389FE" in found[0]["shared"]
    assert drives.verdict(found) == "imaged"
    assert drives.verdict(found[1:]) == "partly imaged"
    assert drives.verdict(found[2:]).startswith("possibly")
    assert drives.verdict([]) == "not found"


def test_aligned_reader_reads_whole_blocks_only():
    data = bytes(range(256)) * 64          # 16 KiB
    reads = []

    class Dev(io.BytesIO):
        def read(self, n=-1):
            assert self.tell() % 4096 == 0 and n % 4096 == 0
            reads.append(n)
            return super().read(n)

    a = drives._Aligned(Dev(data), len(data))
    a.seek(440)
    assert a.read(4) == data[440:444]
    a.seek(4090)
    assert a.read(10) == data[4090:4100] and reads[-1] == 8192
    a.seek(len(data) - 3)
    assert a.read(10) == data[-3:] and a.read(5) == b""


def test_read_device_falls_back_with_a_note():
    d = drives.parse_windows(json.dumps(WIN))[1]

    def denied(path):
        raise PermissionError(13, "Access is denied")

    drives.read_device(d, opener=denied)
    assert d.source == "os" and "not read" in d.notes[0]


def test_read_device_probes_a_disk(fixture_dir):
    from test_probe_disk import Buf, mbr, ntfs_boot
    buf = Buf().put(0, mbr((0x80, 0x07, 2048, 2000))).put(1024 * 1024, ntfs_boot())
    buf.put(1024 * 1024 + 2000 * 512, b"\0")
    path = buf.save(fixture_dir / "disk.raw")
    d = drives.Drive(key="k", device=str(path), number=9, model="m", serial="k", size=path.stat().st_size)
    drives.read_device(d)
    assert d.source == "device" and d.probe["partition_table"] == "MBR"
    assert d.probe["filesystems"][0]["volume_serial"] == "1122334455667788"


def _args(tmp, **kw):
    base = {"disk": "new", "json": False, "watch": False, "watch_interval": 5, "config": str(tmp / "filecat.toml")}
    return SimpleNamespace(**{**base, **kw})


class _Backend:
    def __init__(self, docs):
        self.docs = docs

    def list(self, kind=None, root=None):
        return iter(self.docs)


def test_first_run_registers_then_new_drives_are_checked(fixture_dir, monkeypatch, capsys):
    (fixture_dir / "filecat.toml").write_text("")
    attached = drives.parse_windows(json.dumps(WIN))
    monkeypatch.setattr(drives, "list_drives", lambda: [d for d in attached])
    monkeypatch.setattr(drives, "read_device", lambda d: None)
    backend = _Backend([_img("hgst.img", disk_guid="BD26B918-8060-46CB-8DFF-2739B24FF542")])
    assert drives.run(_args(fixture_dir), backend) == 0
    reg = json.loads((fixture_dir / "drives.json").read_text())
    assert set(reg["drives"]) == {"JR100", "USBSTOR-1"} and "verdict" not in reg["drives"]["JR100"]
    assert capsys.readouterr().out == ""
    # nothing new: nothing checked
    assert drives.run(_args(fixture_dir), backend) == 0
    assert capsys.readouterr().out == ""
    # a drive is attached: only it is checked, and remembered with its verdict
    new = drives.Drive(key="NEW1", device=r"\\.\PhysicalDrive7", number=7, model="WD", serial="NEW1", size=5,
                       probe={"disk_guid": "BD26B918-8060-46CB-8DFF-2739B24FF542"})
    attached.append(new)
    assert drives.run(_args(fixture_dir), backend) == 0
    out = capsys.readouterr().out
    assert "PhysicalDrive7" in out and "IMAGED" in out and "hgst.img" in out and out.count("; IDs read from") == 1
    assert "attached drive  \\\\.\\PhysicalDrive2" in out              # the live twin is listed too
    reg = json.loads((fixture_dir / "drives.json").read_text())
    assert reg["drives"]["NEW1"]["verdict"] == "imaged"
    # `all` and one drive by number
    assert drives.run(_args(fixture_dir, disk="all"), backend) == 0
    assert capsys.readouterr().out.count("; IDs read from") == 3
    assert drives.run(_args(fixture_dir, disk="0"), backend) == 0
    assert "NOT FOUND" in capsys.readouterr().out
    assert drives.run(_args(fixture_dir, disk="9"), backend) == 2


def test_watch_checks_a_drive_when_it_appears(fixture_dir, monkeypatch, capsys):
    (fixture_dir / "filecat.toml").write_text("")
    base = drives.parse_windows(json.dumps(WIN))
    extra = drives.Drive(key="NEW2", device="x", number=8, model="USB", serial="NEW2", size=5, probe={})
    rounds = iter([base, base + [extra]])

    def listing():
        try:
            return list(next(rounds))
        except StopIteration:
            raise KeyboardInterrupt
    monkeypatch.setattr(drives, "list_drives", listing)
    monkeypatch.setattr(drives, "read_device", lambda d: None)
    monkeypatch.setattr(drives.time, "sleep", lambda s: None)
    assert drives.run(_args(fixture_dir, watch=True), _Backend([])) == 0
    out = capsys.readouterr().out
    assert "USB" in out and "NOT FOUND" in out and "HGST" not in out
    assert "NEW2" in json.loads((fixture_dir / "drives.json").read_text())["drives"]


def test_cli_parses_disk_and_watch():
    from filecat import cli
    a = cli.build_parser().parse_args(["dupes", "--disk"])
    assert a.disk == "new" and not a.watch
    a = cli.build_parser().parse_args(["dupes", "--disk", "2", "--watch"])
    assert a.disk == "2" and a.watch


def test_an_attached_clone_matches_like_an_image():
    live, clone = drives.parse_windows(json.dumps(WIN))[1], drives.parse_windows(json.dumps(WIN))[1]
    clone.key, clone.device, clone.number, clone.serial = "CLONE", r"\\.\PhysicalDrive7", 7, "CLONE"
    clone.probe["filesystems"] = []                      # offline: Windows reports no volumes
    r = drives.check(live, [], read=False, others=[live, clone])
    assert r["verdict"] == "imaged"
    (m,) = r["matches"]
    assert m["verdict"] == "same disk" and m["image"]["root"] == "attached drive"
    assert "PhysicalDrive7" in m["image"]["rel_path"] and "drive" not in m


def test_compare_volumes_pairs_by_bitlocker_guid_and_lists_the_rest(monkeypatch):
    live = drives.Drive(key="L", device="L", number=3, model="live", serial="L", size=1)
    copy = drives.Drive(key="C", device="C", number=7, model="clone", serial="C", size=1)
    vols = {
        "L": [{"location": "partition3", "partition_guid": "P-NEW", "serial": "S1", "bitlocker_guid": "B1",
               "via": "mounted volume", "files": 3, "newest": "2026-12-18T00:00:00Z", "newest_path": "\\x",
               "_mtimes": [1, 2, 3]},
              {"location": "partition4", "partition_guid": "P4", "serial": "S4", "files": 1,
               "newest": "2020-01-01T00:00:00Z", "newest_path": "\\r", "_mtimes": [1]}],
        "C": [{"location": "partition3", "partition_guid": "P-OLD", "serial": None, "bitlocker_guid": "B1",
               "unreadable": "BitLocker, locked (not mounted): its files cannot be listed"},
              {"location": "partition2", "partition_guid": "PX", "serial": "S9", "files": 5,
               "newest": "2019-01-01T00:00:00Z", "newest_path": "\\old", "_mtimes": [1]}],
    }
    monkeypatch.setattr(drives, "_volumes", lambda d: [dict(v) for v in vols[d.key]])
    out = drives.compare_volumes(live, [copy])
    c3 = out[0]["copies"]
    assert c3 == [{"device": "C", "model": "clone", "location": "partition3",
                   "unreadable": "BitLocker, locked (not mounted): its files cannot be listed"}]
    assert out[1]["copies"] == []
    assert out[2]["copy_only"] and out[2]["location"] == "C partition2" and out[2]["files"] == 5
    assert all("_mtimes" not in v for v in out)


def test_a_shared_disk_guid_over_other_volumes_is_not_a_copy():
    drive = {"disk_guid": "D1", "partitions": [{"location": "partition3", "guid": "P3"}]}
    linux = _img("linux.img", disk_guid="D1", partitions=[{"location": "partition1", "guid": "LX"}])
    found = drives.match(drive, [linux])
    assert found[0]["verdict"] == "disk ID only, no volume shared"
    assert drives.verdict(found) == "not found"
    bare = _img("old-probe.img", disk_guid="D1")          # no volume IDs recorded: still the same disk
    assert drives.match(drive, [bare])[0]["verdict"] == "same disk"


def test_partitions_without_a_filesystem_are_named():
    msr = {"type": "E3C9E316-0B5C-4DB8-817D-F92DF00215AE", "size": 16 * 1024 * 1024}
    assert drives._no_filesystem(msr).startswith("Microsoft Reserved (MSR): no filesystem by design")
    assert drives._no_filesystem({"type": "0x82", "size": 1}).startswith("Linux swap")
    assert drives._no_filesystem({"type": "0FC63DAF-8483-4772-8E79-3D69D8477DE4", "size": 1}).startswith("Linux filesystem")
    assert "type ABC" in drives._no_filesystem({"type": "ABC", "size": 1})
