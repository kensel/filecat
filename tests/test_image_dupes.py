"""`filecat dupes --images`: disk images linked by the identifiers the disk probe recorded."""
from __future__ import annotations

from filecat import image_dupes
from filecat.backends.memory import MemoryBackend
from filecat.record import root_id

from test_dupes import _image, _stub_target_query


def _disk(rel_path: str, *, disk_guid=None, sig=None, parts=(), serials=(), size=100, fmt="vmdk",
          vsize=1000, mtime_ns=1_700_000_000_000_000_000, **probe) -> dict:
    p = {"format": fmt, "virtual_size": vsize, "partition_table": "GPT" if disk_guid else "MBR",
         "partitions": [{"location": f"partition{i + 1}", "start": 0, "size": 1, "type": "x", "guid": g}
                        for i, g in enumerate(parts)],
         "filesystems": [{"location": f"partition{i + 1}", "type": "ntfs", "volume_serial": s}
                         for i, s in enumerate(serials)], **probe}
    if disk_guid:
        p["disk_guid"] = disk_guid
    if sig:
        p["mbr_signature"] = sig
    return {"root": "r", "root_id": root_id("r"), "rel_path": rel_path, "name": rel_path.rsplit("/", 1)[-1], "kind": "disk",
            "size": size, "mtime_ns": mtime_ns, "probe": p}


def test_same_disk_in_another_format_and_size_is_one_cluster():
    a = _disk("a/PC.vmdk", disk_guid="D1", parts=["P1", "P2"], serials=["S1", "S2"], size=50)
    b = _disk("b/vm-100-disk-0.qcow2", disk_guid="D1", parts=["P1", "P2"], serials=["S1", "S2"],
              size=70, fmt="qcow2")
    other = _disk("c/other.vhd", disk_guid="D9", parts=["P9"], serials=["S9"])
    clusters = image_dupes.find_image_copies([a, b, other])
    assert len(clusters) == 1
    c = clusters[0]
    assert c["verdict"] == "same disk" and c["bytes"] == 120
    assert [m["rel_path"] for m in c["images"]] == ["a/PC.vmdk", "b/vm-100-disk-0.qcow2"]
    assert "disk GUID D1" in c["shared"] and "NTFS serial S2" in c["shared"]


def test_reformatted_partition_and_shared_volume_only():
    a = _disk("a.vhd", disk_guid="D1", serials=["S1", "S2"])
    b = _disk("b.vhd", disk_guid="D1", serials=["S1", "NEW"], vsize=2000)
    assert image_dupes.find_image_copies([a, b])[0]["verdict"] == \
        "same disk, volumes differ, virtual sizes differ (resized?)"
    # a volume cloned onto another disk: only the partition is shared
    c = _disk("c.img", sig="AABBCCDD", serials=["S7"])
    d = _disk("d.img", sig="11223344", serials=["S0", "S7"])
    cl = image_dupes.find_image_copies([c, d])[0]
    assert cl["verdict"] == "shares volumes" and cl["shared"] == ["NTFS serial S7"]


def test_clusters_chain_through_a_middle_copy_and_fat_serials_do_not_link():
    a = _disk("a.vmdk", disk_guid="D1")
    b = _disk("b.vmdk", disk_guid="D1", serials=["S1"])
    c = _disk("c.vmdk", serials=["S1"])
    fat1 = _disk("x.img", filesystems=[{"location": "partition1", "type": "fat32", "volume_serial": "1234"}])
    fat2 = _disk("y.img", filesystems=[{"location": "partition1", "type": "fat32", "volume_serial": "1234"}])
    clusters = image_dupes.find_image_copies([a, b, c, fat1, fat2])
    assert len(clusters) == 1 and len(clusters[0]["images"]) == 3
    assert "disk GUID D1 (2 of 3)" in clusters[0]["shared"]


def test_vhd_unique_id_and_other_volume_ids_link():
    a = _disk("a.vhd", fmt="vhd", unique_id="abc")
    b = _disk("b.vhd", fmt="vhd", unique_id="ABC")
    assert image_dupes.find_image_copies([a, b])[0]["shared"] == ["VHD id ABC"]
    e1 = _disk("e1.img", filesystems=[{"location": "offset 0", "type": "ext", "uuid": "u-1"}])
    e2 = _disk("e2.img", filesystems=[{"location": "offset 0", "type": "ext", "uuid": "U-1"}])
    assert image_dupes.find_image_copies([e1, e2])[0]["shared"] == ["ext UUID U-1"]


def test_stem_and_same_names():
    assert image_dupes.stem("PC-flat.vmdk") == ("pc", ".vmdk")
    assert image_dupes.stem("PC-000001.vmdk") == ("pc", ".vmdk")
    assert image_dupes.stem("PC.VHDX") == ("pc", ".vhdx")
    assert image_dupes.stem("notes.txt") is None
    docs = [_disk("x/PC.vhdx", size=5), _disk("y/pc.vmdk", size=6), _disk("z/PC.vmdk"), _disk("solo.vhd")]
    groups = image_dupes.same_names(docs)
    assert [g["stem"] for g in groups] == ["pc"]
    assert [m["rel_path"] for m in groups[0]["images"]] == ["x/PC.vhdx", "y/pc.vmdk", "z/PC.vmdk"]


def test_listings_are_read_kept_in_the_record_and_reused(fixture_dir, monkeypatch):
    _stub_target_query(monkeypatch, fixture_dir)
    entries = [("dir", "\\v", 0, "t0"), ("file", "\\v\\a", 1, "2024-01-01T00:00:00"),
               ("file", "\\v\\b", 2, "2025-06-01T12:00:00")]
    _image(fixture_dir / "a.vmdk", entries)
    _image(fixture_dir / "b.vhd", entries)
    backend = MemoryBackend()
    for d in (_disk("a.vmdk", disk_guid="D1"), _disk("b.vhd", disk_guid="D1")):
        backend.put(d)
    cluster = image_dupes.find_image_copies(backend.list(kind="disk"))[0]
    where = lambda root, rel: str(fixture_dir / rel)
    said = []
    image_dupes.add_listings("x", cluster, where, backend, said.append)
    assert cluster["listings"] == "identical" and len(said) == 2
    lst = cluster["images"][0]["listing"]
    assert lst["files"] == 2 and lst["newest"] == "2025-06-01T12:00:00" and lst["newest_path"] == "\\v\\b"
    assert backend.get("r", "a.vmdk")["probe"]["listing"]["digest"] == lst["digest"]
    # the next run takes the stored listings and reads nothing
    again = image_dupes.find_image_copies(backend.list(kind="disk"))[0]
    said.clear()
    image_dupes.add_listings("x", again, where, backend, said.append)
    assert said == [] and again["listings"] == "identical"
    # a file that changed since gets its listing read again
    changed = backend.get("r", "b.vhd")
    changed["mtime_ns"] += 1
    backend.put(changed)
    third = image_dupes.find_image_copies(backend.list(kind="disk"))[0]
    image_dupes.add_listings("x", third, where, backend, said.append)
    assert len(said) == 1


def test_differing_and_unreadable_listings(fixture_dir, monkeypatch):
    _stub_target_query(monkeypatch, fixture_dir)
    _image(fixture_dir / "a.vmdk", [("file", "\\a", 1, "t1")])
    _image(fixture_dir / "b.vmdk", [("file", "\\a", 1, "t2")])
    backend = MemoryBackend()
    for d in (_disk("a.vmdk", disk_guid="D1"), _disk("b.vmdk", disk_guid="D1"), _disk("gone.vmdk", disk_guid="D1")):
        backend.put(d)
    cluster = image_dupes.find_image_copies(backend.list(kind="disk"))[0]
    image_dupes.add_listings("x", cluster, lambda r, p: str(fixture_dir / p), backend, lambda s: None)
    assert cluster["listings"] == "incomplete"
    assert "error" in [m for m in cluster["images"] if m["rel_path"] == "gone.vmdk"][0]["listing"]
    two = {**cluster, "images": [m for m in cluster["images"] if m["rel_path"] != "gone.vmdk"]}
    for m in two["images"]:
        m.pop("listing")
    image_dupes.add_listings("x", two, lambda r, p: str(fixture_dir / p), backend, lambda s: None)
    assert two["listings"] == "differ"


def test_compare_streams_reports_newest_when_identical(fixture_dir, monkeypatch):
    from filecat import imagelist
    _stub_target_query(monkeypatch, fixture_dir)
    entries = [("file", "\\a", 1, "2020-01-01"), ("file", "\\b", 1, "2023-05-05")]
    _image(fixture_dir / "a.vhd", entries)
    _image(fixture_dir / "b.vhd", entries)
    r = imagelist.compare_streams("x", str(fixture_dir / "a.vhd"), str(fixture_dir / "b.vhd"))
    assert r["identical"] and r["newest"] == "2023-05-05" and r["newest_path"] == "\\b"
    assert r["digest"] == imagelist.summarize("x", str(fixture_dir / "a.vhd"))["digest"]
