"""Network file systems mounted inside a scanned tree, and hard-linked files (0.2.7):
an agent's `mount` entries and [[mounts]] tables become one link record with nothing
beneath it; the topology links the mount to the share it comes from; dupes and the
aggregates count a hard-linked file once.
"""
from __future__ import annotations

import os
import shutil
import uuid

import pytest

import filecat.scan as scan
from filecat import aggregate, config, mounts, record, topology
from filecat.agent_client import AgentClient
from filecat.backends.memory import MemoryBackend
from filecat.config import AgentConfig, ConfigError
from filecat.dupes_cmd import find_duplicates, identity
from filecat.options import MiB, ScanOptions
from filecat.topology_collect import RecordedSource, collect
from tests.conftest import FIXTURE_ROOT
from _fake_agent import FakeAgent, cert_fingerprint

UNC = "\\\\nas-main\\Media"
SOURCE = "nas-b:/volume1/Music"


def _resume() -> str:
    FIXTURE_ROOT.mkdir(parents=True, exist_ok=True)
    return str(FIXTURE_ROOT / f"resume-{uuid.uuid4().hex}.json")


def scan_into(root: str, opts: ScanOptions, backend: MemoryBackend | None = None):
    backend = backend or MemoryBackend()
    code = scan.scan_roots([root], backend, opts, resume_path=_resume())
    return backend, {d["rel_path"]: d for d in backend.list(root=root)}, code


@pytest.fixture
def tree(fixture_dir):
    nas = fixture_dir / "nas"
    share = nas / "volume1" / "Media"
    (share / "Music" / "Artist").mkdir(parents=True)      # the mount point, with the other share's files
    (share / "Music" / "Artist" / "song.mp3").write_bytes(b"x" * 1000)
    (share / "Photos").mkdir()
    (share / "Photos" / "a.jpg").write_bytes(b"y" * 10)
    return nas


@pytest.fixture
def agent(tree):
    with FakeAgent(tree) as fake:
        yield fake


def agent_config(fake: FakeAgent) -> AgentConfig:
    return AgentConfig(name="nas-main", host="127.0.0.1", port=fake.port, cert_sha256=cert_fingerprint(),
                       token=fake.token, alias="\\\\nas-main", timeout=5)


def opts(fake: FakeAgent | None = None, **kw) -> ScanOptions:
    kw.setdefault("identify", "never")
    kw.setdefault("agents", [agent_config(fake)] if fake else [])
    return ScanOptions(**kw)


# --- through the agent ---------------------------------------------------------------------

def test_client_asks_for_mounts_and_reads_the_mount_entry(agent):
    agent.network_mounts["/volume1/Media/Music"] = (SOURCE, "nfs4")
    with AgentClient.from_config(agent_config(agent)) as c:
        plain = {e.name: e for e in c.list_dir("/volume1/Media").entries}
        asked = {e.name: e for e in c.list_dir("/volume1/Media", mounts=True).entries}
    assert plain["Music"].kind == "dir" and plain["Music"].mount is None
    assert asked["Music"].kind == "mount"
    assert asked["Music"].mount == {"source": SOURCE, "fstype": "nfs4"}
    assert asked["Photos"].kind == "dir"
    sent = [r for r in agent.requests if r["cmd"] == "list_dir"]
    assert "mounts" not in sent[0] and sent[1]["mounts"] is True


def test_agent_scan_records_an_nfs_mount_once_and_nothing_beneath(agent):
    agent.network_mounts["/volume1/Media/Music"] = (SOURCE, "nfs4")
    _, docs, code = scan_into(UNC, opts(agent))
    assert code == 0
    m = docs["Music"]
    assert m["kind"] == "link" and m["size"] == 0
    assert m["probe"]["mount"] == {"source": SOURCE, "fstype": "nfs4", "unc": "\\\\nas-b\\Music", "via": "agent"}
    assert m["probe"]["link_target"] == "\\\\nas-b\\Music"
    assert not any(rel.startswith("Music/") for rel in docs)
    assert "Photos/a.jpg" in docs
    listed = [r["path"] for r in agent.requests if r["cmd"] == "list_dir"]
    assert "/volume1/Media/Music" not in listed and "/volume1/Media/Music/Artist" not in listed
    assert all(r.get("mounts") is True for r in agent.requests
               if r["cmd"] == "list_dir" and r["path"].startswith("/volume1/Media"))


def test_an_older_agent_walks_the_mount_as_before(agent):
    agent.network_mounts["/volume1/Media/Music"] = (SOURCE, "nfs4")
    agent.old_agent = True
    _, docs, _ = scan_into(UNC, opts(agent))
    assert docs["Music"]["kind"] == "dir" and "Music/Artist/song.mp3" in docs


def test_a_declared_mount_stops_an_older_agent_too(agent):
    agent.network_mounts["/volume1/Media/Music"] = (SOURCE, "nfs4")
    agent.old_agent = True
    declared = [mounts.Mount(UNC + "\\Music", "\\\\nas-b\\Music", "nfs")]
    _, docs, _ = scan_into(UNC, opts(agent, mounts=declared))
    assert docs["Music"]["probe"]["mount"]["via"] == "config"
    assert not any(rel.startswith("Music/") for rel in docs)


def test_mount_source_maps_through_the_agent_share_map():
    a = AgentConfig(name="nas-b", host="192.0.2.7", cert_sha256="0" * 64, token="t", alias="\\\\nas-b",
                    shares={"/volume2/media/music": "\\\\nas-b\\Tunes"})
    assert mounts.source_unc("192.0.2.7:/volume2/media/music/x", [a]) == "\\\\nas-b\\Tunes\\x"
    assert mounts.source_unc("nas-b.lan:/volume1/Music", [a]) == "\\\\nas-b\\Music"
    assert mounts.source_unc("NAS-B:/volume1/Music", [a]) == "\\\\nas-b\\Music"     # the agent's spelling
    assert mounts.source_unc("nas-c:/volume1/Music/Jazz") == "\\\\nas-c\\Music\\Jazz"
    assert mounts.source_unc("//nas-c/TV Shows") == "\\\\nas-c\\TV Shows"
    assert mounts.source_unc("\\\\nas-c\\TV") == "\\\\nas-c\\TV"
    assert mounts.source_unc("nas-c:/export/music") is None         # off Synology's layout, no agent
    assert mounts.source_unc("me@host:/data") is None
    assert mounts.is_network_fs("fuse.sshfs", "me@host:/data") and not mounts.is_network_fs("btrfs", "/dev/sda1")
    assert not mounts.is_network_fs("fuse.synodedup-fused", "synodedup-fused")      # local: Active Backup's view


# --- over SMB (or a local walk): the [[mounts]] tables --------------------------------------

def test_declared_mount_on_an_smb_style_walk_and_a_rescan_drops_what_was_walked(tree):
    root = str(tree / "volume1" / "Media")
    backend, docs, _ = scan_into(root, opts())
    assert "Music/Artist/song.mp3" in docs                          # before: walked like any folder
    declared = [mounts.Mount(record.join_root(root, "Music"), "\\\\nas-b\\Music", "nfs").with_unc()]
    backend, docs, code = scan_into(root, opts(mounts=declared), backend)
    assert code == 0
    assert docs["Music"]["kind"] == "link"
    assert docs["Music"]["probe"]["mount"] == {"source": "\\\\nas-b\\Music", "fstype": "nfs",
                                               "unc": "\\\\nas-b\\Music", "via": "config"}
    assert not any(rel.startswith("Music/") for rel in docs)
    assert "Photos/a.jpg" in docs


def test_mounts_config_is_validated_and_applied():
    cfg = {"mounts": [{"path": "\\\\nas-main\\Media\\Music", "source": "nas-b:/volume1/Music", "fstype": "nfs"},
                      {"path": "//nas-main/Media/TV", "source": "//nas-b/TV"}]}
    got = mounts.load_mounts(cfg)
    assert [m.path for m in got] == ["\\\\nas-main\\Media\\Music", "\\\\nas-main\\Media\\TV"]
    assert mounts.declared(got, "\\\\NAS-MAIN\\media\\music").source == "nas-b:/volume1/Music"
    assert mounts.declared(got, "\\\\nas-main\\Media\\Photos") is None
    for bad in ({"path": "\\\\nas-main\\Media", "source": "x"},           # a whole share
                {"path": "\\\\nas-main\\Media\\M"},                        # no source
                {"path": "\\\\nas-main\\Media\\M", "source": "x", "colour": "red"}):
        with pytest.raises(ConfigError):
            mounts.load_mounts({"mounts": [bad]})
    with pytest.raises(ConfigError):
        mounts.load_mounts({"mounts": [cfg["mounts"][0], cfg["mounts"][0]]})

    class Args:
        no_agent = False
        agent = None
    args = Args()
    config.apply(args, cfg)
    assert [m.path for m in args.mounts] == [m.path for m in got]
    assert ScanOptions.from_args(args).mounts == args.mounts
    storage = config.load_storage(cfg)
    assert [m.unc for m in storage.mounts] == ["\\\\nas-b\\Music", "\\\\nas-b\\TV"]
    assert "[[mounts]]" in config.render() and "mounts" in config.SECTIONS


# --- topology: the mount links to the share it comes from ----------------------------------

def _host(name: str, nodes: list[dict]) -> topology.Topology:
    return topology.parse({"version": 1, "platform": "manual", "source": "manual",
                           "host": {"name": name, "unc_server": "\\\\" + name}, "nodes": nodes})


NAS_MAIN = [{"id": "vol:1", "type": "volume", "parent": None, "name": "Volume 1"},
            {"id": "share:media", "type": "share", "parent": "vol:1", "name": "Media", "unc": UNC}]
NAS_B = [{"id": "vol:1", "type": "volume", "parent": None, "name": "Volume 1"},
         {"id": "share:music", "type": "share", "parent": "vol:1", "name": "Music"}]


def test_a_mount_node_links_to_the_share_on_the_other_host():
    main = _host("nas-main", NAS_MAIN + [
        {"id": "mount:/volume1/Media/Music", "type": "mount", "parent": "share:media", "path": "/volume1/Media/Music",
         "fs_type": "nfs4", "device": SOURCE, "unc": UNC + "\\Music", "match": ["unc:\\\\nas-b\\Music"]},
        {"id": "mount:/volume1/Media/X", "type": "mount", "parent": "share:media", "device": "nas-z:/x"}])
    res = topology.resolve([main, _host("nas-b", NAS_B)])
    link, = res.links
    assert (link.consumer, link.provider, link.via) == (("nas-main", "mount:/volume1/Media/Music"),
                                                        ("nas-b", "share:music"), "mount")
    bad, = res.unresolved
    assert bad.node == ("nas-main", "mount:/volume1/Media/X") and "no UNC form" in bad.reason
    # the physical totals are untouched: a mount is no disk
    assert topology.physical_summary([main], res.links)["excluded"] == []


def test_declared_mounts_become_mount_nodes_and_link():
    declared = [mounts.Mount(UNC + "\\Music", SOURCE, "nfs").with_unc()]
    snaps = topology.add_mounts([_host("nas-main", NAS_MAIN), _host("nas-b", NAS_B)], declared)
    node = snaps[0].nodes["mount:" + (UNC + "\\Music").casefold()]
    assert (node.parent, node.unc, node.device, node.match) == ("share:media", UNC + "\\Music", SOURCE,
                                                                ["unc:\\\\nas-b\\Music"])
    link, = topology.resolve(snaps).links
    assert link.provider == ("nas-b", "share:music")
    assert topology.validate(snaps[0].to_dict()) == []


def test_synology_collector_records_network_mounts_inside_shares(fixture_dir):
    rec = fixture_dir / "nas3"
    shutil.copytree(os.path.join(os.path.dirname(__file__), "data", "raw", "nas3"), rec)
    mounts_file = rec / "files" / "proc" / "mounts"
    mounts_file.write_text(mounts_file.read_text()
                           + "nas-b:/volume1/Music /volume1/Apps/Music nfs4 rw,vers=4.1 0 0\n"
                           + "//nas-b/TV\\040Shows /volume1/Apps/TV\\040Shows cifs rw 0 0\n"
                           + "nas-b:/volume1/Other /mnt/other nfs rw 0 0\n"
                           + "synodedup-fused /volume1/Apps/ActiveBackupData fuse.synodedup-fused rw 0 0\n"
                           + "NAS-B:/volume1/Backups /volume1/Backup/Remote nfs4 rw 0 0\n")
    t = collect(RecordedSource(rec), unc_server="\\\\nas3", now="2026-10-22T09:00:00Z")
    got = {n.path: n for n in t.of_type("mount")}
    # /mnt/other is in no share; the dedup view is a local FUSE file system
    assert set(got) == {"/volume1/Apps/Music", "/volume1/Apps/TV Shows", "/volume1/Backup/Remote"}
    assert got["/volume1/Backup/Remote"].match == ["unc:\\\\NAS-B\\Backups"]     # matched case-insensitively
    m = got["/volume1/Apps/Music"]
    assert (m.parent, m.unc, m.fs_type, m.device, m.match) == (
        "share:apps", "\\\\nas3\\Apps\\Music", "nfs4", "nas-b:/volume1/Music", ["unc:\\\\nas-b\\Music"])
    assert got["/volume1/Apps/TV Shows"].match == ["unc:\\\\nas-b\\TV Shows"]
    nas_b = _host("nas-b", NAS_B)
    links = {lk.consumer[1]: lk for lk in topology.resolve([t, nas_b]).links if lk.via == "mount"}
    assert links["mount:/volume1/Apps/Music"].provider == ("nas-b", "share:music")
    assert "mount:/volume1/Backup/Remote" not in links          # nas-b has no Backups share here


# --- hard links: dupes and totals ------------------------------------------------------------

SIZE = 3 * MiB
KW = dict(min_size=1 * MiB, samples=4, window=64 * 1024)


def test_dupes_reports_hard_links_as_one_file_and_reads_it_once(fixture_dir):
    data = os.urandom(SIZE)
    (fixture_dir / "cache").mkdir()
    (fixture_dir / "venv").mkdir()
    (fixture_dir / "cache" / "lib.whl").write_bytes(data)
    os.link(fixture_dir / "cache" / "lib.whl", fixture_dir / "venv" / "lib.whl")
    st = os.stat(fixture_dir / "cache" / "lib.whl")

    def doc(rel, **kw):
        return {"root": "\\\\nas-b\\Python", "rel_path": rel, "kind": "file", "size": SIZE,
                "mtime_ns": st.st_mtime_ns, **kw}
    linked = [doc("cache/lib.whl", ino=st.st_ino, dev=st.st_dev, nlink=2),
              doc("venv/lib.whl", ino=st.st_ino, dev=st.st_dev, nlink=1)]    # Samba says nlink 1
    reads: list[str] = []

    def local(root, rel):
        reads.append(rel)
        return str(fixture_dir / rel)
    clusters, errors = find_duplicates(linked, local, **KW)
    assert not errors
    c, = clusters
    assert c["hardlinks_only"] and c["copies"] == 1 and c["names"] == 2 and c["wasted_bytes"] == 0
    assert len(reads) == 1
    # a real copy elsewhere is wasted space; the two names stay one file
    shutil.copyfile(fixture_dir / "cache" / "lib.whl", fixture_dir / "copy.whl")
    reads.clear()
    clusters, _ = find_duplicates(linked + [doc("copy.whl", ino=st.st_ino + 99999, dev=st.st_dev)],
                                  local, **KW, full=True)
    c, = clusters
    assert (c["copies"], c["names"], c["wasted_bytes"], c["confirmed"]) == (2, 3, SIZE, "full")
    assert {p["rel_path"]: p["file"] for p in c["paths"]} == {"cache/lib.whl": 1, "copy.whl": 2, "venv/lib.whl": 1}
    assert "hardlinks_only" not in c and "no_file_id" not in c
    assert len(reads) == 4          # two files sampled, two hashed in full
    # without a file id (scanned before 0.2.7) the names count as copies, and say so
    plain = [{k: v for k, v in d.items() if k not in ("ino", "dev", "nlink")} for d in linked]
    c, = find_duplicates(plain, local, **KW)[0]
    assert c["copies"] == 2 and c["no_file_id"] == 2
    # one id on another server is another file
    assert identity(doc("a", ino=5, dev=1)) != identity({**doc("a", ino=5, dev=1), "root": "\\\\nas-c\\Python"})


def test_scans_record_a_file_identity_and_dupes_sees_the_hard_link(fixture_dir):
    root = fixture_dir / "share"
    (root / "cache").mkdir(parents=True)
    (root / "venv").mkdir()
    data = os.urandom(SIZE)
    (root / "cache" / "lib.whl").write_bytes(data)
    os.link(root / "cache" / "lib.whl", root / "venv" / "lib.whl")
    (root / "copy.whl").write_bytes(data)
    _, docs, _ = scan_into(str(root), opts())
    a, b, c = docs["cache/lib.whl"], docs["venv/lib.whl"], docs["copy.whl"]
    assert a["ino"] and (a["ino"], a["dev"]) == (b["ino"], b["dev"]) and (c["ino"], c["dev"]) != (a["ino"], a["dev"])
    clusters, _ = find_duplicates(list(docs.values()), lambda r, rel: record.join_root(r, rel), **KW)
    cl, = clusters
    assert (cl["copies"], cl["names"], cl["wasted_bytes"]) == (2, 3, SIZE)


def test_agent_scan_of_a_hard_linked_pair_is_one_file_to_dupes(tree, agent):
    share = tree / "volume1" / "Media"
    (share / "big.bin").write_bytes(os.urandom(SIZE))
    os.link(share / "big.bin", share / "Photos" / "big-link.bin")
    _, docs, _ = scan_into(UNC, opts(agent))
    assert docs["big.bin"]["nlink"] == 2 and docs["big.bin"]["ino"] == docs["Photos/big-link.bin"]["ino"]
    clusters, _ = find_duplicates(list(docs.values()), lambda r, rel: str(share / rel), **KW)
    cl, = clusters
    assert cl["hardlinks_only"] and cl["names"] == 2


def test_aggregates_count_a_hard_linked_file_once():
    docs = [{"root": "r", "rel_path": "cache/a", "kind": "file", "size": 100, "ino": 7, "dev": 1, "nlink": 2},
            {"root": "r", "rel_path": "venv/a", "kind": "file", "size": 100, "ino": 7, "dev": 1, "nlink": 2},
            {"root": "r", "rel_path": "b", "kind": "file", "size": 5}]
    out = aggregate.build_aggregates(docs)["roots"]["r"]
    assert out["total_files"] == 3 and out["total_bytes"] == 105


def test_dupes_command_names_hard_links_and_keeps_them_out_of_wasted(fixture_dir, capsys):
    from filecat import cli
    from filecat.backends.sqlite import SqliteBackend
    root = fixture_dir / "share"
    (root / "cache").mkdir(parents=True)
    (root / "venv").mkdir()
    (root / "other").mkdir()
    data = os.urandom(SIZE)
    (root / "cache" / "lib.whl").write_bytes(data)
    os.link(root / "cache" / "lib.whl", root / "venv" / "lib.whl")
    (root / "copy.whl").write_bytes(data)
    solo = os.urandom(SIZE + 1)
    (root / "other" / "solo.bin").write_bytes(solo)
    os.link(root / "other" / "solo.bin", root / "other" / "solo-link.bin")
    db = str(fixture_dir / "cat.db")
    with SqliteBackend(db) as backend:
        scan.scan_roots([str(root)], backend, opts(), resume_path=_resume())
    capsys.readouterr()
    assert cli.main(["dupes", "--backend", "sqlite", "--out", db, "--bands", "0.001"]) == 0
    out, err = capsys.readouterr()
    assert "x2 (3 names: hard links share a [file N])" in out and "[file 1]" in out and "solo" not in out
    assert "1 hard-linked files (2 names) are one file each" in err
    assert "dupes: 1 clusters, 3.0 MB wasted" in err
    assert cli.main(["dupes", "--backend", "sqlite", "--out", db, "--bands", "0.001", "--hardlinks"]) == 0
    out, _ = capsys.readouterr()
    assert "one file, 2 names (hard links, not wasted)" in out and "solo-link.bin" in out
