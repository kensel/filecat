"""Network file systems mounted inside a scanned tree (docs/scanning.md, "Mounted folders").

A NAS can mount another machine's share inside one of its own: on nas-main,
/volume1/Media/Music is an NFS mount of nas-b:/volume1/Music. Walked
like a folder, the other machine's files would be catalogued twice, once
under each server. filecat records the mount point as one record and does
not go below it:

* kind "link" (as a junction or symlink is recorded), size 0, with
  `probe.mount = {"source": "nas-b:/volume1/Music", "fstype": "nfs4",
  "unc": "\\\\nas-b\\Music", "via": "agent" | "config"}` and
  `probe.link_target` = the `unc` (when one is known), the catalog root the
  files are recorded under when that share is scanned.

How a mount point is found:

* through a filecat-agent (0.2.7 or later): `list_dir` with `mounts: true`
  reports a child directory on another `dev` whose file system is nfs, nfs4,
  cifs, smb3, smbfs, or fuse.* with a remote source (is_network_fs), as
  `kind: "mount"` with its source. An older agent
  ignores the option and the folder is walked as before.
* declared in filecat.toml, for SMB scans (Windows cannot tell a mounted
  folder from a plain one: Samba gives every share one volume serial number
  and reports the mount as a directory) and for agents too old to say:

      [[mounts]]
      path = '\\\\nas-main\\Media\\Music'    # the folder as it is catalogued
      source = '\\\\nas-b\\Music'                  # or nas-b:/volume1/Music, //nas-b/Music
      fstype = "nfs"                             # optional, for the record

`source_unc` turns a mount source into the catalog path of the files:
`//server/share/rest` and `\\\\server\\share\\rest` as they are; an NFS
`server:/path` through the agent configured for that server (its share map),
else by Synology's layout (`/volumeN/<share>/rest` is `\\\\server\\share\\rest`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any, Iterable

MOUNT_KEYS = ("path", "source", "fstype", "note")
NETWORK_FSTYPES = ("nfs", "nfs4", "cifs", "smb3", "smbfs")
_SYNO = re.compile(r"^/volume\d+/([^/]+)(/.*)?$")


def is_network_fs(fstype: str | None, source: str | None = None) -> bool:
    """nfs, nfs4, cifs, smb3, smbfs; a `fuse.*` file system only when its source names a remote
    (`host:path`, `//host/...`: sshfs, rclone), so a local one (Synology's fuse.synodedup-fused
    view of Active Backup data) is not a mount. The agent's rule (walk.rs) is the same."""
    if not fstype:
        return False
    if fstype in NETWORK_FSTYPES:
        return True
    src = source or ""
    return fstype.startswith("fuse.") and (":" in src or src.startswith("//"))


@dataclass(frozen=True)
class Mount:
    """One [[mounts]] table: the folder `path` (a catalog path, `\\\\server\\share\\dir`) is
    `source` mounted there."""
    path: str
    source: str
    fstype: str | None = None
    note: str | None = None
    unc: str | None = None      # the catalog path of `source` (source_unc), set by with_unc

    def with_unc(self, agents: Iterable[Any] = ()) -> "Mount":
        return replace(self, unc=source_unc(self.source, agents))

    @property
    def key(self) -> str:
        return _norm(self.path)


def _norm(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").casefold()


def _unc(text: str) -> bool:
    return text.startswith("\\\\") and len([p for p in text[2:].split("\\") if p]) >= 2


def load_mounts(cfg: dict[str, Any]) -> list[Mount]:
    """The validated [[mounts]] tables, in file order. Raises config.ConfigError."""
    from .config import ConfigError
    tables = cfg.get("mounts", [])
    if not isinstance(tables, list):
        raise ConfigError("mounts: write one [[mounts]] table per mounted folder (double brackets)")
    out: list[Mount] = []
    seen: set[str] = set()
    for i, t in enumerate(tables, 1):
        label = f"[[mounts]] #{i}"
        if not isinstance(t, dict):
            raise ConfigError(f"{label}: wants a table with path and source")
        unknown = [k for k in t if k not in MOUNT_KEYS]
        if unknown:
            raise ConfigError(f"{label}: unknown key {unknown[0]!r}; the keys are {', '.join(MOUNT_KEYS)}")
        for k in MOUNT_KEYS:
            if k in t and (not isinstance(t[k], str) or not t[k].strip()):
                raise ConfigError(f"{label}: {k} wants a non-empty string")
        path = (t.get("path") or "").strip()
        source = (t.get("source") or "").strip()
        if path.startswith("//"):
            path = path.replace("/", "\\")
        unc_ok = _unc(path) and len([p for p in path[2:].split("\\") if p]) >= 3
        local_ok = bool(re.match(r"^([A-Za-z]:[\\/]|/).+", path)) and not path.startswith("\\")
        if not (unc_ok or local_ok):
            raise ConfigError(f"{label}: path {path!r} must be a folder inside a share, like "
                              "'\\\\nas-main\\Media\\Music' (or an absolute local path)")
        if not source:
            raise ConfigError(f"{label}: source is required ('\\\\nas-b\\Music', 'nas-b:/volume1/Music' "
                              "or '//nas-b/Music')")
        m = Mount(path.rstrip("\\/") or path, source, (t.get("fstype") or "").strip() or None,
                  (t.get("note") or "").strip() or None)
        if m.key in seen:
            raise ConfigError(f"{label}: {m.path} is declared twice")
        seen.add(m.key)
        out.append(m)
    return out


def declared(mounts: Iterable[Mount], catalog_path: str) -> Mount | None:
    """The [[mounts]] entry for a folder's catalog path (case-insensitive), else None."""
    key = _norm(catalog_path)
    return next((m for m in mounts if m.key == key), None)


def _server_matches(agent: Any, server: str) -> bool:
    s = server.casefold()
    names = {agent.name.casefold(), agent.host.casefold(), agent.alias.lstrip("\\").casefold()}
    short = {n.split(".", 1)[0] for n in names if not n.replace(".", "").isdigit()}
    return s in names or s.split(".", 1)[0] in short


def source_unc(source: str, agents: Iterable[Any] = ()) -> str | None:
    """The catalog path of a mount source, or None when it has no UNC form (fuse, an NFS
    path off Synology's layout on a server with no agent)."""
    s = source.strip()
    if s.startswith("\\\\") or s.startswith("//"):
        parts = [p for p in re.split(r"[\\/]+", s[2:]) if p]
        return "\\\\" + "\\".join(parts) if len(parts) >= 2 else None
    server, sep, path = s.partition(":")
    if not sep or not server or not path.startswith("/") or "/" in server:
        return None
    path = "/" + "/".join(p for p in path.split("/") if p)
    for agent in agents:
        if _server_matches(agent, server):
            try:
                return agent.share_map().to_catalog_path(path)
            except ValueError:
                return None
    m = _SYNO.match(path)
    if m and not m.group(1).startswith(("@", "#")):
        rest = [p for p in (m.group(2) or "").split("/") if p]
        return "\\".join(["\\\\" + server, m.group(1)] + rest)
    return None


def probe(source: str, fstype: str | None, unc: str | None, via: str) -> dict[str, Any]:
    """The `probe` of a mount point's record."""
    out: dict[str, Any] = {"mount": {"source": source, "fstype": fstype or None, "unc": unc, "via": via}}
    out["mount"] = {k: v for k, v in out["mount"].items() if v is not None}
    if unc:
        out["link_target"] = unc
    return out


def is_mount_record(doc: dict[str, Any]) -> bool:
    return bool((doc.get("probe") or {}).get("mount"))
