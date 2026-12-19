# Roadmap

Planned releases, drawn from the [research notes](research/README.md).
Section numbers refer to those notes.

## v0.1.1: compound documents (done)

Note 05 §1. `data/compound_formats.toml` separates true archives from
ZIP/gzip-based application formats; a `.docx`, `.jar` or `.epub` stores
only its anomalies (macros, embedded objects, executables, unexpected
paths) as members. See [compound-formats.md](compound-formats.md).

## v0.1.2: content-addressed text samples (done)

Note 05 §2.A. See [samples.md](samples.md).

- [x] A `samples` store keyed by content hash (`sha256`, or
  `sha256_partial` above 64 MiB): one document per unique content holding
  the 4 KiB text sample and the Ollama result. File records keep a
  `sample_id` instead of the text. SQLite, PostgreSQL, MySQL, SQL Server,
  MongoDB and the in-memory backend; the JSONL backends keep samples inline.
- [x] Scans and `enrich` write new samples there; a record without a hash
  keeps its sample inline until it gets one.
- [x] Ollama runs once per unique content: copies of a file share the
  result, and content that already has one is not sent again.
- [x] `filecat show`, the web viewer's record view and `filecat migrate`
  (backend to backend) put the sample back in front of the reader.
- [x] Crash-safe migration of existing records, `filecat samples migrate`
  (more than 20 million records on the largest catalog): batched, resumable
  from a checkpoint, idempotent (a sample is committed before its record
  loses the inline copy), with progress.
- [x] MongoDB creates the new `samples` collection with zstd block
  compression (note 05 §2.C).
- [x] `filecat enrich` skips listed-only backup data (`probe.backup_data`)
  unless `--measure-backups`, closing what was a known gap in
  [scanning.md](scanning.md) (note 01 §5).

## v0.1.3: members keyed by archive hash (done)

Note 05 §2.B and §2.C. See [members.md](members.md).

- [x] Member sets: the members of an archive with a content hash are stored
  once per hash (`member_sets` headers, `set_members` rows) and the record
  names its set with `members_id`, so an archive present in four places
  stores its members once, and moving or renaming it orphans nothing.
  Archives without a hash, and the JSONL backends, keep rows under the path.
- [x] Crash-safe migration of the existing member rows,
  `filecat member-sets migrate`: batched, resumable, every archive shows its
  members at every point.
- [x] The same pass trims compound documents measured before v0.1.1 to
  their anomalies and gives them the `probe.compound` summary.
- [x] Pruning: `filecat samples prune` and `filecat member-sets prune`
  remove what no record names, one server-side pass each, and refuse while
  a scan is running.
- [x] MongoDB: collections created by the backend use zstd block
  compression, and a new catalog's `sha256` index is partial (only records
  that have one). `sha256_partial` gets no index: nothing looks it up.
  Existing collections are rebuilt this way by `filecat migrate` into a new
  database.

## v0.1.4: hardening before the agents

The storage changes of v0.1.2 and v0.1.3 settle on the real catalog before
the agent becomes a second writer.

- [x] CI green on GitHub: the fixes from the first run (Windows `\\?\` link
  targets, test ordering), and `actions/checkout@v5` /
  `astral-sh/setup-uv@v7` (Node 24). MongoDB 8.0 refuses to start on the
  runners' Linux 6.19+ kernels (SERVER-121912): CI and `compose.yaml` test
  against `mongo:9.0` with `GLIBC_TUNABLES=glibc.pthread.rseq=1`; testing 8.0
  again waits for a fixed 8.0.x.
- [x] A scan no longer stops at a Windows reparse point that is neither a
  symlink nor a junction (`os.readlink` raises `ValueError` there); it is
  recorded as a link without a target.
- [x] `filecat samples migrate` and `filecat member-sets migrate` run on the
  25-million-record catalog (MongoDB): samples in about an hour, 12.0M
  samples into 11.4M documents; member sets in 47 minutes, 48.4M member
  rows down to 8.8M (38,010 archive copies share a set, 113,899 compound
  documents trimmed).
- [x] `filecat scan-everything --unfinished`: only the roots whose last scan
  did not finish (left in the resume file, never scanned, interrupted,
  failed, unreachable), so finishing a stopped run does not walk every
  finished share again.
- [x] Ctrl+C ends a command with a one-line message (and, for a scan, how
  to resume) instead of a traceback; exit code 130.
- [x] Rescans of unchanged trees were slow (about 50 files/s over SMB to a
  MongoDB catalog): the walker looked up stored records one at a time, and
  each lookup flushed the write buffer first, so every folder record went
  out as its own write. Now each directory's stored records come from one
  `get_stats()` query that does not flush (writes go out 500 at a time),
  and subdirectory listings are read ahead in background threads, three
  levels down.
- Prune on large tables: the anti-join over `sample_id` / `members_id` has
  no index behind it; add expression indexes (or MongoDB partial indexes)
  if the timing calls for it.
- [x] `filecat mongo-rebuild`: rebuilds an existing MongoDB catalog in place
  (zstd collections, partial `sha256` index) one collection at a time,
  instead of only through `filecat migrate` into a second database. A
  server-side copy into `<name>__rebuild`, the indexes, a count check, then
  `renameCollection`; refuses while a scan runs; `--dry-run` shows sizes.
- [x] `filecat migrate` copies member sets before the records that name
  them (with `--root`, only the sets those records name).
- Maybe, if the trial or a review says it matters: archives above 64 MiB
  whose copies differ in mtime get separate member sets (`sha256_partial`
  includes the mtime); path mapping between NAS POSIX paths and SMB UNC
  roots, and allocated size (`st_blocks`), ahead of the agent.

## v0.2.0: Rust agents and embedded metadata

The Rust agents go in. Note 05 §3 sets the division of labour: the agent
does listing, hashing and storage topology on the NAS; the central Python
server keeps store detection, manifest verification, probing and Ollama.

- `filecat-agent` (note 02; built in [agent/](../agent/)): NDJSON-over-TLS daemon,
  self-generated certificate with fingerprint pinning, bearer token;
  static musl builds for x86_64, armv7 and aarch64 (build.sh), built in CI.
- Python side: `[[agents]]` in `filecat.toml`, `AgentClient`,
  `RemoteFileProxy` (bounded `read_range` for ZIP directories, disk images
  and PE headers), POSIX-to-UNC path mapping so records and treemap pins
  line up with SMB scans.
  - [x] The wire protocol, version 1, written down as the contract the agent
    is brought into line with: [agent-protocol.md](agent-protocol.md), with
    `hello`, error codes, `measure` that reproduces `hashing.py` (including
    the 100 ns mtime of an SMB scan) and `sum_subtree`.
  - [x] `[[agents]]` in `filecat.toml` (token via `${NAME}`, share map,
    exclude and rollup groups), shown by `filecat config show`, with the
    agent that covers a UNC path found by longest match.
  - [x] `AgentClient` (TLS with certificate pinning, thread-safe, reconnects
    once), `RemoteFileProxy` / `open_remote` (works under `zipfile`) and
    `ShareMap` (POSIX and UNC paths both ways), tested against a fake agent
    in Python.
  - [x] `filecat agents list` and `filecat agents test`.
  - [x] `filecat agents enroll` (token, `.env` lines, `[[agents]]` stanza with `${FILECAT_<NAME>_TOKEN}`,
    trust-on-first-use fingerprint, `--write`), `agents fingerprint` and `agents status [--strict]`
    (capabilities, and the allowlist/deny hashes against `src/filecat/data/agent_expected.json`,
    kept in step by a Python test and a cargo test); design in [agent-server.md](agent-server.md).
  - [x] `filecat server`: the coordinator (agent health, `[[server.jobs]]` scans, storage collects and
    store re-sums on a schedule, job history and a lease in the catalog, `--once`, `--serve` with
    `/api/agents` and `/api/jobs`); [agent-server.md](agent-server.md).
  - [x] Agent 0.2.1: connections carry a label, `activity` lists who is doing what (no paths), the agent
    logs a status line per busy connection every 10 minutes; `filecat agents status` shows the other
    sessions; `filecat server` defers a job while another client works on its agent (`max_jobs`) and
    logs and stores each running job's progress every `progress_interval`
    ([agent-protocol.md](agent-protocol.md#activity), [agent-server.md](agent-server.md)).
  - [x] `filecat scan` and `scan-everything` read a UNC root through the
    agent that covers it: listing, stat, measuring and probing from an
    agent-backed source (`fsource.py`, [scanning.md](scanning.md#6-scanning-through-filecat-agent)),
    records that line up with an SMB scan, rescans that skip unchanged
    files, `--agent`, `--no-agent` and `--agent-fallback`. Allocated size,
    inode, device and link count are recorded (optional fields); hard links
    are totalled once per scan. Still to do: backup-store and database
    manifests (and `sum_subtree` rollups) through the agent, rollup groups,
    `enrich` through the agent, hard-link dedup in the stored aggregates.
  - [x] One share, two spellings: roots that differ only in the case of
    `server\share` (an SMB scan typed in lower case, the NAS's own spelling
    from an agent) are found, checked on a 200 to 1000 file sample, and merged
    under the NAS's spelling (`filecat roots case-check` / `case-merge`); new
    scans record the NAS spelling through an agent and reuse the catalog's over
    SMB ([scanning.md](scanning.md#one-share-two-spellings)).
  - [x] `filecat-agent` itself changed to match the protocol page: phase 1, the Linux and DSM
    agent, is built (`agent/`, static musl x86_64, all protocol 1 commands but `wmi`, the
    allowlist as a compiled table; cargo tests plus the Python agent tests run against the
    binary, [agent/README.md](../agent/README.md); deployment: [agent-deploy.md](agent-deploy.md)).
  - [x] The armv7 (`armv7-unknown-linux-musleabihf`) and aarch64 (`aarch64-unknown-linux-musl`)
    builds: `agent/build.sh armv7|aarch64|all`, fully static, cargo tests pass under qemu-user
    ([agent/README.md](../agent/README.md)). Not yet run on a real ARM NAS.
  - [x] `filecat server` follow-ups: jobs wait for their first slot (`run_on_start` opts out), an
    atomic lease per backend, a **Run now** button behind a password login with rate limiting
    ([agent-server.md](agent-server.md#run-now-and-the-login-it-needs)), `agents enroll --token`.
  - [x] TLS for the web viewer, served by filecat itself (LAN only, nothing exposed): `[server.tls]`
    and `--tls`/`--tls-cert`/`--tls-key` on `serve` and `server`; a configured certificate, a
    generated self-signed one (fingerprint printed, regenerated before expiry or when the names
    change), or ACME with DNS-01 only (Cloudflare or an `exec` hook), renewed daily and reloaded
    into the live context ([agent-server.md](agent-server.md#tls)). Optional extra `tls`.
  - [x] GitHub Actions for the agent: clippy, cargo tests (including the allowlist/deny hash check),
    the three static musl builds with a static-link check, checksums and artifacts, the ARM tests
    under qemu on pushes to main, and the Python agent tests against the real binary on Linux.
    Still to do: `cargo fmt` (the sources are not rustfmt-formatted: about 180 hunks, reformat in
    one commit and then add `cargo fmt --check`); make the conformance job gating once its first
    GitHub runs show which of the Linux failures seen in a root WSL checkout are real.
  - [ ] The Windows agent (phase 2: `wmi`, cloud placeholders, `ProductType` roots, Windows
    deny paths).
- RPCs: list a directory (lstat, inode, `st_blocks`), measure (hash plus
  the 8 KiB head), read a range, sum a subtree. The agent records
  allocated size and deduplicates hardlinks by inode.
- Backup store rollups across the boundary (note 05 §3): Python detects the
  store from the listing and has the agent sum the data pool instead of
  walking it.
- Rollup groups (note 01): `[REDACTED]`, `[CACHE]`, `[SYNOLOGY]`,
  `[BACKUP]` synthetic `kind: "rollup"` records that never carry the names
  beneath them; `enrich` never opens them.
  - [x] Design: [rollups.md](rollups.md). Everything opt-in with a mode per
    type (`automatic`, `manual`, `disabled`; default `manual`, `[REDACTED]`
    always on), suggestions for built-in rules that are not automatic, record
    model and readers, one ordered rule list (`[[rollups.rule]]`; agent,
    share and local path forms converted with `ShareMap`; case-sensitive below
    the share; `**`; first match; `keep`) that means the same through an agent
    and over SMB, marker files (`.filecat-redacted`, ...) found when the
    parent is listed, sticky `[REDACTED]` kept as keyed hashes and `(dev, ino)`
    with a two-step release, `[REDACTED]` guarantees on every output channel
    and the purge of already-cataloged names, store rollups (`[BACKUP]`,
    `[DATABASE]`) with verify levels and a migration command, the old default
    skips as `[WINDOWS]` only under `windows = "automatic"`, reporting,
    re-sum and fingerprint change detection, progress/deadline/cancel for long
    sums, the agent requirements (also in
    [agent-protocol.md](agent-protocol.md)), the Python work plan.
  - [x] Python stage A: `rollup.py` (matcher, path forms, `sum_tree`), modes
    and config, markers, `redaction.py` and the `redactions` store, walker,
    `fsource`/`agent_client`, the records and the readers that must skip
    them, the privacy test, the extended fake agent, and
    `filecat rollups rules|list|suggest|redacted list|release|approve`.
  - [x] Python stage B: backup and database store rollups (local, SMB and
    agent, with the manifest fingerprint and `store_resum`), verify levels 0
    and 1 (`--verify-backups[=N]`, 2 and 3 refused), `filecat rollups
    migrate`, the `summary`, `roots`, `show` and `dupes` reporting, the
    treemap tiles and pins, and the web inspector card.
  - [x] Manifests of backup and database stores read through the agent
    (`StoreFS`, `backup/storefs.py`), replacing `probe.store_note` (kept only
    for a SQLite manifest over `rollups.manifest_cap`).
  - [ ] Rust agent: rules matcher with the shared vectors, markers, the
    `redaction` HMAC and `folded`, rollups and `suggest` in `list_dir`,
    `sum_subtree` options, progress/deadline/`cancel`.
- Synology storage topology (note 03): `iscsi_lun.conf` and `@Repository`
  parsing, SAN LUNs, VMM disks and image-library templates, physical usage
  from `st_blocks` (never the 512 GiB `ROD` size).
  - [x] Design: one generic hierarchy (disk, group, pool, volume, share, lun,
    vdisk) with Synology first and Windows, Proxmox and TrueNAS as later
    derivatives of the same layout, ids from platform-native keys, shares
    that feed `ShareMap`: [storage-topology.md](storage-topology.md), the
    `storage_topology` reply in [agent-protocol.md](agent-protocol.md), and
    `filecat.topology` (dataclasses, validation, `share_entries`) with
    fixtures in `tests/data`.
  - [x] Links between hosts: disks carry `backing`/`match`, snapshots of
    many hosts resolve into chains (TrueNAS pool -> Proxmox vdisk -> PVEC ->
    Synology LUN; Virtual DSM -> VMM vdisk), `vm` nodes and Proxmox cluster
    scope, a physical total that counts each backed disk once
    (`resolve_links`, `physical_summary`, the `lab_*` fixtures).
  - [x] Verified on nas3: a LUN's NAA id derives from `vpd_unit_serial`
    (`topology.naa_from_unit_serial`), matched exactly; the LUN ACL is
    `iscsi_lun_acl.conf` (`initiators: [{iqn, authority}]`, `default.acl` as the
    default).
  - [x] Storage written by hand: `[[storage.hosts]]` (hosts with no agent, e.g.
    truenas2) and `[[storage.links]]` (`host/node-id` or `host/type:name`) in
    filecat.toml, which win over automatic matches and report conflicts;
    `filecat storage links [--snapshot FILE ...]` checks them. Shaped for a
    later catalog store edited in the web viewer (config entries read-only).
  - [ ] Still to verify: what the ACL `authority` values mean (0 and 3 seen).
    Virtual DSM sees its VMM vdisk uuid (answered on NAS01). A TrueNAS
    collector exists (v0.2.4, `topology_collect/truenas.py`, recorded
    `tests/data/raw/truenas2`); still to do on the real truenas2: run
    `storage collect --agent truenas2`, confirm its disks report the Proxmox
    `serial=` (storage-topology.md open question 1c), then drop its
    hand-written `[[storage.hosts]]` / `[[storage.links]]`. Then Proxmox.
  - [x] Topology moves to Python: the agent keeps no parser. Protocol additions
    `read_file`, `statfs`, `run` (hardcoded allowlist, validated argument kinds),
    `capabilities`, `wmi` (Windows); `storage_topology` removed from the agent and
    `synology_storage.rs` deleted ([agent-protocol.md](agent-protocol.md)). Python
    collectors over a source fetcher (`topology_collect`: Synology DSM 7, generic
    Linux; `RecordedSource` tests on `tests/data/raw/nas3`); the `storage_topology`
    and `storage_topology_history` stores in every backend; `filecat storage
    collect|show|links`.
  - [ ] **Review [agent-allowlist.md](agent-allowlist.md) before the Rust agent is
    built** (60 entries, 10 for v0.2.0; argument kinds, `midclt`, `pvesh`,
    `allowlist_sha256`). Decided: the read scope (allowed roots from the agent host's
    environment or `.env`, plus a hardcoded deny list; agent-protocol.md), and a Windows
    agent with WMI for a Windows file server (the classes are in agent-allowlist.md
    section 13, the collector plan in storage-topology.md section 3b; not written).
  - [x] DSM facts settled on nas3 and NAS2: shares in `/etc/samba/smb.share.conf` (loaded by DSM's Samba without an `include`); iSCSI files in
    `/usr/syno/etc` (LUNs placed by `rootpath`; targets and mappings with iqn, enabled and the
    LUN number, credentials never read out); no `lsblk` or `findmnt`; smartmontools 6.5
    (`smartctl_version`, text form); disks `sataN` or `sdX`; DSM's own
    `/etc/space/space_history_*.xml` is the authority for pools, RAID levels, member disks and
    SSD cache. Still open: `-d sat`, ext4 LUN backing directories, ACL `authority`.
  - [ ] Then: the Rust agent with `read_file`, `statfs`, `run`, `capabilities`;
    derived share entries merged into `ShareMap` (config wins); Proxmox and
    TrueNAS collectors.
  - [x] Fast Roots and Graph pages on a catalog of tens of millions of records: one stored summary per
    root (aggregates and the depth-2 treemap from one pass over its records, `filecat summaries`), fresh
    until the root changes (a change stamp in the root index, not an age), rebuilt in the background by
    the viewer, at the end of a scan that changed something, and by the `summaries` server job; the
    Roots page reads only the root index and the stored totals; Server-Timing, gzip and ETag
    ([web viewer](../README.md#web-viewer), [agent-server.md](agent-server.md#stored-summaries-the-roots-summary-and-graph-pages)).
    Not done: a SQL/pipeline version of the single pass for the server backends (it reads the
    projected records once, in Python), and a per-folder stamp so a deeper view could be kept too.
  - [x] The viewer drill-down: the **Topology** page (`GET /api/topology`):
    per host a collapsible tree from the disks to shares, LUNs and VM disks
    with capacity bars, shares joined to their catalog roots, links between
    hosts with a jump to the guest server, roots "not in topology".
- A `storage_pools` store and the storage hierarchy in the web viewer
  (note 04):
  - [x] pool and volume capacity bars, a jump from a LUN or VM disk to its
    guest server (the Topology page, over `storage_topology`; no separate
    `storage_pools` store was needed)
  - [x] inspector cards for rollups (backup stores' cards read the store
    record)
  - [ ] SAN/VM tiles behind a toggle in the Graph treemap
  - [ ] inspector cards for block storage; a jump from a VM disk to its
    guest server's *shares* (the page jumps to the host's section)
- Embedded metadata: creator, title, subject, revision and application
  version from Office and OpenDocument files (the `metadata` parts listed
  in `compound_formats.toml`), EXIF/XMP from images, and tags from audio
  and video.

## v0.2.x: rollup follow-ups

After the v0.2.0 rollups (stages A and B of [rollups.md](rollups.md)):

- [x] Web viewer: an **audit screen** with the counts of `filecat rollups list`
  (by tag and parent folder, `[REDACTED]` as counts only): the **Rollups**
  page, `GET /api/rollups`.
- Web viewer: **suggestions**, the folders a built-in rule would match for a
  type that is not automatic, with "add this rollup" writing the rule.
- Web viewer: **redaction approval**, the screen behind
  `filecat rollups redacted release|approve`, showing what becomes visible.
- Backup verify **level 2** (every file the manifest names exists with its
  size, through a new agent `check_files` command that returns counts and the
  few failing manifest ids, no per-file rows) and **level 3** (hashes as the
  backup application checks them, per-format recipes).
- A per-store level: `[[rollups.backup_store]] path = '...' verify = 2`.
- Optional rollup measures: size by extension, age buckets, largest matched
  children (never for private rules).

## v0.2.4: missing roots, TrueNAS, multipath (done)

- [x] **Every Synology shared folder is a root.** An NFS-only export of a
  top-level folder (`\\nas3\pve`) and a top-level folder no Samba file or export
  names get `\\<host>\<name>`, so they are in the snapshot's `unc_roots`, in the
  agent's share map and in every scan job with no `roots`.
- [x] **Roots the catalog does not hold yet**: `filecat roots missing [--json]`
  lists the shares `storage collect` found with no root (exit 1 when there are
  some) and the scan command for each host; the viewer's Roots page lists them as
  "not in the catalog yet" with Scan, and takes a typed root that an agent
  covers (its first scan adds it).
- [x] **TrueNAS collector**: ZFS pools and vdevs (`zpool status -P`, `list`,
  `get`), datasets as volumes (system datasets left out), zvols measured from
  ZFS (`volsize`, `referenced`, thin from `refreservation`), SMB/NFS shares and
  iSCSI extents (`midclt`, `/etc/exports`), the extent's NAA id as the zvol's
  `naa:` match. QEMU disks are virtual with a `serial:` match.
- [x] **Linux collector**: one disk for a LUN seen on several paths (pve2's
  LUN-3 on sdf and sdg failed with "duplicate id"), and an NAA type 6 WWN as a
  `naa:` match, so an iSCSI initiator links to the Synology LUN.
- [x] **Summaries flake**: a scan that writes nothing no longer stamps a root
  with no `changed_at` with its own start time (whole seconds); it keeps the
  previous scan's end, or `unknown`.
- [x] **Refused POSTs on Windows**: the viewer read a POST body only after its
  checks, so a refusal (403, 401, 415) closed the socket with the body unread,
  which Windows turns into a reset and the client loses the reply (WinError
  10053, the occasional `test_roots_actions.py` failure). The body is read
  first now (an oversized one up to 1 MiB is read and dropped).
- [x] **CI on Ubuntu 26.04**: no `qemu-user-static` there; CI installs
  `qemu-user` and `build.sh` runs `qemu-ARCH-static` or else `qemu-ARCH`.

## v0.2.x: to do

- **Scan roots that are not in the catalog yet**: done in v0.2.4 (above), except
  `filecat roots add`; the original notes:
  - Today the Roots page's Scan needs a root already in the root index
    (`POST /api/roots/scan` answers 404), and a `scan` job with no `roots`
    covers the catalog's roots plus the topology's `unc_roots`, which holds
    only SMB shares: an NFS-only export is collected as a share node with
    `protocols: ["nfs"]` and no `unc` (`topology_collect/synology.py`), so
    no job ever picks it up.
  - Wanted: give NFS-only (and folder-only) shares their `\\<alias>\<name>`
    root so jobs and the Roots page list them; an "add root" in the viewer
    (a share from the agent's topology, or a typed root an agent covers) that
    queues its first scan; and `filecat roots add` or a dry-run listing of the
    shares an agent has that the catalog does not.
  - Check first: `filecat scan --agent nas3 \\nas3\pve` should already read
    `/volume1/pve` (the share is looked up in the volume folder the agent
    lists, scanning.md "One share, two spellings"); if it does, that is the
    workaround until the above exists.
- **Run the agent as a service on DSM**, started at boot and restarted when it
  exits: today it is started by hand in a shell (nas2). Options to compare: a
  DSM Task Scheduler "boot-up" task (root) running a small wrapper script, an
  `/usr/local/etc/rc.d/filecat-agent.sh` start/stop script, or a systemd unit
  on DSM 7 (`/etc/systemd/system`, which DSM updates may reset). Document the
  chosen one in agent-deploy.md, with where its output goes (the status log).
- **Summaries: a scan that writes nothing can stamp a root changed** (fixed in
  v0.2.4: `rootinfo.UNKNOWN_CHANGE`; the other occasional Windows failures below
  are still to look at) (flaky
  `test_summaries.py::test_an_unchanged_root_is_not_rebuilt_however_old_the_graph_max_age`,
  about 1 run in 8 locally, once in CI on the v0.2.2 commit). In
  `rootinfo.finish()`, a root with no `changed_at` and an unchanged scan gets
  `last_scan.finished_at` or the attempt's `started_at`, both whole seconds:
  a summary built at `...:00.99` looks older than a stamp of `...:01` from a
  scan that started just after the second turned, so it is stale and rebuilt
  for nothing. Fix: no stamp newer than the records' last real change (leave
  it unset, or use a stamp no later than the stored summary's), and make the
  test deterministic. The other occasional Windows failures in
  `test_summaries.py` may share the cause (`test_roots_actions.py`'s was the
  refused-POST reset, fixed in v0.2.4).

## v0.2.5: file-name search (done)

Use the catalog as a file-name search across every host, as voidtools
Everything does for one PC (e.g. `eve*.exe` on all NAS shares at once).

- Searches: prefix and wildcard (`eve*.exe`), substring (`*setup*`),
  extension, size and date filters, root and host filters.
- Not a MongoDB `$text` index. It matches whole words only, splits names at
  dots and dashes, and cannot serve `eve*` or `*setup*`.
- A lowercased name field (`name_lc`) with an ordinary index for
  case-insensitive prefixes; with the `suffix` index it answers `eve*.exe`
  without a collection scan. Same on the SQL backends.
- Substring: a trigram index where the backend has one (PostgreSQL
  `pg_trgm`), or an in-memory name table in `filecat server`, built from the
  catalog and kept current from scan deltas (a few GB for ~22M names).
- [x] A search page, initial version (`GET /api/search`, the viewer's Search
  view; `Backend.search_names`). Everything-style query: `eve*.exe`, plain
  substring, `ext:`, `size:`, `after:`/`before:`, `kind:`, `root:`, `host:`.
  Name matching only (`LIKE`/`ILIKE` on the `name` column, escaped; a
  case-insensitive anchored or unanchored regex in MongoDB; a scan in memory and
  JSONL), a page plus a "more" flag instead of a total, the elapsed time shown,
  behind the login when `login_required_for_view` is set. Tests run on memory,
  SQLite and both JSONL backends, and on the server backends when their DSNs are
  set. The indexes came with the v0.2.5 scope below. Left for later:
  - the in-memory name table of `filecat server` kept current from scan deltas
    (v0.2.6);
  - searching archive members, and ranking (results are
    sorted by name, size, date, kind or path);
  - regular expressions, `dm:`-style relative dates and `content:`.
- `[REDACTED]` and rollup members never appear in results; a rolled-up folder
  is found by its own name only.
- Permissions: one password sees every host's names. Per-user filtering waits
  for RBAC (multi-user setups).

**v0.2.5 scope** (decided 2026-11-05):

- [x] **Index**: `name_lc` with an ordinary index on SQLite, PostgreSQL, MySQL,
  SQL Server and MongoDB, filled where each backend builds its row. A literal
  prefix (`eve*.exe`) becomes `name_lc LIKE 'eve%.exe'` (an anchored regex in
  MongoDB) so the index serves it; no more `LOWER(name)` on MySQL and SQL Server.
  Existing catalogs get the column at connect and are backfilled in batches by
  `filecat search reindex` (resumable); searches stay correct until it is done.
  On a catalog over 200,000 records the indexes are built by `reindex`, not at
  connect, so the first command after upgrading does not stall.
- [x] **Substring on PostgreSQL**: `pg_trgm` and a GIN trigram index on
  `name_lc`, skipped with a warning when the extension cannot be created.
- [x] **Saved and pinned searches**: stored server-side in the catalog (one list
  for everyone until RBAC), `GET /api/searches`, `POST /api/searches/save` and
  `/delete`; pinned ones show as chips on the Search page.
- [x] **Export**: `GET /api/search/export?format=csv|jsonl` with the search's
  parameters, every match (not one page) streamed, capped by
  `search_export_max_rows` (default 1,000,000), behind the same login. CSV cells
  that would start a formula get a leading `'`; `[REDACTED]` rollups are left out.
- [x] **Break down** (decided 2026-11-06, instead of a Meilisearch sidecar: it
  matches words, not `eve*.exe` or `*setup*`, and would need a scan change feed to
  stay current): counts and bytes of the matches by extension, root and folder
  (one level below `path:`), from one GROUP BY / `$group` in the catalog,
  `GET /api/search/facets`; a new `path:` filter; click to narrow.
- [x] **Cleanup**: `ScanServer.ps1` moved to `scripts/`,
  `file-catalog-requirements.md` to `docs/`, `docs/TODO.md` folded into the
  backlog below, the draft `docs/research/rust-agent/` sources removed.
- Moved to v0.2.6, then v0.2.7: the in-memory name table of `filecat server` (fast substring
  on every backend).

## v0.2.6: copies of disk images and drives (done)

- [x] **Disk and partition IDs in the probe**: GPT disk GUID, unique partition
  GUIDs, MBR disk signature and `probe.partitions` (offset, size, type, GUID).
- [x] **`dupes --images`**: disk images linked by disk and volume IDs, any
  size or container format; names that differ only in a disk-image extension;
  `--dissect` file listings (count, newest file, digest) kept as
  `probe.listing`.
- [x] **`dupes --disk`**: physical drives against the catalog's images and the
  other attached drives, remembered by serial in `drives.json` (new drives
  checked, `--watch`); `--newest` reads each NTFS `$MFT` (BitLocker through
  the mounted volume); `--color`.
- [x] **`enrich` gives up on unreachable servers and shares**: a credential
  error skips the server's other shares, 3 credential or network errors in a
  row end a share, access denied never does; the real Windows error code is
  shown instead of `[Errno 22]`.
- [x] README: the viewer password (`server set-password`).
- Still to do: a file-by-file comparison of two volumes whose IDs differ
  (docs/dupes.md "Not done"); `scan` stopping early in the middle of a share.
- Moved to v0.2.7: the in-memory name table of `filecat server` (fast
  substring on every backend).

## v0.2.7: mounted shares and hard links (done)

- [x] **Network mounts inside a share**: an agent `list_dir` with `mounts: true`
  reports a child directory on another `dev` mounted as nfs, nfs4, cifs, smb3,
  smbfs, or fuse.* of a remote source, as `kind: "mount"` with its source
  (Btrfs subvolumes, local FUSE such as the Active Backup view, and other
  `dev` changes stay folders). The scan records it as one `link` record with
  `probe.mount` and the source's catalog path, and walks nothing beneath it.
  Older agents ignore the option. Needs the agent updated on hosts that
  mount other machines' shares; the allowlist is unchanged (the agent reads
  `/proc/self/mountinfo` directly).
- [x] **`[[mounts]]` in filecat.toml** for SMB scans (Windows cannot tell a
  mounted folder over Samba) and older agents.
- [x] **Topology**: `mount` nodes from the Synology collector and from
  `[[mounts]]`, linked to the source share on its host (`via: "mount"`).
- [x] **Hard links**: SMB and local scans record the file id and volume serial
  of each opened file (`ino`, `dev`); `dupes` reports names of one file as one
  file, reads it once, and counts only true copies as wasted (`--hardlinks`
  lists them). The aggregates count a hard-linked file's bytes once.
- Still to do: totals of a hard-linked tree scanned over SMB (Samba reports
  `nlink` 1, so the totals count every name); mount nodes from the TrueNAS,
  Proxmox and generic Linux collectors.
- Moved to v0.2.8: the in-memory name table of `filecat server` (fast
  substring on every backend).

## Backlog (not scheduled)

Planned work that is not scheduled yet (moved here from `docs/TODO.md` in
v0.2.5). The open questions are in
[file-catalog-requirements.md](file-catalog-requirements.md) under "Open points".

### Cloud files: what is not covered yet

`cloudfiles.py` keeps scans from downloading Cloud Files API placeholders
(OneDrive, iCloud, Dropbox ...) and offline/tiered files; see README "Cloud
files". Still open:

- **Google Drive for desktop** in streaming mode is a virtual drive
  (`G:`, filesystem name reported by the DriveFS driver), not
  placeholders: its files carry no recall attributes, and reading one
  downloads it. Recognise the volume (GetVolumeInformation file system /
  label, or the `DriveFS` registry keys) and treat every file on it as
  cloud-only unless Drive marks it available offline.
- **Folder placeholders**: listing a folder the provider has not filled in
  yet (RECALL_ON_OPEN on the folder) fetches its file list. Names only,
  but a scan of a big never-opened OneDrive tree makes many requests;
  consider an option to record such folders without listing them.
- **Backup and database summaries** read small metadata files
  (`storage_info.json`, `PG_VERSION`, `storage.bson` ...); inside a
  cloud-only folder that downloads them. Check the attributes first.
- **Dehydrate exactly**: `--free-after` sets UNPINNED and leaves the
  provider to drop the copy when it gets to it. `CfDehydratePlaceholder`
  (cldapi.dll) frees it at once, but needs a handle opened with the right
  flags; worth it if UNPINNED proves slow.
- **Record the sync roots**: a folder record for each sync root (provider,
  account from the root id, e.g. `OneDrive!<SID>!Business1`), and a
  `filecat cloud` listing of online-only files and bytes per provider.
- **Stale state**: a file measured while local and later freed keeps
  `state: local` until it changes, since unchanged files are not rewritten.

### Database folders: names, manifests and a location index

`dbfiles/` recognises PostgreSQL, MySQL/MariaDB, MongoDB and SQL Server
data folders by layout and lists their files (see README "Database
folders"). Still to do:

**Database and table names from the files**
- PostgreSQL: database names from `pg_database` (heap file `global/1262`),
  table names per database from `pg_class` (`base/<oid>/1259`). Both are
  plain heap pages; read only from a quiet or stopped cluster.
- MongoDB: map `collection-*.wt` / `index-*.wt` to namespaces from
  `_mdb_catalog.wt` (a WiredTiger btree of BSON documents). The MongoDB
  server version is in `diagnostic.data` (FTDC, zlib-compressed BSON).
- SQL Server: database name, create/current version and collation from the
  boot page (page 9) of each `.mdf`; the file list from `sys.sysfiles1`
  would need the catalog. Only for quiet or detached files: an attached one
  is held open.
- MySQL 8.0+: version from the data dictionary (`mysql.ibd` SDI) or the
  `.err` log's "ready for connections. Version:" line.

**Manifests of database backups**
- `pg_basebackup` folders (`backup_label`, `backup_manifest` JSON), `pg_dump`
  custom/directory format (`toc.dat`: server and dump version, database,
  object list), plain `.sql` dump headers.
- `mysqldump` headers (server version, database), Percona XtraBackup /
  mariabackup folders (`xtrabackup_info`, `xtrabackup_checkpoints`).
- `mongodump` folders (`<db>/<coll>.bson` + `.metadata.json`, `prelude.json`).
- SQL Server `.bak` / `.trn`: the MTF header and `RESTORE HEADERONLY`
  fields (server version, database, backup type, LSNs, dates) without a server.
- These could be backup formats (`backup/`) with probe.backup, so
  `filecat backups` lists them alongside the others.

**An index of database and backup locations**
- A table (like the root index) of every recognised data folder and backup
  store: root, path, engine/format, instance key, last seen, last scan
  that saw it, so they can be listed without walking `kind = dir` records.
- Register locations from the servers' own configuration instead of
  waiting for a scan to find them: `postgresql.conf` `data_directory` and
  tablespaces, `my.ini` / `my.cnf` `datadir`, `mongod.cfg` `storage.dbPath`,
  SQL Server's registry (`HKLM\SOFTWARE\Microsoft\Microsoft SQL
  Server\<instance>\MSSQLServer` `DefaultData` / `DefaultLog` /
  `BackupDirectory`), and the Windows services' command lines (`-D`,
  `--datadir`, `--dbpath`). A registered folder outside the scanned roots
  would be reported as not covered.
- Per-engine overrides of the quiet age and minimum size
  (`[databases]` in filecat.toml) if the defaults turn out wrong.

**Also**
- `filecat enrich` hashes listed backup data (`probe.backup_data`, e.g. ABB
  pool chunks) when `--what` includes hash, since it has no
  `--measure-backups` check; it should skip them as it skips non-quiet
  database files.
- Show database folders in `filecat serve`.

### Backups and app stores to research

**Active Backup for Microsoft 365** (the share's
`ActiveBackupforBusinessO365` module)
- Seen at `\\nas-main\ActiveBackupforBusiness\ActiveBackupForMicrosoft365\task_1`,
  beside the Google Workspace task (`backup/abg.py`,
  docs/formats/synology-abg.md). The layout looks the same:
  - `@ActiveBackupOffice365-Databases/` has per-user folders named by
    GUID, plus `account`, `task-config`, `service-log` and per-service log
    databases, and extra `group`, `site`, `teams` databases;
  - user folders hold `Mail`, `Archive-Mail`, `Calendar`, `Contact` and
    `OneDrive`, next to `Groups/` and `Sites/`.
- Research: the item folder names and fragments (Exchange ids, not
  Gmail's), OneDrive's version repository, and the SharePoint site,
  Teams and group layouts. Then decide whether it is a second format in
  `abg.py` or a module of its own.
- Write the format into docs/formats as was done for Google Workspace, and
  give it the same default check (databases against the listing) and
  `--verify-backups` (sizes and MD5s from the metadata).

**Mylio** (photo library app)
- Seen at `\\nas-vm\CloudSync\Onedrive\Apps\Mylio\<40 hex>_Uv2\<3 hex>\`:
  - `t_<hash>_<hash>_v<n>.jpg`: thumbnails or previews (`_v0`, `_v13`);
  - `b_<hash>_<hash>.myb`: Mylio's own format;
  - `r_<hash>_<hash>.<ext>` (e.g. `.MOV`): probably the original media.

  This is Mylio's cloud vault, synced to OneDrive and copied into
  `CloudSync`. Tens of thousands of files and tens of GB.
- Research:
  - what the `t`/`b`/`r` prefixes and the two hashes are (a content hash?
    the original's?);
  - what `.myb` holds (metadata, edits, a catalog?);
  - whether the vault has an index naming the original files;
  - where the library catalog lives on a Mylio device (`Mylio.mylodb` /
    `Mylio Main Library` folders).
- Then decide:
  - whether the vault is a store, so thumbnails and `.myb` files are
    listed only and originals measured;
  - whether originals can be tied back to their names, so they show as
    duplicates of the same photos elsewhere.

### Appliance details from .ovf / .ova

Record what a VM appliance is, so the catalog can list appliances by
publisher, name, version and date instead of just "tar, 3 members".

**Where the data is**

- `.ova` is a tar (OVF standard, DMTF DSP0243) whose first member is the
  `.ovf` descriptor, followed by the disks (`.vmdk`, `.vhd`, ...), a `.mf`
  manifest of SHA checksums, and optionally a `.cert` signature. The tar
  probe already lists these members. The `.ovf` is usually a few KB,
  starting at byte 512, so reading it costs one more small read.
- `.ovf` on its own is the same XML descriptor, from an export left
  unpacked as a folder next to its disks.

**Fields to pull** (from `Envelope/VirtualSystem`, or each system of a
`VirtualSystemCollection`)

| field | OVF source |
|---|---|
| publisher | `ProductSection/Vendor` (+ `VendorUrl`); the `.cert` signer when signed |
| name | `ProductSection/Product`, else `VirtualSystem/Name`, else `ovf:id` |
| version | `ProductSection/Version` and `FullVersion` |
| product URL | `ProductSection/ProductUrl`, `AppUrl` |
| description | `AnnotationSection/Annotation` (shortened) |
| guest OS | `OperatingSystemSection` `ovf:osType` / `ovf:id` and `Description` |
| hardware | CPUs and memory from `VirtualHardwareSection`; `vssd:VirtualSystemType` (e.g. `vmx-11`, `virtualbox-2.2`) |
| disks | `DiskSection/Disk` capacity, format and file per disk |
| exported by | `vbox:` / `vmw:` extension elements when present (VirtualBox or VMware version) |

**Publish date:** OVF has no date field. Use, in order:
1. the `.cert` signing time, when present;
2. the mtime of the `.ovf` member inside the `.ova` (the export time);
3. the file's own mtime.

Record which of these was used.

**Shape:** store the fields as `probe.appliance = {publisher, name,
version, full_version, product_url, os, cpus, memory_mb, disks: [...],
date, date_source, systems}` on the `.ova` or `.ovf` record, so `summary`
and the web viewer can list and filter appliances. Archive members stay
as they are.

**Notes**
- Parse with the stdlib XML parser and refuse DTDs and entities, since
  descriptors come from untrusted downloads. Match elements by local name,
  because namespace prefixes differ between OVF 1.x and 2.x exporters.
- A descriptor that fails to parse is an `errors` entry on the record, not
  a scan failure.
- Existing records need `filecat enrich --what probe --force` (or a
  narrower re-probe) to pick this up, since rescans skip unchanged files.
- Test fixtures: a small hand-written `.ovf`, plus a `.ova` tarred from it
  together with a dummy disk.
- Real examples already in the catalog: `Juniper JunOS Olive12.1R1.9
  Virtualbox image.ova` on `\\nas-vm\home` and `GNS3 VM.ova` on
  `\\nas-vm\ISOs`.
