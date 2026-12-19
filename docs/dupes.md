# Finding duplicate big files

Files above 64 MiB are not hashed whole (`hashing.py`), so duplicates of big
files are found by a ladder of cheaper checks. Each rung is stronger and
slower than the one before. None except a full hash is proof.

Timings below are single runs against the author's catalog (4.4M records, MongoDB
on the same PC) and files on `\\nas-old\Backup` over SMB. Treat them as orders of
magnitude, not benchmarks.

| # | Method | Reads | Time seen | Strength |
|---|---|---|---|---|
| 1 | `sha256_partial` match (MongoDB query) | nothing | seconds | candidate |
| 2 | `filecat dupes`: same size, sparse windows | 6 x 1 MiB per file | 39 s for 1 GiB and up | strong candidate |
| 3 | `filecat dupes --full` | whole file | not run on real data | proof (up to `--full-max`) |
| 4 | `filecat dupes --dissect`: image file listings | file system metadata | about 3 h for one 208 GiB pair | strong for disk images |
| 5 | `filecat dupes --images`: disk, partition and volume IDs | nothing (catalog only) | seconds | candidate across sizes and formats; `--dissect` adds listings |
| 6 | `filecat dupes --disk`: a physical drive against the images and attached drives | partition tables; `--newest`: each NTFS `$MFT` | seconds; `--newest` minutes | is this drive already imaged? |

## 1. `sha256_partial` (catalog only)

The scan stores, for each file above 64 MiB, a SHA-256 of the first MiB, the
last MiB, the size and the **mtime**. Equal digests therefore mean equal size,
equal mtime and equal ends. That suits copies that keep their timestamps
(robocopy, `cp -p`, restores) and misses copies that do not. The queries are in
[backends/mongodb.md](backends/mongodb.md). No file is opened.

## 2. `filecat dupes` (sparse windows)

```
filecat dupes                      # bands >100, 50-100, 20-50, 10-20, 1-10 GiB
filecat dupes --bands 100,10       # >100 and 10-100 GiB
filecat dupes --samples 8 --window 4
```

Files are grouped by **exact size only** (mtime is ignored, unlike method 1).
Within a size group, each file's start, end and `--samples - 2` evenly spaced
interior windows of `--window` MiB are hashed; files whose windows all match
form a cluster. A change that falls between the windows goes unseen, so a
cluster is labelled `sparse`.

Bands (lower edge exclusive, upper inclusive, largest first) let MongoDB select
each size range from an index on `size` (`Backend.list_sized`) instead of
streaming all 4.4M records. The first version, which listed every record and
filtered in Python, took 13 minutes (816 clusters of 100 MiB and up); the banded
run over 1 GiB and up took 39 seconds and found 95 clusters (682 GB apparent
waste). The cost is the window reads, 6 MiB per file, over SMB.

### Backup data

Files a scan recorded as backup data (`probe.backup_data`: ABB pools, Veeam
backup files, Thunderbird profile copies, ...) copy each other by design:
every generation of a profile copy repeats the last one. So a size group
with no file outside the backups is not read at all, and a cluster made only
of backup data is dropped. A backup file that matches a file outside the
backups is reported, together with its backup copies, each marked
`[backup: <format>]`. `--include-backups` reports the backup-only clusters
too. (The MongoDB `list_sized` query returns `probe.backup_data` for this.)

### Hard links

Two names can be one file. `uv` keeps downloaded packages and Python builds
in a cache folder and hard-links them into each virtual environment on the
same drive, so the environments share the bytes; where it cannot link (another
drive or partition) it copies. Both look like duplicates by size and content,
and only the copies take space twice. `dupes` tells them apart by the file's
identity, which a record carries since 0.2.7 (docs/scanning.md, section 7):

- the inode and device through an agent;
- the file id and volume serial number Windows reports for the opened file on
  an SMB or local scan.

Names with the same `(server, dev, ino)`, size and mtime are one file. The
link count is not used: over SMB, Samba reports 1 for every name. One file is
read once, however many names it has.

In a cluster, `copies` counts files and `names` counts paths; when they
differ, the names of one file share a number:

```
  1.2 GiB  x2 (3 names: hard links share a [file N])  wasted 1.2 GiB  [sparse]
    \\nas-b\Python  cache/archive-v0/torch.whl  [file 1]
    \\nas-b\Python  envs/a/.venv/lib/torch.whl  [file 1]
    \\nas-c\Python  envs/b/.venv/lib/torch.whl  [file 2]
```

The wasted space is the size times `copies - 1`. A match made only of the
names of one file is not a duplicate: it is left out, and the closing line
counts such files (`N hard-linked files (M names) are one file each, not
counted as wasted`); `--hardlinks` lists them (with `--json`, as clusters
with `hardlinks_only: true`). A record without an identity, written by an SMB
scan before 0.2.7 or never opened (backup data listed only), cannot be told
apart from a copy: the cluster says `[N without a file id]` (`no_file_id`),
and a `--force` rescan of the share records the ids.

## 3. `--full`

Adds a full SHA-256 of every file in a cluster up to `--full-max` (default
1 GiB), which splits a cluster into true copies. Larger clusters stay labelled
`sparse (over --full-max)`. A full hash of the 208 GiB `LT-01.VHD` pair would
read about 416 GiB, which is why it is capped.

## 4. Disk image file listings (`--dissect`)

For clusters made only of disk images (`.vhd .vhdx .vmdk .vdi .qcow2 .img .raw
.dd`), the copies' file listings are compared instead of their bytes: path, size
and mtime of every file, from the image's own file system metadata (for NTFS the
MFT). Two images that hold the same files with the same timestamps are copies
for practical purposes, without reading the file data.

```
filecat dupes --bands 100 --dissect C:\code\filecat\.venv-dissect\Scripts\target-query.exe
```

(or `$FILECAT_DISSECT`). The listings are read from
[dissect](https://github.com/fox-it/dissect)'s `target-query -f walkfs --json`
and walked **in step**: filecat holds one entry per image, stops and kills both
processes at the first difference, and for identical images ends with a SHA-256
digest of the listing. The result is `listing: identical | differs |
unavailable` plus `listing_detail`.

### Measured on `LT-01.VHD` (208 GiB, two copies on `\\nas-old\Backup`)

| Run | Result | Time | Read |
|---|---|---|---|
| sparse windows (method 2) | match | seconds | 12 MiB per file |
| prototype: dissect libraries imported, MFT walk | 826,266 files, listings identical | 19 min per copy (the two ran at once) | 16.7 GiB per copy |
| `--dissect`: `target-query walkfs`, streamed in step | 1,312,656 entries, identical, digest `3d599ffb...8229` | 3 h 4 min for the pair | not measured |

The prototype's file count differs from `walkfs`'s because they count different
things (`walkfs` also lists NTFS system files, data streams and the second
partition). Each pair is internally consistent; the two tools were not
reconciled with each other. The prototype is not in the repository.

The MFT walk is about 10 times faster than `walkfs`, which opens each entry
through dissect's file system layer. The libraries read 16.7 GiB (8%) of the
image, more than the MFT alone needs; a path cache would likely cut that.

An earlier attempt that kept both full listings in memory (about 826k to 1.3M
entries each, plus dissect's own process) was stopped by Claude Code's low-memory
guard; the in-step comparison replaced it and runs in constant memory.

## 5. Disk images in any size or format (`--images`)

```
filecat dupes --images
filecat dupes --images --dissect C:\code\filecat\.venv-dissect\Scripts\target-query.exe
```

Methods 2 to 4 start from equal file sizes, which a converted image never has:
the same disk as a raw image, a fixed or dynamic VHD, a VHDX, a sparse VMDK, a
qcow2 or a VDI gives as many file sizes, and a dynamic image's size also
depends on its history. Only raw images, fixed VHD (plus a 512-byte footer),
fixed VHDX (plus a few MiB) and flat VMDK extents keep the disk's own size.

`--images` instead links disk images (kind `disk`) by the identifiers inside
them, which a copy or conversion keeps. The scan's disk probe records them
(`probe/disk.py`), so nothing is read:

| Level | Identifier | Probe field |
|---|---|---|
| disk | GPT disk GUID | `probe.disk_guid` |
| disk | MBR disk signature (32-bit) | `probe.mbr_signature` |
| disk | VHD unique id | `probe.unique_id` |
| partition | GPT unique partition GUID | `probe.partitions[].guid` (also the member row's `guid`) |
| volume | NTFS serial (64-bit), ext / Btrfs / LUKS UUID, BitLocker volume GUID, LVM PV UUID | `probe.filesystems[]` |

FAT and exFAT serials are 32-bit and not linked on. Images sharing any
identifier form one cluster (so a chain A=B, B=C is one cluster), labelled:

- **same disk**: a disk identifier shared by all, and equal volume IDs;
- **same disk, volumes differ**: a partition was reformatted, added or removed;
- **shares volumes**: only partitions are shared (a volume cloned onto another
  disk, a P2V conversion);
- **, virtual sizes differ (resized?)** is added when the disks' sizes differ.

An identifier tells where a disk came from, not that it is unchanged: a copy
booted afterwards keeps its GUIDs. With `--dissect`, each image in a printed
cluster is listed in full (`imagelist.summarize`): file count, newest file
(latest mtime and its path) and a digest of the listing, and the cluster says
whether the listings are `identical`, `differ` or `incomplete`. A listing is
kept in the record as `probe.listing` with the file's size and mtime and is
reused until either changes, since one listing takes minutes to hours over
SMB. A sparse-window cluster compared with `--dissect` (method 4) also prints the file count and
newest file when the listings are identical.

Then images whose names differ only by a disk-image extension
(`PC.vhdx`, `PC.vmdk`; VMware's `-flat`, `-s001`, `-000001` tails are taken
off) are listed, as conversions often keep the name.

The fields `disk_guid`, `mbr_signature`, `partitions` and the partition
`guid` were added after filecat 0.2.5. Records probed before that still link on
volume serials and VHD ids; to add the rest, re-probe the images:

```
filecat enrich --what probe --force --kind disk
```

which re-reads each image's headers and partition tables (a few MiB each).

## 6. Is this drive already imaged? (`--disk`)

Before wiping a physical drive: does the catalog hold an image of it, or is a
copy attached? `--disk` reads the drive's disk / partition / volume IDs and
matches them, as `--images` does, against the catalog's disk images and the
other attached drives (an offline clone, an iSCSI LUN).

```
filecat dupes --disk                 # first run: register the attached drives; later: check new ones
filecat dupes --disk --watch         # keep running, check each drive as it is attached
filecat dupes --disk all             # check every attached drive
filecat dupes --disk 3 --newest      # one drive (number, \\.\PhysicalDriveN, /dev/sdX or serial)
```

**IDs.** In an elevated prompt (root on Linux) the drive itself is read by the
disk probe a scan runs on an image (a few MiB: partition tables, boot
sectors), giving everything an image record has. Otherwise the operating
system's view is used: Windows' `Get-Disk`, `Get-Partition` and
`Win32_Volume` give the disk GUID or MBR signature, the partition GUIDs and
32-bit volume serials (the low half of an NTFS serial); Linux's `lsblk` also
gives full NTFS serials and ext / Btrfs / LUKS UUIDs. Only the kinds of ID
both sides have are compared, and a match on a 32-bit serial alone is shown
as such.

**Verdict.** `imaged` (an image or drive is the same disk), `partly imaged`
(the disk GUID with other partitions, or only some volumes), `possibly imaged`
(32-bit serials only) or `not found` (back it up first). An ID says where a
disk came from, not that it is unchanged since; `--newest` checks that.
`not found` is only as good as the catalog: images probed before the disk and
partition GUIDs were recorded match only on volume serials, and the command
says how many there are and how to re-probe them.

**`--newest`** (elevated) reads each NTFS volume's `$MFT` from the drive
(`probe/mftwalk.py`, following `$MFT`'s own data runs) and from every attached
drive it matches: the file count, the newest file (`$STANDARD_INFORMATION`
modification time) with its path, and, for each copy's volume (paired by
partition GUID, else NTFS serial), how many files on each side are newer than
anything on the other. A large `$MFT` is a few GiB, read in 4 MiB pieces. Files under
`\$Extend` (NTFS's own logs) are not counted. Files dated more than a day in the future
(a camera's wrong clock) are counted apart and never taken as the newest. The
BitLocker volume GUID is in BitLocker's unencrypted metadata, so it links
copies of an encrypted volume, but that metadata says nothing about file
activity: the newest file needs the volume unlocked. A BitLocker volume is ciphertext
on the drive: when Windows has it mounted (unlocked, e.g. C:), it is read
through its volume device (`\\.\Volume{...}`), which Windows decrypts; a locked
one (an offline clone) is reported as not listable. Volumes pair on partition
GUID, NTFS serial or BitLocker volume GUID; a copy's volumes that pair with
nothing are listed as `only on the copy`. When the drive is read itself, the
attached drives it matches are read too and matched again with their full IDs. For
images in the catalog, `--images --dissect` gives the newest file instead.

**Registry.** Drives are remembered in `drives.json` beside filecat.toml, by
serial number (else Windows' unique id or `lsblk`'s WWN): first and last seen,
device, the last verdict and its matches. The first `--disk` run, whatever it
checks, registers every attached drive; `--disk` (`new`) then checks only drives
it has not seen. `--watch` lists the drives every `--watch-interval` seconds
(default 5): a new drive is checked; a known one is reported with its last
verdict.

**Colours.** On a terminal that shows them, the drive is bold cyan, its
partitions and volumes magenta (a copy's in a darker magenta), and the verdict
line, which says what to do, green (imaged), yellow (partly or possibly) or red
(not found: back it up). `--color always|never` overrides; `NO_COLOR` turns
colour off, and piped output is plain.

**Offline clones.** Windows keeps a second disk with the same disk GUID offline
("Collision"); bringing it online makes Windows write a new GUID to it, after
which it no longer matches by ID. Read it as it is, from an elevated prompt.

## AGPL

dissect is AGPL-3.0-or-later. filecat never imports it: `imagelist.py` runs the
`target-query` executable as a separate process and reads its JSON output with
the standard library. Install dissect in its own environment, not filecat's:

```
uv venv --python 3.13 .venv-dissect
uv pip install --python .venv-dissect\Scripts\python.exe dissect.target colorama
```

Python 3.13 is needed because `dissect.target` 3.25.1 does not import on 3.14
(`glob._Globber`), and `colorama` because its console logging requires it on
Windows. This is not legal advice; check the licence before distributing a
package that bundles or depends on dissect.

## Not done

- Hard links across scan methods: an agent record and an SMB record of one
  file have different `dev` values (the device number, the volume serial), so
  a share scanned both ways in parts does not group them.

- **Full file comparison of two volumes** (TODO). IDs cannot link a volume
  whose files were copied onto a new filesystem (a Windows transfer to a new
  drive, BitLocker turned on again): Disk 1, the old 128 GB system SSD, and
  Disk 3, the NVMe it was moved to, share no volume ID. Read both `$MFT`s
  (path, size, modification time; `probe/mftwalk.py` already reads them) and
  report the files of one volume that the other lacks or holds an older copy
  of, so "everything on Disk 1 is also on Disk 3" can be checked before a wipe,
  whatever the IDs say.
- Reconciling the library walk with `walkfs` entry for entry.
- A faster helper (path cache) run as its own process.
- `--full` on real data, and non-NTFS images (the listing needs a file system
  dissect can read).
