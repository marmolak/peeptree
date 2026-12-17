# Peeptree

<p align="center"><img src="docs/logo.jpg" alt="Peeptree logo: the name across a glowing keyhole" width="640"></p>

Peeptree is a read-only FUSE view made for forensic work, on macOS and
Linux. It does two things:

- **Flattens a directory tree.** Every file of a whole tree is shown in one
  directory, under names that stay unique and deterministic, so it can be
  browsed, previewed and searched at once. Filters by type select what is
  shown. See [Flat view](#flat-view).
- **Takes firmware apart.** With `--unpack`, peeptree finds what is embedded
  in files (router and IoT firmware, kernels, flash dumps) and shows it as
  virtual directories, with nothing extracted to disk:
  - parts found by binwalk;
  - decompressed streams;
  - the files of SquashFS images and of cpio and tar archives;
  - UBI volumes;
  - the images of U-Boot FIT;
  - device trees as source text.

  The firmware is treated as hostile input, with memory limits and links
  that cannot lead out of the view. See [Unpacking firmware](#unpacking-firmware).

```sh
peeptree /mnt/evidence ~/case/flat                           # every file in one directory
peeptree --unpack -e bin,img,trx /mnt/evidence ~/case/fw     # firmware files, taken apart
```

Either way, nothing is written to the evidence, and peeptree refuses a
source whose access times would change (see
[Evidence protection](#evidence-protection)). A manifest, an SQLite index
and an error report record what was shown, where it came from, and whether
anything is missing.

## Flat view

```
peeptree [OPTIONS] <SOURCE> [MOUNTPOINT]
```

- Walks `SOURCE` and all its subdirectories in parallel (rayon) and shows every regular file directly in `MOUNTPOINT`.
- Naming is chosen with `-n` / `--names`. It is deterministic: the same tree always gives the same names.

  | Mode | Unique name | Repeated name |
  |---|---|---|
  | `parent` (default) | unchanged | `IMG_0001.JPG__large.jpg` (parent directory + name) |
  | `hash` | unchanged | `large~1a2b3c4d.jpg` (hash of the original path) |
  | `path` | full path: `photos__1__IMG_0001.JPG__large.jpg` | the same |

  If a name is still ambiguous (e.g. `a/1/large.jpg` and `b/1/large.jpg`), a hash is added: `1__large~1a2b3c4d.jpg`. A generated name never takes the place of a real file with the same name. Paths that are too long are cut from the left, so the file name stays whole.
- `--manifest FILE` writes a TSV mapping `name → original path, size, mode, uid, gid, mtime, ctime, dev, ino, nlink, content_type, offset, detail`, after a first line saying whether it is complete (see [Completeness and errors](#completeness-and-errors)). The file must not exist and must not lie inside the source. Without `MOUNTPOINT` the manifest is printed to stdout (dry run).
- `--index FILE` writes the same, and more, as an SQLite database (see [Index](#index)); with `--manifest FILE` it goes to `FILE.sqlite` unless `--index` says otherwise.
- Every file peeptree writes (manifest, error report, index) is new (it refuses to overwrite), outside the source, and readable by its owner only (mode 600): it holds case data.
- Symlinks, FIFOs, sockets and devices in the source are skipped (they are counted in the summary). Symlinks are never followed.
- To unmount, press Ctrl-C in the terminal where peeptree runs.

### Filtering

```sh
peeptree -t images,videos /src /mnt/flat            # ready-made groups, by extension
peeptree -t images -e e01,tar.gz /src /mnt/flat     # groups + custom extensions
peeptree -t images,videos -m any /src /mnt/flat     # by extension OR by content
peeptree --list-types                               # print the groups and their extensions
```

- **Groups:** `images`, `videos`, `audio`, `documents`, `archives`. `-t` and `-e` add up.
- **Extensions:** the end of the name is compared case-insensitively (`IMG.JPG` matches `jpg`). Multi-part extensions such as `tar.gz` work too.
- **`-m` / `--match`** sets how the selection is judged:

  | Mode | Decided by | Note |
  |---|---|---|
  | `name` (default) | extension | fast, no content is read |
  | `content` | file signature (magic bytes, first 8 KiB, crate [`infer`](https://crates.io/crates/infer)) | finds renamed files, drops fake extensions |
  | `any` | extension **or** signature | recommended for forensic work |

  When matching by content, the recognised MIME type is written to the `content_type` column of the manifest. The summary says how many files were selected only by their content, i.e. how many have an extension that does not match their content. Formats `infer` does not know (e.g. MPEG-TS `.mts`) are not found in `content` mode, but they are in `any` mode.
- **Name collisions** are counted only among the files that passed the filter.

### Extensions from content

`--add-ext` appends the extension of the recognised content type when a file's
name does not fit it. The original name stays visible, so a renamed or
disguised file is easy to spot, and Finder or an image viewer opens it with the
right application.

```sh
peeptree --add-ext /src /mnt/flat
peeptree -t images -m any --add-ext /src /mnt/flat
```

| Original | Content | Shown as |
|---|---|---|
| `5624435017017415970.screen` | PNG | `5624435017017415970.screen.png` |
| `IMG_0001.jpg` | PNG | `IMG_0001.jpg.png` |
| `noext` | JPEG | `noext.jpg` |
| `IMG_0002.JPG` | JPEG | unchanged |
| `DSC_0003.NEF` | TIFF | unchanged (TIFF-based RAW) |

- Other names of the same format fit too: `jpg`/`jpeg`/`jfif`, `tif`/`tiff` and TIFF-based camera RAW, `mp4`/`mov`/`m4a`/`3gp`, `mkv`/`webm`, zip-based formats such as `docx` or `apk` for zip, `db` for SQLite, `so.1` for ELF, and others.
- Text types (HTML, XML, shell scripts) and generic OLE files (Outlook `.msg`, `Thumbs.db`) never get an extension: their detection is too vague.
- A real file keeps its name even when an appended extension would produce the same name; the generated one gets the parent directory or a hash.
- The summary says how many files got an extension; `content_type` in the manifest shows why.
- Every file's first 8 KiB is read, so on a source that is neither `ro` nor `noatime` access times change (see `--allow-atime` below). Without `-t`/`-e` all files are read.

## Unpacking firmware

`--unpack` looks for data embedded in every selected file with
[binwalk](https://github.com/ReFirmLabs/binwalk) (used as a library, no binwalk
installation is needed) and shows each part it finds as a file of its own, in a
virtual directory next to the original:

```sh
peeptree --unpack -e bin,img,trx,chk /src /mnt/flat
```

```
router.bin
router.bin.unpacked/
  0x00000000.uimage               kernel: uImage header + LZMA-compressed Linux
  0x00000000.uimage.out           the kernel, decompressed (7.8 MB)
  0x00000000.uimage.out.unpacked/
    0x00777080.cpio               initramfs inside the kernel
    0x007772A0.dtb                device tree
    ...
  0x0023AD30.squashfs             root file system: SquashFS 4.0, xz
  0x0023AD30.squashfs.unpacked/   its files: etc/, www/, bin/busybox, ...
  0x00619188.unknown.bin          28608 bytes not identified by binwalk
```

A NAND firmware with UBI, TP-Link Archer AX53 v2:

```
ax53.bin.unpacked/
  0x00000000.unknown.bin          TP-Link header
  0x00001292.ubi                  UBI image, 2 volumes
  0x00001292.ubi.unpacked/
    vol0.kernel                   FIT image with the kernel
    vol0.kernel.unpacked/
      kernel@1.lzma               Linux 4.4.60, ARM, load 0x41208000
      kernel@1.lzma.out           the kernel, decompressed
      kernel@1.lzma.out.unpacked/ its initramfs (gzip, cpio), ...
      fdt@mp03.3-c3.dtb           one device tree per board variant
      fdt@mp03.3-c3.dts           the same as source text
      ...
    vol1.ubi_rootfs               the root file system volume
    vol1.ubi_rootfs.unpacked/
      0x00000000.squashfs
      0x00000000.squashfs.unpacked/   etc/config/firewall, www/, ...
```

- A part is a byte range of the original, read straight from it: nothing is
  copied, extracted or written.
- Part names are the offset in the original (hex, zero-padded so they sort),
  binwalk's name for what was found and, where it differs, the usual extension
  of the format, so other tools recognise it: `0x00001000.gzip.gz`,
  `0x00002000.jpeg.jpg`.
- The parts always cover the whole file: bytes binwalk does not identify are
  shown as `unknown.bin`, or as `padding.bin` when they are all `0x00` or all
  `0xFF` (erased flash).
- A file that cannot be read gets an `.unpacked` directory with
  `_unpack_error.txt` saying why.
- Every file in the view carries extended attributes saying where its data
  comes from: `user.peeptree.source` (original path); for parts
  `user.peeptree.offset`, `user.peeptree.length`,
  `user.peeptree.description` and, inside decompressed data,
  `user.peeptree.cut_from`; for decompressed data, UBI volumes and device
  tree source `user.peeptree.derived_from` and `user.peeptree.description`; for
  files from an image or archive `user.peeptree.in_image` and
  `user.peeptree.path_in_image`. Read them
  with `xattr -l` (macOS) or `getfattr -d` (Linux).
- In the manifest, `offset` is the offset in the data the part was cut from:
  the original file, or the decompressed stream its directory unpacks.
- The manifest lists every part with the original's path, the decimal
  `offset` and binwalk's description in `detail` (kernel version, compression,
  CPU, creation time, ...).
- Every scanned file is read in full and held in memory while it is scanned, so
  files larger than `--unpack-max-mib` (default 256) are not scanned. Select
  the files to scan with `-t`/`-e`: binwalk also finds things inside ordinary
  files, such as thumbnails inside JPEGs.
- Compressed parts are decompressed in memory and shown next to the part as
  `NAME.out`, with the extension of their content when it is recognised
  (`0x00001000.gzip.gz.out.tar`): gzip, zlib, xz, LZMA, bzip2, and the payload
  of U-Boot images (uncompressed, gzip, bzip2 or LZMA). The decompressed data
  is scanned again, and what is found in it goes to a `NAME.out.unpacked`
  directory.
- Formats inside formats (decompressed data, UBI volumes, FIT images) are
  opened up to `--unpack-max-depth` levels deep (default 8, at most 64; a
  TP-Link firmware, its UBI volume, the FIT in it, the kernel and its
  initramfs take 5). A part deeper than that which would be opened is shown
  unopened, `(not opened: nested too deep)` in its description, and is
  reported as a limit; a FIT there is not shown as a plain device tree.
- A stream that stops with an error or reaches a limit is kept as far as it
  got; its description in the manifest says so. One that cannot be
  decompressed at all gets `NAME.out_error.txt` instead.
- Memory, with untrusted data in mind (compression bombs, lying headers):
  - No decompressed stream grows beyond `--unpack-max-mib` (default 256).
  - Everything `--unpack` keeps (decompressed streams, files of images and
    archives, UBI volumes) takes at most `--unpack-mem-mib` (default 1024)
    together, for as long as the view is mounted. Output is paid for as it
    is produced, in 64 KiB pieces, and the threads share the budget
    atomically, so it is not overdrawn.
  - The files being scanned are read into memory whole; together they take
    at most `--unpack-max-mib` at a time (more files wait).
  - xz and LZMA decoders may use at most `--unpack-max-mib`, and no less than
    128 MiB, for their dictionary; a stream needing more is refused as a limit.
  - Entries cost memory even without data, so an archive of millions of
    empty files cannot fill memory either: every entry of an image or
    archive, and every part, pays from the same budget for its node and
    name (512 bytes plus twice its path, plus 256 bytes for each directory
    above it, more than they take). When the budget runs out, the rest of the
    archive is not read, or the rest of the data is one part not looked
    into, and this is reported as a limit. The parts found in data are all
    paid for as soon as they are found, before any is decompressed. A SquashFS image pays for all
    its files and directories, by the count in its header, before it is
    opened, as the library that reads it holds them all at once.
  - The `.dts` text of device trees is paid for as it is written, like
    decompressed data (what a text does not use is given back when it is
    done), and is at most `--unpack-max-mib`; text cut short by either ends
    with a comment saying so, within the limit, and the limit is reported.
  - What is made only on the way is paid for too, while it exists: each
    result binwalk finds, before binwalk keeps it (binwalk stops when the
    budget runs out, and the rest of the data is one part not looked into,
    reported as a limit), the nodes and properties of a device tree as they
    are read, the records of a FIT's images (by the exact length of
    their texts, before they are made), and the index of a UBI image's
    blocks (160 bytes a block, measured at most 123, before it is made). A
    part made of a result
    takes over what the result was paid. (binwalk is vendored with this one
    change, see `vendor/binwalk/PEEPTREE.md`.)
  - Peak memory is thus about `--unpack-mem-mib` + `--unpack-max-mib` + the
    decoders, plus the list of files.
  - The static Linux binary allocates with mimalloc: musl's own malloc holds
    on to memory freed by the short-lived buffers of unpacking (20,000 small
    gzip parts: 452 MiB instead of 62 MiB).
- binwalk sizes a part it cannot measure up to the next part it trusts; parts
  of low confidence (such as AES or CRC tables) say so in their description.
- SquashFS images are opened with [backhand](https://github.com/wcampbell0x2a/backhand)
  and their files shown in `NAME.unpacked`: SquashFS 4 with any compression
  (gzip, xz, LZMA, LZO, LZ4, zstd), big endian and vendor variants (AVM,
  Netgear) and SquashFS 3 with LZMA, as in older routers. The variant that
  read the image is noted in the part's description.
- cpio archives (`newc`, `crc` and `odc`, such as the initramfs built into a
  Linux kernel) and tar archives (ustar, GNU and pax, such as OpenWrt
  sysupgrade images and configuration backups) are opened the same way.
  Hard links get the data of the file they link to (in cpio, a file is its
  device and inode together): the same data, not a copy, so it is paid for
  once; a link to a file not read for a limit is not read for that limit
  either. Directories an archive does not list are made
  for the files in them; paths with `..` are not shown, and neither are
  paths longer than 4096 bytes or deeper than 256 directories, nor symbolic
  links to a target longer than 4096 bytes (these count as limits), nor
  symbolic links with no target (an error: no such link can be made). The
  tar reader holds an entry's long names and pax records whole: past
  64 KiB they are paid for from `--unpack-mem-mib` before it reads them (as
  much as the largest, given back after the archive; when that is refused,
  the archive is read only up to them). Pax records it cannot
  read are skipped by it, and global pax headers are not applied: both are
  reported, as an entry may then not be shown as the archive meant. A damaged or cut-off
  archive shows what was read before the damage. The checksums of the cpio
  `crc` format are verified; a file that does not match is shown as stored
  and reported as an error.
- UBI images (NAND flash firmware, e.g. TP-Link Archer AX53 v2) are taken
  apart into their volumes, shown as `volN.NAME` in `NAME.unpacked`: the
  logical blocks of each volume are put back in order (the newest copy of a
  block wins, blocks with a bad header CRC are skipped, blocks never written
  read as 0xFF) and the result is scanned like decompressed data, so a
  SquashFS root file system in a volume is opened too. The image reaches
  as far as its blocks have UBI headers, erased (free) blocks included,
  which binwalk alone would take for the end of the image; a last block
  cut short by the end of the data (even inside its header) is reported as
  an error, and so is data that binwalk counts to the image but that is
  not a block of it (erased flash, all `0xFF`, is not). UBIFS, a file
  system on top of UBI, is not read; nor is JFFS2.
- U-Boot FIT images (a device tree holding the kernel, device trees and
  ramdisks, common in ARM firmware) show each of their images as a part
  named after its node, `kernel@1.lzma` or `fdt@board.dtb`, with its type,
  architecture, compression and load address in the description (bytes of
  these texts that are not UTF-8 are written `\xNN`, a backslash `\\`). Compressed
  images are decompressed (gzip, LZMA, bzip2), uncompressed ones scanned,
  like any other part; image data inside the tree and after it
  (`data-offset`, `data-position`) are both found. An image whose data
  cannot be found (none, or inside the tree, or past the end) is an error:
  listed with the reason in a `_not_shown.txt` note next to the images
  shown, and in the error report. Data that is one FIT and nothing else (a
  UBI kernel volume, an `.itb` file) shows the images directly, without a
  level for the FIT itself, unless such a note needs one.
- Plain device trees (found by binwalk, a `.dtb` file, or images of a FIT) get their source
  text next to them, `NAME.dts`, in the form of `dtc -I dtb -O dts`: board
  model and `compatible`, memory, flash controllers and partitions,
  peripherals. Phandle references are shown as numbers.
- Device trees and FITs are read without copying names or values, checked
  against the format's header and layout (versions 16 and 17, and later
  ones that say they are readable as 17; blocks within the tree, aligned,
  not overlapping, the memory reservation map terminated) and limited to
  100,000 nodes and 1,000,000 properties; a FIT is read once per part. The
  `.dts` text is always valid DTS: names it cannot hold (bad characters,
  duplicates) are written as `peeptree-name-N` after a comment with the
  name in the tree. Every rule, and how it is tested against the real
  `dtc`, is in [docs/device-tree.md](docs/device-tree.md).
- For all of these:
  - Files have the owner, permissions and modification time the image
    records (in the view without write and execute bits; the full mode is in
    the manifest). Their data is decompressed into memory and counts against
    `--unpack-max-mib` and `--unpack-mem-mib`.
  - Symbolic links are, by default (`--symlinks text`), shown as small
    read-only files holding the link's target, e.g. `/bin/busybox`: nothing
    in the view leads out of it, whatever program opens it. The manifest and
    the index record them as `symlink` with their `link_target`, and the
    extended attribute `user.peeptree.symlink_target` holds the target too.
  - `--symlinks raw` shows them as symbolic links instead. Peeptree never
    follows them, but the system does when a path is opened (a file
    manager, a preview, `cat`): an absolute target (`/bin/busybox`), or one
    with enough `..`, then leads out of the view to the analyst's own files,
    or to devices such as `/dev/zero`. Use it only when you need links to
    work.
  - Devices, FIFOs and sockets, and entries not shown because of a limit, an
    error or a bad path, are listed in `_not_shown.txt` in the image's
    directory.
  - Names that differ only in case get `~2` on macOS, where names are
    compared without case, and so does a path an archive holds twice.
  - Names longer than 255 bytes, which macOS and Linux cannot open, are
    shortened to their start, `~`, a hash of the whole name and the
    extension (`firmware_with_a_ver~1a2b3c4d.bin`); this applies to every
    name `--unpack` makes, including FIT image names.
  - An entry shown under another path than it has in the image (renamed for
    either reason) has `path in the image: ...` in the manifest's `detail`.
  - Files inside an image or archive are not scanned by binwalk.

## Index

The index is the manifest as an SQLite database, for questions a TSV file
answers badly. It has three tables:

- `nodes`: every entry of the view, directories included, with `id` (its
  inode in the view), `parent`, `name`, `path`, `kind` (`file`, `dir`,
  `part`, `stream`, `note`, `image_file`, `symlink`), `original_path`,
  `size`, `mode`, `uid`, `gid`, `mtime`, `mtime_ns`, the source file's
  `ctime`, `ctime_ns`, `dev`, `ino`, `nlink`, `content_type`, `offset`,
  `detail` and `link_target`. Names and paths are TEXT, or BLOB when they are
  not UTF-8.
- `errors`: the error report (`phase`, `kind`, `path`, `source`, `message`).
- `run`: the status line's fields, and the command line.

```sh
sqlite3 ~/case/manifest.tsv.sqlite \
  "SELECT path, size FROM nodes
   WHERE content_type LIKE 'image/%' AND size > 5000000
     AND mtime BETWEEN strftime('%s','2025-03-01') AND strftime('%s','2025-04-01')"
sqlite3 ~/case/manifest.tsv.sqlite \
  "SELECT path, detail FROM nodes WHERE kind = 'part' AND detail LIKE '%Linux%'"
```

### Large trees: where the list of files is kept

The list of files and their names take memory, about 1.2 KiB per file
(200,000 files: 230 MiB). `--store` says where they are kept:

| `--store` | |
|---|---|
| `auto` (default) | in memory; when the scan finds more than `--store-threshold` files (default 1,000,000), they move to SQLite and the rest of the scan goes there |
| `memory` | always in memory: the fastest |
| `sqlite` | always in SQLite |

In SQLite, memory hardly grows with the number of files (200,000 files:
53 MiB), also when they are all in one directory (it is read in parts of
4096 files), most of them share a name (they are named in parts too) or
the tree has millions of directories (at most 65,536 wait to be read; past
that a thread reads a directory where it finds it), at the cost of time
(12 s instead of 2.4 s for those 200,000) and slower first lookups in the
view. Files go to SQLite in batches of at most 4096 files or about 1 MiB
(the limit of one batch, its paths counted by their length, not by what
the allocator gives them): each scanner thread fills one and four wait
for the database, so the batches take about 1 MiB per thread and 4 MiB
more at most. This is a bound that follows from how they are made, not a
budget they are paid from. Names, the manifest and the view
are the same either way; which store was used is only recorded in the
index (`run` table, key `store`) and on stderr. The directories `--unpack`
makes always stay in memory.

The SQLite store is the index file when there is one (`--index`, or
`--manifest`); it then also has a `files` table, and the files' `id` in
`nodes` starts at 2^40. Otherwise it is a temporary file, readable by you
only: in `$TMPDIR` (on macOS a private per-user directory), else in
`/var/tmp` on Linux (on disk; `/tmp` is often in memory), never inside the
source. Its path is printed, and it is deleted when peeptree ends, also on
Ctrl-C. It holds case data: should peeptree be killed (`kill -9`, a crash),
delete `peeptree-*.sqlite` from that directory yourself.

A store that cannot be opened or written stops the scan and the run (exit
status 1): going on in memory past the threshold could exhaust it. `--store
memory` keeps everything in memory on purpose.

An error reading the SQLite store is never taken for a missing file: before
the view is mounted it stops the run (exit status 1), as the manifest could
not list every file; in the mounted view it is an I/O error (`EIO`), not
"no such file", and the cause goes to stderr.

## Completeness and errors

A directory that cannot be read, an entry without metadata, a subdirectory
the atime guard refuses, a file whose type cannot be detected, or something
`--unpack` cannot read or decompress means the view, and the manifest, are
not complete. Peeptree goes on, but says so everywhere:

- **Error report:** every such path with the reason, as TSV:
  `phase` (`scan` or `unpack`), `kind`, `path` (in the source for `scan`, in
  the view for `unpack`), `source` (the original file), `message`. It is
  written to `--error-report FILE`, or with `--manifest FILE` to
  `FILE.errors.tsv`; like the manifest it must be a new file outside the
  source. Without either, errors go to stderr only. However many there
  are (damaged media can give millions), all are kept: past the first
  4096 they wait in a temporary file that has no name (deleted as soon as
  it is made, in the same directory as a temporary SQLite store), not in
  memory. Should that file fail (a full disk), the rest are only counted,
  and the last line says how many are missing.
- **`kind`:** `error`, or `limit` for what `--unpack-max-mib`,
  `--unpack-mem-mib` and `--unpack-max-depth` left out. Limits are your choice and are listed, but do
  not make a run incomplete, unless `--strict-limits` is given: then they
  count like errors (status `INCOMPLETE`, exit status 3, or 2 with
  `--strict`).
- **A crash while unpacking** (a bug in one of the parsers, most likely on
  damaged or hostile data) is caught: nothing found in that file is shown,
  the file gets `_unpack_error.txt`, the report says so, and the run goes on
  and ends incomplete.
- **Status line:** the first line of the manifest and of the report,
  `#peeptree-manifest` (`#peeptree-errors`) with tab-separated
  `version=`, `status=complete` or `status=INCOMPLETE`, `scan_errors=`,
  `unpack_errors=`, `unpack_limits=`, `limits=allowed` or
  `limits=incomplete` (`--strict-limits`) and `symlinks=` (or `unpack=off`),
  `source=` and `error_report=`. TSV readers that skip `#` comments read the table as
  before.
- **`--strict`:** an incomplete run does not mount and exits with status 2;
  the manifest and the report are still written.
- **Exit status:** `0` complete, `1` a fatal error (nothing written or
  mounted), `2` incomplete with `--strict`, `3` incomplete without it (after
  unmounting, or right away for a dry run).
- **Output files** (manifest, error report, index) are new files outside the
  source, readable by you only. Each is written as `NAME.partial` and gets
  its name only when the run is done and it is on disk (`fsync`), the
  manifest last, by a rename the system refuses if the name exists
  (`renameat2` with `RENAME_NOREPLACE` on Linux, `renamex_np` with
  `RENAME_EXCL` on macOS), or a hard link where the file system cannot do
  that: an existing file is never replaced. Where it can do neither, the
  output is kept as `NAME.partial` for you to rename and the run fails. A file under the name
  you gave is thus never half written, whatever ends the run; the index
  passes SQLite's `quick_check` first. A failed or interrupted run deletes
  its partial files; after `kill -9`, a crash or a power cut, `*.partial`
  files may be left behind: they are incomplete, delete them.

```sh
peeptree --strict --manifest ~/case/manifest.tsv /mnt/ro ~/case/flat
# writes ~/case/manifest.tsv and ~/case/manifest.tsv.errors.tsv
```

## Evidence protection

- **atime:** the mount flags are checked before every directory is read. If the source is neither `ro` nor `noatime`, the tool refuses to continue (override with `--allow-atime`). On Linux, files are also opened with `O_NOATIME` where possible, including when reading signatures.
- **Mount:** `ro,noexec,nosuid,nodev,noatime` on Linux, `ro` on macOS (the FSKit backend refused further options). More options can be added with `-o`. Writes return `EROFS`. The permissions shown contain only read bits, so nothing can be executed from the view. The original mode is in the manifest.
- **Consistency:** on open, `dev/ino/size/mtime/ctime` are checked against the snapshot taken during the scan. On a mismatch the open fails with `ESTALE`. `--unpack` checks the snapshot before and after reading a file, and the number of bytes read; a file that changed is not unpacked and is reported as an error.

Preparing the source on Linux:

```sh
sudo mount --bind /evidence /mnt/ro
sudo mount -o remount,bind,ro,noatime /mnt/ro
peeptree --manifest ~/case/manifest.tsv /mnt/ro ~/case/flat
```

On macOS, attach the image read-only, for example `hdiutil attach -readonly -nobrowse image.dmg`.

## Supported platforms

| | Minimum | Notes |
|---|---|---|
| macOS | **macOS 27** (Golden Gate), Apple Silicon | Required by the FSKit backend of fuser 0.20; binaries are built with `minos 27.0` and do not start on older macOS. macOS 27 no longer runs on Intel Macs, so there is no x86_64 macOS build. |
| macFUSE | **5.5** | With its file system extension enabled (System Settings → General → Login Items & Extensions). The FSKit backend is used, so no kernel extension is needed. Older macFUSE versions fail to mount. |
| Linux | kernel with FUSE, `fusermount3` (libfuse 3, package `fuse3`) | Release binaries are static (musl), for x86_64 and arm64. |
| Rust (to build) | 1.90 | Plus a C and a C++ compiler for the bundled compression libraries (zig provides both when cross-building). |

macFUSE is loaded at run time and is not needed to build.

## Build

```sh
cargo test
cargo build --release
```

Without a system C++ compiler, build and test with zig instead, e.g.
`cargo-zigbuild test --target x86_64-unknown-linux-musl`.

### Cross-building for macOS on Linux

Needs `rustup target add aarch64-apple-darwin`, [Zig](https://ziglang.org) and `cargo install cargo-zigbuild` (0.25 or newer: 0.23 ignores `MACOSX_DEPLOYMENT_TARGET=27.0` and links for macOS 15).

```sh
cross/build-macos.sh                       # aarch64-apple-darwin
```

Nothing from macFUSE is linked at build time. `fuser` 0.20 loads its MFMount framework at run time.

### Nix / NixOS

`flake.nix` cross-builds every release target on a Linux host with a pinned
toolchain: Rust from [rust-overlay](https://github.com/oxalica/rust-overlay),
zig from nixpkgs and cargo-zigbuild 0.25. The macOS builds fail if the binary's
minimum macOS is not 27.0.

This repository uses SHA-256 object format, which Nix cannot read as a git
repository (libgit2 does not support it, Nix 2.36 included). Refer to the flake
as a plain directory with `path:$PWD` instead of `.`:

```sh
nix develop "path:$PWD"                              # shell for cargo test (with dtc), cross/build-macos.sh, cross/release.sh
nix build "path:$PWD#peeptree-aarch64-darwin"        # result/bin/peeptree (macOS arm64)
nix build "path:$PWD#peeptree-x86_64-linux-musl"     # static Linux x86_64 (also the default package)
nix build "path:$PWD#peeptree-aarch64-linux-musl"    # static Linux arm64
nix build "path:$PWD#release"                        # release tarballs + SHA256SUMS in result/
```

With `path:` Nix copies the whole directory to the store, ignoring
`.gitignore`, so run `cargo clean` first if `target/` is large.

### Podman

`docker/` holds a build environment on Debian trixie (slim) with a pinned
toolchain: Rust 1.100.1, zig 0.17.1 (checksum-verified) and cargo-zigbuild
0.25.0. All you need is podman, on an x86_64 or arm64 host, Linux or a Mac with
`podman machine`. The build always runs in a Linux container; the macOS binary
is cross-built there with zig as the linker, so no macOS SDK or Xcode is
needed. The image is built on first use; later runs reuse it.

| Script | Builds for |
|---|---|
| `docker/build-mac.sh` | macOS 27+ on Apple Silicon (arm64) |
| `docker/build-linux.sh` | Linux x86_64 and arm64, static (musl) |

```sh
docker/build-mac.sh                                # aarch64-apple-darwin, checks minimum macOS 27.0
docker/build-linux.sh                              # static x86_64 and arm64 Linux
docker/build-linux.sh x86_64-unknown-linux-musl    # one target only
```

The repository is mounted into the container and the build runs as your user
(`--userns=keep-id`). Everything it writes, including results, crate and zig
caches, stays in `target/podman/`, e.g.
`target/podman/aarch64-apple-darwin/release/peeptree`.

### Release

```sh
cross/release.sh     # dist/: tarballs for Linux x86_64 and macOS arm64 + SHA256SUMS
```

Releases are numbered like systemd's: each release is one higher than the last (1, 2, 3, …). Cargo requires semver, so `Cargo.toml` holds `N.0.0`. The tag and the tarball name use just `N` (`v3`, `peeptree-3-aarch64-apple-darwin.tar.gz`).

## License

MIT, see [LICENSE](LICENSE).

`vendor/binwalk` is binwalk 3.1.0 (MIT, Copyright (c) 2024 devttys0) with its
command line tool removed so that it builds for every target; see
[vendor/binwalk/PEEPTREE.md](vendor/binwalk/PEEPTREE.md).
