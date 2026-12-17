//! `--unpack`: find data embedded in files (firmware images: kernels,
//! squashfs, compressed blobs, ...) with binwalk and show every part as a
//! file of its own in a virtual `<name>.unpacked` directory. A part is only a
//! byte range of the original; nothing is copied or written. The bytes
//! between parts that binwalk does not identify are shown too, so the parts
//! always cover the whole file.

use crate::decode::{self, Failure};
use crate::tree::FsMeta;
use crate::tree::{Kind, Tree, ROOT};
use crate::walk::Found;
use crate::{cpio, fit, image, squashfs, tarball, ubi};
use rayon::prelude::*;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Condvar, Mutex};

pub struct Part {
    pub offset: u64,
    pub len: u64,
    /// binwalk's short name for the signature, e.g. "squashfs"; "unknown" or
    /// "padding" for bytes binwalk did not identify.
    pub name: String,
    pub description: String,
    /// A name of its own, e.g. the node name of an image inside a FIT;
    /// otherwise the part is named by its offset.
    pub label: Option<String>,
    /// For a device tree binwalk found: its images when it is a FIT, read
    /// once when the part was measured (None: not read yet).
    pub fit: Option<Result<fit::Fit, fit::Refused>>,
}

/// What binwalk found in some data, and where it was stopped, and why,
/// when its results ran out of memory budget.
pub struct Scanned {
    pub parts: Vec<Part>,
    pub stopped: Option<(u64, String)>,
}

/// Memory a binwalk result takes while the parts are made of it (the
/// result, its part and a gap), besides its texts.
const RESULT_COST: u64 = image::ENTRY_COST;

/// Usual file extensions for binwalk's signature names, so that other tools
/// recognise a part. Signatures whose name is a fine extension already
/// (squashfs, zip, png, ...) or that have no usual one are not listed.
const EXTENSIONS: &[(&str, &str)] = &[
    ("7zip", "7z"),
    ("android_sparse", "simg"),
    ("apfs", "img"),
    ("btrfs", "img"),
    ("bzip2", "bz2"),
    ("efigpt", "img"),
    ("ext", "img"),
    ("fat", "img"),
    ("gzip", "gz"),
    ("iso9660", "iso"),
    ("jpeg", "jpg"),
    ("luks", "img"),
    ("lzop", "lzo"),
    ("mbr", "img"),
    ("ntfs", "img"),
    ("pe", "exe"),
    ("pem_certificate", "pem"),
    ("pem_private_key", "pem"),
    ("pem_public_key", "pem"),
    ("romfs", "img"),
    ("srecord", "srec"),
    ("tarball", "tar"),
    ("zstd", "zst"),
    ("fit_data", "bin"),
    ("unknown", "bin"),
    ("padding", "bin"),
];

/// Name for a gap of bytes binwalk did not identify, and what it holds.
fn gap(offset: u64, bytes: &[u8]) -> Part {
    let n = bytes.len();
    let (name, description) = match bytes.first() {
        Some(&b) if (b == 0x00 || b == 0xFF) && bytes.iter().all(|&x| x == b) => (
            "padding",
            if b == 0xFF {
                format!("{n} bytes of 0xFF (erased flash)")
            } else {
                format!("{n} bytes of 0x00")
            },
        ),
        _ => ("unknown", format!("{n} bytes not identified by binwalk")),
    };
    Part {
        offset,
        len: n as u64,
        name: name.into(),
        description,
        label: None,
        fit: None,
    }
}

/// Something --unpack could not show in full.
pub struct Problem {
    /// Where in the view it is (or would have been).
    pub path: Vec<u8>,
    /// The source file whose data it is.
    pub source: PathBuf,
    /// A limit chosen by the user (--unpack-max-mib, --unpack-mem-mib)
    /// rather than an error.
    pub limit: bool,
    pub message: String,
}

impl crate::errlog::Record for Problem {
    fn put(&self, w: &mut dyn io::Write) -> io::Result<()> {
        use crate::errlog::put_bytes;
        put_bytes(w, &self.path)?;
        put_bytes(w, self.source.as_os_str().as_bytes())?;
        put_bytes(w, &[self.limit as u8])?;
        put_bytes(w, self.message.as_bytes())
    }

    fn get(r: &mut dyn io::Read) -> io::Result<Self> {
        use crate::errlog::{get_bytes, get_string};
        use std::os::unix::ffi::OsStringExt;
        Ok(Problem {
            path: get_bytes(r)?,
            source: PathBuf::from(std::ffi::OsString::from_vec(get_bytes(r)?)),
            limit: get_bytes(r)? == [1],
            message: get_string(r)?,
        })
    }

    fn is_limit(&self) -> bool {
        self.limit
    }

    fn lost(message: String) -> Self {
        Problem {
            path: Vec::new(),
            source: PathBuf::new(),
            limit: false,
            message,
        }
    }
}

#[derive(Default)]
pub struct Stats {
    /// Files scanned.
    pub scanned: u64,
    /// Files with embedded parts (each got an .unpacked directory).
    pub containers: u64,
    pub parts: u64,
    /// Parts of those that binwalk did not identify.
    pub gaps: u64,
    /// Compressed parts decompressed, and their size in all.
    pub decoded: u64,
    pub decoded_bytes: u64,
    /// Of those, cut short by an error or a limit.
    pub decoded_incomplete: u64,
    /// Compressed parts that could not be decompressed at all.
    pub decode_failed: u64,
    /// Images and archives (SquashFS, cpio, tar) opened, and what they hold.
    pub images: u64,
    pub fs_files: u64,
    /// Their data in memory (hard links share it, counted once).
    pub fs_bytes: u64,
    pub fs_symlinks: u64,
    /// Devices, FIFOs, sockets: listed in _not_shown.txt.
    pub fs_special: u64,
    /// Files not read because of a limit or an error.
    pub fs_omitted: u64,
    /// Entries renamed because their name was taken (case folding).
    pub fs_renamed: u64,
    /// Images and archives that could not be read.
    pub images_failed: u64,
    /// Volumes of UBI images.
    pub ubi_volumes: u64,
    /// Images inside FIT images.
    pub fit_images: u64,
    /// Device trees given their source text.
    pub dts: u64,
    /// Files left out because they are larger than the limit.
    pub too_large: u64,
    /// Everything not shown in full, for the error report.
    pub problems: crate::errlog::Log<Problem>,
}

/// Read the whole file, refusing to go on if it changed since the scan or
/// while it was read.
fn read_all(found: &Found) -> io::Result<Vec<u8>> {
    let mut file = crate::ro::open_readonly(&found.path)?;
    let then = &found.meta;
    if !then.same_file(&file.metadata()?) {
        return Err(io::Error::other("changed since the scan"));
    }
    let len = then.len();
    let mut data = Vec::with_capacity(len as usize);
    // one byte more than expected tells whether it grew
    (&mut file).take(len + 1).read_to_end(&mut data)?;
    if data.len() as u64 != len || !then.same_file(&file.metadata()?) {
        return Err(io::Error::other(format!(
            "changed while it was read ({} bytes read, {len} expected)",
            data.len()
        )));
    }
    Ok(data)
}

/// The embedded parts binwalk finds in `data`, plus the gaps between them,
/// sorted by offset. Nothing when binwalk finds nothing, or only one part
/// covering the whole file that cannot be decompressed or opened (it would
/// say nothing new). Every result is paid for with `take` before binwalk
/// keeps it, and every FIT image before it is read; when `take` says no,
/// binwalk stops there, and the rest of the data is not split up.
pub fn parts(
    binwalk: &binwalk::Binwalk,
    data: &[u8],
    take: &mut dyn FnMut(u64) -> Result<(), String>,
    give: &mut dyn FnMut(u64),
) -> Scanned {
    let mut why = None;
    let (results, stopped_at) = binwalk.scan_while(data, &mut |r| {
        let cost = RESULT_COST + (r.name.len() + r.description.len()) as u64;
        match take(cost) {
            Ok(()) => true,
            Err(e) => {
                why = Some(e);
                false
            }
        }
    });
    let stopped = stopped_at.map(|at| {
        (
            at as u64,
            why.unwrap_or_else(|| "the memory limit for --unpack is used up".into()),
        )
    });
    // what was scanned: the parts end there, and the rest is not split up
    let total = stopped.as_ref().map_or(data.len() as u64, |s| s.0);
    // binwalk itself sizes a part it cannot measure up to the next part it
    // trusts, so only the end of the data is left to clip.
    let mut parts: Vec<Part> = results
        .into_iter()
        .filter(|r| (r.offset as u64) < total)
        .map(|r| {
            let offset = r.offset as u64;
            let len = match r.size as u64 {
                0 => total - offset,
                n => n.min(total - offset),
            };
            let mut description = r.description;
            if r.confidence < binwalk::signatures::common::CONFIDENCE_MEDIUM {
                description.push_str(" (low confidence; size may be a guess)");
            }
            Part {
                offset,
                len,
                name: r.name,
                description,
                label: None,
                fit: None,
            }
        })
        .collect();
    parts.sort_by_key(|p| p.offset);
    // binwalk ends a UBI image at its first erased block and finds the rest
    // as another image: one image, as far as it has erase counter headers,
    // read once.
    let mut ubi_end = 0;
    parts.retain_mut(|p| {
        if p.name != "ubi" {
            return true;
        }
        if p.offset < ubi_end {
            return false;
        }
        if let Some(n) = ubi::extent(&data[p.offset as usize..total as usize]) {
            if n as u64 > p.len {
                p.len = n as u64;
                p.description
                    .push_str(&format!("; {n} bytes with its erased blocks"));
            }
        }
        ubi_end = p.offset + p.len;
        true
    });
    // A FIT's images may lie after its device tree, which is all binwalk
    // measures: the part covers them too. They are read once, here.
    for p in parts.iter_mut().filter(|p| p.name == "dtb") {
        let fit = fit::images(&data[p.offset as usize..total as usize], take, give);
        if let Ok(f) = &fit {
            p.len = p.len.max(f.extent().min(total - p.offset));
        }
        p.fit = Some(fit);
    }
    let whole = parts.len() == 1 && parts[0].offset == 0 && parts[0].len == total;
    let opens = |name: &str| {
        decode::Method::for_signature(name).is_some()
            || matches!(name, "squashfs" | "cpio" | "tarball" | "ubi")
    };
    // (a device tree is shown even when it is all the data: as a FIT, as
    // its source text, or with why it could not be read)
    let shown = |p: &Part| p.name == "dtb";
    if stopped.is_none()
        && (parts.is_empty() || (whole && !opens(&parts[0].name) && !shown(&parts[0])))
    {
        return Scanned {
            parts: Vec::new(),
            stopped: None,
        };
    }
    // Parts may overlap or nest; a gap is what no part covers.
    let mut gaps = Vec::new();
    let mut covered = 0;
    for p in &parts {
        if p.offset > covered {
            gaps.push(gap(covered, &data[covered as usize..p.offset as usize]));
        }
        covered = covered.max(p.offset + p.len);
    }
    if covered < total {
        gaps.push(gap(covered, &data[covered as usize..total as usize]));
    }
    parts.extend(gaps);
    parts.sort_by_key(|p| p.offset);
    Scanned { parts, stopped }
}

/// File name of a part: `0x0023AD30.squashfs`, `0x00001000.gzip.gz`. The
/// offset is zero-padded so that names sort by it; the usual extension of the
/// format is appended when the signature name is not one.
pub fn part_name(p: &Part) -> String {
    let kind: String = p
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ext = EXTENSIONS
        .iter()
        .find(|(sig, _)| *sig == p.name)
        .map_or(kind.as_str(), |(_, ext)| ext);
    match &p.label {
        // kernel@1.lzma, fdt@board.dtb
        Some(label) => format!("{}.{ext}", safe_name(label)),
        None if ext == kind => format!("0x{:08X}.{kind}", p.offset),
        None => format!("0x{:08X}.{kind}.{ext}", p.offset),
    }
}

/// A name from inside the data made safe for a file name.
fn safe_name(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| match c {
            '/' | '\0' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    match out.as_str() {
        "" | "." | ".." => format!("_{out}"),
        _ => out,
    }
}

/// The images of a FIT as parts of it, named by node: the signature name
/// says how to decompress them ("fit_data" when they are not compressed).
fn fit_parts(images: Vec<fit::FitImage>) -> Vec<Part> {
    images
        .into_iter()
        .map(|i| {
            let name = match (i.compression.as_str(), i.kind.as_str()) {
                ("lzma", _) => "lzma",
                ("gzip", _) => "gzip",
                ("bzip2", _) => "bzip2",
                ("zstd", _) => "zstd",
                ("lz4", _) => "lz4",
                ("lzo", _) => "lzop",
                (_, "flat_dt") => "dtb",
                _ => "fit_data",
            };
            Part {
                offset: i.offset,
                len: i.len,
                name: name.into(),
                description: i.description,
                label: Some(i.name),
                fit: None,
            }
        })
        .collect()
}

/// Name of the note an .unpacked directory gets when the file could not be
/// scanned.
pub const ERROR_NOTE: &str = "_unpack_error.txt";

/// Decompressed data, volumes and FIT images are scanned again; this many
/// levels at most by default (firmware -> UBI volume -> FIT -> kernel ->
/// initramfs takes 5), --unpack-max-depth. A part deeper that would be
/// opened is a limit.
pub const MAX_DEPTH: u32 = 8;
/// The most --unpack-max-depth allows: each level is a few calls deeper
/// on the stack.
pub const MAX_DEPTH_ALLOWED: u32 = 64;

/// A part, and what decompressing it gave.
pub struct PartTree {
    pub part: Part,
    /// None: not a compressed format, or too deep (then `limit` says so).
    pub decoded: Option<Result<DecodedTree, Failure>>,
    /// The contents of a file system image or archive.
    pub image: Option<Result<image::Image, Failure>>,
    /// The volumes of a UBI image, and what is found in them.
    pub ubi: Option<Result<UbiTree, String>>,
    /// Parts of this part: the images of a FIT, or what binwalk finds in an
    /// uncompressed one.
    pub sub: Option<Vec<PartTree>>,
    /// Source text of a plain device tree.
    pub dts: Option<Result<fit::Dts, fit::Refused>>,
    /// A limit that kept this part from being shown in full: it is the
    /// rest of the data, not looked into, as the memory limit ran out
    /// before its parts could be shown; or it is nested too deep to be
    /// opened.
    pub limit: Option<String>,
    /// Images of a FIT that could not be found, and why: errors, shown in
    /// a note next to the images that could.
    pub not_shown: Vec<String>,
}

pub struct UbiTree {
    pub peb_size: usize,
    pub skipped: usize,
    pub cut_short: Option<String>,
    pub omitted: Vec<String>,
    pub volumes: Vec<(ubi::Volume, Vec<PartTree>)>,
}

pub struct DecodedTree {
    pub decoded: decode::Decoded,
    /// Parts found in the decompressed data.
    pub inner: Vec<PartTree>,
}

/// Memory all decompressed data may take together.
struct Budget {
    /// Bytes that decompressed and unpacked data may still take. Data kept
    /// in the view is never given back.
    left: AtomicU64,
    per_stream: u64,
    /// Whole files held while they are scanned: at most `per_stream` bytes
    /// together, unless one file alone is larger.
    inputs: Gate,
    /// How deep formats in formats are opened (--unpack-max-depth).
    max_depth: u32,
}

impl Budget {
    fn new(per_stream: u64, total: u64) -> Self {
        Budget {
            left: AtomicU64::new(total),
            per_stream,
            inputs: Gate {
                held: Mutex::new(0),
                freed: Condvar::new(),
                cap: per_stream,
            },
            max_depth: MAX_DEPTH,
        }
    }

    /// Give back `n` bytes taken for memory that is freed again.
    fn give(&self, n: u64) {
        self.left.fetch_add(n, Relaxed);
    }

    /// Memory for what is made only on the way (binwalk's results, the
    /// records of FIT images): taken from the budget like the rest, and
    /// given back when the guard goes, as by then it is freed.
    fn scratch(&self) -> Scratch<'_> {
        Scratch {
            budget: self,
            held: std::cell::Cell::new(0),
        }
    }

    /// Reserve `n` bytes for one file, or say why not. Checking and
    /// reserving are one atomic step, so threads cannot overdraw together.
    fn take(&self, n: u64) -> Result<(), String> {
        if n > self.per_stream {
            return Err(format!(
                "larger than --unpack-max-mib ({} MiB)",
                self.per_stream >> 20
            ));
        }
        // (fetch_update is deprecated in new Rust, try_update missing in older)
        let mut left = self.left.load(Relaxed);
        loop {
            let Some(rest) = left.checked_sub(n) else {
                return Err("the memory limit for --unpack (--unpack-mem-mib) is used up".into());
            };
            match self
                .left
                .compare_exchange_weak(left, rest, Relaxed, Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(now) => left = now,
            }
        }
    }
}

/// Budget taken for a while; see [`Budget::scratch`].
struct Scratch<'a> {
    budget: &'a Budget,
    held: std::cell::Cell<u64>,
}

impl Scratch<'_> {
    fn take(&self, n: u64) -> Result<(), String> {
        self.budget.take(n)?;
        self.held.set(self.held.get() + n);
        Ok(())
    }

    /// Give back `n` bytes taken for memory freed already.
    fn give(&self, n: u64) {
        let n = n.min(self.held.get());
        self.held.set(self.held.get() - n);
        self.budget.give(n);
    }

    /// Pay `n` bytes for good, from what is held first: the parts made of
    /// binwalk's results take the memory the results took.
    fn keep(&self, n: u64) -> Result<(), String> {
        let held = self.held.get();
        if held >= n {
            self.held.set(held - n);
            Ok(())
        } else {
            self.budget.take(n - held)?;
            self.held.set(0);
            Ok(())
        }
    }
}

impl Drop for Scratch<'_> {
    fn drop(&mut self) {
        self.budget.give(self.held.get());
    }
}

/// Lets files be held in memory only while the bytes held together stay
/// within `cap` (a file alone is always let in).
struct Gate {
    held: Mutex<u64>,
    freed: Condvar,
    cap: u64,
}

struct Held<'a> {
    gate: &'a Gate,
    n: u64,
}

impl Gate {
    fn enter(&self, n: u64) -> Held<'_> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        while *held > 0 && held.saturating_add(n) > self.cap {
            held = self.freed.wait(held).unwrap_or_else(|e| e.into_inner());
        }
        *held += n;
        Held { gate: self, n }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let mut held = self.gate.held.lock().unwrap_or_else(|e| e.into_inner());
        *held -= self.n;
        self.gate.freed.notify_all();
    }
}

/// Read and scan one file. A panic in any of the parsers (a bug, most
/// likely on damaged or hostile data) is caught and reported as an error of
/// this file, so that the run still finishes with a manifest and report.
fn scan_file(
    found: &Found,
    budget: &Budget,
    scan: impl FnOnce(&[u8]) -> Vec<PartTree>,
) -> io::Result<Vec<PartTree>> {
    let _held = budget.inputs.enter(found.meta.len());
    let data = read_all(found)?;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scan(&data))).map_err(|e| {
        let what = e
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| e.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        io::Error::other(format!(
            "the scan crashed ({what}); nothing found in this file is shown. This is a bug \
                 in peeptree, please report it"
        ))
    })
}

/// The bytes of `part` in `data`; never out of range, whatever the part says.
fn bytes_of<'a>(data: &'a [u8], part: &Part) -> &'a [u8] {
    let start = usize::try_from(part.offset)
        .unwrap_or(usize::MAX)
        .min(data.len());
    let end = usize::try_from(part.offset.saturating_add(part.len))
        .unwrap_or(usize::MAX)
        .clamp(start, data.len());
    &data[start..end]
}

/// Find the parts of `data`, decompress those that are compressed and look
/// into the result the same way.
fn analyze(bw: &binwalk::Binwalk, data: &[u8], depth: u32, budget: &Budget) -> Vec<PartTree> {
    // binwalk's results and FIT records are paid for until the parts made
    // of them are (paid_parts)
    let scratch = budget.scratch();
    let Scanned { mut parts, stopped } =
        parts(bw, data, &mut |n| scratch.take(n), &mut |n| scratch.give(n));
    // Data that is one FIT and nothing else (a UBI kernel volume, a .itb
    // file): its images are the parts, without a level for the FIT itself
    // (unless images could not be found: the level holds the note saying
    // which).
    let mut out = match parts.as_mut_slice() {
        [p] if p.name == "dtb"
            && p.offset == 0
            && p.len == data.len() as u64
            && matches!(&p.fit, Some(Ok(f)) if f.skipped.is_empty()) =>
        {
            let Some(Ok(fit)) = p.fit.take() else {
                unreachable!()
            };
            paid_parts(bw, data, fit_parts(fit.images), depth + 1, budget, &scratch)
        }
        _ => paid_parts(bw, data, parts, depth, budget, &scratch),
    };
    // (unless paying for the parts already ran out, leaving a rest)
    if let Some((offset, why)) = stopped.filter(|_| out.last().is_none_or(|p| p.limit.is_none())) {
        out.push(rest_part(
            data,
            offset,
            format!("binwalk stopped at offset {offset}: {why}"),
        ));
    }
    out
}

/// What is left of `data` from `offset`, not looked into, and why.
fn rest_part(data: &[u8], offset: u64, why: String) -> PartTree {
    let len = data.len() as u64 - offset.min(data.len() as u64);
    PartTree {
        part: Part {
            offset,
            len,
            name: "unknown".into(),
            description: format!("{len} bytes not looked into: {why}"),
            label: None,
            fit: None,
        },
        decoded: None,
        image: None,
        ubi: None,
        sub: None,
        dts: None,
        not_shown: Vec::new(),
        limit: Some(format!(
            "the parts from offset {offset} on are not shown: {why}"
        )),
    }
}

/// The limit for `part`, not opened for being nested too deep (`what` says
/// more), which its description says too.
fn too_deep_limit(part: &mut Part, what: String, max: u32) -> String {
    part.description.push_str(" (not opened: nested too deep)");
    format!("not opened{what}: formats nested more than {max} levels deep (--unpack-max-depth)")
}

/// What can be made of one part of `data`.
fn part_tree(
    bw: &binwalk::Binwalk,
    data: &[u8],
    mut part: Part,
    depth: u32,
    budget: &Budget,
) -> PartTree {
    // Deeper than the limit nothing is opened, and what would have been is
    // a limit (also a FIT, which is not then shown as a plain device tree).
    let max = budget.max_depth;
    let too_deep = depth >= max;
    let mut limit = None;
    let method = decode::Method::for_signature(&part.name);
    if too_deep && (method.is_some() || matches!(part.name.as_str(), "ubi" | "fit_data")) {
        limit = Some(too_deep_limit(&mut part, String::new(), max));
    }
    let method = method.filter(|_| !too_deep);
    let input = bytes_of(data, &part);
    let decoded = method.map(|m| {
        let decoded = decode::decode(m, input, budget.per_stream, &|n| budget.take(n))?;
        let inner = analyze(bw, &decoded.data, depth + 1, budget);
        Ok(DecodedTree { decoded, inner })
    });
    let take = |n| budget.take(n);
    let image = match part.name.as_str() {
        "squashfs" => Some(squashfs::read(input, take)),
        "cpio" => Some(cpio::read(input, take).map_err(Failure::from)),
        "tarball" => {
            // what the tar reader holds only while it reads: given back
            let scratch = budget.scratch();
            Some(
                tarball::read(input, take, &|n| scratch.take(n), &|n| scratch.give(n))
                    .map_err(Failure::from),
            )
        }
        _ => None,
    };
    let ubi = (part.name == "ubi" && !too_deep).then(|| {
        ubi::read(input, take, |n| budget.give(n)).map(|u| UbiTree {
            peb_size: u.peb_size,
            skipped: u.skipped,
            cut_short: u.cut_short,
            omitted: u.omitted,
            volumes: u
                .volumes
                .into_iter()
                .map(|v| {
                    let inner = analyze(bw, &v.data, depth + 1, budget);
                    (v, inner)
                })
                .collect(),
        })
    });
    // A FIT shows its images (read when the part was measured, or now for
    // a device tree inside a FIT); an uncompressed one is scanned as is.
    let scratch = budget.scratch();
    let fit = (part.name == "dtb").then(|| {
        part.fit.take().unwrap_or_else(|| {
            fit::images(input, &mut |n| scratch.take(n), &mut |n| scratch.give(n))
        })
    });
    let mut not_shown = Vec::new();
    let sub = match (part.name.as_str(), fit) {
        ("dtb", Some(Ok(fit))) if too_deep => {
            let n = fit.images.len() + fit.skipped.len();
            limit = Some(too_deep_limit(
                &mut part,
                format!(" (a FIT; its {n} images not shown)"),
                max,
            ));
            None
        }
        ("dtb", Some(Ok(fit))) => {
            // the images that could not be found are kept, as errors
            match scratch.keep(fit.skipped_paid) {
                Ok(()) => not_shown = fit.skipped,
                Err(why) => {
                    limit = Some(format!(
                        "{} images of the FIT could not be found, and why is not kept: {why}",
                        fit.skipped.len()
                    ))
                }
            }
            Some(paid_parts(
                bw,
                input,
                fit_parts(fit.images),
                depth + 1,
                budget,
                &scratch,
            ))
        }
        ("dtb", Some(Err(r))) if r.limit => {
            limit = Some(format!("not read as a FIT: {}", r.message));
            None
        }
        ("fit_data", _) if !too_deep => Some(analyze(bw, input, depth + 1, budget)),
        _ => None,
    };
    drop(scratch);
    // A plain device tree (not a FIT) gets its source text.
    let dts = (part.name == "dtb" && sub.is_none() && limit.is_none()).then(|| {
        // the parsed tree for a while, the text for good
        let scratch = budget.scratch();
        fit::to_dts(
            input,
            &mut |n| scratch.take(n),
            &mut |n| scratch.give(n),
            |n| budget.take(n),
            |n| budget.give(n),
            budget.per_stream as usize,
        )
    });
    PartTree {
        part,
        decoded,
        image,
        ubi,
        sub,
        dts,
        limit,
        not_shown,
    }
}

/// The parts of `data` that can be shown, each paid for from the budget
/// (its node in the view and its texts take memory even when it holds no
/// data of its own), all of them as soon as the list exists, before any is
/// looked into. When the budget runs out, what is left from the first part
/// not paid for is one part that is not looked into. They are paid for from
/// `scratch` first, which holds what the list was made from.
fn paid_parts(
    bw: &binwalk::Binwalk,
    data: &[u8],
    mut parts: Vec<Part>,
    depth: u32,
    budget: &Budget,
    scratch: &Scratch,
) -> Vec<PartTree> {
    let cost = |p: &Part| {
        image::ENTRY_COST + (p.description.len() + p.label.as_ref().map_or(0, |l| l.len())) as u64
    };
    let unpaid = parts
        .iter()
        .enumerate()
        .find_map(|(i, p)| scratch.keep(cost(p)).err().map(|e| (i, e)));
    let mut rest = None;
    if let Some((i, why)) = unpaid {
        let offset = parts[i].offset;
        parts.truncate(i);
        parts.shrink_to_fit();
        rest = Some(rest_part(data, offset, why));
    }
    let mut out: Vec<PartTree> = parts
        .into_iter()
        .map(|part| part_tree(bw, data, part, depth, budget))
        .collect();
    out.extend(rest);
    out
}

fn add_dir(tree: &mut Tree, parent: usize, of: usize) -> usize {
    let mut wanted = tree.nodes[of].name.as_bytes().to_vec();
    wanted.extend_from_slice(b".unpacked");
    let dir_name = tree.free_name(parent, &wanted);
    tree.add(parent, dir_name, new_dir(of, None))
}

fn new_dir(of: usize, meta: Option<FsMeta>) -> Kind {
    Kind::Dir {
        children: Vec::new(),
        index: HashMap::new(),
        of: Some(of),
        meta,
    }
}

/// Directory node for `path` inside an image, made (with its parents) if
/// the image has no entry for it: tar and cpio archives often list only
/// files. `dirs` maps (directory node, name in the image) to the node of
/// that subdirectory, which may be shown under another name.
fn ensure_dir(
    tree: &mut Tree,
    dirs: &mut HashMap<(usize, Vec<u8>), usize>,
    image: usize,
    root: usize,
    path: &[u8],
) -> usize {
    let mut d = root;
    for name in path.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        let key = (d, name.to_vec());
        d = match dirs.get(&key) {
            Some(&sub) => sub,
            None => {
                let sub = match tree.child(d, name) {
                    Some(c) if matches!(tree.nodes[c].kind, Kind::Dir { .. }) => c,
                    _ => {
                        let shown = tree.free_name(d, name);
                        tree.add(d, shown, new_dir(image, None))
                    }
                };
                dirs.insert(key, sub);
                sub
            }
        };
    }
    d
}

fn split_path(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (&path[..0], path),
    }
}

/// The lines of an image's `_not_shown.txt`.
#[derive(Default)]
struct Note {
    text: String,
    count: usize,
}

impl Note {
    fn add(&mut self, line: &str) {
        self.text.push_str(line);
        self.text.push('\n');
        self.count += 1;
    }
}

/// Show the contents of the image or archive in node `image` under `dir`.
fn attach_image(tree: &mut Tree, dir: usize, image: usize, img: image::Image, stats: &mut Stats) {
    stats.images += 1;
    let format = img.format;
    let mut dirs = HashMap::new();
    // what is not shown, line by line, for the note: written as it goes,
    // and kept once (the error log has the rest, and may spill to disk)
    let mut note = Note::default();
    for p in img.problems {
        note.add(&p);
        problem(tree, stats, dir, None, false, p);
    }
    // data shared by hard links is in memory once
    let mut counted = std::collections::HashSet::new();
    if let Some(why) = img.stopped {
        stats.fs_omitted += 1;
        note.add(&why);
        problem(tree, stats, dir, None, true, why);
    }
    for e in img.entries {
        let shown_path = String::from_utf8_lossy(&e.path).into_owned();
        let kind = match e.kind {
            image::EntryKind::Dir => {
                // the root, or a directory made before its own entry came
                let d = ensure_dir(tree, &mut dirs, image, dir, &e.path);
                if let Kind::Dir { meta, .. } = &mut tree.nodes[d].kind {
                    *meta = Some(e.meta);
                }
                continue;
            }
            image::EntryKind::File(data) => {
                stats.fs_files += 1;
                if counted.insert(std::sync::Arc::as_ptr(&data)) {
                    stats.fs_bytes += data.len() as u64;
                }
                Kind::FsFile {
                    container: image,
                    data,
                    meta: e.meta,
                    fs_path: e.path.clone(),
                }
            }
            image::EntryKind::Symlink(target) => {
                stats.fs_symlinks += 1;
                Kind::Symlink {
                    container: image,
                    target,
                    meta: e.meta,
                    fs_path: e.path.clone(),
                }
            }
            image::EntryKind::Special(what) => {
                stats.fs_special += 1;
                note.add(&format!(
                    "{shown_path}: {what}, mode {:o}, owner {}:{} (not shown)",
                    e.meta.mode, e.meta.uid, e.meta.gid
                ));
                continue;
            }
            image::EntryKind::Omitted(why) => {
                stats.fs_omitted += 1;
                note.add(&format!("{shown_path}: {why}"));
                problem(tree, stats, dir, Some(&e.path), false, why);
                continue;
            }
            image::EntryKind::OverLimit(why) => {
                stats.fs_omitted += 1;
                note.add(&format!("{shown_path}: {why}"));
                problem(tree, stats, dir, Some(&e.path), true, why);
                continue;
            }
        };
        if e.path.is_empty() {
            // a file where the root should be: nothing to name it by
            let msg = "an entry with an empty name (not shown)".to_string();
            note.add(&msg);
            problem(tree, stats, dir, None, false, msg);
            continue;
        }
        let (parent_path, name) = split_path(&e.path);
        let parent = ensure_dir(tree, &mut dirs, image, dir, parent_path);
        // Names that differ only in case collide on macOS, and archives may
        // hold a path twice: rename, never drop.
        let shown = tree.free_name(parent, name);
        if shown.as_bytes() != name {
            stats.fs_renamed += 1;
        }
        tree.add(parent, shown, kind);
    }
    if note.count > 0 {
        let mut text = note.text;
        text.insert_str(
            0,
            &format!(
                "{} problems with this {format} (entries not shown, or shown with a warning):\n",
                note.count
            ),
        );
        text.shrink_to_fit();
        let name = tree.free_name(dir, NOT_SHOWN.as_bytes());
        tree.add(
            dir,
            name,
            Kind::Note {
                container: image,
                text,
            },
        );
    }
}

/// Show the volumes of the UBI image in node `slice` (in directory `dir`)
/// as files `volN.NAME` in a `.unpacked` directory, and what was found in
/// them next to them.
fn attach_ubi(tree: &mut Tree, dir: usize, slice: usize, u: UbiTree, stats: &mut Stats) {
    stats.images += 1;
    if let Kind::Slice { description, .. } = &mut tree.nodes[slice].kind {
        description.push_str(&format!(
            "; read as UBI: {} volumes, erase block {} KiB, {} blocks skipped",
            u.volumes.len(),
            u.peb_size >> 10,
            u.skipped
        ));
        if let Some(why) = &u.cut_short {
            description.push_str(&format!("; {why}"));
        }
    }
    let sub = add_dir(tree, dir, slice);
    if let Some(why) = u.cut_short {
        problem(tree, stats, slice, None, false, why);
    }
    for (v, inner) in u.volumes {
        stats.ubi_volumes += 1;
        let safe: String = v
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "_-.".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let wanted = if safe.is_empty() {
            format!("vol{}", v.id)
        } else {
            format!("vol{}.{safe}", v.id)
        };
        let mut description = format!(
            "UBI volume {} \"{}\", {}, {} blocks, {} bytes",
            v.id,
            v.name,
            if v.dynamic { "dynamic" } else { "static" },
            v.lebs,
            v.data.len()
        );
        if v.missing > 0 {
            description.push_str(&format!(
                "; {} blocks were never written and read as 0xFF",
                v.missing
            ));
        }
        let name = tree.free_name(sub, wanted.as_bytes());
        let blob = tree.add(
            sub,
            name,
            Kind::Blob {
                container: slice,
                data: v.data,
                description,
            },
        );
        if !inner.is_empty() {
            let inner_dir = add_dir(tree, sub, blob);
            attach(tree, inner_dir, blob, inner, stats);
        }
    }
    if !u.omitted.is_empty() {
        let mut text = String::from("UBI volumes not shown:\n");
        for o in &u.omitted {
            problem(tree, stats, sub, None, true, o.clone());
        }
        for o in u.omitted {
            text.push_str(&o);
            text.push('\n');
        }
        let name = tree.free_name(sub, NOT_SHOWN.as_bytes());
        tree.add(
            sub,
            name,
            Kind::Note {
                container: slice,
                text,
            },
        );
    }
}

/// Record a problem with node `node` (and `inner`, a path inside it).
fn problem(
    tree: &Tree,
    stats: &mut Stats,
    node: usize,
    inner: Option<&[u8]>,
    limit: bool,
    message: String,
) {
    let mut path = tree.path(node);
    if let Some(inner) = inner {
        path.push(b'/');
        path.extend_from_slice(inner);
    }
    stats.problems.push(Problem {
        path,
        source: tree
            .source(node)
            .map(|f| f.path.clone())
            .unwrap_or_default(),
        limit,
        message,
    });
}

/// Note in an image's directory listing what is not shown as a file.
pub const NOT_SHOWN: &str = "_not_shown.txt";

/// Name of the decompressed data of `slice_name`: `0x00000000.uimage.out`,
/// with the extension of its content type when it is recognised
/// (`0x00001000.gzip.gz.out.tar`).
fn out_name(slice_name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut name = slice_name.to_vec();
    name.extend_from_slice(b".out");
    match infer::get(data).and_then(|t| crate::ext::content_ext(&name, &t)) {
        Some(ext) => crate::naming::with_ext(&name, ext),
        None => name,
    }
}

/// Add `parts` of the data of node `container` to directory `dir`.
fn attach(tree: &mut Tree, dir: usize, container: usize, parts: Vec<PartTree>, stats: &mut Stats) {
    for pt in parts {
        let p = pt.part;
        if matches!(p.name.as_str(), "unknown" | "padding") {
            stats.gaps += 1;
        }
        stats.parts += 1;
        if p.label.is_some() {
            stats.fit_images += 1;
        }
        let slice_name = tree.free_name(dir, part_name(&p).as_bytes());
        let slice = tree.add(
            dir,
            slice_name.clone(),
            Kind::Slice {
                container,
                offset: p.offset,
                len: p.len,
                description: p.description,
            },
        );
        if let Some(why) = pt.limit {
            problem(tree, stats, slice, None, true, why);
        }
        let sub = pt.sub.unwrap_or_default();
        if !sub.is_empty() || !pt.not_shown.is_empty() {
            let d = add_dir(tree, dir, slice);
            attach(tree, d, slice, sub, stats);
            if !pt.not_shown.is_empty() {
                let mut text = String::from("FIT images not shown, their data not found:\n");
                for why in &pt.not_shown {
                    text.push_str(why);
                    text.push('\n');
                }
                for why in pt.not_shown {
                    problem(tree, stats, d, None, false, format!("FIT {why}"));
                }
                let name = tree.free_name(d, NOT_SHOWN.as_bytes());
                tree.add(
                    d,
                    name,
                    Kind::Note {
                        container: slice,
                        text,
                    },
                );
            }
        }
        match pt.dts {
            Some(Ok(dts)) => {
                stats.dts += 1;
                let mut description =
                    "device tree source, decompiled by peeptree (as dtc -I dtb -O dts)".to_string();
                if dts.renamed > 0 {
                    description.push_str(&format!(
                        "; {} names DTS cannot hold (invalid or duplicate) renamed \
                         peeptree-name-N, the names in the tree in comments",
                        dts.renamed
                    ));
                }
                if let Some(why) = dts.cut {
                    description.push_str(&format!("; cut short: {why}"));
                    problem(
                        tree,
                        stats,
                        slice,
                        None,
                        true,
                        format!("device tree source cut short: {why}"),
                    );
                }
                // fdt@board.dtb -> fdt@board.dts, 0x007772A0.dtb -> 0x007772A0.dts
                let base = slice_name.as_bytes();
                let mut name = base.strip_suffix(b".dtb").unwrap_or(base).to_vec();
                name.extend_from_slice(b".dts");
                let name = tree.free_name(dir, &name);
                tree.add(
                    dir,
                    name,
                    Kind::Blob {
                        container: slice,
                        data: dts.text.into_bytes(),
                        description,
                    },
                );
            }
            Some(Err(e)) => {
                problem(
                    tree,
                    stats,
                    slice,
                    None,
                    e.limit,
                    format!("device tree not decompiled: {}", e.message),
                );
                if let Kind::Slice { description, .. } = &mut tree.nodes[slice].kind {
                    description.push_str(&format!("; not decompiled: {}", e.message));
                }
            }
            None => {}
        }
        match pt.ubi {
            None => {}
            Some(Err(e)) => {
                stats.images_failed += 1;
                problem(
                    tree,
                    stats,
                    slice,
                    None,
                    false,
                    format!("could not read it as UBI: {e}"),
                );
                let mut name = slice_name.as_bytes().to_vec();
                name.extend_from_slice(b".unpack_error.txt");
                let name = tree.free_name(dir, &name);
                tree.add(
                    dir,
                    name,
                    Kind::Note {
                        container: slice,
                        text: format!("could not read it as UBI: {e}\n"),
                    },
                );
            }
            Some(Ok(u)) => attach_ubi(tree, dir, slice, u, stats),
        }
        match pt.image {
            None => {}
            Some(Err(f)) => {
                stats.images_failed += 1;
                let msg = format!("could not read it as {}: {}", p.name, f.message);
                problem(tree, stats, slice, None, f.limit, msg.clone());
                let mut name = slice_name.as_bytes().to_vec();
                name.extend_from_slice(b".unpack_error.txt");
                let name = tree.free_name(dir, &name);
                tree.add(
                    dir,
                    name,
                    Kind::Note {
                        container: slice,
                        text: format!("{msg}\n"),
                    },
                );
            }
            Some(Ok(img)) => {
                if let Kind::Slice { description, .. } = &mut tree.nodes[slice].kind {
                    description.push_str(&format!("; read as {}", img.format));
                }
                let sub = add_dir(tree, dir, slice);
                attach_image(tree, sub, slice, img, stats);
            }
        }
        match pt.decoded {
            None => {}
            Some(Err(f)) => {
                stats.decode_failed += 1;
                let msg = format!("could not decompress: {}", f.message);
                problem(tree, stats, slice, None, f.limit, msg.clone());
                let mut name = slice_name.as_bytes().to_vec();
                name.extend_from_slice(b".out_error.txt");
                let name = tree.free_name(dir, &name);
                tree.add(
                    dir,
                    name,
                    Kind::Note {
                        container: slice,
                        text: format!("{msg}\n"),
                    },
                );
            }
            Some(Ok(DecodedTree { decoded, inner })) => {
                stats.decoded += 1;
                stats.decoded_bytes += decoded.data.len() as u64;
                if decoded.problem.is_some() {
                    stats.decoded_incomplete += 1;
                }
                let mut description =
                    format!("{}: {} -> {} bytes", decoded.how, p.len, decoded.data.len());
                if let Some(p) = &decoded.problem {
                    description.push_str(&format!("; incomplete, {p}"));
                }
                let incomplete = decoded
                    .problem
                    .clone()
                    .map(|p| (format!("decompressed incompletely: {p}"), decoded.limited));
                let name = out_name(slice_name.as_bytes(), &decoded.data);
                let name = tree.free_name(dir, &name);
                let blob = tree.add(
                    dir,
                    name,
                    Kind::Blob {
                        container: slice,
                        data: decoded.data,
                        description,
                    },
                );
                if let Some((msg, limit)) = incomplete {
                    problem(tree, stats, blob, None, limit, msg);
                }
                if !inner.is_empty() {
                    let sub = add_dir(tree, dir, blob);
                    attach(tree, sub, blob, inner, stats);
                }
            }
        }
    }
}

/// A file to scan: its node in the tree if it has one (the memory store),
/// otherwise its name in the view (the SQLite store; it gets a detached node
/// only if something is found in it).
pub struct Candidate {
    pub node: Option<usize>,
    pub name: OsString,
    pub found: Found,
}

/// Scans files batch by batch and adds what is found to the tree.
pub struct Unpacker {
    binwalk: binwalk::Binwalk,
    budget: Budget,
    pool: rayon::ThreadPool,
    max_size: u64,
    pub stats: Stats,
}

impl Unpacker {
    /// Files larger than `max_size` are not scanned; decompressed data may
    /// take `mem_limit` bytes in all; formats in formats are opened
    /// `max_depth` levels deep.
    pub fn new(max_size: u64, mem_limit: u64, max_depth: u32) -> Result<Self, String> {
        Ok(Unpacker {
            binwalk: binwalk::Binwalk::new(),
            budget: Budget {
                max_depth,
                ..Budget::new(max_size, mem_limit)
            },
            // Each scan holds a whole file in memory; a few at a time is plenty.
            pool: rayon::ThreadPoolBuilder::new()
                .num_threads(rayon::current_num_threads().min(4))
                .build()
                .map_err(|e| format!("cannot start the threads for --unpack: {e}"))?,
            max_size,
            stats: Stats::default(),
        })
    }

    /// Scan `items`, given in view order (so new names are deterministic).
    /// `root_taken` says whether a name is used in the root by a file the
    /// tree does not hold (the SQLite store).
    pub fn batch(
        &mut self,
        tree: &mut Tree,
        items: Vec<Candidate>,
        root_taken: &dyn Fn(&[u8]) -> bool,
    ) {
        let stats = &mut self.stats;
        let mut todo = Vec::new();
        for c in items {
            match c.found.meta.len() {
                0 => {}
                n if n > self.max_size => {
                    stats.too_large += 1;
                    stats.problems.push(Problem {
                        path: c.name.as_bytes().to_vec(),
                        source: c.found.path.clone(),
                        limit: true,
                        message: format!(
                            "not scanned by --unpack: {n} bytes, larger than --unpack-max-mib \
                             ({} MiB)",
                            self.max_size >> 20
                        ),
                    });
                }
                _ => todo.push(c),
            }
        }
        stats.scanned += todo.len() as u64;
        let (bw, budget) = (&self.binwalk, &self.budget);
        let results: Vec<io::Result<Vec<PartTree>>> = self.pool.install(|| {
            todo.par_iter()
                .map(|c| scan_file(&c.found, budget, |data| analyze(bw, data, 0, budget)))
                .collect()
        });
        for (c, result) in todo.into_iter().zip(results) {
            let parts = match result {
                Ok(p) if p.is_empty() => continue,
                Ok(p) => Ok(p),
                Err(e) => Err(e),
            };
            let idx = match c.node {
                Some(idx) => idx,
                None => tree.add_detached(c.name, Kind::File(c.found)),
            };
            let dir = add_root_dir(tree, idx, root_taken);
            match parts {
                Ok(parts) => {
                    stats.containers += 1;
                    attach(tree, dir, idx, parts, stats);
                }
                Err(e) => {
                    // Say so in the view too, where the parts would have been.
                    let msg = format!("cannot be read for --unpack: {e}");
                    problem(tree, stats, idx, None, false, msg.clone());
                    tree.add(
                        dir,
                        ERROR_NOTE.into(),
                        Kind::Note {
                            container: idx,
                            text: format!("{msg}\n"),
                        },
                    );
                }
            }
        }
    }
}

/// The `.unpacked` directory of a file in the root.
fn add_root_dir(tree: &mut Tree, of: usize, root_taken: &dyn Fn(&[u8]) -> bool) -> usize {
    let mut wanted = tree.nodes[of].name.as_bytes().to_vec();
    wanted.extend_from_slice(b".unpacked");
    let dir_name = tree.free_name_with(ROOT, &wanted, root_taken);
    tree.add(ROOT, dir_name, new_dir(of, None))
}

#[cfg(test)]
#[path = "hostile.rs"]
mod hostile;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_names_sort_by_offset() {
        let p = |offset, name: &str| Part {
            offset,
            len: 1,
            name: name.into(),
            description: String::new(),
            label: None,
            fit: None,
        };
        assert_eq!(part_name(&p(0x23AD30, "squashfs")), "0x0023AD30.squashfs");
        assert_eq!(part_name(&p(0x1000, "gzip")), "0x00001000.gzip.gz");
        assert_eq!(part_name(&p(0x20, "unknown")), "0x00000020.unknown.bin");
        assert_eq!(part_name(&p(0, "u/boot img")), "0x00000000.u_boot_img");
        assert!(part_name(&p(0x100, "a")) < part_name(&p(0x1000, "a")));
    }

    #[test]
    fn gaps_are_classified() {
        assert_eq!(gap(5, &[0xFF; 3]).name, "padding");
        assert_eq!(
            gap(5, &[0xFF; 3]).description,
            "3 bytes of 0xFF (erased flash)"
        );
        assert_eq!(gap(5, &[0, 0, 1]).name, "unknown");
        assert_eq!(gap(5, &[0xFF, 0]).name, "unknown");
    }

    #[test]
    fn finds_embedded_gzip() {
        // 4 KiB of zeros, then a gzip member holding "hello\n"
        let gz: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0xe7, 0x02, 0x00, 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00, 0x00, 0x00,
        ];
        let mut data = vec![0u8; 4096];
        data.extend_from_slice(gz);
        let bw = binwalk::Binwalk::new();
        let found = parts(&bw, &data, &mut |_| Ok(()), &mut |_| {}).parts;
        assert!(
            found.iter().any(|p| p.offset == 4096 && p.name == "gzip"),
            "{:?}",
            found
                .iter()
                .map(|p| (p.offset, &p.name))
                .collect::<Vec<_>>()
        );
        // the zeros before it are a gap
        assert_eq!(found[0].offset, 0);
        assert_eq!(found[0].len, 4096);
        assert_eq!(found[0].name, "padding");
        assert_eq!(found[0].description, "4096 bytes of 0x00");
        // the same gzip alone is the whole file, still shown: it can be
        // decompressed
        assert_eq!(parts(&bw, gz, &mut |_| Ok(()), &mut |_| {}).parts.len(), 1);
    }

    #[test]
    fn a_ubi_image_with_erased_blocks_inside_is_one_image() {
        use crate::ubi::tests::{block, erased, DATA, PEB};
        let usable = PEB - DATA;
        let mut data = Vec::new();
        for (lnum, fill) in [(0, b'A'), (1, b'B')] {
            data.extend(block(0, lnum, lnum as u64 + 1, true, &vec![fill; usable]));
        }
        // free blocks, erased: binwalk ends the image here
        data.extend(erased());
        data.extend(erased());
        for (lnum, fill) in [(2, b'C'), (3, b'D')] {
            data.extend(block(0, lnum, lnum as u64 + 1, true, &vec![fill; usable]));
        }
        let image = data.len() as u64;
        data.extend((0..65536u32).map(|i| (i * 7 % 251) as u8));
        let bw = binwalk::Binwalk::new();
        let found = parts(&bw, &data, &mut |_| Ok(()), &mut |_| {}).parts;
        let ubi: Vec<_> = found.iter().filter(|p| p.name == "ubi").collect();
        assert_eq!(
            ubi.iter().map(|p| (p.offset, p.len)).collect::<Vec<_>>(),
            [(0, image)]
        );
        // read whole: no block of the volume taken for never written
        let v = &ubi::read(&data[..image as usize], |_| Ok(()), |_| {})
            .unwrap()
            .volumes[0];
        assert_eq!((v.lebs, v.missing), (4, 0));
        assert_eq!(v.data[3 * usable], b'D');
    }
}

#[cfg(test)]
mod fs_tests {
    use super::*;
    use backhand::{FilesystemWriter, NodeHeader};
    use std::io::Cursor;
    use std::os::unix::ffi::OsStrExt;

    fn image() -> Vec<u8> {
        let h = NodeHeader::new(0o644, 0, 0, 1_700_000_000);
        let mut w = FilesystemWriter::default();
        w.push_file(Cursor::new(b"upper".to_vec()), "README", h)
            .unwrap();
        w.push_file(Cursor::new(b"lower".to_vec()), "readme", h)
            .unwrap();
        w.push_char_device(0x501, "console", NodeHeader::new(0o600, 0, 0, 0))
            .unwrap();
        let mut out = Cursor::new(Vec::new());
        w.write(&mut out).unwrap();
        out.into_inner()
    }

    #[test]
    fn case_collisions_are_renamed_and_devices_listed() {
        let img = image();
        let fs = squashfs::read(&img, |_| Ok(())).unwrap();
        let mut tree = Tree::new(true);
        let dir = tree.add(ROOT, "fs".into(), new_dir(ROOT, None));
        let mut stats = Stats::default();
        attach_image(&mut tree, dir, ROOT, fs, &mut stats);
        let Kind::Dir { children, .. } = &tree.nodes[dir].kind else {
            panic!()
        };
        let names: Vec<&[u8]> = children
            .iter()
            .map(|&c| tree.nodes[c].name.as_bytes())
            .collect();
        assert!(names.contains(&&b"README"[..]) || names.contains(&&b"readme"[..]));
        assert!(names.iter().any(|n| n.ends_with(b"~2")), "{names:?}");
        assert!(names.contains(&&b"_not_shown.txt"[..]));
        assert_eq!(
            (stats.fs_files, stats.fs_special, stats.fs_renamed),
            (2, 1, 1)
        );
        let note = tree.child(dir, b"_not_shown.txt").unwrap();
        let Kind::Note { text, .. } = &tree.nodes[note].kind else {
            panic!()
        };
        assert!(text.contains("console: character device 0x501"), "{text}");
    }
}
