//! `--unpack`: find data embedded in files (firmware images: kernels,
//! squashfs, compressed blobs, ...) with binwalk and show every part as a
//! file of its own in a virtual `<name>.unpacked` directory. A part is only a
//! byte range of the original; nothing is copied or written. The bytes
//! between parts that binwalk does not identify are shown too, so the parts
//! always cover the whole file.

use crate::decode;
use crate::tree::{Kind, Tree, ROOT};
use crate::walk::Found;
use rayon::prelude::*;
use std::collections::HashMap;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub struct Part {
    pub offset: u64,
    pub len: u64,
    /// binwalk's short name for the signature, e.g. "squashfs"; "unknown" or
    /// "padding" for bytes binwalk did not identify.
    pub name: String,
    pub description: String,
}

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
    /// Files left out because they are larger than the limit.
    pub too_large: u64,
}

/// Read the whole file, refusing to go on if it changed since the scan.
fn read_all(found: &Found) -> io::Result<Vec<u8>> {
    let file = crate::ro::open_readonly(&found.path)?;
    let now = file.metadata()?;
    let then = &found.meta;
    if (now.dev(), now.ino(), now.len()) != (then.dev(), then.ino(), then.len())
        || (now.mtime(), now.mtime_nsec()) != (then.mtime(), then.mtime_nsec())
    {
        return Err(io::Error::other("changed since the scan"));
    }
    let mut data = Vec::with_capacity(then.len() as usize);
    file.take(then.len()).read_to_end(&mut data)?;
    Ok(data)
}

/// The embedded parts binwalk finds in `data`, plus the gaps between them,
/// sorted by offset. Nothing when binwalk finds nothing, or only one part
/// covering the whole file that cannot be decompressed (it would say nothing
/// new).
pub fn parts(binwalk: &binwalk::Binwalk, data: &[u8]) -> Vec<Part> {
    let total = data.len() as u64;
    // binwalk itself sizes a part it cannot measure up to the next part it
    // trusts, so only the end of the data is left to clip.
    let mut parts: Vec<Part> = binwalk
        .scan(data)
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
            }
        })
        .collect();
    parts.sort_by_key(|p| p.offset);
    let whole = parts.len() == 1 && parts[0].offset == 0 && parts[0].len == total;
    if parts.is_empty() || (whole && decode::Method::for_signature(&parts[0].name).is_none()) {
        return Vec::new();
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
        gaps.push(gap(covered, &data[covered as usize..]));
    }
    parts.extend(gaps);
    parts.sort_by_key(|p| p.offset);
    parts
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
    match EXTENSIONS.iter().find(|(sig, _)| *sig == p.name) {
        Some((_, ext)) => format!("0x{:08X}.{kind}.{ext}", p.offset),
        None => format!("0x{:08X}.{kind}", p.offset),
    }
}

/// Name of the note an .unpacked directory gets when the file could not be
/// scanned.
pub const ERROR_NOTE: &str = "_unpack_error.txt";

/// Decompressed data is scanned again; this many levels at most.
const MAX_DEPTH: u32 = 4;

/// A part, and what decompressing it gave.
pub struct PartTree {
    pub part: Part,
    /// None: not a compressed format (or too deep).
    pub decoded: Option<Result<DecodedTree, String>>,
}

pub struct DecodedTree {
    pub decoded: decode::Decoded,
    /// Parts found in the decompressed data.
    pub inner: Vec<PartTree>,
}

/// Memory all decompressed data may take together.
struct Budget {
    left: AtomicU64,
    per_stream: u64,
}

impl Budget {
    fn allowance(&self) -> u64 {
        self.left.load(Relaxed).min(self.per_stream)
    }

    fn spend(&self, n: u64) {
        // (fetch_update is deprecated in new Rust, try_update missing in 1.85)
        let mut left = self.left.load(Relaxed);
        while let Err(now) =
            self.left
                .compare_exchange_weak(left, left.saturating_sub(n), Relaxed, Relaxed)
        {
            left = now;
        }
    }
}

/// Find the parts of `data`, decompress those that are compressed and look
/// into the result the same way.
fn analyze(bw: &binwalk::Binwalk, data: &[u8], depth: u32, budget: &Budget) -> Vec<PartTree> {
    parts(bw, data)
        .into_iter()
        .map(|part| {
            let method = decode::Method::for_signature(&part.name).filter(|_| depth < MAX_DEPTH);
            let decoded = method.map(|m| {
                let input = &data[part.offset as usize..(part.offset + part.len) as usize];
                let allowed = budget.allowance();
                if allowed == 0 {
                    return Err("not decompressed: the memory limit for --unpack \
                                (--unpack-mem-mib) is used up"
                        .to_string());
                }
                let decoded = decode::decode(m, input, allowed)?;
                budget.spend(decoded.data.len() as u64);
                let inner = analyze(bw, &decoded.data, depth + 1, budget);
                Ok(DecodedTree { decoded, inner })
            });
            PartTree { part, decoded }
        })
        .collect()
}

fn add_dir(tree: &mut Tree, parent: usize, of: usize) -> usize {
    let mut wanted = tree.nodes[of].name.as_bytes().to_vec();
    wanted.extend_from_slice(b".unpacked");
    let dir_name = tree.free_name(parent, &wanted);
    tree.add(
        parent,
        dir_name,
        Kind::Dir {
            children: Vec::new(),
            index: HashMap::new(),
            of: Some(of),
        },
    )
}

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
        match pt.decoded {
            None => {}
            Some(Err(e)) => {
                stats.decode_failed += 1;
                let mut name = slice_name.as_bytes().to_vec();
                name.extend_from_slice(b".out_error.txt");
                let name = tree.free_name(dir, &name);
                tree.add(
                    dir,
                    name,
                    Kind::Note {
                        container: slice,
                        text: format!("could not decompress: {e}\n"),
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
                if let Some(problem) = &decoded.problem {
                    description.push_str(&format!("; incomplete, {problem}"));
                }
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
                if !inner.is_empty() {
                    let sub = add_dir(tree, dir, blob);
                    attach(tree, sub, blob, inner, stats);
                }
            }
        }
    }
}

/// Scan every file in the root that is not larger than `max_size` and add
/// what is found to the tree; decompressed data may take `mem_limit` bytes
/// in all. Errors are returned as messages.
pub fn unpack(tree: &mut Tree, max_size: u64, mem_limit: u64) -> (Stats, Vec<String>) {
    let mut stats = Stats::default();
    let candidates: Vec<usize> = match &tree.nodes[ROOT].kind {
        Kind::Dir { children, .. } => children.clone(),
        _ => unreachable!(),
    };
    let mut todo = Vec::new();
    for idx in candidates {
        if let Kind::File(f) = &tree.nodes[idx].kind {
            match f.meta.len() {
                0 => {}
                n if n > max_size => stats.too_large += 1,
                _ => todo.push(idx),
            }
        }
    }
    stats.scanned = todo.len() as u64;

    let binwalk = binwalk::Binwalk::new();
    let budget = Budget {
        left: AtomicU64::new(mem_limit),
        per_stream: max_size,
    };
    // Each scan holds a whole file in memory; a few at a time is plenty.
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(rayon::current_num_threads().min(4))
        .build()
        .expect("thread pool");
    let tree_ref = &*tree;
    let mut found: HashMap<usize, io::Result<Vec<PartTree>>> = pool.install(|| {
        todo.par_iter()
            .map(|&idx| {
                let Kind::File(f) = &tree_ref.nodes[idx].kind else {
                    unreachable!()
                };
                (
                    idx,
                    read_all(f).map(|data| analyze(&binwalk, &data, 0, &budget)),
                )
            })
            .collect()
    });

    let mut errors = Vec::new();
    // In tree order, so the names of the new directories are deterministic.
    for idx in todo {
        let parts = match found.remove(&idx).expect("scanned") {
            Ok(p) if p.is_empty() => continue,
            Ok(p) => p,
            Err(e) => {
                // Say so in the view too, where the parts would have been.
                let path = tree.source(idx).map(|f| f.path.display().to_string());
                let msg = format!(
                    "{}: cannot read for --unpack: {e}",
                    path.unwrap_or_default()
                );
                let dir = add_dir(tree, ROOT, idx);
                tree.add(
                    dir,
                    ERROR_NOTE.into(),
                    Kind::Note {
                        container: idx,
                        text: format!("{msg}\n"),
                    },
                );
                errors.push(msg);
                continue;
            }
        };
        let dir = add_dir(tree, ROOT, idx);
        stats.containers += 1;
        attach(tree, dir, idx, parts, &mut stats);
    }
    (stats, errors)
}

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
        let found = parts(&bw, &data);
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
        assert_eq!(parts(&bw, gz).len(), 1);
    }
}
