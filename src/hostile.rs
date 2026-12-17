//! Damaged and hostile input: every parser --unpack uses is fed thousands of
//! mutated samples and must neither panic nor keep more than the memory
//! budget allows. Deterministic (a fixed seed per parser), so a failure can
//! be reproduced; not a replacement for real fuzzing (cargo fuzz), but run
//! with every `cargo test`.

use super::*;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// xorshift64*: small, fast, and the same everywhere.
struct Rng(u64);

impl Rng {
    fn new(name: &str) -> Self {
        // FNV-1a of the name, never zero
        let seed = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
        });
        Rng(seed | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Values that break length and offset arithmetic.
const NASTY: &[u64] = &[
    0,
    1,
    0x7F,
    0xFF,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFF0,
    0xFFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFF0,
    u64::MAX,
];

/// One to three random changes of `sample`.
fn mutate(rng: &mut Rng, sample: &[u8]) -> Vec<u8> {
    let mut d = sample.to_vec();
    for _ in 0..1 + rng.below(3) {
        if d.is_empty() {
            break;
        }
        let at = rng.below(d.len());
        match rng.below(6) {
            // random bytes
            0 => {
                for _ in 0..1 + rng.below(8) {
                    let i = rng.below(d.len());
                    d[i] = rng.next() as u8;
                }
            }
            // cut short
            1 => d.truncate(at),
            // a 4- or 8-byte field, aligned, set to a nasty value, either
            // byte order
            2 | 3 => {
                let v = NASTY[rng.below(NASTY.len())];
                let wide = rng.below(2) == 0;
                let bytes: Vec<u8> = match (wide, rng.below(2) == 0) {
                    (true, true) => v.to_be_bytes().to_vec(),
                    (true, false) => v.to_le_bytes().to_vec(),
                    (false, true) => (v as u32).to_be_bytes().to_vec(),
                    (false, false) => (v as u32).to_le_bytes().to_vec(),
                };
                let at = at & !3;
                let end = (at + bytes.len()).min(d.len());
                d[at..end].copy_from_slice(&bytes[..end - at]);
            }
            // an ASCII number field (cpio, tar) made huge
            4 => {
                let digits: &[u8] = if rng.below(2) == 0 {
                    b"FFFFFFFF"
                } else {
                    b"77777777777"
                };
                let end = (at + digits.len()).min(d.len());
                d[at..end].copy_from_slice(&digits[..end - at]);
            }
            // a piece repeated
            _ => {
                let len = rng.below(256).min(d.len() - at);
                let piece = d[at..at + len].to_vec();
                let to = rng.below(d.len());
                d.splice(to..to, piece);
            }
        }
    }
    d
}

/// Run `f` on `n` mutations of `sample`; a panic fails the test and names
/// the mutation, which the fixed seed makes reproducible.
fn survives(name: &str, sample: &[u8], n: usize, f: impl Fn(&[u8])) {
    let mut rng = Rng::new(name);
    f(sample);
    for i in 0..n {
        let input = mutate(&mut rng, sample);
        if catch_unwind(AssertUnwindSafe(|| f(&input))).is_err() {
            panic!("{name}: mutation {i} ({} bytes) panicked", input.len());
        }
    }
}

fn free(_: u64) -> Result<(), String> {
    Ok(())
}

#[test]
fn cpio() {
    survives("cpio", &cpio::tests::initramfs(), 3000, |d| {
        let _ = cpio::read(d, free);
    });
}

#[test]
fn tar() {
    survives("tar", &tarball::tests::sample(), 3000, |d| {
        let _ = tarball::read(d, free, &free, &|_| {});
    });
}

#[test]
fn fit() {
    let sample = fit::tests::sample(b"KERNELDATA", b"RAMDISK");
    survives("fit", &sample, 5000, |d| {
        if let Ok(f) = fit::images(d, &mut free, &mut |_| {}) {
            for i in f.images {
                assert!(i.offset.checked_add(i.len).unwrap() <= d.len() as u64);
            }
        }
        let _ = fit::to_dts(d, &mut free, &mut |_| {}, free, |_| {}, 1 << 30);
    });
}

#[test]
fn ubi() {
    use ubi::tests::{block, layout, DATA, PEB};
    let mut img = block(
        0x7FFF_EFFF,
        0,
        1,
        true,
        &layout(&[(0, "kernel"), (1, "rootfs")]),
    );
    img.extend(block(0, 0, 2, false, b"KERNEL"));
    img.extend(block(1, 1, 3, true, &vec![b'B'; PEB - DATA]));
    img.extend(block(1, 0, 4, true, &vec![b'A'; PEB - DATA]));
    survives("ubi", &img, 2000, |d| {
        let _ = ubi::extent(d);
        let _ = ubi::read(
            d,
            |n| {
                // what a volume may take is asked first; refuse the absurd
                if n > 64 << 20 {
                    Err("too big".into())
                } else {
                    Ok(())
                }
            },
            |_| {},
        );
    });
}

#[test]
fn squashfs() {
    survives("squashfs", &squashfs::tests::sample_image(), 300, |d| {
        let _ = squashfs::read(d, |n| {
            if n > 64 << 20 {
                Err("too big".into())
            } else {
                Ok(())
            }
        });
    });
}

#[test]
fn decoders() {
    use std::io::Write;
    let text = b"hello, router\n".repeat(200);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&text).unwrap();
    let gz = gz.finish().unwrap();
    let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 6);
    xz.write_all(&text).unwrap();
    let xz = xz.finish().unwrap();
    let opts = liblzma::stream::LzmaOptions::new_preset(6).unwrap();
    let s = liblzma::stream::Stream::new_lzma_encoder(&opts).unwrap();
    let mut lz = liblzma::write::XzEncoder::new_stream(Vec::new(), s);
    lz.write_all(&text).unwrap();
    let lz = lz.finish().unwrap();
    let mut uimg = vec![0u8; 64];
    uimg[12..16].copy_from_slice(&(lz.len() as u32).to_be_bytes());
    uimg[31] = 3;
    uimg.extend_from_slice(&lz);
    for (name, m, sample) in [
        ("gzip", decode::Method::Gzip, &gz),
        ("xz", decode::Method::Xz, &xz),
        ("lzma", decode::Method::Lzma, &lz),
        ("uimage", decode::Method::Uimage, &uimg),
    ] {
        survives(name, sample, 1500, |d| {
            if let Ok(out) = decode::decode(m, d, 1 << 20, &free) {
                assert!(out.data.len() <= 1 << 20);
            }
        });
    }
}

/// Bytes `parts` keep in memory that the budget pays for.
fn kept(parts: &[PartTree]) -> u64 {
    let mut n = 0;
    for p in parts {
        if let Some(Ok(d)) = &p.decoded {
            n += d.decoded.data.len() as u64 + kept(&d.inner);
        }
        if let Some(Ok(img)) = &p.image {
            for e in &img.entries {
                if let image::EntryKind::File(d) = &e.kind {
                    n += d.len() as u64;
                }
            }
        }
        if let Some(Ok(u)) = &p.ubi {
            for (v, inner) in &u.volumes {
                n += v.data.len() as u64 + kept(inner);
            }
        }
        if let Some(sub) = &p.sub {
            n += kept(sub);
        }
    }
    n
}

/// A firmware of everything: a uImage with an lzma kernel, a gzipped cpio,
/// a SquashFS, a FIT and a tar, scanned whole with a small budget.
#[test]
fn firmware_within_budget() {
    use std::io::Write;
    let mut fw = vec![0u8; 256];
    let kernel = b"\x7fELF kernel ".repeat(4000);
    let opts = liblzma::stream::LzmaOptions::new_preset(6).unwrap();
    let s = liblzma::stream::Stream::new_lzma_encoder(&opts).unwrap();
    let mut lz = liblzma::write::XzEncoder::new_stream(Vec::new(), s);
    lz.write_all(&kernel).unwrap();
    let lz = lz.finish().unwrap();
    let mut uimg = vec![0u8; 64];
    uimg[..4].copy_from_slice(&[0x27, 0x05, 0x19, 0x56]);
    uimg[12..16].copy_from_slice(&(lz.len() as u32).to_be_bytes());
    uimg[31] = 3;
    uimg.extend_from_slice(&lz);
    fw.extend(&uimg);
    fw.resize(fw.len().next_multiple_of(4096), 0xFF);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&cpio::tests::initramfs()).unwrap();
    fw.extend(gz.finish().unwrap());
    fw.resize(fw.len().next_multiple_of(4096), 0xFF);
    fw.extend(squashfs::tests::sample_image());
    fw.resize(fw.len().next_multiple_of(4096), 0xFF);
    fw.extend(fit::tests::sample(b"KERNELDATA", b"RAMDISK"));
    fw.resize(fw.len().next_multiple_of(4096), 0xFF);
    fw.extend(tarball::tests::sample());

    let bw = binwalk::Binwalk::new();
    let parts = analyze(&bw, &fw, 0, &Budget::new(1 << 20, 1 << 30));
    let full = kept(&parts);
    assert!(full > 40_000, "{full}");
    // half of what it takes: the limit must bite, and hold
    let total = full / 2;
    let budget = Budget::new(1 << 20, total);
    let k = kept(&analyze(&bw, &fw, 0, &budget));
    assert!(k <= total && k > 0, "kept {k} of {total}");
    let mut rng = Rng::new("firmware");
    for i in 0..100 {
        let input = mutate(&mut rng, &fw);
        let budget = Budget::new(1 << 20, total);
        let parts = catch_unwind(AssertUnwindSafe(|| analyze(&bw, &input, 0, &budget)))
            .unwrap_or_else(|_| panic!("firmware: mutation {i} panicked"));
        let k = kept(&parts);
        let left = budget.left.load(Relaxed);
        assert!(k <= total, "mutation {i}: kept {k} of a budget of {total}");
        assert!(
            k + left <= total,
            "mutation {i}: kept {k}, {left} left of {total}"
        );
    }
}

#[test]
fn budget_is_never_overdrawn_by_threads() {
    let budget = Budget::new(1000, 10_000);
    let granted = AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..1000 {
                    if budget.take(7).is_ok() {
                        granted.fetch_add(7, Relaxed);
                    }
                }
            });
        }
    });
    let g = granted.load(Relaxed);
    assert!(g <= 10_000 && g > 10_000 - 7, "{g}");
    assert_eq!(g + budget.left.load(Relaxed), 10_000);
}

#[test]
fn gate_holds_inputs_within_its_cap() {
    let budget = Budget::new(100, 0);
    let now = AtomicU64::new(0);
    let peak = AtomicU64::new(0);
    std::thread::scope(|s| {
        for size in [60u64, 60, 30, 30, 100, 10] {
            let (budget, now, peak) = (&budget, &now, &peak);
            s.spawn(move || {
                let _held = budget.inputs.enter(size);
                let n = now.fetch_add(size, Relaxed) + size;
                peak.fetch_max(n, Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(5));
                now.fetch_sub(size, Relaxed);
            });
        }
    });
    assert!(peak.load(Relaxed) <= 100, "{}", peak.load(Relaxed));
}

#[test]
fn a_panicking_parser_is_an_error_of_its_file() {
    let path = std::env::temp_dir().join(format!("peeptree-hostile-{}", std::process::id()));
    std::fs::write(&path, b"firmware").unwrap();
    let found = Found {
        meta: crate::stat::Stat::from_metadata(&std::fs::symlink_metadata(&path).unwrap()),
        path: path.clone(),
        rel: "firmware".into(),
        content: None,
    };
    let budget = Budget::new(1 << 20, 1 << 20);
    let r = scan_file(&found, &budget, |data| {
        assert_eq!(data, b"firmware");
        panic!("parser bug")
    });
    let e = r.err().unwrap().to_string();
    assert!(e.contains("crashed (parser bug)"), "{e}");
    // the file is let go: the next one gets in
    assert!(scan_file(&found, &budget, |_| Vec::new())
        .unwrap()
        .is_empty());
    // a file that changed since the scan is refused
    std::fs::write(&path, b"firmware, changed").unwrap();
    let e = scan_file(&found, &budget, |_| Vec::new())
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("changed"), "{e}");
    std::fs::remove_file(&path).unwrap();
}

/// A tree with an empty `.unpacked` directory to attach an image to.
fn image_dir() -> (Tree, usize) {
    let mut tree = Tree::new(false);
    let dir = tree.add(ROOT, "x.unpacked".into(), new_dir(ROOT, None));
    (tree, dir)
}

#[test]
fn a_very_deep_path_is_a_limit_not_a_crash() {
    // 50,000 levels: this used to overflow the stack (and take memory
    // quadratic in the depth) while the view made the directories.
    let name = "a/".repeat(50_000) + "f";
    let mut archive = cpio::tests::newc(&name, 0o100644, 1, 1, b"x");
    archive.extend(cpio::tests::newc("ok", 0o100644, 2, 1, b"y"));
    archive.extend(cpio::tests::newc("TRAILER!!!", 0, 0, 1, b""));
    let img = cpio::read(&archive, free).unwrap();
    assert!(
        matches!(&img.entries[0].kind, image::EntryKind::OverLimit(why)
        if why.contains("more than 256 components"))
    );
    assert!(img.entries[0].path.len() <= image::MAX_PATH_LEN);
    let (mut tree, dir) = image_dir();
    let mut stats = Stats::default();
    attach_image(&mut tree, dir, ROOT, img, &mut stats);
    assert!(tree.child(dir, b"ok").is_some());
    assert_eq!(stats.problems.len(), 1);
    assert!(stats.problems.in_memory()[0].limit);
}

#[test]
fn directories_are_made_without_recursion() {
    // deeper than the limit allows, to show depth costs no stack
    let (mut tree, dir) = image_dir();
    let mut dirs = HashMap::new();
    let path = "d/".repeat(200_000);
    let d = ensure_dir(&mut tree, &mut dirs, ROOT, dir, path.as_bytes());
    assert_eq!(tree.path(d).len(), "x.unpacked/".len() + path.len() - 1);
    // the second time, the same node, and nothing new
    let n = tree.nodes.len();
    assert_eq!(
        ensure_dir(&mut tree, &mut dirs, ROOT, dir, path.as_bytes()),
        d
    );
    assert_eq!(tree.nodes.len(), n);
}

#[test]
fn a_directory_renamed_for_a_file_is_found_again() {
    let (mut tree, dir) = image_dir();
    let mut dirs = HashMap::new();
    let file = Kind::Note {
        container: ROOT,
        text: String::new(),
    };
    tree.add(dir, "etc".into(), file);
    let a = ensure_dir(&mut tree, &mut dirs, ROOT, dir, b"etc/init.d");
    let b = ensure_dir(&mut tree, &mut dirs, ROOT, dir, b"etc/init.d");
    assert_eq!(a, b);
    assert_ne!(tree.nodes[tree.nodes[a].parent].name, "etc");
}

#[test]
fn empty_entries_are_paid_for() {
    // entries without data used to cost the budget nothing
    let mut archive = Vec::new();
    for i in 0..10_000u32 {
        archive.extend(cpio::tests::newc(
            &format!("d/{i:05}"),
            0o100644,
            i + 2,
            1,
            b"",
        ));
    }
    archive.extend(cpio::tests::newc("TRAILER!!!", 0, 0, 1, b""));
    let budget = Budget::new(1 << 20, 1 << 20);
    let img = cpio::read(&archive, |n| budget.take(n)).unwrap();
    let per_entry = image::ENTRY_COST + image::DIR_COST + 2 * 7;
    assert_eq!(img.entries.len() as u64, (1 << 20) / per_entry);
    let why = img.stopped.as_deref().unwrap();
    assert!(
        why.contains("--unpack-mem-mib") && why.contains("reading stopped"),
        "{why}"
    );
    let (mut tree, dir) = image_dir();
    let mut stats = Stats::default();
    attach_image(&mut tree, dir, ROOT, img, &mut stats);
    assert_eq!(stats.problems.len(), 1);
    assert!(stats.problems.in_memory()[0].limit);
    let d = tree.child(dir, b"d").unwrap();
    let Kind::Dir { children, .. } = &tree.nodes[d].kind else {
        panic!()
    };
    assert_eq!(children.len() as u64, (1 << 20) / per_entry);
    assert!(tree.child(dir, NOT_SHOWN.as_bytes()).is_some());
}

#[test]
fn parts_are_paid_for() {
    // the gzip test data many times over: every copy is a part
    let gz: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0xe7, 0x02, 0x00, 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00, 0x00, 0x00,
    ];
    let mut data = Vec::new();
    for _ in 0..50 {
        data.extend_from_slice(gz);
        data.extend_from_slice(&[0; 6]);
    }
    let bw = binwalk::Binwalk::new();
    let all = analyze(&bw, &data, 0, &Budget::new(1 << 20, 1 << 30));
    assert!(all.len() >= 50, "{}", all.len());
    // room for ten parts and their small outputs
    let budget = Budget::new(1 << 20, 10 * image::ENTRY_COST + 100);
    let some = analyze(&bw, &data, 0, &budget);
    assert!(some.len() < all.len());
    let last = some.last().unwrap();
    assert!(last.limit.as_deref().unwrap().contains("are not shown"));
    assert_eq!(last.part.offset + last.part.len, data.len() as u64);
}

#[test]
fn parts_are_paid_for_before_any_is_looked_into() {
    // ten gzip parts and the gaps between them
    let gz: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0xe7, 0x02, 0x00, 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00, 0x00, 0x00,
    ];
    let mut data = Vec::new();
    for _ in 0..10 {
        data.extend_from_slice(gz);
        data.extend_from_slice(&[0; 6]);
    }
    let bw = binwalk::Binwalk::new();
    // what binwalk's results take for a while, and what the parts take
    let mut scratch = 0;
    let found = parts(
        &bw,
        &data,
        &mut |c| {
            scratch += c;
            Ok(())
        },
        &mut |_| {},
    )
    .parts;
    let n = found.len() as u64;
    let kept: u64 = found
        .iter()
        .map(|p| image::ENTRY_COST + p.description.len() as u64)
        .sum();
    // room for that and nothing else (the parts take the place of the
    // results): all parts are shown (what is found in them is not), none
    // is cut off by the decompression of those before it
    let budget = Budget::new(1 << 20, scratch.max(kept));
    let got = analyze(&bw, &data, 0, &budget);
    assert_eq!(got.len() as u64, n);
    assert!(got.iter().all(|p| p.limit.is_none()));
    assert!(got
        .iter()
        .any(|p| matches!(&p.decoded, Some(Err(f)) if f.limit)));
}

#[test]
fn names_longer_than_name_max_are_shortened() {
    // a file in a directory, both with names of 300 bytes, and one that
    // keeps its name
    let dir_name = "d".repeat(300);
    let file_name = "f".repeat(300) + ".txt";
    let path = format!("{dir_name}/{file_name}");
    let mut archive = cpio::tests::newc(&path, 0o100644, 1, 1, b"x");
    archive.extend(cpio::tests::newc("etc/passwd", 0o100644, 2, 1, b"y"));
    archive.extend(cpio::tests::newc("TRAILER!!!", 0, 0, 1, b""));
    let img = cpio::read(&archive, free).unwrap();
    // the archive (a part of a file) and its directory, as attach makes them
    let mut tree = Tree::new(false);
    let slice = tree.add(
        ROOT,
        "x.cpio".into(),
        Kind::Note {
            container: ROOT,
            text: String::new(),
        },
    );
    let dir = tree.add(ROOT, "x.cpio.unpacked".into(), new_dir(slice, None));
    let mut stats = Stats::default();
    attach_image(&mut tree, dir, slice, img, &mut stats);
    let d = tree
        .children_of(dir)
        .find(|&c| tree.nodes[c].name.len() > 200)
        .unwrap();
    assert!(tree.nodes[d].name.len() <= crate::naming::NAME_MAX);
    let f = tree.children_of(d).next().unwrap();
    let name = tree.nodes[f].name.as_bytes();
    assert!(name.len() <= crate::naming::NAME_MAX);
    assert!(name.ends_with(b".txt"), "{name:?}");
    // the manifest says where it is in the image; an entry with its own
    // path says nothing
    let rows: Vec<_> = crate::manifest::tree_rows(&tree).collect();
    let detail = |id: usize| &rows.iter().find(|r| r.id == id as u64 + 1).unwrap().detail;
    assert_eq!(detail(f), &format!("path in the image: {path}"));
    let etc = tree.child(dir, b"etc").unwrap();
    assert_eq!(detail(tree.child(etc, b"passwd").unwrap()), "");
}

#[test]
fn binwalk_stops_when_its_results_cannot_be_paid_for() {
    let gz: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0xe7, 0x02, 0x00, 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00, 0x00, 0x00,
    ];
    let mut data = Vec::new();
    for _ in 0..1000 {
        data.extend_from_slice(gz);
        data.extend_from_slice(&[0; 6]);
    }
    let bw = binwalk::Binwalk::new();
    // room for about ten results
    let mut left = 10 * (RESULT_COST + 100);
    let found = parts(
        &bw,
        &data,
        &mut |n| {
            left = left.checked_sub(n).ok_or("used up")?;
            Ok(())
        },
        &mut |_| {},
    );
    let (at, why) = found.stopped.unwrap();
    assert_eq!(why, "used up");
    let results = found.parts.iter().filter(|p| p.name == "gzip").count();
    assert!((1..=10).contains(&results), "{results}");
    // nothing past where binwalk stopped
    assert!(found.parts.iter().all(|p| p.offset + p.len <= at));
    // in the view: the rest is one part, reported as a limit, and the
    // scratch budget is given back
    let budget = Budget::new(1 << 20, 20_000);
    let tree = analyze(&bw, &data, 0, &budget);
    let last = tree.last().unwrap();
    // (where binwalk stopped, or before, where paying for parts ran out)
    assert!(last.limit.as_deref().unwrap().contains("are not shown"));
    assert_eq!(tree.iter().filter(|p| p.limit.is_some()).count(), 1);
    assert_eq!(last.part.offset + last.part.len, data.len() as u64);
    // (the rest part itself is not paid for)
    let kept: u64 = tree[..tree.len() - 1]
        .iter()
        .map(|p| image::ENTRY_COST + p.part.description.len() as u64)
        .sum();
    let left = budget.left.load(Relaxed);
    assert!(left + kept <= 20_000, "{left} + {kept}");
}

/// Every device tree found in firmware `PEEPTREE_FW`, as `N.dtb` and our
/// `N.dts`, written to directory `PEEPTREE_DUMP` (both must be set), to be
/// checked against the real dtc:
/// `PEEPTREE_FW=fw.bin PEEPTREE_DUMP=out cargo test dump_device_trees -- --ignored`
#[test]
#[ignore]
fn dump_device_trees() {
    let (Some(fw), Some(dir)) = (
        std::env::var_os("PEEPTREE_FW"),
        std::env::var_os("PEEPTREE_DUMP"),
    ) else {
        panic!("set PEEPTREE_FW and PEEPTREE_DUMP");
    };
    fn walk(data: &[u8], parts: &[PartTree], out: &mut Vec<(Vec<u8>, String)>) {
        for pt in parts {
            let input = bytes_of(data, &pt.part);
            if let Some(Ok(dts)) = &pt.dts {
                out.push((input.to_vec(), dts.text.clone()));
            }
            if let Some(Ok(d)) = &pt.decoded {
                walk(&d.decoded.data, &d.inner, out);
            }
            if let Some(Ok(u)) = &pt.ubi {
                for (v, inner) in &u.volumes {
                    walk(&v.data, inner, out);
                }
            }
            if let Some(sub) = &pt.sub {
                walk(input, sub, out);
            }
        }
    }
    let data = std::fs::read(fw).unwrap();
    let bw = binwalk::Binwalk::new();
    let parts = analyze(&bw, &data, 0, &Budget::new(256 << 20, 4 << 30));
    let mut found = Vec::new();
    walk(&data, &parts, &mut found);
    let dir = std::path::PathBuf::from(dir);
    for (i, (dtb, dts)) in found.iter().enumerate() {
        std::fs::write(dir.join(format!("{i}.dtb")), dtb).unwrap();
        std::fs::write(dir.join(format!("{i}.dts")), dts).unwrap();
    }
    eprintln!("{} device trees", found.len());
}

#[test]
fn many_device_trees_do_not_use_up_the_budget() {
    // 100 small device trees and 20 refused for their size, in one file:
    // what reading them took comes back, so the last is read as well
    let mut st = Vec::new();
    st.extend(1u32.to_be_bytes());
    st.extend([0u8; 4]);
    for _ in 0..fit::tests::MAX_NODES_FOR_TESTS {
        st.extend(1u32.to_be_bytes());
        st.extend(b"n\0\0\0");
        st.extend(2u32.to_be_bytes());
    }
    st.extend(2u32.to_be_bytes());
    let wide = fit::tests::blob_for_tests(st, b"p\0");
    let small = fit::tests::sample(b"K", b"R");
    let mut data = Vec::new();
    for i in 0..120 {
        data.resize(data.len().next_multiple_of(4096) + 4096, 0xFF);
        data.extend(if i % 6 == 0 { &wide } else { &small });
    }
    data.resize(data.len().next_multiple_of(4096) + 4096, 0xFF);
    let bw = binwalk::Binwalk::new();
    // far less than 20 refused trees took while they were read
    let budget = Budget::new(64 << 20, 16 << 20);
    let before = budget.left.load(Relaxed);
    let parts = analyze(&bw, &data, 0, &budget);
    let used = before - budget.left.load(Relaxed);
    let limits: Vec<_> = parts.iter().filter_map(|p| p.limit.as_deref()).collect();
    assert!(limits.iter().all(|l| l.contains("more than")), "{limits:?}");
    assert_eq!(limits.len(), 20);
    // what stays is the parts and what is in them, not the parsed trees
    assert!(used < 4 << 20, "{used}");
}

#[test]
fn a_fit_not_read_for_a_limit_is_reported() {
    // A file that is one FIT (images inside it) and nothing else: whatever
    // the budget, it is shown, or the limit that stopped it is; never
    // silently nothing.
    let fit = fit::tests::fit_of_texts(20, b"text");
    let bw = binwalk::Binwalk::new();
    let full = analyze(&bw, &fit, 0, &Budget::new(1 << 20, 1 << 30));
    assert!(!full.is_empty());
    let mut limited = 0;
    for total in (0..8_000).step_by(16) {
        let parts = analyze(&bw, &fit, 0, &Budget::new(1 << 20, total));
        assert!(!parts.is_empty(), "budget {total}: nothing shown");
        if parts.iter().any(|p| p.limit.is_some()) {
            limited += 1;
        }
    }
    assert!(limited > 0);
}

#[test]
fn fit_images_not_found_are_errors_in_a_note() {
    // A file that is a FIT whose image "bad" has no data: the FIT gets a
    // level of its own, with image "good" and a note saying why "bad" is
    // not shown; the error is reported (the run is not complete).
    let fit = fit::tests::fit_with_bad_image(&[]);
    let bw = binwalk::Binwalk::new();
    let parts = analyze(&bw, &fit, 0, &Budget::new(1 << 20, 1 << 30));
    // (and the bytes after the tree, which no image covers)
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].part.name, "dtb");
    assert_eq!(parts[0].not_shown.len(), 1);
    let (mut tree, dir) = image_dir();
    let mut stats = Stats::default();
    attach(&mut tree, dir, ROOT, parts, &mut stats);
    assert_eq!(stats.problems.len(), 1);
    let p = &stats.problems.in_memory()[0];
    assert!(!p.limit);
    assert!(
        p.message.contains("image \"bad\": no data"),
        "{}",
        p.message
    );
    let fit_dir = tree.child(dir, b"0x00000000.dtb.unpacked").unwrap();
    assert!(tree.child(fit_dir, b"good.bin").is_some());
    assert!(tree.child(fit_dir, NOT_SHOWN.as_bytes()).is_some());
    // a FIT with all images found is still shown without that level
    let good = fit::tests::fit_with_bad_image(&[
        ("data-offset", &0u32.to_be_bytes()),
        ("data-size", &64u32.to_be_bytes()),
    ]);
    let parts = analyze(&bw, &good, 0, &Budget::new(1 << 20, 1 << 30));
    assert_eq!(parts.len(), 2);
    assert!(parts
        .iter()
        .all(|p| p.part.label.is_some() && p.not_shown.is_empty()));
}

#[test]
fn a_file_that_is_one_device_tree_gets_its_source() {
    let dtb = fit::tests::blob_for_tests(
        [&1u32.to_be_bytes()[..], &[0; 4], &2u32.to_be_bytes()].concat(),
        b"",
    );
    let bw = binwalk::Binwalk::new();
    let parts = analyze(&bw, &dtb, 0, &Budget::new(1 << 20, 1 << 30));
    assert_eq!(parts.len(), 1);
    let dts = parts[0].dts.as_ref().unwrap().as_ref().unwrap();
    assert!(dts.text.contains("/ {"), "{}", dts.text);
}

/// `data` gzipped `n` times.
fn gzipped(mut data: Vec<u8>, n: usize) -> Vec<u8> {
    use std::io::Write;
    for _ in 0..n {
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(&data).unwrap();
        data = z.finish().unwrap();
    }
    data
}

#[test]
fn formats_nested_too_deep_are_a_limit() {
    // 10 gzip streams, one in the other: levels 0 to 7 are decompressed,
    // the stream at level 8 is shown but not opened, and that is a limit
    let data = gzipped(b"innermost ".repeat(100), 10);
    let bw = binwalk::Binwalk::new();
    let mut parts = analyze(&bw, &data, 0, &Budget::new(1 << 20, 1 << 30));
    let mut level = 0;
    loop {
        assert_eq!(parts.len(), 1, "level {level}");
        let pt = parts.pop().unwrap();
        assert_eq!(pt.part.name, "gzip");
        match pt.decoded {
            Some(Ok(d)) => {
                assert!(pt.limit.is_none());
                parts = d.inner;
                level += 1;
            }
            None => {
                assert_eq!(level, MAX_DEPTH);
                let why = pt.limit.unwrap();
                assert!(why.contains("nested more than 8 levels"), "{why}");
                assert!(pt
                    .part
                    .description
                    .ends_with("(not opened: nested too deep)"));
                // in the view: one limit in the error report
                let (mut tree, dir) = image_dir();
                let mut stats = Stats::default();
                let deep = PartTree {
                    decoded: None,
                    limit: Some(why),
                    ..pt
                };
                attach(&mut tree, dir, ROOT, vec![deep], &mut stats);
                assert_eq!(stats.problems.len(), 1);
                assert!(stats.problems.in_memory()[0].limit);
                break;
            }
            Some(Err(_)) => panic!("level {level}: not decompressed"),
        }
    }
}

#[test]
fn ubi_fit_and_fit_data_too_deep_are_a_limit() {
    let budget = Budget::new(1 << 20, 1 << 30);
    let bw = binwalk::Binwalk::new();
    let part = |name: &str, data: &[u8]| Part {
        offset: 0,
        len: data.len() as u64,
        name: name.into(),
        description: String::new(),
        label: None,
        fit: None,
    };
    let fit = fit::tests::fit_with_bad_image(&[]);
    let ubi = {
        use ubi::tests::{block, layout};
        let mut img = block(0x7FFF_EFFF, 0, 1, true, &layout(&[(0, "kernel")]));
        img.extend(block(0, 0, 2, false, b"KERNEL"));
        img
    };
    let gz = gzipped(b"data".to_vec(), 1);
    for depth in [MAX_DEPTH - 1, MAX_DEPTH, MAX_DEPTH + 1] {
        let deep = depth >= MAX_DEPTH;
        // a FIT: its images, or a limit, and never a .dts as if it were a
        // plain device tree
        let pt = part_tree(&bw, &fit, part("dtb", &fit), depth, &budget);
        assert_eq!(pt.sub.is_some(), !deep, "{depth}");
        assert!(pt.dts.is_none(), "{depth}");
        assert_eq!(pt.limit.is_some(), deep, "{depth}");
        if deep {
            let why = pt.limit.unwrap();
            assert!(why.contains("its 2 images not shown"), "{why}");
        }
        let pt = part_tree(&bw, &ubi, part("ubi", &ubi), depth, &budget);
        assert_eq!(
            (pt.ubi.is_some(), pt.limit.is_some()),
            (!deep, deep),
            "{depth}"
        );
        let pt = part_tree(&bw, &gz, part("fit_data", &gz), depth, &budget);
        assert_eq!(
            (pt.sub.is_some(), pt.limit.is_some()),
            (!deep, deep),
            "{depth}"
        );
        let pt = part_tree(&bw, &gz, part("gzip", &gz), depth, &budget);
        assert_eq!(
            (pt.decoded.is_some(), pt.limit.is_some()),
            (!deep, deep),
            "{depth}"
        );
    }
    // a plain device tree is not opened, only written out: not a limit
    let dtb = fit::tests::blob_for_tests(
        [&1u32.to_be_bytes()[..], &[0; 4], &2u32.to_be_bytes()].concat(),
        b"",
    );
    let pt = part_tree(&bw, &dtb, part("dtb", &dtb), MAX_DEPTH, &budget);
    assert!(pt.limit.is_none() && matches!(pt.dts, Some(Ok(_))));
}

#[test]
fn limits_make_the_run_incomplete_with_strict_limits() {
    let status = |strict_limits| crate::manifest::Status {
        store: String::new(),
        source: Vec::new(),
        scan_errors: 0,
        unpack_errors: Some(0),
        unpack_limits: 1,
        strict_limits,
        symlinks: "text",
        report: None,
    };
    assert!(status(false).complete());
    assert!(!status(true).complete());
}

#[test]
fn the_depth_limit_can_be_chosen() {
    // with --unpack-max-depth N, the stream at level N is the limit (at 0,
    // nothing at all is opened)
    let data = gzipped(b"innermost ".repeat(100), 10);
    let bw = binwalk::Binwalk::new();
    for max_depth in [0, 2, 9, 10] {
        let budget = Budget {
            max_depth,
            ..Budget::new(1 << 20, 1 << 30)
        };
        let mut parts = analyze(&bw, &data, 0, &budget);
        let mut level = 0;
        let limit = loop {
            let Some(pt) = parts.pop() else {
                break None;
            };
            match pt.decoded {
                Some(Ok(d)) => {
                    parts = d.inner;
                    level += 1;
                }
                _ => break pt.limit,
            }
        };
        if max_depth < 10 {
            assert_eq!(level, max_depth);
            let why = limit.unwrap();
            assert!(
                why.contains(&format!("more than {max_depth} levels")),
                "{why}"
            );
        } else {
            // all 10 opened: what is inside is plain text, nothing deeper
            assert_eq!(level, 10);
            assert!(limit.is_none());
        }
    }
}
