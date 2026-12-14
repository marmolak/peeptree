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
        let _ = tarball::read(d, free);
    });
}

#[test]
fn fit() {
    let sample = fit::tests::sample(b"KERNELDATA", b"RAMDISK");
    survives("fit", &sample, 5000, |d| {
        if let Ok(images) = fit::images(d) {
            for i in images {
                assert!(i.offset.checked_add(i.len).unwrap() <= d.len() as u64);
            }
        }
        let _ = fit::extent(d);
        let _ = fit::to_dts(d);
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
        let _ = ubi::read(d, |n| {
            // what a volume may take is asked first; refuse the absurd
            if n > 64 << 20 {
                Err("too big".into())
            } else {
                Ok(())
            }
        });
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
