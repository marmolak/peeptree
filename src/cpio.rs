//! Reading cpio archives found by --unpack, such as the initramfs built into
//! a Linux kernel: the "newc" and "crc" formats (ASCII hex headers, as used
//! by the kernel) and the portable "odc" format (ASCII octal).

use crate::image::{special_kind, symlink, Builder, EntryKind, Image, Meta};
use std::collections::HashMap;
use std::sync::Arc;

const TRAILER: &[u8] = b"TRAILER!!!";

struct Header {
    /// The file's identity is the device and inode together.
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime: u32,
    size: usize,
    namesize: usize,
    /// "crc" format: the sum of the file's bytes.
    check: Option<u32>,
    /// Header length, and the alignment of name and data (4 for newc).
    len: usize,
    align: usize,
}

fn field(bytes: &[u8], radix: u32) -> Result<u64, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| "header is not ASCII".to_string())?;
    u64::from_str_radix(s, radix).map_err(|_| format!("bad header field {s:?}"))
}

fn header(d: &[u8]) -> Result<Header, String> {
    match d.get(..6) {
        Some(magic @ (b"070701" | b"070702")) => {
            let h = d.get(..110).ok_or("truncated header")?;
            let f = |i: usize| field(&h[6 + 8 * i..14 + 8 * i], 16);
            Ok(Header {
                dev: (f(7)? << 32) | f(8)?,
                ino: f(0)?,
                mode: f(1)? as u32,
                uid: f(2)? as u32,
                gid: f(3)? as u32,
                nlink: f(4)? as u32,
                mtime: f(5)? as u32,
                size: f(6)? as usize,
                namesize: f(11)? as usize,
                check: (magic == b"070702")
                    .then(|| f(12))
                    .transpose()?
                    .map(|c| c as u32),
                len: 110,
                align: 4,
            })
        }
        Some(b"070707") => {
            let h = d.get(..76).ok_or("truncated header")?;
            let f = |a: usize, b: usize| field(&h[a..b], 8);
            Ok(Header {
                dev: f(6, 12)?,
                ino: f(12, 18)?,
                mode: f(18, 24)? as u32,
                uid: f(24, 30)? as u32,
                gid: f(30, 36)? as u32,
                nlink: f(36, 42)? as u32,
                mtime: f(48, 59)? as u32,
                namesize: f(59, 65)? as usize,
                size: f(65, 76)? as usize,
                check: None,
                len: 76,
                align: 1,
            })
        }
        _ => Err("not a cpio header (only newc, crc and odc are supported)".into()),
    }
}

fn align(n: usize, a: usize) -> usize {
    n.div_ceil(a) * a
}

/// Read the archive in `data`. `take(n)` is asked before each file of `n`
/// bytes is kept and says whether it may be (memory limits).
pub fn read(data: &[u8], take: impl FnMut(u64) -> Result<(), String>) -> Result<Image, String> {
    let format = match data.get(..6) {
        Some(b"070701") => "newc",
        Some(b"070702") => "crc",
        Some(b"070707") => "odc",
        _ => return Err("not a cpio archive (only newc, crc and odc are supported)".into()),
    };
    let mut b = Builder::new(take);
    // newc stores a hard-linked file's data only with its last link
    // (device, inode) -> entries
    let mut links: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    // (device, inode) -> why its data was not read (a limit)
    let mut refused: HashMap<(u64, u64), String> = HashMap::new();
    let mut pos = 0;
    while !b.stopped() {
        let rest = &data[pos..];
        if rest.is_empty() {
            break;
        }
        let parsed = header(rest).and_then(|h| {
            let name_end = h.len + h.namesize;
            let raw_name = rest
                .get(h.len..name_end)
                .ok_or("name runs past the end of the data")?;
            let data_start = align(name_end, h.align);
            let body = rest
                .get(data_start..data_start + h.size)
                .ok_or("file data runs past the end of the data")?;
            Ok((h, raw_name, data_start, body))
        });
        let (h, raw_name, data_start, body) = match parsed {
            Ok(p) => p,
            // Keep what was read before a damaged or cut-off entry.
            Err(e) if !b.entries.is_empty() => {
                b.problems.push(format!(
                    "archive damaged at byte {pos}: {e}; the rest is not read"
                ));
                break;
            }
            Err(e) => return Err(format!("at byte {pos}: {e}")),
        };
        let raw_name = raw_name.strip_suffix(b"\0").unwrap_or(raw_name);
        pos += align(data_start + h.size, h.align);
        if raw_name == TRAILER {
            break;
        }
        let meta = Meta {
            mode: (h.mode & 0o7777) as u16,
            uid: h.uid,
            gid: h.gid,
            mtime: h.mtime,
        };
        let mut link = None;
        let kind = match h.mode & 0o170000 {
            0o040000 => EntryKind::Dir,
            0o120000 => symlink(body),
            0o100000 => {
                if h.nlink > 1 && h.ino != 0 {
                    link = Some((h.dev, h.ino));
                }
                if let Some(stored) = h.check {
                    let sum = body.iter().fold(0u32, |s, &b| s.wrapping_add(b as u32));
                    if sum != stored {
                        b.problems.push(format!(
                            "{}: the data does not match the archive's checksum (stored \
                             {stored:#010x}, computed {sum:#010x}); shown as stored",
                            String::from_utf8_lossy(raw_name)
                        ));
                    }
                }
                match b.take(body.len() as u64) {
                    Ok(()) => EntryKind::File(Arc::new(body.to_vec())),
                    Err(why) => {
                        if let Some(key) = link {
                            refused.insert(key, why.clone());
                        }
                        EntryKind::OverLimit(why)
                    }
                }
            }
            t => match special_kind(h.mode) {
                Some(what) => EntryKind::Special(what),
                None => EntryKind::Omitted(format!("unknown file type {t:o}")),
            },
        };
        let idx = b.entries.len();
        if b.push(raw_name, meta, kind) {
            if let Some(key) = link {
                links.entry(key).or_default().push(idx);
            }
        }
    }
    // Give every link of a hard-linked file the data its last link carries:
    // the same data, not a copy, so it is paid for once. When that data was
    // not read for a limit, neither are the links.
    for (key, idx) in links.into_iter().filter(|(_, v)| v.len() > 1) {
        let data = idx.iter().rev().find_map(|&i| match &b.entries[i].kind {
            EntryKind::File(d) if !d.is_empty() => Some(EntryKind::File(Arc::clone(d))),
            _ => None,
        });
        let Some(carried) = data.or_else(|| refused.remove(&key).map(EntryKind::OverLimit)) else {
            continue;
        };
        for &i in &idx {
            if matches!(&b.entries[i].kind, EntryKind::File(d) if d.is_empty()) {
                b.entries[i].kind = match &carried {
                    EntryKind::File(d) => EntryKind::File(Arc::clone(d)),
                    EntryKind::OverLimit(why) => EntryKind::OverLimit(why.clone()),
                    _ => unreachable!(),
                };
            }
        }
    }
    Ok(b.finish(format!("cpio ({format})")))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// One newc entry.
    pub fn newc(name: &str, mode: u32, ino: u32, nlink: u32, data: &[u8]) -> Vec<u8> {
        entry("070701", name, mode, ino, nlink, 0, 0, data)
    }

    /// One newc or crc entry, on device 0:`dev`, with checksum `check`.
    #[allow(clippy::too_many_arguments)]
    fn entry(
        magic: &str,
        name: &str,
        mode: u32,
        ino: u32,
        nlink: u32,
        dev: u32,
        check: u32,
        data: &[u8],
    ) -> Vec<u8> {
        let mut out = format!(
            "{magic}{ino:08X}{mode:08X}{:08X}{:08X}{nlink:08X}{:08X}{:08X}{:08X}{dev:08X}{:08X}{:08X}{:08X}{check:08X}",
            0,
            0,
            1_700_000_000u32,
            data.len(),
            0,
            0,
            0,
            name.len() + 1,
        )
        .into_bytes();
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    pub fn initramfs() -> Vec<u8> {
        let mut a = Vec::new();
        a.extend(newc(".", 0o040755, 1, 2, b""));
        a.extend(newc("dev", 0o040755, 2, 2, b""));
        a.extend(newc("dev/console", 0o020600, 3, 1, b""));
        a.extend(newc("init", 0o100755, 4, 1, b"#!/bin/sh\n"));
        a.extend(newc("sbin/init", 0o120777, 5, 1, b"/init"));
        a.extend(newc("a", 0o100644, 6, 2, b""));
        a.extend(newc("b", 0o100644, 6, 2, b"shared"));
        a.extend(newc("../evil", 0o100644, 7, 1, b"x"));
        a.extend(newc(TRAILER_STR, 0, 0, 1, b""));
        a.extend([0u8; 100]);
        a
    }

    const TRAILER_STR: &str = "TRAILER!!!";

    #[test]
    fn reads_newc() {
        let img = read(&initramfs(), |_| Ok(())).unwrap();
        assert_eq!(img.format, "cpio (newc)");
        let find = |p: &[u8]| img.entries.iter().find(|e| e.path == p).unwrap();
        assert!(matches!(find(b"").kind, EntryKind::Dir));
        assert!(
            matches!(&find(b"dev/console").kind, EntryKind::Special(w) if w == "character device")
        );
        assert!(matches!(&find(b"init").kind, EntryKind::File(d) if **d == b"#!/bin/sh\n"));
        assert_eq!(find(b"init").meta.mode, 0o755);
        assert!(matches!(&find(b"sbin/init").kind, EntryKind::Symlink(t) if t == b"/init"));
        // the hard link without data gets its partner's
        assert!(matches!(&find(b"a").kind, EntryKind::File(d) if **d == b"shared"));
        assert!(matches!(&find(b"../evil").kind, EntryKind::Omitted(_)));
    }

    #[test]
    fn hard_links_share_the_data_they_link_to() {
        // newc: the data comes with the last link
        let mut a = newc("a", 0o100644, 6, 3, b"");
        a.extend(newc("b", 0o100644, 6, 3, b""));
        a.extend(newc("c", 0o100644, 6, 3, &[7; 1000]));
        a.extend(newc(TRAILER_STR, 0, 0, 1, b""));
        let read_with = |mut left: u64| {
            let mut paid = 0;
            let img = read(&a, |n| {
                if n >= 1000 {
                    left = left.checked_sub(n).ok_or("over the limit")?;
                    paid += n;
                }
                Ok(())
            })
            .unwrap();
            (img, paid)
        };
        // room for the data once: every link shows it, not a copy of it
        let (img, paid) = read_with(1000);
        assert_eq!(paid, 1000);
        let data: Vec<&Arc<Vec<u8>>> = img
            .entries
            .iter()
            .map(|e| match &e.kind {
                EntryKind::File(d) => d,
                _ => panic!("every link shown"),
            })
            .collect();
        assert_eq!(data[0].len(), 1000);
        assert!(data.iter().all(|d| Arc::ptr_eq(d, data[0])));
        // no room: no link is shown empty, all are not read for the limit
        let (img, paid) = read_with(999);
        assert_eq!(paid, 0);
        for e in &img.entries {
            assert!(matches!(&e.kind, EntryKind::OverLimit(w) if w == "over the limit"));
        }
    }

    #[test]
    fn reads_odc() {
        let mut a = b"070707".to_vec();
        // dev ino mode uid gid nlink rdev mtime namesize filesize
        a.extend(b"000000000001100644000000000000000001000000");
        a.extend(b"14741144000");
        a.extend(b"000004");
        a.extend(b"00000000002");
        a.extend(b"abc\0hi");
        let img = read(&a, |_| Ok(())).unwrap();
        assert_eq!(img.format, "cpio (odc)");
        assert!(matches!(&img.entries[0].kind, EntryKind::File(d) if **d == b"hi"));
        assert_eq!(img.entries[0].path, b"abc");
    }

    #[test]
    fn truncated_keeps_what_was_read() {
        let a = initramfs();
        assert!(read(&a[..50], |_| Ok(())).is_err());
        let img = read(&a[..400], |_| Ok(())).unwrap();
        assert!(!img.entries.is_empty());
        assert!(img.problems[0].contains("damaged"), "{:?}", img.problems);
    }

    #[test]
    fn hard_links_are_told_apart_by_device() {
        let mut a = Vec::new();
        // inode 9 on two devices: not links of each other
        a.extend(entry("070701", "x", 0o100644, 9, 2, 1, 0, b""));
        a.extend(entry("070701", "y", 0o100644, 9, 2, 2, 0, b"other device"));
        a.extend(newc(TRAILER_STR, 0, 0, 1, b""));
        let img = read(&a, |_| Ok(())).unwrap();
        assert!(matches!(&img.entries[0].kind, EntryKind::File(d) if d.is_empty()));
    }

    #[test]
    fn crc_format_checksums_are_verified() {
        let sum = |d: &[u8]| d.iter().map(|&b| b as u32).sum::<u32>();
        let mut a = Vec::new();
        a.extend(entry(
            "070702",
            "good",
            0o100644,
            1,
            1,
            0,
            sum(b"abc"),
            b"abc",
        ));
        a.extend(entry(
            "070702",
            "bad",
            0o100644,
            2,
            1,
            0,
            sum(b"abc"),
            b"abd",
        ));
        a.extend(entry("070702", TRAILER_STR, 0, 0, 1, 0, 0, b""));
        let img = read(&a, |_| Ok(())).unwrap();
        assert_eq!(img.format, "cpio (crc)");
        assert_eq!(img.problems.len(), 1, "{:?}", img.problems);
        assert!(img.problems[0].starts_with("bad: the data does not match"));
        // still shown, as stored
        assert!(matches!(&img.entries[1].kind, EntryKind::File(d) if **d == b"abd"));
    }
}
