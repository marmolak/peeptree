//! Reading cpio archives found by --unpack, such as the initramfs built into
//! a Linux kernel: the "newc" and "crc" formats (ASCII hex headers, as used
//! by the kernel) and the portable "odc" format (ASCII octal).

use crate::image::{clean_path, special_kind, Entry, EntryKind, Image, Meta};
use std::collections::HashMap;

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
pub fn read(data: &[u8], mut take: impl FnMut(u64) -> Result<(), String>) -> Result<Image, String> {
    let format = match data.get(..6) {
        Some(b"070701") => "newc",
        Some(b"070702") => "crc",
        Some(b"070707") => "odc",
        _ => return Err("not a cpio archive (only newc, crc and odc are supported)".into()),
    };
    let mut entries = Vec::new();
    // newc stores a hard-linked file's data only with its last link
    // (device, inode) -> entries
    let mut links: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    let mut problems = Vec::new();
    let mut pos = 0;
    loop {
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
            Err(e) if !entries.is_empty() => {
                problems.push(format!(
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
        let path = match clean_path(raw_name) {
            Ok(p) => p,
            Err(e) => {
                entries.push(Entry {
                    path: raw_name.to_vec(),
                    meta,
                    kind: EntryKind::Omitted(e),
                });
                continue;
            }
        };
        let kind = match h.mode & 0o170000 {
            0o040000 => EntryKind::Dir,
            0o120000 => EntryKind::Symlink(body.to_vec()),
            0o100000 => {
                if h.nlink > 1 && h.ino != 0 {
                    links.entry((h.dev, h.ino)).or_default().push(entries.len());
                }
                if let Some(stored) = h.check {
                    let sum = body.iter().fold(0u32, |s, &b| s.wrapping_add(b as u32));
                    if sum != stored {
                        problems.push(format!(
                            "{}: the data does not match the archive's checksum (stored \
                             {stored:#010x}, computed {sum:#010x}); shown as stored",
                            String::from_utf8_lossy(&path)
                        ));
                    }
                }
                match take(body.len() as u64) {
                    Ok(()) => EntryKind::File(body.to_vec()),
                    Err(why) => EntryKind::OverLimit(why),
                }
            }
            t => match special_kind(h.mode) {
                Some(what) => EntryKind::Special(what),
                None => EntryKind::Omitted(format!("unknown file type {t:o}")),
            },
        };
        entries.push(Entry { path, meta, kind });
    }
    // Give every link of a hard-linked file the data its last link carries.
    for idx in links.into_values().filter(|v| v.len() > 1) {
        let Some(&src) = idx
            .iter()
            .rev()
            .find(|&&i| matches!(&entries[i].kind, EntryKind::File(d) if !d.is_empty()))
        else {
            continue;
        };
        let EntryKind::File(content) = &entries[src].kind else {
            unreachable!()
        };
        let content = content.clone();
        for &i in &idx {
            if let EntryKind::File(d) = &entries[i].kind {
                if d.is_empty() && i != src {
                    entries[i].kind = match take(content.len() as u64) {
                        Ok(()) => EntryKind::File(content.clone()),
                        Err(why) => EntryKind::OverLimit(why),
                    };
                }
            }
        }
    }
    Ok(Image {
        format: format!("cpio ({format})"),
        entries,
        problems,
    })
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
        assert!(matches!(&find(b"init").kind, EntryKind::File(d) if d == b"#!/bin/sh\n"));
        assert_eq!(find(b"init").meta.mode, 0o755);
        assert!(matches!(&find(b"sbin/init").kind, EntryKind::Symlink(t) if t == b"/init"));
        // the hard link without data gets its partner's
        assert!(matches!(&find(b"a").kind, EntryKind::File(d) if d == b"shared"));
        assert!(matches!(&find(b"../evil").kind, EntryKind::Omitted(_)));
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
        assert!(matches!(&img.entries[0].kind, EntryKind::File(d) if d == b"hi"));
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
        assert!(matches!(&img.entries[1].kind, EntryKind::File(d) if d == b"abd"));
    }
}
