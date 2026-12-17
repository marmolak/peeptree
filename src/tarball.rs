//! Reading tar archives found by --unpack (ustar, GNU and pax), such as an
//! OpenWrt sysupgrade image or a configuration backup.

use crate::image::{clean_path, symlink, Builder, EntryKind, Image, Meta};
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::sync::Arc;
use tar::EntryType;

/// Read the archive in `data`. `take(n)` is asked before each file of `n`
/// bytes is kept and says whether it may be (memory limits).
pub fn read(data: &[u8], take: impl FnMut(u64) -> Result<(), String>) -> Result<Image, String> {
    let mut archive = tar::Archive::new(Cursor::new(data));
    let iter = archive.entries().map_err(|e| e.to_string())?;
    let mut b = Builder::new(take);
    // cleaned path -> index, for hard links
    let mut files: HashMap<Vec<u8>, usize> = HashMap::new();
    for item in iter {
        if b.stopped() {
            break;
        }
        let mut e = match item {
            Ok(e) => e,
            Err(err) if !b.entries.is_empty() => {
                b.problems
                    .push(format!("archive damaged: {err}; the rest is not read"));
                break;
            }
            Err(err) => return Err(err.to_string()),
        };
        let raw_path = e.path_bytes().into_owned();
        let h = e.header();
        // a field the header has but cannot be read is shown as 0, and said
        let mut unreadable = Vec::new();
        let mut field = |name, v: std::io::Result<u64>| {
            v.unwrap_or_else(|_| {
                unreadable.push(name);
                0
            })
        };
        let meta = Meta {
            mode: (field("mode", h.mode().map(u64::from)) & 0o7777) as u16,
            uid: field("owner", h.uid()) as u32,
            gid: field("group", h.gid()) as u32,
            mtime: field("modification time", h.mtime()) as u32,
        };
        if !unreadable.is_empty() {
            b.problems.push(format!(
                "{}: {} not readable in the archive, shown as 0",
                String::from_utf8_lossy(&raw_path),
                unreadable.join(", ")
            ));
        }
        let link = e.link_name_bytes().map(|l| l.into_owned());
        let entry_type = h.entry_type();
        let kind = match entry_type {
            EntryType::Directory => EntryKind::Dir,
            EntryType::Symlink => symlink(link.as_deref().unwrap_or_default()),
            EntryType::Link => {
                // a hard link carries no data: take the linked file's
                let target = link.as_deref().map(clean_path);
                match target
                    .and_then(|t| t.ok())
                    .and_then(|t| files.get(&t).copied())
                {
                    // the same data, not a copy: paid for once, with the file
                    Some(i) => match &b.entries[i].kind {
                        EntryKind::File(d) => EntryKind::File(Arc::clone(d)),
                        EntryKind::OverLimit(why) => EntryKind::OverLimit(why.clone()),
                        _ => EntryKind::Omitted("hard link to a file that is not shown".into()),
                    },
                    None => EntryKind::Omitted(format!(
                        "hard link to {}, which is not in the archive before it",
                        String::from_utf8_lossy(link.as_deref().unwrap_or_default())
                    )),
                }
            }
            EntryType::Char => EntryKind::Special("character device".into()),
            EntryType::Block => EntryKind::Special("block device".into()),
            EntryType::Fifo => EntryKind::Special("FIFO".into()),
            EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => {
                let size = e.size();
                match b.take(size) {
                    Err(why) => EntryKind::OverLimit(why),
                    Ok(()) => {
                        let mut d = Vec::with_capacity(size as usize);
                        match e.read_to_end(&mut d) {
                            Ok(n) => {
                                if n as u64 != size {
                                    b.problems.push(format!(
                                        "{}: cut short, the archive ends after {n} of its \
                                         {size} bytes (shown as far as it goes)",
                                        String::from_utf8_lossy(&raw_path)
                                    ));
                                }
                                EntryKind::File(Arc::new(d))
                            }
                            Err(err) => EntryKind::Omitted(format!("cannot be read: {err}")),
                        }
                    }
                }
            }
            // pax and GNU metadata records: already applied to their entry
            EntryType::XGlobalHeader
            | EntryType::XHeader
            | EntryType::GNULongName
            | EntryType::GNULongLink => continue,
            other => EntryKind::Omitted(format!("unsupported tar entry type {other:?}")),
        };
        // a file, or one not read for a limit: hard links to it get the same
        let is_file = matches!(kind, EntryKind::File(_) | EntryKind::OverLimit(_));
        let idx = b.entries.len();
        if b.push(&raw_path, meta, kind) && is_file {
            if let Ok(path) = clean_path(&raw_path) {
                files.insert(path, idx);
            }
        }
    }
    if b.entries.is_empty() && b.problems.is_empty() && !b.stopped() {
        return Err("no entries".into());
    }
    Ok(b.finish("tar".into()))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn sample() -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let mut add = |path: &str, t: EntryType, data: &[u8], link: Option<&str>| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(t);
            h.set_mode(0o640);
            h.set_uid(0);
            h.set_gid(0);
            h.set_mtime(1_700_000_000);
            h.set_size(data.len() as u64);
            if let Some(l) = link {
                h.set_link_name(l).unwrap();
            }
            b.append_data(&mut h, path, data).unwrap();
        };
        add("./etc/", EntryType::Directory, b"", None);
        add(
            "./etc/config/network",
            EntryType::Regular,
            b"config interface 'lan'\n",
            None,
        );
        add(
            "./etc/hosts.lnk",
            EntryType::Link,
            b"",
            Some("./etc/config/network"),
        );
        add(
            "./etc/localtime",
            EntryType::Symlink,
            b"",
            Some("/tmp/localtime"),
        );
        let long = format!("./{}/file", "d".repeat(150));
        add(&long, EntryType::Regular, b"long", None);
        b.into_inner().unwrap()
    }

    #[test]
    fn reads_tar() {
        let img = read(&sample(), |_| Ok(())).unwrap();
        assert!(img.problems.is_empty(), "{:?}", img.problems);
        let find = |p: &[u8]| img.entries.iter().find(|e| e.path == p);
        assert!(matches!(find(b"etc").unwrap().kind, EntryKind::Dir));
        let net = find(b"etc/config/network").unwrap();
        assert!(matches!(&net.kind, EntryKind::File(d) if **d == b"config interface 'lan'\n"));
        assert_eq!(net.meta.mode, 0o640);
        assert!(
            matches!(&find(b"etc/hosts.lnk").unwrap().kind, EntryKind::File(d) if d.starts_with(b"config"))
        );
        assert!(
            matches!(&find(b"etc/localtime").unwrap().kind, EntryKind::Symlink(t) if t == b"/tmp/localtime")
        );
        let long = format!("{}/file", "d".repeat(150));
        assert!(find(long.as_bytes()).is_some(), "GNU long name");
    }

    /// A big file and a hard link to it, after a small file.
    fn linked() -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let mut add = |path: &str, t: EntryType, data: &[u8], link: Option<&str>| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(t);
            h.set_mode(0o644);
            h.set_uid(0);
            h.set_gid(0);
            h.set_size(data.len() as u64);
            if let Some(l) = link {
                h.set_link_name(l).unwrap();
            }
            b.append_data(&mut h, path, data).unwrap();
        };
        add("small", EntryType::Regular, b"x", None);
        add("big", EntryType::Regular, &[7; 1000], None);
        add("link", EntryType::Link, b"", Some("big"));
        b.into_inner().unwrap()
    }

    /// What the data of files asks of `take`, in all (entries' costs left out).
    fn data_paid(archive: &[u8], left: u64) -> (Image, u64) {
        let (mut left, mut paid) = (left, 0);
        let img = read(archive, |n| {
            if n >= 1000 {
                left = left.checked_sub(n).ok_or("over the limit")?;
                paid += n;
            }
            Ok(())
        })
        .unwrap();
        (img, paid)
    }

    #[test]
    fn hard_links_share_the_data_they_link_to() {
        // room for the big file once: the link is not a copy, and costs nothing more
        let (img, paid) = data_paid(&linked(), 1000);
        assert_eq!(paid, 1000);
        let (EntryKind::File(big), EntryKind::File(link)) =
            (&img.entries[1].kind, &img.entries[2].kind)
        else {
            panic!("both shown");
        };
        assert!(Arc::ptr_eq(big, link));
        // no room: a link to a file not read for a limit is not read for it either
        let (img, paid) = data_paid(&linked(), 999);
        assert_eq!(paid, 0);
        for e in &img.entries[1..] {
            assert!(matches!(&e.kind, EntryKind::OverLimit(w) if w == "over the limit"));
        }
    }

    #[test]
    fn a_file_cut_short_is_shown_as_far_as_it_goes_and_reported() {
        let archive = linked();
        // "big" starts at block 3 (small's header and data, big's header)
        let cut = &archive[..3 * 512 + 600];
        let img = read(cut, |_| Ok(())).unwrap();
        let big = img.entries.iter().find(|e| e.path == b"big").unwrap();
        assert!(matches!(&big.kind, EntryKind::File(d) if d.len() == 600));
        assert_eq!(
            img.problems,
            [
                "big: cut short, the archive ends after 600 of its 1000 bytes \
                 (shown as far as it goes)",
                // and the tar reader finds no next entry
                "archive damaged: unexpected EOF during skip; the rest is not read"
            ]
        );
        // whole, nothing to report
        assert!(read(&archive, |_| Ok(())).unwrap().problems.is_empty());
    }

    #[test]
    fn a_symlink_without_a_target_is_not_shown() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::Symlink);
        h.set_mode(0o777);
        h.set_uid(0);
        h.set_gid(0);
        h.set_size(0);
        b.append_data(&mut h, "dangling", &b""[..]).unwrap();
        let img = read(&b.into_inner().unwrap(), |_| Ok(())).unwrap();
        let e = img.entries.iter().find(|e| e.path == b"dangling").unwrap();
        // shown as not shown, with why: --unpack reports it as an error
        assert!(matches!(&e.kind, EntryKind::Omitted(why) if why.contains("without a target")));
    }

    #[test]
    fn metadata_that_cannot_be_read_is_reported() {
        let mut archive = linked();
        // "small"'s header: a mode and an owner that are not numbers
        archive[100..108].copy_from_slice(b"zzzzzzz\0");
        archive[108..116].copy_from_slice(b"-------\0");
        archive[148..156].fill(b' ');
        let sum: u32 = archive[..512].iter().map(|&b| b as u32).sum();
        archive[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let img = read(&archive, |_| Ok(())).unwrap();
        let small = img.entries.iter().find(|e| e.path == b"small").unwrap();
        assert_eq!((small.meta.mode, small.meta.uid), (0, 0));
        assert!(matches!(&small.kind, EntryKind::File(d) if **d == b"x"));
        assert_eq!(
            img.problems,
            ["small: mode, owner not readable in the archive, shown as 0"]
        );
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(read(&[0x55; 2048], |_| Ok(())).is_err());
    }
}
