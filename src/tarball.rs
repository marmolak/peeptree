//! Reading tar archives found by --unpack (ustar, GNU and pax), such as an
//! OpenWrt sysupgrade image or a configuration backup.

use crate::image::{clean_path, symlink, Builder, EntryKind, Image, Meta, MAX_PATH_LEN};
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::sync::Arc;
use tar::EntryType;

/// Metadata of an entry (long names, pax records) not paid for: far more
/// than real archives use.
const FREE_METADATA: u64 = 64 << 10;

/// Stored paths longer than this are not copied whole: not shown, as too
/// long even once cleaned of `./` and `//` (which may shorten them).
const RAW_PATH_MAX: usize = 4 * MAX_PATH_LEN;

/// What an entry's pax records hold, as far as they could be read.
#[derive(Default)]
struct Pax {
    /// About the memory the tar reader holds for them.
    bytes: u64,
    /// Why some could not be read.
    damaged: Option<String>,
    /// The keys set (the first few, each once).
    keys: Vec<String>,
}

impl Pax {
    fn of<R: Read>(e: &mut tar::Entry<R>) -> Pax {
        let mut pax = Pax::default();
        let exts = match e.pax_extensions() {
            Ok(Some(exts)) => exts,
            Ok(None) => return pax,
            Err(err) => {
                pax.damaged = Some(format!("its pax records cannot be read ({err})"));
                return pax;
            }
        };
        let mut bad = 0;
        for x in exts {
            match x {
                Ok(x) => {
                    pax.bytes += (x.key_bytes().len() + x.value_bytes().len() + 8) as u64;
                    let key =
                        String::from_utf8_lossy(&x.key_bytes()[..x.key_bytes().len().min(64)]);
                    if pax.keys.len() < 8 && !pax.keys.iter().any(|k| *k == key) {
                        pax.keys.push(key.into_owned());
                    }
                }
                Err(_) => bad += 1,
            }
        }
        if bad > 0 {
            pax.damaged = Some(format!("{bad} of its pax records are damaged and not used"));
        }
        pax
    }
}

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
                b.problem(format!("archive damaged: {err}; the rest is not read"));
                break;
            }
            Err(err) => return Err(err.to_string()),
        };
        // The tar reader holds an entry's long name, long link name and pax
        // records whole before the entry comes out: past a size no real
        // archive needs, that is paid for (it may be as large as the
        // archive), and the path is not copied whole as well.
        let pax = Pax::of(&mut e);
        let path = e.path_bytes();
        let link_len = e.link_name_bytes().map_or(0, |l| l.len());
        let held = pax.bytes + path.len() as u64 + link_len as u64;
        if held > FREE_METADATA && !b.hold(held, &path) {
            break;
        }
        let (raw_path, too_long) = if path.len() > RAW_PATH_MAX {
            (path[..MAX_PATH_LEN].to_vec(), Some(path.len()))
        } else {
            (path.into_owned(), None)
        };
        // The tar reader skips pax records it cannot read and takes the
        // tar header's name, link and metadata instead: said, as the entry
        // may then not be shown as the archive meant it.
        let global = e.header().entry_type() == EntryType::XGlobalHeader;
        if let (Some(why), false) = (&pax.damaged, global) {
            b.problem(format!(
                "{}: {why}; its name, link target and metadata are taken from the tar header \
                 and may not be the ones the archive meant",
                String::from_utf8_lossy(&raw_path)
            ));
        }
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
            b.problem(format!(
                "{}: {} not readable in the archive, shown as 0",
                String::from_utf8_lossy(&raw_path),
                unreadable.join(", ")
            ));
        }
        let link = e.link_name_bytes();
        let entry_type = h.entry_type();
        let kind = match entry_type {
            _ if too_long.is_some() => EntryKind::OverLimit(format!(
                "path of {} bytes, longer than {MAX_PATH_LEN} (not shown)",
                too_long.unwrap_or_default()
            )),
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
                                    b.problem(format!(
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
            // global pax records are not applied by the tar reader: what
            // they would set (other than a comment) is said
            EntryType::XGlobalHeader => {
                let keys: Vec<&str> = pax
                    .keys
                    .iter()
                    .filter(|k| *k != "comment")
                    .map(|k| k.as_str())
                    .collect();
                if !keys.is_empty() {
                    b.problem(format!(
                        "a global pax header sets {}, which is not applied: the entries after \
                         it are shown as their own headers say",
                        keys.join(", ")
                    ));
                }
                if let Some(why) = &pax.damaged {
                    b.problem(format!("a global pax header: {why}"));
                }
                continue;
            }
            // pax and GNU metadata records: already applied to their entry
            EntryType::XHeader | EntryType::GNULongName | EntryType::GNULongLink => continue,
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
    if b.entries.is_empty() && !b.has_problems() && !b.stopped() {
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

    /// One small file at `path`, after pax records `pax`, then another.
    fn with_metadata(path: &str, pax: &[(&str, &[u8])]) -> Vec<u8> {
        with_pax(path, &records(pax), EntryType::XHeader)
    }

    /// Pax records: "LEN key=value\n", LEN counting itself.
    fn records(pax: &[(&str, &[u8])]) -> Vec<u8> {
        let mut records = Vec::new();
        for (k, v) in pax {
            let body = k.len() + v.len() + 3;
            let mut len = body + 1;
            while len != body + len.to_string().len() {
                len = body + len.to_string().len();
            }
            records.extend(format!("{len} {k}=").as_bytes());
            records.extend(*v);
            records.push(b'\n');
        }
        records
    }

    /// One small file at `path`, after the pax `records` (of type `kind`,
    /// for the next entry or global), then another.
    fn with_pax(path: &str, records: &[u8], kind: EntryType) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        if !records.is_empty() {
            let mut h = tar::Header::new_ustar();
            h.set_entry_type(kind);
            h.set_mode(0o644);
            h.set_uid(0);
            h.set_gid(0);
            h.set_size(records.len() as u64);
            b.append_data(&mut h, "PaxHeader", records).unwrap();
        }
        let mut add = |path: &str| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(EntryType::Regular);
            h.set_mode(0o644);
            h.set_uid(0);
            h.set_gid(0);
            h.set_size(1);
            b.append_data(&mut h, path, &b"x"[..]).unwrap();
        };
        add(path);
        add("after");
        b.into_inner().unwrap()
    }

    #[test]
    fn damaged_pax_records_are_reported() {
        // read: the archive's name for the entry
        let good = with_metadata("old-name.bin", &[("path", b"new-name.bin")]);
        let img = read(&good, |_| Ok(())).unwrap();
        assert_eq!(img.entries[0].path, b"new-name.bin");
        assert!(img.problems.is_empty(), "{:?}", img.problems);
        // a wrong length: the tar reader skips it and the header's name is
        // shown, which is said
        let bad = with_pax(
            "old-name.bin",
            b"5 path=very-long-original-name.bin\n",
            EntryType::XHeader,
        );
        let img = read(&bad, |_| Ok(())).unwrap();
        assert_eq!(img.entries[0].path, b"old-name.bin");
        assert_eq!(
            img.problems,
            [
                "old-name.bin: 1 of its pax records are damaged and not used; its name, link \
              target and metadata are taken from the tar header and may not be the ones the \
              archive meant"
            ]
        );
    }

    #[test]
    fn a_global_pax_header_is_reported() {
        let archive = with_pax(
            "file",
            &records(&[("comment", b"made by hand"), ("uid", b"7"), ("path", b"x")]),
            EntryType::XGlobalHeader,
        );
        let img = read(&archive, |_| Ok(())).unwrap();
        assert_eq!(img.entries[0].path, b"file");
        assert_eq!(img.entries[0].meta.uid, 0);
        assert_eq!(
            img.problems,
            [
                "a global pax header sets uid, path, which is not applied: the entries after it \
              are shown as their own headers say"
            ]
        );
    }

    #[test]
    fn a_huge_path_is_not_copied_whole() {
        let long = "d".repeat(100_000);
        let img = read(&with_metadata(&long, &[]), |_| Ok(())).unwrap();
        let e = &img.entries[0];
        assert!(e.path.len() <= MAX_PATH_LEN);
        assert!(
            matches!(&e.kind, EntryKind::OverLimit(why) if why == "path of 100000 bytes, longer than 4096 (not shown)")
        );
        assert_eq!(img.entries[1].path, b"after");
    }

    #[test]
    fn huge_metadata_is_paid_for() {
        let comment = vec![b'c'; 200_000];
        let archive = with_metadata("first", &[("comment", &comment)]);
        let asked = std::cell::RefCell::new(Vec::new());
        let budget = |n| {
            asked.borrow_mut().push(n);
            if n > 100_000 {
                Err("over --unpack-mem-mib".to_string())
            } else {
                Ok(())
            }
        };
        let img = read(&archive, budget).unwrap();
        // the pax records are paid for before the entry: refused, so the
        // reading stops there
        assert!(img.entries.is_empty());
        let stopped = img.stopped.unwrap();
        assert!(
            stopped.starts_with(
                "over --unpack-mem-mib: reading stopped at entry 1 (first), whose metadata takes"
            ),
            "{stopped}"
        );
        assert_eq!(asked.borrow().len(), 1);
        assert!(asked.borrow()[0] > 200_000);
        // small metadata is not paid for
        let asked = std::cell::RefCell::new(Vec::new());
        let img = read(&with_metadata("first", &[("comment", b"hi")]), |n| {
            asked.borrow_mut().push(n);
            Ok(())
        })
        .unwrap();
        assert_eq!(img.entries.len(), 2);
        assert!(
            asked.borrow().iter().all(|&n| n < 1000),
            "{:?}",
            asked.borrow()
        );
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
