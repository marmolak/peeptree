//! Reading tar archives found by --unpack (ustar, GNU and pax), such as an
//! OpenWrt sysupgrade image or a configuration backup.

use crate::image::{clean_path, Entry, EntryKind, Image, Meta};
use std::collections::HashMap;
use std::io::{Cursor, Read};
use tar::EntryType;

/// Read the archive in `data`. `take(n)` is asked before each file of `n`
/// bytes is kept and says whether it may be (memory limits).
pub fn read(data: &[u8], mut take: impl FnMut(u64) -> Result<(), String>) -> Result<Image, String> {
    let mut archive = tar::Archive::new(Cursor::new(data));
    let iter = archive.entries().map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    let mut problems = Vec::new();
    // cleaned path -> index, for hard links
    let mut files: HashMap<Vec<u8>, usize> = HashMap::new();
    for item in iter {
        let mut e = match item {
            Ok(e) => e,
            Err(err) if !entries.is_empty() => {
                problems.push(format!("archive damaged: {err}; the rest is not read"));
                break;
            }
            Err(err) => return Err(err.to_string()),
        };
        let h = e.header();
        let meta = Meta {
            mode: (h.mode().unwrap_or(0) & 0o7777) as u16,
            uid: h.uid().unwrap_or(0) as u32,
            gid: h.gid().unwrap_or(0) as u32,
            mtime: h.mtime().unwrap_or(0) as u32,
        };
        let raw_path = e.path_bytes().into_owned();
        let link = e.link_name_bytes().map(|l| l.into_owned());
        let entry_type = h.entry_type();
        let path = match clean_path(&raw_path) {
            Ok(p) => p,
            Err(why) => {
                entries.push(Entry {
                    path: raw_path,
                    meta,
                    kind: EntryKind::Omitted(why),
                });
                continue;
            }
        };
        let kind = match entry_type {
            EntryType::Directory => EntryKind::Dir,
            EntryType::Symlink => EntryKind::Symlink(link.unwrap_or_default()),
            EntryType::Link => {
                // a hard link carries no data: take the linked file's
                let target = link.as_deref().map(clean_path);
                match target
                    .and_then(|t| t.ok())
                    .and_then(|t| files.get(&t).copied())
                {
                    Some(i) => match &entries[i].kind {
                        EntryKind::File(d) => {
                            let d = d.clone();
                            match take(d.len() as u64) {
                                Ok(()) => EntryKind::File(d),
                                Err(why) => EntryKind::OverLimit(why),
                            }
                        }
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
                match take(size) {
                    Err(why) => EntryKind::OverLimit(why),
                    Ok(()) => {
                        let mut d = Vec::with_capacity(size as usize);
                        match e.read_to_end(&mut d) {
                            Ok(_) => EntryKind::File(d),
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
        if let EntryKind::File(_) = kind {
            files.insert(path.clone(), entries.len());
        }
        entries.push(Entry { path, meta, kind });
    }
    if entries.is_empty() && problems.is_empty() {
        return Err("no entries".into());
    }
    Ok(Image {
        format: "tar".into(),
        entries,
        problems,
    })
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
        let find = |p: &[u8]| img.entries.iter().find(|e| e.path == p);
        assert!(matches!(find(b"etc").unwrap().kind, EntryKind::Dir));
        let net = find(b"etc/config/network").unwrap();
        assert!(matches!(&net.kind, EntryKind::File(d) if d == b"config interface 'lan'\n"));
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

    #[test]
    fn garbage_is_an_error() {
        assert!(read(&[0x55; 2048], |_| Ok(())).is_err());
    }
}
