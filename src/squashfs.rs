//! Opening SquashFS images found by --unpack, with backhand: the standard
//! format and the variants seen in router firmware (big endian, AVM,
//! Netgear, SquashFS 3 with LZMA, ...). Files are decompressed into memory.

use crate::decode::Failure;
use crate::image::{symlink, Builder, EntryKind, Image, Meta, ENTRY_COST};
use backhand::kind::Kind;
use backhand::traits::filesystem::BackhandInnerNode;
use backhand::{create_squashfs_from_kind, FilesystemReaderTrait};
use std::io::Cursor;
use std::os::unix::ffi::OsStrExt;

/// backhand's names for the variants, most common first.
const KINDS: &[&str] = &[
    "le_v4_0",
    "be_v4_0",
    "avm_be_v4_0",
    "le_v4_0_lzma",
    "be_v4_0_lzma",
    "le_v3_1_lzma_swap",
    "be_v3_1_lzma_swap",
    "le_v3_0",
    "be_v3_0",
    "le_v3_0_lzma",
    "be_v3_0_lzma",
    "netgear_be_v3_0_lzma",
    "netgear_be_v3_0_lzma_standard",
    "le_v3_0_lzma_swap_standard",
    "be_v3_0_lzma_swap_standard",
];

fn open_any(data: &[u8]) -> Result<(&'static str, Box<dyn FilesystemReaderTrait + '_>), String> {
    let mut first_error = None;
    for &variant in KINDS {
        let kind = Kind::from_target(variant).expect("known kind");
        match create_squashfs_from_kind(Cursor::new(data), 0, kind) {
            Ok(fs) => return Ok((variant, fs)),
            Err(e) => {
                first_error.get_or_insert_with(|| e.to_string());
            }
        }
    }
    Err(first_error.unwrap_or_default())
}

/// Read the image in `data`. `take(n)` is asked before each file of `n`
/// bytes is decompressed and says whether it may be (memory limits).
pub fn read(data: &[u8], take: impl FnMut(u64) -> Result<(), String>) -> Result<Image, Failure> {
    let mut b = Builder::new(take);
    // backhand reads every inode and directory before the first file is
    // seen: pay for them first, by the count the superblock gives.
    if let Some(n) = inode_count(data) {
        if let Err(why) = b.take(n.saturating_mul(ENTRY_COST)) {
            return Err(Failure {
                message: format!("{n} files and directories: {why}"),
                limit: true,
            });
        }
    }
    let (variant, fs) = open_any(data)?;
    for node in fs.files() {
        if b.stopped() {
            break;
        }
        let h = node.header;
        let meta = Meta {
            mode: h.permissions & 0o7777,
            uid: h.uid,
            gid: h.gid,
            mtime: h.mtime,
        };
        let kind = match &node.inner {
            BackhandInnerNode::Dir => EntryKind::Dir,
            BackhandInnerNode::Symlink { link } => symlink(link.as_os_str().as_bytes()),
            BackhandInnerNode::File(file) => match b.take(file.file_len() as u64) {
                Err(why) => EntryKind::OverLimit(why),
                Ok(()) => match fs.file_data(file) {
                    Ok(bytes) => EntryKind::File(std::sync::Arc::new(bytes)),
                    Err(e) => EntryKind::Omitted(format!("cannot be read: {e}")),
                },
            },
            BackhandInnerNode::CharacterDevice { device_number } => {
                EntryKind::Special(format!("character device {device_number:#x}"))
            }
            BackhandInnerNode::BlockDevice { device_number } => {
                EntryKind::Special(format!("block device {device_number:#x}"))
            }
            BackhandInnerNode::NamedPipe => EntryKind::Special("FIFO".into()),
            BackhandInnerNode::Socket => EntryKind::Special("socket".into()),
        };
        b.push(node.fullpath.as_os_str().as_bytes(), meta, kind);
    }
    Ok(b.finish(format!("SquashFS ({variant})")))
}

/// The number of inodes the superblock gives: a 32-bit count after the
/// magic in SquashFS 3 and 4, little endian ("hsqs") or big ("sqsh").
fn inode_count(data: &[u8]) -> Option<u64> {
    let n: [u8; 4] = data.get(4..8)?.try_into().ok()?;
    match data.get(..4)? {
        b"hsqs" => Some(u32::from_le_bytes(n) as u64),
        b"sqsh" => Some(u32::from_be_bytes(n) as u64),
        _ => None,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use backhand::{FilesystemWriter, NodeHeader};

    /// A small image made with backhand's writer: /etc/passwd, a symlink.
    pub fn sample_image() -> Vec<u8> {
        let header = NodeHeader::new(0o644, 0, 0, 1_700_000_000);
        let mut w = FilesystemWriter::default();
        w.set_current_time();
        w.push_dir("etc", NodeHeader::new(0o755, 0, 0, 1_700_000_000))
            .unwrap();
        w.push_file(
            Cursor::new(b"root:x:0:0::/root:/bin/ash\n".to_vec()),
            "etc/passwd",
            header,
        )
        .unwrap();
        w.push_symlink("/tmp/resolv.conf", "etc/resolv.conf", header)
            .unwrap();
        let mut out = Cursor::new(Vec::new());
        w.write(&mut out).unwrap();
        out.into_inner()
    }

    #[test]
    fn reads_files_and_symlinks() {
        let img = sample_image();
        let fs = read(&img, |_| Ok(())).unwrap();
        assert_eq!(fs.format, "SquashFS (le_v4_0)");
        let find = |p: &[u8]| fs.entries.iter().find(|e| e.path == p).unwrap();
        assert!(matches!(find(b"").kind, EntryKind::Dir));
        assert!(matches!(find(b"etc").kind, EntryKind::Dir));
        match &find(b"etc/passwd").kind {
            EntryKind::File(d) => assert_eq!(**d, b"root:x:0:0::/root:/bin/ash\n"),
            _ => panic!("not a file"),
        }
        assert_eq!(find(b"etc/passwd").meta.mode, 0o644);
        match &find(b"etc/resolv.conf").kind {
            EntryKind::Symlink(t) => assert_eq!(t, b"/tmp/resolv.conf"),
            _ => panic!("not a symlink"),
        }
    }

    #[test]
    fn limits_omit_files() {
        let img = sample_image();
        let data_len = b"root:x:0:0::/root:/bin/ash\n".len() as u64;
        let fs = read(&img, |n| {
            if n == data_len {
                Err("over the limit".into())
            } else {
                Ok(())
            }
        })
        .unwrap();
        let passwd = fs.entries.iter().find(|e| e.path == b"etc/passwd").unwrap();
        assert!(matches!(&passwd.kind, EntryKind::OverLimit(why) if why == "over the limit"));
    }

    #[test]
    fn inodes_are_paid_for_before_the_image_is_opened() {
        let img = sample_image();
        assert_eq!(inode_count(&img), Some(4));
        // not even the inodes fit
        let f = read(&img, |_| Err("used up".into())).err().unwrap();
        assert!(f.limit);
        assert_eq!(f.message, "4 files and directories: used up");
        // a forged count far beyond the budget
        let mut forged = img.clone();
        forged[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut left = 1u64 << 30;
        let f = read(&forged, |n| {
            left = left.checked_sub(n).ok_or("used up")?;
            Ok(())
        })
        .err()
        .unwrap();
        assert!(f.limit);
    }

    #[test]
    fn reading_stops_when_entries_use_up_the_budget() {
        let img = sample_image();
        // the inodes, and then room for about two entries
        let mut left = 4 * ENTRY_COST + 2 * ENTRY_COST + 100;
        let fs = read(&img, |n| {
            left = left.checked_sub(n).ok_or("used up")?;
            Ok(())
        })
        .unwrap();
        assert!(fs.entries.len() < 4);
        assert!(fs
            .stopped
            .unwrap()
            .starts_with("used up: reading stopped at entry"));
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(read(b"hsqs but not really a squashfs image", |_| Ok(())).is_err());
    }
}
