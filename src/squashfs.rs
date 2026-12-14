//! Opening SquashFS images found by --unpack, with backhand: the standard
//! format and the variants seen in router firmware (big endian, AVM,
//! Netgear, SquashFS 3 with LZMA, ...). Files are decompressed into memory.

use crate::image::{clean_path, Entry, EntryKind, Image, Meta};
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
pub fn read(data: &[u8], mut take: impl FnMut(u64) -> Result<(), String>) -> Result<Image, String> {
    let (variant, fs) = open_any(data)?;
    let mut entries = Vec::new();
    for node in fs.files() {
        let raw = node.fullpath.as_os_str().as_bytes();
        let h = node.header;
        let meta = Meta {
            mode: h.permissions & 0o7777,
            uid: h.uid,
            gid: h.gid,
            mtime: h.mtime,
        };
        let kind = match &node.inner {
            BackhandInnerNode::Dir => EntryKind::Dir,
            BackhandInnerNode::Symlink { link } => {
                EntryKind::Symlink(link.as_os_str().as_bytes().to_vec())
            }
            BackhandInnerNode::File(file) => match take(file.file_len() as u64) {
                Err(why) => EntryKind::OverLimit(why),
                Ok(()) => match fs.file_data(file) {
                    Ok(bytes) => EntryKind::File(bytes),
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
        match clean_path(raw) {
            Ok(path) => entries.push(Entry { path, meta, kind }),
            Err(why) => entries.push(Entry {
                path: raw.to_vec(),
                meta,
                kind: EntryKind::Omitted(why),
            }),
        }
    }
    Ok(Image {
        format: format!("SquashFS ({variant})"),
        entries,
        problems: Vec::new(),
    })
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
            EntryKind::File(d) => assert_eq!(d, b"root:x:0:0::/root:/bin/ash\n"),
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
        let fs = read(&img, |_| Err("over the limit".into())).unwrap();
        let passwd = fs.entries.iter().find(|e| e.path == b"etc/passwd").unwrap();
        assert!(matches!(&passwd.kind, EntryKind::OverLimit(why) if why == "over the limit"));
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(read(b"hsqs but not really a squashfs image", |_| Ok(())).is_err());
    }
}
