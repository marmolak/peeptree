//! The contents of a file system image or archive found by --unpack
//! (SquashFS, cpio, tar), as a flat list of entries that unpack.rs turns
//! into a directory tree.

/// Owner, permission bits and mtime of an entry, as stored in the image.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// Permission bits only (no file type).
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
}

pub enum EntryKind {
    Dir,
    File(Vec<u8>),
    Symlink(Vec<u8>),
    /// A device, FIFO or socket: listed, not shown as a file.
    Special(String),
    /// An entry that is not shown because of an error or a bad path, and why.
    Omitted(String),
    /// A file not read because of a memory or size limit, and which.
    OverLimit(String),
}

pub struct Entry {
    /// Path inside the image, cleaned by [`clean_path`]; empty for the root.
    pub path: Vec<u8>,
    pub meta: Meta,
    pub kind: EntryKind,
}

pub struct Image {
    /// What read it, e.g. "SquashFS (le_v4_0)" or "cpio (newc)".
    pub format: String,
    pub entries: Vec<Entry>,
    /// What went wrong while reading, when the entries read before it are
    /// still worth showing (a truncated archive).
    pub problems: Vec<String>,
}

/// A path inside an image made relative and plain: no leading `/` or `./`,
/// no `.` or empty components. A path with `..` would reach outside the
/// image's directory and is refused.
pub fn clean_path(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for c in raw.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                return Err(format!(
                    "{}: path leads outside the archive",
                    String::from_utf8_lossy(raw)
                ))
            }
            c => parts.push(c),
        }
    }
    Ok(parts.join(&b'/'))
}

/// Split the file type bits of a Unix mode (as in cpio and tar) into what
/// kind of entry it is; the data of files and symlinks is filled in by the
/// caller.
pub fn special_kind(mode: u32) -> Option<String> {
    Some(match mode & 0o170000 {
        0o020000 => "character device".into(),
        0o060000 => "block device".into(),
        0o010000 => "FIFO".into(),
        0o140000 => "socket".into(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_cleaned() {
        assert_eq!(clean_path(b"./etc/passwd").unwrap(), b"etc/passwd");
        assert_eq!(clean_path(b"/etc//config/").unwrap(), b"etc/config");
        assert_eq!(clean_path(b".").unwrap(), b"");
        assert!(clean_path(b"etc/../../x").is_err());
    }
}
