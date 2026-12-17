//! The contents of a file system image or archive found by --unpack
//! (SquashFS, cpio, tar), as a flat list of entries that unpack.rs turns
//! into a directory tree.

use std::sync::Arc;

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
    /// A file's data; shared by the hard links of a file, which are paid
    /// for once.
    File(Arc<Vec<u8>>),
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
    /// Why reading stopped early because of the memory limit, if it did.
    pub stopped: Option<String>,
}

/// Paths inside an image longer than this, in bytes, are not shown (Linux's
/// PATH_MAX; real images stay far below it).
pub const MAX_PATH_LEN: usize = 4096;
/// Nor are paths with more components than this.
pub const MAX_PATH_DEPTH: usize = 256;
/// Nor symlinks with a longer target.
pub const MAX_LINK_LEN: usize = 4096;
/// Memory an entry takes besides its path and data: the entry, its node in
/// the view and its place in the directory index (measured: under 400
/// bytes).
pub const ENTRY_COST: u64 = 512;
/// Memory a directory the view makes above an entry takes. Each component
/// of a path is paid for, as the archive may not list its directories.
pub const DIR_COST: u64 = 256;
/// Memory a problem takes besides its text (twice): two `String`s.
pub const PROBLEM_COST: u64 = 48;

/// Why a path is not shown.
#[derive(Debug, PartialEq, Eq)]
pub enum BadPath {
    /// It has `..` and would reach outside the image's directory.
    Outside(String),
    /// Longer or deeper than the limits above.
    TooLong(String),
}

/// A path inside an image made relative and plain: no leading `/` or `./`,
/// no `.` or empty components. A path with `..` would reach outside the
/// image's directory and is refused, and so is one longer than
/// [`MAX_PATH_LEN`] or deeper than [`MAX_PATH_DEPTH`].
pub fn clean_path(raw: &[u8]) -> Result<Vec<u8>, BadPath> {
    let shown = || String::from_utf8_lossy(&raw[..raw.len().min(200)]).into_owned();
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut len = 0;
    for c in raw.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                return Err(BadPath::Outside(format!(
                    "{}: path leads outside the archive",
                    shown()
                )))
            }
            c => {
                len += c.len() + 1;
                if parts.len() == MAX_PATH_DEPTH {
                    return Err(BadPath::TooLong(format!(
                        "{}...: path has more than {MAX_PATH_DEPTH} components (not shown)",
                        shown()
                    )));
                }
                if len > MAX_PATH_LEN + 1 {
                    return Err(BadPath::TooLong(format!(
                        "{}...: path is longer than {MAX_PATH_LEN} bytes (not shown)",
                        shown()
                    )));
                }
                parts.push(c);
            }
        }
    }
    Ok(parts.join(&b'/'))
}

/// A symlink to `target`, unless the target is too long to be one.
pub fn symlink(target: &[u8]) -> EntryKind {
    // no such link can be made: the image is damaged
    if target.is_empty() {
        EntryKind::Omitted("symlink without a target (not shown)".into())
    } else if target.len() > MAX_LINK_LEN {
        EntryKind::OverLimit(format!(
            "symlink target of {} bytes, longer than {MAX_LINK_LEN} (not shown)",
            target.len()
        ))
    } else {
        EntryKind::Symlink(target.to_vec())
    }
}

/// Collects the entries of an image as a parser reads them, paying for the
/// memory of each from the --unpack budget (`take`) before it is kept: a
/// small archive must not fill memory with entries that hold no data. When
/// the budget is used up, no more entries are kept and the parser should
/// stop ([`Builder::stopped`]).
pub struct Builder<T> {
    pub entries: Vec<Entry>,
    problems: Vec<String>,
    /// Problems not kept once the budget ran out, and why.
    lost: Option<(u64, String)>,
    stopped: Option<String>,
    take: T,
}

impl<T: FnMut(u64) -> Result<(), String>> Builder<T> {
    pub fn new(take: T) -> Self {
        Builder {
            entries: Vec::new(),
            problems: Vec::new(),
            lost: None,
            stopped: None,
            take,
        }
    }

    /// Say what went wrong. A problem is held twice (here and in the note
    /// of what is not shown) and paid for so; past the budget it is only
    /// counted, and the image says how many were not kept.
    pub fn problem(&mut self, message: String) {
        if let Some((n, _)) = &mut self.lost {
            *n += 1;
            return;
        }
        match (self.take)(PROBLEM_COST + 2 * message.len() as u64) {
            Ok(()) => self.problems.push(message),
            Err(why) => self.lost = Some((1, why)),
        }
    }

    pub fn has_problems(&self) -> bool {
        !self.problems.is_empty() || self.lost.is_some()
    }

    /// Ask for `n` bytes of file data.
    pub fn take(&mut self, n: u64) -> Result<(), String> {
        (self.take)(n)
    }

    /// Pay for `n` bytes the parser holds for the next entry (its metadata,
    /// stored at `raw`); false: the budget ran out, read no further.
    pub fn hold(&mut self, n: u64, raw: &[u8]) -> bool {
        if let Err(why) = (self.take)(n) {
            self.stopped = Some(format!(
                "{why}: reading stopped at entry {} ({}), whose metadata takes {n} bytes; the \
                 entries after it are not shown",
                self.entries.len() + 1,
                String::from_utf8_lossy(&raw[..raw.len().min(256)])
            ));
            return false;
        }
        true
    }

    /// Whether the budget ran out: the parser should read no further.
    pub fn stopped(&self) -> bool {
        self.stopped.is_some()
    }

    /// Add the entry stored at `raw` (cleaned here). Returns whether it was
    /// added; it is not when reading has stopped, or stops now.
    pub fn push(&mut self, raw: &[u8], meta: Meta, kind: EntryKind) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        let (path, kind) = match clean_path(raw) {
            Ok(path) => (path, kind),
            // keep only the start of a path that is not shown
            Err(BadPath::Outside(why)) => (shorten(raw), EntryKind::Omitted(why)),
            Err(BadPath::TooLong(why)) => (shorten(raw), EntryKind::OverLimit(why)),
        };
        let dirs = path.iter().filter(|&&b| b == b'/').count() as u64;
        let link = match &kind {
            EntryKind::Symlink(t) => t.len() as u64,
            _ => 0,
        };
        let cost = ENTRY_COST + DIR_COST * dirs + 2 * path.len() as u64 + link;
        if let Err(why) = (self.take)(cost) {
            self.stopped = Some(format!(
                "{why}: reading stopped at entry {} ({}); the entries after it are not shown",
                self.entries.len() + 1,
                String::from_utf8_lossy(&path)
            ));
            return false;
        }
        self.entries.push(Entry { path, meta, kind });
        true
    }

    pub fn finish(mut self, format: String) -> Image {
        if let Some((n, why)) = self.lost {
            self.problems
                .push(format!("{n} more problems not kept: {why}"));
        }
        Image {
            format,
            entries: self.entries,
            problems: self.problems,
            stopped: self.stopped,
        }
    }
}

fn shorten(raw: &[u8]) -> Vec<u8> {
    raw[..raw.len().min(MAX_PATH_LEN)].to_vec()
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
        assert!(matches!(
            clean_path(b"etc/../../x"),
            Err(BadPath::Outside(_))
        ));
    }

    #[test]
    fn deep_and_long_paths_are_refused() {
        let deep = "a/".repeat(MAX_PATH_DEPTH) + "f";
        assert!(matches!(
            clean_path(deep.as_bytes()),
            Err(BadPath::TooLong(_))
        ));
        let ok = "a/".repeat(MAX_PATH_DEPTH - 1) + "f";
        assert_eq!(clean_path(ok.as_bytes()).unwrap(), ok.as_bytes());
        let long = "x".repeat(MAX_PATH_LEN + 1);
        assert!(matches!(
            clean_path(long.as_bytes()),
            Err(BadPath::TooLong(_))
        ));
        assert!(clean_path("x".repeat(MAX_PATH_LEN).as_bytes()).is_ok());
        // a huge path is refused without being split up whole
        let huge = "a/".repeat(10_000_000);
        assert!(matches!(
            clean_path(huge.as_bytes()),
            Err(BadPath::TooLong(_))
        ));
    }

    #[test]
    fn entries_are_paid_for_and_stop_at_the_limit() {
        let mut left = 3 * ENTRY_COST;
        let mut b = Builder::new(|n: u64| {
            left = left.checked_sub(n).ok_or("used up")?;
            Ok(())
        });
        let meta = Meta::default();
        assert!(b.push(b"a", meta, EntryKind::Dir));
        assert!(b.push(b"b", meta, EntryKind::Dir));
        // a/b/c pays for its two directories too
        assert!(!b.push(b"a/b/c", meta, EntryKind::Dir));
        assert!(b.stopped());
        assert!(!b.push(b"d", meta, EntryKind::Dir));
        let img = b.finish("test".into());
        assert_eq!(img.entries.len(), 2);
        assert!(img
            .stopped
            .unwrap()
            .contains("reading stopped at entry 3 (a/b/c)"));
    }

    #[test]
    fn long_symlink_targets_are_not_kept() {
        assert!(matches!(symlink(b"/bin/busybox"), EntryKind::Symlink(_)));
        assert!(matches!(
            symlink(&[b'x'; MAX_LINK_LEN + 1]),
            EntryKind::OverLimit(_)
        ));
    }

    #[test]
    fn problems_are_paid_for_and_then_only_counted() {
        let asked = std::cell::RefCell::new(Vec::new());
        let mut b = Builder::new(|n| {
            asked.borrow_mut().push(n);
            match asked.borrow().len() {
                1 => Ok(()),
                _ => Err("over --unpack-mem-mib".to_string()),
            }
        });
        for i in 0..1000 {
            b.problem(format!("p{i:03}"));
        }
        assert!(b.has_problems());
        let img = b.finish("test".into());
        // the first paid for, the next refused: only counted from then on
        assert_eq!(*asked.borrow(), [PROBLEM_COST + 8; 2]);
        assert_eq!(
            img.problems,
            ["p000", "999 more problems not kept: over --unpack-mem-mib"]
        );
    }

    #[test]
    fn a_symlink_without_a_target_is_not_shown() {
        assert!(matches!(symlink(b""), EntryKind::Omitted(_)));
    }
}
