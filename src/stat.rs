//! What peeptree keeps of a source file's `stat`: only the fields it shows
//! or checks, in a form that fits in a database row. Its accessors are named
//! like `std::os::unix::fs::MetadataExt`'s.

use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub blocks: u64,
    pub blksize: u64,
    /// (seconds, nanoseconds) since the epoch.
    pub atime: (i64, u32),
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
    /// Birth time, where the system has one.
    pub crtime: Option<(i64, u32)>,
}

impl Stat {
    pub fn from_metadata(m: &Metadata) -> Self {
        let crtime = m
            .created()
            .ok()
            .map(|t| match t.duration_since(UNIX_EPOCH) {
                Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
                Err(e) => {
                    let d = e.duration();
                    // before 1970: whole seconds back, nanoseconds forward
                    let (s, n) = (d.as_secs() as i64, d.subsec_nanos());
                    if n == 0 {
                        (-s, 0)
                    } else {
                        (-s - 1, 1_000_000_000 - n)
                    }
                }
            });
        Stat {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            nlink: m.nlink(),
            uid: m.uid(),
            gid: m.gid(),
            size: m.len(),
            blocks: m.blocks(),
            blksize: m.blksize(),
            atime: (m.atime(), m.atime_nsec() as u32),
            mtime: (m.mtime(), m.mtime_nsec() as u32),
            ctime: (m.ctime(), m.ctime_nsec() as u32),
            crtime,
        }
    }

    pub fn len(&self) -> u64 {
        self.size
    }
    pub fn dev(&self) -> u64 {
        self.dev
    }
    pub fn ino(&self) -> u64 {
        self.ino
    }
    pub fn mode(&self) -> u32 {
        self.mode
    }
    pub fn nlink(&self) -> u64 {
        self.nlink
    }
    pub fn uid(&self) -> u32 {
        self.uid
    }
    pub fn gid(&self) -> u32 {
        self.gid
    }
    pub fn blksize(&self) -> u64 {
        self.blksize
    }
    pub fn atime(&self) -> i64 {
        self.atime.0
    }
    pub fn atime_nsec(&self) -> i64 {
        self.atime.1 as i64
    }
    pub fn mtime(&self) -> i64 {
        self.mtime.0
    }
    pub fn mtime_nsec(&self) -> i64 {
        self.mtime.1 as i64
    }
    pub fn ctime(&self) -> i64 {
        self.ctime.0
    }
    pub fn ctime_nsec(&self) -> i64 {
        self.ctime.1 as i64
    }
    pub fn created(&self) -> Option<SystemTime> {
        let (s, n) = self.crtime?;
        let base = if s >= 0 {
            UNIX_EPOCH + std::time::Duration::from_secs(s as u64)
        } else {
            UNIX_EPOCH - std::time::Duration::from_secs(s.unsigned_abs())
        };
        Some(base + std::time::Duration::from_nanos(n as u64))
    }

    /// Whether `now` is the same file, unchanged since this snapshot.
    pub fn same_file(&self, now: &Metadata) -> bool {
        now.dev() == self.dev
            && now.ino() == self.ino
            && now.len() == self.size
            && (now.mtime(), now.mtime_nsec() as u32) == self.mtime
            && (now.ctime(), now.ctime_nsec() as u32) == self.ctime
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_what_matters() {
        let m = std::fs::metadata("/").unwrap();
        let s = Stat::from_metadata(&m);
        assert_eq!((s.dev(), s.ino(), s.len()), (m.dev(), m.ino(), m.len()));
        assert_eq!(s.mtime_nsec(), m.mtime_nsec());
        assert!(s.same_file(&m));
    }
}
