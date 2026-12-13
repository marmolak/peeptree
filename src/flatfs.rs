//! The read-only FUSE filesystem: one root directory containing every file.

use crate::naming::fold;
use crate::walk::Found;
use fuser::{
    AccessFlags, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, KernelConfig, LockOwner, OpenAccMode, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, Request,
};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ROOT: INodeNo = INodeNo(1);
/// Content never changes while mounted, so the kernel may cache for long.
const TTL: Duration = Duration::from_secs(24 * 3600);

pub struct Entry {
    pub name: OsString,
    pub found: Found,
}

pub struct FlatFs {
    entries: Vec<Entry>,
    index: HashMap<Vec<u8>, usize>,
    fold_case: bool,
    handles: Mutex<HashMap<u64, Arc<File>>>,
    next_fh: AtomicU64,
    root_attr: FileAttr,
}

impl FlatFs {
    pub fn new(entries: Vec<Entry>, fold_case: bool) -> Self {
        let index = entries
            .iter()
            .enumerate()
            .map(|(i, e)| (fold(e.name.as_bytes(), fold_case), i))
            .collect();
        let now = SystemTime::now();
        let root_attr = FileAttr {
            ino: ROOT,
            size: 0,
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind: FileType::Directory,
            perm: 0o555,
            nlink: 2,
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            rdev: 0,
            blksize: 4096,
            flags: 0,
        };
        Self {
            entries,
            index,
            fold_case,
            handles: Mutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            root_attr,
        }
    }

    fn idx(&self, ino: INodeNo) -> Option<usize> {
        let i = ino.0.checked_sub(2)? as usize;
        (i < self.entries.len()).then_some(i)
    }
}

fn ino_of(i: usize) -> INodeNo {
    INodeNo(i as u64 + 2)
}

fn ts(sec: i64, nsec: i64) -> SystemTime {
    let frac = Duration::from_nanos(nsec as u64);
    if sec >= 0 {
        UNIX_EPOCH + Duration::from_secs(sec as u64) + frac
    } else {
        UNIX_EPOCH - Duration::from_secs(sec.unsigned_abs()) + frac
    }
}

fn file_attr(ino: INodeNo, m: &Metadata) -> FileAttr {
    let mtime = ts(m.mtime(), m.mtime_nsec());
    FileAttr {
        ino,
        size: m.len(),
        blocks: m.blocks(),
        atime: ts(m.atime(), m.atime_nsec()),
        mtime,
        ctime: ts(m.ctime(), m.ctime_nsec()),
        crtime: m.created().unwrap_or(mtime),
        kind: FileType::RegularFile,
        // read bits only: nothing can be written or executed from the view;
        // the original mode is in the manifest
        perm: (m.mode() & 0o444) as u16,
        nlink: 1,
        uid: m.uid(),
        gid: m.gid(),
        rdev: 0,
        blksize: m.blksize() as u32,
        flags: 0,
    }
}

/// Open the original read-only and make sure it is still the file we scanned.
fn open_verified(f: &Found) -> io::Result<File> {
    let file = crate::ro::open_readonly(&f.path)?;
    let now = file.metadata()?;
    let then = &f.meta;
    let same = now.dev() == then.dev()
        && now.ino() == then.ino()
        && now.len() == then.len()
        && (now.mtime(), now.mtime_nsec()) == (then.mtime(), then.mtime_nsec())
        && (now.ctime(), now.ctime_nsec()) == (then.ctime(), then.ctime_nsec());
    if !same {
        eprintln!(
            "flatmount: {} changed since the scan, refusing to serve it",
            f.path.display()
        );
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    Ok(file)
}

impl Filesystem for FlatFs {
    fn init(&mut self, _req: &Request, _config: &mut KernelConfig) -> io::Result<()> {
        // macOS: tell the kernel lookups are case-insensitive when ours are,
        // so Finder and the name cache agree with our collision handling.
        #[cfg(target_os = "macos")]
        if self.fold_case {
            let _ = _config.add_capabilities(fuser::InitFlags::FUSE_CASE_INSENSITIVE);
        }
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if parent != ROOT {
            return reply.error(Errno::ENOENT);
        }
        match self.index.get(&fold(name.as_bytes(), self.fold_case)) {
            Some(&i) => reply.entry(
                &TTL,
                &file_attr(ino_of(i), &self.entries[i].found.meta),
                Generation(0),
            ),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        if ino == ROOT {
            return reply.attr(&TTL, &self.root_attr);
        }
        match self.idx(ino) {
            Some(i) => reply.attr(&TTL, &file_attr(ino, &self.entries[i].found.meta)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        if ino == ROOT {
            reply.opened(FileHandle(0), FopenFlags::empty())
        } else {
            reply.error(Errno::ENOTDIR)
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        if ino != ROOT {
            return reply.error(Errno::ENOTDIR);
        }
        let total = self.entries.len() + 2;
        for pos in offset as usize..total {
            let next = (pos + 1) as u64;
            let full = match pos {
                0 => reply.add(ROOT, next, FileType::Directory, "."),
                1 => reply.add(ROOT, next, FileType::Directory, ".."),
                _ => {
                    let i = pos - 2;
                    reply.add(
                        ino_of(i),
                        next,
                        FileType::RegularFile,
                        &self.entries[i].name,
                    )
                }
            };
            if full {
                break;
            }
        }
        reply.ok();
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let Some(i) = self.idx(ino) else {
            return reply.error(Errno::ENOENT);
        };
        if !matches!(flags.acc_mode(), OpenAccMode::O_RDONLY) {
            return reply.error(Errno::EROFS);
        }
        match open_verified(&self.entries[i].found) {
            Ok(file) => {
                let fh = self.next_fh.fetch_add(1, Relaxed);
                self.handles.lock().unwrap().insert(fh, Arc::new(file));
                reply.opened(FileHandle(fh), FopenFlags::empty());
            }
            Err(e) => reply.error(Errno::from(e)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let Some(file) = self.handles.lock().unwrap().get(&fh.0).cloned() else {
            return reply.error(Errno::EBADF);
        };
        // Serve reads on the thread pool so thumbnailers can read many files at once.
        rayon::spawn(move || {
            let mut buf = vec![0u8; size as usize];
            match crate::ro::read_full_at(&file, &mut buf, offset) {
                Ok(n) => reply.data(&buf[..n]),
                Err(e) => reply.error(Errno::from(e)),
            }
        });
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.handles.lock().unwrap().remove(&fh.0);
        reply.ok();
    }

    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        if ino != ROOT && self.idx(ino).is_none() {
            reply.error(Errno::ENOENT)
        } else if mask.contains(AccessFlags::W_OK) {
            reply.error(Errno::EROFS)
        } else {
            reply.ok()
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let files = self.entries.len() as u64 + 1;
        reply.statfs(0, 0, 0, files, 0, 4096, 255, 4096);
    }
}
