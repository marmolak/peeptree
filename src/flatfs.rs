//! The read-only FUSE filesystem over a [`Tree`]: the flat root with every
//! file, and the virtual directories made by --unpack.

use crate::tree::{Data, FsMeta, Kind, Tree};
use crate::walk::Found;
use fuser::{
    AccessFlags, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, KernelConfig, LockOwner, OpenAccMode, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyXattr, Request,
};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Content never changes while mounted, so the kernel may cache for long.
const TTL: Duration = Duration::from_secs(24 * 3600);

/// An open file: the original, and which part of it this node shows.
struct Open {
    file: File,
    base: u64,
    len: u64,
}

impl Open {
    /// Up to `size` bytes at `offset` of the part this handle shows.
    fn read(&self, offset: u64, size: u32) -> io::Result<Vec<u8>> {
        let want = (size as u64).min(self.len.saturating_sub(offset)) as usize;
        let mut buf = vec![0u8; want];
        let n = crate::ro::read_full_at(&self.file, &mut buf, self.base + offset)?;
        buf.truncate(n);
        Ok(buf)
    }
}

pub struct FlatFs {
    tree: Tree,
    handles: Mutex<HashMap<u64, Arc<Open>>>,
    next_fh: AtomicU64,
    mounted_at: SystemTime,
}

impl FlatFs {
    pub fn new(tree: Tree) -> Self {
        Self {
            tree,
            handles: Mutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            mounted_at: SystemTime::now(),
        }
    }

    /// Extended attributes: where a file's data comes from, so that a part
    /// can be traced without the manifest (`xattr -l`, `getfattr -d`).
    fn xattrs(&self, idx: usize) -> Vec<(&'static str, Vec<u8>)> {
        let mut out = Vec::new();
        let Some(f) = self.tree.source(idx) else {
            return out;
        };
        out.push((
            "user.peeptree.source",
            f.path.as_os_str().as_bytes().to_vec(),
        ));
        match &self.tree.nodes[idx].kind {
            Kind::File(f) => {
                if let Some(t) = f.content {
                    out.push(("user.peeptree.content_type", t.mime_type().into()));
                }
            }
            Kind::Slice {
                container,
                offset,
                len,
                description,
            } => {
                // a part of a decompressed stream is not in the source file
                if let Kind::Blob { .. } = self.tree.nodes[*container].kind {
                    out.push(("user.peeptree.cut_from", self.tree.path(*container)));
                }
                out.push(("user.peeptree.offset", offset.to_string().into_bytes()));
                out.push(("user.peeptree.length", len.to_string().into_bytes()));
                out.push((
                    "user.peeptree.description",
                    description.clone().into_bytes(),
                ));
            }
            Kind::Blob {
                container,
                description,
                ..
            } => {
                // decompressed data, a UBI volume, device tree source
                out.push(("user.peeptree.derived_from", self.tree.path(*container)));
                out.push((
                    "user.peeptree.description",
                    description.clone().into_bytes(),
                ));
            }
            Kind::FsFile { fs_path, .. } | Kind::Symlink { fs_path, .. } => {
                if let Some(image) = self.image_of(idx) {
                    out.push(("user.peeptree.in_image", self.tree.path(image)));
                }
                let mut p = b"/".to_vec();
                p.extend_from_slice(fs_path);
                out.push(("user.peeptree.path_in_image", p));
            }
            Kind::Note { .. } | Kind::Dir { .. } => {}
        }
        out
    }

    /// The SquashFS image (a part) a file or symlink comes from.
    fn image_of(&self, idx: usize) -> Option<usize> {
        match self.tree.nodes[idx].kind {
            Kind::FsFile { container, .. } | Kind::Symlink { container, .. } => Some(container),
            _ => None,
        }
    }

    fn idx(&self, ino: INodeNo) -> Option<usize> {
        let i = ino.0.checked_sub(1)? as usize;
        (i < self.tree.nodes.len()).then_some(i)
    }

    fn attr(&self, idx: usize) -> FileAttr {
        let ino = ino_of(idx);
        match &self.tree.nodes[idx].kind {
            Kind::File(f) => file_attr(ino, &f.meta, f.meta.len()),
            Kind::FsFile { data, meta, .. } => {
                fs_attr(ino, meta, data.len() as u64, FileType::RegularFile)
            }
            Kind::Symlink { target, meta, .. } => {
                fs_attr(ino, meta, target.len() as u64, FileType::Symlink)
            }
            Kind::Dir {
                meta: Some(meta), ..
            } => fs_attr(ino, meta, 0, FileType::Directory),
            Kind::Slice { .. } | Kind::Blob { .. } | Kind::Note { .. } => {
                // times and owner of the source file the data comes from
                let meta = &self.tree.source(idx).expect("data of a file").meta;
                let len = self.tree.data(idx).map_or(0, |d| d.len());
                file_attr(ino, meta, len)
            }
            Kind::Dir { of: None, .. } => self.dir_attr(ino, None),
            Kind::Dir { of: Some(of), .. } => {
                self.dir_attr(ino, self.tree.source(*of).map(|f| &f.meta))
            }
        }
    }

    /// The root has the mount's time and owner; an .unpacked directory those
    /// of the file it unpacks.
    fn dir_attr(&self, ino: INodeNo, like: Option<&Metadata>) -> FileAttr {
        let (time, uid, gid) = match like {
            Some(m) => (ts(m.mtime(), m.mtime_nsec()), m.uid(), m.gid()),
            None => (self.mounted_at, unsafe { libc::getuid() }, unsafe {
                libc::getgid()
            }),
        };
        FileAttr {
            ino,
            size: 0,
            blocks: 0,
            atime: time,
            mtime: time,
            ctime: time,
            crtime: time,
            kind: FileType::Directory,
            perm: 0o555,
            nlink: 2,
            uid,
            gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
}

/// Up to `size` bytes at `offset` of data held in memory.
fn mem_read(bytes: &[u8], offset: u64, size: u32) -> &[u8] {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    let end = start.saturating_add(size as usize).min(bytes.len());
    &bytes[start..end]
}

/// Size query (size 0), the value, or ERANGE when it does not fit.
fn xattr_reply(value: &[u8], size: u32, reply: ReplyXattr) {
    if size == 0 {
        reply.size(value.len() as u32)
    } else if value.len() <= size as usize {
        reply.data(value)
    } else {
        reply.error(Errno::ERANGE)
    }
}

fn ino_of(idx: usize) -> INodeNo {
    INodeNo(idx as u64 + 1)
}

fn ts(sec: i64, nsec: i64) -> SystemTime {
    let frac = Duration::from_nanos(nsec as u64);
    if sec >= 0 {
        UNIX_EPOCH + Duration::from_secs(sec as u64) + frac
    } else {
        UNIX_EPOCH - Duration::from_secs(sec.unsigned_abs()) + frac
    }
}

/// Attributes of an entry of a SquashFS image, from what the image records.
fn fs_attr(ino: INodeNo, m: &FsMeta, size: u64, kind: FileType) -> FileAttr {
    let time = UNIX_EPOCH + Duration::from_secs(m.mtime as u64);
    let perm = match kind {
        // directories must stay searchable for the view to be browsable
        FileType::Directory => 0o555,
        FileType::Symlink => 0o444,
        _ => m.mode & 0o444,
    };
    FileAttr {
        ino,
        size,
        blocks: size.div_ceil(512),
        atime: time,
        mtime: time,
        ctime: time,
        crtime: time,
        kind,
        perm,
        nlink: if kind == FileType::Directory { 2 } else { 1 },
        uid: m.uid,
        gid: m.gid,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

/// Attributes of a file shown with `size` bytes of the original `m`.
fn file_attr(ino: INodeNo, m: &Metadata, size: u64) -> FileAttr {
    let mtime = ts(m.mtime(), m.mtime_nsec());
    FileAttr {
        ino,
        size,
        blocks: size.div_ceil(512),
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
            "peeptree: {} changed since the scan, refusing to serve it",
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
        if self.tree.fold_case() {
            let _ = _config.add_capabilities(fuser::InitFlags::FUSE_CASE_INSENSITIVE);
        }
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(parent) = self.idx(parent) else {
            return reply.error(Errno::ENOENT);
        };
        match self.tree.child(parent, name.as_bytes()) {
            Some(i) => reply.entry(&TTL, &self.attr(i), Generation(0)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.idx(ino) {
            Some(i) => reply.attr(&TTL, &self.attr(i)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        match self.idx(ino).map(|i| &self.tree.nodes[i].kind) {
            Some(Kind::Symlink { target, .. }) => reply.data(target),
            Some(_) => reply.error(Errno::EINVAL),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        match self.idx(ino).map(|i| &self.tree.nodes[i].kind) {
            Some(Kind::Dir { .. }) => reply.opened(FileHandle(0), FopenFlags::empty()),
            Some(_) => reply.error(Errno::ENOTDIR),
            None => reply.error(Errno::ENOENT),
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
        let Some(idx) = self.idx(ino) else {
            return reply.error(Errno::ENOENT);
        };
        let Kind::Dir { children, .. } = &self.tree.nodes[idx].kind else {
            return reply.error(Errno::ENOTDIR);
        };
        let parent = self.tree.nodes[idx].parent;
        let total = children.len() + 2;
        for pos in offset as usize..total {
            let next = (pos + 1) as u64;
            let full = match pos {
                0 => reply.add(ino, next, FileType::Directory, "."),
                1 => reply.add(ino_of(parent), next, FileType::Directory, ".."),
                _ => {
                    let child = children[pos - 2];
                    let kind = match self.tree.nodes[child].kind {
                        Kind::Dir { .. } => FileType::Directory,
                        Kind::Symlink { .. } => FileType::Symlink,
                        _ => FileType::RegularFile,
                    };
                    reply.add(ino_of(child), next, kind, &self.tree.nodes[child].name)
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
        let Some(idx) = self.idx(ino) else {
            return reply.error(Errno::ENOENT);
        };
        if !matches!(flags.acc_mode(), OpenAccMode::O_RDONLY) {
            return reply.error(Errno::EROFS);
        }
        let (found, base, len) = match self.tree.data(idx) {
            None => return reply.error(Errno::EISDIR),
            // In memory: read straight from the tree, no handle needed.
            Some(Data::Mem(_)) => return reply.opened(FileHandle(0), FopenFlags::empty()),
            Some(Data::File { found, offset, len }) => (found, offset, len),
        };
        match open_verified(found) {
            Ok(file) => {
                let fh = self.next_fh.fetch_add(1, Relaxed);
                let open = Arc::new(Open { file, base, len });
                self.handles.lock().unwrap().insert(fh, open);
                reply.opened(FileHandle(fh), FopenFlags::empty());
            }
            Err(e) => reply.error(Errno::from(e)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        if fh.0 == 0 {
            return match self.idx(ino).and_then(|i| self.tree.data(i)) {
                Some(Data::Mem(bytes)) => reply.data(mem_read(bytes, offset, size)),
                _ => reply.error(Errno::EBADF),
            };
        }
        let Some(open) = self.handles.lock().unwrap().get(&fh.0).cloned() else {
            return reply.error(Errno::EBADF);
        };
        // Serve reads on the thread pool so thumbnailers can read many files at once.
        rayon::spawn(move || match open.read(offset, size) {
            Ok(data) => reply.data(&data),
            Err(e) => reply.error(Errno::from(e)),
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
        if self.idx(ino).is_none() {
            reply.error(Errno::ENOENT)
        } else if mask.contains(AccessFlags::W_OK) {
            reply.error(Errno::EROFS)
        } else {
            reply.ok()
        }
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let Some(idx) = self.idx(ino) else {
            return reply.error(Errno::ENOENT);
        };
        let attrs = self.xattrs(idx);
        let Some((_, value)) = attrs.iter().find(|(n, _)| n.as_bytes() == name.as_bytes()) else {
            return reply.error(Errno::NO_XATTR);
        };
        xattr_reply(value, size, reply);
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let Some(idx) = self.idx(ino) else {
            return reply.error(Errno::ENOENT);
        };
        let mut names = Vec::new();
        for (n, _) in self.xattrs(idx) {
            names.extend_from_slice(n.as_bytes());
            names.push(0);
        }
        xattr_reply(&names, size, reply);
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let files = self.tree.nodes.len() as u64;
        reply.statfs(0, 0, 0, files, 0, 4096, 255, 4096);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::ROOT;

    #[test]
    fn reads_stay_inside_the_part() {
        let path = std::env::temp_dir().join(format!("peeptree-test-{}", std::process::id()));
        std::fs::write(&path, b"0123456789").unwrap();
        let open = Open {
            file: File::open(&path).unwrap(),
            base: 2,
            len: 5,
        };
        std::fs::remove_file(&path).unwrap();
        assert_eq!(open.read(0, 100).unwrap(), b"23456");
        assert_eq!(open.read(3, 100).unwrap(), b"56");
        assert_eq!(open.read(1, 2).unwrap(), b"34");
        assert_eq!(open.read(5, 100).unwrap(), b"");
        assert_eq!(open.read(99, 100).unwrap(), b"");
    }

    #[test]
    fn memory_reads_stay_inside() {
        assert_eq!(mem_read(b"0123456789", 2, 3), b"234");
        assert_eq!(mem_read(b"0123456789", 8, 100), b"89");
        assert_eq!(mem_read(b"0123456789", 10, 1), b"");
        assert_eq!(mem_read(b"0123456789", u64::MAX, 1), b"");
    }

    #[test]
    fn root_is_inode_one() {
        let fs = FlatFs::new(Tree::new(false));
        assert_eq!(fs.idx(INodeNo(1)), Some(ROOT));
        assert_eq!(fs.idx(INodeNo(0)), None);
        assert_eq!(fs.idx(INodeNo(2)), None);
        assert!(matches!(fs.tree.nodes[ROOT].kind, Kind::Dir { .. }));
        assert_eq!(fs.attr(ROOT).kind, FileType::Directory);
    }
}
