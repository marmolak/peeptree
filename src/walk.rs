//! Parallel recursive scan of the source tree. Never follows symlinks.

use crate::errlog::{self, Log};
use crate::filter::{self, ExtFilter, MatchMode};
use crate::guard::AtimeGuard;
use crate::stat::Stat;
use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

/// How many files a directory hands on at a time: a directory of millions
/// of files is never held whole.
pub const BATCH: usize = 4096;

/// And at most about this many bytes of them: paths can be long, and the
/// store queues a few batches.
pub const BATCH_BYTES: usize = 1 << 20;

/// Directories waiting to be read, at most (about 230 bytes each), with no
/// exception. Past this a directory is read where it is found, by the
/// thread that found it, so a tree of millions of directories (empty ones
/// too) does not pile up work, whatever the number of threads.
///
/// Read so, directories nest: each holds one open and a [`walk_dir`] on the
/// stack. How deep is bounded by the system, as a path too long to open
/// (PATH_MAX, 4096 bytes on Linux) ends it: at most about 2048 levels of
/// one-letter names. The threads get a stack for that ([`STACK_SIZE`]),
/// and the limit on open files is raised as far as it may be; should a
/// directory still not open, that is an error of the scan, said.
pub const WAITING_DIRS: usize = 1 << 16;

/// Stack of a scanner thread: room for [`walk_dir`] nested as deep as a
/// path can go (reserved, not used, unless a tree is that deep).
pub const STACK_SIZE: usize = 64 << 20;

/// How a scan holds what it finds and has yet to do.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    /// Files and bytes a directory hands on at a time.
    pub batch: usize,
    pub batch_bytes: usize,
    /// Directories waiting to be read.
    pub waiting_dirs: usize,
}

pub(crate) const LIMITS: Limits = Limits {
    batch: BATCH,
    batch_bytes: BATCH_BYTES,
    waiting_dirs: WAITING_DIRS,
};

/// The memory a found file holds.
fn cost(f: &Found) -> usize {
    std::mem::size_of::<Found>() + f.path.as_os_str().len() + f.rel.as_os_str().len()
}

/// Where found files go instead of the result (the store); false stops the
/// scan (the store failed, there is no point in going on).
pub type Sink<'a> = &'a (dyn Fn(Vec<Found>) -> bool + Sync);

#[derive(Clone)]
pub struct Found {
    /// Absolute path of the original file.
    pub path: PathBuf,
    /// Path relative to the scanned root.
    pub rel: PathBuf,
    /// lstat snapshot taken during the scan.
    pub meta: Stat,
    /// Type recognised from the content (only when matching by content or
    /// with --add-ext).
    pub content: Option<infer::Type>,
}

#[derive(Default)]
pub struct Stats {
    pub dirs: u64,
    pub symlinks: u64,
    pub special: u64,
    pub other_fs: u64,
    /// Regular files left out by the filter.
    pub filtered: u64,
    /// Files selected by content although their name does not match.
    pub content_only: u64,
    /// The most directories that waited to be read at once.
    #[cfg_attr(not(test), allow(dead_code))]
    pub waiting_peak: u64,
}

/// Something that could not be scanned: the path, and what was lost and why.
pub struct ScanError {
    pub path: PathBuf,
    pub message: String,
}

impl errlog::Record for ScanError {
    fn put(&self, w: &mut dyn io::Write) -> io::Result<()> {
        errlog::put_bytes(w, self.path.as_os_str().as_bytes())?;
        errlog::put_bytes(w, self.message.as_bytes())
    }

    fn get(r: &mut dyn io::Read) -> io::Result<Self> {
        Ok(ScanError {
            path: PathBuf::from(std::ffi::OsString::from_vec(errlog::get_bytes(r)?)),
            message: errlog::get_string(r)?,
        })
    }

    fn lost(message: String) -> Self {
        ScanError {
            path: PathBuf::new(),
            message,
        }
    }
}

pub struct WalkResult {
    pub files: Vec<Found>,
    pub errors: Log<ScanError>,
    pub stats: Stats,
}

struct Ctx<'a> {
    root: &'a Path,
    one_fs: bool,
    filter: Option<&'a ExtFilter>,
    mode: MatchMode,
    add_ext: bool,
    guard: &'a AtimeGuard,
    files: Mutex<Vec<Found>>,
    /// Where found files go instead of `files` (the SQLite store).
    sink: Option<Sink<'a>>,
    /// The sink said stop: read nothing more.
    stop: AtomicBool,
    limits: Limits,
    /// Directories waiting to be read, and the most at once.
    waiting: AtomicU64,
    waiting_peak: AtomicU64,
    errors: Mutex<Log<ScanError>>,
    dirs: AtomicU64,
    symlinks: AtomicU64,
    special: AtomicU64,
    other_fs: AtomicU64,
    filtered: AtomicU64,
    content_only: AtomicU64,
    /// Tests: the listing tells no types.
    #[cfg(test)]
    blind_listing: bool,
}

impl Ctx<'_> {
    /// The type the directory listing gives an entry.
    fn listed_type(&self, ent: &fs::DirEntry) -> io::Result<fs::FileType> {
        #[cfg(test)]
        if self.blind_listing {
            return Err(io::Error::other("the listing cannot tell (test)"));
        }
        ent.file_type()
    }

    fn err(&self, path: &Path, message: String) {
        crate::lock(&self.errors).push(ScanError {
            path: path.to_path_buf(),
            message,
        });
    }

    /// Hand `files` on; a sink that refuses them stops the scan.
    fn deliver(&self, files: Vec<Found>) {
        match self.sink {
            Some(sink) => {
                if !sink(files) {
                    self.stop.store(true, Relaxed);
                }
            }
            None => crate::lock(&self.files).extend(files),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn walk(
    root: &Path,
    one_fs: bool,
    filter: Option<&ExtFilter>,
    mode: MatchMode,
    add_ext: bool,
    guard: &AtimeGuard,
    sink: Option<Sink>,
    errors: Log<ScanError>,
) -> io::Result<WalkResult> {
    walk_batched(
        root, one_fs, filter, mode, add_ext, guard, sink, errors, LIMITS,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_batched(
    root: &Path,
    one_fs: bool,
    filter: Option<&ExtFilter>,
    mode: MatchMode,
    add_ext: bool,
    guard: &AtimeGuard,
    sink: Option<Sink>,
    errors: Log<ScanError>,
    limits: Limits,
) -> io::Result<WalkResult> {
    let root_meta = fs::symlink_metadata(root)?;
    if !root_meta.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    guard.check(root).map_err(io::Error::other)?;

    let ctx = Ctx {
        root,
        one_fs,
        filter,
        mode,
        add_ext,
        guard,
        files: Mutex::new(Vec::new()),
        sink,
        stop: AtomicBool::new(false),
        limits,
        waiting: AtomicU64::new(0),
        waiting_peak: AtomicU64::new(0),
        errors: Mutex::new(errors),
        dirs: AtomicU64::new(0),
        symlinks: AtomicU64::new(0),
        special: AtomicU64::new(0),
        other_fs: AtomicU64::new(0),
        filtered: AtomicU64::new(0),
        content_only: AtomicU64::new(0),
        #[cfg(test)]
        blind_listing: tests::BLIND_LISTING.with(|b| b.get()),
    };
    rayon::scope(|s| walk_dir(s, &ctx, root.to_path_buf(), root_meta.dev()));

    Ok(WalkResult {
        files: ctx.files.into_inner().unwrap_or_else(|e| e.into_inner()),
        errors: ctx.errors.into_inner().unwrap_or_else(|e| e.into_inner()),
        stats: Stats {
            dirs: ctx.dirs.into_inner(),
            symlinks: ctx.symlinks.into_inner(),
            special: ctx.special.into_inner(),
            other_fs: ctx.other_fs.into_inner(),
            filtered: ctx.filtered.into_inner(),
            content_only: ctx.content_only.into_inner(),
            waiting_peak: ctx.waiting_peak.into_inner(),
        },
    })
}

/// One more in `waiting` if it is under `limit`, in one step; the count
/// before it.
fn take_place(waiting: &AtomicU64, limit: u64) -> Option<u64> {
    let mut now = waiting.load(Relaxed);
    while now < limit {
        match waiting.compare_exchange_weak(now, now + 1, Relaxed, Relaxed) {
            Ok(_) => return Some(now),
            Err(seen) => now = seen,
        }
    }
    None
}

/// `dir` has already passed the atime guard.
fn walk_dir<'s>(s: &rayon::Scope<'s>, ctx: &'s Ctx<'s>, dir: PathBuf, dir_dev: u64) {
    if ctx.stop.load(Relaxed) {
        return;
    }
    ctx.dirs.fetch_add(1, Relaxed);
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) => return ctx.err(&dir, format!("directory not read: {e}")),
    };
    let mut local = Vec::new();
    let mut bytes = 0;
    for ent in rd {
        if ctx.stop.load(Relaxed) {
            return;
        }
        let ent = match ent {
            Ok(ent) => ent,
            Err(e) => {
                ctx.err(&dir, format!("directory listing incomplete: {e}"));
                continue;
            }
        };
        // Matching by name only: a filtered-out file is not even stat'ed,
        // when the listing says it is a regular file; otherwise once its
        // metadata does (below).
        let by_name = match (ctx.filter, ctx.mode) {
            (Some(filter), MatchMode::Name) => Some(filter),
            _ => None,
        };
        let listed_file = matches!(ctx.listed_type(&ent), Ok(t) if t.is_file());
        if let (Some(filter), true) = (by_name, listed_file) {
            if !filter.matches(ent.file_name().as_bytes()) {
                ctx.filtered.fetch_add(1, Relaxed);
                continue;
            }
        }
        let path = ent.path();
        // DirEntry::metadata does not follow symlinks on Unix.
        let meta = match ent.metadata() {
            Ok(m) => m,
            Err(e) => {
                ctx.err(&path, format!("left out, no metadata: {e}"));
                continue;
            }
        };
        let ft = meta.file_type();
        let other_dev = meta.dev() != dir_dev;
        if ft.is_dir() {
            if other_dev && ctx.one_fs {
                ctx.other_fs.fetch_add(1, Relaxed);
                continue;
            }
            if let Err(e) = ctx.guard.check(&path) {
                ctx.err(&path, format!("directory not read: {e}"));
                continue;
            }
            let dev = meta.dev();
            // a place in the queue, taken in one step: never past the limit
            let limit = ctx.limits.waiting_dirs as u64;
            if let Some(before) = take_place(&ctx.waiting, limit) {
                ctx.waiting_peak.fetch_max(before + 1, Relaxed);
                s.spawn(move |s| {
                    ctx.waiting.fetch_sub(1, Relaxed);
                    walk_dir(s, ctx, path, dev)
                });
            } else {
                // enough waiting: read it now, after handing on what this
                // one has found so far (it would wait as long)
                if !local.is_empty() {
                    ctx.deliver(std::mem::take(&mut local));
                    bytes = 0;
                }
                walk_dir(s, ctx, path, dev);
            }
        } else if ft.is_file() {
            // the listing could not tell (or told otherwise): by name now
            if let (Some(filter), false) = (by_name, listed_file) {
                if !filter.matches(ent.file_name().as_bytes()) {
                    ctx.filtered.fetch_add(1, Relaxed);
                    continue;
                }
            }
            // A file bind-mounted from elsewhere has a different device.
            if other_dev {
                if let Err(e) = ctx.guard.check(&path) {
                    ctx.err(&path, format!("left out: {e}"));
                    continue;
                }
            }
            let mut content = None;
            let mut sniffed = false;
            if let Some(filter) = ctx.filter {
                if ctx.mode != MatchMode::Name {
                    sniffed = true;
                    if !select_by_content(ctx, filter, &path, &mut content) {
                        ctx.filtered.fetch_add(1, Relaxed);
                        continue;
                    }
                }
            }
            if ctx.add_ext && !sniffed {
                match filter::sniff(&path) {
                    Ok(t) => content = t,
                    Err(e) => ctx.err(
                        &path,
                        format!("shown, but its type could not be detected: {e}"),
                    ),
                }
            }
            let rel = path.strip_prefix(ctx.root).unwrap_or(&path).to_path_buf();
            let found = Found {
                path,
                rel,
                meta: Stat::from_metadata(&meta),
                content,
            };
            bytes += cost(&found);
            local.push(found);
            if local.len() >= ctx.limits.batch || bytes >= ctx.limits.batch_bytes {
                ctx.deliver(std::mem::take(&mut local));
                bytes = 0;
            }
        } else if ft.is_symlink() {
            ctx.symlinks.fetch_add(1, Relaxed);
        } else {
            // fifo, socket, device: reading these is not safe or meaningful
            ctx.special.fetch_add(1, Relaxed);
        }
    }
    if !local.is_empty() {
        ctx.deliver(local);
    }
}

/// `--match content|any`: read the file's signature and decide.
fn select_by_content(
    ctx: &Ctx,
    filter: &ExtFilter,
    path: &Path,
    content: &mut Option<infer::Type>,
) -> bool {
    let name_ok = filter.matches(path.file_name().unwrap_or_default().as_bytes());
    match filter::sniff(path) {
        Ok(t) => {
            *content = t;
            let content_ok = t.is_some_and(|t| filter.matches_type(&t));
            if content_ok && !name_ok {
                ctx.content_only.fetch_add(1, Relaxed);
            }
            match ctx.mode {
                MatchMode::Content => content_ok,
                _ => content_ok || name_ok,
            }
        }
        Err(e) => {
            let selected = ctx.mode == MatchMode::Any && name_ok;
            let effect = if selected {
                "selected by its name only"
            } else {
                "left out"
            };
            ctx.err(
                path,
                format!("{effect}, its type could not be detected: {e}"),
            );
            selected
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Scans started on this thread get no types from the listing.
        pub static BLIND_LISTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[test]
    fn the_name_filter_holds_when_the_listing_tells_no_type() {
        let dir = tree("blind", 3);
        fs::write(dir.join("photo.jpg"), b"").unwrap();
        let filter = ExtFilter::new(&[], &["jpg".to_string()]).unwrap();
        let guard = AtimeGuard::new(true);
        for blind in [false, true] {
            BLIND_LISTING.with(|b| b.set(blind));
            let res = walk_batched(
                &dir,
                false,
                Some(&filter),
                MatchMode::Name,
                false,
                &guard,
                None,
                Log::default(),
                LIMITS,
            )
            .unwrap();
            let names: Vec<_> = res.files.iter().map(|f| f.rel.clone()).collect();
            assert_eq!(names, [PathBuf::from("photo.jpg")], "blind: {blind}");
            // f000..f002 and sub/g
            assert_eq!(res.stats.filtered, 4, "blind: {blind}");
        }
        BLIND_LISTING.with(|b| b.set(false));
        fs::remove_dir_all(&dir).unwrap();
    }

    fn tree(name: &str, files: usize) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("peeptree-walk-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        for i in 0..files {
            fs::write(dir.join(format!("f{i:03}")), b"").unwrap();
        }
        fs::write(dir.join("sub/g"), b"").unwrap();
        dir
    }

    fn run(dir: &Path, sink: Sink) -> WalkResult {
        run_bytes(dir, sink, BATCH_BYTES)
    }

    fn run_bytes(dir: &Path, sink: Sink, batch_bytes: usize) -> WalkResult {
        let guard = AtimeGuard::new(true);
        walk_batched(
            dir,
            false,
            None,
            MatchMode::Name,
            false,
            &guard,
            Some(sink),
            Log::default(),
            Limits {
                batch: 3,
                batch_bytes,
                waiting_dirs: WAITING_DIRS,
            },
        )
        .unwrap()
    }

    #[test]
    fn a_big_directory_is_handed_on_in_batches() {
        let dir = tree("batches", 10);
        let got = Mutex::new(Vec::new());
        run(&dir, &|b| {
            got.lock().unwrap().push(b.len());
            true
        });
        let mut got = got.into_inner().unwrap();
        got.sort();
        // 10 files in batches of 3, and the one in sub
        assert_eq!(got, [1, 1, 3, 3, 3]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn long_paths_make_smaller_batches() {
        let dir = tree("bytes", 10);
        let got = Mutex::new(Vec::new());
        // room for two files of the root by their size, though three may go
        let two = 2 * cost(&Found {
            path: dir.join("f000"),
            rel: "f000".into(),
            meta: Stat::default(),
            content: None,
        });
        run_bytes(
            &dir,
            &|b| {
                got.lock().unwrap().push(b.len());
                true
            },
            two,
        );
        let mut got = got.into_inner().unwrap();
        got.sort();
        assert_eq!(got, [1, 2, 2, 2, 2, 2]);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Scan `dir` on one thread with room for `waiting` directories to wait.
    fn one_thread(dir: &Path, waiting: usize, stack: usize) -> WalkResult {
        let guard = AtimeGuard::new(true);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .stack_size(stack)
            .build()
            .unwrap();
        pool.install(|| {
            walk_batched(
                dir,
                false,
                None,
                MatchMode::Name,
                false,
                &guard,
                None,
                Log::default(),
                Limits {
                    waiting_dirs: waiting,
                    ..LIMITS
                },
            )
        })
        .unwrap()
    }

    #[test]
    fn directories_do_not_pile_up_waiting() {
        // many empty directories, a chain 100 deep, and on its levels 60 to
        // 66 50 more each: where directories are read inside each other as
        // deep as that, none may wait past the limit either
        let dir = tree("waiting", 0);
        for i in 0..300 {
            fs::create_dir(dir.join(format!("d{i:03}"))).unwrap();
        }
        let mut deep = dir.join("deep");
        for level in 0..100 {
            deep.push("x");
            if (60..=66).contains(&level) {
                for i in 0..50 {
                    fs::create_dir_all(deep.join(format!("w{i:03}"))).unwrap();
                }
            }
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("bottom"), b"").unwrap();
        let res = one_thread(&dir, 4, STACK_SIZE);
        // root, sub, 300, deep, its chain and the 350 in it: all read, and
        // every file found
        assert_eq!(res.stats.dirs, 1 + 1 + 300 + 1 + 100 + 350);
        assert_eq!(res.files.len(), 2);
        // without the limit, 300 would wait at once
        assert!(res.stats.waiting_peak <= 4, "{}", res.stats.waiting_peak);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn places_in_the_queue_are_never_over_the_limit() {
        let waiting = AtomicU64::new(0);
        let taken = AtomicU64::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..10_000 {
                        if take_place(&waiting, 100).is_some() {
                            taken.fetch_add(1, Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!((waiting.into_inner(), taken.into_inner()), (100, 100));
    }

    #[test]
    fn the_deepest_tree_fits_the_stack() {
        // as deep as a path can go, with nothing allowed to wait: every
        // directory is read inside the one before
        let dir = tree("deepest", 0);
        let mut deep = dir.clone();
        // (PATH_MAX counts the final NUL; leave room for "/f")
        while deep.as_os_str().len() + 2 + 2 < 4095 {
            deep.push("x");
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("f"), b"").unwrap();
        let levels = deep.strip_prefix(&dir).unwrap().components().count() as u64;
        let res = one_thread(&dir, 0, STACK_SIZE);
        assert_eq!(res.stats.dirs, 2 + levels);
        assert_eq!(res.files.len(), 2, "{:?}", res.errors.len());
        assert_eq!(res.stats.waiting_peak, 0);
        // some file systems (overlays) cannot delete this deep: cut the
        // chain in two first
        let mut half = dir.clone();
        for _ in 0..levels / 2 {
            half.push("x");
        }
        fs::rename(&half, dir.join("half")).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_sink_that_refuses_stops_the_scan() {
        let dir = tree("stop", 10);
        let calls = AtomicU64::new(0);
        run(&dir, &|_| {
            calls.fetch_add(1, Relaxed);
            false
        });
        // the first batch of the root; sub may have been read before it
        assert!(calls.into_inner() <= 2);
        fs::remove_dir_all(&dir).unwrap();
    }
}
