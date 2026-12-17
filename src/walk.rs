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
    batch: usize,
    batch_bytes: usize,
    errors: Mutex<Log<ScanError>>,
    dirs: AtomicU64,
    symlinks: AtomicU64,
    special: AtomicU64,
    other_fs: AtomicU64,
    filtered: AtomicU64,
    content_only: AtomicU64,
}

impl Ctx<'_> {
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
        root,
        one_fs,
        filter,
        mode,
        add_ext,
        guard,
        sink,
        errors,
        BATCH,
        BATCH_BYTES,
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
    batch: usize,
    batch_bytes: usize,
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
        batch,
        batch_bytes,
        errors: Mutex::new(errors),
        dirs: AtomicU64::new(0),
        symlinks: AtomicU64::new(0),
        special: AtomicU64::new(0),
        other_fs: AtomicU64::new(0),
        filtered: AtomicU64::new(0),
        content_only: AtomicU64::new(0),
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
        },
    })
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
        // Matching by name only: a filtered-out file is not even stat'ed.
        if let (Some(filter), MatchMode::Name) = (ctx.filter, ctx.mode) {
            let is_file = ent.file_type().map(|t| t.is_file()).unwrap_or(false);
            if is_file && !filter.matches(ent.file_name().as_bytes()) {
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
            s.spawn(move |s| walk_dir(s, ctx, path, dev));
        } else if ft.is_file() {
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
            if local.len() >= ctx.batch || bytes >= ctx.batch_bytes {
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
            3,
            batch_bytes,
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
