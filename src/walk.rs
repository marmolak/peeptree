//! Parallel recursive scan of the source tree. Never follows symlinks.

use crate::filter::{self, ExtFilter, MatchMode};
use crate::guard::AtimeGuard;
use crate::stat::Stat;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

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

pub struct WalkResult {
    pub files: Vec<Found>,
    pub errors: Vec<ScanError>,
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
    sink: Option<&'a (dyn Fn(Vec<Found>) + Sync)>,
    errors: Mutex<Vec<ScanError>>,
    dirs: AtomicU64,
    symlinks: AtomicU64,
    special: AtomicU64,
    other_fs: AtomicU64,
    filtered: AtomicU64,
    content_only: AtomicU64,
}

impl Ctx<'_> {
    fn err(&self, path: &Path, message: String) {
        self.errors.lock().unwrap().push(ScanError {
            path: path.to_path_buf(),
            message,
        });
    }
}

pub fn walk(
    root: &Path,
    one_fs: bool,
    filter: Option<&ExtFilter>,
    mode: MatchMode,
    add_ext: bool,
    guard: &AtimeGuard,
    sink: Option<&(dyn Fn(Vec<Found>) + Sync)>,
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
        errors: Mutex::new(Vec::new()),
        dirs: AtomicU64::new(0),
        symlinks: AtomicU64::new(0),
        special: AtomicU64::new(0),
        other_fs: AtomicU64::new(0),
        filtered: AtomicU64::new(0),
        content_only: AtomicU64::new(0),
    };
    rayon::scope(|s| walk_dir(s, &ctx, root.to_path_buf(), root_meta.dev()));

    Ok(WalkResult {
        files: ctx.files.into_inner().unwrap(),
        errors: ctx.errors.into_inner().unwrap(),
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
    ctx.dirs.fetch_add(1, Relaxed);
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) => return ctx.err(&dir, format!("directory not read: {e}")),
    };
    let mut local = Vec::new();
    for ent in rd {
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
            local.push(Found {
                path,
                rel,
                meta: Stat::from_metadata(&meta),
                content,
            });
        } else if ft.is_symlink() {
            ctx.symlinks.fetch_add(1, Relaxed);
        } else {
            // fifo, socket, device: reading these is not safe or meaningful
            ctx.special.fetch_add(1, Relaxed);
        }
    }
    if !local.is_empty() {
        match ctx.sink {
            Some(sink) => sink(local),
            None => ctx.files.lock().unwrap().extend(local),
        }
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
