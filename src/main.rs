/// On Linux (static, musl) memory comes from mimalloc: musl's own malloc
/// holds on to memory freed by the short-lived buffers of unpacking, so
/// the process grew far beyond what --unpack keeps.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod cpio;
mod decode;
mod errlog;
mod ext;
mod filter;
mod fit;
mod flatfs;
mod guard;
mod image;
mod index;
mod manifest;
mod naming;
mod ro;
mod signals;
mod squashfs;
mod stat;
mod store;
mod tarball;
mod tree;
mod ubi;
mod unpack;
mod walk;

use clap::{Parser, ValueEnum};
use flatfs::{FlatFs, Symlinks};
use fuser::{Config, MountOption, SessionACL};
use rayon::slice::ParallelSliceMut;
use std::error::Error;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufWriter};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum StoreMode {
    /// memory, switching to sqlite when there are more files than
    /// --store-threshold
    Auto,
    /// everything in memory: fast, for up to a few million files
    Memory,
    /// the list of files and their names in the index (SQLite), little
    /// memory however many files there are
    Sqlite,
}

#[derive(Clone, Copy, ValueEnum)]
enum CaseMode {
    /// insensitive on macOS, sensitive elsewhere
    Auto,
    Sensitive,
    Insensitive,
}

/// Read-only view of evidence: a whole directory tree flattened, and
/// firmware taken apart.
///
/// Every regular file below SOURCE appears directly in MOUNTPOINT. Names that
/// occur more than once are told apart as chosen by --names (by default the
/// parent directory is prepended: IMG_0001.JPG__large.jpg). With --unpack,
/// what is embedded in files (firmware: kernels, SquashFS, UBI, FIT, cpio,
/// tar, compressed streams) is shown in virtual NAME.unpacked directories.
/// Without MOUNTPOINT only the manifest is printed.
#[derive(Parser)]
// Releases are numbered 1, 2, 3, ...; Cargo needs semver, so only the major
// part of the package version is shown.
#[command(version = env!("CARGO_PKG_VERSION_MAJOR"))]
struct Cli {
    /// Directory to scan (should be on a read-only or noatime mount)
    #[arg(required_unless_present = "list_types")]
    source: Option<PathBuf>,
    /// Where to mount the flat view
    mountpoint: Option<PathBuf>,
    /// Only include files of these groups (comma separated, may repeat); see --list-types
    #[arg(short = 't', long = "type", value_name = "TYPE", value_delimiter = ',',
          value_parser = clap::builder::PossibleValuesParser::new(filter::preset_names()))]
    types: Vec<String>,
    /// Only include files with these extensions (comma separated, may repeat; adds to -t)
    #[arg(short = 'e', long = "ext", value_name = "EXT", value_delimiter = ',')]
    exts: Vec<String>,
    /// How -t/-e are matched: by extension, by file signature (reads the first
    /// 8 KiB of every file), or by either
    #[arg(short = 'm', long = "match", value_enum, default_value_t = filter::MatchMode::Name)]
    match_mode: filter::MatchMode,
    /// Append the extension of the recognised content type to names that do
    /// not fit it (a.screen holding a PNG is shown as a.screen.png). Reads the
    /// first 8 KiB of every file
    #[arg(long)]
    add_ext: bool,
    /// Look for embedded data (kernels, squashfs, compressed blobs, ...) in
    /// every selected file with binwalk and show each part found in a
    /// virtual NAME.unpacked directory. Reads every file in full
    #[arg(long)]
    unpack: bool,
    /// Files larger than this are not scanned by --unpack, and no stream is
    /// decompressed beyond it (MiB)
    #[arg(long, value_name = "MIB", default_value_t = 256)]
    unpack_max_mib: u64,
    /// Memory all data decompressed by --unpack may take together (MiB)
    #[arg(long, value_name = "MIB", default_value_t = 1024)]
    unpack_mem_mib: u64,
    /// How many levels deep --unpack opens formats inside formats
    /// (decompressed data, UBI volumes, FIT images); a part deeper that
    /// would be opened is shown unopened and reported as a limit
    #[arg(long, value_name = "N", default_value_t = unpack::MAX_DEPTH,
          value_parser = clap::value_parser!(u32).range(0..=unpack::MAX_DEPTH_ALLOWED as i64))]
    unpack_max_depth: u32,
    /// Print the extensions of each -t group and exit
    #[arg(long)]
    list_types: bool,
    /// Scanner threads [default: number of CPUs]
    #[arg(short = 'j', long)]
    threads: Option<usize>,
    /// Do not descend into other filesystems
    #[arg(short = 'x', long)]
    one_file_system: bool,
    /// How files are named in the flat view
    #[arg(short = 'n', long, value_enum, default_value_t = naming::NameMode::Parent)]
    names: naming::NameMode,
    /// How names are compared when detecting collisions
    #[arg(long, value_enum, default_value_t = CaseMode::Auto)]
    case: CaseMode,
    /// Write the name -> original path mapping (TSV) to this new file
    #[arg(long, value_name = "FILE")]
    manifest: Option<PathBuf>,
    /// Where the list of files is kept: in memory, or in SQLite (the index
    /// file, or a temporary file deleted at the end)
    #[arg(long, value_enum, default_value_t = StoreMode::Auto)]
    store: StoreMode,
    /// With --store auto: how many files are kept in memory before moving
    /// to SQLite (in memory a file takes about 1.2 KiB)
    #[arg(long, value_name = "FILES", default_value_t = 1_000_000)]
    store_threshold: usize,
    /// Write the manifest, the errors and the run's status as an SQLite
    /// database to this new file [default with --manifest: MANIFEST.sqlite]
    #[arg(long, value_name = "FILE")]
    index: Option<PathBuf>,
    /// Write what could not be scanned or unpacked, with the reasons, to this
    /// new file (TSV) [default with --manifest: MANIFEST.errors.tsv]
    #[arg(long, value_name = "FILE")]
    error_report: Option<PathBuf>,
    /// Do not mount, and exit with status 2, if anything could not be scanned
    /// or unpacked (limits excepted); the manifest and report are still
    /// written
    #[arg(long)]
    strict: bool,
    /// Count what --unpack left out because of --unpack-max-mib or
    /// --unpack-mem-mib as missing too: the run is then incomplete (exit 3,
    /// or 2 with --strict)
    #[arg(long)]
    strict_limits: bool,
    /// How symbolic links inside images and archives (--unpack) are shown:
    /// as files holding their target, or as symbolic links (which the system
    /// follows, possibly out of the view)
    #[arg(long, value_enum, default_value_t = Symlinks::Text)]
    symlinks: Symlinks,
    /// Let other users see the mount (needs user_allow_other in /etc/fuse.conf)
    #[arg(long)]
    allow_other: bool,
    /// Scan even if the source would get its access times updated
    #[arg(long)]
    allow_atime: bool,
    /// Extra FUSE mount option(s), comma separated, may repeat (e.g. -o backend=fskit)
    #[arg(short = 'o', value_name = "OPT", value_delimiter = ',')]
    mount_opts: Vec<String>,
    /// Mount with only `ro` plus the -o options (Linux; on macOS this is the default)
    #[arg(long)]
    minimal_mount: bool,
}

/// Exit statuses: 0 complete, 1 a fatal error, 2 --strict refused to mount
/// an incomplete view, 3 done but incomplete (see the error report).
const EXIT_STRICT: i32 = 2;
const EXIT_INCOMPLETE: i32 = 3;

fn main() {
    match run(Cli::parse()) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("peeptree: {e}");
            std::process::exit(1);
        }
    }
}

/// Create a new output file outside the source, before the scan.
fn create_output(path: &Path, source: &Path) -> Result<File, Box<dyn Error>> {
    ensure_outside(path, source)?;
    // case data: readable by the analyst only
    Ok(std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?)
}

/// An output (manifest, error report, index) is written as `NAME.partial`
/// and gets its name only when it is complete and on disk, so a file under
/// the name asked for is never half written, whatever ends the run (a
/// crash, `kill -9`, a power cut). The partial file is deleted when the run
/// fails or is interrupted.
struct Output {
    path: PathBuf,
    partial: PathBuf,
}

impl Output {
    /// Made before the scan, so a bad path fails first. Neither name may
    /// exist yet.
    fn create(path: &Path, source: &Path) -> Result<(Output, File), Box<dyn Error>> {
        ensure_outside(path, source)?;
        if path.symlink_metadata().is_ok() {
            return Err(format!("{}: already exists", path.display()).into());
        }
        let mut partial = path.as_os_str().to_owned();
        partial.push(".partial");
        let partial = PathBuf::from(partial);
        let file = signals::create_removable(&partial, || create_output(&partial, source))?;
        Ok((
            Output {
                path: path.to_path_buf(),
                partial,
            },
            file,
        ))
    }

    /// Flush the written file to disk and give it its name. An existing
    /// file of that name is never replaced: the name is given by a rename
    /// that fails if the name exists, done by the system in one step
    /// ([`rename_noreplace`]), or, where the file system cannot do that, as
    /// a hard link. Where it can do neither, the output is left as
    /// `NAME.partial` and the run fails, rather than risk replacing a file.
    fn commit(&self) -> Result<(), Box<dyn Error>> {
        let fail = |e: io::Error| format!("{}: {e}", self.path.display());
        let exists = || format!("{}: already exists", self.path.display());
        File::open(&self.partial)
            .and_then(|f| f.sync_all())
            .map_err(fail)?;
        match rename_noreplace(&self.partial, &self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(exists().into()),
            Err(e) if unsupported(&e) => match std::fs::hard_link(&self.partial, &self.path) {
                Ok(()) => std::fs::remove_file(&self.partial).map_err(fail)?,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(exists().into()),
                Err(e) => {
                    signals::keep(&self.partial);
                    return Err(format!(
                        "{}: cannot be given its name without the risk of replacing a \
                         file of that name ({e}); it is complete in {}: rename it yourself",
                        self.path.display(),
                        self.partial.display()
                    )
                    .into());
                }
            },
            Err(e) => return Err(fail(e).into()),
        }
        // the partial name is free again: never delete what may come there
        signals::keep(&self.partial);
        // the new name on disk too (not every file system can sync a
        // directory: best effort)
        let dir = match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let _ = File::open(dir).and_then(|d| d.sync_all());
        Ok(())
    }
}

/// Rename `from` to `to` unless `to` exists, in one step: no other process
/// can create `to` in between (renameat2 RENAME_NOREPLACE on Linux,
/// renamex_np RENAME_EXCL on macOS).
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::CString;
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both are NUL-terminated paths that outlive the call.
    #[cfg(target_os = "linux")]
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let r = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether an error says the file system (or system) cannot do the
/// operation at all, rather than that it failed.
fn unsupported(e: &io::Error) -> bool {
    // (ENOTSUP and EOPNOTSUPP are one number on Linux, two on macOS)
    e.raw_os_error().is_some_and(|code| {
        [
            libc::EINVAL,
            libc::ENOSYS,
            libc::ENOTSUP,
            libc::EOPNOTSUPP,
            libc::EPERM,
        ]
        .contains(&code)
    })
}

/// Raise the limit on open files to what the system allows (best effort):
/// the scan may hold a directory open per level of a deep tree, on each
/// thread. A directory that still cannot be opened is an error, said.
fn raise_open_files() {
    unsafe {
        let mut lim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 || lim.rlim_cur >= lim.rlim_max {
            return;
        }
        let want = lim.rlim_max;
        lim.rlim_cur = want;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
            // macOS refuses more than OPEN_MAX although the hard limit is
            // higher
            lim.rlim_cur = want.min(10240);
            libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
        }
    }
}

/// Deletes the temporary files when run() ends, however it ends.
struct RemoveTempFiles;

impl Drop for RemoveTempFiles {
    fn drop(&mut self) {
        signals::remove_temp_files();
    }
}

fn run(cli: Cli) -> Result<i32, Box<dyn Error>> {
    let signals = signals::install()?;
    let _cleanup = RemoveTempFiles;
    // the scan reads directories inside each other when enough wait: a
    // stack and open files for as deep as a path goes (walk::WAITING_DIRS)
    let mut pool = rayon::ThreadPoolBuilder::new().stack_size(walk::STACK_SIZE);
    if let Some(n) = cli.threads {
        pool = pool.num_threads(n);
    }
    pool.build_global()?;
    raise_open_files();
    if cli.list_types {
        for (name, exts) in filter::PRESETS {
            println!("{name}: {}", exts.join(", "));
        }
        return Ok(0);
    }
    let source = cli
        .source
        .as_ref()
        .expect("required by clap")
        .canonicalize()?;
    let ext_filter = filter::ExtFilter::new(&cli.types, &cli.exts);
    if ext_filter.is_none() && cli.match_mode != filter::MatchMode::Name {
        return Err("--match content/any needs a selection with -t or -e".into());
    }
    let fold_case = match cli.case {
        CaseMode::Auto => cfg!(target_os = "macos"),
        CaseMode::Sensitive => false,
        CaseMode::Insensitive => true,
    };
    if cli.allow_atime {
        eprintln!("peeptree: WARNING: --allow-atime, access times in the source may change");
    }

    // Fail before the (possibly long) scan, not after it.
    let mut manifest_out = match &cli.manifest {
        Some(path) => Some(Output::create(path, &source)?),
        None => None,
    };
    let report_path = cli.error_report.clone().or_else(|| {
        cli.manifest.as_ref().map(|m| {
            let mut p = m.clone().into_os_string();
            p.push(".errors.tsv");
            PathBuf::from(p)
        })
    });
    let mut report_out = match &report_path {
        Some(path) => Some(Output::create(path, &source)?),
        None => None,
    };
    let index_path = cli.index.clone().or_else(|| {
        cli.manifest.as_ref().map(|m| {
            let mut p = m.clone().into_os_string();
            p.push(".sqlite");
            PathBuf::from(p)
        })
    });
    // SQLite fills it later
    let index_out = match &index_path {
        Some(path) => Some(Output::create(path, &source)?.0),
        None => None,
    };

    if let Some(mp) = &cli.mountpoint {
        check_mountpoint(mp)?;
    }

    let threshold = match cli.store {
        StoreMode::Memory => usize::MAX,
        StoreMode::Sqlite => 0,
        StoreMode::Auto => cli.store_threshold,
    };

    let t0 = Instant::now();
    let guard = guard::AtimeGuard::new(cli.allow_atime);
    let mut tree = tree::Tree::new(fold_case);
    let open_store = || -> Result<Opened, String> {
        let (path, temp) = store_file(index_out.as_ref().map(|o| o.partial.as_path()), &source)?;
        let db = store::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let (tx, writer) = store::writer(db, cli.add_ext)
            .map_err(|e| format!("cannot start the index writer: {e}"))?;
        Ok(Opened {
            path,
            temp,
            tx,
            writer,
        })
    };
    let switch = Switch::new(threshold, walk::BATCH, &open_store);
    // errors past the first few thousand: in a file without a name
    let spill_to: errlog::Opener = {
        let source = source.clone();
        std::sync::Arc::new(move || {
            let (path, file) = temp_file(&source, "errors").map_err(io::Error::other)?;
            // no name, so nothing to delete later (should this fail, it is
            // still listed and deleted when the run ends)
            std::fs::remove_file(&path)?;
            signals::keep(&path);
            Ok(file)
        })
    };
    let res = walk::walk(
        &source,
        cli.one_file_system,
        ext_filter.as_ref(),
        cli.match_mode,
        cli.add_ext,
        &guard,
        Some(&|batch| switch.push(batch)),
        errlog::Log::spilling(errlog::IN_MEMORY, spill_to.clone()),
    );
    let outcome = switch.finish();
    let mut res = res?;
    let (store, store_mode, files, renamed, ext_added) = match outcome {
        Outcome::Memory(found) => {
            let (files, renamed, ext_added) = name_in_memory(&cli, found, &mut tree);
            (None, "memory".to_string(), files, renamed, ext_added)
        }
        Outcome::Failed(e) => return Err(e.into()),
        Outcome::Sqlite { db, path, temp } => {
            // the index's own name, not the one it has while it is written
            let path = match &index_out {
                Some(out) if !temp => out.path.clone(),
                _ => path,
            };
            let db = db.map_err(|e| format!("{}: {e}", path.display()))?;
            let store = store::finish(db, source.clone(), fold_case, cli.names)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let (files, renamed, ext_added) = store
                .counts()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let mode = if temp {
                format!("sqlite (temporary {})", path.display())
            } else {
                format!("sqlite ({})", path.display())
            };
            (
                Some(store),
                mode,
                files as usize,
                renamed as usize,
                ext_added as usize,
            )
        }
    };
    res.files = Vec::new();

    res.errors.for_each(|e| {
        match e.path.as_os_str().is_empty() {
            true => eprintln!("peeptree: {}", e.message),
            false => eprintln!("peeptree: {}: {}", e.path.display(), e.message),
        }
        Ok(())
    })?;
    let s = &res.stats;
    if ext_filter.is_some() {
        eprintln!("peeptree: filter left out {} files", s.filtered);
        if cli.match_mode != filter::MatchMode::Name {
            eprintln!(
                "peeptree: {} files selected by content although their extension does not match \
                 (see content_type in the manifest)",
                s.content_only
            );
        }
    }
    if cli.add_ext {
        eprintln!(
            "peeptree: {ext_added} files got an extension matching their content \
             (see content_type in the manifest)"
        );
    }
    eprintln!(
        "peeptree: {} files in {} dirs scanned in {:.2?}; {} differ from the original basename; \
         skipped {} symlinks, {} special files, {} other filesystems; {} errors",
        files,
        s.dirs,
        t0.elapsed(),
        renamed,
        s.symlinks,
        s.special,
        s.other_fs,
        res.errors.len()
    );

    let mut problems = errlog::Log::default();
    if cli.unpack {
        let t1 = Instant::now();
        let mut unpacker = unpack::Unpacker::new(
            cli.unpack_max_mib.saturating_mul(1 << 20),
            cli.unpack_mem_mib.saturating_mul(1 << 20),
            cli.unpack_max_depth,
        )?;
        unpacker.stats.problems = errlog::Log::spilling(errlog::IN_MEMORY, spill_to);
        match &store {
            None => {
                let roots: Vec<usize> = match &tree.nodes[tree::ROOT].kind {
                    tree::Kind::Dir { children, .. } => children.clone(),
                    _ => unreachable!(),
                };
                for chunk in roots.chunks(4096) {
                    let items = chunk
                        .iter()
                        .filter_map(|&idx| match &tree.nodes[idx].kind {
                            tree::Kind::File(f) => Some(unpack::Candidate {
                                node: Some(idx),
                                name: tree.nodes[idx].name.clone(),
                                found: f.clone(),
                            }),
                            _ => None,
                        })
                        .collect();
                    unpacker.batch(&mut tree, items, &|_| false);
                }
            }
            Some(st) => {
                // A name the index cannot check counts as taken, and the
                // run then fails: nothing the store holds is skipped or
                // named twice without notice.
                let failed = std::cell::RefCell::new(None);
                let walked = st.for_each(4096, |entries| {
                    let items = entries
                        .into_iter()
                        .map(|e| unpack::Candidate {
                            node: None,
                            name: e.name,
                            found: e.found,
                        })
                        .collect();
                    unpacker.batch(&mut tree, items, &|name| {
                        st.taken(name).unwrap_or_else(|e| {
                            failed.borrow_mut().get_or_insert(e);
                            true
                        })
                    });
                });
                if let Some(e) = walked.err().or(failed.into_inner()) {
                    return Err(format!("the index could not be read: {e}").into());
                }
            }
        }
        let mut u = unpacker.stats;
        problems = std::mem::take(&mut u.problems);
        problems.for_each(|p| {
            if !p.limit {
                match p.path.is_empty() {
                    true => eprintln!("peeptree: unpack: {}", p.message),
                    false => eprintln!(
                        "peeptree: unpack: {}: {}",
                        String::from_utf8_lossy(&p.path),
                        p.message
                    ),
                }
            }
            Ok(())
        })?;
        eprintln!(
            "peeptree: unpack: {} of {} scanned files contain embedded data, {} parts ({} not \
             identified by binwalk), in {:.2?}; {} files larger than {} MiB not scanned; {} errors",
            u.containers,
            u.scanned,
            u.parts,
            u.gaps,
            t1.elapsed(),
            u.too_large,
            cli.unpack_max_mib,
            problems.len() - problems.limits()
        );
        if u.images + u.images_failed > 0 {
            eprintln!(
                "peeptree: unpack: opened {} images/archives (SquashFS, cpio, tar, UBI with {} \
                 volumes, FIT with {} images, {} device trees as source): {} files ({} MiB in memory), {} symlinks; {} devices/FIFOs/sockets and {} other entries not \
                 shown (see _not_shown.txt), {} renamed; {} could not be read",
                u.images,
                u.ubi_volumes,
                u.fit_images,
                u.dts,
                u.fs_files,
                u.fs_bytes >> 20,
                u.fs_symlinks,
                u.fs_special,
                u.fs_omitted,
                u.fs_renamed,
                u.images_failed
            );
        }
        if u.decoded + u.decode_failed > 0 {
            eprintln!(
                "peeptree: unpack: decompressed {} streams to {} MiB in memory ({} incomplete), \
                 {} could not be decompressed",
                u.decoded,
                u.decoded_bytes >> 20,
                u.decoded_incomplete,
                u.decode_failed
            );
        }
    }

    let status = manifest::Status {
        store: store_mode,
        source: source.as_os_str().as_bytes().to_vec(),
        scan_errors: res.errors.len(),
        unpack_errors: cli.unpack.then(|| problems.len() - problems.limits()),
        unpack_limits: problems.limits(),
        strict_limits: cli.strict_limits,
        symlinks: cli.symlinks.name(),
        report: report_path
            .as_ref()
            .map(|p| p.as_os_str().as_bytes().to_vec()),
    };
    // All outputs are written first, then given their names, the manifest
    // last: when it is there, so is the rest.
    if let Some((_, f)) = report_out.as_mut() {
        manifest::write_report(BufWriter::new(f), &status, &mut res.errors, &mut problems)?;
    }
    if let Some(out) = &index_out {
        let rows = manifest::tree_rows(&tree);
        match &store {
            None => index::write(&out.partial, rows, &status, &mut res.errors, &mut problems),
            Some(st) => st.with_db(|db| {
                let (scan, unpack) = (&mut res.errors, &mut problems);
                index::write_into(db, Some(&source), rows, &status, scan, unpack)
            }),
        }
        .map_err(|e| format!("{}: {e}", out.path.display()))?;
    }
    // the manifest's rows: the store's files first, as in memory
    let rows = || -> Box<dyn Iterator<Item = io::Result<manifest::Row>> + '_> {
        match &store {
            None => Box::new(manifest::tree_rows(&tree).map(Ok)),
            Some(st) => Box::new(
                st.rows()
                    .map(|r| r.map_err(io::Error::other))
                    .chain(manifest::tree_rows(&tree).map(Ok)),
            ),
        }
    };
    if let Some((_, f)) = manifest_out.as_mut() {
        manifest::write(BufWriter::new(f), rows(), &status)?;
    }
    for (out, what) in [
        (report_out.map(|o| o.0), "error report"),
        (index_out, "index"),
        (manifest_out.map(|o| o.0), "manifest"),
    ] {
        if let Some(out) = out {
            out.commit()?;
            eprintln!("peeptree: {what} written to {}", out.path.display());
        }
    }
    if !status.complete() {
        let unpack_errors = status.unpack_errors.unwrap_or(0);
        eprintln!(
            "peeptree: INCOMPLETE: {} paths could not be scanned and {} could not be unpacked{}{}",
            status.scan_errors,
            unpack_errors,
            if status.strict_limits {
                format!(
                    ", {} left out by limits (--strict-limits)",
                    status.unpack_limits
                )
            } else {
                String::new()
            },
            match &report_path {
                Some(p) => format!(" (see {})", p.display()),
                None => String::new(),
            }
        );
    }
    let code = match (status.complete(), cli.strict) {
        (true, _) => 0,
        (false, false) => EXIT_INCOMPLETE,
        (false, true) => EXIT_STRICT,
    };

    let Some(mountpoint) = cli.mountpoint.clone() else {
        if cli.manifest.is_none() {
            manifest::write(BufWriter::new(std::io::stdout().lock()), rows(), &status)?;
        }
        return Ok(code);
    };
    if code == EXIT_STRICT {
        eprintln!("peeptree: --strict: not mounting an incomplete view");
        return Ok(code);
    }
    let config = mount_config(&cli, &source);
    mount(tree, store, cli.symlinks, &mountpoint, &config, signals)?;
    Ok(code)
}

/// Name the files found, in memory: the tree's root gets every file.
/// Returns how many files there are, are renamed, and got an extension from
/// their content.
fn name_in_memory(
    cli: &Cli,
    mut found: Vec<walk::Found>,
    tree: &mut tree::Tree,
) -> (usize, usize, usize) {
    found.par_sort_unstable_by(|a, b| {
        a.rel
            .as_os_str()
            .as_bytes()
            .cmp(b.rel.as_os_str().as_bytes())
    });
    // Basenames as shown, before collisions are resolved.
    let mut generated = Vec::with_capacity(found.len());
    let bases: Vec<Vec<u8>> = found
        .iter()
        .map(|f| {
            let base = f.path.file_name().unwrap_or_default().as_bytes();
            let added = match (&f.content, cli.add_ext) {
                (Some(t), true) => ext::content_ext(base, t),
                _ => None,
            };
            generated.push(added.is_some());
            match added {
                Some(e) => naming::with_ext(base, e),
                None => base.to_vec(),
            }
        })
        .collect();
    let pairs: Vec<(&[u8], &[u8])> = found
        .iter()
        .zip(&bases)
        .map(|(f, base)| (f.rel.as_os_str().as_bytes(), base.as_slice()))
        .collect();
    let names = naming::assign(&pairs, &generated, tree.fold_case(), cli.names);
    let ext_added = generated.iter().filter(|&&g| g).count();
    drop(pairs);
    drop(bases);
    let renamed = names
        .iter()
        .zip(&found)
        .filter(|(n, f)| n.as_slice() != f.path.file_name().unwrap_or_default().as_bytes())
        .count();
    let files = names.len();
    for (n, f) in names.into_iter().zip(found) {
        tree.add(tree::ROOT, OsString::from_vec(n), tree::Kind::File(f));
    }
    (files, renamed, ext_added)
}

/// Where the SQLite store goes: the index file (already made, empty), or a
/// new temporary file ([`temp_file`]).
fn store_file(index: Option<&Path>, source: &Path) -> Result<(PathBuf, bool), String> {
    if let Some(p) = index {
        return Ok((p.to_path_buf(), false));
    }
    let (path, _) = temp_file(source, "sqlite")?;
    Ok((path, true))
}

/// A new file `peeptree-PID-N.EXT`, readable and writable by the user only:
/// in $TMPDIR (per user on macOS), else /var/tmp on Linux (on disk; /tmp
/// is often in memory), never inside the source. It is deleted when the
/// run ends, however it ends.
fn temp_file(source: &Path, ext: &str) -> Result<(PathBuf, File), String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = std::env::var_os("TMPDIR").filter(|d| !d.is_empty()) {
        dirs.push(PathBuf::from(d));
    }
    if cfg!(target_os = "linux") {
        dirs.push(PathBuf::from("/var/tmp"));
    } else {
        dirs.push(std::env::temp_dir());
    }
    let mut last = String::from("no directory for temporary files");
    for dir in dirs {
        for attempt in 0..8u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let name = format!(
                "peeptree-{}-{:08x}{attempt}.{ext}",
                std::process::id(),
                nanos
            );
            let path = dir.join(name);
            match signals::create_removable(&path, || create_output(&path, source)) {
                Ok(file) => return Ok((path, file)),
                Err(e) => last = e.to_string(),
            }
        }
    }
    Err(last)
}

/// What the scan's files went into.
enum Outcome {
    Memory(Vec<walk::Found>),
    Sqlite {
        db: Result<rusqlite::Connection, String>,
        path: PathBuf,
        temp: bool,
    },
    /// The store was needed but could not be opened.
    Failed(String),
}

/// An SQLite store opened for the scan, and the thread writing into it.
struct Opened {
    path: PathBuf,
    temp: bool,
    tx: std::sync::mpsc::SyncSender<Vec<walk::Found>>,
    writer: std::thread::JoinHandle<rusqlite::Result<rusqlite::Connection>>,
}

/// Opens the store when the scan needs it.
type Opener<'a> = &'a (dyn Fn() -> Result<Opened, String> + Sync);

enum SwitchState {
    Memory(Vec<walk::Found>),
    Sqlite(Opened),
    Failed(String),
}

/// `v` in order, `n` at a time, each part its own allocation of at most `n`:
/// what waits in the writer's queue is the part, not a copy of the rest.
fn chunks<T>(v: Vec<T>, n: usize) -> impl Iterator<Item = Vec<T>> {
    let mut it = v.into_iter();
    std::iter::from_fn(move || {
        let part: Vec<T> = it.by_ref().take(n).collect();
        (!part.is_empty()).then_some(part)
    })
}

/// Takes the scan's batches: keeps them in memory until there are more than
/// `threshold` files, then moves them to the SQLite store and sends the rest
/// there. Names, the manifest and the view do not depend on which it was.
/// A store that cannot be opened or written ends the scan: the threshold is
/// what keeps memory bounded, going on in memory past it is not safe.
struct Switch<'a> {
    state: std::sync::Mutex<SwitchState>,
    threshold: usize,
    batch: usize,
    open: Opener<'a>,
}

impl<'a> Switch<'a> {
    fn new(threshold: usize, batch: usize, open: Opener<'a>) -> Self {
        Switch {
            state: std::sync::Mutex::new(SwitchState::Memory(Vec::new())),
            threshold,
            batch,
            open,
        }
    }

    /// Takes a batch; false: the store failed, stop the scan.
    fn push(&self, batch: Vec<walk::Found>) -> bool {
        let mut st = crate::lock(&self.state);
        let files = match &mut *st {
            // a closed channel: the writer failed, finish() says why
            SwitchState::Sqlite(o) => return o.tx.send(batch).is_ok(),
            SwitchState::Failed(_) => return false,
            SwitchState::Memory(files) => files,
        };
        files.extend(batch);
        if files.len() <= self.threshold {
            return true;
        }
        let held = std::mem::take(files);
        let opened = match (self.open)() {
            Ok(o) => o,
            Err(e) => {
                *st = SwitchState::Failed(if self.threshold == 0 {
                    format!("cannot open the SQLite store: {e}")
                } else {
                    format!(
                        "more than {} files, but the SQLite store for them cannot be opened \
                         ({e}); --store memory keeps them all in memory",
                        self.threshold
                    )
                });
                return false;
            }
        };
        if self.threshold > 0 {
            eprintln!(
                "peeptree: more than {} files: moving them to SQLite{}",
                self.threshold,
                if opened.temp { " (temporary file)" } else { "" }
            );
        }
        if opened.temp {
            eprintln!(
                "peeptree: temporary SQLite store {} (holds case data; deleted at the end)",
                opened.path.display()
            );
        }
        let sent = chunks(held, self.batch).all(|chunk| opened.tx.send(chunk).is_ok());
        *st = SwitchState::Sqlite(opened);
        sent
    }

    fn finish(self) -> Outcome {
        match self.state.into_inner().unwrap_or_else(|e| e.into_inner()) {
            SwitchState::Memory(files) => Outcome::Memory(files),
            SwitchState::Failed(e) => Outcome::Failed(e),
            SwitchState::Sqlite(Opened {
                path,
                temp,
                tx,
                writer,
            }) => {
                drop(tx);
                let db = match writer.join() {
                    Ok(db) => db.map_err(|e| e.to_string()),
                    Err(_) => Err("the index writer thread panicked".to_string()),
                };
                Outcome::Sqlite { db, path, temp }
            }
        }
    }
}

/// Lock `m`, also when a thread panicked holding it: the view's handles,
/// its store and the list of temporary files stay usable (a panic is caught
/// or ends a thread, and the data is not left half changed by any of them),
/// where `unwrap` would make every later call panic too.
pub fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Never write anything into the evidence.
fn ensure_outside(path: &Path, source: &Path) -> Result<(), Box<dyn Error>> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = parent
        .canonicalize()
        .map_err(|e| format!("{}: {e}", parent.display()))?;
    if parent.starts_with(source) {
        return Err(format!(
            "{} lies inside the source, refusing to write there",
            path.display()
        )
        .into());
    }
    Ok(())
}

fn check_mountpoint(mountpoint: &Path) -> Result<(), Box<dyn Error>> {
    match std::fs::metadata(mountpoint) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(format!("{} is not a directory", mountpoint.display()).into()),
        Err(e) => Err(format!("mount point {}: {e}", mountpoint.display()).into()),
    }
}

/// macOS mount helpers cannot escape these inside an option value.
#[cfg(not(target_os = "macos"))]
fn option_safe(s: &str) -> String {
    s.replace([',', '\\'], "_")
}

fn mount_config(cli: &Cli, source: &Path) -> Config {
    let mut opts = vec![MountOption::RO];
    // macFUSE's FSKit backend refused the extra options in testing, so macOS
    // mounts with `ro` only unless more are asked for with -o. Nothing can be
    // executed from the view anyway: it shows no exec bits.
    #[cfg(not(target_os = "macos"))]
    if !cli.minimal_mount {
        opts.extend([
            MountOption::NoExec,
            MountOption::NoSuid,
            MountOption::NoDev,
            MountOption::NoAtime,
            MountOption::FSName(option_safe(&format!("peeptree:{}", source.display()))),
            MountOption::Subtype("peeptree".into()),
        ]);
    }
    #[cfg(target_os = "macos")]
    let _ = source;
    opts.extend(
        cli.mount_opts
            .iter()
            .filter(|o| !o.is_empty())
            .map(|o| MountOption::CUSTOM(o.clone())),
    );
    let mut config = Config::default();
    config.mount_options = opts;
    if cli.allow_other {
        config.acl = SessionACL::All;
    }
    config
}

fn describe(config: &Config) -> String {
    let mut parts: Vec<String> = config
        .mount_options
        .iter()
        .map(|o| match o {
            MountOption::RO => "ro".into(),
            MountOption::NoExec => "noexec".into(),
            MountOption::NoSuid => "nosuid".into(),
            MountOption::NoDev => "nodev".into(),
            MountOption::NoAtime => "noatime".into(),
            MountOption::FSName(n) => format!("fsname={n}"),
            MountOption::Subtype(n) => format!("subtype={n}"),
            MountOption::CUSTOM(c) => c.clone(),
            other => format!("{other:?}"),
        })
        .collect();
    if config.acl == SessionACL::All {
        parts.push("allow_other".into());
    }
    parts.join(",")
}

fn mount(
    tree: tree::Tree,
    store: Option<store::Store>,
    symlinks: Symlinks,
    mountpoint: &Path,
    config: &Config,
    signals: std::sync::mpsc::Receiver<()>,
) -> Result<(), Box<dyn Error>> {
    let described = describe(config);
    let fs = FlatFs::new(tree, store, symlinks);
    let session = match fuser::spawn_mount(fs, mountpoint, config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("peeptree: mount options: {described}");
            #[cfg(target_os = "macos")]
            eprintln!(
                "peeptree: hint: needs macFUSE 5.5+ with its file system extension enabled in \
                 System Settings > General > Login Items & Extensions"
            );
            return Err(format!("mounting {} failed: {e}", mountpoint.display()).into());
        }
    };
    eprintln!(
        "peeptree: mounted on {} ({described}), press Ctrl-C to unmount",
        mountpoint.display()
    );
    signals::set_mounted();
    let _ = signals.recv();
    // Dropping the session unmounts and waits for it to end.
    drop(session);
    eprintln!("peeptree: unmounted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    /// A directory of `n` files and a subdirectory with one more.
    fn scan_dir(name: &str, n: usize) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("peeptree-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for i in 0..n {
            std::fs::write(dir.join(format!("f{i:03}")), b"").unwrap();
        }
        std::fs::write(dir.join("sub/g"), b"").unwrap();
        dir
    }

    /// Scan `dir` in batches of 3 into a Switch; how many batches it took.
    fn scan_into(dir: &Path, switch: &Switch) -> usize {
        let guard = guard::AtimeGuard::new(true);
        let pushes = std::sync::atomic::AtomicUsize::new(0);
        let sink = |b| {
            pushes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            switch.push(b)
        };
        walk::walk_batched(
            dir,
            false,
            None,
            filter::MatchMode::Name,
            false,
            &guard,
            Some(&sink),
            errlog::Log::default(),
            walk::Limits {
                batch: 3,
                ..walk::LIMITS
            },
        )
        .unwrap();
        pushes.into_inner()
    }

    /// A writer that records what it gets: (length, capacity, paths).
    #[allow(clippy::type_complexity)]
    fn recording_writer(
        seen: std::sync::Arc<Mutex<Vec<(usize, usize, Vec<PathBuf>)>>>,
    ) -> Result<Opened, String> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<walk::Found>>(64);
        let writer = std::thread::spawn(move || {
            for b in rx {
                let rels = b.iter().map(|f| f.rel.clone()).collect();
                seen.lock().unwrap().push((b.len(), b.capacity(), rels));
            }
            rusqlite::Connection::open_in_memory()
        });
        Ok(Opened {
            path: PathBuf::from("test.sqlite"),
            temp: false,
            tx,
            writer,
        })
    }

    #[test]
    fn the_store_gets_every_file_once_in_small_batches() {
        let dir = scan_dir("switch-batches", 10);
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let open = || recording_writer(seen.clone());
        let switch = Switch::new(4, 3, &open);
        scan_into(&dir, &switch);
        assert!(matches!(switch.finish(), Outcome::Sqlite { db: Ok(_), .. }));
        let seen = seen.lock().unwrap();
        // what was held in memory goes out in parts too, none bigger than a
        // batch (a capacity of 4 is a batch of 3 grown by pushing; more would
        // be the rest of what was held)
        assert!(
            seen.iter().all(|(len, cap, _)| *len <= 3 && *cap <= 4),
            "{seen:?}"
        );
        let mut rels: Vec<_> = seen.iter().flat_map(|s| s.2.clone()).collect();
        rels.sort();
        let mut want: Vec<_> = (0..10).map(|i| PathBuf::from(format!("f{i:03}"))).collect();
        want.push(PathBuf::from("sub/g"));
        assert_eq!(rels, want);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_store_that_cannot_be_opened_stops_the_scan() {
        let dir = scan_dir("switch-noopen", 30);
        let open = || -> Result<Opened, String> { Err("no space".into()) };
        let switch = Switch::new(4, 3, &open);
        let pushes = scan_into(&dir, &switch);
        // 11 batches without the stop; the root's second one fails
        assert!(pushes <= 3, "{pushes} batches");
        match switch.finish() {
            Outcome::Failed(e) => {
                assert!(
                    e.contains("no space") && e.contains("--store memory"),
                    "{e}"
                )
            }
            _ => panic!("the scan went on in memory"),
        }
        // with --store sqlite there is no memory to fall back to
        let switch = Switch::new(0, 3, &open);
        scan_into(&dir, &switch);
        assert!(matches!(switch.finish(), Outcome::Failed(e) if e.contains("no space")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_writer_that_fails_stops_the_scan() {
        let dir = scan_dir("switch-writer", 30);
        let open = || -> Result<Opened, String> {
            // the writer gave up: nothing takes the batches any more
            let (tx, _) = std::sync::mpsc::sync_channel(64);
            Ok(Opened {
                path: PathBuf::from("test.sqlite"),
                temp: false,
                tx,
                writer: std::thread::spawn(|| Err(rusqlite::Error::InvalidQuery)),
            })
        };
        let switch = Switch::new(0, 3, &open);
        let pushes = scan_into(&dir, &switch);
        assert!(pushes <= 2, "{pushes} batches");
        assert!(matches!(
            switch.finish(),
            Outcome::Sqlite { db: Err(_), .. }
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn chunks_are_small_and_in_order() {
        let parts: Vec<Vec<u32>> = chunks((0..10_000).collect(), 4096).collect();
        assert_eq!(
            parts.iter().map(Vec::len).collect::<Vec<_>>(),
            [4096, 4096, 1808]
        );
        // each part holds only itself, not the rest of the batch
        assert!(parts.iter().all(|p| p.capacity() <= 4096));
        assert!(parts.concat().into_iter().eq(0..10_000));
        assert_eq!(chunks(Vec::<u32>::new(), 4096).count(), 0);
    }

    #[test]
    fn outputs_get_their_name_only_when_complete() {
        let dir = std::env::temp_dir().join(format!("peeptree-out-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let source = Path::new("/nonexistent-source");
        let path = dir.join("manifest.tsv");
        let (out, mut f) = Output::create(&path, source).unwrap();
        f.write_all(b"rows\n").unwrap();
        // while it is written, only the partial file is there
        assert!(!path.exists());
        assert!(out.partial.exists());
        assert_eq!(
            out.partial.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        out.commit().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"rows\n");
        assert!(!out.partial.exists());
        // an existing output is never replaced
        assert!(Output::create(&path, source).is_err());
        let other = dir.join("report.tsv");
        let (out, _) = Output::create(&other, source).unwrap();
        std::fs::write(&other, b"someone else's").unwrap();
        assert!(out.commit().is_err());
        assert_eq!(std::fs::read(&other).unwrap(), b"someone else's");
        // the rename itself refuses an existing name, in one step
        let from = dir.join("from");
        std::fs::write(&from, b"new").unwrap();
        let e = rename_noreplace(&from, &path).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"rows\n");
        rename_noreplace(&from, &dir.join("to")).unwrap();
        assert!(!from.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
