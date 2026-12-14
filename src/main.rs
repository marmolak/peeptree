mod cpio;
mod decode;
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
mod tarball;
mod tree;
mod ubi;
mod unpack;
mod walk;

use clap::{Parser, ValueEnum};
use flatfs::FlatFs;
use fuser::{Config, MountOption, SessionACL};
use rayon::slice::ParallelSliceMut;
use std::error::Error;
use std::ffi::OsString;
use std::fs::File;
use std::io::BufWriter;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Clone, Copy, ValueEnum)]
enum CaseMode {
    /// insensitive on macOS, sensitive elsewhere
    Auto,
    Sensitive,
    Insensitive,
}

/// Read-only flat view of a whole directory tree, for browsing evidence.
///
/// Every regular file below SOURCE appears directly in MOUNTPOINT. Names that
/// occur more than once are told apart as chosen by --names (by default the
/// parent directory is prepended: IMG_0001.JPG__large.jpg). Without
/// MOUNTPOINT only the manifest is printed.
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
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?)
}

fn run(cli: Cli) -> Result<i32, Box<dyn Error>> {
    let signals = signals::install()?;
    if let Some(n) = cli.threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global()?;
    }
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
    let manifest_file = match &cli.manifest {
        Some(path) => Some(create_output(path, &source)?),
        None => None,
    };
    let report_path = cli.error_report.clone().or_else(|| {
        cli.manifest.as_ref().map(|m| {
            let mut p = m.clone().into_os_string();
            p.push(".errors.tsv");
            PathBuf::from(p)
        })
    });
    let report_file = match &report_path {
        Some(path) => Some(create_output(path, &source)?),
        None => None,
    };
    let index_path = cli.index.clone().or_else(|| {
        cli.manifest.as_ref().map(|m| {
            let mut p = m.clone().into_os_string();
            p.push(".sqlite");
            PathBuf::from(p)
        })
    });
    // made now so a bad path fails before the scan; SQLite fills it later
    if let Some(path) = &index_path {
        create_output(path, &source)?;
    }

    if let Some(mp) = &cli.mountpoint {
        check_mountpoint(mp)?;
    }

    let t0 = Instant::now();
    let guard = guard::AtimeGuard::new(cli.allow_atime);
    let mut res = walk::walk(
        &source,
        cli.one_file_system,
        ext_filter.as_ref(),
        cli.match_mode,
        cli.add_ext,
        &guard,
    )?;
    res.files.par_sort_unstable_by(|a, b| {
        a.rel
            .as_os_str()
            .as_bytes()
            .cmp(b.rel.as_os_str().as_bytes())
    });

    // Basenames as shown, before collisions are resolved.
    let mut generated = Vec::with_capacity(res.files.len());
    let bases: Vec<Vec<u8>> = res
        .files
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
    let pairs: Vec<(&[u8], &[u8])> = res
        .files
        .iter()
        .zip(&bases)
        .map(|(f, base)| (f.rel.as_os_str().as_bytes(), base.as_slice()))
        .collect();
    let names = naming::assign(&pairs, &generated, fold_case, cli.names);
    let ext_added = generated.iter().filter(|&&g| g).count();
    drop(pairs);
    drop(bases);
    let renamed = names
        .iter()
        .zip(&res.files)
        .filter(|(n, f)| n.as_slice() != f.path.file_name().unwrap_or_default().as_bytes())
        .count();
    let files = names.len();
    let mut tree = tree::Tree::new(fold_case);
    for (n, found) in names.into_iter().zip(res.files) {
        tree.add(tree::ROOT, OsString::from_vec(n), tree::Kind::File(found));
    }

    for e in &res.errors {
        eprintln!("peeptree: {}: {}", e.path.display(), e.message);
    }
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

    let mut problems = Vec::new();
    if cli.unpack {
        let t1 = Instant::now();
        let mut u = unpack::unpack(
            &mut tree,
            cli.unpack_max_mib.saturating_mul(1 << 20),
            cli.unpack_mem_mib.saturating_mul(1 << 20),
        );
        problems = std::mem::take(&mut u.problems);
        let errors: Vec<_> = problems.iter().filter(|p| !p.limit).collect();
        for p in &errors {
            eprintln!(
                "peeptree: unpack: {}: {}",
                String::from_utf8_lossy(&p.path),
                p.message
            );
        }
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
            errors.len()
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
        source: source.as_os_str().as_bytes().to_vec(),
        scan_errors: res.errors.len(),
        unpack_errors: cli
            .unpack
            .then(|| problems.iter().filter(|p| !p.limit).count()),
        unpack_limits: problems.iter().filter(|p| p.limit).count(),
        report: report_path
            .as_ref()
            .map(|p| p.as_os_str().as_bytes().to_vec()),
    };
    if let (Some(path), Some(f)) = (&report_path, report_file) {
        manifest::write_report(BufWriter::new(f), &status, &res.errors, &problems)?;
        eprintln!("peeptree: error report written to {}", path.display());
    }
    if let Some(path) = &index_path {
        index::write(
            path,
            manifest::tree_rows(&tree),
            &status,
            &res.errors,
            &problems,
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
        eprintln!("peeptree: index written to {}", path.display());
    }
    if let (Some(path), Some(f)) = (&cli.manifest, manifest_file) {
        manifest::write(BufWriter::new(f), manifest::tree_rows(&tree), &status)?;
        eprintln!("peeptree: manifest written to {}", path.display());
    }
    if !status.complete() {
        let unpack_errors = status.unpack_errors.unwrap_or(0);
        eprintln!(
            "peeptree: INCOMPLETE: {} paths could not be scanned and {} could not be unpacked{}",
            status.scan_errors,
            unpack_errors,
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
            manifest::write(
                BufWriter::new(std::io::stdout().lock()),
                manifest::tree_rows(&tree),
                &status,
            )?;
        }
        return Ok(code);
    };
    if code == EXIT_STRICT {
        eprintln!("peeptree: --strict: not mounting an incomplete view");
        return Ok(code);
    }
    let config = mount_config(&cli, &source);
    mount(tree, &mountpoint, &config, signals)?;
    Ok(code)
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
    mountpoint: &Path,
    config: &Config,
    signals: std::sync::mpsc::Receiver<()>,
) -> Result<(), Box<dyn Error>> {
    let described = describe(config);
    let fs = FlatFs::new(tree);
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
