//! SIGINT/SIGTERM/SIGHUP handling without extra dependencies.
//!
//! The signals are blocked before any thread exists, so every thread inherits
//! the mask and only the dedicated `sigwait` thread ever sees them.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{self, Receiver};
use std::sync::Mutex;

static MOUNTED: AtomicBool = AtomicBool::new(false);

/// Temporary files to delete if a signal ends the run before it is done.
static TEMP_FILES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Make the file at `path` with `create`, to be deleted if the run is
/// interrupted (it holds case data). The list is held meanwhile, so an
/// interruption waits for both: the file is never made without being
/// listed, nor a file that was there before (`create` failed) deleted.
pub fn create_removable<T, E>(path: &Path, create: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let mut files = crate::lock(&TEMP_FILES);
    let made = create()?;
    files.push(path.to_path_buf());
    Ok(made)
}

/// Do not delete `path` after all: it is an output to keep.
pub fn keep(path: &std::path::Path) {
    crate::lock(&TEMP_FILES).retain(|p| p != path);
}

/// Delete the registered temporary files now. One that cannot be deleted
/// is named on stderr: it holds case data.
pub fn remove_temp_files() {
    let paths: Vec<PathBuf> = crate::lock(&TEMP_FILES).drain(..).collect();
    for warning in remove(paths) {
        eprintln!("peeptree: WARNING: {warning}");
    }
}

/// Delete `paths`; what could not be, said. One already gone is fine.
fn remove(paths: Vec<PathBuf>) -> Vec<String> {
    let mut warnings = Vec::new();
    for p in paths {
        match std::fs::remove_file(&p) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => warnings.push(format!(
                "{}: this temporary file could not be deleted ({e}); it holds case data: \
                 delete it yourself",
                p.display()
            )),
            _ => {}
        }
    }
    warnings
}

/// Must be called before any other thread is started.
pub fn install() -> io::Result<Receiver<()>> {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaddset(&mut set, sig);
        }
        let r = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r));
        }
    }
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || loop {
            let mut sig = 0;
            let r = unsafe { libc::sigwait(&set, &mut sig) };
            if r != 0 {
                // cannot happen with a valid set (EINVAL); were it to, the
                // signals could never be seen again: stop the run as one
                // would, not spin here
                let e = io::Error::from_raw_os_error(r);
                eprintln!("peeptree: cannot wait for signals ({e}); stopping");
                if !MOUNTED.load(SeqCst) {
                    remove_temp_files();
                    std::process::exit(1);
                }
                let _ = tx.send(());
                return;
            }
            if !MOUNTED.load(SeqCst) {
                // Still scanning: only temporary files to clean up.
                remove_temp_files();
                eprintln!("peeptree: interrupted");
                std::process::exit(130);
            }
            let _ = tx.send(());
        })?;
    Ok(rx)
}

/// From now on a signal means "unmount and exit" instead of "exit".
pub fn set_mounted() {
    MOUNTED.store(true, SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_file_that_cannot_be_deleted_is_named() {
        let dir = std::env::temp_dir().join(format!("peeptree-signals-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let stuck = dir.join("stuck.sqlite");
        let gone = dir.join("gone.partial");
        // made and listed together; a file that was there is not listed
        create_removable(&stuck, || std::fs::write(&stuck, b"case data")).unwrap();
        assert!(create_removable(&stuck, || std::fs::create_dir(&stuck)).is_err());
        let listed = crate::lock(&TEMP_FILES)
            .iter()
            .filter(|p| **p == stuck)
            .count();
        assert_eq!(listed, 1);
        keep(&stuck);
        // a directory that cannot be written to keeps the file in it
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let warnings = remove(vec![stuck.clone(), gone]);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with(&format!(
            "{}: this temporary file could not be deleted",
            stuck.display()
        )));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
