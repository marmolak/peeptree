//! SIGINT/SIGTERM/SIGHUP handling without extra dependencies.
//!
//! The signals are blocked before any thread exists, so every thread inherits
//! the mask and only the dedicated `sigwait` thread ever sees them.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{self, Receiver};
use std::sync::Mutex;

static MOUNTED: AtomicBool = AtomicBool::new(false);

/// Temporary files to delete if a signal ends the run before it is done.
static TEMP_FILES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Delete `path` if the run is interrupted (it holds case data).
pub fn remove_on_interrupt(path: PathBuf) {
    TEMP_FILES.lock().unwrap().push(path);
}

/// Do not delete `path` after all: it is an output to keep.
pub fn keep(path: &std::path::Path) {
    TEMP_FILES.lock().unwrap().retain(|p| p != path);
}

/// Delete the registered temporary files now.
pub fn remove_temp_files() {
    for p in TEMP_FILES.lock().unwrap().drain(..) {
        let _ = std::fs::remove_file(&p);
    }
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
