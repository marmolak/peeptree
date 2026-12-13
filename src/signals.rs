//! SIGINT/SIGTERM/SIGHUP handling without extra dependencies.
//!
//! The signals are blocked before any thread exists, so every thread inherits
//! the mask and only the dedicated `sigwait` thread ever sees them.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{self, Receiver};

static MOUNTED: AtomicBool = AtomicBool::new(false);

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
    std::thread::spawn(move || loop {
        let mut sig = 0;
        if unsafe { libc::sigwait(&set, &mut sig) } != 0 {
            continue;
        }
        if !MOUNTED.load(SeqCst) {
            // Still scanning: nothing to clean up, just stop.
            eprintln!("flatmount: interrupted");
            std::process::exit(130);
        }
        let _ = tx.send(());
    });
    Ok(rx)
}

/// From now on a signal means "unmount and exit" instead of "exit".
pub fn set_mounted() {
    MOUNTED.store(true, SeqCst);
}
