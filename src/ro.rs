//! Opening evidence files: read-only, never through a symlink, and on Linux
//! without touching atime where the kernel allows it.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

pub fn open_readonly(path: &Path) -> io::Result<File> {
    let open = |extra: i32| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | extra)
            .open(path)
    };
    #[cfg(target_os = "linux")]
    {
        match open(libc::O_NOATIME) {
            // O_NOATIME needs file ownership; the atime guard already covers us.
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => open(0),
            r => r,
        }
    }
    #[cfg(not(target_os = "linux"))]
    open(0)
}

/// Read up to `buf.len()` bytes from `offset`; returns how many were read.
pub fn read_full_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let at = offset
            .checked_add(n as u64)
            .ok_or(io::ErrorKind::InvalidInput)?;
        match file.read_at(&mut buf[n..], at) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}
