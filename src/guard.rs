//! Guard against modifying access times of the evidence.
//!
//! Reading a directory or a file updates its atime unless the filesystem is
//! mounted read-only or with `noatime`. We check the mount flags of every
//! directory before reading it (statvfs/statfs itself does not touch atime).

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub struct AtimeGuard {
    allow_atime: bool,
}

impl AtimeGuard {
    pub fn new(allow_atime: bool) -> Self {
        Self { allow_atime }
    }

    /// Ok if reading `path` cannot change any access time.
    pub fn check(&self, path: &Path) -> Result<(), String> {
        if self.allow_atime {
            return Ok(());
        }
        match fs_is_atime_safe(path) {
            Ok(true) => Ok(()),
            Ok(false) => Err(format!(
                "{}: filesystem is mounted read-write without noatime, reading it would \
                 change access times (remount ro/noatime, or pass --allow-atime)",
                path.display()
            )),
            Err(e) => Err(format!("{}: cannot check mount flags: {e}", path.display())),
        }
    }
}

fn cpath(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)] // c_ulong is u32 on 32-bit targets
fn fs_is_atime_safe(path: &Path) -> io::Result<bool> {
    let c = cpath(path)?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let safe = (libc::ST_RDONLY | libc::ST_NOATIME) as u64;
    Ok(st.f_flag as u64 & safe != 0)
}

#[cfg(target_os = "macos")]
fn fs_is_atime_safe(path: &Path) -> io::Result<bool> {
    let c = cpath(path)?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let safe = (libc::MNT_RDONLY as i64) | (libc::MNT_NOATIME as i64);
    Ok(st.f_flags as i64 & safe != 0)
}
