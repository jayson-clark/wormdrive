//! Renames that don't silently replace what's there. Not every filesystem has them (exFAT,
//! some network mounts): [`unsupported`] tells.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

fn c(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

#[cfg(target_os = "macos")]
const FLAGS: (libc::c_uint, libc::c_uint) = (libc::RENAME_SWAP, libc::RENAME_EXCL);
#[cfg(target_os = "linux")]
const FLAGS: (libc::c_uint, libc::c_uint) = (libc::RENAME_EXCHANGE as _, libc::RENAME_NOREPLACE as _);

fn rename_with(from: &Path, to: &Path, flags: libc::c_uint) -> io::Result<()> {
    let (from, to) = (c(from)?, c(to)?);
    // SAFETY: both are NUL-terminated strings that outlive the call.
    #[cfg(target_os = "macos")]
    let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), flags) };
    // SAFETY: as above. (By number: musl has no function for it.)
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), flags)
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Swap two files (or links, or directories) in one step.
pub fn swap(a: &Path, b: &Path) -> io::Result<()> {
    rename_with(a, b, FLAGS.0)
}

/// Rename `from` to `to`, unless something is there (`AlreadyExists`).
pub fn no_replace(from: &Path, to: &Path) -> io::Result<()> {
    match rename_with(from, to, FLAGS.1) {
        // The best there is without it.
        Err(e) if unsupported(&e) => match std::fs::symlink_metadata(to) {
            Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
            Err(_) => std::fs::rename(from, to),
        },
        r => r,
    }
}

pub fn unsupported(e: &io::Error) -> bool {
    e.raw_os_error()
        .is_some_and(|n| n == libc::ENOTSUP || n == libc::EOPNOTSUPP || n == libc::EINVAL || n == libc::ENOSYS)
}
