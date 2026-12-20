//! The system calls the design experiments make that no other file has,
//! each returning the kernel's own answer.
//!
//! Every `unsafe` block here is one call into the kernel with arguments this
//! file built.

use crate::sys::{Answer, c_string, checked};
use std::ffi::CString;
use std::os::fd::RawFd;

/// The requests of ptrace(2) used here, by the kernel's numbers: the C
/// libraries give them different types.
pub const PTRACE_ATTACH: libc::c_long = 16;
pub const PTRACE_SEIZE: libc::c_long = 0x4206;

/// ptrace(2) with a request that reads no address and no data: an attach or
/// a seize.
pub fn ptrace(request: libc::c_long, pid: libc::pid_t) -> Answer<()> {
    // SAFETY: four integers at full width; the requests this is called with
    // read nothing through the last two.
    checked(unsafe {
        libc::syscall(
            libc::SYS_ptrace,
            request,
            libc::c_long::from(pid),
            0 as libc::c_long,
            0 as libc::c_long,
        )
    })
    .map(|_| ())
}

/// pivot_root(2).
pub fn pivot_root(new_root: &str, put_old: &str) -> Answer<()> {
    let (new_root, put_old) = (c_string(new_root)?, c_string(put_old)?);
    // SAFETY: both paths are live C strings.
    checked(unsafe { libc::syscall(libc::SYS_pivot_root, new_root.as_ptr(), put_old.as_ptr()) })
        .map(|_| ())
}

/// Whether the path names something this process may write.
pub fn may_write(path: &str) -> bool {
    let Ok(path) = CString::new(path) else {
        return false;
    };
    // SAFETY: the path is a live C string.
    unsafe { libc::access(path.as_ptr(), libc::W_OK) == 0 }
}

/// pidfd_send_signal(2): signals the process the descriptor holds, and no
/// other that has since been given its number.
pub fn signal_through(pidfd: RawFd, signal: libc::c_int) -> Answer<()> {
    // SAFETY: four integers at full width; no signal information is given.
    checked(unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            libc::c_long::from(pidfd),
            libc::c_long::from(signal),
            0 as libc::c_long,
            0 as libc::c_long,
        )
    })
    .map(|_| ())
}
