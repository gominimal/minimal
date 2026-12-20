//! The system calls of A47 to A54 that `sys` does not have, each returning
//! the kernel's own answer: a value, or the error number it refused with.
//!
//! Every `unsafe` block here is one call into the kernel with arguments this
//! file built.

use crate::sys::{Answer, c_string, checked, descriptor};
use std::os::fd::RawFd;

/// CAP_NET_BIND_SERVICE, as capset(2) numbers it.
pub const CAP_NET_BIND_SERVICE: u32 = 10;
/// CAP_NET_RAW.
pub const CAP_NET_RAW: u32 = 13;

/// The third version of the capability header, for this process.
const HEADER: [u32; 2] = [0x2008_0522, 0];

/// The effective, permitted and inheritable capability sets of this
/// process, in that order.
pub fn capability_sets() -> Answer<[u64; 3]> {
    let mut data: [u32; 6] = [0; 6];
    // SAFETY: capget reads the header and writes two words of each set, as
    // the version given says.
    checked(unsafe { libc::syscall(libc::SYS_capget, HEADER.as_ptr(), data.as_mut_ptr()) })?;
    let set = |low: u32, high: u32| u64::from(low) | (u64::from(high) << 32);
    Ok([
        set(data[0], data[3]),
        set(data[1], data[4]),
        set(data[2], data[5]),
    ])
}

/// Sets the effective, permitted and inheritable sets, in that order.
pub fn set_capability_sets(sets: [u64; 3]) -> Answer<()> {
    let low = |set: u64| (set & 0xffff_ffff) as u32;
    let high = |set: u64| (set >> 32) as u32;
    let data: [u32; 6] = [
        low(sets[0]),
        low(sets[1]),
        low(sets[2]),
        high(sets[0]),
        high(sets[1]),
        high(sets[2]),
    ];
    // SAFETY: capset reads the header and the data, each as long as the
    // version given says.
    checked(unsafe { libc::syscall(libc::SYS_capset, HEADER.as_ptr(), data.as_ptr()) }).map(|_| ())
}

/// Gives a file one permitted capability, marked effective or not: the
/// second version of the `security.capability` attribute.
pub fn set_file_capability(path: &str, capability: u32, effective: bool) -> Answer<()> {
    // The version and the effective flag, then the low and high words of
    // the permitted and inheritable sets, each little-endian.
    let mut value = [0_u8; 20];
    value[..4].copy_from_slice(&(0x0200_0000 | u32::from(effective)).to_le_bytes());
    let word = usize::try_from(capability / 32).unwrap_or(0).min(1);
    let at = 4 + word * 8;
    value[at..at + 4].copy_from_slice(&(1_u32 << (capability % 32)).to_le_bytes());
    let path = c_string(path)?;
    // SAFETY: the path and the name are live C strings, and the value is
    // read for the length given.
    let result = unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"security.capability".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    checked(libc::c_long::from(result)).map(|_| ())
}

/// The flags of the mount a path is on, as statvfs(2) gives them.
pub fn mount_flags(path: &str) -> Answer<libc::c_ulong> {
    let path = c_string(path)?;
    // SAFETY: the path is a live C string, and an all-zero statvfs is a
    // valid one to hand to statvfs, which writes the one structure given.
    let (result, found) = unsafe {
        let mut found: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(path.as_ptr(), &raw mut found), found)
    };
    checked(libc::c_long::from(result))?;
    Ok(found.f_flag)
}

/// The uid and gid that own a file, as this process's namespace shows them.
pub fn owner(path: &str) -> Answer<(u32, u32)> {
    let path = c_string(path)?;
    // SAFETY: the path is a live C string, and an all-zero stat is a valid
    // one to hand to stat, which writes the one structure given.
    let (result, found) = unsafe {
        let mut found: libc::stat = std::mem::zeroed();
        (libc::stat(path.as_ptr(), &raw mut found), found)
    };
    checked(libc::c_long::from(result))?;
    Ok((found.st_uid, found.st_gid))
}

/// Asks for the exclusive lock of an open file, without waiting for it.
pub fn lock_now(fd: RawFd) -> Answer<()> {
    // SAFETY: two integers.
    checked(libc::c_long::from(unsafe {
        libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB)
    }))
    .map(|_| ())
}

/// dup(2): another descriptor of the same open file.
pub fn dup(fd: RawFd) -> Answer<RawFd> {
    // SAFETY: one integer.
    descriptor(libc::c_long::from(unsafe { libc::dup(fd) }))
}
