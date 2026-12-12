//! The system calls the identity and mount probes make that `sys` does not
//! have, each returning the kernel's own answer.
//!
//! Every `unsafe` block here is one call into the kernel with arguments this
//! file built.

use crate::sys::{AT_EMPTY_PATH, Answer, Errno, c_string, checked, descriptor};
use std::os::fd::RawFd;

/// openat2(2): refuse every symbolic link.
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// openat2(2): refuse a lookup that leaves the directory.
pub const RESOLVE_BENEATH: u64 = 0x08;
/// openat2(2): treat the directory as the root.
pub const RESOLVE_IN_ROOT: u64 = 0x10;

const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;

/// openat(2), close-on-exec, of a path that exists below a directory.
pub fn open_at(directory: RawFd, path: &str, flags: libc::c_int) -> Answer<RawFd> {
    let path = c_string(path)?;
    // SAFETY: the path is a live C string; no file is created, so no mode
    // is read.
    let fd = unsafe { libc::openat(directory, path.as_ptr(), flags | libc::O_CLOEXEC) };
    descriptor(libc::c_long::from(fd))
}

/// mkdirat(2).
pub fn make_directory_at(directory: RawFd, path: &str, mode: libc::mode_t) -> Answer<()> {
    let path = c_string(path)?;
    // SAFETY: the path is a live C string.
    checked(libc::c_long::from(unsafe {
        libc::mkdirat(directory, path.as_ptr(), mode)
    }))
    .map(|_| ())
}

/// Whether fstatat(2) finds the path below a directory, following links.
pub fn exists_at(directory: RawFd, path: &str) -> Answer<()> {
    let path = c_string(path)?;
    // SAFETY: an all-zero stat is a valid one to hand to fstatat, which
    // writes only into it; the path is a live C string.
    let result = unsafe {
        let mut found: libc::stat = std::mem::zeroed();
        libc::fstatat(directory, path.as_ptr(), &raw mut found, 0)
    };
    checked(libc::c_long::from(result)).map(|_| ())
}

/// fchown(2) of the owner alone; the group is left as it is.
pub fn give_to(fd: RawFd, uid: u32) -> Answer<()> {
    // SAFETY: three integers; a gid of all ones means no change.
    checked(libc::c_long::from(unsafe {
        libc::fchown(fd, uid, libc::gid_t::MAX)
    }))
    .map(|_| ())
}

/// umount2(2) with MNT_DETACH.
pub fn unmount_lazily(path: &str) -> Answer<()> {
    let path = c_string(path)?;
    // SAFETY: the path is a live C string.
    checked(libc::c_long::from(unsafe {
        libc::umount2(path.as_ptr(), libc::MNT_DETACH)
    }))
    .map(|_| ())
}

/// What mount_setattr(2) reads.
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// mount_setattr(2) on the tree a descriptor holds, asking only that it be
/// mapped through the user namespace given.
pub fn idmap_tree(tree: RawFd, userns: RawFd) -> Answer<()> {
    let userns_fd = u64::try_from(userns).map_err(|_| Errno(libc::EBADF))?;
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_IDMAP,
        attr_clr: 0,
        propagation: 0,
        userns_fd,
    };
    // SAFETY: the path is an empty C string literal, and the attributes
    // live across the call and are as long as the size given.
    checked(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::c_long::from(tree),
            c"".as_ptr(),
            libc::c_long::from(AT_EMPTY_PATH),
            &raw const attr,
            std::mem::size_of::<MountAttr>(),
        )
    })
    .map(|_| ())
}

/// What openat2(2) reads.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// openat2(2) of a path that exists.
pub fn openat2(directory: RawFd, path: &str, flags: u64, resolve: u64) -> Answer<RawFd> {
    let path = c_string(path)?;
    let how = OpenHow {
        flags,
        mode: 0,
        resolve,
    };
    // SAFETY: the path is a live C string, and the instructions live across
    // the call and are as long as the size given.
    descriptor(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::c_long::from(directory),
            path.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    })
}

/// mount_setattr(2): the mount is read-only.
pub const MOUNT_ATTR_RDONLY: u64 = 0x01;
/// mount_setattr(2): set-id bits on the mount are ignored.
pub const MOUNT_ATTR_NOSUID: u64 = 0x02;

/// mount_setattr(2) on the mount a descriptor holds: sets and clears the
/// attributes given. `flags` says whether the mounts below it change too.
pub fn set_mount_attributes(mount: RawFd, flags: u32, set: u64, clear: u64) -> Answer<()> {
    let attr = MountAttr {
        attr_set: set,
        attr_clr: clear,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: the path is an empty C string literal, and the attributes
    // live across the call and are as long as the size given.
    checked(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::c_long::from(mount),
            c"".as_ptr(),
            libc::c_long::from(flags),
            &raw const attr,
            std::mem::size_of::<MountAttr>(),
        )
    })
    .map(|_| ())
}

/// fstat(2), for the type of the file a descriptor is open on.
pub fn file_type(fd: RawFd) -> Answer<libc::mode_t> {
    // SAFETY: an all-zero stat is a valid one to hand to fstat, which
    // writes only into it.
    let (result, found) = unsafe {
        let mut found: libc::stat = std::mem::zeroed();
        (libc::fstat(fd, &raw mut found), found)
    };
    checked(libc::c_long::from(result)).map(|_| found.st_mode & libc::S_IFMT)
}
