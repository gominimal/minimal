//! The system calls of the probes in `exec.rs` that `sys.rs` does not have,
//! each returning the kernel's own answer: a value, or the error number it
//! refused with.
//!
//! Every `unsafe` block here is one call into the kernel with arguments this
//! file built.

use crate::sys::{Answer, Errno, checked, descriptor};
use std::ffi::CString;
use std::os::fd::RawFd;

/// Whether the path names something this process may execute.
pub fn may_execute(path: &str) -> bool {
    let Ok(path) = CString::new(path) else {
        return false;
    };
    // SAFETY: the path is a live C string.
    unsafe { libc::access(path.as_ptr(), libc::F_OK | libc::X_OK) == 0 }
}

/// rt_sigprocmask(2) with a set of the kernel's size, eight bytes.
fn signal_mask(how: libc::c_int, set: u64) {
    // SAFETY: the kernel reads eight bytes through the first pointer, the
    // size named, and is given no place to write the old set.
    unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::c_long::from(how),
            &raw const set,
            std::ptr::null::<u64>(),
            std::mem::size_of::<u64>(),
        );
    }
}

/// Adds one signal to those this thread blocks.
pub fn block(signal: libc::c_int) {
    signal_mask(libc::SIG_BLOCK, 1 << (signal - 1));
}

/// Has this thread block no signal.
pub fn block_nothing() {
    signal_mask(libc::SIG_SETMASK, 0);
}

/// dup2(2): the new descriptor is not close-on-exec.
pub fn dup2(from: RawFd, to: RawFd) -> Answer<()> {
    // SAFETY: two integers.
    checked(libc::c_long::from(unsafe { libc::dup2(from, to) })).map(|_| ())
}

/// Marks every descriptor from `first` up close-on-exec, in one call.
pub fn mark_close_on_exec_from(first: RawFd) -> Answer<()> {
    const CLOSE_RANGE_CLOEXEC: libc::c_long = 4;
    // SAFETY: three integers.
    checked(unsafe {
        libc::syscall(
            libc::SYS_close_range,
            libc::c_long::from(first),
            0xFFFF_FFFF as libc::c_long,
            CLOSE_RANGE_CLOEXEC,
        )
    })
    .map(|_| ())
}

/// fstat(2), for whether the descriptor is open; what it describes is not
/// read.
pub fn is_open(fd: RawFd) -> Answer<()> {
    let mut described = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes one stat through the pointer given.
    checked(libc::c_long::from(unsafe {
        libc::fstat(fd, described.as_mut_ptr())
    }))
    .map(|_| ())
}

/// setsid(2).
pub fn setsid() -> Answer<()> {
    // SAFETY: setsid takes nothing.
    checked(libc::c_long::from(unsafe { libc::setsid() })).map(|_| ())
}

/// This process's session.
pub fn session() -> libc::pid_t {
    // SAFETY: one integer; 0 names the caller.
    unsafe { libc::getsid(0) }
}

/// Makes a new session keyring with no name and joins it; its serial.
pub fn join_new_session_keyring() -> Answer<libc::c_long> {
    // SAFETY: KEYCTL_JOIN_SESSION_KEYRING with a null name reads nothing.
    checked(unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            libc::c_long::from(libc::KEYCTL_JOIN_SESSION_KEYRING),
            0 as libc::c_long,
        )
    })
}

/// A key as the kernel describes it: `type;uid;gid;perm;description`.
pub fn key_description(key: libc::c_long) -> Answer<String> {
    let mut text = [0_u8; 256];
    // SAFETY: KEYCTL_DESCRIBE writes at most the length given into the buffer.
    checked(unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            libc::c_long::from(libc::KEYCTL_DESCRIBE),
            key,
            text.as_mut_ptr(),
            text.len(),
        )
    })?;
    let end = text
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(text.len());
    Ok(String::from_utf8_lossy(&text[..end]).into_owned())
}

/// The soft and hard limits on open files, the kernel's 64 bits of each.
pub fn open_files_limit() -> Answer<(u64, u64)> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit through the pointer given.
    checked(libc::c_long::from(unsafe {
        libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit)
    }))?;
    Ok((limit.rlim_cur, limit.rlim_max))
}

/// setrlimit(2) for the limits on open files.
pub fn set_open_files_limit(soft: u64, hard: u64) -> Answer<()> {
    let limit = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: setrlimit reads one rlimit through the pointer given.
    checked(libc::c_long::from(unsafe {
        libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit)
    }))
    .map(|_| ())
}

/// A new pseudoterminal that is nobody's controlling terminal: (master,
/// slave).
pub fn open_terminal() -> Answer<(RawFd, RawFd)> {
    let (mut master, mut slave): (libc::c_int, libc::c_int) = (-1, -1);
    // SAFETY: openpty writes two descriptors through the first two pointers
    // and reads nothing through the three that are null.
    let result = unsafe {
        libc::openpty(
            &raw mut master,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    checked(libc::c_long::from(result))?;
    Ok((master, slave))
}

/// struct clone_args, its third version: the last field is the cgroup's
/// descriptor.
#[repr(C)]
struct CloneArguments {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

/// clone3(2) as a fork whose child is born in the cgroup the descriptor
/// names: 0 in the child, the child's pid in the parent.
pub fn clone_into_cgroup(cgroup: RawFd) -> Answer<libc::pid_t> {
    const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
    let arguments = CloneArguments {
        flags: CLONE_INTO_CGROUP,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: u64::try_from(cgroup).map_err(|_| Errno(libc::EBADF))?,
    };
    // SAFETY: clone3 reads the arguments, of the size given. With no stack
    // and no flag that shares memory the child is a copy, as after fork: the
    // probes are single-threaded where they clone, and a child calls only
    // what the system files wrap before it ends.
    let pid = checked(unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &raw const arguments,
            std::mem::size_of::<CloneArguments>(),
        )
    })?;
    libc::pid_t::try_from(pid).map_err(|_| Errno(libc::EINVAL))
}

/// pidfd_open(2): a descriptor of the process, close-on-exec.
pub fn pidfd_open(pid: libc::pid_t) -> Answer<RawFd> {
    // SAFETY: two integers.
    descriptor(unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            libc::c_long::from(pid),
            0 as libc::c_long,
        )
    })
}

/// setns(2): enters the namespaces of the kinds named that the descriptor's
/// process is in, all of them or none.
pub fn setns(fd: RawFd, kinds: libc::c_int) -> Answer<()> {
    // SAFETY: two integers.
    checked(libc::c_long::from(unsafe { libc::setns(fd, kinds) })).map(|_| ())
}

/// The host name of this process's UTS namespace.
pub fn host_name() -> Answer<String> {
    let mut name = [0_u8; 1024];
    // SAFETY: gethostname writes at most the length given into the buffer;
    // the last byte is kept back, so the name ends in a zero.
    let result = unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
    checked(libc::c_long::from(result))?;
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    Ok(String::from_utf8_lossy(&name[..end]).into_owned())
}

/// sethostname(2), for this process's UTS namespace.
pub fn set_host_name(name: &str) -> Answer<()> {
    // SAFETY: the pointer and the length are of one live string.
    checked(libc::c_long::from(unsafe {
        libc::sethostname(name.as_ptr().cast(), name.len())
    }))
    .map(|_| ())
}

/// clone3(2) as a fork with the flags given and `CLONE_PIDFD` and
/// `CLONE_INTO_CGROUP`: the child is born in the cgroup the descriptor
/// names. 0 in the child; in the parent the child's pid and a descriptor of
/// it.
pub fn clone_with_pidfd(flags: u64, cgroup: RawFd) -> Answer<(libc::pid_t, RawFd)> {
    const CLONE_PIDFD: u64 = 0x1000;
    const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
    let mut pidfd: libc::c_int = -1;
    let arguments = CloneArguments {
        flags: flags | CLONE_PIDFD | CLONE_INTO_CGROUP,
        pidfd: (&raw mut pidfd).addr() as u64,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: u64::try_from(cgroup).map_err(|_| Errno(libc::EBADF))?,
    };
    // SAFETY: clone3 reads the arguments, of the size given, and writes one
    // descriptor through the pointer in them, which is live across the
    // call. With no stack and no flag that shares memory the child is a
    // copy, as after fork: the caller is single-threaded where it clones,
    // and a child calls only what the system files wrap before it ends.
    let pid = checked(unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &raw const arguments,
            std::mem::size_of::<CloneArguments>(),
        )
    })?;
    libc::pid_t::try_from(pid)
        .map(|pid| (pid, pidfd))
        .map_err(|_| Errno(libc::EINVAL))
}
