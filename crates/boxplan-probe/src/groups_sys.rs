//! The system calls of A35 to A43 that `sys` does not have, each returning
//! the kernel's own answer: a value, or the error number it refused with.
//!
//! Every `unsafe` block here is one call into the kernel with arguments this
//! file built.

use crate::sys::{Answer, Errno, c_string, checked, close_on_exec, last};
use std::os::fd::RawFd;

/// The supplementary groups of this process.
pub fn groups() -> Answer<Vec<u32>> {
    // SAFETY: with a length of 0 getgroups writes nothing and answers how
    // many groups there are.
    let count = checked(libc::c_long::from(unsafe {
        libc::getgroups(0, std::ptr::null_mut())
    }))?;
    let mut held = vec![0_u32; usize::try_from(count).unwrap_or(0)];
    let room = libc::c_int::try_from(held.len()).unwrap_or(libc::c_int::MAX);
    // SAFETY: the pointer and the length are of one live buffer.
    let got = checked(libc::c_long::from(unsafe {
        libc::getgroups(room, held.as_mut_ptr())
    }))?;
    held.truncate(usize::try_from(got).unwrap_or(0));
    Ok(held)
}

/// send(2): how many bytes were taken.
pub fn send(fd: RawFd, bytes: &[u8], flags: libc::c_int) -> Answer<usize> {
    // SAFETY: the pointer and the length are of one live slice.
    let sent = unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), flags) };
    usize::try_from(sent).map_err(|_| last())
}

/// recv(2): up to `most` bytes, none at the end of the stream.
pub fn receive(fd: RawFd, most: usize, flags: libc::c_int) -> Answer<Vec<u8>> {
    let mut bytes = vec![0_u8; most];
    // SAFETY: the pointer and the length are of one live buffer.
    let got = unsafe { libc::recv(fd, bytes.as_mut_ptr().cast(), most, flags) };
    bytes.truncate(usize::try_from(got).map_err(|_| last())?);
    Ok(bytes)
}

/// What a process does with a signal, of the two that name no handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// The kernel's own action for the signal.
    Default,
    /// The signal is dropped.
    Ignore,
}

/// rt_sigaction(2) itself, with no flags and an empty mask: the C library's
/// wrapper refuses the signals it keeps for its threads.
pub fn set_action(number: libc::c_int, action: Action) -> Answer<()> {
    let handler: libc::c_ulong = match action {
        Action::Default => 0,
        Action::Ignore => 1,
    };
    // The kernel's own layout: the handler, the flags, the restorer, and a
    // mask of one word.
    let action: [libc::c_ulong; 4] = [handler, 0, 0, 0];
    // SAFETY: the kernel reads the four words given, with a mask of the 8
    // bytes stated, and writes nothing. The handler is SIG_DFL or SIG_IGN,
    // so no code of this process is ever called for the signal.
    let result = unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            libc::c_long::from(number),
            action.as_ptr(),
            std::ptr::null::<libc::c_ulong>(),
            8 as libc::c_long,
        )
    };
    checked(result).map(|_| ())
}

/// waitpid(2) with options: the pid it answers for (0 for none yet) and the
/// wait status.
pub fn wait_with(pid: libc::pid_t, options: libc::c_int) -> Answer<(libc::pid_t, i32)> {
    let mut status: libc::c_int = 0;
    // SAFETY: waitpid writes one int through the pointer given.
    let found = unsafe { libc::waitpid(pid, &raw mut status, options) };
    checked(libc::c_long::from(found)).map(|_| (found, status))
}

/// A new pseudoterminal, both ends close-on-exec: (master, slave).
pub fn open_pty() -> Answer<(RawFd, RawFd)> {
    let (mut master, mut slave): (libc::c_int, libc::c_int) = (-1, -1);
    // SAFETY: openpty writes one descriptor through each of the first two
    // pointers; the name, the settings and the size are not asked for.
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
    close_on_exec(master)?;
    close_on_exec(slave)?;
    Ok((master, slave))
}

/// The path of the terminal a descriptor is open on.
pub fn terminal_name(fd: RawFd) -> Answer<String> {
    let mut name = [0_u8; 256];
    // SAFETY: ttyname_r writes at most the length given into the buffer,
    // and ends what it writes with a zero byte.
    let code = unsafe { libc::ttyname_r(fd, name.as_mut_ptr().cast(), name.len()) };
    if code != 0 {
        return Err(Errno(code));
    }
    let length = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    Ok(String::from_utf8_lossy(&name[..length]).into_owned())
}

/// What tells one file from another, and for a device which one it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The device the file is on.
    pub device: u64,
    /// Its inode there.
    pub inode: u64,
    /// The device it is, for a device file.
    pub number: u64,
}

/// fstat(2), for the identity of an open file.
pub fn identity(fd: RawFd) -> Answer<Identity> {
    // SAFETY: an all-zero stat is a valid one to hand to fstat, which
    // writes the one structure given.
    let (result, found) = unsafe {
        let mut found: libc::stat = std::mem::zeroed();
        (libc::fstat(fd, &raw mut found), found)
    };
    checked(libc::c_long::from(result))?;
    Ok(Identity {
        device: found.st_dev,
        inode: found.st_ino,
        number: found.st_rdev,
    })
}

/// A new directory only its maker can enter, under the system's temporary
/// directory, its name starting with `prefix`.
pub fn temporary_directory_named(prefix: &str) -> Answer<std::path::PathBuf> {
    let template = std::env::temp_dir().join(format!("{prefix}XXXXXX"));
    let template = template.to_str().ok_or(Errno(libc::EINVAL))?;
    let mut name = c_string(template)?.into_bytes_with_nul();
    // SAFETY: mkdtemp rewrites the last six characters of the live,
    // zero-ended buffer given, in place, and no more.
    let made = unsafe { libc::mkdtemp(name.as_mut_ptr().cast()) };
    if made.is_null() {
        return Err(last());
    }
    name.pop();
    String::from_utf8(name)
        .map(std::path::PathBuf::from)
        .map_err(|_| Errno(libc::EINVAL))
}

/// The flags of a descriptor, as fcntl(2) with F_GETFD gives them.
pub fn descriptor_flags(fd: RawFd) -> Answer<i32> {
    // SAFETY: fcntl with F_GETFD takes no further argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    checked(libc::c_long::from(flags)).map(|_| flags)
}

/// The flags of the network device named, as SIOCGIFFLAGS gives them.
pub fn interface_flags(socket: RawFd, name: &str) -> Answer<u16> {
    // A struct ifreq: 16 bytes of name, then 24 of which the first two are
    // the flags.
    let mut request = [0_u8; 40];
    let name = name.as_bytes();
    if name.len() >= 16 {
        return Err(Errno(libc::EINVAL));
    }
    request[..name.len()].copy_from_slice(name);
    // SAFETY: SIOCGIFFLAGS reads and writes one struct ifreq, which is 40
    // bytes or fewer wherever Linux runs, through the pointer given.
    let result = unsafe { libc::ioctl(socket, libc::SIOCGIFFLAGS as _, request.as_mut_ptr()) };
    checked(libc::c_long::from(result))?;
    Ok(u16::from_ne_bytes([request[16], request[17]]))
}
