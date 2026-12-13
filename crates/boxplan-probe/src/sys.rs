//! The system calls the probes make, each returning the kernel's own answer:
//! a value, or the error number it refused with.
//!
//! Every `unsafe` block here is one call into the kernel with arguments this
//! file built. A probe that needs a call adds a function here and none of
//! its own.

use std::ffi::CString;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

/// What a probe found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The kernel behaves as the axiom says.
    Holds,
    /// It does not: a proof or the model rests on something false here.
    Broken,
    /// The kernel or filesystem lacks the feature: a fact, not a failure.
    Unsupported,
    /// The probe could not run: a setting it needs is absent, a tool missing.
    Skip,
}

impl Status {
    /// The word printed for it.
    pub fn word(self) -> &'static str {
        match self {
            Status::Holds => "HOLDS",
            Status::Broken => "BROKEN",
            Status::Unsupported => "UNSUPPORTED",
            Status::Skip => "SKIP",
        }
    }

    /// `Holds` when `ok`, else `Broken`.
    pub fn of(ok: bool) -> Self {
        if ok { Status::Holds } else { Status::Broken }
    }
}

/// An error number the kernel refused a call with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Errno(pub i32);

impl std::fmt::Display for Errno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "errno {} ({})",
            self.0,
            std::io::Error::from_raw_os_error(self.0)
        )
    }
}

/// A call's answer.
pub type Answer<T> = Result<T, Errno>;

/// A probe's result: what it found and one line of detail, or the call that
/// kept it from running.
pub type Verdict = Answer<(Status, String)>;

/// The id a probe changes to where this process's own maps hold it.
pub const UNPRIVILEGED: u32 = 1000;

pub fn last() -> Errno {
    Errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

/// A call that answers -1 on refusal.
pub fn checked(result: libc::c_long) -> Answer<libc::c_long> {
    if result == -1 {
        Err(last())
    } else {
        Ok(result)
    }
}

/// A call that answers a descriptor, or -1 on refusal.
pub fn descriptor(result: libc::c_long) -> Answer<RawFd> {
    RawFd::try_from(checked(result)?).map_err(|_| Errno(libc::EBADF))
}

/// A string as a call takes one: ended by a zero byte, with none inside.
pub fn c_string(s: &str) -> Answer<CString> {
    CString::new(s).map_err(|_| Errno(libc::EINVAL))
}

/// 0, or the error number a call failed with.
pub fn code<T>(answer: Answer<T>) -> i32 {
    answer.err().map_or(0, |Errno(code)| code)
}

/// Capabilities, by the numbers `linux/capability.h` gives them.
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SETFCAP: u32 = 31;

/// A capability as its bit in a set.
pub const fn bit(capability: u32) -> u64 {
    1 << capability
}

/// Whether this process holds the capability in its effective set.
pub fn holds(capability: u32) -> bool {
    status_hex("CapEff") & bit(capability) != 0
}

/// One extent of this process's own id map: `count` ids starting at
/// `first`, in its own user namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub first: u32,
    pub count: u32,
}

impl Extent {
    /// Whether the ids `base..base + count` all lie in it.
    pub fn holds(self, base: u32, count: u32) -> bool {
        u64::from(self.first) <= u64::from(base)
            && u64::from(base) + u64::from(count) <= u64::from(self.first) + u64::from(self.count)
    }
}

/// The extents of this process's own `uid_map` or `gid_map`: the first and
/// third fields of each line.
pub fn own_extents(name: &str) -> Vec<Extent> {
    std::fs::read_to_string(format!("/proc/self/{name}"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace().map(str::parse::<u32>);
            match (fields.next(), fields.next(), fields.next()) {
                (Some(Ok(first)), Some(Ok(_)), Some(Ok(count))) => Some(Extent { first, count }),
                _ => None,
            }
        })
        .collect()
}

/// Whether `/proc/self/setgroups` reads allow.
pub fn setgroups_allowed() -> bool {
    std::fs::read_to_string("/proc/self/setgroups").is_ok_and(|text| text.trim() == "allow")
}

/// ioctl(2) on a namespace's file: the user namespace that owns it.
const NS_GET_USERNS: libc::Ioctl = 0xb701;

/// Whether the namespace of this process of that kind (`net`, `mnt`) is
/// owned by the user namespace this process is in. The kernel answers for
/// an owner outside that one with a refusal.
pub fn own_user_namespace_owns(kind: &str) -> bool {
    let inode = |path: &str| {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(path).ok().map(|file| file.ino())
    };
    let Ok(namespace) = open(&format!("/proc/self/ns/{kind}"), libc::O_RDONLY) else {
        return false;
    };
    // SAFETY: the request reads no argument and answers a descriptor or -1.
    let owner = descriptor(libc::c_long::from(unsafe {
        libc::ioctl(namespace, NS_GET_USERNS)
    }));
    close(namespace);
    let Ok(owner) = owner else {
        return false;
    };
    let same = inode(&format!("/proc/self/fd/{owner}"))
        .is_some_and(|owner| Some(owner) == inode("/proc/self/ns/user"));
    close(owner);
    same
}

/// The inode the kernel gives the first user namespace, `PROC_USER_INIT_INO`.
const FIRST_USER_NAMESPACE: u64 = 0xEFFF_FFFD;

/// Whether this process is in the first user namespace, the one every
/// filesystem mounted at boot belongs to.
pub fn in_the_first_user_namespace() -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self/ns/user").is_ok_and(|file| file.ino() == FIRST_USER_NAMESPACE)
}

/// clone(2) as a fork into new namespaces: no new stack, no shared memory.
/// 0 in the child, the child's pid in the parent.
pub fn fork_into(flags: libc::c_int) -> Answer<libc::pid_t> {
    let flags = libc::c_ulong::from((flags | libc::SIGCHLD).cast_unsigned());
    // SAFETY: without CLONE_VM and with no stack given, clone is a fork; the
    // three pointers are read only with flags not passed here. No atfork
    // handler runs and no lock of the C library is reset: the probes are
    // single-threaded where they call this, so the child may allocate.
    let pid = unsafe { libc::syscall(libc::SYS_clone, flags, 0_usize, 0_usize, 0_usize, 0_usize) };
    checked(pid).map(|pid| libc::pid_t::try_from(pid).unwrap_or(-1))
}

/// The effective uid.
pub fn euid() -> u32 {
    // SAFETY: geteuid takes nothing and cannot fail.
    unsafe { libc::geteuid() }
}

/// prctl(2) with two arguments.
pub fn prctl(option: libc::c_int, second: libc::c_ulong, third: libc::c_ulong) -> Answer<i32> {
    // SAFETY: the options the probes pass take integers or, for a filter, a
    // pointer the caller keeps alive across the call.
    let result = unsafe { libc::prctl(option, second, third, 0, 0) };
    checked(libc::c_long::from(result)).map(|_| result)
}

/// The signal this process is sent when its parent dies, 0 for none.
pub fn pdeathsig() -> Answer<i32> {
    let mut value: libc::c_int = -1;
    // SAFETY: PR_GET_PDEATHSIG writes one int through the pointer given.
    let result = unsafe { libc::prctl(libc::PR_GET_PDEATHSIG, &raw mut value, 0, 0, 0) };
    checked(libc::c_long::from(result)).map(|_| value)
}

/// A field of `/proc/self/status`, without the space around it; empty if it
/// is not there.
pub fn status_field(name: &str) -> String {
    let prefix = format!("{name}:");
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .map_or_else(String::new, |rest| rest.trim().to_owned())
}

/// A field of the status that is a hexadecimal number, as a number.
pub fn status_hex(name: &str) -> u64 {
    u64::from_str_radix(&status_field(name), 16).unwrap_or(0)
}

/// setresuid(2) to one id.
pub fn setresuid(id: u32) -> Answer<()> {
    // SAFETY: three integers.
    checked(libc::c_long::from(unsafe { libc::setresuid(id, id, id) })).map(|_| ())
}

/// setresgid(2) to one id.
pub fn setresgid(id: u32) -> Answer<()> {
    // SAFETY: three integers.
    checked(libc::c_long::from(unsafe { libc::setresgid(id, id, id) })).map(|_| ())
}

/// setgroups(2).
pub fn setgroups(groups: &[u32]) -> Answer<()> {
    // SAFETY: the pointer and the length are of one live slice.
    checked(libc::c_long::from(unsafe {
        libc::setgroups(groups.len(), groups.as_ptr())
    }))
    .map(|_| ())
}

/// Leaves this process's ids for `id`: no supplementary groups where the
/// kernel lets them be cleared, then the gid, then the uid.
pub fn switch_to(id: u32) -> Answer<()> {
    if setgroups_allowed() {
        setgroups(&[])?;
    }
    setresgid(id)?;
    setresuid(id)
}

/// Clears the permitted, effective and inheritable capability sets.
pub fn clear_capability_sets() -> Answer<()> {
    narrow_capabilities(0)
}

/// Leaves in the permitted and effective sets what this process holds of
/// `stay`, and clears the inheritable set.
pub fn narrow_capabilities(stay: u64) -> Answer<()> {
    let held = status_hex("CapEff") & stay;
    let word = |half: u64| u32::try_from(half & 0xffff_ffff).unwrap_or(0);
    let (low, high) = (word(held), word(held >> 32));
    // The third version of the header, for this process, and two words of
    // each set: effective, permitted, inheritable.
    let header: [u32; 2] = [0x2008_0522, 0];
    let data: [u32; 6] = [low, low, 0, high, high, 0];
    // SAFETY: capset reads the header and the data, each as long as the
    // version given says.
    checked(unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) }).map(|_| ())
}

/// A pipe, both ends close-on-exec: (read end, write end).
pub fn pipe() -> Answer<(RawFd, RawFd)> {
    let mut ends: [libc::c_int; 2] = [-1; 2];
    // SAFETY: pipe2 writes two descriptors into the array given.
    checked(libc::c_long::from(unsafe {
        libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC)
    }))?;
    Ok((ends[0], ends[1]))
}

/// close(2); what it answers is not read.
pub fn close(fd: RawFd) {
    // SAFETY: one integer. A descriptor that is not open is refused.
    unsafe {
        libc::close(fd);
    }
}

/// Up to `most` bytes from a descriptor; nothing at its end or on an error.
pub fn read(fd: RawFd, most: usize) -> Vec<u8> {
    let mut bytes = vec![0_u8; most];
    // SAFETY: the pointer and the length are of one live buffer.
    let got = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), most) };
    bytes.truncate(usize::try_from(got).unwrap_or(0));
    bytes
}

/// Writes the bytes in one call; what it answers is not read.
pub fn write(fd: RawFd, bytes: &[u8]) {
    // SAFETY: the pointer and the length are of one live slice.
    unsafe {
        libc::write(fd, bytes.as_ptr().cast(), bytes.len());
    }
}

/// Whether the descriptor can be read from within `within`.
pub fn readable(fd: RawFd, within: Duration) -> bool {
    let mut one = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let milliseconds = libc::c_int::try_from(within.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: poll reads and writes the one entry given.
    unsafe { libc::poll(&raw mut one, 1, milliseconds) > 0 }
}

/// Whether every writer of the pipe goes away within `within`.
pub fn closed_within(read_end: RawFd, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        if readable(read_end, left) && read(read_end, 4096).is_empty() {
            return true;
        }
    }
}

/// fork(2): 0 in the child, the child's pid in the parent.
pub fn fork() -> Answer<libc::pid_t> {
    // SAFETY: the probes are single-threaded where they fork, and a child
    // calls only what this file wraps before it ends or execs.
    let pid = unsafe { libc::fork() };
    checked(libc::c_long::from(pid)).map(|_| pid)
}

/// Ends this process at once, with no cleanup.
pub fn exit_now(status: i32) -> ! {
    // SAFETY: _exit takes one integer and does not return.
    unsafe { libc::_exit(status) }
}

/// Waits for a child; its wait status, or -1.
pub fn wait(pid: libc::pid_t) -> i32 {
    let mut status: libc::c_int = -1;
    // SAFETY: waitpid writes one int through the pointer given.
    unsafe {
        libc::waitpid(pid, &raw mut status, 0);
    }
    status
}

/// kill(2); what it answers is not read.
pub fn kill(pid: libc::pid_t, signal: libc::c_int) {
    // SAFETY: two integers.
    unsafe {
        libc::kill(pid, signal);
    }
}

/// Sleeps.
pub fn sleep(time: Duration) {
    std::thread::sleep(time);
}

/// Opens a path with the flags given, and closes it again.
pub fn open_and_close(path: &str, flags: libc::c_int) -> Answer<()> {
    let path = CString::new(path).map_err(|_| Errno(libc::EINVAL))?;
    // SAFETY: the path is a live C string.
    let fd = unsafe { libc::open(path.as_ptr(), flags) };
    checked(libc::c_long::from(fd))?;
    close(fd);
    Ok(())
}

/// Replaces this process with a program; returns only if that failed.
pub fn exec(program: &str, arguments: &[&str]) -> Errno {
    let Ok(program) = CString::new(program) else {
        return Errno(libc::EINVAL);
    };
    let owned: Vec<CString> = arguments
        .iter()
        .filter_map(|a| CString::new(*a).ok())
        .collect();
    let mut pointers: Vec<*const libc::c_char> = owned.iter().map(|a| a.as_ptr()).collect();
    pointers.push(std::ptr::null());
    // SAFETY: the program and each argument are live C strings, and the
    // list ends with a null pointer.
    unsafe {
        libc::execv(program.as_ptr(), pointers.as_ptr());
    }
    last()
}

/// The kernel's release and the machine's name, as uname(2) gives them.
pub fn kernel() -> (String, String) {
    // SAFETY: an all-zero utsname is a valid one to hand to uname, which
    // fills it with strings that end in a zero byte.
    let name = unsafe {
        let mut name: libc::utsname = std::mem::zeroed();
        libc::uname(&raw mut name);
        name
    };
    let text = |field: &[libc::c_char]| -> String {
        let bytes: Vec<u8> = field
            .iter()
            .take_while(|c| **c != 0)
            .map(|c| c.to_ne_bytes()[0])
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    (text(&name.release), text(&name.machine))
}

/// One classic BPF instruction.
#[repr(C)]
pub struct SockFilter {
    code: libc::c_ushort,
    jt: libc::c_uchar,
    jf: libc::c_uchar,
    k: libc::c_uint,
}

#[repr(C)]
struct SockFprog {
    len: libc::c_ushort,
    filter: *const SockFilter,
}

/// Installs a seccomp filter of one instruction that allows every call.
pub fn install_allow_filter() -> Answer<()> {
    let allow = [SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x7fff_0000,
    }];
    let program = SockFprog {
        len: 1,
        filter: allow.as_ptr(),
    };
    // SAFETY: the program and its one instruction live across the call.
    let result = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const program,
            0,
            0,
        )
    };
    checked(libc::c_long::from(result)).map(|_| ())
}

/// unshare(2).
pub fn unshare(flags: libc::c_int) -> Answer<()> {
    // SAFETY: one integer of flags.
    checked(libc::c_long::from(unsafe { libc::unshare(flags) })).map(|_| ())
}

/// This process's pid, as its own pid namespace numbers it.
pub fn pid() -> libc::pid_t {
    // SAFETY: getpid takes nothing and cannot fail.
    unsafe { libc::getpid() }
}

/// The parent's pid, 0 when the parent is outside this pid namespace.
pub fn parent() -> libc::pid_t {
    // SAFETY: getppid takes nothing and cannot fail.
    unsafe { libc::getppid() }
}

/// mount(2) with no data.
pub fn mount(source: &str, target: &str, kind: Option<&str>, flags: libc::c_ulong) -> Answer<()> {
    let text = |s: &str| CString::new(s).map_err(|_| Errno(libc::EINVAL));
    let (source, target) = (text(source)?, text(target)?);
    let kind = kind.map(text).transpose()?;
    let kind_pointer = kind.as_ref().map_or(std::ptr::null(), |k| k.as_ptr());
    // SAFETY: each pointer is a live C string or null, and no data is given.
    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            kind_pointer,
            flags,
            std::ptr::null(),
        )
    };
    checked(libc::c_long::from(result)).map(|_| ())
}

/// Has this process ignore a signal from here on.
pub fn ignore(signal: libc::c_int) {
    // SAFETY: SIG_IGN is a disposition the kernel defines; no handler runs.
    unsafe {
        libc::signal(signal, libc::SIG_IGN);
    }
}

/// Whether the other end of a pipe hangs up within `within`, asking for no
/// other event.
pub fn hung_up(fd: RawFd, within: Duration) -> bool {
    let mut one = libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    };
    let milliseconds = libc::c_int::try_from(within.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: poll reads and writes the one entry given.
    let ready = unsafe { libc::poll(&raw mut one, 1, milliseconds) };
    ready > 0 && one.revents & libc::POLLHUP != 0
}

/// A wait status as one number: the exit code, or minus the signal that
/// ended the process.
pub fn exit_code(status: i32) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -libc::WTERMSIG(status)
    }
}

/// write(2), answering as the kernel did.
pub fn write_answer(fd: RawFd, bytes: &[u8]) -> Answer<()> {
    // SAFETY: the pointer and the length are of one live slice.
    let wrote = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    checked(wrote as libc::c_long).map(|_| ())
}

/// kill(2), answering as the kernel did.
pub fn kill_answer(pid: libc::pid_t, signal: libc::c_int) -> Answer<()> {
    // SAFETY: two integers.
    checked(libc::c_long::from(unsafe { libc::kill(pid, signal) })).map(|_| ())
}

/// The names in a directory that are all digits, in the order of their text.
pub fn numeric_names(directory: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    names.sort();
    names
}

/// A truth value as the first probe printed one.
pub fn truth(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

/// An error of the standard library as the kernel's number.
pub fn number(error: &std::io::Error) -> Errno {
    Errno(error.raw_os_error().unwrap_or(0))
}

/// open_tree(2): a detached copy of the tree, not the tree itself.
pub const OPEN_TREE_CLONE: u32 = 1;
/// open_tree(2): the descriptor is close-on-exec.
pub const OPEN_TREE_CLOEXEC: u32 = libc::O_CLOEXEC as u32;
/// An empty path names the descriptor itself.
pub const AT_EMPTY_PATH: u32 = 0x1000;
/// The whole tree under the mount.
pub const AT_RECURSIVE: u32 = 0x8000;
/// move_mount(2): an empty source path names the source descriptor.
pub const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x04;
/// move_mount(2): an empty target path names the target descriptor.
pub const MOVE_MOUNT_T_EMPTY_PATH: u32 = 0x40;
/// fsopen(2) and fsmount(2): the descriptor is close-on-exec.
pub const FS_CLOEXEC: u32 = 1;

const FSCONFIG_SET_STRING: libc::c_long = 1;
const FSCONFIG_CMD_CREATE: libc::c_long = 6;

/// The effective gid.
pub fn egid() -> u32 {
    // SAFETY: getegid takes nothing and cannot fail.
    unsafe { libc::getegid() }
}

/// open(2), close-on-exec, of a path that exists.
pub fn open(path: &str, flags: libc::c_int) -> Answer<RawFd> {
    let path = c_string(path)?;
    // SAFETY: the path is a live C string; no file is created, so no mode
    // is read.
    let fd = unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC) };
    descriptor(libc::c_long::from(fd))
}

/// open(2), close-on-exec, with the mode of the file it may make.
pub fn open_with_mode(path: &str, flags: libc::c_int, mode: libc::c_uint) -> Answer<RawFd> {
    let path = c_string(path)?;
    // SAFETY: the path is a live C string; the mode is read only when the
    // flags make a file.
    let fd = unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    descriptor(libc::c_long::from(fd))
}

/// Up to `most` bytes from a descriptor, answering as the kernel did;
/// nothing at its end.
pub fn read_answer(fd: RawFd, most: usize) -> Answer<Vec<u8>> {
    let mut bytes = vec![0_u8; most];
    // SAFETY: the pointer and the length are of one live buffer.
    let got = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), most) };
    let got = usize::try_from(got).map_err(|_| last())?;
    bytes.truncate(got);
    Ok(bytes)
}

/// Sets the close-on-exec flag of a descriptor.
pub fn close_on_exec(fd: RawFd) -> Answer<()> {
    // SAFETY: three integers.
    checked(libc::c_long::from(unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC)
    }))
    .map(|_| ())
}

/// Gives a signal its default action from here on.
pub fn default_action(signal: libc::c_int) {
    // SAFETY: SIG_DFL is a disposition the kernel defines; no handler runs.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
    }
}

/// The status a process exits with from [`exit_on`]'s handler.
pub const HANDLED: i32 = 77;

extern "C" fn exit_handled(_: libc::c_int) {
    // SAFETY: `_exit` is async-signal-safe.
    unsafe { libc::_exit(HANDLED) }
}

/// Gives a signal a handler from here on, which exits with [`HANDLED`].
pub fn exit_on(signal: libc::c_int) {
    let handler: extern "C" fn(libc::c_int) = exit_handled;
    // SAFETY: the handler calls nothing but `_exit`.
    unsafe {
        libc::signal(signal, handler as libc::sighandler_t);
    }
}

/// An IPv4 UDP socket, close-on-exec.
pub fn datagram_socket() -> Answer<RawFd> {
    // SAFETY: three integers.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    descriptor(libc::c_long::from(fd))
}

/// A connected pair of Unix stream sockets, both close-on-exec.
pub fn socket_pair() -> Answer<(RawFd, RawFd)> {
    let mut ends: [libc::c_int; 2] = [-1; 2];
    // SAFETY: socketpair writes two descriptors into the array given.
    let result = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            ends.as_mut_ptr(),
        )
    };
    checked(libc::c_long::from(result))?;
    Ok((ends[0], ends[1]))
}

/// A control message that carries one descriptor, as the kernel lays it out.
#[repr(C)]
struct Rights {
    length: usize,
    level: libc::c_int,
    kind: libc::c_int,
    descriptor: libc::c_int,
    pad: libc::c_int,
}

/// The length of the header and the one descriptor, without the padding.
const RIGHTS_LENGTH: usize = size_of::<Rights>() - size_of::<libc::c_int>();

/// Sends the bytes and, with them, a descriptor.
pub fn send_descriptor(socket: RawFd, bytes: &[u8], fd: RawFd) -> Answer<()> {
    let mut part = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let mut rights = Rights {
        length: RIGHTS_LENGTH,
        level: libc::SOL_SOCKET,
        kind: libc::SCM_RIGHTS,
        descriptor: fd,
        pad: 0,
    };
    // SAFETY: an all-zero msghdr is a valid one.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &raw mut part;
    message.msg_iovlen = 1;
    message.msg_control = (&raw mut rights).cast();
    message.msg_controllen = size_of::<Rights>() as _;
    // SAFETY: the message points at one live slice, which sendmsg only
    // reads, and at one live control message of the length given.
    let sent = unsafe { libc::sendmsg(socket, &raw const message, 0) };
    checked(sent as libc::c_long).map(|_| ())
}

/// Receives one message of up to `most` bytes and the descriptor sent with
/// it, close-on-exec if asked; `None` if no descriptor came.
pub fn receive_descriptor(
    socket: RawFd,
    most: usize,
    close_on_exec: bool,
) -> Answer<Option<RawFd>> {
    let mut bytes = vec![0_u8; most];
    let mut part = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: most,
    };
    let mut rights = Rights {
        length: 0,
        level: 0,
        kind: 0,
        descriptor: -1,
        pad: 0,
    };
    // SAFETY: an all-zero msghdr is a valid one.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &raw mut part;
    message.msg_iovlen = 1;
    message.msg_control = (&raw mut rights).cast();
    message.msg_controllen = size_of::<Rights>() as _;
    let flags = if close_on_exec {
        libc::MSG_CMSG_CLOEXEC
    } else {
        0
    };
    // SAFETY: the message points at one live buffer and at room for one
    // control message, each of the length given.
    let got = unsafe { libc::recvmsg(socket, &raw mut message, flags) };
    checked(got as libc::c_long)?;
    let carried = message.msg_controllen as usize >= RIGHTS_LENGTH
        && rights.length >= RIGHTS_LENGTH
        && rights.level == libc::SOL_SOCKET
        && rights.kind == libc::SCM_RIGHTS
        && rights.descriptor >= 0;
    Ok(carried.then_some(rights.descriptor))
}

/// Makes every mount of this mount namespace private: mount(2) on `/` with
/// MS_REC and MS_PRIVATE, and no source, type or data. Only for a process
/// that is in a mount namespace of its own: anywhere else this changes the
/// host's mounts.
pub fn make_every_mount_private() -> Answer<()> {
    // SAFETY: the target is a C string literal; a change of propagation
    // reads no source, type or data, and each is null.
    let result = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    checked(libc::c_long::from(result)).map(|_| ())
}

/// open_tree(2); `AT_FDCWD` for the directory is the working directory.
pub fn open_tree(directory: RawFd, path: &str, flags: u32) -> Answer<RawFd> {
    let path = c_string(path)?;
    // SAFETY: the path is a live C string; the others are integers at full
    // width.
    descriptor(unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::c_long::from(directory),
            path.as_ptr(),
            libc::c_long::from(flags),
        )
    })
}

/// move_mount(2); `AT_FDCWD` for a descriptor is the working directory.
pub fn move_mount(
    from: RawFd,
    from_path: &str,
    to: RawFd,
    to_path: &str,
    flags: u32,
) -> Answer<()> {
    let (from_path, to_path) = (c_string(from_path)?, c_string(to_path)?);
    // SAFETY: both paths are live C strings; the others are integers at
    // full width.
    checked(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            libc::c_long::from(from),
            from_path.as_ptr(),
            libc::c_long::from(to),
            to_path.as_ptr(),
            libc::c_long::from(flags),
        )
    })
    .map(|_| ())
}

/// fsopen(2): a context for a new filesystem of this type.
pub fn fsopen(kind: &str, flags: u32) -> Answer<RawFd> {
    let kind = c_string(kind)?;
    // SAFETY: the name is a live C string; the flags are an integer at full
    // width.
    descriptor(unsafe { libc::syscall(libc::SYS_fsopen, kind.as_ptr(), libc::c_long::from(flags)) })
}

/// fsconfig(2) setting one option to a string.
pub fn fsconfig_string(context: RawFd, key: &str, value: &str) -> Answer<()> {
    let (key, value) = (c_string(key)?, c_string(value)?);
    // SAFETY: the key and the value are live C strings; the others are
    // integers at full width.
    checked(unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            libc::c_long::from(context),
            FSCONFIG_SET_STRING,
            key.as_ptr(),
            value.as_ptr(),
            libc::c_long::from(0),
        )
    })
    .map(|_| ())
}

/// fsconfig(2) creating the filesystem the context describes.
pub fn fsconfig_create(context: RawFd) -> Answer<()> {
    // SAFETY: the command reads no key and no value, and each is given as
    // zero at the width of a pointer.
    checked(unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            libc::c_long::from(context),
            FSCONFIG_CMD_CREATE,
            libc::c_long::from(0),
            libc::c_long::from(0),
            libc::c_long::from(0),
        )
    })
    .map(|_| ())
}

/// fsmount(2): the context's filesystem as a mount attached nowhere.
pub fn fsmount(context: RawFd, flags: u32, attributes: u32) -> Answer<RawFd> {
    // SAFETY: three integers at full width.
    descriptor(unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            libc::c_long::from(context),
            libc::c_long::from(flags),
            libc::c_long::from(attributes),
        )
    })
}

/// A set of signals that holds `signal` alone.
fn only(signal: libc::c_int) -> libc::sigset_t {
    // SAFETY: a signal set is plain data, and `sigemptyset` and `sigaddset`
    // write nothing but the set given.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, signal);
        set
    }
}

/// Blocks a signal for this thread from here on.
pub fn block(signal: libc::c_int) {
    let set = only(signal);
    // SAFETY: the set is read, and no old set is asked for.
    unsafe {
        libc::sigprocmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
    }
}

/// Lets a signal this thread blocked through again.
pub fn unblock(signal: libc::c_int) {
    let set = only(signal);
    // SAFETY: the set is read, and no old set is asked for.
    unsafe {
        libc::sigprocmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut());
    }
}

/// Waits for a signal with sigwaitinfo(2); whether it came.
pub fn wait_for(signal: libc::c_int) -> bool {
    let set = only(signal);
    // SAFETY: the set is read, and nothing about the signal is asked for.
    unsafe { libc::sigwaitinfo(&raw const set, std::ptr::null_mut()) == signal }
}

/// abort(3).
pub fn abort() -> ! {
    // SAFETY: abort takes nothing and does not return.
    unsafe { libc::abort() }
}

/// A new pseudo-terminal: its master, and the path of its other end.
pub fn terminal() -> Answer<(RawFd, String)> {
    let master = open("/dev/ptmx", libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC)?;
    let mut locked: libc::c_int = 0;
    // SAFETY: TIOCSPTLCK reads one int through the pointer given.
    checked(libc::c_long::from(unsafe {
        libc::ioctl(master, libc::TIOCSPTLCK, &raw mut locked)
    }))?;
    let mut number: libc::c_uint = 0;
    // SAFETY: TIOCGPTN writes one unsigned int through the pointer given.
    checked(libc::c_long::from(unsafe {
        libc::ioctl(master, libc::TIOCGPTN, &raw mut number)
    }))?;
    Ok((master, format!("/dev/pts/{number}")))
}

/// Makes this process the leader of a new session, with the terminal `fd`
/// as the session's controlling terminal.
pub fn take_terminal(fd: RawFd) -> Answer<()> {
    // SAFETY: setsid takes nothing.
    checked(libc::c_long::from(unsafe { libc::setsid() }))?;
    // SAFETY: TIOCSCTTY with 0 takes no pointer.
    checked(libc::c_long::from(unsafe {
        libc::ioctl(fd, libc::TIOCSCTTY, 0)
    }))?;
    Ok(())
}
