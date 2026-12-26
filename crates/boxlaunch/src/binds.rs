//! The binds a daemon with privilege clones itself and sends to the launch.
//!
//! A box with a range of ids of its own is launched by processes that are
//! none of the daemon's ids. Such a launch has not the daemon's authority
//! over the host's files: it cannot walk to a source the daemon may read,
//! and it may not show a source's owner as the box user. So the daemon does
//! both. It clones each source where it stands, sets what the box may do
//! through the clone, maps its ids where the plan says, and sends the
//! clone's descriptor to the launch over the control channel. The launch
//! attaches what it is sent.
//!
//! Who holds a clone, and when, is the kernel's table
//! ([`boxplan::fds`], theorem D5): the daemon from the moment it makes one
//! until it has sent it, the launch until it has attached it, and the
//! supervisor never. That the daemon sends them when the launch waits for
//! them, and once, is [`boxplan::duty`]'s.
//!
//! **Mapped ids.** A bind the plan marks as idmapped shows the daemon's own
//! files as the box user's (theorem I4: on-disk id 0 as the box user's
//! kernel id, and nothing else). The kernel takes the map from a user
//! namespace, so the daemon makes one that holds exactly that line and
//! nothing lives in. Such a clone takes the one mount and not what is
//! mounted below it: the kernel maps one mount at a time, and a filesystem
//! mounted below may not allow it.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use boxplan::ids::MapLine;
use boxplan::status::Stage;

use crate::child::{ChildPlan, close, errno, leave};
use crate::launch::write_proc;
use crate::net::{Message, RIGHTS_LEN, ReceivedRights, Rights};
use crate::protocol::{EXIT_CONTROL_CLOSED, map_file_line};
use crate::root::{
    AT_EMPTY_PATH, AT_RECURSIVE, MOUNT_ATTR_NODEV, MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY,
    MOUNT_ATTR_SIZE, OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE,
};

/// The byte a clone's descriptor travels with.
const BIND_BYTE: u8 = b'b';
/// `MOUNT_ATTR_IDMAP`: show the mount's ids through a user namespace's maps.
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
/// An argument `prctl` does not use.
const UNUSED: libc::c_ulong = 0;
/// The exit code of a namespace's child that could not stand apart from
/// the daemon. Nothing reads it: the daemon learns from its failed write.
const EXIT_HOLDS_NOTHING: libc::c_int = 1;

/// One bind the daemon sends: its source, held open, and how its clone is
/// to be.
#[derive(Debug)]
pub(crate) struct Source {
    /// What the daemon opened, under its own policy.
    pub(crate) fd: OwnedFd,
    /// Whether the box may write through the clone.
    pub(crate) read_only: bool,
    /// Whether the clone shows on-disk ids through the box's mount id map.
    pub(crate) idmapped: bool,
}

/// Clones each of `sources` for the box and sends the clones to the launch
/// over `control`, in the order given, which is the order the launch
/// attaches them in. `maps` are the uid and gid lines of the box's mount id
/// map, for the sources that are idmapped. The daemon's copy of each clone
/// is closed as soon as it is sent.
///
/// # Errors
///
/// `InvalidInput` for an idmapped source without a mount id map;
/// `BrokenPipe` or `ConnectionReset` when the launch is gone; otherwise the
/// error of making the map's namespace, of `open_tree`, of `mount_setattr`
/// (`EINVAL` where the source's filesystem cannot be idmapped, `EPERM`
/// without the privilege to clone a mount) or of `sendmsg`.
pub(crate) fn send_binds(
    sources: &[Source],
    control: BorrowedFd<'_>,
    maps: Option<(MapLine, MapLine)>,
) -> io::Result<()> {
    let namespace = if sources.iter().any(|source| source.idmapped) {
        let (uid, gid) = maps.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "an idmapped bind for a box whose ids have no mount id map",
            )
        })?;
        Some(mapped_namespace(uid, gid)?)
    } else {
        None
    };
    for source in sources {
        let clone = clone_for_the_box(source, namespace.as_ref())?;
        send_one(control, clone.as_fd())?;
    }
    Ok(())
}

/// A detached copy of the mount `source` names, as the box is to have it:
/// no set-id programs, no devices, read-only when asked, and its ids shown
/// through `namespace` when the source is idmapped.
fn clone_for_the_box(source: &Source, namespace: Option<&OwnedFd>) -> io::Result<OwnedFd> {
    // A mapped clone is the one mount; any other takes what is mounted
    // below it, as the launch's own clones do.
    let depth = if source.idmapped { 0 } else { AT_RECURSIVE };
    // SAFETY: open_tree with a descriptor this process owns and an empty
    // path, a static NUL-terminated string.
    let tree = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            source.fd.as_raw_fd(),
            c"".as_ptr(),
            OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH | depth,
        )
    };
    if tree == -1 {
        return Err(io::Error::last_os_error());
    }
    let tree = libc::c_int::try_from(tree)
        .map_err(|wide| io::Error::new(io::ErrorKind::InvalidData, wide))?;
    // SAFETY: open_tree succeeded, so `tree` is an open descriptor that
    // nothing else owns.
    let tree = unsafe { OwnedFd::from_raw_fd(tree) };

    let mut set = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
    if source.read_only {
        set |= MOUNT_ATTR_RDONLY;
    }
    let mut map: u64 = 0;
    if source.idmapped {
        let namespace = namespace.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "an idmapped bind without its map's namespace",
            )
        })?;
        set |= MOUNT_ATTR_IDMAP;
        map = u64::try_from(namespace.as_raw_fd())
            .map_err(|negative| io::Error::new(io::ErrorKind::InvalidData, negative))?;
    }
    // The kernel's `struct mount_attr`: what to set, what to clear, the
    // propagation, and a user namespace descriptor.
    let attributes: [u64; 4] = [set, 0, 0, map];
    // SAFETY: mount_setattr with a descriptor this process owns, an empty
    // path, and four words of this frame that outlive the call, with their
    // size.
    let applied = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            AT_EMPTY_PATH | depth,
            attributes.as_ptr(),
            MOUNT_ATTR_SIZE,
        )
    };
    if applied == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(tree)
}

/// A user namespace whose id maps are the one line each of `uid` and `gid`,
/// for an idmapped mount to show ids through. Nothing lives in it: a child
/// is made in a new namespace, the maps are written, the namespace is
/// opened, and the child is ended and reaped.
///
/// The child ([`hold`]) keeps none of the daemon's descriptors and waits on
/// none: the daemon ends it, and the kernel does if the daemon dies first.
/// So calls made at once, and a launch made beside one, do not wait on each
/// other.
fn mapped_namespace(uid: MapLine, gid: MapLine) -> io::Result<OwnedFd> {
    // SAFETY: getpid has no preconditions and cannot fail.
    let daemon = unsafe { libc::getpid() };
    let clone_args: [u64; 8] = [
        u64::from(libc::CLONE_NEWUSER.cast_unsigned()),
        0,
        0,
        0,
        u64::from(libc::SIGCHLD.cast_unsigned()),
        0,
        0,
        0,
    ];
    // SAFETY: clone3 reads `clone_args`, which outlives the call. Without
    // CLONE_VM it is a fork: the child gets a copy of this memory and runs
    // only `hold`, which never returns.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            clone_args.as_ptr(),
            size_of_val(&clone_args),
        )
    };
    if pid == 0 {
        hold(daemon);
    }
    if pid == -1 {
        return Err(io::Error::last_os_error());
    }
    // The child is this process's own and is not reaped before the end of
    // this function, so its pid names it until then.
    let pid = libc::pid_t::try_from(pid)
        .map_err(|wide| io::Error::new(io::ErrorKind::InvalidData, wide))?;
    let namespace = write_proc(pid, "uid_map", map_file_line(uid).as_bytes())
        .and_then(|()| write_proc(pid, "gid_map", map_file_line(gid).as_bytes()))
        .and_then(|()| File::open(format!("/proc/{pid}/ns/user")));
    // Whatever happened, the child is ended and reaped: nothing of it is
    // left but the namespace, when that was opened.
    // SAFETY: kill on this process's own child, which is not yet reaped, so
    // the pid names it and nothing else.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: waitpid on this process's own child, writing into a local
        // that outlives the call.
        let reaped = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if reaped == pid || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }
    }
    namespace.map(OwnedFd::from)
}

/// The child that holds a new user namespace open while the daemon writes
/// its maps and opens it. It takes no signal but the one that ends it, is
/// ended by the kernel if `daemon` dies, closes every descriptor of the
/// copy of the daemon's table it was born with, and waits.
///
/// A child that cannot do each of those ends at once, and the daemon's
/// write of the maps then fails.
///
/// Async-signal-safe. Calls: `sigfillset`, `sigprocmask`, `prctl`,
/// `getppid`, `close_range`, `pause`, `_exit`.
fn hold(daemon: libc::pid_t) -> ! {
    let mut every = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: sigfillset writes the set through the pointer, which is to
    // memory of that size on this stack; sigprocmask reads it and writes
    // nothing. The daemon's handlers are not for this process to run.
    let blocked = unsafe {
        libc::sigfillset(every.as_mut_ptr());
        libc::sigprocmask(libc::SIG_BLOCK, every.as_ptr(), std::ptr::null_mut())
    };
    let kill = libc::c_ulong::from(libc::SIGKILL.cast_unsigned());
    // SAFETY: prctl with valid arguments; async-signal-safe.
    let armed = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, kill, UNUSED, UNUSED, UNUSED) };
    // A signal armed after the daemon died never fires: look.
    // SAFETY: getppid has no preconditions and cannot fail.
    let parent = unsafe { libc::getppid() };
    // SAFETY: close_range on every descriptor; it touches no memory, and
    // the descriptors are copies this process received in the clone and
    // never uses.
    let closed = unsafe { libc::syscall(libc::SYS_close_range, 0_u32, libc::c_uint::MAX, 0_u32) };
    if blocked == -1 || armed == -1 || parent != daemon || closed == -1 {
        leave(EXIT_HOLDS_NOTHING);
    }
    loop {
        // SAFETY: pause has no preconditions; with every signal blocked it
        // returns only to be called again.
        unsafe { libc::pause() };
    }
}

/// Sends `clone` to the launch over `control`, with one byte for it to
/// travel with.
fn send_one(control: BorrowedFd<'_>, clone: BorrowedFd<'_>) -> io::Result<()> {
    let mut byte = BIND_BYTE;
    let mut part = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    let mut rights = Rights {
        len: RIGHTS_LEN,
        level: libc::SOL_SOCKET,
        kind: libc::SCM_RIGHTS,
        fd: clone.as_raw_fd(),
    };
    let message = Message {
        name: std::ptr::null_mut(),
        name_len: 0,
        parts: &raw mut part,
        parts_len: 1,
        control: (&raw mut rights).cast(),
        control_len: size_of::<Rights>(),
        flags: 0,
    };
    loop {
        // SAFETY: sendmsg reads `message` and what it points to, all locals
        // that outlive the call.
        let sent = unsafe {
            libc::syscall(
                libc::SYS_sendmsg,
                control.as_raw_fd(),
                &raw const message,
                libc::MSG_NOSIGNAL,
            )
        };
        if sent == 1 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if sent == -1 && error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(if sent == -1 {
            error
        } else {
            io::Error::new(io::ErrorKind::WriteZero, "a clone's byte was not sent")
        });
    }
}

impl ChildPlan {
    /// Takes the next clone the daemon sent, which must be of the object
    /// the daemon planned: the same device and inode. The launch waits here
    /// until the daemon has sent it.
    ///
    /// A control channel that closed ends the process, as at the gate: the
    /// daemon is gone. Anything else that is not one clone of that object
    /// is a failure of the mount stage.
    ///
    /// Async-signal-safe. Calls: `recvmsg`, `fstat`.
    pub(crate) fn receive_bind(&self, device: u64, inode: u64) -> libc::c_int {
        let mut byte = 0_u8;
        let mut part = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        let mut rights = ReceivedRights::empty();
        let mut message = Message {
            name: std::ptr::null_mut(),
            name_len: 0,
            parts: &raw mut part,
            parts_len: 1,
            control: (&raw mut rights).cast(),
            control_len: size_of::<ReceivedRights>(),
            flags: 0,
        };
        let received = loop {
            // SAFETY: recvmsg writes into `message` and what it points to,
            // all locals that outlive the call; async-signal-safe.
            let received = unsafe {
                libc::syscall(
                    libc::SYS_recvmsg,
                    self.control_r,
                    &raw mut message,
                    libc::MSG_CMSG_CLOEXEC,
                )
            };
            if received == -1 && errno() == libc::EINTR {
                continue;
            }
            break received;
        };
        if received <= 0 {
            leave(EXIT_CONTROL_CLOSED);
        }
        // Every descriptor the message brought is this process's now: one
        // that is not the clone is closed before the stage fails.
        let brought = rights.descriptors();
        let clone = match brought {
            [one] if *one >= 0 && byte == BIND_BYTE && (message.flags & libc::MSG_CTRUNC) == 0 => {
                *one
            }
            _ => {
                for &fd in brought {
                    close(fd);
                }
                self.fail(Stage::Mounted, libc::EPROTO)
            }
        };
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat writes one `stat` through the pointer, which is to
        // memory of that size on this stack.
        if unsafe { libc::fstat(clone, stat.as_mut_ptr()) } == -1 {
            self.fail(Stage::Mounted, errno());
        }
        // SAFETY: fstat succeeded, so it filled the structure.
        let stat = unsafe { stat.assume_init() };
        if stat.st_dev != device || stat.st_ino != inode {
            // Not the clone planned for this target.
            self.fail(Stage::Mounted, libc::ESTALE);
        }
        clone
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::{Arc, Barrier, mpsc};
    use std::time::Duration;

    use boxplan::ids::MapLine;

    use super::{BIND_BYTE, mapped_namespace, send_one};
    use crate::net::{Message, RIGHTS_LEN, Rights};

    /// The host's refusal of a new user namespace, asked for in a child of
    /// its own with nothing mapped; none where it makes one.
    fn namespace_refused() -> Option<std::io::Error> {
        // SAFETY: the child makes two system calls and ends.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork");
        if child == 0 {
            // SAFETY: as above; the error number is this thread's own.
            unsafe {
                let made = libc::unshare(libc::CLONE_NEWUSER);
                libc::_exit(if made == 0 {
                    0
                } else {
                    *libc::__errno_location()
                });
            }
        }
        let mut status = 0;
        // SAFETY: `child` is this test's own child, and the pointer is valid.
        let reaped = unsafe { libc::waitpid(child, &raw mut status, 0) };
        assert_eq!(reaped, child);
        assert!(libc::WIFEXITED(status), "{status:#x}");
        match libc::WEXITSTATUS(status) {
            0 => None,
            errno @ (libc::EPERM | libc::ENOSPC | libc::ENOSYS) => {
                Some(std::io::Error::from_raw_os_error(errno))
            }
            errno => panic!(
                "a new user namespace: {}",
                std::io::Error::from_raw_os_error(errno)
            ),
        }
    }

    /// Calls made at once each return: no call's child waits on a descriptor
    /// that another call's child holds. A daemon with privilege gets its
    /// namespace each time; one without is refused the group map, and its
    /// child is ended and reaped all the same. So is one on a host that
    /// refuses user namespaces, where only the calls' return is checked.
    #[test]
    fn namespaces_made_at_once_are_each_made() {
        const THREADS: usize = 8;
        const ROUNDS: usize = 200;
        // SAFETY: geteuid and getegid have no preconditions and cannot fail.
        let (user, group) = unsafe { (libc::geteuid(), libc::getegid()) };
        let refused = namespace_refused();
        if let Some(why) = &refused {
            println!("this host refuses a new user namespace, so none is counted: {why}");
        }
        let line = |outside| MapLine {
            inside: 0,
            outside,
            count: 1,
        };
        let together = Arc::new(Barrier::new(THREADS));
        let (done, finished) = mpsc::channel();
        for _ in 0..THREADS {
            let together = Arc::clone(&together);
            let done = done.clone();
            std::thread::spawn(move || {
                let mut made = 0;
                for _ in 0..ROUNDS {
                    together.wait();
                    if mapped_namespace(line(user), line(group)).is_ok() {
                        made += 1;
                    }
                }
                let _gone = done.send(made);
            });
        }
        for _ in 0..THREADS {
            let made = finished
                .recv_timeout(Duration::from_secs(120))
                .expect("a call that never returned");
            if user == 0 && refused.is_none() {
                assert_eq!(made, ROUNDS);
            }
        }
    }

    /// What the daemon sends is what the launch's `recvmsg` reads: one byte,
    /// one descriptor, and the descriptor names the same open file.
    #[test]
    fn a_clone_sent_is_the_one_received() {
        let mut fds: [libc::c_int; 2] = [-1, -1];
        // SAFETY: socketpair writes two descriptors into the array.
        let made = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(made, 0);
        // SAFETY: socketpair succeeded; nothing else owns either end.
        let (ours, theirs) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let file = std::fs::File::open("/proc/self/exe").unwrap();
        send_one(ours.as_fd(), file.as_fd()).unwrap();

        let mut byte = 0_u8;
        let mut part = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        let mut rights = Rights {
            len: 0,
            level: 0,
            kind: 0,
            fd: -1,
        };
        let mut message = Message {
            name: std::ptr::null_mut(),
            name_len: 0,
            parts: &raw mut part,
            parts_len: 1,
            control: (&raw mut rights).cast(),
            control_len: size_of::<Rights>(),
            flags: 0,
        };
        // SAFETY: recvmsg writes into `message` and what it points to, all
        // locals that outlive the call.
        let received = unsafe {
            libc::syscall(
                libc::SYS_recvmsg,
                theirs.as_raw_fd(),
                &raw mut message,
                libc::MSG_CMSG_CLOEXEC,
            )
        };
        assert_eq!(received, 1);
        assert_eq!(byte, BIND_BYTE);
        assert_eq!(rights.len, RIGHTS_LEN);
        assert!(rights.fd >= 0);
        // SAFETY: the kernel installed `rights.fd` for this message.
        let got = unsafe { OwnedFd::from_raw_fd(rights.fd) };
        let inode = |fd: &OwnedFd| {
            let metadata = std::fs::File::from(fd.try_clone().unwrap())
                .metadata()
                .unwrap();
            (metadata.dev(), metadata.ino())
        };
        assert_eq!(inode(&got), inode(&OwnedFd::from(file)));
    }
}
