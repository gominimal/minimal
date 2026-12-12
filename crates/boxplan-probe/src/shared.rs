//! What probes of more than one family use that is no system call.

use crate::sys::{
    self, Answer, CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN, Errno, Extent, Status, UNPRIVILEGED,
    Verdict,
};
use std::os::fd::RawFd;

/// The probe could not run, and why.
pub fn skip(why: &str) -> Verdict {
    Ok((Status::Skip, why.to_owned()))
}

/// Writes the text to a file that exists, in one write.
pub fn write_file(path: &str, text: &str) -> Answer<()> {
    std::fs::write(path, text).map_err(|error| sys::number(&error))
}

/// How many ids a probe gives a namespace it makes with a range.
pub const RANGE_IDS: u32 = 2048;

/// What the kernel lets this process write into a new user namespace's id
/// maps: the readings a daemon takes at its start.
pub struct Setting {
    /// It holds `CAP_SETUID`.
    pub may_set_uids: bool,
    /// It holds `CAP_SETGID`.
    pub may_set_gids: bool,
    /// The extents of its own uid map.
    pub uids: Vec<Extent>,
    /// The extents of its own gid map.
    pub gids: Vec<Extent>,
    /// `/proc/self/setgroups` reads allow.
    pub groups_may_be_cleared: bool,
}

impl Setting {
    /// The readings of this process, as it is now.
    pub fn read() -> Self {
        Self {
            may_set_uids: sys::holds(CAP_SETUID),
            may_set_gids: sys::holds(CAP_SETGID),
            uids: sys::own_extents("uid_map"),
            gids: sys::own_extents("gid_map"),
            groups_may_be_cleared: sys::setgroups_allowed(),
        }
    }

    /// The readings as words, each extent as its first id and its count.
    pub fn words(&self) -> String {
        let extents = |extents: &[Extent]| {
            let listed: Vec<String> = extents
                .iter()
                .map(|extent| format!("{}+{}", extent.first, extent.count))
                .collect();
            listed.join(",")
        };
        format!(
            "CapEff={} uid_map={} gid_map={} setgroups={}",
            sys::status_field("CapEff"),
            extents(&self.uids),
            extents(&self.gids),
            if self.groups_may_be_cleared {
                "allow"
            } else {
                "deny"
            }
        )
    }

    /// Whether the ids `base..base + count` lie inside one extent of each
    /// map.
    pub fn maps_hold(&self, base: u32, count: u32) -> bool {
        self.uids.iter().any(|extent| extent.holds(base, count))
            && self.gids.iter().any(|extent| extent.holds(base, count))
    }

    /// The first of `count` ids that lie inside one extent of each map, id
    /// 0 not among them: 100000 where that fits, else the top of an extent.
    pub fn ids(&self, count: u32) -> Option<u32> {
        let tops = self.uids.iter().chain(&self.gids).filter_map(|extent| {
            (u64::from(extent.first) + u64::from(extent.count))
                .checked_sub(u64::from(count))
                .and_then(|base| u32::try_from(base).ok())
        });
        std::iter::once(100_000)
            .chain(tops)
            .find(|base| *base > 0 && self.maps_hold(*base, count))
    }

    /// As `ids`, for a process the kernel lets write them as a range; else
    /// the setting this process lacks.
    pub fn range(&self, count: u32) -> Result<u32, String> {
        if !(self.may_set_uids && self.may_set_gids) {
            return Err(NEEDS_BOTH.to_owned());
        }
        self.ids(count).ok_or_else(|| {
            if count == 1 {
                "needs an id other than 0 in this process's own uid and gid maps".to_owned()
            } else {
                format!(
                    "needs {count} ids inside one extent of this process's own uid and gid \
                     maps, id 0 not among them"
                )
            }
        })
    }

    /// An id this process may change to that is neither its own nor 0; else
    /// the setting this process lacks.
    pub fn another_id(&self) -> Result<u32, String> {
        if !(self.may_set_uids && self.may_set_gids) {
            return Err(NEEDS_BOTH.to_owned());
        }
        let (uid, gid) = (sys::euid(), sys::egid());
        let near = self
            .uids
            .iter()
            .flat_map(|extent| [0, 1, 2].map(|step| extent.first.saturating_add(step)));
        [UNPRIVILEGED, UNPRIVILEGED + 1]
            .into_iter()
            .chain(near)
            .find(|id| *id != 0 && *id != uid && *id != gid && self.maps_hold(*id, 1))
            .ok_or_else(|| "needs a second id in this process's own uid and gid maps".to_owned())
    }
}

/// Why this process cannot make a user namespace with one line onto its own
/// uid, if it cannot: a uid line onto id 0 of the writer's namespace needs
/// CAP_SETFCAP.
pub fn cannot_map_its_own_uid() -> Option<&'static str> {
    (sys::euid() == 0 && !sys::holds(sys::CAP_SETFCAP)).then_some(
        "needs CAP_SETFCAP: this process's uid is 0, and a uid map line onto id 0 of the \
         writer's namespace needs it",
    )
}

const NEEDS_BOTH: &str = "needs CAP_SETUID and CAP_SETGID in this process's user namespace";

/// What a daemon that gives a box `count` ids of its own needs before it
/// clones a bind for it: `CAP_SYS_ADMIN`, the range, and a mount namespace
/// of its own, which this takes. The range's first id, or the setting this
/// process lacks.
pub fn daemon_with_a_range(count: u32) -> Result<u32, String> {
    if !sys::holds(CAP_SYS_ADMIN) {
        return Err("needs CAP_SYS_ADMIN in this process's user namespace".to_owned());
    }
    let base = Setting::read().range(count)?;
    sys::unshare(libc::CLONE_NEWNS)
        .and_then(|()| sys::make_every_mount_private())
        .map_err(|Errno(code)| format!("no mount namespace of its own: errno {code}"))?;
    Ok(base)
}

/// Makes this process's next child the first process of a new pid
/// namespace, in a mount namespace of its own: directly where it holds
/// `CAP_SYS_ADMIN`, else inside a new user namespace. This process stays
/// outside the pid namespace, where a supervisor would be. Whether it could.
pub fn children_get_a_new_pid_namespace() -> bool {
    let user = if sys::holds(CAP_SYS_ADMIN) {
        0
    } else {
        libc::CLONE_NEWUSER
    };
    sys::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS | user).is_ok()
}

/// Makes this process id 0 of a user namespace of its own, with the other
/// namespaces of `also`: one map line onto its own ids, and setgroups
/// denied. It then holds every capability there, as a self-mapped launch
/// does.
pub fn become_a_namespaces_root(also: libc::c_int) -> Answer<()> {
    let (uid, gid) = (sys::euid(), sys::egid());
    sys::unshare(libc::CLONE_NEWUSER | also)?;
    write_file("/proc/self/setgroups", "deny")?;
    write_file("/proc/self/uid_map", &format!("0 {uid} 1"))?;
    write_file("/proc/self/gid_map", &format!("0 {gid} 1"))
}

/// What a writer is answered for each write into the id files of a child
/// born in a new user namespace: the error number of each, 0 for none. The
/// writer is a child of this process that first narrows its capability sets
/// to `stay`. Each of `writes` is a file of the child's `/proc` directory
/// and the text for it.
pub fn written_into_a_new_namespace(stay: u64, writes: &[(&str, &str)]) -> Answer<Vec<i32>> {
    let (told_read, told_write) = sys::pipe()?;
    let writer = sys::fork()?;
    if writer == 0 {
        sys::close(told_read);
        let told = (|| -> Answer<String> {
            sys::narrow_capabilities(stay)?;
            let (go_read, go_write) = sys::pipe()?;
            let born = sys::fork_into(libc::CLONE_NEWUSER)?;
            if born == 0 {
                sys::close(go_write);
                sys::read(go_read, 1);
                sys::exit_now(0);
            }
            sys::close(go_read);
            let codes: Vec<String> = writes
                .iter()
                .map(|(name, text)| {
                    sys::code(write_file(&format!("/proc/{born}/{name}"), text)).to_string()
                })
                .collect();
            sys::close(go_write);
            sys::wait(born);
            Ok(format!("ok {}", codes.join(" ")))
        })();
        let told = told.unwrap_or_else(|Errno(code)| format!("refused {code}"));
        sys::write(told_write, told.as_bytes());
        sys::exit_now(0);
    }
    sys::close(told_write);
    let told = String::from_utf8_lossy(&sys::read(told_read, 256)).into_owned();
    sys::close(told_read);
    sys::wait(writer);
    let mut words = told.split_whitespace();
    match words.next() {
        Some("ok") => Ok(words.filter_map(|code| code.parse().ok()).collect()),
        Some("refused") => Err(Errno(
            words.next().and_then(|code| code.parse().ok()).unwrap_or(0),
        )),
        _ => Err(Errno(libc::EIO)),
    }
}

/// What `userns_with_maps` answers when its read of the child's word fails.
#[derive(Clone, Copy)]
pub enum FailedRead {
    /// EIO, as for a child that said nothing.
    IsNoAnswer,
    /// The error number the read failed with.
    IsItsError,
}

/// A user namespace whose uid and gid maps are `lines`, as an open
/// descriptor.
///
/// This process writes the maps of a child born in a new user namespace;
/// the child then exits.
pub fn userns_with_maps(lines: &str, failed_read: FailedRead) -> Answer<RawFd> {
    let (ready_read, ready_write) = sys::pipe()?;
    let (done_read, done_write) = sys::pipe()?;
    let child = sys::fork_into(libc::CLONE_NEWUSER)?;
    if child == 0 {
        sys::close(ready_read);
        sys::close(done_write);
        sys::write(ready_write, &[0]);
        sys::read(done_read, 1);
        sys::exit_now(0);
    }
    sys::close(ready_write);
    sys::close(done_read);
    let namespace = (|| {
        let code = match failed_read {
            FailedRead::IsNoAnswer => sys::read(ready_read, 1),
            FailedRead::IsItsError => sys::read_answer(ready_read, 1)?,
        };
        if code != [0] {
            return Err(Errno(
                code.first().map_or(libc::EIO, |code| i32::from(*code)),
            ));
        }
        for name in ["uid_map", "gid_map"] {
            write_file(&format!("/proc/{child}/{name}"), lines)?;
        }
        sys::open(&format!("/proc/{child}/ns/user"), libc::O_RDONLY)
    })();
    sys::close(done_write);
    sys::close(ready_read);
    sys::wait(child);
    namespace
}

/// The names of the error numbers of Linux.
const ERRNO_NAMES: [&str; 134] = [
    "",
    "EPERM",
    "ENOENT",
    "ESRCH",
    "EINTR",
    "EIO",
    "ENXIO",
    "E2BIG",
    "ENOEXEC",
    "EBADF",
    "ECHILD",
    "EAGAIN",
    "ENOMEM",
    "EACCES",
    "EFAULT",
    "ENOTBLK",
    "EBUSY",
    "EEXIST",
    "EXDEV",
    "ENODEV",
    "ENOTDIR",
    "EISDIR",
    "EINVAL",
    "ENFILE",
    "EMFILE",
    "ENOTTY",
    "ETXTBSY",
    "EFBIG",
    "ENOSPC",
    "ESPIPE",
    "EROFS",
    "EMLINK",
    "EPIPE",
    "EDOM",
    "ERANGE",
    "EDEADLOCK",
    "ENAMETOOLONG",
    "ENOLCK",
    "ENOSYS",
    "ENOTEMPTY",
    "ELOOP",
    "",
    "ENOMSG",
    "EIDRM",
    "ECHRNG",
    "EL2NSYNC",
    "EL3HLT",
    "EL3RST",
    "ELNRNG",
    "EUNATCH",
    "ENOCSI",
    "EL2HLT",
    "EBADE",
    "EBADR",
    "EXFULL",
    "ENOANO",
    "EBADRQC",
    "EBADSLT",
    "",
    "EBFONT",
    "ENOSTR",
    "ENODATA",
    "ETIME",
    "ENOSR",
    "ENONET",
    "ENOPKG",
    "EREMOTE",
    "ENOLINK",
    "EADV",
    "ESRMNT",
    "ECOMM",
    "EPROTO",
    "EMULTIHOP",
    "EDOTDOT",
    "EBADMSG",
    "EOVERFLOW",
    "ENOTUNIQ",
    "EBADFD",
    "EREMCHG",
    "ELIBACC",
    "ELIBBAD",
    "ELIBSCN",
    "ELIBMAX",
    "ELIBEXEC",
    "EILSEQ",
    "ERESTART",
    "ESTRPIPE",
    "EUSERS",
    "ENOTSOCK",
    "EDESTADDRREQ",
    "EMSGSIZE",
    "EPROTOTYPE",
    "ENOPROTOOPT",
    "EPROTONOSUPPORT",
    "ESOCKTNOSUPPORT",
    "ENOTSUP",
    "EPFNOSUPPORT",
    "EAFNOSUPPORT",
    "EADDRINUSE",
    "EADDRNOTAVAIL",
    "ENETDOWN",
    "ENETUNREACH",
    "ENETRESET",
    "ECONNABORTED",
    "ECONNRESET",
    "ENOBUFS",
    "EISCONN",
    "ENOTCONN",
    "ESHUTDOWN",
    "ETOOMANYREFS",
    "ETIMEDOUT",
    "ECONNREFUSED",
    "EHOSTDOWN",
    "EHOSTUNREACH",
    "EALREADY",
    "EINPROGRESS",
    "ESTALE",
    "EUCLEAN",
    "ENOTNAM",
    "ENAVAIL",
    "EISNAM",
    "EREMOTEIO",
    "EDQUOT",
    "ENOMEDIUM",
    "EMEDIUMTYPE",
    "ECANCELED",
    "ENOKEY",
    "EKEYEXPIRED",
    "EKEYREVOKED",
    "EKEYREJECTED",
    "EOWNERDEAD",
    "ENOTRECOVERABLE",
    "ERFKILL",
    "EHWPOISON",
];

/// An error number's name, or the number where it has none.
pub fn errno_name(code: i32) -> String {
    usize::try_from(code)
        .ok()
        .and_then(|index| ERRNO_NAMES.get(index))
        .filter(|name| !name.is_empty())
        .map_or_else(|| code.to_string(), |name| (*name).to_owned())
}
