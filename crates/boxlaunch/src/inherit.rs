//! What a box is not given by accident.
//!
//! A launch is a copy of the daemon. It is born with the daemon's resource
//! limits, file-creation mask, blocked and ignored signals, session, session
//! keyring, working directory and open descriptors, and an exec passes every
//! one of them on. The launch replaces each before it execs, as steps of the
//! kernel's drop plan ([`boxplan::creds::drop_plan`], theorems C4 and C5):
//! this module is what each of those steps does.
//!
//! Two are worth a word. A daemon written in Rust ignores `SIGPIPE`, and an
//! ignored signal survives an exec: a program that inherits that never dies
//! of a closed pipe. And every descriptor but the standard streams is marked
//! close-on-exec in one call, whatever it is and wherever it came from, so
//! the kernel's table of who holds what does not rest on every open in the
//! daemon having been made with the flag.

use std::ffi::CString;
use std::io;

use boxplan::status::Stage;

use crate::child::{ChildPlan, close, errno};

/// A resource a box's limit can be set on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    /// Open descriptors (`RLIMIT_NOFILE`).
    OpenFiles,
    /// Processes of the box's user (`RLIMIT_NPROC`).
    Processes,
    /// The size of a core file (`RLIMIT_CORE`): zero for none.
    CoreFileSize,
    /// The size of a file the box may write (`RLIMIT_FSIZE`).
    FileSize,
    /// The address space of a process (`RLIMIT_AS`).
    AddressSpace,
    /// The stack of a process (`RLIMIT_STACK`).
    Stack,
    /// Memory a process may lock (`RLIMIT_MEMLOCK`).
    LockedMemory,
}

impl Resource {
    /// The kernel's number for the resource.
    fn number(self) -> libc::c_int {
        match self {
            Resource::FileSize => 1,
            Resource::Stack => 3,
            Resource::CoreFileSize => 4,
            Resource::Processes => 6,
            Resource::OpenFiles => 7,
            Resource::LockedMemory => 8,
            Resource::AddressSpace => 9,
        }
    }
}

/// One resource limit of a box: the limit its program starts with (`soft`)
/// and the ceiling it may raise that to (`hard`).
///
/// A limit can be lowered without a privilege and not raised: a box's limits
/// are at or below its daemon's own, and a launch asked for more fails at
/// its drop stage with `EPERM`. Resources the daemon names no limit for keep
/// the daemon's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    resource: Resource,
    soft: u64,
    hard: u64,
}

impl Limit {
    /// The value that means no limit.
    pub const UNLIMITED: u64 = u64::MAX;

    /// A limit on `resource`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when `soft` is above `hard`.
    pub fn new(resource: Resource, soft: u64, hard: u64) -> io::Result<Self> {
        if soft > hard {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{resource:?}: the limit {soft} is above its ceiling {hard}"),
            ));
        }
        Ok(Self {
            resource,
            soft,
            hard,
        })
    }

    /// The limit as the launch reads it.
    pub(crate) fn raw(self) -> RawLimit {
        RawLimit {
            resource: self.resource.number(),
            limit: [self.soft, self.hard],
        }
    }
}

/// A limit as the launch reads it: the kernel's number for the resource and
/// its `struct rlimit64`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawLimit {
    resource: libc::c_int,
    limit: [u64; 2],
}

/// What the launch replaces of what it was born with, beyond its
/// credentials: built by the daemon before the clone.
#[derive(Debug, Clone)]
pub(crate) struct Shed {
    /// The box's limits.
    pub(crate) limits: Vec<RawLimit>,
    /// The file-creation mask.
    pub(crate) umask: libc::mode_t,
    /// The working directory, a path inside the box's root.
    pub(crate) working_directory: CString,
}

impl Default for Shed {
    /// No limit of its own, the usual mask, the root as working directory.
    fn default() -> Self {
        Self {
            limits: Vec::new(),
            umask: 0o022,
            working_directory: c"/".to_owned(),
        }
    }
}

/// `KEYCTL_JOIN_SESSION_KEYRING`.
const JOIN_SESSION_KEYRING: libc::c_long = 1;

/// `CLOSE_RANGE_CLOEXEC`: mark, do not close.
const MARK_CLOSE_ON_EXEC: libc::c_uint = 4;

/// The highest signal number the kernel has.
const LAST_SIGNAL: libc::c_int = 64;

/// The signals a supervisor does not ignore. `SIGCHLD`: a process that
/// ignores it is never told how its child ended, and the supervisor exists
/// to tell. The rest are faults of its own code, which end it and the box
/// with it: the kernel ends a process for a real fault whatever its action
/// says, and the action is left saying what happens.
const KEEP_THEIR_DEFAULT: [libc::c_int; 8] = [
    libc::SIGCHLD,
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGFPE,
    libc::SIGILL,
    libc::SIGSYS,
    libc::SIGABRT,
    libc::SIGTRAP,
];

/// The size of the kernel's `struct open_how`, three words.
const OPEN_HOW_SIZE: usize = 24;

/// The size of the kernel's signal set, in bytes: one bit a signal.
const KERNEL_SIGNAL_SET_SIZE: usize = 8;

/// Gives `signal` the action `handler`, the default one or none at all
/// (`SIG_DFL`, `SIG_IGN`), by the system call itself. The C library's
/// `sigaction` refuses the signals it keeps for its own threads, and a copy
/// of the daemon is to keep neither the daemon's handlers nor the library's.
/// The kernel refuses `SIGKILL` and `SIGSTOP`, which have no action to set.
///
/// Calls: `rt_sigaction`.
fn set_action(signal: libc::c_int, handler: libc::sighandler_t) {
    // The kernel's `struct sigaction` begins with the handler. The flags,
    // the restorer and the mask follow, and an action that runs no code has
    // none of them.
    let action: [u64; 4] = [handler as u64, 0, 0, 0];
    // SAFETY: rt_sigaction reads the action, which outlives the call and is
    // at least as large as the kernel's structure, and writes nothing;
    // async-signal-safe.
    unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            signal,
            action.as_ptr(),
            std::ptr::null_mut::<u64>(),
            KERNEL_SIGNAL_SET_SIZE,
        )
    };
}

/// Unblocks every signal. False, with the error left for [`errno`], when the
/// kernel refused.
///
/// Calls: `sigemptyset`, `sigprocmask`.
fn unblock_every_signal() -> bool {
    // SAFETY: an all-zero set is a valid one to initialise.
    let mut none: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: sigemptyset writes the set, which outlives the call.
    unsafe { libc::sigemptyset(&raw mut none) };
    // SAFETY: sigprocmask reads `none`, which outlives the call, and writes
    // nothing; async-signal-safe.
    let masked =
        unsafe { libc::sigprocmask(libc::SIG_SETMASK, &raw const none, std::ptr::null_mut()) };
    masked != -1
}

/// Gives every signal but `SIGPIPE` its default action and unblocks every
/// signal. False, with the error left for [`errno`], when the kernel refused
/// the mask.
///
/// Calls: `rt_sigaction`, `sigemptyset`, `sigprocmask`.
fn default_signals_but_sigpipe() -> bool {
    for signal in 1..=LAST_SIGNAL {
        if signal != libc::SIGPIPE {
            set_action(signal, libc::SIG_DFL);
        }
    }
    unblock_every_signal()
}

impl ChildPlan {
    /// The drop stage failed with the error the last call left.
    fn shed_failed(&self) -> ! {
        self.fail(Stage::Dropped, errno())
    }

    /// Sets each of the box's limits. One above the daemon's own ceiling is
    /// refused by the kernel (`EPERM`), and the launch ends there.
    ///
    /// Calls: `prlimit64`.
    pub(crate) fn set_limits(&self) {
        // SAFETY: `limits` points at `limits_len` limits built before the
        // clone, and this process holds a copy of that memory.
        let limits = unsafe { std::slice::from_raw_parts(self.limits, self.limits_len) };
        for limit in limits {
            // SAFETY: prlimit64 on this process (pid 0) reads two words that
            // outlive the call and writes nothing; async-signal-safe.
            let set = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    0,
                    limit.resource,
                    limit.limit.as_ptr(),
                    std::ptr::null_mut::<u64>(),
                )
            };
            if set == -1 {
                self.shed_failed();
            }
        }
    }

    /// Sets the file-creation mask.
    ///
    /// Calls: `umask`.
    pub(crate) fn set_umask(&self) {
        // SAFETY: umask takes no pointer and cannot fail; async-signal-safe.
        unsafe { libc::umask(self.umask) };
    }

    /// Unblocks every signal and gives every signal its default action. One
    /// is left for the exec itself ([`Self::sigpipe`]): the launch
    /// still writes records to a pipe whose reader may be gone, and must see
    /// that as an error, not die of it. The launch did the same at its birth
    /// ([`Self::start_with_default_signals`]); this is the drop plan's own
    /// step, which rests on nothing done before it.
    ///
    /// Calls: `rt_sigaction`, `sigemptyset`, `sigprocmask`.
    pub(crate) fn reset_signals(&self) {
        if !default_signals_but_sigpipe() {
            self.shed_failed();
        }
    }

    /// The launch's signals, set as its first act. It is born with its
    /// supervisor's, nearly all ignored ([`Self::stand_apart_from_signals`]),
    /// and a launch is not a supervisor: one that waits at its gate must end
    /// when it is told to, as a command that joined a box is told through its
    /// supervisor. Every signal gets its default action and none is blocked;
    /// `SIGPIPE` stays ignored until the exec, as [`Self::reset_signals`]
    /// leaves it.
    ///
    /// Calls: `rt_sigaction`, `sigemptyset`, `sigprocmask`.
    pub(crate) fn start_with_default_signals(&self) {
        if !default_signals_but_sigpipe() {
            self.fail(Stage::Mapped, errno());
        }
    }

    /// Gives `SIGPIPE` the action `handler`: the default just before the
    /// exec, and ignored again if the exec fails and a record is still to be
    /// written.
    ///
    /// Calls: `rt_sigaction`.
    pub(crate) fn sigpipe(handler: libc::sighandler_t) {
        set_action(libc::SIGPIPE, handler);
    }

    /// The supervisor's signals, set as its first act. It is born with the
    /// daemon's: handlers whose code is the daemon's, and would run here
    /// against the daemon's descriptor numbers; whatever the daemon ignores;
    /// whatever the launching thread blocks. None of it is the supervisor's.
    /// A supervisor ends for three reasons only: its lifeline closes, the
    /// box's first process ends, or it is killed outright. So every signal
    /// that asks, tells or times is ignored, and one sent to it by mistake
    /// (a stop that walks the daemon's children, a terminal's interrupt to
    /// the daemon's group) neither ends the box behind the daemon's back nor
    /// runs a line of the daemon's code. Those in [`KEEP_THEIR_DEFAULT`]
    /// keep the default action, and nothing stays blocked.
    ///
    /// The launch is born with these and takes none of them
    /// ([`Self::start_with_default_signals`]), bar the one that lets it write
    /// a record to a reader who is gone: `SIGPIPE` is ignored here whether or
    /// not the daemon ignores it.
    ///
    /// Calls: `rt_sigaction`, `sigemptyset`, `sigprocmask`.
    pub(crate) fn stand_apart_from_signals(&self) {
        for signal in 1..=LAST_SIGNAL {
            let action = if KEEP_THEIR_DEFAULT.contains(&signal) {
                libc::SIG_DFL
            } else {
                libc::SIG_IGN
            };
            set_action(signal, action);
        }
        if !unblock_every_signal() {
            self.fail(Stage::Cloned, errno());
        }
    }

    /// Starts a session of the box's own: the launch leaves the daemon's
    /// session and process group. A box with a terminal of its own then
    /// takes it as the session's controlling terminal; any other has none.
    ///
    /// Calls: `setsid`, and those of [`Self::take_controlling_terminal`].
    pub(crate) fn new_session(&self) {
        // SAFETY: setsid takes no argument; async-signal-safe.
        if unsafe { libc::setsid() } == -1 {
            self.shed_failed();
        }
        self.take_controlling_terminal();
    }

    /// Joins a new session keyring, leaving the daemon's. The plan has this
    /// after the id switch, so the keyring is the box user's. A kernel built
    /// without keyrings has none to leave.
    ///
    /// Calls: `keyctl`.
    pub(crate) fn new_keyring(&self) {
        // SAFETY: keyctl with a null name makes an anonymous keyring and
        // touches no memory of ours; a raw system call, async-signal-safe.
        let joined = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                JOIN_SESSION_KEYRING,
                std::ptr::null::<libc::c_char>(),
            )
        };
        if joined == -1 && errno() != libc::ENOSYS {
            self.shed_failed();
        }
    }

    /// Enters the box's working directory. The path is resolved with the
    /// box's root as its root, links included, so no link in it leads out;
    /// the launch then holds no descriptor for it.
    ///
    /// Calls: `open`, `openat2`, `fchdir`, `close`.
    pub(crate) fn enter_working_directory(&self) {
        // SAFETY: open with a static NUL-terminated path; async-signal-safe.
        let root = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root == -1 {
            self.shed_failed();
        }
        let flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC).cast_unsigned();
        let how: [u64; 3] = [u64::from(flags), 0, libc::RESOLVE_IN_ROOT];
        // SAFETY: openat2 with a NUL-terminated path built before the clone
        // and three words on this stack that outlive the call, with their
        // size.
        let directory = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root,
                self.working_directory,
                how.as_ptr(),
                OPEN_HOW_SIZE,
            )
        };
        let Ok(directory) = libc::c_int::try_from(directory) else {
            self.fail(Stage::Dropped, libc::EOVERFLOW);
        };
        if directory == -1 {
            self.shed_failed();
        }
        // SAFETY: fchdir with a descriptor this process just opened.
        if unsafe { libc::fchdir(directory) } == -1 {
            self.shed_failed();
        }
        close(directory);
        close(root);
    }

    /// Marks every descriptor but the standard streams close-on-exec, in one
    /// call. Each stays usable until the exec, so the status pipe can still
    /// carry a failed exec's record, and none reaches the program.
    ///
    /// Calls: `close_range`.
    pub(crate) fn mark_descriptors(&self) {
        // SAFETY: close_range with this flag closes nothing and takes no
        // pointer; a raw system call, async-signal-safe.
        let marked = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                crate::protocol::FIRST_STRAY_FD,
                libc::c_uint::MAX,
                MARK_CLOSE_ON_EXEC,
            )
        };
        if marked == -1 {
            self.shed_failed();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A limit above its own ceiling is no limit.
    #[test]
    fn a_limit_is_at_most_its_ceiling() {
        assert!(Limit::new(Resource::OpenFiles, 256, 512).is_ok());
        assert!(Limit::new(Resource::OpenFiles, 512, 512).is_ok());
        assert!(Limit::new(Resource::CoreFileSize, 0, Limit::UNLIMITED).is_ok());
        let above = Limit::new(Resource::OpenFiles, 513, 512).unwrap_err();
        assert_eq!(above.kind(), io::ErrorKind::InvalidInput);
    }

    /// The numbers are the kernel's, which the C library's constants name.
    #[test]
    fn a_resource_has_the_kernels_number() {
        let named: [(Resource, i64); 7] = [
            (Resource::FileSize, i64::from(libc::RLIMIT_FSIZE)),
            (Resource::Stack, i64::from(libc::RLIMIT_STACK)),
            (Resource::CoreFileSize, i64::from(libc::RLIMIT_CORE)),
            (Resource::Processes, i64::from(libc::RLIMIT_NPROC)),
            (Resource::OpenFiles, i64::from(libc::RLIMIT_NOFILE)),
            (Resource::LockedMemory, i64::from(libc::RLIMIT_MEMLOCK)),
            (Resource::AddressSpace, i64::from(libc::RLIMIT_AS)),
        ];
        for (resource, number) in named {
            assert_eq!(i64::from(resource.number()), number, "{resource:?}");
        }
        assert_eq!(
            Limit::new(Resource::OpenFiles, 1, 2).unwrap().raw().limit,
            [1, 2]
        );
    }

    /// With nothing asked for, the box gets no limit of its own, the usual
    /// mask, and its root as working directory.
    #[test]
    fn the_default_is_the_usual_mask_and_the_root() {
        let shed = Shed::default();
        assert!(shed.limits.is_empty());
        assert_eq!(shed.umask, 0o022);
        assert_eq!(shed.working_directory.as_bytes(), b"/");
    }
}
