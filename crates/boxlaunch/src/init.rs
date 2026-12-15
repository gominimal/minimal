//! The init a box's program runs under where its launch asks for one
//! ([`crate::LaunchSpec::with_init`]): the last step of that launch's drop,
//! [`boxplan::creds::DropStep::ExecUnderInit`].
//!
//! The kernel delivers a signal to a PID namespace's first process only
//! where that process has a handler for it. A program with none, as the
//! box's first process, takes no interrupt from its terminal, ends an
//! `abort` by a fault, and ignores a stop's SIGTERM. Under the init the
//! program is the init's child, and a signal does to it what it does to any
//! process.
//!
//! The launch forks at the end of its drop. The child execs the program; the
//! launch stays the namespace's first process as its init: a copy of the
//! state the exec is accepted from, so it has the box's ids, no capability
//! and the box's system-call filter. It closes every descriptor but its
//! report, passes on the signals sent to it from inside the box, reaps every
//! child that ends, and exits with the program's status: its exit code, or
//! `128 + n` when signal `n` ended it. The namespace's other processes end
//! with the init, as they end with a program that is first.
//!
//! Everything here is async-signal-safe, as everything in
//! [`crate::child`] is.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use boxplan::status::Stage;

use crate::child::{ChildPlan, errno, leave};

/// The program's pid, for the signal handler. Zero before the fork.
static PROGRAM: AtomicI32 = AtomicI32::new(0);

/// Set while the init unblocks the signals that waited from before it knew
/// the program ([`release_waiting`]): [`forward`] then passes each on
/// whoever sent it.
static PASS_ALL: AtomicBool = AtomicBool::new(false);

/// The signals the init passes on to the program: what a stop and a timeout
/// send, and what a person may send to the box's first process.
const FORWARDED: [libc::c_int; 6] = [
    libc::SIGTERM,
    libc::SIGINT,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

/// The `clone_args` of the fork: the structure's first version, eight
/// `u64` fields, of which only the exit signal is set.
const FORK_ARGS: [u64; 8] = [0, 0, 0, 0, libc::SIGCHLD as u64, 0, 0, 0];

/// The most bytes a report has: `signal `, three digits and a newline.
const REPORT_MAX: usize = 11;

/// Passes `signal` on to the program, unless a process outside the box's
/// PID namespace sent it. Such a sender shows as pid 0 here, and the daemon
/// is one: its stop signals every process of the box, the program among
/// them, so passing its signal on would deliver it twice. A signal sent
/// from inside the box, such as `kill 1`, reaches the program only through
/// the init.
extern "C" fn forward(signal: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    let sender = if info.is_null() {
        0
    } else {
        // SAFETY: the kernel hands an `SA_SIGINFO` handler a valid `info`.
        unsafe { (*info).si_pid() }
    };
    let program = PROGRAM.load(Ordering::SeqCst);
    if program > 0 && (sender != 0 || PASS_ALL.load(Ordering::SeqCst)) {
        // SAFETY: kill with a pid and a signal touches no memory;
        // async-signal-safe.
        unsafe { libc::kill(program, signal) };
    }
}

impl ChildPlan {
    /// Opens the init's report for writing, created and emptied,
    /// close-on-exec, and returns its descriptor: -1 for a launch that has
    /// none, and where it cannot be opened. Such an init still runs, and
    /// its exit code is all it says. Opened before the drop, while a launch
    /// that starts as its namespace's root may still write where the box
    /// user may not.
    ///
    /// Calls: `open`.
    pub(crate) fn open_init_report(&self) -> libc::c_int {
        let Some(report) = self.init else {
            return -1;
        };
        if report.is_null() {
            return -1;
        }
        // SAFETY: open with a NUL-terminated path built before the clone, of
        // which this process holds a copy; async-signal-safe.
        unsafe {
            libc::open(
                report,
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0o600 as libc::c_uint,
            )
        }
    }

    /// The last step of the drop for a launch that stays as its program's
    /// init: the fork, the exec in the child, and the init here. A failed
    /// fork is reported under the drop stage: the program does not run as
    /// the first process in the init's place.
    ///
    /// Calls: `rt_sigaction`, `sigprocmask`, `clone3`, `close_range`,
    /// `prctl`, `kill`, `waitpid`, `write`, `_exit`; and in the child, those of
    /// [`Self::exec`].
    pub(crate) fn exec_under_init(&self, report: libc::c_int) -> ! {
        // The handlers go in before the fork, with the signals blocked, so
        // none sent while the init starts is lost: the first process drops
        // a signal it has no handler for. The child puts back the actions
        // and the mask before its exec. The init unblocks once it knows the
        // program, and a signal that waited is passed on then, whoever sent
        // it ([`release_waiting`]).
        // SAFETY: zeroed signal sets and actions are valid values, every
        // pointer is to this stack, and `forward` is async-signal-safe.
        let mut previous: libc::sigset_t = unsafe { std::mem::zeroed() };
        let mut inherited: [libc::sigaction; FORWARDED.len()] = unsafe { std::mem::zeroed() };
        unsafe {
            let mut blocked: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut blocked);
            for signal in FORWARDED {
                libc::sigaddset(&raw mut blocked, signal);
            }
            libc::sigprocmask(libc::SIG_BLOCK, &raw const blocked, &raw mut previous);
            for (signal, old) in FORWARDED.into_iter().zip(inherited.iter_mut()) {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = forward as *const () as usize;
                action.sa_flags = libc::SA_RESTART | libc::SA_SIGINFO;
                libc::sigemptyset(&raw mut action.sa_mask);
                libc::sigaction(signal, &raw const action, old);
            }
        }
        // SAFETY: clone3 reads `FORK_ARGS`, a constant. Without CLONE_VM it
        // is a fork; it runs no atfork handler and takes no lock of the C
        // library.
        let program = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                FORK_ARGS.as_ptr(),
                size_of_val(&FORK_ARGS),
            )
        };
        if program == 0 {
            // The program: the actions the launch had, while the signals
            // are still blocked, so one that arrives before the exec is not
            // taken by `forward`, then the mask it had.
            // SAFETY: the actions and the mask saved above, on this stack.
            unsafe {
                for (signal, old) in FORWARDED.into_iter().zip(inherited.iter()) {
                    libc::sigaction(signal, old, std::ptr::null_mut());
                }
                libc::sigprocmask(libc::SIG_SETMASK, &raw const previous, std::ptr::null_mut());
            }
            self.exec();
        }
        let Ok(program) = libc::pid_t::try_from(program) else {
            self.fail(Stage::Dropped, libc::EOVERFLOW);
        };
        if program == -1 {
            self.fail(Stage::Dropped, errno());
        }
        PROGRAM.store(program, Ordering::SeqCst);
        // The init reads nothing and writes its report alone. Its copies of
        // the standard streams would keep the program's pipes open after
        // the program closed them, and its copy of the status pipe would
        // keep the daemon from seeing the program's exec.
        keep_only(report);
        // With nothing of the launch's left to open, the init is dumpable
        // again, as the program is by its exec: the daemon reads a box's
        // namespaces by its first process. Not looked at: an init that
        // stays as it was is only harder to read.
        // SAFETY: prctl with valid arguments; async-signal-safe.
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };
        release_waiting(&previous);
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: waitpid writes into a stack variable that outlives the
            // call; async-signal-safe.
            let reaped = unsafe { libc::waitpid(-1, &raw mut status, 0) };
            if reaped == program {
                // A signal's end goes to the daemon through the report: the
                // exit code alone reads the same as a program that exited
                // with `128 + n` itself.
                if libc::WIFSIGNALED(status) && report >= 0 {
                    write_signal_report(report, libc::WTERMSIG(status));
                }
                leave(exit_code(status));
            }
            if reaped == -1 && errno() != libc::EINTR {
                // No child left to wait for, which cannot happen while the
                // program runs: end as a program that failed.
                leave(1);
            }
        }
    }
}

/// Closes every descriptor of this process but `report`; all of them where
/// there is none.
fn keep_only(report: libc::c_int) {
    let close_range = |first: libc::c_uint, last: libc::c_uint| {
        // SAFETY: close_range on this process's own descriptors takes no
        // pointer; a raw system call, async-signal-safe.
        unsafe { libc::syscall(libc::SYS_close_range, first, last, 0 as libc::c_uint) };
    };
    match libc::c_uint::try_from(report) {
        Ok(report) => {
            if report > 0 {
                close_range(0, report - 1);
            }
            close_range(report + 1, libc::c_uint::MAX);
        }
        Err(_) => close_range(0, libc::c_uint::MAX),
    }
}

/// Puts back the mask `previous`, which unblocks the forwarded signals,
/// with [`PASS_ALL`] set. Every signal that waited, blocked, from before the
/// init knew the program is delivered to [`forward`] while the mask
/// changes, and passed on to the program whoever sent it: a stop sends from
/// outside the box, and one that listed the box's processes before the
/// program existed reached only the init.
fn release_waiting(previous: &libc::sigset_t) {
    PASS_ALL.store(true, Ordering::SeqCst);
    // SAFETY: a mask saved by the caller, which outlives the call.
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, previous, std::ptr::null_mut()) };
    PASS_ALL.store(false, Ordering::SeqCst);
}

/// The report of an end by `signal`: `signal <n>` and a newline, and how
/// many bytes of the array that is.
fn signal_report(signal: libc::c_int) -> ([u8; REPORT_MAX], usize) {
    let mut out = [0_u8; REPORT_MAX];
    out[..7].copy_from_slice(b"signal ");
    let mut n = signal.clamp(0, 999).unsigned_abs();
    // The digits, least significant first, then copied back in order.
    let mut digits = [0_u8; 3];
    let mut count = 0;
    loop {
        digits[count] = b'0' + (n % 10) as u8;
        n /= 10;
        count += 1;
        if n == 0 {
            break;
        }
    }
    let mut len = 7;
    for digit in digits[..count].iter().rev() {
        out[len] = *digit;
        len += 1;
    }
    out[len] = b'\n';
    (out, len + 1)
}

/// Writes [`signal_report`] to `report`. A write that fails loses the
/// report and nothing else.
fn write_signal_report(report: libc::c_int, signal: libc::c_int) {
    let (out, len) = signal_report(signal);
    // SAFETY: write reads `len` bytes of a stack array that outlives the
    // call; async-signal-safe.
    unsafe { libc::write(report, out.as_ptr().cast(), len) };
}

/// The status the init exits with for the program's wait `status`: its exit
/// code, or `128 + n` when signal `n` ended it, as a shell reports it.
fn exit_code(status: libc::c_int) -> libc::c_int {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::{exit_code, signal_report};

    /// A wait status for an exit with `code`, and for an end by `signal`.
    fn exited(code: i32) -> libc::c_int {
        (code & 0xff) << 8
    }
    fn signaled(signal: i32) -> libc::c_int {
        signal & 0x7f
    }

    #[test]
    fn the_init_exits_with_the_programs_code_or_128_plus_its_signal() {
        assert_eq!(exit_code(exited(0)), 0);
        assert_eq!(exit_code(exited(3)), 3);
        assert_eq!(exit_code(signaled(libc::SIGTERM)), 143);
        assert_eq!(exit_code(signaled(libc::SIGKILL)), 137);
    }

    /// The report holds `signal <n>` with no padding, as the daemon reads
    /// it back.
    #[test]
    fn the_report_names_the_signal_by_its_number() {
        for (signal, text) in [(9, "signal 9\n"), (15, "signal 15\n"), (64, "signal 64\n")] {
            let (out, len) = signal_report(signal);
            assert_eq!(&out[..len], text.as_bytes());
        }
        let (out, len) = signal_report(999);
        assert_eq!(&out[..len], b"signal 999\n");
    }
}
