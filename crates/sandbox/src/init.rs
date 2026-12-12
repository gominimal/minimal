//! The small init a box's program runs under when that program is the first
//! process of the box's PID namespace (#4174).
//!
//! The kernel delivers a signal sent from outside a PID namespace to the
//! namespace's first process only when that process has a handler for it. A
//! program with none, such as a shell running a script, ignores a stop's
//! SIGTERM there, and the stop then ends it with SIGKILL after its grace
//! period. Under this init the program is the init's child, not the first
//! process, so SIGTERM ends it as it ends any process.
//!
//! The init forks the program off and stays the first process. It forwards
//! the signals a stop or a timeout sends to the program, reaps every child
//! that ends, and exits with the program's status once the program ends:
//! its exit code, or `128 + n` when signal `n` ended it. The namespace's
//! other processes end with the init, as they ended with the program before.
//!
//! Everything after the fork is async-signal-safe: `sigaction`, `kill`,
//! `waitpid` and `_exit`, with no allocation.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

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

/// Passes `signal` on to the program, unless a process outside the box's
/// PID namespace sent it. Such a sender shows as pid 0 here, and the daemon
/// is one: a stop and a timeout signal every process in the box, the
/// program among them, so passing theirs on would deliver it twice, and a
/// program's TERM handler would run twice. A signal sent from inside the
/// box, such as `kill 1`, reaches the program only through the init.
extern "C" fn forward(signal: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: the kernel hands an `SA_SIGINFO` handler a valid `info`.
    let sender = if info.is_null() {
        0
    } else {
        unsafe { (*info).si_pid() }
    };
    let program = PROGRAM.load(Ordering::SeqCst);
    if program > 0 && (sender != 0 || PASS_ALL.load(Ordering::SeqCst)) {
        // SAFETY: `kill` is async-signal-safe.
        unsafe {
            libc::kill(program, signal);
        }
    }
}

/// Forks the program off this process and makes this process its init.
///
/// Returns in the child, which goes on to exec the program, and when the
/// fork fails, so the program then runs as the first process, as it would
/// without the init. In the init it never returns.
///
/// # Safety
///
/// Call it in a single-threaded process, such as the box's first process
/// just before it execs its program.
pub(crate) unsafe fn fork_into_init(report: Option<&std::os::fd::OwnedFd>) {
    // The handlers go in before the fork, with the signals blocked, so none
    // sent while the init starts is lost: the first process drops a signal
    // it has no handler for. The child restores the mask before it returns
    // to its exec, which resets the handlers. The init unblocks once it
    // knows the program, and a signal that waited is passed on then,
    // whoever sent it ([`release_waiting`]).
    // SAFETY: zeroed signal sets and a zeroed `sigaction` are valid, and
    // `forward` is async-signal-safe.
    let mut previous: libc::sigset_t = unsafe { std::mem::zeroed() };
    // The actions the signals had before, for the program to get back.
    let mut inherited: [libc::sigaction; FORWARDED.len()] = unsafe { std::mem::zeroed() };
    unsafe {
        let mut blocked: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut blocked);
        for signal in FORWARDED {
            libc::sigaddset(&mut blocked, signal);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &blocked, &mut previous);
        for (signal, old) in FORWARDED.into_iter().zip(inherited.iter_mut()) {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = forward as *const () as usize;
            action.sa_flags = libc::SA_RESTART | libc::SA_SIGINFO;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(signal, &action, old);
        }
    }
    // SAFETY: the caller is single-threaded.
    let program = unsafe { libc::fork() };
    if program <= 0 {
        // The program, or a failed fork that runs it as the first process:
        // the actions it inherited back while the signals are still blocked,
        // so one that arrives before the exec is not swallowed by `forward`
        // and an ignored signal stays ignored across the exec, then the
        // mask it had.
        // SAFETY: restoring the actions and the mask saved above.
        unsafe {
            for (signal, old) in FORWARDED.into_iter().zip(inherited.iter()) {
                libc::sigaction(signal, old, std::ptr::null_mut());
            }
            libc::sigprocmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
        }
        return;
    }
    PROGRAM.store(program, Ordering::SeqCst);
    // The init reads no input and writes no output. Its copies of the
    // standard streams would keep the program's pipes open after the
    // program closed them, so a writer to its stdin would never see EPIPE.
    // SAFETY: closing this process's own descriptors.
    unsafe {
        libc::close(0);
        libc::close(1);
        libc::close(2);
        release_waiting(&previous);
    }
    loop {
        let mut status = 0;
        // SAFETY: `waitpid` with a valid status pointer.
        let reaped = unsafe { libc::waitpid(-1, &mut status, 0) };
        if reaped == program {
            // A signal's end goes to the host through the report, since the
            // exit code alone reads the same as a program that exited
            // `128 + n` itself.
            if libc::WIFSIGNALED(status)
                && let Some(report) = report
            {
                write_signal_report(report, libc::WTERMSIG(status));
            }
            // SAFETY: `_exit` ends the init without running anything else.
            unsafe { libc::_exit(exit_code(status)) };
        }
        if reaped == -1 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            // No child left to wait for, which cannot happen while the
            // program runs: end as a program that failed.
            // SAFETY: as above.
            unsafe { libc::_exit(1) };
        }
    }
}

/// Restores the mask `previous`, which unblocks the forwarded signals,
/// with [`PASS_ALL`] set. Every signal that waited, blocked, from before the
/// init knew the program is delivered to [`forward`] while the mask
/// changes, and passed on to the program whoever sent it. A stop sends from
/// outside the box, which `forward` otherwise ignores, and a stop that listed
/// the box's processes before the program existed reached only the init.
/// A signal that arrives after the restore is handled as usual.
///
/// # Safety
///
/// Call it with the forwarded signals blocked and [`PROGRAM`] set.
unsafe fn release_waiting(previous: &libc::sigset_t) {
    PASS_ALL.store(true, Ordering::SeqCst);
    // SAFETY: restoring a mask the caller saved.
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, previous, std::ptr::null_mut()) };
    PASS_ALL.store(false, Ordering::SeqCst);
}

/// Writes `signal <n>` and a newline to the init's `report`, with no
/// allocation: the digits go into a buffer on the stack.
fn write_signal_report(report: &std::os::fd::OwnedFd, signal: libc::c_int) {
    use std::os::fd::AsRawFd as _;
    let mut out = [0u8; 12];
    out[..7].copy_from_slice(b"signal ");
    // The digits, least significant first, then copied back in order.
    let mut digits = [0u8; 3];
    let mut count = 0;
    let mut n = signal.clamp(0, 999).unsigned_abs();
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
    len += 1;
    // SAFETY: `write` is async-signal-safe, and `out` holds `len` bytes.
    unsafe {
        libc::write(report.as_raw_fd(), out.as_ptr().cast(), len);
    }
}

/// The status the init exits with for the program's wait `status`: its exit
/// code, or `128 + n` when signal `n` ended it, as a shell reports it.
pub(crate) fn exit_code(status: libc::c_int) -> libc::c_int {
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
    use std::time::{Duration, Instant};

    /// A wait status for an exit with `code`, and for an end by `signal`.
    fn exited(code: i32) -> libc::c_int {
        (code & 0xff) << 8
    }
    fn signaled(signal: i32) -> libc::c_int {
        signal & 0x7f
    }

    /// A signal whose sender is outside the box's PID namespace, as the
    /// daemon's stop is, shows a sender of 0, and the init does not pass it
    /// on: the stop signals the program itself, and a second delivery would
    /// run its TERM handler twice.
    #[test]
    fn a_signal_from_outside_the_box_is_not_passed_on() {
        let mut program = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a sleep");
        let pid = i32::try_from(program.id()).unwrap();
        super::PROGRAM.store(pid, std::sync::atomic::Ordering::SeqCst);
        // SAFETY: a zeroed `siginfo_t` reads as sender pid 0.
        let mut outside: libc::siginfo_t = unsafe { std::mem::zeroed() };
        super::forward(libc::SIGTERM, &mut outside, std::ptr::null_mut());
        std::thread::sleep(Duration::from_millis(200));
        let still_running = program.try_wait().unwrap().is_none();
        super::PROGRAM.store(0, std::sync::atomic::Ordering::SeqCst);
        let _ = program.kill();
        let _ = program.wait();
        assert!(still_running, "the signal from outside was not passed on");
    }

    /// The report holds `signal <n>` for each signal number, with no
    /// padding, so the host reads it back as the signal.
    #[test]
    fn the_signal_report_writes_the_signal_number() {
        for (signal, text) in [(9, "signal 9\n"), (15, "signal 15\n"), (64, "signal 64\n")] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("report");
            let file = std::fs::File::create(&path).unwrap();
            super::write_signal_report(&std::os::fd::OwnedFd::from(file), signal);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
    }

    #[test]
    fn exit_code_passes_a_code_through_and_maps_a_signal_to_128_plus_it() {
        assert_eq!(super::exit_code(exited(0)), 0);
        assert_eq!(super::exit_code(exited(3)), 3);
        assert_eq!(super::exit_code(signaled(libc::SIGTERM)), 143);
        assert_eq!(super::exit_code(signaled(libc::SIGKILL)), 137);
    }

    /// The init passes a SIGTERM sent to it on to its program, reports that
    /// SIGTERM ended it, and exits with the status the program ended with,
    /// 143. Without the init's
    /// handler the SIGTERM would end the init itself, and the wait would
    /// read a signal, not an exit.
    #[test]
    fn the_init_forwards_sigterm_and_exits_143() {
        let sleep = ["/usr/bin/sleep", "/bin/sleep"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .expect("a sleep binary");
        let program = std::ffi::CString::new(sleep).unwrap();
        let arg = std::ffi::CString::new("30").unwrap();
        let argv = [program.as_ptr(), arg.as_ptr(), std::ptr::null()];
        let dir = tempfile::tempdir().unwrap();
        let report_path = dir.path().join("report");
        let report = std::os::fd::OwnedFd::from(std::fs::File::create(&report_path).unwrap());
        // SAFETY: the child only forks, sets handlers, waits and execs, as
        // the box's first process does.
        let init = unsafe { libc::fork() };
        assert!(init >= 0, "fork");
        if init == 0 {
            // SAFETY: the forked child is single-threaded.
            unsafe {
                super::fork_into_init(Some(&report));
                libc::execv(program.as_ptr(), argv.as_ptr());
                libc::_exit(127);
            }
        }
        // The init has its handlers in place before it forks, so once it
        // has a child the signal below reaches a handler.
        let children = format!("/proc/{init}/task/{init}/children");
        let ready = Instant::now();
        while std::fs::read_to_string(&children)
            .unwrap_or_default()
            .trim()
            .is_empty()
        {
            assert!(
                ready.elapsed() < Duration::from_secs(10),
                "the init forked its program"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // The init holds none of the standard streams, so the program's
        // pipes close when the program closes them. It closes them just
        // after the fork, so wait for that.
        let streams_open =
            || (0..3).any(|fd| std::path::Path::new(&format!("/proc/{init}/fd/{fd}")).exists());
        let closing = Instant::now();
        while streams_open() {
            assert!(
                closing.elapsed() < Duration::from_secs(10),
                "the init closed fds 0, 1 and 2"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let started = Instant::now();
        // SAFETY: `init` is this test's own child.
        unsafe { libc::kill(init, libc::SIGTERM) };
        let mut status = 0;
        // SAFETY: as above.
        let reaped = unsafe { libc::waitpid(init, &mut status, 0) };
        assert_eq!(reaped, init);
        assert!(
            libc::WIFEXITED(status),
            "the init exits, not killed by the signal: {status:#x}"
        );
        assert_eq!(libc::WEXITSTATUS(status), 143);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the program ended on SIGTERM, well before its 30 s"
        );
        // The host reads the signal from the report, not from the code.
        assert_eq!(
            std::fs::read_to_string(&report_path).unwrap(),
            "signal 15\n"
        );
    }

    /// A stop's SIGTERM that reaches the init before its program exists
    /// waits, blocked, and [`super::release_waiting`] has [`super::forward`]
    /// pass it on to the program as it unblocks, though its sender is
    /// outside the box (pid 0), whom `forward` otherwise ignores. The test
    /// installs `forward` as the init does and queues that signal with sender
    /// pid 0, as a stop from outside the PID namespace reads.
    #[test]
    fn a_stop_that_waited_for_the_program_reaches_it() {
        // SAFETY: the child blocks and queues a signal, forks a sleep and
        // passes the signal on; it is single-threaded.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork");
        if child == 0 {
            // SAFETY: as above; every call gets valid pointers.
            unsafe {
                let mut term: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut term);
                libc::sigaddset(&mut term, libc::SIGTERM);
                let mut previous: libc::sigset_t = std::mem::zeroed();
                libc::sigprocmask(libc::SIG_BLOCK, &term, &mut previous);
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = super::forward as *const () as usize;
                action.sa_flags = libc::SA_RESTART | libc::SA_SIGINFO;
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
                let mut info: libc::siginfo_t = std::mem::zeroed();
                info.si_signo = libc::SIGTERM;
                info.si_code = libc::SI_QUEUE;
                libc::syscall(
                    libc::SYS_rt_sigqueueinfo,
                    libc::getpid(),
                    libc::SIGTERM,
                    &info as *const libc::siginfo_t,
                );
                let program = libc::fork();
                if program == 0 {
                    libc::signal(libc::SIGTERM, libc::SIG_DFL);
                    libc::sigprocmask(libc::SIG_UNBLOCK, &term, std::ptr::null_mut());
                    libc::sleep(30);
                    libc::_exit(0);
                }
                super::PROGRAM.store(program, std::sync::atomic::Ordering::SeqCst);
                super::release_waiting(&previous);
                let mut status = 0;
                libc::waitpid(program, &mut status, 0);
                let mut still: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut still);
                libc::sigpending(&mut still);
                let ended_by_term =
                    libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGTERM;
                let taken = libc::sigismember(&still, libc::SIGTERM) == 0;
                libc::_exit(match (ended_by_term, taken) {
                    (true, true) => 0,
                    (false, _) => 1,
                    (true, false) => 2,
                });
            }
        }
        let started = Instant::now();
        let mut status = 0;
        // SAFETY: `child` is this test's own child.
        let reaped = unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(reaped, child);
        assert!(libc::WIFEXITED(status), "{status:#x}");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "1: the program did not end on SIGTERM; 2: the signal stayed pending"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// The program gets back the actions its signals had before the init:
    /// a signal the box's first process ignored stays ignored, as it would
    /// across an exec without the init.
    #[test]
    fn the_program_keeps_an_ignored_signal_ignored() {
        // SAFETY: the child only sets a disposition, forks and reads its
        // own disposition back, as the box's first process does.
        let init = unsafe { libc::fork() };
        assert!(init >= 0, "fork");
        if init == 0 {
            // SAFETY: the forked child is single-threaded.
            unsafe {
                libc::signal(libc::SIGHUP, libc::SIG_IGN);
                super::fork_into_init(None);
                let mut now: libc::sigaction = std::mem::zeroed();
                libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut now);
                libc::_exit(if now.sa_sigaction == libc::SIG_IGN {
                    0
                } else {
                    1
                });
            }
        }
        let mut status = 0;
        // SAFETY: `init` is this test's own child.
        let reaped = unsafe { libc::waitpid(init, &mut status, 0) };
        assert_eq!(reaped, init);
        assert!(libc::WIFEXITED(status), "{status:#x}");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "the program still ignores SIGHUP"
        );
    }
}
