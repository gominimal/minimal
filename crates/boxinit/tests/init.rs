//! The init's image, run as the first process of a box would run it.
#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::os::fd::AsRawFd as _;
use std::time::{Duration, Instant};

use boxinit::logic;

/// Forks a process that does `before`, then makes `program` run under the
/// init. Returns the pid of the process that becomes the init.
fn start(program: &[&str], report: Option<&std::fs::File>, before: fn()) -> libc::pid_t {
    let image = boxinit::image().expect("the image");
    let words: Vec<CString> = program
        .iter()
        .map(|word| CString::new(*word).unwrap())
        .collect();
    let mut argv: Vec<*const libc::c_char> = words.iter().map(|word| word.as_ptr()).collect();
    argv.push(std::ptr::null());
    let report = report.map(|file| file.as_raw_fd());
    // SAFETY: the child calls only what the box's first process calls
    // before its exec.
    let init = unsafe { libc::fork() };
    assert!(init >= 0, "fork");
    if init == 0 {
        before();
        // SAFETY: the forked child is single-threaded.
        unsafe {
            if image.fork_under_init(report).is_err() {
                libc::_exit(126);
            }
            libc::execv(argv[0], argv.as_ptr());
            libc::_exit(127);
        }
    }
    init
}

fn exe(pid: libc::pid_t) -> String {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Waits until `pid` runs the image, has its handlers and has taken the
/// mask it was given, which blocks no SIGTERM in these tests.
fn wait_for_the_init(pid: libc::pid_t) {
    let started = Instant::now();
    let term = 1 << (libc::SIGTERM - 1);
    loop {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let mask = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        };
        let (caught, blocked) = (mask("SigCgt:"), mask("SigBlk:"));
        if exe(pid).contains("box-init")
            && caught.is_some_and(|caught| caught & term != 0)
            && blocked.is_some_and(|blocked| blocked & term == 0)
        {
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{pid} became the init"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The exit code `pid` ends with.
fn exit_of(pid: libc::pid_t) -> i32 {
    let mut status = 0;
    // SAFETY: `pid` is this test's own child.
    let reaped = unsafe { libc::waitpid(pid, &raw mut status, 0) };
    assert_eq!(reaped, pid);
    assert!(libc::WIFEXITED(status), "the init exits: {status:#x}");
    libc::WEXITSTATUS(status)
}

fn sleep() -> &'static str {
    ["/usr/bin/sleep", "/bin/sleep"]
        .into_iter()
        .find(|path| std::path::Path::new(path).exists())
        .expect("a sleep binary")
}

fn report() -> (tempfile::TempDir, std::path::PathBuf, std::fs::File) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report");
    let file = std::fs::File::create(&path).unwrap();
    (dir, path, file)
}

/// Sends `pid` a SIGTERM that reads as sent from outside its PID namespace.
fn term_from_outside(pid: libc::pid_t) {
    // SAFETY: a zeroed `siginfo_t` reads as sender pid 0, and the call gets
    // a valid pointer.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        info.si_signo = libc::SIGTERM;
        info.si_code = libc::SI_QUEUE;
        let sent = libc::syscall(
            libc::SYS_rt_sigqueueinfo,
            pid,
            libc::SIGTERM,
            &raw const info,
        );
        assert_eq!(sent, 0, "{}", std::io::Error::last_os_error());
    }
}

#[test]
fn the_decisions_agree_with_the_c_library() {
    for status in 0..=0xffff {
        let ended = libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status));
        assert_eq!(logic::ending_signal(status), ended, "{status:#x}");
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            ended.map_or(1, |signal| 128 + signal)
        };
        assert_eq!(logic::exit_code(status), code, "{status:#x}");
    }
    let named = [
        libc::SIGTERM,
        libc::SIGINT,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
    ];
    assert_eq!(logic::FORWARDED, named);
}

#[test]
fn the_init_passes_sigterm_on_and_exits_143() {
    let (_dir, path, file) = report();
    let init = start(&[sleep(), "30"], Some(&file), || ());
    wait_for_the_init(init);
    let started = Instant::now();
    // SAFETY: `init` is this test's own child.
    unsafe { libc::kill(init, libc::SIGTERM) };
    assert_eq!(exit_of(init), 143);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the program ended on SIGTERM"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "signal 15\n");
}

#[test]
fn the_init_exits_with_the_programs_code_and_reports_no_signal() {
    let (_dir, path, file) = report();
    let init = start(&["/bin/sh", "-c", "exit 7"], Some(&file), || ());
    assert_eq!(exit_of(init), 7);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
}

#[test]
fn a_signal_from_outside_the_box_is_not_passed_on() {
    let init = start(&[sleep(), "30"], None, || ());
    wait_for_the_init(init);
    term_from_outside(init);
    std::thread::sleep(Duration::from_millis(300));
    let mut status = 0;
    // SAFETY: `init` is this test's own child.
    let reaped = unsafe { libc::waitpid(init, &raw mut status, libc::WNOHANG) };
    assert_eq!(reaped, 0, "the signal from outside was passed on");
    // SAFETY: as above.
    unsafe { libc::kill(init, libc::SIGTERM) };
    assert_eq!(exit_of(init), 143);
}

#[test]
fn the_program_keeps_an_ignored_signal_ignored() {
    // A shell that SIGHUP does not end goes on to exit 5.
    let init = start(&["/bin/sh", "-c", "kill -HUP $$; exit 5"], None, || {
        // SAFETY: setting this process's own disposition.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
    });
    assert_eq!(exit_of(init), 5);
}

#[test]
fn a_program_that_ends_at_once_keeps_its_code_under_an_ignored_sigchld() {
    let (_dir, _path, file) = report();
    let init = start(
        &["/bin/sh", "-c", "exit 7"],
        Some(&file),
        ignore_sigchld_and_be_traced,
    );
    // A traced process stops once its exec is done, before the image's
    // first instruction. The program runs from then on.
    let mut status = 0;
    // SAFETY: `init` is this test's own child.
    let stopped = unsafe { libc::waitpid(init, &raw mut status, 0) };
    assert_eq!(stopped, init);
    assert!(
        libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGTRAP,
        "the init stops at its exec: {status:#x}"
    );
    let started = Instant::now();
    while a_child_runs(init) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the program ends"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // SAFETY: this thread traces `init`, which is stopped.
    let resumed = unsafe { libc::ptrace(libc::PTRACE_DETACH, init, 0, 0) };
    assert_eq!(resumed, 0, "{}", std::io::Error::last_os_error());
    assert_eq!(exit_of(init), 7);
}

fn ignore_sigchld_and_be_traced() {
    // SAFETY: setting this process's own disposition, and asking its parent
    // to trace it.
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_IGN);
        libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
    }
}

/// Whether `pid` has a child that has not ended. One that has ended is a
/// zombie, or gone where the kernel kept no status of it.
fn a_child_runs(pid: libc::pid_t) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .expect("the kernel lists a process's children")
        .split_whitespace()
        .any(|child| {
            std::fs::read_to_string(format!("/proc/{child}/status"))
                .is_ok_and(|status| !status.contains("State:\tZ"))
        })
}

#[test]
fn the_program_has_the_mask_its_first_process_had() {
    // The init's signals are blocked while it starts. A program that kept
    // them blocked would not end on its own SIGTERM.
    let init = start(&["/bin/sh", "-c", "kill -TERM $$; exit 5"], None, || ());
    assert_eq!(exit_of(init), 143);
}

#[test]
fn a_stop_that_waited_for_the_init_reaches_the_program() {
    let image = boxinit::image()
        .expect("the image")
        .copy()
        .expect("a copy of the image");
    let program = CString::new(sleep()).unwrap();
    let seconds = CString::new("30").unwrap();
    let sleep_argv = [program.as_ptr(), seconds.as_ptr(), std::ptr::null()];
    // SAFETY: the child blocks and queues a signal, forks a sleep and execs
    // the image; it is single-threaded and every call gets valid pointers.
    let init = unsafe { libc::fork() };
    assert!(init >= 0, "fork");
    if init == 0 {
        unsafe {
            let mut term: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut term);
            libc::sigaddset(&raw mut term, libc::SIGTERM);
            libc::sigprocmask(libc::SIG_BLOCK, &raw const term, std::ptr::null_mut());
            let mut info: libc::siginfo_t = std::mem::zeroed();
            info.si_signo = libc::SIGTERM;
            info.si_code = libc::SI_QUEUE;
            libc::syscall(
                libc::SYS_rt_sigqueueinfo,
                libc::getpid(),
                libc::SIGTERM,
                &raw const info,
            );
            let program = libc::fork();
            if program == 0 {
                libc::sigprocmask(libc::SIG_UNBLOCK, &raw const term, std::ptr::null_mut());
                libc::execv(sleep_argv[0], sleep_argv.as_ptr());
                libc::_exit(127);
            }
            // The image as the first process execs it: the program's pid
            // and a mask that blocks nothing.
            let mut pid = [0u8; logic::WORD + 1];
            logic::write_decimal(program.unsigned_abs(), pid.first_chunk_mut().unwrap());
            let argv = [
                c"box-init".as_ptr(),
                pid.as_ptr().cast(),
                c"0".as_ptr(),
                std::ptr::null(),
            ];
            let envp: [*const libc::c_char; 1] = [std::ptr::null()];
            libc::fexecve(image.as_raw_fd(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(126);
        }
    }
    let started = Instant::now();
    assert_eq!(
        exit_of(init),
        143,
        "the signal that waited ended the program"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// Whether the memory of `pid` holds `needle`, or `None` where this process
/// could read none of it.
fn memory_holds(pid: libc::pid_t, needle: &[u8]) -> Option<bool> {
    use std::os::unix::fs::FileExt as _;
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    let memory = std::fs::File::open(format!("/proc/{pid}/mem")).ok()?;
    let mut read_any = false;
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(modes)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !modes.starts_with('r') || line.ends_with("[vvar]") || line.ends_with("[vsyscall]") {
            continue;
        }
        let (from, to) = range.split_once('-')?;
        let (from, to) = (
            u64::from_str_radix(from, 16).ok()?,
            u64::from_str_radix(to, 16).ok()?,
        );
        let mut bytes = vec![0u8; usize::try_from(to - from).ok()?];
        let mut read = 0;
        while read < bytes.len() {
            match memory.read_at(&mut bytes[read..], from + read as u64) {
                Ok(0) | Err(_) => break,
                Ok(n) => read += n,
            }
        }
        read_any |= read > 0;
        if bytes[..read]
            .windows(needle.len())
            .any(|window| window == needle)
        {
            return Some(true);
        }
    }
    read_any.then_some(false)
}

#[test]
fn the_init_holds_nothing_of_the_process_it_was() {
    // Bytes that are in this process's memory and not in its file.
    let needle = format!("held-by-the-first-process-{}", std::process::id()).into_bytes();
    let (_dir, _path, file) = report();

    // A copy of this process that execs nothing holds them, which shows the
    // search finds them.
    // SAFETY: the child only waits to be killed.
    let copy = unsafe { libc::fork() };
    assert!(copy >= 0, "fork");
    if copy == 0 {
        // SAFETY: as above.
        unsafe {
            libc::pause();
            libc::_exit(0);
        }
    }
    let in_a_copy = memory_holds(copy, &needle);
    // SAFETY: `copy` is this test's own child.
    unsafe {
        libc::kill(copy, libc::SIGKILL);
        libc::waitpid(copy, std::ptr::null_mut(), 0);
    }

    // A descriptor the process left open for an exec is closed all the same.
    let init = start(&[sleep(), "30"], Some(&file), || {
        // SAFETY: open with a NUL-terminated path.
        let left_open = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
        assert!(left_open >= 0);
    });
    wait_for_the_init(init);
    let environment = std::fs::read(format!("/proc/{init}/environ"));
    let program = exe(init);
    let mut descriptors: Vec<String> = std::fs::read_dir(format!("/proc/{init}/fd"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    descriptors.sort();
    let in_the_init = memory_holds(init, &needle);
    // SAFETY: `init` is this test's own child.
    unsafe { libc::kill(init, libc::SIGTERM) };
    assert_eq!(exit_of(init), 143);

    assert!(program.starts_with("/memfd:box-init"), "{program}");
    assert_eq!(environment.unwrap(), b"", "the init has no environment");
    assert_eq!(
        descriptors,
        [file.as_raw_fd().to_string()],
        "the init holds its report alone"
    );
    match in_a_copy {
        Some(held) => {
            assert!(
                held,
                "the search did not find the bytes in a copy of this process"
            );
            assert_eq!(
                in_the_init,
                Some(false),
                "the init holds memory of this process"
            );
        }
        None => eprintln!("SKIP: this machine lets no process read another's memory"),
    }
}
