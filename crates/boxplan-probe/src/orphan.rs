//! A box does not outlive its daemon, in running code.
//!
//! Starts a launch of the prototype whose program runs for 30 s, kills the
//! daemon with SIGKILL once the program is running, and requires that the
//! supervisor and the program are gone within 2 s.

use crate::sys;
use crate::{exec_sys, experiments_sys, groups_sys};
use std::os::fd::RawFd;
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::Duration;

/// The line the prototype logs when the launch has reached the exec.
const REACHED_THE_EXEC: &str = "closed";
/// What the prototype logs before the supervisor's pid.
const BOX_PID: &str = "# box pid ";

/// The first process whose parent is `parent`, by pid.
fn first_child_of(parent: libc::pid_t) -> Option<libc::pid_t> {
    let wanted = parent.to_string();
    let mut pids: Vec<libc::pid_t> = sys::numeric_names("/proc")
        .iter()
        .filter_map(|name| name.parse().ok())
        .collect();
    pids.sort_unstable();
    pids.into_iter().find(|pid| {
        std::fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|status| {
            status
                .lines()
                .filter_map(|line| line.strip_prefix("PPid:"))
                .any(|found| found.trim() == wanted)
        })
    })
}

/// Whether the process a descriptor holds has ended.
fn ended(pidfd: RawFd) -> bool {
    sys::readable(pidfd, Duration::ZERO)
}

fn alive_or_gone(pidfd: RawFd) -> &'static str {
    if ended(pidfd) { "gone" } else { "alive" }
}

fn end(daemon: &mut Child) {
    let _ = daemon.kill();
    let _ = daemon.wait();
}

/// The test, with the launch's output kept in `log`: what to print, and
/// whether the box ended with its daemon.
fn outlived(prototype: &str, tie: &str, log: &Path) -> (String, bool) {
    let started = std::fs::File::create(log).and_then(|out| {
        let err = out.try_clone()?;
        Command::new(prototype)
            .args([tie, "long"])
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()
    });
    let mut daemon = match started {
        Ok(daemon) => daemon,
        Err(why) => {
            return (
                format!("FAIL: the launch never reached the exec: {why};"),
                false,
            );
        }
    };
    let logged = || std::fs::read_to_string(log).unwrap_or_default();
    let reached = |text: &str| text.lines().any(|line| line == REACHED_THE_EXEC);
    for _ in 0..100 {
        if reached(&logged()) {
            break;
        }
        sys::sleep(Duration::from_millis(50));
    }
    let text = logged();
    if !reached(&text) {
        end(&mut daemon);
        return (
            format!(
                "FAIL: the launch never reached the exec: {}",
                text.replace('\n', ";")
            ),
            false,
        );
    }
    let named = text
        .lines()
        .find_map(|line| line.strip_prefix(BOX_PID))
        .unwrap_or("")
        .trim();
    let supervisor: Option<libc::pid_t> = named.parse().ok();
    let program = supervisor.and_then(first_child_of);
    // A descriptor of each, so that a number given to another process later
    // is neither watched nor signalled.
    let held = supervisor.zip(program).and_then(|(supervisor, program)| {
        let first = exec_sys::pidfd_open(supervisor).ok()?;
        let Ok(second) = exec_sys::pidfd_open(program) else {
            sys::close(first);
            return None;
        };
        Some((supervisor, first, program, second))
    });
    let Some((supervisor, supervisor_fd, program, program_fd)) = held else {
        end(&mut daemon);
        return (
            format!(
                "FAIL: no running box to test (box={named} program={})",
                program.map_or_else(String::new, |pid| pid.to_string())
            ),
            false,
        );
    };
    let daemon_pid = daemon.id();
    end(&mut daemon);
    for _ in 0..40 {
        if ended(supervisor_fd) && ended(program_fd) {
            break;
        }
        sys::sleep(Duration::from_millis(50));
    }
    let found = if ended(supervisor_fd) && ended(program_fd) {
        (
            format!(
                "ok ({tie}): daemon {daemon_pid} killed; supervisor {supervisor} and program {program} were gone within 2 s"
            ),
            true,
        )
    } else {
        let said = format!(
            "FAIL ({tie}): the box outlived its daemon: supervisor {supervisor} {}, program {program} {}",
            alive_or_gone(supervisor_fd),
            alive_or_gone(program_fd)
        );
        let _ = experiments_sys::signal_through(program_fd, libc::SIGKILL);
        let _ = experiments_sys::signal_through(supervisor_fd, libc::SIGKILL);
        (said, false)
    };
    sys::close(supervisor_fd);
    sys::close(program_fd);
    found
}

/// `orphan <launch_proto> [tie]`. `None` if the prototype is not named.
pub fn run(arguments: &[String]) -> Option<ExitCode> {
    use std::io::Write as _;
    let (prototype, tie) = match arguments {
        [prototype] => (prototype.as_str(), "outside"),
        [prototype, tie] => (prototype.as_str(), tie.as_str()),
        _ => return None,
    };
    let Ok(directory) = groups_sys::temporary_directory_named("orphan") else {
        let _ = writeln!(std::io::stdout(), "FAIL: no place for the launch's log");
        return Some(ExitCode::FAILURE);
    };
    let (said, ok) = outlived(prototype, tie, &directory.join("log"));
    let _ = std::fs::remove_dir_all(&directory);
    let _ = writeln!(std::io::stdout(), "{said}");
    Some(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
