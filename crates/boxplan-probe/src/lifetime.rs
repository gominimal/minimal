//! The status pipe, and what ends with what: A10, A11, A12, A18, A19, A20,
//! A53.

use crate::shared::{Setting, children_get_a_new_pid_namespace, skip};
use crate::sys::{self, Status, Verdict, truth};
use std::time::Duration;

/// A10: a close-on-exec pipe closes on exec and on death alike.
pub fn a10_a_close_on_exec_pipe_closes_on_exec_and_on_death_alike() -> Verdict {
    let mut outcomes = [false; 2];
    for (slot, how) in outcomes.iter_mut().zip(["exec", "death"]) {
        let (read_end, write_end) = sys::pipe()?;
        let child = sys::fork()?;
        if child == 0 {
            sys::close(read_end);
            if how == "exec" {
                sys::exec("/bin/sleep", &["sleep", "2"]);
            }
            sys::exit_now(0);
        }
        sys::close(write_end);
        *slot = sys::closed_within(read_end, Duration::from_millis(1500));
        sys::close(read_end);
        sys::kill(child, libc::SIGKILL);
        sys::wait(child);
    }
    let (read_end, write_end) = sys::pipe()?;
    sys::close(read_end);
    sys::ignore(libc::SIGPIPE);
    let no_reader = sys::code(sys::write_answer(write_end, b"x"));
    let ok = outcomes == [true, true] && no_reader == libc::EPIPE;
    Ok((
        Status::of(ok),
        format!(
            "end-of-file on exec={} on death={}; write with no reader: errno {no_reader}",
            truth(outcomes[0]),
            truth(outcomes[1])
        ),
    ))
}

/// A11: killing a pid namespace's first process kills the namespace.
pub fn a11_killing_a_pid_namespace_init_kills_the_namespace() -> Verdict {
    let (read_end, write_end) = sys::pipe()?;
    if !children_get_a_new_pid_namespace() {
        return skip(
            "no new pid namespace: needs CAP_SYS_ADMIN, or a user namespace this process can make",
        );
    }
    // Pid 1 of the new namespace.
    let init = sys::fork()?;
    if init == 0 {
        sys::close(read_end);
        if matches!(sys::fork(), Ok(0)) {
            // Holds the write end; nobody signals it directly.
            sys::sleep(Duration::from_secs(30));
            sys::exit_now(0);
        }
        sys::sleep(Duration::from_secs(30));
        sys::exit_now(0);
    }
    sys::close(write_end);
    sys::sleep(Duration::from_millis(300));
    sys::kill(init, libc::SIGKILL);
    sys::wait(init);
    let died = sys::closed_within(read_end, Duration::from_secs(5));
    Ok((
        Status::of(died),
        format!(
            "a grandchild of the killed init {}",
            if died { "died with it" } else { "survived" }
        ),
    ))
}

/// A18: a parent-death signal reaches a pid namespace's first process from
/// outside the namespace.
pub fn a18_a_parent_death_signal_reaches_a_pid_namespaces_first_process_from_outside() -> Verdict {
    // Closes when the first process is gone.
    let (life_read, life_write) = sys::pipe()?;
    let parent = sys::fork()?;
    if parent == 0 {
        // Stays outside the new pid namespace, then dies.
        sys::close(life_read);
        if !children_get_a_new_pid_namespace() {
            sys::exit_now(2);
        }
        let Ok((armed_read, armed_write)) = sys::pipe() else {
            sys::exit_now(3);
        };
        if matches!(sys::fork(), Ok(0)) {
            sys::close(armed_read);
            let _ = sys::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0);
            let first = sys::pid() == 1 && sys::parent() == 0;
            sys::write(armed_write, if first { b"1" } else { b"0" });
            sys::sleep(Duration::from_secs(20));
            sys::exit_now(0);
        }
        sys::close(armed_write);
        sys::exit_now(if sys::read(armed_read, 1) == b"1" {
            0
        } else {
            3
        });
    }
    sys::close(life_write);
    let code = sys::exit_code(sys::wait(parent));
    if code == 2 {
        return skip("no new pid namespace here");
    }
    if code != 0 {
        return Ok((
            Status::Broken,
            "the child was not the first process of a new pid namespace".to_owned(),
        ));
    }
    let died = sys::closed_within(life_read, Duration::from_secs(3));
    Ok((
        Status::of(died),
        format!(
            "a namespace's first process, armed with SIGKILL, {} when its parent outside the namespace died",
            if died { "died" } else { "SURVIVED" }
        ),
    ))
}

/// A19: inside a pid namespace a parent's death shows only on a pipe.
pub fn a19_inside_a_pid_namespace_a_parents_death_shows_only_on_a_pipe() -> Verdict {
    let (result_read, result_write) = sys::pipe()?;
    let parent = sys::fork()?;
    if parent == 0 {
        sys::close(result_read);
        if !children_get_a_new_pid_namespace() {
            sys::exit_now(2);
        }
        // After the fork only this process holds the write end.
        let Ok((alive_read, alive_write)) = sys::pipe() else {
            sys::exit_now(3);
        };
        if matches!(sys::fork(), Ok(0)) {
            sys::close(alive_write);
            let before = sys::parent();
            let hung_up = sys::hung_up(alive_read, Duration::from_secs(3));
            let said = format!("{before} {} {}", sys::parent(), i32::from(hung_up));
            sys::write(result_write, said.as_bytes());
            sys::exit_now(0);
        }
        // The child has read its parent's pid and waits on the pipe.
        sys::sleep(Duration::from_millis(300));
        sys::exit_now(0);
    }
    sys::close(result_write);
    if sys::exit_code(sys::wait(parent)) == 2 {
        return skip("no new pid namespace here");
    }
    let answer = if sys::readable(result_read, Duration::from_secs(5)) {
        String::from_utf8_lossy(&sys::read(result_read, 64)).into_owned()
    } else {
        String::new()
    };
    let shown = if answer.is_empty() {
        "no answer"
    } else {
        answer.as_str()
    };
    Ok((
        Status::of(answer == "0 0 1"),
        format!("parent pid while it lived, after it died, and end-of-file on its pipe: {shown}"),
    ))
}

/// A20: a process outside a pid namespace is out of its sight and reach.
pub fn a20_a_process_outside_a_pid_namespace_is_out_of_its_sight_and_reach() -> Verdict {
    let (result_read, result_write) = sys::pipe()?;
    let outside = sys::fork()?;
    if outside == 0 {
        // Where a supervisor would be: the same kernel uid as the process
        // inside.
        sys::close(result_read);
        if !children_get_a_new_pid_namespace() {
            sys::exit_now(2);
        }
        let Ok(inside) = sys::fork() else {
            sys::exit_now(3);
        };
        if inside == 0 {
            // Not a new pid namespace: signal nothing.
            if sys::pid() != 1 || sys::parent() != 0 {
                sys::exit_now(3);
            }
            // Recursively private, so the mount below stays in here.
            if sys::mount("none", "/", None, libc::MS_REC | libc::MS_PRIVATE).is_err() {
                sys::exit_now(4);
            }
            let seen = match sys::mount("proc", "/proc", Some("proc"), 0) {
                Err(sys::Errno(code)) => format!("mount-errno-{code}"),
                Ok(()) => sys::numeric_names("/proc").join(","),
            };
            // Every process this one can signal: in a pid namespace of its
            // own, as its first process, that is nothing but itself.
            let reached = sys::code(sys::kill_answer(-1, libc::SIGKILL));
            sys::write(result_write, format!("{seen} {reached}").as_bytes());
            sys::exit_now(0);
        }
        let code = sys::exit_code(sys::wait(inside));
        sys::write(result_write, format!(" {code} outside-alive").as_bytes());
        sys::exit_now(0);
    }
    sys::close(result_write);
    if sys::exit_code(sys::wait(outside)) == 2 {
        return skip("no new pid namespace here");
    }
    let mut answer = Vec::new();
    while sys::readable(result_read, Duration::from_secs(3)) {
        let chunk = sys::read(result_read, 256);
        if chunk.is_empty() {
            break;
        }
        answer.extend_from_slice(&chunk);
    }
    let answer = String::from_utf8_lossy(&answer).into_owned();
    if answer.contains("mount-errno") {
        return Ok((
            Status::Unsupported,
            format!("a new procfs cannot be mounted here: {answer}"),
        ));
    }
    let ok = answer == format!("1 {} 0 outside-alive", libc::ESRCH);
    let shown = if answer.is_empty() {
        "no answer"
    } else {
        answer.as_str()
    };
    Ok((
        Status::of(ok),
        format!(
            "pids listed inside, errno of kill(-1) inside, and the process outside afterwards: {shown}"
        ),
    ))
}

/// A12: `cgroup.kill` takes every process of the group, whatever its
/// credentials.
pub fn a12_cgroup_kill_takes_every_process_whatever_its_credentials() -> Verdict {
    let root = std::path::Path::new("/sys/fs/cgroup");
    if !root.join("cgroup.controllers").exists() {
        return Ok((
            Status::Unsupported,
            "no unified cgroup hierarchy at /sys/fs/cgroup".to_owned(),
        ));
    }
    // At the top of the hierarchy where this process may make a group
    // there, else under its own cgroup, as a daemon's is delegated to it.
    let name = format!("boxplan-axiom-{}", sys::pid());
    let listed = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let own = listed
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|own| root.join(own.trim().trim_start_matches('/')));
    let made = [Some(root.to_path_buf()), own]
        .into_iter()
        .flatten()
        .map(|parent| parent.join(&name))
        .find(|group| std::fs::create_dir(group).is_ok());
    let Some(group) = made else {
        return skip(
            "needs a cgroup this process may make a group in: neither the top of the hierarchy \
             nor its own cgroup takes one",
        );
    };
    let found = killed_in(&group);
    // The group is empty a moment after its last process is reaped.
    for _ in 0..20 {
        if std::fs::remove_dir(&group).is_ok() {
            break;
        }
        sys::sleep(Duration::from_millis(100));
    }
    found
}

fn killed_in(group: &std::path::Path) -> Verdict {
    if !group.join("cgroup.kill").exists() {
        return Ok((
            Status::Unsupported,
            "no cgroup.kill (before Linux 5.14)".to_owned(),
        ));
    }
    let (read_end, write_end) = sys::pipe()?;
    let (go_read, go_write) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        sys::close(read_end);
        sys::close(go_write);
        // Placed in the group.
        sys::read(go_read, 1);
        // Other credentials than the writer's: another id where this
        // process may change to one, else a user namespace of its own.
        match Setting::read().another_id() {
            Ok(other) => {
                let _ = sys::switch_to(other);
            }
            Err(_) => {
                let _ = sys::unshare(libc::CLONE_NEWUSER);
            }
        }
        sys::ignore(libc::SIGTERM);
        sys::sleep(Duration::from_secs(30));
        sys::exit_now(0);
    }
    sys::close(write_end);
    sys::close(go_read);
    std::fs::write(group.join("cgroup.procs"), child.to_string())
        .map_err(|why| sys::number(&why))?;
    sys::close(go_write);
    sys::sleep(Duration::from_millis(300));
    std::fs::write(group.join("cgroup.kill"), "1").map_err(|why| sys::number(&why))?;
    let died = sys::closed_within(read_end, Duration::from_secs(5));
    sys::wait(child);
    Ok((
        Status::of(died),
        format!(
            "a process of other credentials in the group {}",
            if died { "was killed" } else { "survived" }
        ),
    ))
}
/// What a first process has set for `SIGTERM` in a leg of A53.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Default,
    Ignored,
    Handled,
}

/// The exit codes of a leg of A53: no new pid namespace, a leg that could
/// not be set up, a first process ended by a signal, one whose handler ran,
/// one that exited otherwise, one that ran on and was then killed, and one
/// that ran on past the kill.
const NO_NAMESPACE: i32 = 2;
const NOT_SET_UP: i32 = 3;
const ENDED_BY_A_SIGNAL: i32 = 10;
const HANDLER_RAN: i32 = 11;
const EXITED: i32 = 12;
const RAN_ON: i32 = 13;
const OUTLIVED_THE_KILL: i32 = 14;

/// One leg of A53: what the first process of a new pid namespace, with
/// `action` set for `SIGTERM`, does when a process outside sends it one,
/// as one of the codes above.
fn a_first_process_sent_sigterm_from_outside(action: Action) -> sys::Answer<i32> {
    let outside = sys::fork()?;
    if outside == 0 {
        if !children_get_a_new_pid_namespace() {
            sys::exit_now(NO_NAMESPACE);
        }
        // Closes when the first process is gone.
        let (Ok((life_read, life_write)), Ok((ready_read, ready_write))) =
            (sys::pipe(), sys::pipe())
        else {
            sys::exit_now(NOT_SET_UP);
        };
        let Ok(first) = sys::fork() else {
            sys::exit_now(NOT_SET_UP);
        };
        if first == 0 {
            sys::close(life_read);
            sys::close(ready_read);
            match action {
                Action::Default => sys::default_action(libc::SIGTERM),
                Action::Ignored => sys::ignore(libc::SIGTERM),
                Action::Handled => sys::exit_on(libc::SIGTERM),
            }
            let is_first = sys::pid() == 1 && sys::parent() == 0;
            sys::write(ready_write, if is_first { b"1" } else { b"0" });
            sys::sleep(Duration::from_secs(20));
            sys::exit_now(0);
        }
        sys::close(life_write);
        sys::close(ready_write);
        if sys::read(ready_read, 1) != b"1" {
            sys::kill(first, libc::SIGKILL);
            sys::exit_now(NOT_SET_UP);
        }
        sys::kill(first, libc::SIGTERM);
        if sys::closed_within(life_read, Duration::from_secs(1)) {
            let status = sys::wait(first);
            sys::exit_now(if libc::WIFSIGNALED(status) {
                ENDED_BY_A_SIGNAL
            } else if sys::exit_code(status) == sys::HANDLED {
                HANDLER_RAN
            } else {
                EXITED
            });
        }
        sys::kill(first, libc::SIGKILL);
        let killed = sys::closed_within(life_read, Duration::from_secs(3));
        sys::exit_now(if killed { RAN_ON } else { OUTLIVED_THE_KILL });
    }
    Ok(sys::exit_code(sys::wait(outside)))
}

/// How a process that blocks `SIGTERM` takes one, in a leg of A53.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Blocking {
    /// It lets the signal through a while after it was sent.
    LetsItThrough,
    /// It waits for the signal with sigwaitinfo(2).
    WaitsForIt,
}

/// One leg of A53: what a process that blocks `SIGTERM`, and has left it
/// at the default, does when a process outside sends it one, as one of the
/// codes above. `first` makes it the first process of a new pid namespace.
/// With it comes what the sender read of a waiting process before it sent:
/// whether the process's `SigBlk` still held the signal, and the number of
/// the system call it waited in.
fn a_process_blocking_sigterm(first: bool, how: Blocking) -> sys::Answer<(i32, String)> {
    let (seen_read, seen_write) = sys::pipe()?;
    let outside = sys::fork()?;
    if outside == 0 {
        sys::close(seen_read);
        if first && !children_get_a_new_pid_namespace() {
            sys::exit_now(NO_NAMESPACE);
        }
        // Closes when the process is gone.
        let (Ok((life_read, life_write)), Ok((ready_read, ready_write))) =
            (sys::pipe(), sys::pipe())
        else {
            sys::exit_now(NOT_SET_UP);
        };
        let Ok(child) = sys::fork() else {
            sys::exit_now(NOT_SET_UP);
        };
        if child == 0 {
            sys::close(life_read);
            sys::close(ready_read);
            sys::close(seen_write);
            sys::default_action(libc::SIGTERM);
            sys::block(libc::SIGTERM);
            let placed = !first || (sys::pid() == 1 && sys::parent() == 0);
            sys::write(ready_write, if placed { b"1" } else { b"0" });
            match how {
                Blocking::LetsItThrough => {
                    sys::sleep(Duration::from_millis(600));
                    sys::unblock(libc::SIGTERM);
                    sys::sleep(Duration::from_secs(20));
                    sys::exit_now(0);
                }
                Blocking::WaitsForIt => {
                    sys::exit_now(if sys::wait_for(libc::SIGTERM) {
                        sys::HANDLED
                    } else {
                        0
                    });
                }
            }
        }
        sys::close(life_write);
        sys::close(ready_write);
        if sys::read(ready_read, 1) != b"1" {
            sys::kill(child, libc::SIGKILL);
            sys::exit_now(NOT_SET_UP);
        }
        if how == Blocking::WaitsForIt {
            // Time to reach the wait.
            sys::sleep(Duration::from_millis(300));
            let status =
                std::fs::read_to_string(format!("/proc/{child}/status")).unwrap_or_default();
            let blocked = status
                .lines()
                .find_map(|line| line.strip_prefix("SigBlk:"))
                .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                .map_or("unread", |mask| {
                    if mask & (1 << (libc::SIGTERM - 1)) == 0 {
                        "no"
                    } else {
                        "yes"
                    }
                });
            let syscall = std::fs::read_to_string(format!("/proc/{child}/syscall"))
                .ok()
                .and_then(|text| text.split_ascii_whitespace().next().map(str::to_owned))
                .unwrap_or_else(|| "unread".to_owned());
            sys::write(
                seen_write,
                format!("SigBlk holds it={blocked}, system call {syscall}").as_bytes(),
            );
        }
        sys::close(seen_write);
        sys::kill(child, libc::SIGTERM);
        if sys::closed_within(life_read, Duration::from_secs(2)) {
            let status = sys::wait(child);
            sys::exit_now(if libc::WIFSIGNALED(status) {
                ENDED_BY_A_SIGNAL
            } else if sys::exit_code(status) == sys::HANDLED {
                HANDLER_RAN
            } else {
                EXITED
            });
        }
        sys::kill(child, libc::SIGKILL);
        let killed = sys::closed_within(life_read, Duration::from_secs(3));
        sys::exit_now(if killed { RAN_ON } else { OUTLIVED_THE_KILL });
    }
    sys::close(seen_write);
    let code = sys::exit_code(sys::wait(outside));
    let seen = String::from_utf8_lossy(&sys::read(seen_read, 200)).into_owned();
    sys::close(seen_read);
    Ok((code, seen))
}

/// What a process at the default action for `SIGINT` does when the
/// interrupt character is written to its controlling terminal, as one of
/// the codes above. `first` makes it the first process of a new pid
/// namespace. Not part of A53: the launcher's documentation names it.
fn a_process_interrupted_at_its_terminal(first: bool) -> sys::Answer<i32> {
    let outside = sys::fork()?;
    if outside == 0 {
        if first && !children_get_a_new_pid_namespace() {
            sys::exit_now(NO_NAMESPACE);
        }
        let (Ok((life_read, life_write)), Ok((ready_read, ready_write)), Ok((master, path))) =
            (sys::pipe(), sys::pipe(), sys::terminal())
        else {
            sys::exit_now(NOT_SET_UP);
        };
        let Ok(child) = sys::fork() else {
            sys::exit_now(NOT_SET_UP);
        };
        if child == 0 {
            sys::close(life_read);
            sys::close(ready_read);
            sys::default_action(libc::SIGINT);
            let taken = sys::open(&path, libc::O_RDWR | libc::O_NOCTTY)
                .and_then(sys::take_terminal)
                .is_ok();
            let placed = !first || (sys::pid() == 1 && sys::parent() == 0);
            sys::write(ready_write, if taken && placed { b"1" } else { b"0" });
            sys::sleep(Duration::from_secs(20));
            sys::exit_now(0);
        }
        sys::close(life_write);
        sys::close(ready_write);
        if sys::read(ready_read, 1) != b"1" {
            sys::kill(child, libc::SIGKILL);
            sys::exit_now(NOT_SET_UP);
        }
        // The terminal's interrupt character, as a new terminal has it.
        sys::write(master, &[3]);
        if sys::closed_within(life_read, Duration::from_secs(1)) {
            let status = sys::wait(child);
            sys::exit_now(if libc::WIFSIGNALED(status) {
                ENDED_BY_A_SIGNAL
            } else {
                EXITED
            });
        }
        sys::kill(child, libc::SIGKILL);
        let killed = sys::closed_within(life_read, Duration::from_secs(3));
        sys::exit_now(if killed { RAN_ON } else { OUTLIVED_THE_KILL });
    }
    Ok(sys::exit_code(sys::wait(outside)))
}

/// The signal that ends a process that calls abort(3) with nothing set for
/// `SIGABRT`, or 0 where none did. `first` makes it the first process of a
/// new pid namespace. Not part of A53: the launcher's documentation names
/// it.
fn the_signal_that_ends_an_abort(first: bool) -> sys::Answer<i32> {
    let (seen_read, seen_write) = sys::pipe()?;
    let outside = sys::fork()?;
    if outside == 0 {
        sys::close(seen_read);
        if first && !children_get_a_new_pid_namespace() {
            sys::exit_now(NO_NAMESPACE);
        }
        let Ok(child) = sys::fork() else {
            sys::exit_now(NOT_SET_UP);
        };
        if child == 0 {
            sys::close(seen_write);
            sys::default_action(libc::SIGABRT);
            sys::abort();
        }
        let status = sys::wait(child);
        let signal = if libc::WIFSIGNALED(status) {
            libc::WTERMSIG(status)
        } else {
            0
        };
        sys::write(seen_write, signal.to_string().as_bytes());
        sys::exit_now(0);
    }
    sys::close(seen_write);
    let code = sys::exit_code(sys::wait(outside));
    let seen = String::from_utf8_lossy(&sys::read(seen_read, 16)).into_owned();
    sys::close(seen_read);
    if code != 0 {
        return Ok(-code);
    }
    Ok(seen.trim().parse().unwrap_or(-1))
}

/// A53: a signal from outside a pid namespace reaches its first process
/// only where the process handles it; `SIGKILL` ends it all the same.
pub fn a53_a_signal_from_outside_reaches_a_first_process_only_through_a_handler() -> Verdict {
    // A process that is not first, with the default action: the signal ends
    // it.
    let another = sys::fork()?;
    if another == 0 {
        sys::default_action(libc::SIGTERM);
        sys::sleep(Duration::from_secs(20));
        sys::exit_now(0);
    }
    sys::sleep(Duration::from_millis(200));
    sys::kill(another, libc::SIGTERM);
    let status = sys::wait(another);
    let another_ended = libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGTERM;

    let default = a_first_process_sent_sigterm_from_outside(Action::Default)?;
    if default == NO_NAMESPACE {
        return skip("no new pid namespace here");
    }
    let ignored = a_first_process_sent_sigterm_from_outside(Action::Ignored)?;
    let handled = a_first_process_sent_sigterm_from_outside(Action::Handled)?;
    let (another_blocking, _) = a_process_blocking_sigterm(false, Blocking::LetsItThrough)?;
    let (blocking, _) = a_process_blocking_sigterm(true, Blocking::LetsItThrough)?;
    let (waiting, seen) = a_process_blocking_sigterm(true, Blocking::WaitsForIt)?;
    // Read for the launcher's documentation; the axiom does not state them.
    let another_interrupted = a_process_interrupted_at_its_terminal(false)?;
    let interrupted = a_process_interrupted_at_its_terminal(true)?;
    let another_abort = the_signal_that_ends_an_abort(false)?;
    let abort = the_signal_that_ends_an_abort(true)?;
    let word = |code: i32| match code {
        ENDED_BY_A_SIGNAL => "was ended by it",
        HANDLER_RAN => "took it",
        EXITED => "exited",
        RAN_ON => "ran on until SIGKILL ended it",
        OUTLIVED_THE_KILL => "OUTLIVED SIGKILL",
        _ => "could not be set up",
    };
    let ok = another_ended
        && default == RAN_ON
        && ignored == RAN_ON
        && handled == HANDLER_RAN
        && another_blocking == ENDED_BY_A_SIGNAL
        && blocking == RAN_ON
        && waiting == HANDLER_RAN;
    Ok((
        Status::of(ok),
        format!(
            "SIGTERM from outside: a process that is not first, at the default, ended by it={}; \
             a first process at the default {}, ignoring it {}, handling it {}; at the default \
             and blocked, then let through: a process that is not first {}, a first process {}; \
             a first process waiting for it in sigwaitinfo {} ({seen}). Not in the axiom: the \
             interrupt character at its terminal: a process that is not first {}, a first \
             process {}; abort(3) ends a process that is not first by signal {another_abort}, a \
             first process by signal {abort}",
            truth(another_ended),
            word(default),
            word(ignored),
            word(handled),
            word(another_blocking),
            word(blocking),
            word(waiting),
            word(another_interrupted),
            word(interrupted)
        ),
    ))
}
