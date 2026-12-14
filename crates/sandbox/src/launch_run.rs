//! A launcher box's start and the account of its end, for whoever runs one:
//! the launch driven to its program with its network attached
//! ([`start_box`]), and its end in the terms hakoniwa gives
//! ([`launch_end`]).

use std::io;
use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;
use std::time::Duration;

use boxplan::status::{End, Launch, Stage};

use crate::{NetGuard, PlannedBox, PlannedLaunch, Spawned};

/// The code hakoniwa gives a container that failed or was signalled, with
/// no inner exit code. A launcher box's account uses the same one, so a
/// reader reads both launchers alike.
pub const LAUNCH_FAILURE_CODE: i32 = 125;

/// How a launcher box ended, as hakoniwa accounts for a container's end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchEnd {
    /// The program's own status when it exited, 128 plus the signal that
    /// ended it, or [`LAUNCH_FAILURE_CODE`].
    pub code: i32,
    /// The program's status when it exited on its own; `None` when a signal
    /// ended it or the box failed.
    pub exit_code: Option<i32>,
    /// The account in words, as hakoniwa words its own.
    pub reason: String,
}

/// The account of a launcher box's end, in hakoniwa's terms, so everything
/// that reads one today reads this the same.
///
/// `status` is the supervisor's. `reading` is what the launch's status pipe
/// said. `first` is the supervisor's own record of how the box's first
/// process ended ([`boxlaunch::Launching::first_exit`]), which tells a
/// program that exits 137 from one SIGKILL ended, and one that exits 113
/// from a supervisor whose lifeline closed. The mapping:
///
/// * the program ran and exited: its code, with that code as the inner one,
///   whatever the code;
/// * the program ran and a signal ended it: 128 plus the signal with no
///   inner code, as hakoniwa reports `received signal`;
/// * no record, and the supervisor was signalled (its holder's kill): 125
///   with no inner code and hakoniwa's `container received signal SIGKILL`;
/// * no record, and the supervisor exited on its own account (lifeline
///   closed, nobody asked, the watch failed, or anything else): 125 with no
///   inner code;
/// * the program's exec failed: 127 with 127 as the inner code, as the
///   hakoniwa path's pre-exec closure exits;
/// * any other stage failed, or the launch broke off before its program:
///   125 with no inner code, and this reason.
#[must_use]
pub fn launch_end(
    status: ExitStatus,
    reading: Launch,
    first: Option<boxlaunch::FirstExit>,
    program: &str,
) -> LaunchEnd {
    let failure = |reason: String| LaunchEnd {
        code: LAUNCH_FAILURE_CODE,
        exit_code: None,
        reason,
    };
    match boxplan::status::end(reading, first.map(Into::into)) {
        End::Exited(code) => {
            return LaunchEnd {
                code,
                exit_code: Some(code),
                reason: format!("process({program}) exited with code {code}"),
            };
        }
        End::Signalled(signal) => {
            return LaunchEnd {
                code: 128 + signal,
                exit_code: None,
                reason: format!("process({program}) received signal {}", signal_name(signal)),
            };
        }
        End::ExecFailed(_) | End::Unrecorded | End::Unstarted => {}
    }
    if let Some(signal) = status.signal() {
        return failure(format!("container received signal {}", signal_name(signal)));
    }
    let code = status.code().unwrap_or(LAUNCH_FAILURE_CODE);
    match reading {
        Launch::Started => match code {
            boxlaunch::protocol::EXIT_LIFELINE_CLOSED => {
                failure("box launcher: the supervisor's lifeline closed".to_owned())
            }
            boxlaunch::protocol::EXIT_NOBODY_ASKS => failure(
                "box launcher: the supervisor could not name the box's first process".to_owned(),
            ),
            boxlaunch::protocol::EXIT_WATCH_FAILED => {
                failure("box launcher: the supervisor could not watch the box".to_owned())
            }
            _ => failure(format!(
                "box launcher: the supervisor exited with code {code} and left no record of the \
                 box's first process"
            )),
        },
        Launch::Failed {
            stage: Stage::Exec,
            errno,
        } => LaunchEnd {
            code: 127,
            exit_code: Some(127),
            reason: format!(
                "box launcher: exec {program} failed: {}",
                io::Error::from_raw_os_error(errno)
            ),
        },
        Launch::Failed { stage, errno } => failure(format!(
            "box launcher: the launch failed at its {} stage: {}",
            boxlaunch::telemetry::stage_word(stage),
            io::Error::from_raw_os_error(errno)
        )),
        Launch::Broken { expecting } => failure(format!(
            "box launcher: the launch broke off {} (supervisor exit {code})",
            expecting.map_or_else(
                || "after its last stage".to_owned(),
                |stage| format!("at its {} stage", boxlaunch::telemetry::stage_word(stage))
            )
        )),
        Launch::Expecting(stage) => failure(format!(
            "box launcher: the launch ended at its {} stage (supervisor exit {code})",
            boxlaunch::telemetry::stage_word(stage)
        )),
        Launch::Ready => failure(format!(
            "box launcher: the launch ended before its exec (supervisor exit {code})"
        )),
    }
}

/// A signal's name, `SIGKILL`, or its number where it has none.
fn signal_name(signal: i32) -> String {
    nix::sys::signal::Signal::try_from(signal)
        .map_or_else(|_| format!("signal {signal}"), |s| format!("{s:?}"))
}

/// A box the launcher started: its launch, driven to its program or to the
/// end it met first, and what it holds.
pub struct Started<R> {
    /// The plan's sources and staging directory, held for the box's life.
    pub planned_box: PlannedBox,
    pub launching: boxlaunch::Launching,
    /// What the status pipe said once the launch was driven.
    pub reading: Launch,
    pub telemetry: boxlaunch::telemetry::Telemetry,
    /// The provider's wiring, when it attached.
    pub net_guard: Option<Box<dyn NetGuard>>,
    /// What the caller's `at_gate` returned, for a box that was held at its
    /// gate.
    pub at_gate: Option<R>,
}

/// Whether a launch leaves a held box's program at its gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// The gate opens once the box is recorded, and the launch is driven to
    /// its program.
    Started,
    /// The box is returned whole and recorded, held at its gate: whoever
    /// holds it says when its program starts
    /// ([`boxlaunch::Launching::release`]).
    Held,
}

/// `tokio::task::spawn_blocking`, with the caller's current span entered
/// around `f` on the pool thread.
fn spawn_blocking<F, T>(f: F) -> tokio::task::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || span.in_scope(f))
}

/// Spawns `planned_box` and drives it to its program, attaching its network
/// through `planned` as the hakoniwa path attaches it.
///
/// The launch runs where blocking is allowed: `drive` blocks until the
/// program runs or the launch fails. The launch needs no thread of its own:
/// no parent-death signal ties the box to the thread that made it.
///
/// An own-address box (a plan with a tap) hands its holder its tap before
/// its gate. The first phase stops there; the holder attaches the tap to the
/// switch, which is async; the second phase says the tap is attached, which
/// opens the gate, and drives the launch to its program. So the program
/// never runs before its address is on the switch. Every other box goes from
/// the first phase to the second at once, and its provider is attached after
/// the program runs, as the hakoniwa path attaches it; a box that ended by
/// then has nothing left to wire.
///
/// `at_gate`: called once for a box held at its gate
/// ([`PlannedBox::with_held_gate`]), when the box exists and its program
/// has not started. Its error is this function's, and drops the launch,
/// which ends the box before its program runs.
///
/// `program`: with [`Program::Held`], a box held at its gate stays there
/// after `at_gate`, and its provider is attached while it waits, so its
/// program starts on a box already wired. The reading returned is then the
/// gate's, and [`boxlaunch::Launching::held_at_its_gate`] is true.
///
/// An own-address box whose tap the provider moves in
/// ([`PlannedBox::tap_is_moved_in`]) is held at its gate whatever
/// `program` says, its provider is attached while it waits, and with
/// [`Program::Started`] it is released after that. So its program never
/// runs before its interface is in its namespace, as on the hakoniwa path.
///
/// # Errors
///
/// The spawn or a step of the launch failed, the provider's attach failed
/// while the box still ran, or `at_gate` refused.
pub async fn start_box<R, G>(
    planned_box: PlannedBox,
    planned: PlannedLaunch,
    at_gate: G,
    program: Program,
) -> io::Result<Started<R>>
where
    G: FnOnce(&boxlaunch::Launching) -> io::Result<R> + Send + 'static,
    R: Send + 'static,
{
    let own_address = planned.plan().tap().is_some();
    let moved_in = planned_box.tap_is_moved_in();
    let exec_failed = |e: io::Error| io::Error::other(format!("exec failed: box launcher: {e}"));
    let (planned_box, launching, telemetry, tap) = spawn_blocking(move || -> io::Result<_> {
        let span = tracing::info_span!(
            "box.launch",
            box.launcher = "boxlaunch",
            otel.status_code = tracing::field::Empty,
        );
        let mut telemetry = boxlaunch::telemetry::Telemetry::begin(&span);
        let mut planned_box = planned_box;
        let mut launching = planned_box.spawn().map_err(exec_failed)?;
        let mut tap = None;
        if own_address {
            while launching.step(&mut telemetry).map_err(exec_failed)? {
                if launching.tap_ready() {
                    tap = launching.take_tap();
                    break;
                }
            }
        }
        Ok((planned_box, launching, telemetry, tap))
    })
    .await
    .map_err(io::Error::other)??;

    // The box's network namespace is its first process's. An own-address
    // box's tap goes to the provider here, which relays it onto the switch;
    // a launch that failed before its tap hands none, and its lease is given
    // back as the plan drops.
    let netns_pid = |launching: &boxlaunch::Launching| {
        launching
            .first_pid()
            .unwrap_or_else(|| launching.pid())
            .cast_unsigned()
    };
    let mut planned = Some(planned);
    let handed_a_tap = tap.is_some();
    let mut net_guard = None;
    if let Some(tap) = tap {
        let spawned = Spawned::new(netns_pid(&launching)).with_tap_fd(tap);
        let plan_owner = planned.take().expect("taken once, here");
        net_guard = Some(plan_owner.attach(spawned).await.map_err(io::Error::other)?);
    }

    let (mut launching, mut reading, mut telemetry, at_gate) =
        spawn_blocking(move || -> io::Result<_> {
            let mut launching = launching;
            let mut telemetry = telemetry;
            if handed_a_tap {
                launching.attached(&mut telemetry);
            }
            let mut reading = launching.drive(&mut telemetry).map_err(exec_failed)?;
            let mut held = None;
            if launching.held_at_its_gate() {
                // The box exists and its program has not started. An error
                // here drops the launch, which ends the box.
                held = Some(at_gate(&launching)?);
                // A box whose tap is moved in waits for it below.
                if program == Program::Started && !moved_in {
                    launching.release(&mut telemetry);
                    reading = launching.drive(&mut telemetry).map_err(exec_failed)?;
                }
            }
            if reading == Launch::Started
                && let Some(pid) = launching.first_pid()
            {
                telemetry.confirm(pid);
            }
            Ok((launching, reading, telemetry, held))
        })
        .await
        .map_err(io::Error::other)??;

    // Every other box's provider is attached here, after the program runs:
    // a none or host-address box's wires nothing. An own-address box that
    // handed no tap is not attached at all.
    if !own_address && let Some(plan_owner) = planned.take() {
        match plan_owner.attach(Spawned::new(netns_pid(&launching))).await {
            Ok(guard) => net_guard = Some(guard),
            // A short program can end before its attach does, and its
            // namespace with it: nothing is left to wire, and its own exit
            // is the result (`PlannedLaunch::attach_child` on the hakoniwa
            // path). The plan's release runs as it drops.
            Err(e) if launching.exited_within(Duration::ZERO).unwrap_or(false) => {
                tracing::debug!(error = %e, "the box ended before its network attach did");
            }
            Err(e) => return Err(io::Error::other(e)),
        }
    }

    // A box whose tap was moved in has it now, and its program starts.
    if moved_in && program == Program::Started && launching.held_at_its_gate() {
        (launching, reading, telemetry) = spawn_blocking(move || -> io::Result<_> {
            launching.release(&mut telemetry);
            let reading = launching.drive(&mut telemetry).map_err(exec_failed)?;
            if reading == Launch::Started
                && let Some(pid) = launching.first_pid()
            {
                telemetry.confirm(pid);
            }
            Ok((launching, reading, telemetry))
        })
        .await
        .map_err(io::Error::other)??;
    }
    Ok(Started {
        planned_box,
        launching,
        reading,
        telemetry,
        net_guard,
        at_gate,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exited(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    fn signalled(signal: i32) -> ExitStatus {
        ExitStatus::from_raw(signal)
    }

    use boxlaunch::FirstExit;

    #[test]
    fn a_programs_own_exit_is_its_code_whatever_the_code() {
        // 113, 116 and 117 are the supervisor's own codes too, and 137 is
        // 128 + SIGKILL: the record tells them apart.
        for code in [0, 1, 3, 113, 116, 117, 124, 128, 137, 255] {
            let reason = launch_end(
                exited(code),
                Launch::Started,
                Some(FirstExit::Code(code)),
                "/usr/bin/min",
            );
            assert_eq!(
                (reason.code, reason.exit_code),
                (code, Some(code)),
                "{code}"
            );
        }
    }

    #[test]
    fn a_program_a_signal_ended_is_128_plus_the_signal_with_no_inner_code() {
        let reason = launch_end(
            exited(137),
            Launch::Started,
            Some(FirstExit::Signal(libc::SIGKILL)),
            "/usr/bin/bash",
        );
        assert_eq!((reason.code, reason.exit_code), (137, None));
        assert_eq!(
            reason.reason,
            "process(/usr/bin/bash) received signal SIGKILL"
        );
        assert!(reason.exit_code.is_none());
        let term = launch_end(
            exited(143),
            Launch::Started,
            Some(FirstExit::Signal(libc::SIGTERM)),
            "p",
        );
        assert_eq!((term.code, term.exit_code), (143, None));
    }

    #[test]
    fn the_holders_kill_is_hakoniwas_container_sigkill() {
        let reason = launch_end(signalled(libc::SIGKILL), Launch::Started, None, "p");
        assert_eq!(reason.code, LAUNCH_FAILURE_CODE);
        assert_eq!(reason.exit_code, None);
        assert_eq!(reason.reason, "container received signal SIGKILL");
    }

    #[test]
    fn a_stage_that_failed_is_a_sandbox_failure() {
        let reason = launch_end(
            exited(boxlaunch::protocol::EXIT_STAGE_FAILED),
            Launch::Failed {
                stage: Stage::Mounted,
                errno: libc::ENOENT,
            },
            Some(FirstExit::Code(boxlaunch::protocol::EXIT_STAGE_FAILED)),
            "p",
        );
        assert_eq!((reason.code, reason.exit_code), (125, None));
        assert!(reason.reason.contains("mounted stage"), "{}", reason.reason);
        assert_ne!(reason.reason, "container received signal SIGKILL");
        for broken in [
            Launch::Broken {
                expecting: Some(Stage::Mapped),
            },
            Launch::Broken { expecting: None },
            Launch::Expecting(Stage::Cloned),
            Launch::Ready,
        ] {
            let reason = launch_end(exited(1), broken, None, "p");
            assert_eq!((reason.code, reason.exit_code), (125, None), "{broken:?}");
        }
    }

    #[test]
    fn a_failed_exec_is_127_as_on_the_hakoniwa_path() {
        let reason = launch_end(
            exited(127),
            Launch::Failed {
                stage: Stage::Exec,
                errno: libc::ENOENT,
            },
            Some(FirstExit::Code(127)),
            "/usr/bin/nope",
        );
        assert_eq!((reason.code, reason.exit_code), (127, Some(127)));
        assert!(reason.reason.contains("/usr/bin/nope"), "{}", reason.reason);
    }

    #[test]
    fn with_no_record_the_supervisors_own_end_is_a_sandbox_failure() {
        for code in [
            boxlaunch::protocol::EXIT_LIFELINE_CLOSED,
            boxlaunch::protocol::EXIT_NOBODY_ASKS,
            boxlaunch::protocol::EXIT_WATCH_FAILED,
            0,
            137,
        ] {
            let reason = launch_end(exited(code), Launch::Started, None, "p");
            assert_eq!((reason.code, reason.exit_code), (125, None), "{code}");
        }
    }
}
