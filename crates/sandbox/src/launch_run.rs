//! A launcher box's start and the account of its end, for whoever runs one:
//! the launch driven to its program with its network attached
//! ([`start_box`]), and its end in the terms hakoniwa gives
//! ([`launch_end`]).

use std::fs;
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;
use std::time::Duration;

use boxplan::status::{End, Launch, Stage};
use boxplan::streams::ShownOn;

use crate::config::Invocation;
use crate::error::ExecutionError;
use crate::{
    BoxStreams, Channel, Error, NetGuard, PlanError, PlannedBox, PlannedLaunch, RunOptions,
    Sandbox, Spawned,
};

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

impl LaunchEnd {
    /// The signal of a terminal's interrupt or quit key, where that signal
    /// ended the program.
    #[must_use]
    pub fn key_signal(&self) -> Option<i32> {
        let signal = self.code - 128;
        (self.exit_code.is_none() && matches!(signal, libc::SIGINT | libc::SIGQUIT))
            .then_some(signal)
    }
}

/// The account of a launcher box's end, in hakoniwa's terms, so everything
/// that reads one today reads this the same.
///
/// `status` is the supervisor's. `reading` is what the launch's status pipe
/// said. `first` is the supervisor's own record of how the box's first
/// process ended ([`boxlaunch::Launching::first_exit`], read with its
/// init's report where it ran under one), which tells a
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
    // A person reads the reason. The stage and the supervisor's exit code
    // are for the log.
    tracing::debug!(
        ?reading,
        supervisor_exit = code,
        "a box ended with no record of its program's end"
    );
    match reading {
        Launch::Started => match code {
            boxlaunch::protocol::EXIT_LIFELINE_CLOSED => {
                failure("the box was ended because what started it went away".to_owned())
            }
            boxlaunch::protocol::EXIT_NOBODY_ASKS | boxlaunch::protocol::EXIT_WATCH_FAILED => {
                failure("the box was ended because it could not be watched".to_owned())
            }
            _ => failure("the box ended with no record of how its program ended".to_owned()),
        },
        Launch::Failed {
            stage: Stage::Exec,
            errno,
        } => LaunchEnd {
            code: 127,
            exit_code: Some(127),
            reason: format!(
                "{program} could not be run: {}",
                io::Error::from_raw_os_error(errno)
            ),
        },
        Launch::Failed { errno, .. } => failure(format!(
            "the box could not be set up: {}",
            io::Error::from_raw_os_error(errno)
        )),
        Launch::Broken { .. } | Launch::Expecting(_) | Launch::Ready => {
            failure("the box ended before its program started".to_owned())
        }
    }
}

/// A signal's name, `SIGKILL`, or its number where it has none.
fn signal_name(signal: i32) -> String {
    nix::sys::signal::Signal::try_from(signal)
        .map_or_else(|_| signal.to_string(), |s| format!("{s:?}"))
}

/// A box the launcher started: its launch, driven to its program or to the
/// end it met first, and what it holds.
///
/// The fields drop in this order: the box is ended and reaped before what it
/// was planned with goes.
pub struct Started<R, K = ()> {
    pub launching: boxlaunch::Launching,
    /// The plan's sources and staging directory, held for the box's life.
    pub planned_box: PlannedBox,
    /// What the status pipe said once the launch was driven.
    pub reading: Launch,
    pub telemetry: boxlaunch::telemetry::Telemetry,
    /// The provider's wiring, when it attached.
    pub net_guard: Option<Box<dyn NetGuard>>,
    /// What the caller's `at_gate` returned, for a box that was held at its
    /// gate.
    pub at_gate: Option<R>,
    /// What the caller gave the launch to keep for the box's life.
    pub kept: K,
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

/// A launch as its workers hold it. The fields drop in this order, so the
/// box is ended and reaped before its plan and its network's release,
/// wherever the value is dropped: a worker whose caller went away drops it
/// whole.
struct Live<K> {
    launching: boxlaunch::Launching,
    telemetry: boxlaunch::telemetry::Telemetry,
    planned_box: PlannedBox,
    /// The network's plan, until the provider is attached.
    planned: Option<PlannedLaunch>,
    kept: K,
}

/// A caller's presence, for a worker that opens a box's gate. Dropped with
/// the caller's future, it marks the caller gone under the lock a worker
/// holds from its reading to the gate's opening.
struct Caller(std::sync::Arc<std::sync::Mutex<bool>>);

impl Caller {
    fn present() -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(true)))
    }

    /// What a worker holds of the caller.
    fn watch(&self) -> std::sync::Arc<std::sync::Mutex<bool>> {
        std::sync::Arc::clone(&self.0)
    }

    /// Whether the caller is still there, held until the guard drops.
    fn read(watched: &std::sync::Mutex<bool>) -> std::sync::MutexGuard<'_, bool> {
        watched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Drop for Caller {
    fn drop(&mut self) {
        *Self::read(&self.0) = false;
    }
}

/// A step of a launch that failed, with its cause.
#[derive(Debug, thiserror::Error)]
#[error("{doing}: {source}")]
struct StepFailed {
    doing: &'static str,
    source: io::Error,
}

impl StepFailed {
    /// `source` as an error of the same kind that says what the launch was
    /// doing.
    fn wrap(doing: &'static str, source: io::Error) -> io::Error {
        io::Error::new(source.kind(), Self { doing, source })
    }
}

fn given_up() -> io::Error {
    io::Error::other("the launch was given up before its program started")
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
/// A caller that drops this future leaves no box behind: a worker holds
/// the launch and its plan together, does not open the gate for a caller
/// that went away, and drops the launch, which ends the box.
///
/// `kept`: what must outlive the box, a guard of the directory or cgroup
/// it runs in. It goes with the launch, so it is dropped only once the box
/// is ended and reaped, also when the caller dropped this future.
///
/// # Errors
///
/// The spawn or a step of the launch failed, the provider's attach failed
/// while the box still ran, or `at_gate` refused.
pub async fn start_box<R, G, K>(
    planned_box: PlannedBox,
    planned: PlannedLaunch,
    at_gate: G,
    kept: K,
    program: Program,
) -> io::Result<Started<R, K>>
where
    G: FnOnce(&boxlaunch::Launching) -> io::Result<R> + Send + 'static,
    R: Send + 'static,
    K: Send + 'static,
{
    let own_address = planned.plan().tap().is_some();
    let moved_in = planned_box.tap_is_moved_in();
    // A box with a CPU weight is held at its gate, where it is moved into
    // its scope.
    let cpu_shares = planned_box.cpu_shares();
    let planned_box = match cpu_shares {
        Some(_) => planned_box.with_held_gate(),
        None => planned_box,
    };
    let spawn_failed = |e: io::Error| StepFailed::wrap("starting the box", e);
    let setup_failed = |e: io::Error| StepFailed::wrap("setting up the box", e);
    // Gone once this future is: a worker reads it before it opens the gate,
    // and opens it under the same lock, so the caller cannot go between.
    let caller = Caller::present();
    let (mut live, tap) = spawn_blocking(move || -> io::Result<_> {
        let span = tracing::info_span!(
            "box.launch",
            box.launcher = "boxlaunch",
            otel.status_code = tracing::field::Empty,
        );
        let mut telemetry = boxlaunch::telemetry::Telemetry::begin(&span);
        // Declared before the launch, so dropped after it.
        let kept = kept;
        let mut planned_box = planned_box;
        let mut launching = planned_box.spawn().map_err(spawn_failed)?;
        let mut tap = None;
        if own_address {
            while launching.step(&mut telemetry).map_err(setup_failed)? {
                if launching.tap_ready() {
                    tap = launching.take_tap();
                    break;
                }
            }
        }
        let live = Live {
            launching,
            telemetry,
            planned_box,
            planned: Some(planned),
            kept,
        };
        Ok((live, tap))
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
    let handed_a_tap = tap.is_some();
    let mut net_guard = None;
    if let Some(tap) = tap {
        let spawned = Spawned::new(netns_pid(&live.launching)).with_tap_fd(tap);
        let plan_owner = live.planned.take().expect("taken once, here");
        net_guard = Some(plan_owner.attach(spawned).await.map_err(io::Error::other)?);
    }

    let waited_for = caller.watch();
    let driven = spawn_blocking(move || -> io::Result<_> {
        let mut live = live;
        if handed_a_tap {
            live.launching.attached(&mut live.telemetry);
        }
        let mut reading = live
            .launching
            .drive(&mut live.telemetry)
            .map_err(setup_failed)?;
        let mut held = None;
        if live.launching.held_at_its_gate() {
            if let Some(shares) = cpu_shares {
                weigh(&mut live.launching, shares);
            }
            // The box exists and its program has not started. An error
            // here drops the launch, which ends the box.
            held = Some(at_gate(&live.launching)?);
            // A box whose tap is moved in waits for it below.
            if program == Program::Started && !moved_in {
                let present = Caller::read(&waited_for);
                if !*present {
                    return Err(given_up());
                }
                live.launching.release(&mut live.telemetry);
                drop(present);
                reading = live
                    .launching
                    .drive(&mut live.telemetry)
                    .map_err(setup_failed)?;
            }
        }
        if reading == Launch::Started
            && let Some(pid) = live.launching.first_pid()
        {
            live.telemetry.confirm(pid);
        }
        Ok((live, reading, held))
    })
    .await
    .map_err(io::Error::other)
    .and_then(|driven| driven);
    let (mut live, mut reading, at_gate) = match driven {
        Ok(driven) => driven,
        Err(e) => {
            // The launch went with the thread, which ended the box.
            if let Some(guard) = net_guard {
                guard.teardown().await;
            }
            return Err(e);
        }
    };

    // Every other box's provider is attached here, after the program runs:
    // a none or host-address box's wires nothing. An own-address box that
    // handed no tap is not attached at all.
    // A launch that failed has no namespace to wire, and its failure is the
    // result.
    let launched = !matches!(reading, Launch::Failed { .. } | Launch::Broken { .. });
    if !own_address
        && launched
        && let Some(plan_owner) = live.planned.take()
    {
        match plan_owner
            .attach(Spawned::new(netns_pid(&live.launching)))
            .await
        {
            Ok(guard) => net_guard = Some(guard),
            // A short program can end before its attach does, and its
            // namespace with it: nothing is left to wire, and its own exit
            // is the result (`PlannedLaunch::attach_child` on the hakoniwa
            // path). The plan's release runs as it drops.
            Err(e)
                if live
                    .launching
                    .exited_within(Duration::ZERO)
                    .unwrap_or(false) =>
            {
                tracing::debug!(error = %e, "the box ended before its network attach did");
            }
            Err(e) => return Err(io::Error::other(e)),
        }
    }

    // A box whose tap was moved in has it now, and its program starts.
    if moved_in && program == Program::Started && live.launching.held_at_its_gate() {
        let waited_for = caller.watch();
        let released = spawn_blocking(move || -> io::Result<_> {
            let mut live = live;
            let present = Caller::read(&waited_for);
            if !*present {
                return Err(given_up());
            }
            live.launching.release(&mut live.telemetry);
            drop(present);
            let reading = live
                .launching
                .drive(&mut live.telemetry)
                .map_err(setup_failed)?;
            if reading == Launch::Started
                && let Some(pid) = live.launching.first_pid()
            {
                live.telemetry.confirm(pid);
            }
            Ok((live, reading))
        })
        .await
        .map_err(io::Error::other)
        .and_then(|released| released);
        (live, reading) = match released {
            Ok(released) => released,
            Err(e) => {
                if let Some(guard) = net_guard {
                    guard.teardown().await;
                }
                return Err(e);
            }
        };
    }
    let Live {
        launching,
        telemetry,
        planned_box,
        planned: _,
        kept,
    } = live;
    Ok(Started {
        launching,
        planned_box,
        reading,
        telemetry,
        net_guard,
        at_gate,
        kept,
    })
}

/// A descriptor for the process `pid` names now. The caller has not reaped
/// that process yet, so the number is still its own.
pub(crate) fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open with a pid and no flags; it touches no memory.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    let fd = libc::c_int::try_from(fd)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(io::Error::last_os_error)?;
    // SAFETY: the call returned this descriptor just now, and nothing else
    // owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Waits for a box's supervisor to exit, or for `cancel`: true when the
/// box ended first. Its end shows as `pidfd`, the supervisor's, turning
/// readable. A pidfd that could not be had or cannot be watched answers true
/// at once, and the caller's reap then blocks until the box ends.
pub(crate) async fn ended_before_cancel(
    pidfd: io::Result<OwnedFd>,
    cancel: &tokio_util::sync::CancellationToken,
) -> bool {
    let watched = pidfd.and_then(|pidfd| {
        // SAFETY: the `OwnedFd` is moved into the `AsyncFd`, so the
        // descriptor stays open and names the same pidfd until it drops.
        unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(pidfd, tokio::io::Interest::READABLE)
        }
        .map_err(io::Error::from)
    });
    let watched = match watched {
        Ok(watched) => watched,
        Err(error) => {
            tracing::debug!(%error, "watching for the box's end");
            return true;
        }
    };
    // An end and a cancel at once: the end is the result.
    tokio::select! {
        biased;
        ready = watched.readable() => {
            drop(ready);
            true
        }
        () = cancel.cancelled() => false,
    }
}

/// Moves a box held at its gate into a systemd scope with its CPU weight,
/// which is stopped once the box is ended and gone. A scope that cannot be
/// had is passed over, as the hakoniwa path passes over it
/// (`Runctl::IgnoreCgroupSetupFailed`): the box runs without a weight.
fn weigh(launching: &mut boxlaunch::Launching, shares: u64) {
    // The supervisor and the process held at the gate are the box so far.
    let Some(first) = launching.first_pid() else {
        tracing::debug!("the box's CPU weight is not applied: its first process is not known");
        return;
    };
    let pids = [launching.pid().cast_unsigned(), first.cast_unsigned()];
    match crate::cpu_scope::CpuScope::start(&pids, shares) {
        Ok(scope) => launching.keep(Box::new(scope)),
        Err(e) => tracing::debug!(error = %e, "the box's CPU weight is not applied"),
    }
}

/// How much of each stream's end an invocation that failed is reported with.
const TAIL: usize = 4096;

/// A stream's file, given back, and the last [`TAIL`] bytes read from it.
type Teed = (Option<fs::File>, Vec<u8>);

/// Copies `pipe` to `file` and to `chunks` until its end, on a thread of
/// its own, and returns the file with the last [`TAIL`] bytes read. A
/// receiver that went away does not stop the copy: the pipe is drained all
/// the same.
fn tee(
    pipe: OwnedFd,
    file: Option<fs::File>,
    chunks: tokio::sync::mpsc::Sender<Vec<u8>>,
    reading: &'static str,
    writing: &'static str,
) -> std::thread::JoinHandle<Result<Teed, Error>> {
    std::thread::spawn(move || {
        let mut pipe = fs::File::from(pipe);
        let mut file = file;
        let mut tail = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = pipe.read(&mut buf).map_err(|e| Error::Run(reading, e))?;
            let Some(read) = buf.get(..n).filter(|read| !read.is_empty()) else {
                break;
            };
            if let Some(f) = file.as_mut() {
                f.write_all(read).map_err(|e| Error::Run(writing, e))?;
            }
            tail.extend_from_slice(read);
            if tail.len() > 2 * TAIL {
                tail.drain(..tail.len() - TAIL);
            }
            let _ = chunks.blocking_send(read.to_vec());
        }
        if let Some(f) = file.as_mut() {
            f.flush().map_err(|e| Error::Run(writing, e))?;
        }
        if tail.len() > TAIL {
            tail.drain(..tail.len() - TAIL);
        }
        Ok((file, tail))
    })
}

/// Ends a box whose run goes no further, and reaps it.
fn end_box(launching: &mut boxlaunch::Launching, telemetry: &mut boxlaunch::telemetry::Telemetry) {
    if let Err(error) = launching.end(telemetry) {
        tracing::debug!(%error, "ending a box whose run goes no further");
    }
    if let Err(error) = launching.wait() {
        tracing::debug!(%error, "reaping a box whose run goes no further");
    }
}

fn plan_error(e: PlanError) -> Error {
    match e {
        PlanError::Refused(refusal) => Error::Execution(ExecutionError::LaunchRefused(refusal)),
        PlanError::Sandbox(e) => e,
    }
}

fn launch_error(e: io::Error) -> Error {
    Error::Run("launching the box", e)
}

/// How a box's program ended, read with the signal its init reported: the
/// init exits with `128 + n` for a program signal `n` ended, which reads as
/// an exit the program made, and its report says it was the signal. Any
/// other report leaves the end as the supervisor said it.
#[must_use]
pub fn as_its_init_reported(
    first: Option<boxlaunch::FirstExit>,
    signal: Option<i32>,
) -> Option<boxlaunch::FirstExit> {
    match (first, signal) {
        (Some(boxlaunch::FirstExit::Code(code)), Some(signal)) if code == 128 + signal => {
            Some(boxlaunch::FirstExit::Signal(signal))
        }
        (first, _) => first,
    }
}

/// The signal the box's init reported in `path`: `signal <n>`. `None` when
/// the file is missing or empty, as it is for a program that exited by
/// itself.
///
/// The file is in the box's `/run`, which the box's program can write, so
/// it is read as untrusted input: a symbolic link is not followed, the open
/// does not wait on a FIFO, anything but a regular file is refused, and at
/// most [`INIT_END_REPORT_MAX`] bytes are read.
#[must_use]
pub fn read_init_end_signal(path: &std::path::Path) -> Option<i32> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut report = String::new();
    file.take(INIT_END_REPORT_MAX)
        .read_to_string(&mut report)
        .ok()?;
    let signal: i32 = report.trim().strip_prefix("signal ")?.parse().ok()?;
    // Only a signal Linux has: a number the box made up never stands in
    // for the program's exit code.
    (1..=libc::SIGRTMAX()).contains(&signal).then_some(signal)
}

/// The most of the init's report that is read: `signal <n>` and a
/// newline fit with room to spare.
const INIT_END_REPORT_MAX: u64 = 32;

/// A descriptor of the terminal `input` that can be written: `input`
/// itself where it was opened for writing too, or the terminal opened again.
fn written(input: &OwnedFd) -> io::Result<OwnedFd> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    // SAFETY: fcntl with F_GETFL takes no pointer.
    let flags = unsafe { libc::fcntl(input.as_raw_fd(), libc::F_GETFL) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_ACCMODE != libc::O_RDONLY {
        return input.try_clone();
    }
    let again = fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(format!("/proc/self/fd/{}", input.as_raw_fd()))?;
    Ok(again.into())
}

/// Whether this process may read `terminal` and change its modes without the
/// kernel stopping it: false in a background job of the terminal's session.
fn in_foreground(terminal: BorrowedFd<'_>) -> bool {
    use std::os::fd::AsRawFd as _;
    // SAFETY: neither call takes a pointer.
    let (foreground, own) = unsafe { (libc::tcgetpgrp(terminal.as_raw_fd()), libc::getpgrp()) };
    // It has no answer for a terminal that is not this process's
    // controlling terminal, and the kernel stops nobody over one.
    foreground == -1 || foreground == own
}

/// Ends this process with `signal`, taken as the kernel takes it by default.
fn end_by(signal: i32) {
    // SAFETY: `signal` and `raise` take no pointers; `SIG_DFL` is a
    // disposition any signal may have.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

impl<C: Channel> Sandbox<C> {
    /// The launcher this sandbox's boxes go to.
    #[must_use]
    pub fn box_launcher(&self) -> crate::config::BoxLauncherChoice {
        self.config.launcher
    }

    /// Runs one invocation in a box the box launcher starts, on this
    /// process's own standard streams ([`Sandbox::run_launched_on`]).
    ///
    /// Where the box had a terminal of its own and its interrupt or quit key
    /// ended the program, the same signal ends this process, as the key ends
    /// a process on the terminal itself.
    ///
    /// # Errors
    ///
    /// Those of [`Sandbox::run_launched_on`].
    pub async fn run_launched_inheriting(
        &mut self,
        invocation: &Invocation,
    ) -> Result<LaunchEnd, Error> {
        let own = |stream: BorrowedFd<'_>| {
            stream
                .try_clone_to_owned()
                .map_err(|e| Error::Run("duplicating a standard stream", e))
        };
        let input = own(io::stdin().as_fd())?;
        let output = own(io::stdout().as_fd())?;
        let error = own(io::stderr().as_fd())?;
        let own_terminal = input.is_terminal() && in_foreground(input.as_fd());
        let end = self
            .run_launched_on(invocation, input, output, error)
            .await?;
        if let Some(signal) = end.key_signal().filter(|_| own_terminal) {
            end_by(signal);
        }
        Ok(end)
    }

    /// Runs one invocation in a box the box launcher starts, on a caller's
    /// three streams, and gives the account of its end ([`launch_end`]).
    /// The program is the leader of a session of its own and ends with this
    /// process. Where `input` is a terminal the box has a terminal of its
    /// own (`boxplan::streams::run_streams`, R1): its input, its controlling
    /// terminal, and each of its other two streams that is a terminal of
    /// the caller's; one that is not is the box's as it is. The terminal is
    /// relayed to `input` and to a stream of the caller's that is a
    /// terminal (`launch_terminal`), and the program runs under an init
    /// ([`PlannedBox::with_program_under_init`]). Otherwise the box has the
    /// three as they are and no controlling terminal. A sandbox with no
    /// id slot takes one of the process's ([`crate::config::take_id_slot`]).
    ///
    /// A process in a background job of `input`'s terminal
    /// (`mip run <task> &`) neither reads that terminal nor changes its
    /// modes: the kernel would stop it. Its box's input is empty and its
    /// other two streams are as they are.
    ///
    /// What differs from the hakoniwa run on a terminal: the terminal's keys
    /// signal the box's program alone, where hakoniwa's box shares the
    /// caller's terminal and the keys signal the caller too. A program that
    /// handles the interrupt or quit key, or outlives a child the key
    /// ended, runs on and its own end is the run's. In a background job, a
    /// program that reads its input finds it at its end, where hakoniwa's
    /// is stopped by the kernel.
    ///
    /// # Errors
    ///
    /// The plan or the launch failed, or the launcher does not launch this
    /// box as hakoniwa does ([`ExecutionError::LaunchRefused`]).
    pub async fn run_launched_on(
        &mut self,
        invocation: &Invocation,
        input: OwnedFd,
        output: OwnedFd,
        error: OwnedFd,
    ) -> Result<LaunchEnd, Error> {
        if self.config.id_slot.is_none() {
            self.config.id_slot = crate::config::take_id_slot();
        }
        // The box is in a session of its own, where the kernel stops no
        // read of this terminal: with it, a background job's box would take
        // what is typed to the shell.
        let input = if input.is_terminal() && !in_foreground(input.as_fd()) {
            let empty = fs::File::open("/dev/null")
                .map_err(|e| Error::Run("opening an empty input for the box", e))?;
            OwnedFd::from(empty)
        } else {
            input
        };
        let shape = boxplan::streams::run_streams(
            input.is_terminal(),
            output.is_terminal(),
            error.is_terminal(),
        );
        let (streams, relay) = if let Some(shown_on) = shape.shown_on {
            let failed = |e| Error::Run("making the box's terminal", e);
            let shown = match shown_on {
                ShownOn::Output => output.try_clone(),
                ShownOn::Error => error.try_clone(),
                ShownOn::Input => written(&input),
            }
            .map_err(failed)?;
            let (end, relay) = crate::launch_terminal::start(input, shown).map_err(failed)?;
            (
                BoxStreams::GivenTerminal {
                    end,
                    output: (!shape.output_is_it).then_some(output),
                    error: (!shape.error_is_it).then_some(error),
                },
                Some(relay),
            )
        } else {
            (
                BoxStreams::Given {
                    input,
                    output,
                    error,
                },
                None,
            )
        };
        let planned = self.plan_launch().await?;
        let planned_box = self
            .boxlaunch_spec_attaching(
                &planned,
                &invocation.executable,
                &invocation.args,
                &invocation.envs,
                None,
                streams,
            )
            .map_err(plan_error)?;
        // On a terminal of its own the program runs under an init: its
        // terminal's signals then reach it as they reach any process.
        let under_init = relay.is_some();
        let planned_box = if under_init {
            planned_box
                .with_program_under_init()
                .map_err(launch_error)?
        } else {
            planned_box
        };
        let program = planned_box
            .argv()
            .first()
            .cloned()
            .unwrap_or_else(|| invocation.executable.clone());
        let Started {
            planned_box: _held_for_the_box,
            mut launching,
            reading,
            telemetry,
            net_guard,
            at_gate: _,
            kept: (),
        } = start_box(planned_box, planned, |_| Ok(()), (), Program::Started)
            .await
            .map_err(launch_error)?;
        let waited = spawn_blocking(move || {
            let status = launching.wait();
            (launching, status)
        })
        .await;
        drop(relay);
        if let Some(guard) = net_guard {
            guard.teardown().await;
        }
        let (launching, status) = waited.map_err(|e| launch_error(io::Error::other(e)))?;
        let status = status.map_err(|e| Error::Run("waiting for the box", e))?;
        telemetry.supervisor_exit(status, reading == Launch::Started);
        let init_end = under_init.then(|| self.init_end_report_path());
        let first = as_its_init_reported(
            launching.first_exit(),
            init_end.as_deref().and_then(read_init_end_signal),
        );
        Ok(launch_end(status, reading, first, &program))
    }

    /// [`Sandbox::run_with_cancel`], with each invocation in a box the box
    /// launcher starts: one plan, launch and attach per invocation, the
    /// output to the sandbox's files and the writers, and the first
    /// invocation that fails ends the run with its end as hakoniwa words it
    /// ([`launch_end`]) and the last of what it wrote.
    ///
    /// What differs from the hakoniwa run: the reason of an invocation that
    /// failed names its program, where hakoniwa's names the closure it execs
    /// from; the spawn hook is told the pid of the box's
    /// supervisor, with the box held at its gate, so a refused box never
    /// runs its program; and a program that cannot be executed ends with
    /// 127 whatever the reason. A sandbox with no id slot takes one of the
    /// process's ([`crate::config::take_id_slot`]).
    ///
    /// # Errors
    ///
    /// Those of `run_with_cancel`, and
    /// [`ExecutionError::LaunchRefused`] for a box the launcher does not
    /// launch as hakoniwa does.
    pub async fn run_launched<W1, W2>(
        &mut self,
        invocations: Vec<Invocation>,
        mut stdout_writer: Option<W1>,
        mut stderr_writer: Option<W2>,
        options: impl Into<RunOptions>,
    ) -> Result<(), Error>
    where
        W1: tokio::io::AsyncWrite + Unpin + Send,
        W2: tokio::io::AsyncWrite + Unpin + Send,
    {
        use tokio::io::AsyncWriteExt as _;

        let RunOptions {
            cancel,
            current_dir,
            mut stdin,
            mut on_spawn,
        } = options.into();
        // A sandbox its caller gave no slot holds one of the process's for
        // its life: its boxes have that slot's range where the planner
        // refuses to map them onto the process's own ids.
        if self.config.id_slot.is_none() {
            self.config.id_slot = crate::config::take_id_slot();
        }
        for (idx, exec) in invocations.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(Error::Execution(ExecutionError::Cancelled));
            }
            let planned = self.plan_launch().await?;
            let mut planned_box = self
                .boxlaunch_spec_attaching(
                    &planned,
                    &exec.executable,
                    &exec.args,
                    &exec.envs,
                    current_dir.as_deref(),
                    BoxStreams::Pipes,
                )
                .map_err(plan_error)?;
            let program = planned_box
                .argv()
                .first()
                .cloned()
                .unwrap_or_else(|| exec.executable.clone());
            let boxlaunch::PipeEnds {
                input,
                output,
                error,
            } = planned_box.take_pipe_ends().ok_or_else(|| {
                launch_error(io::Error::other("the box was planned with no pipes"))
            })?;
            // The gate is held only for the spawn hook.
            let (planned_box, held) = match on_spawn {
                Some(_) => (planned_box.with_held_gate(), Program::Held),
                None => (planned_box, Program::Started),
            };
            tracing::debug!(args = exec.args.len(), "Executing: {}", &exec.executable);
            let Started {
                planned_box: _held_for_the_box,
                mut launching,
                mut reading,
                mut telemetry,
                net_guard,
                at_gate: _,
                kept: (),
            } = start_box(planned_box, planned, |_| Ok(()), (), held)
                .await
                .map_err(launch_error)?;

            // Held while the box can be signalled, and dropped the moment it
            // is reaped, before anything awaits: once reaped, its pid can
            // belong to another process.
            let mut spawned = None;
            let mut refused = None;
            if let Some(hook) = on_spawn.as_mut() {
                match hook(launching.pid().cast_unsigned()) {
                    Ok(kept) => spawned = Some(kept),
                    Err(e) => refused = Some(Error::Execution(ExecutionError::SpawnRefused(e))),
                }
                if refused.is_none() && launching.held_at_its_gate() {
                    let released = spawn_blocking(move || {
                        launching.release(&mut telemetry);
                        let reading = launching.drive(&mut telemetry);
                        (launching, telemetry, reading)
                    })
                    .await
                    .map_err(|e| launch_error(io::Error::other(e)));
                    match released {
                        Ok((l, t, driven)) => {
                            (launching, telemetry) = (l, t);
                            match driven {
                                Ok(driven) => reading = driven,
                                Err(e) => refused = Some(launch_error(e)),
                            }
                        }
                        Err(e) => {
                            // The launch went with the thread, which ended
                            // the box as it dropped.
                            drop(spawned.take());
                            if let Some(guard) = net_guard {
                                guard.teardown().await;
                            }
                            return Err(e);
                        }
                    }
                    if reading == Launch::Started
                        && let Some(pid) = launching.first_pid()
                    {
                        telemetry.confirm(pid);
                    }
                }
            }
            // The stdin pipe goes to its slot before the output is read, so
            // what the slot sends its caller comes before any output line.
            if refused.is_none() {
                match stdin.take() {
                    Some(slot) => {
                        if let Err(e) = slot(fs::File::from(input)) {
                            refused = Some(Error::Run("passing stdin to the process", e));
                        }
                    }
                    // No stdin: the box reads its end.
                    None => drop(input),
                }
            }
            if let Some(e) = refused {
                end_box(&mut launching, &mut telemetry);
                drop(spawned.take());
                if let Some(guard) = net_guard {
                    guard.teardown().await;
                }
                return Err(e);
            }

            let (stdout_tx, mut stdout_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
            let (stderr_tx, mut stderr_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
            let stdout_thread = tee(
                output,
                self.stdout.take(),
                stdout_tx,
                "reading stdout pipe",
                "writing stdout",
            );
            let stderr_thread = tee(
                error,
                self.stderr.take(),
                stderr_tx,
                "reading stderr pipe",
                "writing stderr",
            );
            let stdout_fwd = async {
                while let Some(chunk) = stdout_rx.recv().await {
                    if let Some(w) = stdout_writer.as_mut()
                        && let Err(e) = w.write_all(&chunk).await
                    {
                        // Closed, so the reader drains the pipe with no one to send to.
                        stdout_rx.close();
                        return Err(Error::Run("writing to stdout writer", e));
                    }
                }
                Ok::<(), Error>(())
            };
            let stderr_fwd = async {
                while let Some(chunk) = stderr_rx.recv().await {
                    if let Some(w) = stderr_writer.as_mut()
                        && let Err(e) = w.write_all(&chunk).await
                    {
                        // Closed, so the reader drains the pipe with no one to send to.
                        stderr_rx.close();
                        return Err(Error::Run("writing to stderr writer", e));
                    }
                }
                Ok::<(), Error>(())
            };

            // A cancelled box is ended, which closes its pipes, which ends
            // the reader threads and with them the forwarding.
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    let ended = launching.end(&mut telemetry);
                    if let Err(error) = &ended {
                        tracing::debug!(%error, "ending a cancelled box");
                    }
                    // A reader waiting on a full channel would not see the pipe's end.
                    stdout_rx.close();
                    stderr_rx.close();
                    // A box that was not ended may hold its pipes open: its
                    // readers are left to end with it, and the launch's drop
                    // reaps it.
                    if ended.is_ok() {
                        if let Ok(Ok((f, _tail))) = stdout_thread.join() {
                            self.stdout = f;
                        }
                        if let Ok(Ok((f, _tail))) = stderr_thread.join() {
                            self.stderr = f;
                        }
                        if let Err(error) = launching.wait() {
                            tracing::debug!(%error, "reaping a cancelled box");
                        }
                    }
                    drop(spawned.take());
                    if let Some(guard) = net_guard {
                        guard.teardown().await;
                    }
                    return Err(Error::Execution(ExecutionError::Cancelled));
                }
                forwarded = async { tokio::try_join!(stdout_fwd, stderr_fwd) } => {
                    // The other stream may stay open for as long as the
                    // program runs, so the box is ended here and the readers
                    // below see the end of its pipes.
                    if forwarded.is_err() {
                        if let Err(error) = launching.end(&mut telemetry) {
                            tracing::debug!(%error, "ending a box after an output error");
                        }
                        stdout_rx.close();
                        stderr_rx.close();
                    }
                    // The pipes are drained or the box is ended, so the readers
                    // are at their end.
                    let stdout_read = stdout_thread.join().unwrap_or_else(|_| {
                        Err(launch_error(io::Error::other(
                            "the stdout reader panicked",
                        )))
                    });
                    let stderr_read = stderr_thread.join().unwrap_or_else(|_| {
                        Err(launch_error(io::Error::other(
                            "the stderr reader panicked",
                        )))
                    });
                    // Drained pipes need not mean an ended box: a program can
                    // close its output and run on. Its end is awaited where a
                    // cancel is still heard, so the reap below does not block.
                    // After an output error it is not awaited but ended.
                    if forwarded.is_ok()
                        && stdout_read.is_ok()
                        && stderr_read.is_ok()
                        && !ended_before_cancel(launching.pidfd().try_clone_to_owned(), &cancel).await
                    {
                        let ended = launching.end(&mut telemetry);
                        if let Err(error) = &ended {
                            tracing::debug!(%error, "ending a cancelled box");
                        }
                        if let Ok((f, _tail)) = stdout_read {
                            self.stdout = f;
                        }
                        if let Ok((f, _tail)) = stderr_read {
                            self.stderr = f;
                        }
                        if ended.is_ok()
                            && let Err(error) = launching.wait()
                        {
                            tracing::debug!(%error, "reaping a cancelled box");
                        }
                        drop(spawned.take());
                        if let Some(guard) = net_guard {
                            guard.teardown().await;
                        }
                        return Err(Error::Execution(ExecutionError::Cancelled));
                    }
                    // Whether the closure reaped the box. An early error
                    // return leaves it unreaped, and it may still run.
                    let mut reaped = false;
                    let outcome: Result<(), Error> = (|| {
                        let (stdout_file, stdout_tail) = stdout_read?;
                        let (stderr_file, stderr_tail) = stderr_read?;
                        self.stdout = stdout_file;
                        self.stderr = stderr_file;
                        forwarded?;

                        // The pipes are drained, so the box should have ended.
                        let status = launching
                            .wait()
                            .map_err(|e| Error::Run("waiting for the box", e))?;
                        reaped = true;
                        telemetry.supervisor_exit(status, reading == Launch::Started);
                        let end = launch_end(status, reading, launching.first_exit(), &program);
                        if end.code != 0 {
                            return Err(Error::Execution(ExecutionError::InvocationFailed {
                                idx,
                                code: end.code,
                                reason: end.reason,
                                stderr: String::from_utf8_lossy(&stderr_tail).into_owned(),
                                stdout: String::from_utf8_lossy(&stdout_tail).into_owned(),
                            }));
                        }
                        Ok(())
                    })();
                    if !reaped {
                        end_box(&mut launching, &mut telemetry);
                    }
                    drop(spawned.take());
                    // The box has ended: its network comes down before any
                    // error goes on.
                    if let Some(guard) = net_guard {
                        guard.teardown().await;
                    }
                    outcome?;
                }
            }
        }
        Ok(())
    }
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

    /// An init's exit of `128 + n` with signal `n` reported is the signal's
    /// end; with no report, or another signal's, it is the program's exit.
    #[test]
    fn an_inits_exit_is_the_signals_end_only_where_its_report_says_so() {
        let exit = Some(FirstExit::Code(143));
        assert_eq!(
            as_its_init_reported(exit, Some(libc::SIGTERM)),
            Some(FirstExit::Signal(libc::SIGTERM))
        );
        assert_eq!(as_its_init_reported(exit, None), exit);
        assert_eq!(as_its_init_reported(exit, Some(libc::SIGKILL)), exit);
        let killed = Some(FirstExit::Signal(libc::SIGKILL));
        assert_eq!(as_its_init_reported(killed, Some(libc::SIGTERM)), killed);
        assert_eq!(as_its_init_reported(None, Some(libc::SIGTERM)), None);
    }

    #[test]
    fn only_an_interrupt_or_quit_that_ended_the_program_is_a_key_signal() {
        let ended_by = |signal| {
            launch_end(
                exited(128 + signal),
                Launch::Started,
                Some(FirstExit::Signal(signal)),
                "p",
            )
        };
        assert_eq!(ended_by(libc::SIGINT).key_signal(), Some(libc::SIGINT));
        assert_eq!(ended_by(libc::SIGQUIT).key_signal(), Some(libc::SIGQUIT));
        assert_eq!(ended_by(libc::SIGTERM).key_signal(), None);
        assert_eq!(ended_by(libc::SIGKILL).key_signal(), None);
        // A program that exits 130 by itself was not interrupted.
        let exited_130 = launch_end(
            exited(130),
            Launch::Started,
            Some(FirstExit::Code(130)),
            "p",
        );
        assert_eq!((exited_130.code, exited_130.key_signal()), (130, None));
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
        assert!(
            reason.reason.starts_with("the box could not be set up: "),
            "{}",
            reason.reason
        );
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
            assert_eq!(reason.reason, "the box ended before its program started");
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
