//! The box launcher switch: which launcher runs a box's first process.
//!
//! `MINIMALD_BOX_LAUNCHER` is read once, when the daemon starts
//! ([`init_box_launcher_from_env`]). Unset, empty or `hakoniwa`, every box
//! launches through hakoniwa as it always has. `boxlaunch` runs the first
//! slice through our own launcher (`boxlaunch`, planned by
//! `sandbox::launch_plan`): an argv entrypoint on pipes, or the login shell
//! or an argv on the terminal the daemon opens for the box (the launch takes
//! its slave; the daemon keeps its master and writes its notices onto the
//! slave, as for hakoniwa), any network, no lifecycle-hook launch, on a
//! daemon whose own ids the kernel's planner maps a box onto
//! (`sandbox::launch_plan::Refusal::Ids`). A `host_ip` box's program waits at the launcher's held gate until
//! the box's PID namespace is recorded for the hostname proxy (NET-070), as
//! the hakoniwa path's namespace gate holds it, and a box the host placed in
//! a classifier leaf (NET-079) is born in it.
//! Every other box is refused by name while the switch is on
//! ([`refuse_outside_the_slice`], and the sandbox's own `PlanError`); none
//! falls back to hakoniwa, so a run with the switch on never measures
//! hakoniwa by accident.
//!
//! The choice is a field of each [`SandboxLauncher`], copied from the
//! daemon's at the launch, so a test sets it on the launcher it builds.
//!
//! A boxlaunch box's process is a [`BoxlaunchBackend`]: the supervisor's
//! status is mapped onto the account hakoniwa gives today
//! ([`boxlaunch_exit`]), so the session host, the task run and
//! `sandbox_failure` read a box the same whichever launched it. The launch's
//! stages go to the launcher's own telemetry sink
//! (`boxlaunch::telemetry::Telemetry`), under a `box.launch` span.

use super::*;

use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;
use std::sync::OnceLock;
use std::time::Duration;

use boxplan::status::{Launch, Stage};

/// The code hakoniwa gives a container that failed or was signalled, with
/// no inner exit code. A launcher box's account uses the same one, so the
/// host loop and the record read both launchers alike.
const CONTAINER_FAILURE_CODE: i32 = 125;

/// How long the host reads on for a released program's exec before it goes
/// back to its loop: the drop and the exec take a few system calls. What is
/// not read by then is read at the box's end.
const PROGRAM_START_GRACE: Duration = Duration::from_millis(250);

/// The environment variable that picks the launcher.
pub const BOX_LAUNCHER_ENV: &str = "MINIMALD_BOX_LAUNCHER";

/// Which launcher runs a box's first process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BoxLauncherChoice {
    /// hakoniwa, as every box has launched until now.
    #[default]
    Hakoniwa,
    /// Our own launcher, for the first slice only.
    Boxlaunch,
}

impl BoxLauncherChoice {
    /// The choice a value of [`BOX_LAUNCHER_ENV`] names.
    ///
    /// # Errors
    ///
    /// A value that names no launcher: a typo must not run every box
    /// through hakoniwa while the person believes otherwise.
    pub fn from_env_value(value: Option<&str>) -> Result<Self, String> {
        match value.map(str::trim) {
            None | Some("" | "hakoniwa") => Ok(Self::Hakoniwa),
            Some("boxlaunch") => Ok(Self::Boxlaunch),
            Some(other) => Err(format!(
                "{BOX_LAUNCHER_ENV}={other:?} names no box launcher: use \"boxlaunch\", or \
                 \"hakoniwa\" (the default)"
            )),
        }
    }

    /// The word for logs.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Hakoniwa => "hakoniwa",
            Self::Boxlaunch => "boxlaunch",
        }
    }
}

/// The daemon's choice, read once at its start.
static CHOSEN: OnceLock<BoxLauncherChoice> = OnceLock::new();

/// Reads [`BOX_LAUNCHER_ENV`] once, for the daemon's life, and returns the
/// choice. A later call returns the first choice.
///
/// # Errors
///
/// A value that names no launcher ([`BoxLauncherChoice::from_env_value`]).
pub fn init_box_launcher_from_env() -> Result<BoxLauncherChoice, String> {
    if let Some(chosen) = CHOSEN.get() {
        return Ok(*chosen);
    }
    let value = std::env::var(BOX_LAUNCHER_ENV).ok();
    let choice = BoxLauncherChoice::from_env_value(value.as_deref())?;
    Ok(*CHOSEN.get_or_init(|| choice))
}

/// The daemon's choice; hakoniwa where nothing chose (a test, a tool).
/// Read by the production launcher and by a task run's invocations; a test
/// of the launcher poses the choice on the launcher it builds.
#[must_use]
pub(crate) fn chosen_box_launcher() -> BoxLauncherChoice {
    CHOSEN.get().copied().unwrap_or_default()
}

/// What of a launch request lies outside the box launcher's first slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutsideTheSlice {
    /// The daemon is the VM guest's, whose uid is its kernel's uid 0.
    GuestDaemon,
}

impl std::fmt::Display for OutsideTheSlice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GuestDaemon => write!(
                f,
                "the daemon is a VM guest's, whose uid is its kernel's uid 0, and its boxes need \
                 a range of ids of their own"
            ),
        }
    }
}

/// The first thing of a launch request that lies outside the slice, in the
/// order they are checked. Every network is inside: `none`, `host_ip`, and
/// `own_ip` on a native daemon, whose tap the launch builds. So is every
/// entrypoint, the login shell too, on pipes or on a terminal the daemon
/// makes, and a launch for lifecycle hooks, whose shell waits at the
/// launch's gate.
pub(crate) fn outside_the_slice(guest: bool) -> Option<OutsideTheSlice> {
    guest.then_some(OutsideTheSlice::GuestDaemon)
}

/// The refusal of a request outside the slice, while the switch is on.
pub(crate) fn refuse_outside_the_slice(guest: bool) -> io::Result<()> {
    match outside_the_slice(guest) {
        None => Ok(()),
        Some(why) => {
            tracing::warn!(refusal = %why, "the box launcher refused a box outside its slice");
            Err(io::Error::other(switch_refusal(&why)))
        }
    }
}

/// A refusal's words: which feature, and that the switch is on.
fn switch_refusal(why: &dyn std::fmt::Display) -> String {
    format!(
        "{BOX_LAUNCHER_ENV}=boxlaunch is set, and the box launcher cannot launch this box yet: \
         {why}"
    )
}

/// A refusal of the sandbox's plan, which names its feature itself, with
/// the word that the switch is on.
fn sandbox_refusal(refusal: &sandbox::Refusal) -> String {
    format!("{BOX_LAUNCHER_ENV}=boxlaunch is set: {refusal}")
}

/// The account of a boxlaunch box's end, in hakoniwa's terms, so everything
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
/// * no record, and the supervisor was signalled (the daemon's kill): 125
///   with no inner code and hakoniwa's `container received signal SIGKILL`,
///   which `sandbox_failure` does not count as a failure of the sandbox;
/// * no record, and the supervisor exited on its own account (lifeline
///   closed, nobody asked, the watch failed, or anything else): 125 with no
///   inner code;
/// * the program's exec failed: 127 with 127 as the inner code, as the
///   hakoniwa path's pre-exec closure exits;
/// * any other stage failed, or the launch broke off before its program:
///   125 with no inner code, which `sandbox_failure` reports as the box's
///   sandbox failing, with this reason.
pub(crate) fn boxlaunch_exit(
    status: ExitStatus,
    reading: Launch,
    first: Option<boxlaunch::FirstExit>,
    program: &str,
) -> ExitReason {
    let failure = |reason: String| ExitReason {
        code: CONTAINER_FAILURE_CODE,
        exit_code: None,
        reason,
    };
    if reading == Launch::Started {
        match first {
            Some(boxlaunch::FirstExit::Code(code)) => {
                return ExitReason {
                    code,
                    exit_code: Some(code),
                    reason: format!("process({program}) exited with code {code}"),
                };
            }
            Some(boxlaunch::FirstExit::Signal(signal)) => {
                return ExitReason {
                    code: 128 + signal,
                    exit_code: None,
                    reason: format!("process({program}) received signal {}", signal_name(signal)),
                };
            }
            None => {}
        }
    }
    if let Some(signal) = status.signal() {
        return failure(format!("container received signal {}", signal_name(signal)));
    }
    let code = status.code().unwrap_or(CONTAINER_FAILURE_CODE);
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
        } => ExitReason {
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

/// How a box's program ended, read with the signal its init reported: the
/// init exits with `128 + n` for a program signal `n` ended, which reads as
/// an exit the program made, and its report says it was the signal. Any
/// other report leaves the end as the supervisor said it.
fn as_its_init_reported(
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

/// How a box's first process ended, as its end is recorded: read with the
/// report of its init at `init_end`, where it has one
/// ([`as_its_init_reported`]); an end by the kill a stop sent in the place
/// of a signal is that signal's (`boxplan::stop`, theorem T3); and every
/// other end is as the supervisor said it.
pub(crate) fn as_recorded(
    first: Option<boxlaunch::FirstExit>,
    init_end: Option<&std::path::Path>,
    stood_for: Option<&StoodFor>,
) -> Option<boxlaunch::FirstExit> {
    let first = as_its_init_reported(
        first,
        init_end.and_then(super::backend::read_init_end_signal),
    );
    match first {
        Some(boxlaunch::FirstExit::Signal(ended_by)) => Some(boxlaunch::FirstExit::Signal(
            boxplan::stop::recorded_signal(ended_by, stood_for.and_then(StoodFor::signal)),
        )),
        other => other,
    }
}

/// A signal's name, `SIGKILL`, or its number where it has none.
fn signal_name(signal: i32) -> String {
    nix::sys::signal::Signal::try_from(signal)
        .map_or_else(|_| format!("signal {signal}"), |s| format!("{s:?}"))
}

/// A box launched by the box launcher: the launch, driven to its program,
/// and what it needs to outlive it.
pub(crate) struct BoxlaunchBackend {
    launching: boxlaunch::Launching,
    /// What the status pipe said once the launch was driven.
    reading: Launch,
    /// The sink the launch's stages went to; the supervisor's exit goes there
    /// too.
    telemetry: boxlaunch::telemetry::Telemetry,
    /// The program, for the exit's account.
    program: String,
    /// Where a stop notes the signal it sent a kill in the place of, for a
    /// program the box's spec names ([`BoxProgram::named`]).
    stood_for: Option<StoodFor>,
    /// Where the init a named program runs under reports the signal that
    /// ended the program, on the daemon's side. `None` for a box whose
    /// first process is its program.
    init_end: Option<std::path::PathBuf>,
    /// The end, once reaped.
    exit: Option<ExitReason>,
    /// The plan's sources and staging directory, held for the box's life.
    _planned: sandbox::PlannedBox,
    /// The box's classifier leaf (NET-079), removed once the box is gone: a
    /// leaf does not outlive the box it decided.
    leaf: Option<sandbox::config::ClassifierLeaf>,
}

impl Drop for BoxlaunchBackend {
    /// Ends the box and removes its leaf, as the hakoniwa backend's drop
    /// does: in the ordinary paths the box was reaped already and this only
    /// removes the leaf, retrying while the kernel empties a cgroup that a
    /// just-ended box held.
    fn drop(&mut self) {
        let Some(leaf) = self.leaf.take() else {
            return;
        };
        if self.exit.is_none() {
            if let Err(e) = self.launching.end(&mut self.telemetry) {
                tracing::warn!(error = %e, "ending the box at teardown");
            }
            if let Err(e) = self.launching.wait() {
                tracing::warn!(error = %e, "reaping the box at teardown");
            }
        }
        if let Err(e) = remove_box_leaf_patiently(leaf.dir(), DROP_LEAF_REMOVAL_ATTEMPTS, |_| {
            std::thread::sleep(DROP_LEAF_REMOVAL_PAUSE)
        }) {
            tracing::warn!(
                leaf = %leaf.dir().display(),
                error = %e,
                "removing the session's classifier leaf"
            );
        }
    }
}

impl BoxlaunchBackend {
    /// Reads what the launch has reported since it was last read, waiting
    /// no longer than `within` for more. A launch released from a held gate
    /// reports its drop and its exec after the launch returned; nothing it
    /// reports there asks anything of the daemon, so the host never waits
    /// on it for long. The first time the launch reads as started, what
    /// took effect for its first process is said, as at a launch that ran
    /// straight through.
    fn read_on(&mut self, within: Duration) {
        if self.reading == Launch::Started {
            return;
        }
        match self.launching.drive_within(&mut self.telemetry, within) {
            Ok(reading) => {
                self.reading = reading;
                if reading == Launch::Started
                    && let Some(pid) = self.launching.first_pid()
                {
                    self.telemetry.confirm(pid);
                }
            }
            Err(e) => tracing::warn!(error = %e, "reading the box launcher's launch"),
        }
    }

    fn reap(&mut self) -> io::Result<ExitReport> {
        if self.exit.is_none() {
            let status = self.launching.wait()?;
            // The box is gone, and the pipe holds all it will ever say.
            self.read_on(Duration::ZERO);
            self.telemetry
                .supervisor_exit(status, self.reading == Launch::Started);
            self.exit = Some(boxlaunch_exit(
                status,
                self.reading,
                as_recorded(
                    self.launching.first_exit(),
                    self.init_end.as_deref(),
                    self.stood_for.as_ref(),
                ),
                &self.program,
            ));
        }
        let reason = self.exit.clone().expect("set above");
        Ok(ExitReport {
            code: reason.code,
            reason,
        })
    }
}

impl ProcessBackend for BoxlaunchBackend {
    fn container_pid(&self) -> u32 {
        // The supervisor: it shares the box's user namespace, and its one
        // child is the box's first process (see `crate::nsenter`).
        self.launching.pid().cast_unsigned()
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitReport>> {
        if self.exit.is_some() || self.launching.exited_within(Duration::ZERO)? {
            return self.reap().map(Some);
        }
        Ok(None)
    }

    fn wait(&mut self) -> io::Result<ExitReport> {
        self.reap()
    }

    fn kill(&mut self) -> io::Result<()> {
        self.launching
            .end(&mut self.telemetry)
            .map_err(|e| io::Error::other(format!("kill failed: {e}")))
    }

    fn box_init(&self) -> Option<(u32, u32)> {
        let first = self.launching.first_pid()?;
        Some((first.cast_unsigned(), self.launching.pid().cast_unsigned()))
    }

    fn stood_for(&self) -> Option<StoodFor> {
        self.stood_for.clone()
    }

    /// The daemon's word on a gate the launch holds for a program the spec
    /// names (#4184): the gate opens, when the kernel's bookkeeping says it
    /// is owed (`boxplan::duty`, theorem G4), and the launch is read on to
    /// its program for a moment. Nothing for a box that was not held, and
    /// nothing the second time.
    fn release_program(&mut self) {
        self.launching.release(&mut self.telemetry);
        self.read_on(PROGRAM_START_GRACE);
    }

    /// At the level the hakoniwa backend logs the same end
    /// ([`exit_log_level`]).
    fn log_exit(&self, reason: &ExitReason, killed: bool) {
        let level = exit_log_level(reason, killed);
        if level == tracing::Level::DEBUG {
            tracing::debug!(
                code = reason.code,
                exit_code = ?reason.exit_code,
                reason = %reason.reason,
                "boxlaunch box ended after the daemon killed it"
            );
        } else if level == tracing::Level::WARN {
            tracing::warn!(
                code = reason.code,
                exit_code = ?reason.exit_code,
                reason = %reason.reason,
                "boxlaunch box exited non-zero"
            );
        } else if reason.code != 0 {
            tracing::info!(
                code = reason.code,
                exit_code = ?reason.exit_code,
                reason = %reason.reason,
                "boxlaunch box exited non-zero"
            );
        } else {
            tracing::info!(
                code = reason.code,
                exit_code = ?reason.exit_code,
                reason = %reason.reason,
                "boxlaunch box exited"
            );
        }
    }
}

/// What a box launched by the box launcher runs first: the entrypoint's argv
/// with the task run's variables and start directory, or the login shell
/// with its `SHELL` and prompt, as the hakoniwa path builds its command.
pub(super) struct BoxProgram {
    pub(super) program: String,
    pub(super) args: Vec<String>,
    /// Set on top of the env's own.
    pub(super) vars: Vec<(String, String)>,
    pub(super) cwd: Option<String>,
    /// Whether the box's spec names the program: it then runs under an init,
    /// as on the hakoniwa path, and a stop sends the box's first process
    /// what `boxplan::stop` says.
    pub(super) named: bool,
}

/// Launches a box through the box launcher, in `env`, which the caller built
/// as the hakoniwa path builds it: `program` on three pipes, or, given
/// `terminal`, on the terminal the daemon opened for it, whose slave the
/// launch takes as the box's three streams and controlling terminal and
/// whose master the daemon keeps, as [`Launched::master`].
///
/// A host-address box (`host_ip`) is held at its gate until its PID
/// namespace is recorded for the hostname proxy's owner lookup (NET-070), so
/// no connection it opens reaches the proxy unattributed; a box whose
/// namespace cannot be recorded is ended before its program runs. The record
/// reads the box's first process: unlike hakoniwa's supervisor, the
/// launcher's supervisor stays outside the box's PID namespace.
///
/// With `hold_program`, a program the spec names stays at that gate past the
/// launch, in every network mode, as the hakoniwa path's
/// [`Launched::program_gate`] holds it (#4184): the box is whole, wired and
/// recorded, and its program has not started. The host opens the gate on
/// the box actor's word ([`BoxProcess::release_program`]). A box that is
/// ended or dropped first never runs its program: the gate is the launch's,
/// and it opens only when the daemon says so.
///
/// With `hold_shell`, the shell of a launch minted only for lifecycle hooks
/// stays at that gate too, as the hakoniwa path's [`Launched::start_gate`]
/// holds it: the hooks run in a box whose shell has not started, and the
/// host opens the gate at the first attach ([`Launched::shell_held`]).
///
/// With `late_notice` and a terminal, the second value is a copy of the
/// terminal's box end for one notice written after the caller's attach
/// checks (an own-address box the hostname proxy stranded), as the hakoniwa
/// path keeps one.
#[expect(
    clippy::too_many_arguments,
    reason = "one call site, which hands over what the hakoniwa path uses at the same point"
)]
pub(super) async fn launch(
    env: crate::env::Env,
    program: BoxProgram,
    hold_program: bool,
    hold_shell: bool,
    terminal: Option<Pty>,
    late_notice: bool,
    leaf_guard: Option<BoxLeafGuard>,
    session_id: boxes::SessionId,
    network_mode: NetworkMode,
    planned: sandbox::PlannedLaunch,
    plan: sandbox::NetPlan,
    seal_injection: bool,
    host_ip_enforcement: Option<HostIpEnforcement>,
) -> io::Result<(Launched<SandboxProcess, crate::env::Env>, Option<OwnedFd>)> {
    // The leaf the host placed the box in, for the host to join injected
    // processes to; the guard itself goes to the backend.
    let leaf = leaf_guard.as_ref().and_then(BoxLeafGuard::get).cloned();
    let BoxProgram {
        program,
        args,
        vars,
        cwd,
        named,
    } = program;
    // The daemon's side of the box's streams: the terminal's master, or the
    // read end of its stdout pipe and the other two pipes' ends.
    let (streams, master, tty_path, late_notice_fd, pipes) = match terminal {
        Some(pty) => {
            let tty_path = pty.slave_path().to_path_buf();
            let late_notice_fd = late_notice.then(|| pty.dup_slave_fd().ok()).flatten();
            let (master, slave) = pty.into_fds();
            (
                sandbox::BoxStreams::GivenTerminal(slave),
                master,
                tty_path,
                late_notice_fd,
                None,
            )
        }
        None => {
            let ChildPipes {
                stdin,
                stdout,
                stderr,
                stdout_reader,
                parent,
            } = ChildPipes::open()?;
            (
                sandbox::BoxStreams::Made {
                    input: stdin,
                    output: stdout,
                    error: stderr,
                },
                stdout_reader,
                std::path::PathBuf::from("/dev/null"),
                None,
                Some(parent),
            )
        }
    };
    let planned_box = env
        .boxlaunch_spec(&plan, &program, &args, vars, cwd.as_deref(), streams)
        .map_err(plan_error)?;
    let program_name = planned_box
        .argv()
        .first()
        .cloned()
        .unwrap_or_else(|| program.clone());
    let host_address = network_mode == NetworkMode::HostNet;
    let held = hold_program || hold_shell;
    let planned_box = if host_address || held {
        planned_box.with_held_gate()
    } else {
        planned_box
    };
    // A program the spec names runs under an init, as on the hakoniwa path
    // (#4174), which reports a signal's end here.
    let (planned_box, init_end) = if named {
        (
            planned_box.with_program_under_init()?,
            Some(env.init_end_report_path()),
        )
    } else {
        (planned_box, None)
    };

    let Started {
        planned_box,
        launching,
        reading,
        telemetry,
        net_guard,
        task_record: _,
    } = start_box(
        planned_box,
        planned,
        host_address.then_some(session_id),
        None,
        if held {
            Program::Held
        } else {
            Program::Started
        },
    )
    .await?;
    // A box held at its gate is whole, and its program waits for the box
    // actor's word.
    if reading != Launch::Started && !launching.held_at_its_gate() {
        tracing::warn!(reading = ?reading, "the box launcher's launch did not reach its program");
    } else if let Some(leaf) = &leaf {
        // The fact the hakoniwa path's closure reports into the box's /run
        // and the daemon's watch logs (`report_box_closure`): here there is
        // no closure and no report, and the cover is known by construction.
        // The box was born in its leaf and mounts the read-only view of it,
        // or the launch would have failed at its mounts.
        tracing::info!(
            leaf = %leaf.dir().display(),
            cover = "cgroup2",
            "the box was born in its classifier leaf and sees its own cgroup read-only, the \
             design's cover"
        );
    }

    let launched = Launched {
        master,
        process: SandboxProcess::new(LaunchBackend::Boxlaunch(BoxlaunchBackend {
            launching,
            reading,
            telemetry,
            program: program_name,
            stood_for: named.then(StoodFor::default),
            init_end,
            exit: None,
            _planned: planned_box,
            // From here the backend owns the leaf, and removes it once the
            // box is gone; until here the guard did.
            leaf: leaf_guard.map(BoxLeafGuard::release),
        })),
        guard: env,
        net_guard,
        tty_path,
        seal_injection,
        host_ip_enforcement,
        // The copy the host keeps, so every process injected into the box
        // joins the same leaf.
        leaf: leaf.clone(),
        listen_plan: None,
        start_gate: None,
        shell_held: hold_shell,
        // A held program waits at the launch's own gate, which the backend
        // holds and opens ([`BoxlaunchBackend::release_program`]).
        program_gate: None,
        pipes,
    };
    Ok((launched, late_notice_fd))
}

/// A plan the launcher refused or could not make, in the switch's words.
pub(crate) fn plan_error(e: sandbox::PlanError) -> io::Error {
    match e {
        sandbox::PlanError::Refused(refusal) => io::Error::other(sandbox_refusal(&refusal)),
        sandbox::PlanError::Sandbox(e) => io::Error::other(format!(
            "{BOX_LAUNCHER_ENV}=boxlaunch: planning the box: {e}"
        )),
    }
}

/// A box the launcher started: its launch, driven to its program or to the
/// end it met first, and what it holds.
pub(crate) struct Started {
    /// The plan's sources and staging directory, held for the box's life.
    pub(crate) planned_box: sandbox::PlannedBox,
    pub(crate) launching: boxlaunch::Launching,
    /// What the status pipe said once the launch was driven.
    pub(crate) reading: Launch,
    pub(crate) telemetry: boxlaunch::telemetry::Telemetry,
    /// The provider's wiring, when it attached.
    pub(crate) net_guard: Option<Box<dyn sandbox::NetGuard>>,
    /// The box's record against its task run, for a box started for one.
    /// Dropping it forgets the box: hold it until the box is reaped.
    pub(crate) task_record: Option<TaskContainerRecord>,
}

/// Whether a launch leaves a held box's program at its gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Program {
    /// The gate opens once the box is recorded, and the launch is driven to
    /// its program.
    Started,
    /// The box is returned whole and recorded, held at its gate: whoever
    /// holds it says when its program starts
    /// ([`boxlaunch::Launching::release`]).
    Held,
}

/// Records the box `launching`, held at its gate, against task run `run`
/// (BOX-013), as a task container is recorded, so a stop of the run's box
/// ends it too: by its supervisor, this daemon's child, not yet reaped.
///
/// The box's processes are the supervisor's descendants in the daemon's own
/// PID namespace, which is where a stop looks for a container's. The
/// supervisor ignores the stop's SIGTERM and ends once the box's first
/// process has; a SIGKILL ends it, and the box with it.
pub(crate) fn record_held_task_box(
    run: TaskRunId,
    launching: &boxlaunch::Launching,
) -> Result<TaskContainerRecord, TaskContainerRefused> {
    record_task_container(run, launching.pid().cast_unsigned())
}

/// Spawns `planned_box` and drives it to its program, attaching its network
/// through `planned` as the hakoniwa path attaches it.
///
/// The launch runs where blocking is allowed: `drive` blocks until the
/// program runs or the launch fails. The launch needs no thread of its own:
/// no parent-death signal ties the box to the thread that made it.
///
/// An own-address box (a plan with a tap) hands the daemon its tap before
/// its gate. The first phase stops there; the daemon attaches the tap to the
/// switch, which is async; the second phase says the tap is attached, which
/// opens the gate, and drives the launch to its program. So the program
/// never runs before its address is on the switch. Every other box goes from
/// the first phase to the second at once, and its provider is attached after
/// the program runs, as the hakoniwa path attaches it; a box that ended by
/// then has nothing left to wire.
///
/// `held_for`: a host-address box held at its gate (`with_held_gate`) until
/// its PID namespace is recorded for the hostname proxy's owner lookup
/// (NET-070) under this session; a box whose namespace cannot be recorded is
/// ended before its program runs. The record reads the box's first process:
/// unlike hakoniwa's supervisor, the launcher's stays outside the box's PID
/// namespace.
///
/// `task_run`: a box held at its gate until it is recorded against this
/// task run ([`record_held_task_box`]), so a stop of the run's box reaches
/// it. A refused record is the error, as a [`TaskContainerRefused`], and
/// drops the launch, which ends the box before its program runs.
///
/// `program`: with [`Program::Held`], a box held at its gate stays there
/// once it is recorded, and its provider is attached while it waits, so its
/// program starts on a box already wired (#4184). The reading returned is
/// then the gate's, and [`boxlaunch::Launching::held_at_its_gate`] is true.
///
/// An own-address box whose tap the provider moves in
/// ([`sandbox::PlannedBox::tap_is_moved_in`]) is held at its gate whatever
/// `program` says, its provider is attached while it waits, and with
/// [`Program::Started`] it is released after that. So its program never
/// runs before its interface is in its namespace, as on the hakoniwa path.
pub(crate) async fn start_box(
    planned_box: sandbox::PlannedBox,
    planned: sandbox::PlannedLaunch,
    held_for: Option<boxes::SessionId>,
    task_run: Option<TaskRunId>,
    program: Program,
) -> io::Result<Started> {
    let own_address = planned.plan().tap().is_some();
    let moved_in = planned_box.tap_is_moved_in();
    let exec_failed = |e: io::Error| io::Error::other(format!("exec failed: box launcher: {e}"));
    let (planned_box, launching, telemetry, tap) =
        crate::traced::spawn_blocking(move || -> io::Result<_> {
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
        let spawned = sandbox::Spawned::new(netns_pid(&launching)).with_tap_fd(tap);
        let plan_owner = planned.take().expect("taken once, here");
        net_guard = Some(plan_owner.attach(spawned).await.map_err(io::Error::other)?);
    }

    let (mut launching, mut reading, mut telemetry, task_record) =
        crate::traced::spawn_blocking(move || -> io::Result<_> {
            let mut launching = launching;
            let mut telemetry = telemetry;
            if handed_a_tap {
                launching.attached(&mut telemetry);
            }
            let mut reading = launching.drive(&mut telemetry).map_err(exec_failed)?;
            let mut task_record = None;
            if launching.held_at_its_gate() {
                // The box exists and its program has not started. An error
                // here drops the launch, which ends the box.
                if let Some(session_id) = held_for {
                    // NET-070: a box the proxy could not attribute does not
                    // run.
                    let first = launching.first_pid().ok_or_else(|| {
                        io::Error::other("box launcher: the box's first process is not known")
                    })?;
                    require_host_address_box_namespace_of(
                        session_id,
                        first.cast_unsigned(),
                        launching.pid().cast_unsigned(),
                    )?;
                }
                if let Some(run) = task_run {
                    // BOX-013: a box a stop could not reach does not run.
                    task_record =
                        Some(record_held_task_box(run, &launching).map_err(io::Error::other)?);
                }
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
            Ok((launching, reading, telemetry, task_record))
        })
        .await
        .map_err(io::Error::other)??;

    // Every other box's provider is attached here, after the program runs:
    // a none or host-address box's wires nothing. An own-address box that
    // handed no tap is not attached at all.
    if !own_address && let Some(plan_owner) = planned.take() {
        match plan_owner
            .attach(sandbox::Spawned::new(netns_pid(&launching)))
            .await
        {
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
        (launching, reading, telemetry) =
            crate::traced::spawn_blocking(move || -> io::Result<_> {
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
        task_record,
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

    #[test]
    fn the_switch_reads_its_two_words_and_refuses_any_other() {
        assert_eq!(
            BoxLauncherChoice::from_env_value(None),
            Ok(BoxLauncherChoice::Hakoniwa)
        );
        assert_eq!(
            BoxLauncherChoice::from_env_value(Some("")),
            Ok(BoxLauncherChoice::Hakoniwa)
        );
        assert_eq!(
            BoxLauncherChoice::from_env_value(Some("hakoniwa")),
            Ok(BoxLauncherChoice::Hakoniwa)
        );
        assert_eq!(
            BoxLauncherChoice::from_env_value(Some(" boxlaunch ")),
            Ok(BoxLauncherChoice::Boxlaunch)
        );
        let typo = BoxLauncherChoice::from_env_value(Some("boxlunch")).unwrap_err();
        assert!(typo.contains("MINIMALD_BOX_LAUNCHER"), "{typo}");
        assert_eq!(BoxLauncherChoice::default(), BoxLauncherChoice::Hakoniwa);
    }

    use boxlaunch::FirstExit;

    #[test]
    fn a_programs_own_exit_is_its_code_whatever_the_code() {
        // 113, 116 and 117 are the supervisor's own codes too, and 137 is
        // 128 + SIGKILL: the record tells them apart.
        for code in [0, 1, 3, 113, 116, 117, 124, 128, 137, 255] {
            let reason = boxlaunch_exit(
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
            assert!(!reason.is_abnormal());
        }
    }

    #[test]
    fn a_program_a_signal_ended_is_128_plus_the_signal_with_no_inner_code() {
        let reason = boxlaunch_exit(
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
        assert!(reason.is_abnormal());
        let term = boxlaunch_exit(
            exited(143),
            Launch::Started,
            Some(FirstExit::Signal(libc::SIGTERM)),
            "p",
        );
        assert_eq!((term.code, term.exit_code), (143, None));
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
    fn a_kill_that_stood_for_a_signal_is_recorded_as_the_signal() {
        let stood_for = StoodFor::default();
        let killed = Some(FirstExit::Signal(libc::SIGKILL));
        assert_eq!(as_recorded(killed, None, Some(&stood_for)), killed);
        assert_eq!(as_recorded(killed, None, None), killed);
        BoxProcesses::note_stood_for(&stood_for, libc::SIGTERM);
        assert_eq!(
            as_recorded(killed, None, Some(&stood_for)),
            Some(FirstExit::Signal(libc::SIGTERM))
        );
        assert_eq!(
            as_recorded(Some(FirstExit::Code(3)), None, Some(&stood_for)),
            Some(FirstExit::Code(3))
        );
        assert_eq!(
            as_recorded(
                Some(FirstExit::Signal(libc::SIGSEGV)),
                None,
                Some(&stood_for)
            ),
            Some(FirstExit::Signal(libc::SIGSEGV))
        );
        let reason = boxlaunch_exit(
            exited(137),
            Launch::Started,
            as_recorded(killed, None, Some(&stood_for)),
            "/bin/sleep",
        );
        assert_eq!((reason.code, reason.exit_code), (143, None));
        assert_eq!(reason.reason, "process(/bin/sleep) received signal SIGTERM");
    }

    #[test]
    fn the_daemons_kill_is_hakoniwas_container_sigkill() {
        let reason = boxlaunch_exit(signalled(libc::SIGKILL), Launch::Started, None, "p");
        assert_eq!(reason.code, CONTAINER_FAILURE_CODE);
        assert_eq!(reason.exit_code, None);
        assert_eq!(reason.reason, "container received signal SIGKILL");
    }

    #[test]
    fn a_stage_that_failed_is_a_sandbox_failure() {
        let reason = boxlaunch_exit(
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
            let reason = boxlaunch_exit(exited(1), broken, None, "p");
            assert_eq!((reason.code, reason.exit_code), (125, None), "{broken:?}");
        }
    }

    #[test]
    fn a_failed_exec_is_127_as_on_the_hakoniwa_path() {
        let reason = boxlaunch_exit(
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
            let reason = boxlaunch_exit(exited(code), Launch::Started, None, "p");
            assert_eq!((reason.code, reason.exit_code), (125, None), "{code}");
        }
    }

    #[test]
    fn only_a_guest_lies_outside_the_slice() {
        assert_eq!(outside_the_slice(false), None);
        assert_eq!(outside_the_slice(true), Some(OutsideTheSlice::GuestDaemon));
        assert!(refuse_outside_the_slice(false).is_ok());
        let refused = refuse_outside_the_slice(true).unwrap_err();
        let said = refused.to_string();
        assert!(
            said.contains("MINIMALD_BOX_LAUNCHER=boxlaunch is set"),
            "{said}"
        );
        assert!(said.contains("a VM guest's"), "{said}");
    }

    #[test]
    fn the_sandboxs_refusals_say_the_switch_is_on() {
        let said = sandbox_refusal(&sandbox::Refusal::NetworkProvider);
        assert!(
            said.starts_with("MINIMALD_BOX_LAUNCHER=boxlaunch is set"),
            "{said}"
        );
        assert!(said.contains("network provider"), "{said}");
    }
}
