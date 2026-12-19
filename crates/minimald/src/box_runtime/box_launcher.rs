//! The box launcher switch: which launcher runs a box's first process.
//!
//! `MINIMALD_BOX_LAUNCHER` is read once, when the daemon starts
//! ([`init_box_launcher_from_env`], the sandbox layer's). Unset, empty or `hakoniwa`, every box
//! launches through hakoniwa as it always has. `boxlaunch` runs these
//! boxes through our own launcher (`boxlaunch`, planned by
//! `sandbox::launch_plan`): an argv entrypoint on pipes, or the login shell
//! or an argv on the terminal the daemon opens for the box (the launch takes
//! its slave; the daemon keeps its master and writes its notices onto the
//! slave, as for hakoniwa), any network, no lifecycle-hook launch, on a
//! daemon whose own ids the kernel's planner maps a box onto
//! (`sandbox::launch_plan::Refusal::Ids`). A `host_ip` box's program waits at the launcher's held gate until
//! the box's PID namespace is recorded for the hostname proxy, as
//! the hakoniwa path's namespace gate holds it, and a box the host placed in
//! a classifier leaf is born in it.
//! Every other box is refused by name while the switch is on (the sandbox's
//! own `PlanError`); none falls back to hakoniwa, so a run with the switch
//! on never measures hakoniwa by accident.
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

use std::process::ExitStatus;
use std::time::Duration;

use boxplan::status::Launch;

/// How long the host reads on for a released program's exec before it goes
/// back to its loop: the drop and the exec take a few system calls. What is
/// not read by then is read at the box's end.
const PROGRAM_START_GRACE: Duration = Duration::from_millis(250);

use sandbox::config::BOX_LAUNCHER_ENV;

/// A refusal of the sandbox's plan, which names its feature itself, with
/// the word that the switch is on and what launches the box. An attachment
/// the hakoniwa path's box fails on too gets the first and not the second.
fn sandbox_refusal(refusal: &sandbox::Refusal) -> String {
    if matches!(refusal, sandbox::Refusal::AttachmentRefused { .. }) {
        return format!("{BOX_LAUNCHER_ENV}=boxlaunch is set: {refusal}");
    }
    format!(
        "{BOX_LAUNCHER_ENV}=boxlaunch is set: {refusal}. To launch this box, start the daemon \
         without {BOX_LAUNCHER_ENV}"
    )
}

/// The account of a boxlaunch box's end
/// ([`sandbox::launch_run::launch_end`]), as the daemon's [`ExitReason`]: the
/// session host, the task run and `sandbox_failure` read a box the same
/// whichever launched it.
pub(crate) fn boxlaunch_exit(
    status: ExitStatus,
    reading: Launch,
    first: Option<boxlaunch::FirstExit>,
    program: &str,
) -> ExitReason {
    let sandbox::launch_run::LaunchEnd {
        code,
        exit_code,
        reason,
    } = sandbox::launch_run::launch_end(status, reading, first, program);
    ExitReason {
        code,
        exit_code,
        reason,
    }
}

/// How a box's first process ended, as its end is recorded: read with the
/// report of its init at `init_end`, where it has one
/// ([`sandbox::launch_run::as_its_init_reported`]), and otherwise as the supervisor said it.
pub(crate) fn as_recorded(
    first: Option<boxlaunch::FirstExit>,
    init_end: Option<&std::path::Path>,
) -> Option<boxlaunch::FirstExit> {
    sandbox::launch_run::as_its_init_reported(
        first,
        init_end.and_then(sandbox::launch_run::read_init_end_signal),
    )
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
    /// Where the init a named program runs under reports the signal that
    /// ended the program, on the daemon's side. `None` for a box whose
    /// first process is its program.
    init_end: Option<std::path::PathBuf>,
    /// The end, once reaped.
    exit: Option<ExitReason>,
    /// The plan's sources and staging directory, held for the box's life.
    _planned: sandbox::PlannedBox,
    /// The box's classifier leaf, removed once the box is gone: a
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
                as_recorded(self.launching.first_exit(), self.init_end.as_deref()),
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

    /// The daemon's word on a gate the launch holds for a program the spec
    /// names: the gate opens, when the kernel's bookkeeping says it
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
    /// The env's own variables the program starts without while they hold
    /// the paired value, as the hakoniwa path withholds them
    /// ([`super::launcher::withheld_vars`]).
    pub(super) withheld: &'static [(&'static str, &'static str)],
    pub(super) cwd: Option<String>,
    /// Whether the box's spec names the program: it then runs under an init,
    /// as on the hakoniwa path.
    pub(super) named: bool,
}

/// Launches a box through the box launcher, in `env`, which the caller built
/// as the hakoniwa path builds it: `program` on three pipes, or, given
/// `terminal`, on the terminal the daemon opened for it, whose slave the
/// launch takes as the box's three streams and controlling terminal and
/// whose master the daemon keeps, as [`Launched::master`].
///
/// A host-address box (`host_ip`) is held at its gate until its PID
/// namespace is recorded for the hostname proxy's owner lookup, so
/// no connection it opens reaches the proxy unattributed; a box whose
/// namespace cannot be recorded is ended before its program runs. The record
/// reads the box's first process: unlike hakoniwa's supervisor, the
/// launcher's supervisor stays outside the box's PID namespace.
///
/// With `hold_program`, a program the spec names stays at that gate past the
/// launch, in every network mode, as the hakoniwa path's
/// [`Launched::program_gate`] holds it: the box is whole, wired and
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
        withheld,
        cwd,
        named,
    } = program;
    // A variable the program is given itself reaches it whatever it holds.
    let withheld: Vec<(&str, &str)> = withheld
        .iter()
        .copied()
        .filter(|(name, _)| !vars.iter().any(|(key, _)| key == name))
        .collect();
    // The daemon's side of the box's streams: the terminal's master, or the
    // read end of its stdout pipe and the other two pipes' ends.
    let (streams, master, tty_path, late_notice_fd, pipes) = match terminal {
        Some(pty) => {
            let tty_path = pty.slave_path().to_path_buf();
            // Without the duplicate the box starts and its late notice is
            // not written.
            let late_notice_fd = late_notice
                .then(|| {
                    pty.dup_slave_fd()
                        .inspect_err(|error| {
                            tracing::debug!(%error, "duplicating the terminal for a late notice");
                        })
                        .ok()
                })
                .flatten();
            let (master, slave) = pty.into_fds();
            (
                sandbox::BoxStreams::GivenTerminal {
                    end: slave,
                    output: None,
                    error: None,
                },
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
        .boxlaunch_spec(&planned, &program, &args, vars, cwd.as_deref(), streams)
        .map_err(plan_error)?
        .without_default_env(&withheld)?;
    let program_name = planned_box
        .argv()
        .first()
        .cloned()
        .unwrap_or_else(|| program.clone());
    let host_address = network_mode == NetworkMode::HostNet;
    let held = hold_program || hold_shell;
    // A box's classifier leaf is made for it and holds nothing else.
    let planned_box = planned_box.owning_its_leaf();
    let planned_box = if host_address || held {
        planned_box.with_held_gate()
    } else {
        planned_box
    };
    // A program the spec names runs under an init, as on the hakoniwa path,
    // which reports a signal's end here.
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
        at_gate: _,
        // The box's directories and its leaf outlive it.
        kept: (env, leaf_guard),
    } = start_box(
        planned_box,
        planned,
        host_address.then_some(session_id),
        None,
        |_| Ok(()),
        (env, leaf_guard),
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
///
/// The fields drop in this order: the box is ended and reaped before what it
/// was planned with goes.
pub(crate) struct Started<R = (), K = ()> {
    pub(crate) launching: boxlaunch::Launching,
    /// The plan's sources and staging directory, held for the box's life.
    pub(crate) planned_box: sandbox::PlannedBox,
    /// What the status pipe said once the launch was driven.
    pub(crate) reading: Launch,
    pub(crate) telemetry: boxlaunch::telemetry::Telemetry,
    /// The provider's wiring, when it attached.
    pub(crate) net_guard: Option<Box<dyn sandbox::NetGuard>>,
    /// The box's record against its task run, for a box started for one.
    /// Dropping it forgets the box: hold it until the box is reaped.
    pub(crate) task_record: Option<Box<dyn std::any::Any + Send>>,
    /// What the caller's `at_gate` returned, for a box that was held at its
    /// gate.
    pub(crate) at_gate: Option<R>,
    /// What the caller gave the launch to keep for the box's life.
    pub(crate) kept: K,
}

use sandbox::launch_run::Program;

/// Records the box `launching`, held at its gate, against task run `run`,
/// as a task container is recorded, so a stop of the run's box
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

/// Spawns `planned_box` and drives it to its program
/// ([`sandbox::launch_run::start_box`]), with what the daemon does for a box
/// held at its gate.
///
/// `held_for`: a host-address box held at its gate (`with_held_gate`) until
/// its PID namespace is recorded for the hostname proxy's owner lookup
/// under this session; a box whose namespace cannot be recorded is
/// ended before its program runs. The record reads the box's first process:
/// unlike hakoniwa's supervisor, the launcher's stays outside the box's PID
/// namespace.
///
/// `task_run`: a box held at its gate until this records it against its
/// task run ([`record_held_task_box`]), so a stop of the run's box reaches
/// it. A refused record is the error, as a [`TaskContainerRefused`], and
/// drops the launch, which ends the box before its program runs.
///
/// `at_gate`: called for a box held at its gate, after those two. Its error
/// ends the box the same way.
///
/// `kept`: what must outlive the box; dropped only once the box is ended and
/// reaped, also when the caller dropped this future.
pub(crate) async fn start_box<R, G, K>(
    planned_box: sandbox::PlannedBox,
    planned: sandbox::PlannedLaunch,
    held_for: Option<boxes::SessionId>,
    task_run: Option<crate::env::HeldBoxRecord>,
    at_gate: G,
    kept: K,
    program: Program,
) -> io::Result<Started<R, K>>
where
    G: FnOnce(&boxlaunch::Launching) -> io::Result<R> + Send + 'static,
    R: Send + 'static,
    K: Send + 'static,
{
    let at_gate = move |launching: &boxlaunch::Launching| -> io::Result<_> {
        if let Some(session_id) = held_for {
            // A box the proxy could not attribute does not run.
            let first = launching.first_pid().ok_or_else(|| {
                io::Error::other("box launcher: the box's first process is not known")
            })?;
            require_host_address_box_namespace_of(
                session_id,
                first.cast_unsigned(),
                launching.pid().cast_unsigned(),
            )?;
        }
        // A box a stop could not reach does not run.
        let record = task_run.map(|record| record(launching)).transpose()?;
        Ok((record, at_gate(launching)?))
    };
    let sandbox::launch_run::Started {
        planned_box,
        launching,
        reading,
        telemetry,
        net_guard,
        at_gate,
        kept,
    } = sandbox::launch_run::start_box(planned_box, planned, at_gate, kept, program).await?;
    let (task_record, at_gate) =
        at_gate.map_or((None, None), |(record, held)| (record, Some(held)));
    Ok(Started {
        planned_box,
        launching,
        reading,
        telemetry,
        net_guard,
        task_record,
        at_gate,
        kept,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sandbox::config::BoxLauncherChoice;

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

    #[test]
    fn the_sandboxs_refusals_say_the_switch_is_on() {
        let said = sandbox_refusal(&sandbox::Refusal::NetworkProvider);
        assert!(
            said.starts_with("MINIMALD_BOX_LAUNCHER=boxlaunch is set"),
            "{said}"
        );
        assert!(said.contains("network provider"), "{said}");
        assert!(
            said.ends_with("start the daemon without MINIMALD_BOX_LAUNCHER"),
            "{said}"
        );
    }
}
