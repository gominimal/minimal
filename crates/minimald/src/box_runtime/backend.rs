//! The process backends: how a box's process is waited on, signalled and
//! accounted for when it ends.

use super::*;

/// How a session process ended, as `hakoniwa` accounts for it.
///
/// Kept alongside the portable exit code because the code alone cannot say
/// whether a session *ended* or was *killed*: a clean `exit 0` and a SIGKILL
/// both close every slave fd, both surface on the master as the same `EIO`,
/// and both otherwise raise the same silent shell-exit prompt. This is what
/// separates them, in the log and on the user's terminal.
#[derive(Debug, Clone)]
pub(crate) struct ExitReason {
    /// `hakoniwa`'s portable code: the inner process's own status when it
    /// exited normally, or `125` when the container itself failed or was
    /// signalled.
    pub(crate) code: i32,
    /// `Some(status)` when the inner process exited on its own, `None` when it
    /// was signalled or the container failed out from under it — the
    /// discriminator behind [`Self::is_abnormal`].
    pub(crate) exit_code: Option<i32>,
    /// `hakoniwa`'s human account, e.g. `container received signal SIGKILL` or
    /// `process(/usr/bin/bash) exited with code 0`. Shown to the user verbatim
    /// when the end was abnormal.
    pub(crate) reason: String,
}

impl ExitReason {
    /// Whether the process failed to exit under its own control — signalled,
    /// or the container failed. Exactly `hakoniwa`'s `exit_code: None`, which
    /// it sets both on its `received signal` path and on the `new_failure`
    /// path behind a container-level SIGKILL.
    pub(crate) fn is_abnormal(&self) -> bool {
        self.exit_code.is_none()
    }
}

/// A handle to a launched session process.
///
/// Abstracts the process the [`Host`] supervises so its runtime loop can be
/// driven against a real sandboxed process or a test double. `try_wait` and
/// `wait` reduce the `hakoniwa::ExitStatus` payload to a portable exit code;
/// [`Self::exit_reason`] carries the part of it that has to reach the user.
pub(crate) trait BoxProcess: Send + 'static {
    /// Returns the PID of hakoniwa's container supervisor — **not** the PID of
    /// the shell it exec'd.
    ///
    /// The supervisor unshared the sandbox's namespaces itself, so this is a
    /// valid handle for all of them except the PID namespace, which it created
    /// for its children without entering. Use
    /// [`Host::session_leader_pid`](Host::session_leader_pid) for the shell's
    /// own PID; see [`crate::nsenter`] for why the distinction matters.
    fn container_pid(&self) -> u32;
    /// Returns `Some(code)` if the process has exited, `None` if still running.
    fn try_wait(&mut self) -> io::Result<Option<i32>>;
    /// Blocks until the process exits, returning its exit code.
    fn wait(&mut self) -> io::Result<i32>;
    /// Sends a kill signal to the process.
    fn kill(&mut self) -> io::Result<()>;
    /// `hakoniwa`'s account of how the process ended, available once
    /// [`Self::try_wait`] has returned `Some` or [`Self::wait`] has returned.
    ///
    /// `None` until the reap; [`HostProcess`] caches the reason at that point
    /// and answers from it thereafter.
    fn exit_reason(&self) -> Option<ExitReason>;
    /// The box's first process and the parent it must still have, for a box
    /// whose launcher's supervisor stays outside the box's PID namespace
    /// (the box launcher's): a stop reads the box's namespace from the first
    /// process ([`BoxProcesses::of_box`]). `None` where the namespace is the
    /// one [`Self::container_pid`]'s children run in (hakoniwa's).
    fn box_init(&self) -> Option<(u32, u32)> {
        None
    }
    /// Where a stop notes the signal it sent a kill in the place of, for a
    /// box of the box launcher whose first process is a program its spec
    /// names ([`BoxProcesses::standing_in`]). `None` for every other box.
    fn stood_for(&self) -> Option<StoodFor> {
        None
    }
    /// Lets the box's program start, for a box whose launcher holds the
    /// program at a gate of the launch's own (the box launcher's held gate,
    /// for a program the spec names). The host calls it where it opens
    /// [`Launched::program_gate`](super::Launched), on the box actor's word.
    /// Nothing to do for a box held by that gate alone.
    fn release_program(&mut self) {}
}

/// A backend's answer to a reap: the portable code a [`BoxProcess`] reduces
/// the child's status to, plus the account to cache for
/// [`BoxProcess::exit_reason`].
pub(crate) struct ExitReport {
    /// The code `wait`/`try_wait` returns.
    pub(super) code: i32,
    /// The account cached on the first reap.
    pub(super) reason: ExitReason,
}

/// The process-creation backend behind [`HostProcess`]: the one part of a
/// [`BoxProcess`] that differs between the real sandboxed child and the
/// test double. Everything else — the exit-reason cache and its record-once
/// policy — lives in [`HostProcess`] and is shared.
pub(crate) trait ProcessBackend: Send + 'static {
    /// See [`BoxProcess::container_pid`].
    fn container_pid(&self) -> u32;
    /// See [`BoxProcess::try_wait`]; `Ok(None)` while the process runs.
    fn try_wait(&mut self) -> io::Result<Option<ExitReport>>;
    /// See [`BoxProcess::wait`].
    fn wait(&mut self) -> io::Result<ExitReport>;
    /// See [`BoxProcess::kill`].
    fn kill(&mut self) -> io::Result<()>;
    /// Logs the backend's account of an observed exit, `killed` saying whether
    /// the daemon itself had killed the process (see [`exit_log_level`]).
    /// Called exactly once per session by [`HostProcess::record_exit`]; the
    /// default is silent, so a backend with nothing to say (the mock) need not
    /// implement it.
    fn log_exit(&self, _reason: &ExitReason, _killed: bool) {}
    /// See [`BoxProcess::box_init`]; `None` unless the backend says.
    fn box_init(&self) -> Option<(u32, u32)> {
        None
    }
    /// See [`BoxProcess::stood_for`]; `None` unless the backend says.
    fn stood_for(&self) -> Option<StoodFor> {
        None
    }
    /// See [`BoxProcess::release_program`]; nothing unless the backend holds
    /// the program itself.
    fn release_program(&mut self) {}
}

/// The level a box's exit is logged at.
///
/// An exit the process made on its own (`exit_code` is `Some`) is info,
/// whatever its code: a command or a task that exits non-zero has given its
/// result, and the daemon has nothing to warn about. That holds even when a
/// kill was sent: the process ended before the kill could reach it.
///
/// An abnormal end (`exit_code` is `None`: a signal, or the container
/// failing) is a warning unless the daemon ended the box itself: a destroy, a
/// forced stop or a daemon shutdown kills the process, which then reaps as
/// `container received signal SIGKILL` with code 125, the same account an
/// out-of-memory kill or any other outside SIGKILL gives. So the reason
/// cannot tell them apart, and the decision rests on `killed`, which is set
/// only when [`BoxProcess::kill`] sent the kill. That end is debug.
pub(super) fn exit_log_level(reason: &ExitReason, killed: bool) -> tracing::Level {
    if !reason.is_abnormal() {
        tracing::Level::INFO
    } else if killed {
        tracing::Level::DEBUG
    } else {
        tracing::Level::WARN
    }
}

/// The single [`BoxProcess`] implementation, generic over the backend that
/// owns the actual child. Holds the exit reason cached at the first reap, so
/// [`BoxProcess::exit_reason`] can answer after the fact for both the real
/// sandboxed child and the test double.
pub(crate) struct HostProcess<B: ProcessBackend> {
    backend: B,
    /// The reason captured at the reap; `None` until then.
    exit: Option<ExitReason>,
    /// Whether the daemon killed the process: set when [`BoxProcess::kill`]
    /// sends the kill to a process not yet seen to exit, and read when the
    /// exit is logged (see [`exit_log_level`]).
    pub(super) killed: bool,
}

impl<B: ProcessBackend> HostProcess<B> {
    pub(super) fn new(backend: impl Into<B>) -> Self {
        Self {
            backend: backend.into(),
            exit: None,
            killed: false,
        }
    }

    /// Logs the backend's account of an observed exit and caches it for
    /// [`BoxProcess::exit_reason`], returning the portable code.
    ///
    /// Caches and logs on the first reap only, not on every subsequent one: the
    /// child caches its own status, so a `wait` following a `try_wait` that
    /// already saw the death would otherwise log the same end twice.
    fn record_exit(&mut self, report: ExitReport) -> i32 {
        if self.exit.is_none() {
            self.backend.log_exit(&report.reason, self.killed);
            self.exit = Some(report.reason);
        }
        report.code
    }
}

impl<B: ProcessBackend> BoxProcess for HostProcess<B> {
    fn container_pid(&self) -> u32 {
        self.backend.container_pid()
    }

    fn try_wait(&mut self) -> io::Result<Option<i32>> {
        let report = self.backend.try_wait()?;
        Ok(report.map(|r| self.record_exit(r)))
    }

    fn wait(&mut self) -> io::Result<i32> {
        let report = self.backend.wait()?;
        Ok(self.record_exit(report))
    }

    fn kill(&mut self) -> io::Result<()> {
        // A process that has already ended, on its own or by an outside
        // SIGKILL such as an out-of-memory kill, stays a zombie until it is
        // reaped, and kill(2) on a zombie succeeds. Marking `killed` then
        // would log that exit as one the daemon asked for. So reap without
        // blocking first: an exit seen here is recorded as unrequested, and
        // no kill is sent, since a signal to an ended process does nothing.
        // A failed check falls through to the kill, as before it existed.
        //
        // The check and the kill are not atomic. A process that ends between
        // them is still marked `killed`, and its exit logs at debug. Closing
        // that window would need the kernel to say who sent the SIGKILL, which
        // the reap does not report.
        if let Ok(Some(report)) = self.backend.try_wait() {
            self.record_exit(report);
            return Ok(());
        }
        self.backend.kill()?;
        self.killed = true;
        Ok(())
    }

    fn exit_reason(&self) -> Option<ExitReason> {
        self.exit.clone()
    }

    fn box_init(&self) -> Option<(u32, u32)> {
        self.backend.box_init()
    }

    fn stood_for(&self) -> Option<StoodFor> {
        self.backend.stood_for()
    }

    fn release_program(&mut self) {
        self.backend.release_program();
    }
}

/// The real sandboxed child backend: a [`hakoniwa::Child`].
pub(crate) struct SandboxBackend {
    pub(super) child: hakoniwa::Child,
    /// The box's classifier leaf (NET-079), removed when this backend — and
    /// so the session's last process — is dropped: a leaf does not outlive the
    /// box it decided.
    pub(super) leaf: Option<sandbox::config::ClassifierLeaf>,
    /// Where the init the box's program runs under reports the signal that
    /// ended the program (#4174), on the daemon's side. `None` for a box
    /// whose first process is its program itself.
    pub(super) init_end: Option<std::path::PathBuf>,
}

impl SandboxBackend {
    /// Reduces `hakoniwa`'s account of an exit to the shared [`ExitReport`].
    ///
    /// A program under the init ends the init with `_exit(128 + n)` when
    /// signal `n` ended it, which reads as an exit the program made. The
    /// init's report says it was the signal, so the account is a signal's:
    /// `exit_code` is `None`, as it is for a first process the signal ended
    /// itself, and a stop records the signal, not a code (BOX-011, BOX-013).
    fn report(&self, s: hakoniwa::ExitStatus) -> ExitReport {
        let signal = self.init_end.as_deref().and_then(read_init_end_signal);
        ExitReport {
            code: s.code,
            reason: with_init_report(
                ExitReason {
                    code: s.code,
                    exit_code: s.exit_code,
                    reason: s.reason,
                },
                signal,
            ),
        }
    }
}

/// `reason`, read with the signal the box's init reported: an exit of
/// `128 + n` with signal `n` reported is the signal's end, not the
/// program's own exit. Any other report leaves `reason` as it is.
pub(super) fn with_init_report(reason: ExitReason, signal: Option<i32>) -> ExitReason {
    match (reason.exit_code, signal) {
        (Some(code), Some(signal)) if code == 128 + signal => ExitReason {
            code: reason.code,
            exit_code: None,
            reason: format!("process received signal {}", signal_name(signal)),
        },
        _ => reason,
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
pub(super) fn read_init_end_signal(path: &std::path::Path) -> Option<i32> {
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

/// The most of the init's report the daemon reads: `signal <n>` and a
/// newline fit with room to spare.
const INIT_END_REPORT_MAX: u64 = 32;

/// The name of signal `signal`, such as `SIGTERM`, else its number.
fn signal_name(signal: i32) -> String {
    nix::sys::signal::Signal::try_from(signal)
        .map_or_else(|_| signal.to_string(), |s| format!("{s:?}"))
}

impl ProcessBackend for SandboxBackend {
    fn container_pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitReport>> {
        let status = self
            .child
            .try_wait()
            .map_err(|e| io::Error::other(format!("wait failed: {e}")))?;
        Ok(status.map(|status| self.report(status)))
    }

    fn wait(&mut self) -> io::Result<ExitReport> {
        // The blocking reap the pty/step error path takes — in practice the
        // one that fires, since the master's `EIO` beats the loop's `try_wait`
        // poll to every ordinary exit.
        let s = self
            .child
            .wait()
            .map_err(|e| io::Error::other(format!("wait failed: {e}")))?;
        Ok(self.report(s))
    }

    fn kill(&mut self) -> io::Result<()> {
        self.child
            .kill()
            .map_err(|e| io::Error::other(format!("kill failed: {e}")))
    }

    /// Logs on every exit, not just the non-zero ones, exactly once per session
    /// (gated by [`HostProcess::record_exit`]'s cache): `hakoniwa` caches the
    /// status, so a `wait` following a `try_wait` that already saw it would
    /// otherwise log the same death twice.
    fn log_exit(&self, reason: &ExitReason, killed: bool) {
        let level = exit_log_level(reason, killed);
        // A non-zero exit keeps its line's text at info, so a search for it
        // still finds every one; only the level says it is the command's own.
        if level == tracing::Level::INFO && reason.code != 0 {
            tracing::info!(
                code = reason.code,
                exit_code = ?reason.exit_code,
                reason = %reason.reason,
                "box process exited non-zero"
            );
        } else if level == tracing::Level::INFO {
            tracing::info!(
                code = reason.code,
                exit_code = ?reason.exit_code,
                reason = %reason.reason,
                "box process exited"
            );
        } else if level == tracing::Level::DEBUG {
            tracing::debug!(
                code = reason.code,
                exit_code = ?reason.exit_code,
                reason = %reason.reason,
                "box process ended after the daemon killed it"
            );
        } else {
            tracing::warn!(
                code = reason.code,
                exit_code = ?reason.exit_code,
                reason = %reason.reason,
                "box process exited non-zero"
            );
        }
    }
}

impl Drop for SandboxBackend {
    /// Tears the box down and removes its leaf (NET-079): a leaf does not
    /// outlive the box it decided, and a [`hakoniwa::Child`] does not
    /// terminate when dropped — without the kill, dropping a host that never
    /// reaped its process would both orphan the sandbox and leave a leaf in
    /// the tree with a process still in it.
    ///
    /// In the ordinary paths both are no-ops: `mainloop` reaps the process
    /// before it returns (even on a kill — the loop's `wait()` at the
    /// bottom), and `hakoniwa` caches the status so `wait` after a reap
    /// returns it instead of blocking. The kill+wait here is for the paths
    /// that skip all of that — an aborted loop future, most notably — where
    /// SIGKILL is the bounded way out.
    fn drop(&mut self) {
        let Some(leaf) = self.leaf.take() else {
            return;
        };
        // `kill` and `wait` are independent: a process that already exited
        // fails the kill with `ESRCH` but still needs reaping.
        if let Err(e) = self.child.kill() {
            tracing::warn!(error = %e, "killing session process at teardown");
        }
        if let Err(e) = self.child.wait() {
            tracing::warn!(error = %e, "reaping session process at teardown");
        }
        // The leaf goes last, once nothing is in it — and outlasting the
        // box's last moments, because a SIGKILLed box's cgroup can refuse
        // its `rmdir` (`EBUSY`) for a few milliseconds after the reap while
        // the kernel empties it. A refusal at the first try would leak the
        // leaf until a later launch of the same session id reclaimed it or
        // the daemon restarted, so the removal is retried briefly before it
        // is warned about; a leaf that still refuses is a warn and an empty
        // directory — named by its session's id, so no later session can be
        // launched into it, and swept away at the next daemon start.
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

/// How many times a teardown tries to remove the box's leaf before warning
/// about a leak. One first try plus four retries.
pub(super) const DROP_LEAF_REMOVAL_ATTEMPTS: usize = 5;

/// The pause between those tries: long enough for the kernel to finish
/// emptying a just-killed cgroup, short enough that a wedged teardown never
/// parks on it — 4 × 20 ms after the first refusal.
pub(super) const DROP_LEAF_REMOVAL_PAUSE: std::time::Duration =
    std::time::Duration::from_millis(20);

/// Removes the box's leaf, retrying while a just-reaped box's cgroup may
/// still be dying: the `rmdir` of a cgroup the kernel has not finished
/// emptying comes back `EBUSY` for a few milliseconds after the last
/// process is reaped, and the removal is owed once — not indefinitely, so
/// the attempts are counted and the last refusal is returned for the caller
/// to warn.
///
/// `pause` is called with the number of the attempt that just failed —
/// before the next try — and is the seam the test drives: production sleeps
/// [`DROP_LEAF_REMOVAL_PAUSE`], a test clears the obstruction between two
/// attempts and proves the retry is what healed the removal.
pub(super) fn remove_box_leaf_patiently(
    leaf: &std::path::Path,
    attempts: usize,
    mut pause: impl FnMut(usize),
) -> io::Result<()> {
    let attempts = attempts.max(1);
    for attempt in 1..attempts {
        if sandbox::classifier::remove_box_leaf(leaf).is_ok() {
            return Ok(());
        }
        pause(attempt);
    }
    // The last attempt is the return, not another pause: its refusal is
    // what the caller warns with.
    sandbox::classifier::remove_box_leaf(leaf)
}

/// The launcher behind a box's process: hakoniwa's child, or a box the box
/// launcher made (`MINIMALD_BOX_LAUNCHER=boxlaunch`, see
/// [`super::box_launcher`]). Each call goes to the one it holds.
#[expect(
    clippy::large_enum_variant,
    reason = "one per session, held for its life; a box would only add an allocation"
)]
pub(crate) enum LaunchBackend {
    /// A [`hakoniwa::Child`], as every box until the switch.
    Hakoniwa(SandboxBackend),
    /// A box of the box launcher's first slice.
    Boxlaunch(super::box_launcher::BoxlaunchBackend),
}

impl From<SandboxBackend> for LaunchBackend {
    fn from(backend: SandboxBackend) -> Self {
        Self::Hakoniwa(backend)
    }
}

impl ProcessBackend for LaunchBackend {
    fn container_pid(&self) -> u32 {
        match self {
            Self::Hakoniwa(b) => b.container_pid(),
            Self::Boxlaunch(b) => b.container_pid(),
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitReport>> {
        match self {
            Self::Hakoniwa(b) => b.try_wait(),
            Self::Boxlaunch(b) => b.try_wait(),
        }
    }

    fn wait(&mut self) -> io::Result<ExitReport> {
        match self {
            Self::Hakoniwa(b) => b.wait(),
            Self::Boxlaunch(b) => b.wait(),
        }
    }

    fn kill(&mut self) -> io::Result<()> {
        match self {
            Self::Hakoniwa(b) => b.kill(),
            Self::Boxlaunch(b) => b.kill(),
        }
    }

    fn log_exit(&self, reason: &ExitReason, killed: bool) {
        match self {
            Self::Hakoniwa(b) => b.log_exit(reason, killed),
            Self::Boxlaunch(b) => b.log_exit(reason, killed),
        }
    }

    fn box_init(&self) -> Option<(u32, u32)> {
        match self {
            Self::Hakoniwa(b) => b.box_init(),
            Self::Boxlaunch(b) => b.box_init(),
        }
    }

    fn stood_for(&self) -> Option<StoodFor> {
        match self {
            Self::Hakoniwa(b) => b.stood_for(),
            Self::Boxlaunch(b) => b.stood_for(),
        }
    }

    fn release_program(&mut self) {
        match self {
            Self::Hakoniwa(b) => b.release_program(),
            Self::Boxlaunch(b) => b.release_program(),
        }
    }
}

/// A launched session process: a sandboxed [`hakoniwa::Child`], or a box
/// the box launcher made.
pub(crate) type SandboxProcess = HostProcess<LaunchBackend>;
