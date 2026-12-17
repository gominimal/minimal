//! The process backends: waiting on, signalling and accounting for a box's process.

use super::*;

/// How a box process ended, as `hakoniwa` accounts for it.
///
/// The exit code alone cannot say whether a box ended or was killed: a clean `exit 0` and a
/// SIGKILL both close every slave fd and surface on the master as the same `EIO`.
#[derive(Debug, Clone)]
pub(crate) struct ExitReason {
    /// The inner process's own status when it exited normally, or `125` when the container
    /// itself failed or was signalled.
    pub(crate) code: i32,
    /// `Some(status)` when the inner process exited on its own, `None` when it was signalled or
    /// the container failed.
    pub(crate) exit_code: Option<i32>,
    /// E.g. `container received signal SIGKILL` or `process(/usr/bin/bash) exited with code 0`.
    /// Shown to the user verbatim when the end was abnormal.
    pub(crate) reason: String,
}

impl ExitReason {
    /// Whether the process was signalled or the container failed. This is `hakoniwa`'s
    /// `exit_code: None`, which it sets on its `received signal` path and on the `new_failure`
    /// path behind a container-level SIGKILL.
    pub(crate) fn is_abnormal(&self) -> bool {
        self.exit_code.is_none()
    }
}

/// A handle to a launched box process, real or a test double. `try_wait` and `wait` reduce
/// the exit status to a portable code and [`Self::exit_reason`] carries the rest.
pub(crate) trait BoxProcess: Send + 'static {
    /// Returns the PID of hakoniwa's container supervisor, not of the shell it exec'd.
    ///
    /// The supervisor unshared the sandbox's namespaces itself, so this is a valid handle for
    /// all of them except the PID namespace, which it created for its children without
    /// entering. Use [`Host::session_leader_pid`](Host::session_leader_pid) for the shell's own
    /// PID, see [`crate::nsenter`].
    fn container_pid(&self) -> u32;
    /// Returns `Some(code)` if the process has exited, `None` if still running.
    fn try_wait(&mut self) -> io::Result<Option<i32>>;
    /// Blocks until the process exits, returning its exit code.
    fn wait(&mut self) -> io::Result<i32>;
    /// Sends a kill signal to the process.
    fn kill(&mut self) -> io::Result<()>;
    /// `None` until [`Self::try_wait`] has returned `Some` or [`Self::wait`] has returned.
    fn exit_reason(&self) -> Option<ExitReason>;
    /// The box's first process and the parent it must still have, for a box
    /// whose launcher's supervisor stays outside the box's PID namespace
    /// (the box launcher's): a stop reads the box's namespace from the first
    /// process ([`BoxProcesses::of_box`]). `None` where the namespace is the
    /// one [`Self::container_pid`]'s children run in (hakoniwa's).
    fn box_init(&self) -> Option<(u32, u32)> {
        None
    }
    /// Lets the box's program start, for a box whose launcher holds the
    /// program at a gate of the launch's own (the box launcher's held gate,
    /// for a program the spec names). The host calls it where it opens
    /// [`Launched::program_gate`](super::Launched), on the box actor's word.
    /// Nothing to do for a box held by that gate alone.
    fn release_program(&mut self) {}
}

/// A backend's answer to a reap.
pub(crate) struct ExitReport {
    pub(super) code: i32,
    /// Cached on the first reap.
    pub(super) reason: ExitReason,
}

/// The part of a [`BoxProcess`] that differs between the real sandboxed child and the test
/// double.
pub(crate) trait ProcessBackend: Send + 'static {
    fn container_pid(&self) -> u32;
    /// `Ok(None)` while the process runs.
    fn try_wait(&mut self) -> io::Result<Option<ExitReport>>;
    fn wait(&mut self) -> io::Result<ExitReport>;
    fn kill(&mut self) -> io::Result<()>;
    /// Logs the backend's account of an observed exit, `killed` saying whether the daemon itself
    /// had killed the process (see [`exit_log_level`]). Called once per box by
    /// [`HostProcess::record_exit`].
    fn log_exit(&self, _reason: &ExitReason, _killed: bool) {}
    /// See [`BoxProcess::box_init`]; `None` unless the backend says.
    fn box_init(&self) -> Option<(u32, u32)> {
        None
    }
    /// See [`BoxProcess::release_program`]; nothing unless the backend holds
    /// the program itself.
    fn release_program(&mut self) {}
}

/// The level a box's exit is logged at.
///
/// An exit the process made on its own (`exit_code` is `Some`) is info whatever its code, even
/// when a kill was sent, because the process ended before the kill reached it.
///
/// An abnormal end (`exit_code` is `None`) is a warning unless the daemon ended the box itself,
/// which is debug. A daemon kill reaps as `container received signal SIGKILL` with code 125,
/// the same account an out-of-memory kill gives, so the decision rests on `killed`, which is
/// set only when [`BoxProcess::kill`] sent the kill.
pub(super) fn exit_log_level(reason: &ExitReason, killed: bool) -> tracing::Level {
    if !reason.is_abnormal() {
        tracing::Level::INFO
    } else if killed {
        tracing::Level::DEBUG
    } else {
        tracing::Level::WARN
    }
}

/// The [`BoxProcess`] implementation, generic over the backend that owns the child. Caches the
/// exit reason at the first reap.
pub(crate) struct HostProcess<B: ProcessBackend> {
    backend: B,
    exit: Option<ExitReason>,
    /// Set when [`BoxProcess::kill`] sends the kill to a process not yet seen to exit.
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

    /// Caches and logs on the first reap only: the child caches its own status, so a `wait`
    /// after a `try_wait` that saw the death would otherwise log it twice.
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
        // A process that already ended, on its own or by an outside SIGKILL such as an
        // out-of-memory kill, stays a zombie until reaped, and kill(2) on a zombie succeeds.
        // Marking `killed` then would log that exit as one the daemon asked for, so reap
        // without blocking first.
        //
        // The check and the kill are not atomic. A process that ends between them is marked
        // `killed` and its exit logs at debug, because the reap does not report who sent the
        // SIGKILL.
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

    fn release_program(&mut self) {
        self.backend.release_program();
    }
}

/// The real sandboxed child backend: a [`hakoniwa::Child`].
pub(crate) struct SandboxBackend {
    pub(super) child: hakoniwa::Child,
    /// Removed when this backend, and so the box's last process, is dropped.
    pub(super) leaf: Option<sandbox::config::ClassifierLeaf>,
    /// Where the init the box's program runs under reports the signal that ended the program.
    /// `None` for a box whose first process is its program itself.
    pub(super) init_end: Option<std::path::PathBuf>,
}

impl SandboxBackend {
    /// A program under the init ends the init with `_exit(128 + n)` when signal `n` ended it,
    /// which reads as an exit the program made. The init's report says it was the signal, so
    /// the account is a signal's and `exit_code` is `None`.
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

/// An exit of `128 + n` with signal `n` reported by the init is the signal's end, not the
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

/// The signal the box's init reported in `path` as `signal <n>`. `None` when the file is missing
/// or empty.
///
/// The file is in the box's `/run`, which the box's program can write, so it is untrusted: a
/// symbolic link is not followed, the open does not wait on a FIFO, anything but a regular file
/// is refused, and at most [`INIT_END_REPORT_MAX`] bytes are read.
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
    // Only a signal Linux has, so a number the box made up never stands in for an exit code.
    (1..=libc::SIGRTMAX()).contains(&signal).then_some(signal)
}

/// `signal <n>` and a newline fit with room to spare.
const INIT_END_REPORT_MAX: u64 = 32;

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
        // The master's `EIO` beats the loop's `try_wait` poll to every ordinary exit, so this
        // is the reap that usually fires.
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

    fn log_exit(&self, reason: &ExitReason, killed: bool) {
        let level = exit_log_level(reason, killed);
        // A non-zero exit keeps its text at info so a search for it finds every one.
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
    /// A [`hakoniwa::Child`] does not terminate when dropped, so without the kill a host that
    /// never reaped its process would orphan the sandbox and leave a leaf with a process in it.
    ///
    /// On the ordinary paths the kill and wait are no-ops: `mainloop` reaps the process before
    /// it returns and `hakoniwa` caches the status. They matter when the loop future is
    /// aborted.
    fn drop(&mut self) {
        let Some(leaf) = self.leaf.take() else {
            return;
        };
        // A process that already exited fails the kill with `ESRCH` but still needs reaping.
        if let Err(e) = self.child.kill() {
            tracing::warn!(error = %e, "killing session process at teardown");
        }
        if let Err(e) = self.child.wait() {
            tracing::warn!(error = %e, "reaping session process at teardown");
        }
        // A SIGKILLed box's cgroup can refuse its `rmdir` with `EBUSY` for a few milliseconds
        // after the reap while the kernel empties it, so the removal is retried briefly. A leaf
        // that still refuses is warned about and left as an empty directory, which is swept at
        // the next daemon start.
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

/// One first try plus four retries.
pub(super) const DROP_LEAF_REMOVAL_ATTEMPTS: usize = 5;

/// Long enough for the kernel to finish emptying a just-killed cgroup, 4 x 20 ms after the first
/// refusal.
pub(super) const DROP_LEAF_REMOVAL_PAUSE: std::time::Duration =
    std::time::Duration::from_millis(20);

/// Removes the box's leaf, retrying while a just-reaped box's cgroup may still answer `EBUSY`.
/// The last refusal is returned for the caller to warn with.
///
/// `pause` is called with the number of the attempt that just failed, before the next try.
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
    /// A box of the box launcher.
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
