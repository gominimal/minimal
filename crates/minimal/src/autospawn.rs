//! Starts the daemon the CLI talks to when it is not running, and waits for one to stop.
//! On targets with no daemon backend these are no-ops.

use std::io;
use std::path::Path;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::sync::mpsc;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::thread;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::{Duration, Instant};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use minvmd::lifecycle::Lifecycle;

/// Default timeout in seconds to wait for the UDS when spawning minvmd.
///
/// A cold VM boot takes about 22 to 28 s before the bridge socket accepts, and longer under host
/// load, so the default carries margin above minvmd's own READY wait. Override with
/// [`SPAWN_TIMEOUT_ENV`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
const DEFAULT_SPAWN_TIMEOUT_SECS: u64 = 75;

/// Environment variable overriding [`DEFAULT_SPAWN_TIMEOUT_SECS`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
const SPAWN_TIMEOUT_ENV: &str = "MINIMAL_SPAWN_TIMEOUT_SECS";

/// The minvmd UDS-readiness wait, overridable via [`SPAWN_TIMEOUT_ENV`]. A non-numeric, empty, or
/// zero value falls back to [`DEFAULT_SPAWN_TIMEOUT_SECS`], because zero gives the boot no window.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn spawn_timeout_secs() -> u64 {
    std::env::var(SPAWN_TIMEOUT_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&secs| secs > 0)
        .unwrap_or(DEFAULT_SPAWN_TIMEOUT_SECS)
}

/// How long the autospawn wait may run before the CLI shows a spinner. Warm boots connect in well
/// under this, and only a cold VM boot crosses it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const BOOT_SPINNER_DELAY: Duration = Duration::from_secs(2);

#[cfg(any(target_os = "macos", target_os = "linux"))]
const BOOT_NARRATION: &str = "Starting the Minimal VM (first run only, ~1 min)…";

/// The error for a failed or timed-out `minvmd run --detach`, built from minvmd's captured
/// `stderr`. A refusal over an unreadable audit log is kept whole and asks for its
/// `--quarantine-unreadable` step before a retry, because a bare retry meets the same refusal.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn boot_failure_error(stderr: &str) -> io::Error {
    // A retry meets the same refusal, so no retry advice follows it.
    if let Some(refusal) = state_refusal(stderr) {
        return io::Error::other(StateRefusal(refusal));
    }
    if stderr.contains(bep::UNREADABLE_AUDIT_LOG_REFUSAL) {
        return io::Error::other(format!(
            "the Minimal VM (minvmd) failed to start: {}\n\
             Do the `--quarantine-unreadable` step above, then re-run your command. \
             If it keeps failing, run `min bug` to collect a diagnostic bundle.",
            stderr.trim()
        ));
    }
    // The VM host daemon's own `Error:` label: `min` prints one `error:`.
    let detail = stderr.trim();
    let detail = detail.strip_prefix("Error: ").unwrap_or(detail);
    let stop = if detail.ends_with('.') { "" } else { "." };
    // A host without usable KVM fails on every retry, and the text names its own fix.
    if detail.contains("/dev/kvm") {
        return io::Error::other(format!(
            "the Minimal VM (minvmd) failed to start: {detail}{stop}"
        ));
    }
    io::Error::other(format!(
        "the Minimal VM (minvmd) failed to start: {detail}{stop} Re-run your command to \
         retry; if it keeps failing, run `min bug` to collect a diagnostic bundle."
    ))
}

/// A daemon's refusal of a box state that a newer build wrote, as the error that
/// [`ensure_daemon_running`] returns. Its text is the whole message, so a caller finds it with
/// [`is_state_refusal`] and adds no "failed to start" lead.
#[derive(Debug)]
pub struct StateRefusal(pub(crate) String);

impl std::fmt::Display for StateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StateRefusal {}

/// Whether `error` is a [`StateRefusal`].
pub fn is_state_refusal(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<StateRefusal>())
}

/// The refusal of a newer box state in a daemon's `stderr`, to the end of its line.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn state_refusal(stderr: &str) -> Option<String> {
    let at = stderr.rfind(boxes::store::NEWER_STATE_FORMAT_LEAD)?;
    let line = stderr[at..].lines().next()?;
    Some(line.trim_end().to_owned())
}

/// What a failed VM start adds when the VM provider is the default only because `/dev/kvm` runs
/// VMs ([`crate::hosts::vm_chosen_by_kvm`]). There is no fallback to the native provider, because
/// it would drop the VM's isolation.
#[cfg(any(test, target_os = "linux"))]
pub(crate) const VM_CHOSEN_BY_KVM_NOTE: &str = "min used the VM provider because /dev/kvm \
     can run VMs for you. To use the native provider instead, set MIN_PROVIDER=local or put \
     provider = \"local\" in config.toml.";

/// `error` with [`VM_CHOSEN_BY_KVM_NOTE`] on its own line after it.
#[cfg(any(test, target_os = "linux"))]
fn vm_chosen_by_kvm_error(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{error}\n{VM_CHOSEN_BY_KVM_NOTE}"))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const SG_ARGS_ENV: &str = "MIN_MINVMD_START_ARGS";

/// `sg` hands this to the user's login shell, which may be `fish` or `csh`, so it holds one
/// single-quoted word and nothing those shells read differently.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const SG_LINE: &str = "exec /bin/sh -c 'umask 077; eval \"exec minvmd $MIN_MINVMD_START_ARGS\"'";

/// With `sg`, the daemon starts under the `kvm` group, because this login began before the user
/// joined it and only a process that `sg` starts opens `/dev/kvm`. The owner-only umask keeps the
/// files the daemon creates under that group closed to its other members. `sg` runs in a session
/// of its own with no terminal, so an `sg` that wants the group's password fails at once and does
/// not wait behind the boot spinner.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn minvmd_command(args: &[std::ffi::OsString], sg: Option<&Path>) -> Command {
    let Some(sg) = sg else {
        let mut cmd = Command::new("minvmd");
        cmd.args(args);
        return cmd;
    };
    let mut quoted = std::ffi::OsString::new();
    for arg in args {
        if !quoted.is_empty() {
            quoted.push(" ");
        }
        quoted.push(sh_quote(arg));
    }
    let mut cmd = Command::new(sg);
    cmd.arg(crate::hosts::KVM_GROUP)
        .arg("-c")
        .arg(SG_LINE)
        .env(SG_ARGS_ENV, quoted);
    // SAFETY: `setsid` is async-signal-safe, and the closure allocates
    // nothing and touches no state of this process.
    unsafe {
        use std::os::unix::process::CommandExt as _;
        cmd.pre_exec(|| nix::unistd::setsid().map(drop).map_err(io::Error::from));
    }
    cmd
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn sh_quote(arg: &std::ffi::OsStr) -> std::ffi::OsString {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    let mut quoted = vec![b'\''];
    for &byte in arg.as_bytes() {
        if byte == b'\'' {
            quoted.extend_from_slice(b"'\\''");
        } else {
            quoted.push(byte);
        }
    }
    quoted.push(b'\'');
    std::ffi::OsString::from_vec(quoted)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const STOPPING_POLL_MS: u64 = 100;

/// Max time to wait for an in-progress `minvmd stop` (SIGTERM then SIGKILL, ~5 s).
#[cfg(any(target_os = "macos", target_os = "linux"))]
const STOPPING_WAIT_SECS: u64 = 6;

/// Max time to wait, after the daemon acknowledges a `Shutdown`, for the VM to finish going down:
/// the guest's connection drain (5 s grace), its poweroff, and the supervisor's state write.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const STOPPED_WAIT_SECS: u64 = 20;

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    AlreadyRunning,
    WaitForStopping,
    Spawn,
}

/// `Lifecycle` is `#[non_exhaustive]`, so any future state is treated as "spawn".
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn classify(lifecycle: Lifecycle) -> Decision {
    match lifecycle {
        Lifecycle::Running | Lifecycle::Starting => Decision::AlreadyRunning,
        Lifecycle::Stopping => Decision::WaitForStopping,
        Lifecycle::Stopped | Lifecycle::NotProvisioned => Decision::Spawn,
        _ => Decision::Spawn,
    }
}

/// Spawn `minvmd run --detach` unless minvmd is running or starting, waiting out a shutdown first.
/// The state is read through `effective_state`, so a dead daemon's leftovers read as `Stopped`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn ensure_minvmd_running(minimal_dir: Option<&Path>) -> io::Result<()> {
    let host_dir = crate::client::resolve_host_dir(minimal_dir, true)?;
    let state_dir = minvmd::state::StateDir::new(host_dir)?;

    match classify(state_dir.effective_state()?.lifecycle) {
        Decision::AlreadyRunning => {
            tracing::debug!("minvmd already running or starting");
            return Ok(());
        }
        Decision::WaitForStopping => {
            // Spawning while it is Stopping makes the new `minvmd run` bail on its own Stopping
            // guard and surface an opaque UDS timeout.
            tracing::info!("minvmd is stopping; waiting for it to finish");
            let deadline = Instant::now() + Duration::from_secs(STOPPING_WAIT_SECS);
            loop {
                thread::sleep(Duration::from_millis(STOPPING_POLL_MS));
                match classify(state_dir.effective_state()?.lifecycle) {
                    Decision::AlreadyRunning => return Ok(()),
                    Decision::Spawn => break,
                    Decision::WaitForStopping if Instant::now() >= deadline => {
                        return Err(io::Error::other(
                            "minvmd is still stopping after waiting; try again shortly",
                        ));
                    }
                    Decision::WaitForStopping => continue,
                }
            }
        }
        Decision::Spawn => {}
    }

    let timeout_secs = spawn_timeout_secs();
    tracing::debug!("spawning minvmd run --detach with timeout {timeout_secs}");
    let mut args: Vec<std::ffi::OsString> = Vec::new();
    // The daemon must bind the socket where this client will look for it.
    if let Some(dir) = minimal_dir {
        args.push("--minimal-state-dir".into());
        args.push(dir.into());
    }
    // A named VM must not spawn a second default VM. The default VM needs no flag.
    let vm = crate::client::vm_name();
    if vm != paths::DEFAULT_VM_NAME {
        args.push("--vm".into());
        args.push(vm.into());
    }
    args.extend(["run", "--detach", "--timeout"].map(Into::into));
    args.push(timeout_secs.to_string().into());
    let mut cmd = minvmd_command(&args, crate::hosts::kvm_group_start().as_deref());
    // minvmd adopts the trace context only with telemetry on.
    cmd.env(
        minimald_rpc::trace::TRACEPARENT_ENV,
        minimal_client::trace_context().traceparent(),
    );

    // `minvmd run --detach` blocks until the VM is serving, up to ~1 min on a cold first boot.
    // It runs on a thread so `.output()` keeps draining its pipes. The bar is TTY-gated by the
    // shared MultiProgress.
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(cmd.output());
    });
    let spinner_at = Instant::now() + BOOT_SPINNER_DELAY;
    let mut bar = None;
    let output = loop {
        match rx.recv_timeout(Duration::from_millis(STOPPING_POLL_MS)) {
            Ok(result) => break result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if bar.is_none() && Instant::now() >= spinner_at {
                    bar = Some(crate::client::add_wait_spinner_bar(BOOT_NARRATION));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err(io::Error::other("minvmd spawn thread ended unexpectedly"));
            }
        }
    };
    if let Some(bar) = bar {
        bar.finish_and_clear();
    }

    let output =
        output.map_err(|e| io::Error::new(e.kind(), format!("failed to spawn minvmd: {e}")))?;
    if !output.status.success() {
        return Err(boot_failure_error(&String::from_utf8_lossy(&output.stderr)));
    }

    tracing::debug!("minvmd spawned successfully");
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn ensure_minvmd_running(_minimal_dir: Option<&Path>) -> io::Result<()> {
    tracing::debug!("ensure_minvmd_running is a no-op on this platform");
    Ok(())
}

/// Wait for a shutting-down minvmd to reach a terminal lifecycle state.
///
/// The `Shutdown` RPC is acknowledged when the guest starts going down, before the state file reads
/// `Stopped`. Returning earlier would hand the next command a `Running` state whose VM is gone, and
/// it would connect to a dead bridge socket instead of spawning a fresh VM.
///
/// Reads via `effective_state`, so a supervisor that died without writing `Stopped` still resolves.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn wait_for_minvmd_stopped(minimal_dir: Option<&Path>) -> io::Result<()> {
    let host_dir = crate::client::resolve_host_dir(minimal_dir, true)?;
    let state_dir = minvmd::state::StateDir::new(host_dir)?;

    let deadline = Instant::now() + Duration::from_secs(STOPPED_WAIT_SECS);
    loop {
        if !state_dir.effective_state()?.lifecycle.is_active() {
            tracing::debug!("minvmd has stopped");
            return Ok(());
        }
        if Instant::now() >= deadline {
            // A bare `minvmd stop` forces the default VM down and leaves a named one wedged.
            let stop_hint = match crate::client::vm_name() {
                paths::DEFAULT_VM_NAME => "minvmd stop".to_owned(),
                vm => format!("minvmd --vm {vm} stop"),
            };
            return Err(io::Error::other(format!(
                "the VM is still shutting down after {STOPPED_WAIT_SECS}s; \
                 run `{stop_hint}` to force it down"
            )));
        }
        thread::sleep(Duration::from_millis(STOPPING_POLL_MS));
    }
}

/// Wait for the daemon the CLI talks to to finish shutting down. A native minimald has no
/// lifecycle file, so the wait is for its socket to stop accepting.
#[cfg(target_os = "macos")]
pub fn wait_for_daemon_stopped(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<()> {
    let _ = use_minvmd;
    wait_for_minvmd_stopped(minimal_dir)
}

#[cfg(target_os = "linux")]
pub fn wait_for_daemon_stopped(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<()> {
    if use_minvmd {
        return wait_for_minvmd_stopped(minimal_dir);
    }
    let sock = crate::client::resolve_socket_path(minimal_dir, false)
        .map_err(|e| io::Error::other(format!("resolving native minimald socket path: {e}")))?;
    // A daemon of this build closes its listener as soon as it answers `Shutdown`. An older one
    // keeps it bound through its connection drain, so the drain and a margin bound the wait.
    wait_for_minimald_unlistening(&sock, minimald_rpc::SHUTDOWN_DEPARTURE_WAIT)
}

/// Wait, bounded by `wait`, until the daemon's socket no longer accepts a connection. The socket
/// is `local-minimald<N>/ssh.sock`, which no minvmd bridge serves, so what answers there is the
/// daemon that was asked to stop.
#[cfg(target_os = "linux")]
fn wait_for_minimald_unlistening(socket_path: &Path, wait: Duration) -> io::Result<()> {
    let deadline = Instant::now() + wait;
    loop {
        if !minimald_socket_live(socket_path) {
            tracing::debug!("native minimald has stopped listening");
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "the daemon is still listening on {} after {}s; run `min host stop <host>` \
                 again, and if it still listens, end the minimald process",
                socket_path.display(),
                wait.as_secs()
            )));
        }
        thread::sleep(Duration::from_millis(STOPPING_POLL_MS));
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn wait_for_daemon_stopped(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<()> {
    let _ = (use_minvmd, minimal_dir);
    Ok(())
}

/// Ensure the daemon the CLI will talk to is running, spawning it if needed.
///
/// macOS always uses minvmd, because there is no native macOS minimald, and ignores the arguments.
/// Linux uses the native minimald unless `use_minvmd` is set.
#[cfg(target_os = "macos")]
pub fn ensure_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<()> {
    let _ = use_minvmd;
    ensure_minvmd_running(minimal_dir)
}

#[cfg(target_os = "linux")]
pub fn ensure_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<()> {
    if use_minvmd {
        return ensure_minvmd_running(minimal_dir).map_err(|error| {
            // A refusal is not a failed VM start, so the provider note does not apply.
            if !is_state_refusal(&error) && crate::hosts::vm_chosen_by_kvm() {
                vm_chosen_by_kvm_error(&error)
            } else {
                error
            }
        });
    }
    let sock = crate::client::resolve_socket_path(minimal_dir, false)
        .map_err(|e| io::Error::other(format!("resolving native minimald socket path: {e}")))?;
    ensure_minimald_running(&sock, minimal_dir)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn ensure_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<()> {
    let _ = (use_minvmd, minimal_dir);
    Ok(())
}

/// Whether the daemon the CLI talks to is currently up, for callers that must not spawn it, such
/// as `min host stop`. Each backend uses the probe its `ensure_*` counterpart gates its spawn on.
///
/// The answer is a point in time, so a caller must still handle a failed connect.
#[cfg(target_os = "macos")]
pub fn is_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<bool> {
    let _ = use_minvmd;
    is_minvmd_running(minimal_dir)
}

#[cfg(target_os = "linux")]
pub fn is_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<bool> {
    if use_minvmd {
        return is_minvmd_running(minimal_dir);
    }
    let sock = crate::client::resolve_socket_path(minimal_dir, false)
        .map_err(|e| io::Error::other(format!("resolving native minimald socket path: {e}")))?;
    Ok(minimald_socket_live(&sock))
}

/// With no backend to probe, reports "running" so the caller falls through to its connect.
/// Reporting "not running" would silently turn every such call into a no-op.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn is_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<bool> {
    let _ = (use_minvmd, minimal_dir);
    Ok(true)
}

/// Whether a minvmd-backed VM is up. A supervisor that died without writing `Stopped` leaves
/// `Running` behind, which `effective_state` reads as stopped.
///
/// `is_active` counts `Stopping` as running, so a `stop` rides out the shutdown.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn is_minvmd_running(minimal_dir: Option<&Path>) -> io::Result<bool> {
    let host_dir = crate::client::resolve_host_dir(minimal_dir, true)?;
    let state_dir = minvmd::state::StateDir::new(host_dir)?;
    Ok(state_dir.effective_state()?.lifecycle.is_active())
}

/// The native daemon is up exactly when its socket accepts a connection.
///
/// Only a missing socket file and a refused connection (the stale file a killed daemon leaves
/// behind) prove nothing is listening. Any other connect error, such as a path over `SUN_LEN` or a
/// directory that cannot be traversed, reads as live, so the caller's own connect surfaces the real
/// error.
///
/// The connect never waits, because a blocking connect to a listener with a full accept queue waits
/// without bound. Without waiting it answers would-block, which reads as live.
#[cfg(target_os = "linux")]
fn minimald_socket_live(socket_path: &Path) -> bool {
    match connect_without_waiting(socket_path) {
        Ok(_) => true,
        Err(e) => !matches!(
            e.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
        ),
    }
}

/// One connect to the Unix socket at `socket_path` that returns at once. The error is
/// `WouldBlock` when a listener's accept queue is full.
#[cfg(target_os = "linux")]
fn connect_without_waiting(socket_path: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
    use std::os::fd::AsRawFd as _;

    let addr = UnixAddr::new(socket_path)?;
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    connect(fd.as_raw_fd(), &addr)?;
    Ok(fd)
}

/// If the SSH socket is not accepting connections, spawn `minimald run --detach --instance-num 0`.
/// minimald daemonizes itself and returns only once it is listening.
#[cfg(target_os = "linux")]
fn ensure_minimald_running(socket_path: &Path, minimal_dir: Option<&Path>) -> io::Result<()> {
    if minimald_socket_live(socket_path) {
        tracing::debug!("native minimald already running (socket connectable)");
        return Ok(());
    }

    tracing::info!("spawning native minimald run --detach");
    // Without the override minimald defaults to `$XDG_STATE_HOME/minimal`, and the CLI would
    // connect to a different socket.
    let mut cmd = Command::new("minimald");
    if let Some(dir) = minimal_dir {
        cmd.arg("--minimal-state-dir").arg(dir);
    }
    let output = cmd
        .args(["run", "--detach", "--instance-num", "0"])
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("failed to spawn minimald: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if let Some(refusal) = state_refusal(&stderr) {
            return Err(boot_failure_error(&refusal));
        }
        return Err(io::Error::other(format!(
            "minimald run --detach failed: {stderr}"
        )));
    }
    tracing::info!("native minimald spawned successfully");
    Ok(())
}

#[cfg(test)]
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod tests {
    use super::{
        Decision, VM_CHOSEN_BY_KVM_NOTE, boot_failure_error, classify, is_daemon_running,
        vm_chosen_by_kvm_error, wait_for_minvmd_stopped,
    };
    use minvmd::lifecycle::Lifecycle;
    use minvmd::state::{State, StateDir};

    /// With no `sg`, `minvmd` starts directly. With one, it starts under
    /// the `kvm` group with an owner-only umask, through a fixed command
    /// line, and each argument is one quoted word of the variable.
    #[test]
    fn minvmd_starts_under_the_kvm_group_with_an_owner_only_umask() {
        use std::ffi::OsString;
        let args: Vec<OsString> = ["--minimal-state-dir", "/s/it's here", "run", "--detach"]
            .map(Into::into)
            .to_vec();
        let direct = super::minvmd_command(&args, None);
        assert_eq!(direct.get_program(), "minvmd");
        assert_eq!(direct.get_args().collect::<Vec<_>>(), args);
        let under = super::minvmd_command(&args, Some(std::path::Path::new("/usr/bin/sg")));
        assert_eq!(under.get_program(), "/usr/bin/sg");
        assert_eq!(
            under.get_args().collect::<Vec<_>>(),
            [
                "kvm",
                "-c",
                "exec /bin/sh -c 'umask 077; eval \"exec minvmd $MIN_MINVMD_START_ARGS\"'",
            ]
        );
        assert!(super::SG_LINE.contains(super::SG_ARGS_ENV));
        let quoted = under
            .get_envs()
            .find(|(name, _)| *name == super::SG_ARGS_ENV)
            .and_then(|(_, value)| value);
        assert_eq!(
            quoted,
            Some(std::ffi::OsStr::new(
                "'--minimal-state-dir' '/s/it'\\''s here' 'run' '--detach'"
            ))
        );
    }

    /// A state whose lifecycle is `l`, as a live supervisor would have left it.
    fn state_at(l: Lifecycle) -> State {
        State {
            lifecycle: l,
            vmm_pid: Some(999_999_999),
            started_at: Some(0),
            ..State::stopped()
        }
    }

    #[test]
    fn running_or_starting_needs_no_spawn() {
        assert_eq!(classify(Lifecycle::Running), Decision::AlreadyRunning);
        assert_eq!(classify(Lifecycle::Starting), Decision::AlreadyRunning);
    }

    #[test]
    fn stopped_or_not_provisioned_spawns() {
        assert_eq!(classify(Lifecycle::Stopped), Decision::Spawn);
        assert_eq!(classify(Lifecycle::NotProvisioned), Decision::Spawn);
    }

    #[test]
    fn stopping_waits_for_terminal_state() {
        assert_eq!(classify(Lifecycle::Stopping), Decision::WaitForStopping);
    }

    #[test]
    fn boot_failure_error_is_actionable() {
        let msg = boot_failure_error("timed out after 75s").to_string();
        assert!(msg.contains("minvmd"), "names the daemon: {msg}");
        assert!(
            msg.contains("min bug"),
            "points at the diagnostic bundle: {msg}"
        );
        assert!(msg.contains("Re-run"), "suggests retrying: {msg}");
    }

    #[test]
    fn a_vm_the_kvm_default_chose_says_so_when_it_fails() {
        assert_eq!(
            VM_CHOSEN_BY_KVM_NOTE,
            "min used the VM provider because /dev/kvm can run VMs for you. To use the \
             native \
             provider instead, set MIN_PROVIDER=local or put provider = \"local\" in config.toml."
        );
        let msg = vm_chosen_by_kvm_error(&boot_failure_error("timed out after 75s")).to_string();
        assert!(
            msg.starts_with("the Minimal VM (minvmd) failed to start: timed out after 75s."),
            "{msg}"
        );
        assert!(
            msg.ends_with(&format!("\n{VM_CHOSEN_BY_KVM_NOTE}")),
            "the note is its own last line: {msg}"
        );
    }

    #[test]
    fn boot_failure_error_for_a_state_refusal() {
        let refusal = format!(
            "{}/home/u/.local/state/minimal. That state has format version 2. This min reads \
             format version 1 or older, and it changed nothing. Install the newer min, then \
             run your command again.",
            boxes::store::NEWER_STATE_FORMAT_LEAD
        );
        let vm = format!("{refusal} That state is on the data volume /h/data.ext4.");
        for (stderr, want) in [
            (format!("Error: {vm}\n"), vm.as_str()),
            (format!("{refusal}\n"), refusal.as_str()),
        ] {
            let error = boot_failure_error(&stderr);
            assert!(super::is_state_refusal(&error), "{error}");
            let msg = error.to_string();
            assert_eq!(msg, want);
            assert!(!msg.contains("Re-run"), "{msg}");
            assert!(!msg.contains("min bug"), "{msg}");
        }
    }

    #[test]
    fn boot_failure_error_keeps_the_quarantine_step() {
        let stderr = format!(
            "Error: the detached supervisor exited during startup (exit status: 1).\n\
             {}\nTo move that segment into /a/quarantine and start, \
             run `bep serve` again with `--quarantine-unreadable`.\n",
            bep::UNREADABLE_AUDIT_LOG_REFUSAL
        );
        let msg = boot_failure_error(&stderr).to_string();
        assert!(msg.contains(bep::UNREADABLE_AUDIT_LOG_REFUSAL), "{msg}");
        assert!(
            msg.contains("run `bep serve` again with `--quarantine-unreadable`"),
            "{msg}"
        );
        assert!(!msg.contains("Re-run your command to retry"), "{msg}");
        assert!(msg.contains("min bug"), "{msg}");
    }

    #[test]
    fn boot_failure_without_kvm_has_one_period_and_no_retry() {
        let stderr = "Error: /dev/kvm not found: the KVM kernel module is not loaded or the \
                      host has no hardware virtualization. Load it (`modprobe kvm` plus \
                      `kvm_intel`/`kvm_amd`) or run on a KVM-capable host.\n";
        let msg = boot_failure_error(stderr).to_string();
        assert!(msg.ends_with("run on a KVM-capable host."), "{msg}");
        assert!(!msg.contains(".."), "{msg}");
        assert!(!msg.contains("Re-run your command"), "{msg}");
        assert!(!msg.contains("Error:"), "one error label: {msg}");
        let msg = boot_failure_error("the VM did not answer.\n").to_string();
        assert_eq!(
            msg,
            "the Minimal VM (minvmd) failed to start: the VM did not answer. Re-run your \
             command to retry; if it keeps failing, run `min bug` to collect a diagnostic \
             bundle."
        );
    }

    fn state_dir_for(minimal_dir: &std::path::Path) -> StateDir {
        StateDir::new(crate::client::resolve_host_dir(Some(minimal_dir), true).unwrap()).unwrap()
    }

    #[test]
    fn wait_returns_at_once_when_already_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        state_dir_for(tmp.path())
            .write_state(&State::stopped())
            .unwrap();
        wait_for_minvmd_stopped(Some(tmp.path())).expect("a stopped VM needs no waiting");
    }

    /// A supervisor that died without writing `Stopped` leaves `Running` behind but drops the alive
    /// lock. The wait must resolve it, not sit out its deadline.
    #[test]
    fn wait_resolves_stale_running_state_from_a_dead_supervisor() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = state_dir_for(tmp.path());
        state_dir
            .write_state(&State {
                lifecycle: Lifecycle::Running,
                vmm_pid: Some(999_999_999),
                started_at: Some(0),
                ..State::stopped()
            })
            .unwrap();
        wait_for_minvmd_stopped(Some(tmp.path())).expect("stale Running must resolve as stopped");
        assert_eq!(
            state_dir.read_state().unwrap().lifecycle,
            Lifecycle::Stopped
        );
    }

    #[test]
    fn minvmd_is_not_running_when_never_provisioned() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!is_daemon_running(true, Some(tmp.path())).unwrap());
    }

    #[test]
    fn minvmd_is_not_running_when_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        state_dir_for(tmp.path())
            .write_state(&State::stopped())
            .unwrap();
        assert!(!is_daemon_running(true, Some(tmp.path())).unwrap());
    }

    #[test]
    fn minvmd_is_not_running_on_stale_running_state_from_a_dead_supervisor() {
        let tmp = tempfile::tempdir().unwrap();
        state_dir_for(tmp.path())
            .write_state(&state_at(Lifecycle::Running))
            .unwrap();
        assert!(!is_daemon_running(true, Some(tmp.path())).unwrap());
    }

    #[test]
    fn minvmd_is_running_while_a_live_daemon_holds_the_alive_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = state_dir_for(tmp.path());
        state_dir
            .write_state(&state_at(Lifecycle::Running))
            .unwrap();
        let _alive = state_dir
            .try_acquire_alive_lock()
            .unwrap()
            .expect("the alive lock is free in a fresh state dir");
        assert!(is_daemon_running(true, Some(tmp.path())).unwrap());
    }

    #[test]
    fn minvmd_stopping_still_counts_as_running() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = state_dir_for(tmp.path());
        state_dir
            .write_state(&state_at(Lifecycle::Stopping))
            .unwrap();
        let _alive = state_dir
            .try_acquire_alive_lock()
            .unwrap()
            .expect("the alive lock is free in a fresh state dir");
        assert!(is_daemon_running(true, Some(tmp.path())).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_minimald_is_not_running_when_no_socket_exists() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!is_daemon_running(false, Some(tmp.path())).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_minimald_is_running_when_the_socket_accepts() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = crate::client::resolve_socket_path(Some(tmp.path()), false).unwrap();
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(is_daemon_running(false, Some(tmp.path())).unwrap());
    }

    /// A crashed minimald leaves its socket file behind, because `UnixListener` does not unlink on
    /// drop and neither does SIGKILL.
    #[cfg(target_os = "linux")]
    #[test]
    fn native_minimald_is_not_running_when_the_socket_file_is_stale() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = crate::client::resolve_socket_path(Some(tmp.path()), false).unwrap();
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        assert!(
            sock.exists(),
            "the stale socket file must outlive its daemon"
        );
        assert!(!is_daemon_running(false, Some(tmp.path())).unwrap());
    }

    /// A path past `SUN_LEN` (a long `--minimal-dir`) leaves liveness unknown, which must not read
    /// as "not running".
    #[cfg(target_os = "linux")]
    #[test]
    fn native_minimald_unknown_liveness_defers_to_the_callers_connect() {
        let tmp = tempfile::tempdir().unwrap();
        let long = tmp.path().join("d".repeat(120));
        std::fs::create_dir_all(&long).unwrap();
        let sock = crate::client::resolve_socket_path(Some(&long), false).unwrap();
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        assert!(
            std::os::unix::net::UnixStream::connect(&sock)
                .unwrap_err()
                .kind()
                != std::io::ErrorKind::NotFound,
            "this test is only meaningful while the path is rejected for its length"
        );
        assert!(is_daemon_running(false, Some(&long)).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_stop_waits_until_the_socket_stops_accepting() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("ssh.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let closed_after = std::time::Duration::from_millis(400);
        std::thread::spawn(move || {
            std::thread::sleep(closed_after);
            drop(listener);
        });

        let started = std::time::Instant::now();
        super::wait_for_minimald_unlistening(&sock, std::time::Duration::from_secs(5))
            .expect("the wait ends once the listener closes");
        let waited = started.elapsed();
        assert!(
            waited >= closed_after,
            "returned after {waited:?}, while the socket still accepted"
        );
        assert!(
            waited < std::time::Duration::from_secs(3),
            "kept waiting {waited:?} after the listener closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_stop_wait_returns_at_once_on_a_refusing_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("ssh.sock");
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        let started = std::time::Instant::now();
        super::wait_for_minimald_unlistening(&sock, std::time::Duration::from_secs(5)).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_stop_wait_is_bounded_and_reports_a_daemon_still_listening() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("ssh.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let wait = std::time::Duration::from_millis(300);
        let started = std::time::Instant::now();
        let err = super::wait_for_minimald_unlistening(&sock, wait)
            .expect_err("a socket that still accepts is not a stopped daemon");
        assert!(started.elapsed() >= wait);
        assert!(
            err.to_string().contains("still listening"),
            "the error names the cause: {err}"
        );
        assert!(
            err.to_string().contains("run `min host stop <host>`"),
            "the error names a next step: {err}"
        );
    }

    /// A full accept queue reads as live at once, where a blocking connect would wait.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_liveness_probe_does_not_wait_on_a_full_accept_queue() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("ssh.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        nix::sys::socket::listen(
            &listener,
            nix::sys::socket::Backlog::new(0).expect("a zero backlog"),
        )
        .expect("shrink the backlog");
        let mut held = Vec::new();
        loop {
            match super::connect_without_waiting(&sock) {
                Ok(connection) => {
                    held.push(connection);
                    assert!(held.len() < 64, "the accept queue never filled");
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("filling the accept queue: {err}"),
            }
        }

        // A probe that waited would not come back, so it runs on a thread with a bounded wait.
        let (answer, answered) = std::sync::mpsc::channel();
        let probed = sock.clone();
        std::thread::spawn(move || {
            let _ = answer.send(super::minimald_socket_live(&probed));
        });
        let live = answered
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the probe returns although the accept queue is full");
        assert!(
            live,
            "a listener with a full accept queue is still a daemon"
        );

        let wait = std::time::Duration::from_millis(300);
        let started = std::time::Instant::now();
        super::wait_for_minimald_unlistening(&sock, wait)
            .expect_err("a listener with a full accept queue has not stopped");
        assert!(started.elapsed() < std::time::Duration::from_secs(3));

        drop(listener);
        assert!(!super::minimald_socket_live(&sock));
    }
}
