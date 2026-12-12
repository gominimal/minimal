//! Auto-spawn logic for minvmd (R4.5).
//!
//! Before connecting to the minvmd UDS, the CLI reads the minvmd state. If it is
//! not running it spawns `minvmd run --detach` and waits (with a timeout) for the
//! UDS to become available. This runs on both macOS (Hypervisor.framework) and
//! Linux (KVM); on any other target it is a no-op.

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

/// Default timeout in seconds to wait for the UDS when spawning minvmd (R4.5).
///
/// A cold VM boot (kernel bring-up + the in-VM minimald init: mount,
/// pivot_root, networking) was observed at ~22–28s before the bridge socket
/// accepts, and is slower under host load, so the default carries margin above
/// minvmd's own READY wait. This is an upper bound — the spawn returns as soon
/// as the UDS is ready — so it only costs time on a genuinely slow/failed boot.
/// Override with [`SPAWN_TIMEOUT_ENV`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
const DEFAULT_SPAWN_TIMEOUT_SECS: u64 = 75;

/// Environment variable overriding [`DEFAULT_SPAWN_TIMEOUT_SECS`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
const SPAWN_TIMEOUT_ENV: &str = "MINIMAL_SPAWN_TIMEOUT_SECS";

/// The minvmd UDS-readiness wait, overridable via [`SPAWN_TIMEOUT_ENV`]. A
/// non-numeric, empty, or zero value falls back to [`DEFAULT_SPAWN_TIMEOUT_SECS`]
/// — a zero timeout would give the boot no readiness window.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn spawn_timeout_secs() -> u64 {
    std::env::var(SPAWN_TIMEOUT_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&secs| secs > 0)
        .unwrap_or(DEFAULT_SPAWN_TIMEOUT_SECS)
}

/// How long the autospawn wait may run before the CLI narrates it with a
/// spinner. Warm boots and session starts connect in well under this and stay
/// silent; only a cold VM boot (observed ~22–28 s; up to ~1 min under host
/// load) crosses the threshold and shows the narration line.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const BOOT_SPINNER_DELAY: Duration = Duration::from_secs(2);

/// The narration shown once the autospawn wait crosses [`BOOT_SPINNER_DELAY`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
const BOOT_NARRATION: &str = "Starting the Minimal VM (first run only, ~1 min)…";

/// The actionable error for a failed or timed-out `minvmd run --detach`: it
/// names the daemon, tells the user to retry, and points at `min bug` for a
/// diagnostic bundle. `stderr` is minvmd's own captured failure output.
/// When it carries the proxy's refusal over an unreadable audit log, the
/// error keeps that whole refusal, with its `--quarantine-unreadable` step,
/// and asks for that step before a retry: a bare retry meets the same
/// refusal.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn boot_failure_error(stderr: &str) -> io::Error {
    // A newer build wrote the box state: the refusal is the whole error.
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
    // A host without usable KVM fails the same way on every retry, and the
    // text names its own fix, so no retry advice follows it.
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

/// A daemon's refusal of a box state that a newer build wrote, as the
/// error that [`ensure_daemon_running`] returns. Its text is the whole
/// message for the user. [`is_state_refusal`] finds it, so that a caller
/// adds no "failed to start" lead in front of it: the daemon refused on
/// purpose and changed nothing.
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

/// The refusal of a newer box state in a daemon's `stderr`, from its first
/// word to the end of its line. minvmd and the native minimald both print it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn state_refusal(stderr: &str) -> Option<String> {
    let at = stderr.rfind(boxes::store::NEWER_STATE_FORMAT_LEAD)?;
    let line = stderr[at..].lines().next()?;
    Some(line.trim_end().to_owned())
}

/// What a failed VM start adds when the VM provider is the default only
/// because `/dev/kvm` runs VMs ([`crate::hosts::vm_chosen_by_kvm`]): why
/// the VM was chosen, and how to keep the native provider. No fallback to
/// the native provider is made for the person: it would drop the VM's
/// isolation without asking.
#[cfg(any(test, target_os = "linux"))]
pub(crate) const VM_CHOSEN_BY_KVM_NOTE: &str = "min used the VM provider because /dev/kvm \
     can run VMs for you. To use the native provider instead, set MIN_PROVIDER=local or put \
     provider = \"local\" in config.toml.";

/// `error` with [`VM_CHOSEN_BY_KVM_NOTE`] on its own line after it.
#[cfg(any(test, target_os = "linux"))]
fn vm_chosen_by_kvm_error(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{error}\n{VM_CHOSEN_BY_KVM_NOTE}"))
}

/// The variable that carries the quoted arguments of `minvmd` to the
/// command line of [`SG_LINE`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
const SG_ARGS_ENV: &str = "MIN_MINVMD_START_ARGS";

/// The command line `sg` runs. `sg` hands it to the user's login shell,
/// which may be `fish` or `csh`, so it holds one single-quoted word and
/// nothing those shells read differently. `/bin/sh` then sets the umask
/// and reads the arguments from [`SG_ARGS_ENV`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
const SG_LINE: &str = "exec /bin/sh -c 'umask 077; eval \"exec minvmd $MIN_MINVMD_START_ARGS\"'";

/// The command that starts `minvmd` with `args`. With `sg`, the path of the
/// `sg` program, the daemon starts under the `kvm` group: this login began
/// before the user joined the group, so only a process that `sg` starts
/// opens `/dev/kvm` ([`crate::hosts::kvm_group_start`]). `sg` makes `kvm`
/// the daemon's primary group, so each file the daemon creates carries that
/// group. The owner-only umask keeps every such file closed to the group's
/// other members. `sg` runs in a session of its own, with no terminal, so
/// an `sg` that wants the group's password fails at once and does not wait
/// on the terminal behind the boot spinner.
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

/// `arg` as one word of a POSIX shell command: in single quotes, with each
/// single quote of its own written as `'\''`.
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

/// Poll interval while waiting for a shutting-down minvmd to reach a terminal
/// state before deciding whether to spawn.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const STOPPING_POLL_MS: u64 = 100;

/// Max time to wait for an in-progress `minvmd stop` (SIGTERM → SIGKILL, ~5 s)
/// to finish before giving up with a clear error.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const STOPPING_WAIT_SECS: u64 = 6;

/// Max time to wait, after the daemon acknowledges a `Shutdown`, for the VM to
/// finish going down. Covers the guest's connection drain (5 s grace), its
/// poweroff, and the supervisor's state write.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const STOPPED_WAIT_SECS: u64 = 20;

/// What to do given the lifecycle read from the minvmd state.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    /// minvmd is already up (or coming up); nothing to do.
    AlreadyRunning,
    /// minvmd is shutting down; wait for it to reach a terminal state first.
    WaitForStopping,
    /// minvmd is not running; spawn it.
    Spawn,
}

/// Pure mapping from a lifecycle state to the action the CLI should take. Kept
/// separate from the I/O so it can be exhaustively unit-tested. `Lifecycle` is
/// `#[non_exhaustive]`, so any future state is treated conservatively as "spawn".
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn classify(lifecycle: Lifecycle) -> Decision {
    match lifecycle {
        Lifecycle::Running | Lifecycle::Starting => Decision::AlreadyRunning,
        Lifecycle::Stopping => Decision::WaitForStopping,
        Lifecycle::Stopped | Lifecycle::NotProvisioned => Decision::Spawn,
        _ => Decision::Spawn,
    }
}

/// Check whether minvmd needs to be spawned, and spawn it if necessary (R4.5).
///
/// - Reads the minvmd state from `minvmd.toml`, via `effective_state` so a
///   dead daemon's leftovers read as `Stopped` rather than wedging the CLI.
/// - If already running/starting, returns immediately.
/// - If stopping, waits for the shutdown to finish, then spawns.
/// - Otherwise spawns `minvmd run --detach` with a timeout.
///
/// On targets with no minvmd backend this is a no-op (see below).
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
            // `minvmd stop` can take up to ~5 s (SIGTERM → SIGKILL escalation),
            // so a fixed short sleep usually leaves the daemon still Stopping.
            // Spawning then would make the new `minvmd run` bail on its own
            // Stopping guard, surfacing an opaque 8 s UDS timeout. Instead poll
            // until it reaches a terminal state, re-reading on each tick.
            tracing::info!("minvmd is stopping; waiting for it to finish");
            let deadline = Instant::now() + Duration::from_secs(STOPPING_WAIT_SECS);
            loop {
                thread::sleep(Duration::from_millis(STOPPING_POLL_MS));
                match classify(state_dir.effective_state()?.lifecycle) {
                    // Something else restarted it in the meantime.
                    Decision::AlreadyRunning => return Ok(()),
                    // Shutdown completed; fall through to spawn.
                    Decision::Spawn => break,
                    Decision::WaitForStopping if Instant::now() >= deadline => {
                        return Err(io::Error::other(
                            "minvmd is still stopping after waiting; try again shortly",
                        ));
                    }
                    // Still stopping; keep polling.
                    Decision::WaitForStopping => continue,
                }
            }
        }
        Decision::Spawn => {
            // Not running; will spawn below.
        }
    }

    // Not running; spawn minvmd run --detach with timeout (R4.5).
    let timeout_secs = spawn_timeout_secs();
    tracing::debug!("spawning minvmd run --detach with timeout {timeout_secs}");
    let mut args: Vec<std::ffi::OsString> = Vec::new();
    // Forward the state-dir override so the daemon binds the socket where
    // this client will look for it.
    if let Some(dir) = minimal_dir {
        args.push("--minimal-state-dir".into());
        args.push(dir.into());
    }
    // Forward the VM name too, so the daemon this spawns serves the same
    // named VM this client resolved its state dir and socket under
    // (NET-052). The default VM needs no flag — its paths are unchanged
    // (NET-053) — and a named one must not spawn a second default VM.
    let vm = crate::client::vm_name();
    if vm != paths::DEFAULT_VM_NAME {
        args.push("--vm".into());
        args.push(vm.into());
    }
    args.extend(["run", "--detach", "--timeout"].map(Into::into));
    args.push(timeout_secs.to_string().into());
    let mut cmd = minvmd_command(&args, crate::hosts::kvm_group_start().as_deref());
    // The CLI's trace context, so the minvmd it starts (and, through the
    // supervisor and the guest boot line, the VM it boots) joins this
    // invocation's trace. minvmd adopts it only with telemetry on.
    cmd.env(
        minimald_rpc::trace::TRACEPARENT_ENV,
        minimal_client::trace_context().traceparent(),
    );

    // `minvmd run --detach` blocks until the VM is serving (or times out): a
    // cold first boot can sit here for up to ~1 min. Run it on a thread (so
    // `.output()` keeps draining its pipes) and narrate the wait with a spinner
    // once it crosses BOOT_SPINNER_DELAY — a warm boot finishes first and stays
    // quiet, and the bar is TTY-gated by the shared MultiProgress.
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
    // Clear the spinner before the outcome (Ok connect, or the error below)
    // surfaces, so the narration line does not linger above it.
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

/// On targets without a minvmd backend (e.g. Windows), auto-spawn is a no-op.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn ensure_minvmd_running(_minimal_dir: Option<&Path>) -> io::Result<()> {
    tracing::debug!("ensure_minvmd_running is a no-op on this platform");
    Ok(())
}

/// Wait for a shutting-down minvmd to reach a terminal lifecycle state.
///
/// The `Shutdown` RPC is acknowledged when the guest *starts* going down: the
/// daemon still has to drain its connections and power the VM off, and the
/// supervisor has to reap the VMM child, before the state file reads `Stopped`.
/// Returning to the user before then hands the next command a `Running` state
/// whose VM is already gone — it would connect to a dead bridge socket instead
/// of spawning a fresh VM (#730).
///
/// Reads via `effective_state`, so a supervisor that died without writing
/// `Stopped` still resolves rather than pinning the wait to its deadline.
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
            // The hint must name the VM this command was driving: a bare
            // `minvmd stop` forces the *default* VM down and leaves a named
            // one wedged (NET-052).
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

/// Wait for the daemon the CLI talks to to finish shutting down. The minvmd
/// backend has a VM to tear down, and its lifecycle state to observe. A native
/// minimald has no lifecycle file, so the wait is for its socket to stop
/// accepting: until then the next command would connect to the departing
/// daemon instead of starting a fresh one.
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
    // A daemon of this build closes its listener as soon as it answers
    // `Shutdown`; an older one keeps it bound through its connection drain,
    // so the drain and a margin bound the wait.
    wait_for_minimald_unlistening(&sock, minimald_rpc::SHUTDOWN_DEPARTURE_WAIT)
}

/// Linux native (DM2): wait, bounded by `wait`, until the daemon's socket no
/// longer accepts a connection ([`minimald_socket_live`] reads it as not
/// running). The socket is `local-minimald<N>/ssh.sock`, which no minvmd
/// bridge serves (the two backends own distinct host dirs), so what answers
/// there is the daemon that was asked to stop.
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
/// Backend selection:
/// - macOS: always via minvmd (libkrun/Hypervisor.framework; there is no native
///   macOS minimald). `use_minvmd`/`minimal_dir` are ignored.
/// - Linux: native minimald on the host (DM2) by default; the minvmd microVM
///   (DM1) when `use_minvmd` is set.
#[cfg(target_os = "macos")]
pub fn ensure_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<()> {
    let _ = use_minvmd;
    ensure_minvmd_running(minimal_dir)
}

#[cfg(target_os = "linux")]
pub fn ensure_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<()> {
    if use_minvmd {
        return ensure_minvmd_running(minimal_dir).map_err(|error| {
            // A refusal is not a failed VM start, so the provider note
            // does not apply to it.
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

/// On targets without an auto-spawn backend, this is a no-op.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn ensure_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<()> {
    let _ = (use_minvmd, minimal_dir);
    Ok(())
}

/// Whether the daemon the CLI talks to is currently up — the question
/// [`ensure_daemon_running`] answers before deciding to spawn, exposed for
/// callers that must *not* spawn. `min host stop` is the case: without this it can
/// only discover an already-down daemon by failing to connect to it, which is a
/// connect error (or, against a stale socket, a timeout) for what is really the
/// goal state.
///
/// Backend selection mirrors [`ensure_daemon_running`] exactly, and each backend
/// uses the same probe its `ensure_*` counterpart gates its spawn on, so the two
/// cannot disagree about what "running" means.
///
/// This is a point-in-time answer, not a lease: the daemon can go down between
/// the probe and the caller's connect. Callers must still handle a failed
/// connect — this only keeps the *expected* case off that path.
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

/// With no backend to probe, report "running" so the caller falls through to its
/// connect and surfaces whatever that says — the behaviour before this probe
/// existed. Claiming "not running" here would silently turn every such call into
/// a no-op on a platform we cannot actually observe.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn is_daemon_running(use_minvmd: bool, minimal_dir: Option<&Path>) -> io::Result<bool> {
    let _ = (use_minvmd, minimal_dir);
    Ok(true)
}

/// Whether a minvmd-backed VM is up. Read through `effective_state`, like the
/// rest of this module: a supervisor that died without writing `Stopped` leaves
/// `Running` behind, and that is a stopped VM, not a reachable one.
///
/// `is_active` counts `Stopping` as running: a VM mid-shutdown still holds the
/// socket, and a `stop` against it should ride out that shutdown rather than
/// return as though the VM were already down.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn is_minvmd_running(minimal_dir: Option<&Path>) -> io::Result<bool> {
    let host_dir = crate::client::resolve_host_dir(minimal_dir, true)?;
    let state_dir = minvmd::state::StateDir::new(host_dir)?;
    Ok(state_dir.effective_state()?.lifecycle.is_active())
}

/// Linux native (DM2): the daemon is up exactly when its socket accepts a
/// connection. There is no lifecycle file for this backend — minimald owns the
/// socket for its whole lifetime, so reachability *is* the liveness signal.
///
/// Only two failures *prove* nothing is listening: a missing socket file, and a
/// refused connection (the stale file a killed daemon leaves behind — nothing
/// unlinks it). Every other connect error — a path over `SUN_LEN`, a directory
/// we cannot traverse — means we could not tell, and is deliberately reported as
/// live: the caller then attempts its own connect and surfaces the real error,
/// instead of this probe converting a broken socket path into a confident (and
/// wrong) "the daemon is not running".
///
/// The connect never waits. A listener whose accept queue is full would make
/// a blocking connect wait for room, without a bound; asked without waiting,
/// it answers would-block, which is a listener and so reads as live.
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

/// One connect to the Unix socket at `socket_path` that returns at once: the
/// connection, or the error, which is `WouldBlock` when a listener is there
/// and its accept queue is full.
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

/// Linux native (DM2): if the SSH socket is not already accepting connections,
/// spawn `minimald run --detach --instance-num 0`. minimald daemonizes itself
/// (setsid) and only returns once it is listening, so this fail-fasts on a
/// non-zero exit.
#[cfg(target_os = "linux")]
fn ensure_minimald_running(socket_path: &Path, minimal_dir: Option<&Path>) -> io::Result<()> {
    if minimald_socket_live(socket_path) {
        tracing::debug!("native minimald already running (socket connectable)");
        return Ok(());
    }

    tracing::info!("spawning native minimald run --detach");
    // Forward the state-dir override so the spawned daemon binds the same socket
    // `resolve_socket_path` resolved above; otherwise minimald would default to
    // `$XDG_STATE_HOME/minimal` and the CLI would later connect to the override
    // socket and fail. minimald's flag is `--minimal-state-dir`.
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

    /// A failed/timed-out boot must surface an actionable error: it names the
    /// daemon, tells the user to retry, and points at `min bug`.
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

    /// D1229: minvmd's report of the proxy's unreadable audit log refusal
    /// reaches the user whole, with the step that names the flag.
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

    /// A daemon that refuses a newer box state: min prints the refusal as
    /// the error, from the VM and from the native minimald alike, with no
    /// retry advice.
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

    /// A host without KVM: one period after the VM's text, which ends in
    /// one, and no retry advice, which cannot help.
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
        // Another failure keeps the retry advice, after one period.
        let msg = boot_failure_error("the VM did not answer.\n").to_string();
        assert_eq!(
            msg,
            "the Minimal VM (minvmd) failed to start: the VM did not answer. Re-run your \
             command to retry; if it keeps failing, run `min bug` to collect a diagnostic \
             bundle."
        );
    }

    /// The state dir a `--minimal-dir` override resolves to.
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

    /// A supervisor that died without writing `Stopped` leaves `Running` behind
    /// but drops the alive lock. That is a stopped VM, not one still going down:
    /// the wait must resolve it, not sit out its deadline.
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

    /// The case the probe exists for: a supervisor that died without writing
    /// `Stopped` leaves `Running` behind. Trusting that would send `stop` at a
    /// socket nobody serves — the connect error the probe is meant to avoid.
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

    /// A VM mid-shutdown still holds the socket, so `stop` should ride out its
    /// shutdown rather than report it already down.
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

    /// A crashed minimald leaves its socket file behind — std's `UnixListener`
    /// does not unlink on drop, and neither does a SIGKILL. The file existing is
    /// therefore not liveness; only a connect that is answered is.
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

    /// A connect error that is not "refused" or "missing" leaves liveness
    /// unknown, and unknown must not read as "not running": that would report a
    /// clean stop for a socket path no daemon could ever bind, hiding the real
    /// error the caller's own connect is about to give. A path past `SUN_LEN` is
    /// the reachable case (a long `--minimal-dir`).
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

    /// `min host stop` against a native daemon returns only once its socket stops
    /// accepting: the wait ends when the listener closes, not before.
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

    /// A socket that nothing listens on (the file a stopped daemon leaves) is
    /// a stopped daemon at once.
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

    /// A socket that keeps accepting is a daemon that did not stop: the wait
    /// gives up at its bound and says so.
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

    /// The probe never waits for room in a listener's accept queue. A full
    /// queue is a listener: it reads as live at once, and the bounded wait
    /// still ends at its bound. A blocking connect would wait there for as
    /// long as the daemon accepted nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_liveness_probe_does_not_wait_on_a_full_accept_queue() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("ssh.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        // Shrink the accept queue so a couple of connects fill it.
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

        // A probe that waited for room would not come back: it is asked on
        // a thread, and the answer is waited for with a bound.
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
