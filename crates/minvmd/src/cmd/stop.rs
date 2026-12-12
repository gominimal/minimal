//! `minvmd stop` subcommand: stops the VMM child recorded in `minvmd.toml` and resets the state
//! to `Stopped`. It is idempotent, and it repairs stale active state left by a dead daemon.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

use crate::lifecycle::Lifecycle;
use crate::state::{State, StateDir};

/// libkrun accepts the bridge UDS connect even when the guest is wedged, so the connect half of a
/// guest-shutdown ask needs its own short bound.
pub(crate) const GUEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound on the whole signal stop, counted from the signal's arrival. It stays under launchd's
/// default `ExitTimeOut` (20 s) so the service manager does not SIGKILL the supervisor. The final
/// log flush adds about a second.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
pub(crate) const SIGNAL_STOP_BOUND: Duration = Duration::from_secs(15);

const VMM_SIGTERM_GRACE: Duration = Duration::from_secs(5);

/// The part of a signal stop's budget kept back from the guest quiesce: [`VMM_SIGTERM_GRACE`] plus
/// the supervisor's `Stopped` write after it reaps the VMM.
const SIGNAL_STOP_TEARDOWN_RESERVE: Duration = Duration::from_secs(6);

#[tracing::instrument(name = "vm.stop", skip_all, fields(vm = %crate::state::vm_name(), otel.status_code = tracing::field::Empty))]
pub fn run() -> Result<()> {
    let span = tracing::Span::current();
    let failed = crate::telemetry::ErrorUnlessOk::new(&span);
    let stopped = run_with_state_dir(StateDir::default_path(), true).map(|_| ());
    if stopped.is_ok() {
        failed.ok();
    }
    stopped
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostStop {
    /// No VMM was signalled: not running, stale state repaired, or a stop already in progress.
    NothingSignalled,
    /// The guest acknowledged Shutdown, so it drained sessions and quiesced its volume first.
    GuestAcknowledged,
    /// No acknowledgement: the guest was not asked or did not answer, and unflushed guest data can
    /// be lost.
    GuestUnacknowledged,
}

/// Long because the guest handler force-drains every session and then quiesces (10 s guest-side
/// ceiling) before it acknowledges, and giving up mid-drain would SIGTERM the VMM with a dirty
/// journal. A caller that asks the guest itself before falling back to [`stop_at`] should wait at
/// least this long.
pub const GUEST_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Stops the VM whose host dir is `host_dir`, as `minvmd stop` does, and reports whether the guest
/// acknowledged Shutdown.
///
/// `quiesce_guest` false skips the guest Shutdown, for a caller whose own Shutdown RPC just failed.
pub fn stop_at(host_dir: std::path::PathBuf, quiesce_guest: bool) -> Result<HostStop> {
    run_with_state_dir(host_dir, quiesce_guest)
}

fn run_with_state_dir(dir: std::path::PathBuf, quiesce_guest: bool) -> Result<HostStop> {
    let state_dir = StateDir::new(dir).context("opening state dir")?;

    let vmm_pid = {
        let mut lock = state_dir
            .lifecycle_lock()
            .context("opening lifecycle lock")?;
        let _guard = lock.write().context("acquiring lifecycle write lock")?;
        let state = state_dir.read_state().context("reading state")?;

        if !state.lifecycle.is_active() {
            tracing::info!("minvmd is not running");
            return Ok(HostStop::NothingSignalled);
        }
        if !state_dir.daemon_alive().context("probing alive lock")? {
            state_dir
                .write_state(&State::stopped())
                .context("repairing stale state")?;
            tracing::info!("minvmd was not running; cleared stale state");
            return Ok(HostStop::NothingSignalled);
        }
        if state.lifecycle == Lifecycle::Stopping {
            tracing::info!("minvmd is already stopping");
            return Ok(HostStop::NothingSignalled);
        }

        state.vmm_pid // may be None during Starting before pid is written
    };

    // The lifecycle lock is not held here, so concurrent `status` reads proceed.
    let acknowledged = match vmm_pid {
        Some(pid) => {
            // Resolve the bridge socket from THIS state dir, not minvmd's process-global host dir:
            // the CLI process leaves that global unset, and a wrong-VM resolution could shut down a
            // healthy sibling VM's guest.
            let quiesce = quiesce_guest.then(|| GuestQuiesce {
                uds_path: state_dir.dir().join(paths::SSH_SOCK_FILE),
                connect_timeout: GUEST_CONNECT_TIMEOUT,
                rpc_deadline: None,
            });
            quiesce_then_signal(quiesce, pid, VMM_SIGTERM_GRACE)?
        }
        None => {
            tracing::warn!("daemon is active but vmm_pid is absent; cleaning up state");
            false
        }
    };

    {
        let mut lock = state_dir
            .lifecycle_lock()
            .context("opening lifecycle lock")?;
        let _guard = lock.write().context("acquiring lifecycle write lock")?;
        state_dir
            .write_state(&State::stopped())
            .context("writing Stopped state")?;
    }

    tracing::info!("minvmd stopped");
    Ok(if acknowledged {
        HostStop::GuestAcknowledged
    } else {
        HostStop::GuestUnacknowledged
    })
}

/// The connect is bounded separately from the RPC because libkrun accepts it for a wedged guest, so
/// only a completed SSH handshake proves a live daemon. `rpc_deadline` caps the RPC for a stop with
/// an overall deadline.
struct GuestQuiesce {
    uds_path: PathBuf,
    connect_timeout: Duration,
    rpc_deadline: Option<Instant>,
}

/// Quiesces the guest, then SIGTERMs the VMM child and escalates to SIGKILL once `grace` has
/// passed. A quiesce failure of any kind does not stop the SIGTERM. `None` skips the quiesce.
///
/// Returns whether the guest acknowledged the Shutdown RPC: `false` when it
/// was not asked or did not answer.
fn quiesce_then_signal(quiesce: Option<GuestQuiesce>, pid: u32, grace: Duration) -> Result<bool> {
    let acknowledged = quiesce.is_some_and(|q| {
        match crate::rpc_client::shutdown_guest(
            &q.uds_path,
            q.connect_timeout,
            GUEST_SHUTDOWN_TIMEOUT,
            q.rpc_deadline,
        ) {
            Ok(resp) => {
                tracing::info!(?resp, "guest acknowledged Shutdown RPC");
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "guest Shutdown RPC failed; proceeding with SIGTERM");
                false
            }
        }
    });
    settle_vmm(pid, acknowledged, GUEST_POWEROFF_GRACE, grace)?;
    Ok(acknowledged)
}

/// How long an acknowledged guest gets to power the VM off itself before the VMM is SIGTERMed. The
/// ack is not the guest's last word: its exit path (drain, telemetry shutdown, vsock sender drain,
/// `reboot(2)`) carries its last telemetry to the host, and a SIGTERM at the ack races that path
/// and can win on a loaded host.
const GUEST_POWEROFF_GRACE: Duration = Duration::from_secs(3);

/// The least of a stop's budget kept for the SIGTERM path after the power-off wait
/// ([`settle_vmm`]).
const SIGTERM_FLOOR: Duration = Duration::from_millis(500);

/// Takes the VMM child `pid` down after the quiesce. If the guest acknowledged (`acked`), first
/// waits up to `poweroff_grace` (never past `grace`) for the VM to exit itself so the guest's
/// exit-time telemetry flush completes, then runs [`signal_and_wait`] with what is left of `grace`.
fn settle_vmm(pid: u32, acked: bool, poweroff_grace: Duration, grace: Duration) -> Result<()> {
    if !acked {
        return signal_and_wait(pid, grace);
    }
    let started = Instant::now();
    let pid_t = libc::pid_t::try_from(pid)
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| anyhow::anyhow!("invalid vmm_pid {pid} in state"))?;
    // The power-off wait leaves a floor for the SIGTERM path: a stop near its deadline would
    // otherwise spend the whole budget waiting and then SIGKILL a VMM that never got to exit on
    // SIGTERM.
    let poweroff = poweroff_grace.min(grace.saturating_sub(SIGTERM_FLOOR));
    if wait_for_exit(pid_t, poweroff) {
        tracing::debug!(pid, "the guest powered the VM off after its ack");
        return Ok(());
    }
    tracing::info!(
        pid,
        grace_ms = u64::try_from(poweroff_grace.as_millis()).unwrap_or(u64::MAX),
        "the guest acknowledged Shutdown but did not power off within the grace; \
         signalling the VMM (its last telemetry may not reach the host)"
    );
    signal_and_wait(pid, grace.saturating_sub(started.elapsed()))
}

/// Whether `pid` exists. Errors other than ESRCH count as alive.
fn pid_alive(pid: libc::pid_t) -> bool {
    // SAFETY: kill(pid, 0) checks for process existence without delivering a
    // signal; `pid` is positive (checked by the caller).
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

fn wait_for_exit(pid: libc::pid_t, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !pid_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn signal_and_wait(pid: u32, grace: Duration) -> Result<()> {
    let pid_t = libc::pid_t::try_from(pid)
        .map_err(|_| anyhow::anyhow!("invalid vmm_pid {pid} in state"))?;
    if pid_t <= 0 {
        return Err(anyhow::anyhow!("invalid vmm_pid {pid} in state"));
    }

    // SAFETY: kill(pid, SIGTERM) delivers SIGTERM to the named process. The pid
    // was stored in minvmd.toml by the `run` supervisor that created the VMM
    // child; it may have already exited (ESRCH), which is handled below.
    let r = unsafe { libc::kill(pid_t, libc::SIGTERM) };
    if r != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            tracing::debug!(pid, "vmm process already gone (ESRCH)");
            return Ok(());
        }
        return Err(anyhow::anyhow!("SIGTERM to pid {pid}: {err}"));
    }

    tracing::debug!(pid, ?grace, "SIGTERM sent; waiting for the exit");

    let deadline = Instant::now() + grace;
    loop {
        // SAFETY: kill(pid, 0) checks for process existence without delivering
        // a signal. Errors other than ESRCH are ignored as best-effort.
        let alive = unsafe { libc::kill(pid_t, 0) == 0 };
        if !alive {
            break;
        }
        if Instant::now() >= deadline {
            tracing::warn!(
                pid,
                "vmm process did not exit after SIGTERM; sending SIGKILL"
            );
            // SAFETY: SIGKILL is a forced termination with no side effects
            // beyond killing the named process. The pid originated from our
            // own supervised VMM child.
            unsafe { libc::kill(pid_t, libc::SIGKILL) };
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    Ok(())
}

#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SignalStop {
    /// The supervisor's main thread reaped the VMM and wrote `Stopped`.
    TeardownFinished,
    /// The VM was still booting, so the VMM is signalled and `Stopped` is written here: the main
    /// thread is in its READY wait. The lifecycle write lock stays held for the rest of the
    /// process's life so the boot cannot fork another VMM.
    BootAborted,
}

/// Graceful stop run from the `run` supervisor's signal watcher: quiesces the guest, signals the
/// recorded VMM child, then waits for the supervisor's teardown to write `Stopped`. The main thread
/// cannot be joined from the watcher, so the lifecycle record is the only witness that teardown
/// finished.
///
/// A signal during `Starting` aborts the boot instead: there is no guest daemon to ask, so the
/// recorded VMM child, if any, is signalled without a quiesce and `Stopped` is written here. The
/// main thread is in its READY wait and neither reaps the child nor returns in time, so dying by
/// the signal would orphan the VMM, which holds the inherited alive lock.
///
/// Everything runs against `deadline`. The guest ask gets what is left after
/// [`SIGNAL_STOP_TEARDOWN_RESERVE`], so a wedged guest cannot hold the stop past the service
/// manager's timeout.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
pub(crate) fn graceful_stop_from_signal(
    state_dir_path: PathBuf,
    deadline: Instant,
) -> Result<SignalStop> {
    let state_dir = StateDir::new(state_dir_path.clone())
        .with_context(|| format!("opening state dir: {}", state_dir_path.display()))?;

    // Snapshot the lifecycle under the write lock so no concurrent `stop` interleaves. Only
    // `Running` with a pid and `Starting` belong to this path, and the pid guard keeps a recycled
    // pid from being signalled.
    let vmm_pid = {
        let mut lock = state_dir
            .lifecycle_lock()
            .context("opening lifecycle lock")?;
        let _guard = lock.write().context("acquiring lifecycle write lock")?;
        let state = state_dir.read_state().context("reading state")?;
        match (state.lifecycle, state.vmm_pid) {
            (Lifecycle::Running, Some(pid)) => pid,
            (Lifecycle::Starting, pid) => {
                drop(_guard);
                return abort_boot_from_signal(&state_dir, pid, deadline);
            }
            _ => bail!(
                "refusing signal stop: lifecycle is {:?}, vmm pid is {:?}",
                state.lifecycle,
                state.vmm_pid
            ),
        }
    };

    // Best-effort quiesce, as in `stop`. The RPC runs until the quiesce deadline whatever the
    // connect leaves of the budget, so a guest still draining sessions gets all of it.
    let now = Instant::now();
    let quiesce_budget = deadline
        .saturating_duration_since(now)
        .saturating_sub(SIGNAL_STOP_TEARDOWN_RESERVE);
    let quiesce_deadline = now + quiesce_budget;
    let quiesce = if quiesce_budget.is_zero() {
        tracing::warn!("no time left to quiesce the guest; proceeding with SIGTERM");
        None
    } else {
        Some(GuestQuiesce {
            uds_path: state_dir.dir().join(paths::SSH_SOCK_FILE),
            connect_timeout: GUEST_CONNECT_TIMEOUT.min(quiesce_budget / 2),
            rpc_deadline: Some(quiesce_deadline),
        })
    };
    quiesce_then_signal(quiesce, vmm_pid, grace_until(deadline))
        .context("stopping VMM after signal")?;

    // The supervisor's main thread writes `Stopped` once it has reaped the child.
    loop {
        let state = state_dir.read_state().context("reading state")?;
        if matches!(state.lifecycle, Lifecycle::Stopped) {
            tracing::info!("supervisor teardown finished; signal stop complete");
            return Ok(SignalStop::TeardownFinished);
        }
        if Instant::now() >= deadline {
            bail!("supervisor did not write Stopped before the signal-stop deadline");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The SIGTERM grace, cut to the time `deadline` leaves.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn grace_until(deadline: Instant) -> Duration {
    VMM_SIGTERM_GRACE.min(deadline.saturating_duration_since(Instant::now()))
}

/// The `Starting` half of [`graceful_stop_from_signal`]: signals the booting VMM child, if one is
/// recorded, then writes `Stopped`.
///
/// A boot may respawn the VMM while `Starting`, so the recorded pid is read again under the write
/// lock after each signal and a newly recorded child is signalled too. The boot forks its child and
/// records the pid under that same lock, and checks for `Starting` before it forks. So once this
/// holds the lock with no unsignalled child recorded, none exists, and keeping the lock for the
/// rest of the process's life stops the boot forking another that the signal would orphan.
///
/// A boot that reached `Running` meanwhile has had its VMM signalled, so the main thread's teardown
/// writes `Stopped`, which is waited for until `deadline`.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn abort_boot_from_signal(
    state_dir: &StateDir,
    mut signalled: Option<u32>,
    deadline: Instant,
) -> Result<SignalStop> {
    loop {
        if let Some(pid) = signalled {
            tracing::info!(pid, "stop signal during boot; signalling the VMM child");
            quiesce_then_signal(None, pid, grace_until(deadline))
                .context("stopping the booting VMM after signal")?;
        }

        let mut lock = state_dir
            .lifecycle_lock()
            .context("opening lifecycle lock")?;
        let guard = lock.write().context("acquiring lifecycle write lock")?;
        let state = state_dir.read_state().context("reading state")?;
        match (state.lifecycle, state.vmm_pid) {
            (Lifecycle::Starting, Some(recorded)) if Some(recorded) != signalled => {
                if Instant::now() >= deadline {
                    bail!("the boot kept respawning the VMM past the signal-stop deadline");
                }
                signalled = Some(recorded);
            }
            (lifecycle @ (Lifecycle::Starting | Lifecycle::Stopped), _) => {
                if lifecycle == Lifecycle::Starting {
                    state_dir
                        .write_state(&State::stopped())
                        .context("writing Stopped state after aborting the boot")?;
                    tracing::info!("boot aborted; signal stop complete");
                }
                // Never released: the lock goes with the process, so the
                // boot's next fork waits on it until the signal ends both.
                std::mem::forget(guard);
                std::mem::forget(lock);
                return Ok(SignalStop::BootAborted);
            }
            _ => break,
        }
    }
    loop {
        let state = state_dir.read_state().context("reading state")?;
        if matches!(state.lifecycle, Lifecycle::Stopped) {
            return Ok(SignalStop::TeardownFinished);
        }
        if Instant::now() >= deadline {
            bail!("supervisor did not write Stopped before the signal-stop deadline");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::Lifecycle;
    use crate::state::State;

    fn make_state_dir(tmp: &tempfile::TempDir) -> StateDir {
        StateDir::new(tmp.path().to_path_buf()).expect("StateDir::new")
    }

    #[test]
    fn stop_is_noop_when_not_provisioned() {
        let tmp = tempfile::tempdir().unwrap();
        run_with_state_dir(tmp.path().to_path_buf(), false).unwrap();
    }

    #[test]
    fn stop_is_noop_when_already_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State::stopped()).unwrap();
        run_with_state_dir(tmp.path().to_path_buf(), false).unwrap();
        let s = sd.read_state().unwrap();
        assert_eq!(s.lifecycle, Lifecycle::Stopped);
    }

    #[test]
    fn stop_is_noop_when_already_stopping() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State {
            lifecycle: Lifecycle::Stopping,
            vmm_pid: Some(999_999_999),
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        // Hold the alive lock so Stopping counts as a live daemon.
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");
        run_with_state_dir(tmp.path().to_path_buf(), false).unwrap();
        let s = sd.read_state().unwrap();
        assert_eq!(s.lifecycle, Lifecycle::Stopping);
    }

    #[test]
    fn stop_repairs_stale_active_state_without_signalling() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        // Running per the state file but with no alive-lock holder: the daemon is dead. `stop` must
        // repair to Stopped without touching the pid, which may have been recycled.
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(std::process::id()), // a live pid that must NOT be signalled
            started_at: Some(0),
            ..State::stopped()
        })
        .unwrap();
        run_with_state_dir(tmp.path().to_path_buf(), false).unwrap();
        let s = sd.read_state().unwrap();
        assert_eq!(s.lifecycle, Lifecycle::Stopped);
    }

    #[test]
    fn stop_with_no_pid_in_state_still_resets_to_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: None,
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");
        run_with_state_dir(tmp.path().to_path_buf(), false).unwrap();
        let s = sd.read_state().unwrap();
        assert_eq!(s.lifecycle, Lifecycle::Stopped);
    }

    #[test]
    fn stop_rejects_pid_zero() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(0),
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");
        assert!(run_with_state_dir(tmp.path().to_path_buf(), false).is_err());
    }

    #[test]
    fn stop_at_signals_vmm_and_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(child.id()),
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");

        let started = std::time::Instant::now();
        let outcome = stop_at(tmp.path().to_path_buf(), true).expect("host-side stop succeeds");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "a wedged VM must stop within the connect deadline plus the grace"
        );
        assert_eq!(
            outcome,
            HostStop::GuestUnacknowledged,
            "no guest answered, so the stop must not claim a quiesced volume"
        );

        assert_eq!(sd.read_state().unwrap().lifecycle, Lifecycle::Stopped);
        let status = child.wait().unwrap();
        assert!(
            status.code().is_none(),
            "expected a signalled child, got {status:?}"
        );
    }

    /// The guest Shutdown goes to the socket in the host dir `stop_at` was given, never to minvmd's
    /// process-global one, which the CLI process leaves unset. The listener never speaks SSH, so
    /// the stop reports no acknowledgement.
    #[test]
    fn stop_at_asks_the_guest_on_the_passed_dirs_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        let listener =
            std::os::unix::net::UnixListener::bind(tmp.path().join(paths::SSH_SOCK_FILE)).unwrap();
        let (connected_tx, connected_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let stream = listener.accept();
            let _ = connected_tx.send(stream.is_ok());
            // Hold the accepted stream open until the test is done, so the
            // client meets a mute peer rather than a reset.
            let _ = done_rx.recv();
            drop(stream);
        });
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(child.id()),
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");

        let outcome = stop_at(tmp.path().to_path_buf(), true).expect("host-side stop succeeds");

        assert_eq!(
            connected_rx.try_recv(),
            Ok(true),
            "the guest Shutdown must connect to the passed dir's bridge socket"
        );
        assert_eq!(outcome, HostStop::GuestUnacknowledged);
        assert_eq!(sd.read_state().unwrap().lifecycle, Lifecycle::Stopped);
        drop(done_tx);
        child.wait().unwrap();
    }

    /// A stand-in VMM: `sh -c <script>`, reaped on its own thread as the supervisor reaps the real
    /// one, so its pid disappears when it exits.
    fn stand_in_vmm(script: &str) -> (u32, std::thread::JoinHandle<std::process::ExitStatus>) {
        let mut child = std::process::Command::new("sh")
            .args(["-c", script])
            .spawn()
            .expect("spawn stand-in VMM");
        let pid = child.id();
        (pid, std::thread::spawn(move || child.wait().expect("wait")))
    }

    #[test]
    fn an_acked_stop_lets_the_guest_power_off_before_any_signal() {
        use std::os::unix::process::ExitStatusExt as _;
        let (pid, ended) = stand_in_vmm("sleep 0.3; exit 7");
        settle_vmm(pid, true, Duration::from_secs(3), Duration::from_secs(5)).unwrap();
        let status = ended.join().unwrap();
        assert_eq!(status.signal(), None, "the VMM was signalled: {status:?}");
        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn an_acked_stop_signals_a_vm_that_outlives_the_grace() {
        use std::os::unix::process::ExitStatusExt as _;
        let (pid, ended) = stand_in_vmm("exec sleep 30");
        let started = std::time::Instant::now();
        settle_vmm(
            pid,
            true,
            Duration::from_millis(200),
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(started.elapsed() >= std::time::Duration::from_millis(200));
        assert_eq!(ended.join().unwrap().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn a_stop_near_its_deadline_keeps_a_sigterm_window() {
        use std::os::unix::process::ExitStatusExt as _;
        let (pid, ended) = stand_in_vmm("trap 'exit 3' TERM; sleep 30 & wait $!");
        settle_vmm(
            pid,
            true,
            Duration::from_secs(3),
            Duration::from_millis(700),
        )
        .unwrap();
        let status = ended.join().unwrap();
        assert_eq!(
            status.signal(),
            None,
            "SIGKILLed with no SIGTERM window: {status:?}"
        );
        assert_eq!(status.code(), Some(3), "ended by its own TERM handler");
    }

    #[test]
    fn an_unacked_stop_signals_at_once() {
        use std::os::unix::process::ExitStatusExt as _;
        let (pid, ended) = stand_in_vmm("exec sleep 30");
        let started = std::time::Instant::now();
        settle_vmm(pid, false, Duration::from_secs(30), Duration::from_secs(5)).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(ended.join().unwrap().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn stop_rejects_pid_exceeding_pid_t_max() {
        if libc::pid_t::try_from(u32::MAX).is_ok() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(u32::MAX),
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");
        assert!(run_with_state_dir(tmp.path().to_path_buf(), false).is_err());
    }

    #[test]
    fn signal_and_wait_reaps_a_spawned_process() {
        // The reaper thread matters: `kill(pid, 0)` succeeds on an unreaped zombie, so without it
        // the poll would wait out the whole grace.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let reaper = std::thread::spawn(move || {
            let status = child.wait().expect("wait");
            assert!(!status.success(), "sleep must not exit successfully");
        });
        let started = std::time::Instant::now();
        signal_and_wait(pid, VMM_SIGTERM_GRACE).expect("signal_and_wait");
        reaper.join().expect("reaper thread");
        // Well inside the grace means the poll's fast path, not the SIGKILL escalation.
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "signal_and_wait should observe the reaped pid quickly, took {:?}",
            started.elapsed()
        );
        // SAFETY: kill(pid, 0) only probes for the process; no signal.
        let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
        assert_eq!(r, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[test]
    fn signal_stop_refuses_when_not_running_with_pid() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State::stopped()).unwrap();
        let err =
            graceful_stop_from_signal(tmp.path().to_path_buf(), Instant::now() + SIGNAL_STOP_BOUND)
                .expect_err("must refuse a Stopped state");
        assert!(err.to_string().contains("refusing signal stop"));

        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: None,
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        let err =
            graceful_stop_from_signal(tmp.path().to_path_buf(), Instant::now() + SIGNAL_STOP_BOUND)
                .expect_err("must refuse a Running state with no pid");
        assert!(err.to_string().contains("refusing signal stop"));
    }

    fn lifecycle_lock_is_held(sd: &StateDir) -> bool {
        let mut lock = sd.lifecycle_lock().expect("opening lifecycle lock");
        match lock.try_write() {
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
            Err(e) => panic!("probing the lifecycle lock: {e}"),
        }
    }

    #[test]
    fn signal_stop_before_the_boot_forks_writes_stopped_and_keeps_the_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);

        // The boot must not fork a VMM once the watcher has decided to end the process.
        sd.write_state(&State {
            lifecycle: Lifecycle::Starting,
            ..State::stopped()
        })
        .unwrap();

        let outcome =
            graceful_stop_from_signal(tmp.path().to_path_buf(), Instant::now() + SIGNAL_STOP_BOUND)
                .expect("signal stop before the boot forks");
        assert_eq!(outcome, SignalStop::BootAborted);
        assert_eq!(sd.read_state().unwrap().lifecycle, Lifecycle::Stopped);
        // The boot forks under the lifecycle write lock, so a lock the stop never gives back keeps
        // a late fork from being orphaned.
        assert!(
            lifecycle_lock_is_held(&sd),
            "an aborted boot must keep the lifecycle lock until the process ends"
        );
    }

    #[test]
    fn signal_stop_during_boot_signals_the_vmm_and_writes_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);

        // The supervisor's main thread is in its READY wait, so it writes no `Stopped` and the
        // signal stop must. The reaper keeps the signalled child from lingering as a zombie through
        // the SIGTERM grace.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        sd.write_state(&State {
            lifecycle: Lifecycle::Starting,
            vmm_pid: Some(child.id()),
            ..State::stopped()
        })
        .unwrap();
        let reaper = std::thread::spawn(move || child.wait().expect("wait for signalled child"));

        let outcome =
            graceful_stop_from_signal(tmp.path().to_path_buf(), Instant::now() + SIGNAL_STOP_BOUND)
                .expect("signal stop during boot");
        assert_eq!(outcome, SignalStop::BootAborted);

        let status = reaper.join().expect("reaper thread");
        {
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(
                status.signal(),
                Some(libc::SIGTERM),
                "the booting VMM must be ended by the stop's signal; got {status:?}"
            );
        }
        let state = sd.read_state().unwrap();
        assert_eq!(state.lifecycle, Lifecycle::Stopped);
        assert_eq!(state.vmm_pid, None);
        assert!(
            lifecycle_lock_is_held(&sd),
            "an aborted boot must keep the lifecycle lock until the process ends"
        );
    }

    #[test]
    fn signal_stop_during_boot_cuts_the_grace_to_the_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);

        // Ignores SIGTERM, so the stop must wait out its grace and escalate. It reports once the
        // signal is ignored, so the stop cannot race the trap.
        let mut child = std::process::Command::new("sh")
            .args(["-c", "trap '' TERM; echo ready; exec sleep 30"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn a SIGTERM-ignoring child");
        let mut ready = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().expect("child stdout")),
            &mut ready,
        )
        .expect("read the child's ready line");
        assert_eq!(ready.trim(), "ready");
        sd.write_state(&State {
            lifecycle: Lifecycle::Starting,
            vmm_pid: Some(child.id()),
            ..State::stopped()
        })
        .unwrap();

        // One second is left of the budget: the grace round must end with it, not run 5 s past it.
        let bound = Duration::from_secs(1);
        let started = Instant::now();
        let outcome = graceful_stop_from_signal(tmp.path().to_path_buf(), started + bound)
            .expect("signal stop during boot");
        let elapsed = started.elapsed();
        assert_eq!(outcome, SignalStop::BootAborted);
        assert!(
            elapsed >= bound,
            "the grace was cut short of the deadline: {elapsed:?}"
        );
        assert!(
            elapsed
                < VMM_SIGTERM_GRACE
                    .checked_sub(Duration::from_secs(2))
                    .unwrap(),
            "the grace round ran past the stop's deadline: {elapsed:?}"
        );

        let status = child.wait().expect("wait for the killed child");
        {
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(
                status.signal(),
                Some(libc::SIGKILL),
                "a child that ignored SIGTERM must be killed at the deadline; got {status:?}"
            );
        }
        assert_eq!(sd.read_state().unwrap().lifecycle, Lifecycle::Stopped);
    }

    #[test]
    fn signal_stop_quiesces_signals_and_waits_for_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();

        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(pid),
            started_at: Some(0),
            ..State::stopped()
        })
        .unwrap();

        // Stands in for the supervisor's main thread, which writes `Stopped` after reaping the VMM
        // child. The bridge UDS is absent, so the quiesce fails fast.
        let sd_dir = sd.dir().to_path_buf();
        let watcher = std::thread::spawn(move || {
            let status = child.wait().expect("wait for signalled child");
            assert!(!status.success());
            let sd = StateDir::new(sd_dir).expect("StateDir::new");
            sd.write_state(&State::stopped()).expect("write Stopped");
        });

        graceful_stop_from_signal(
            tmp.path().to_path_buf(),
            Instant::now() + Duration::from_secs(30),
        )
        .expect("graceful stop");

        let state = sd.read_state().unwrap();
        assert_eq!(state.lifecycle, Lifecycle::Stopped);
        assert_eq!(state.vmm_pid, None);
        watcher.join().expect("watcher thread");
    }

    #[test]
    fn signal_stop_holds_its_deadline_against_a_wedged_guest() {
        // A bridge socket that accepts but never speaks SSH: the guest ask would wait out its own
        // timeouts (5 s + 120 s), so only the signal-stop deadline holds the stop inside the
        // service manager's timeout.
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        let listener =
            std::os::unix::net::UnixListener::bind(tmp.path().join(paths::SSH_SOCK_FILE))
                .expect("bind wedged bridge socket");
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                held.push(stream);
            }
        });

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(child.id()),
            started_at: Some(0),
            ..State::stopped()
        })
        .unwrap();
        let sd_dir = sd.dir().to_path_buf();
        let watcher = std::thread::spawn(move || {
            child.wait().expect("wait for signalled child");
            let sd = StateDir::new(sd_dir).expect("StateDir::new");
            sd.write_state(&State::stopped()).expect("write Stopped");
        });

        let bound = Duration::from_secs(8);
        let started = Instant::now();
        graceful_stop_from_signal(tmp.path().to_path_buf(), started + bound)
            .expect("graceful stop");
        assert!(
            started.elapsed() <= bound,
            "the signal stop overran its deadline: {:?}",
            started.elapsed()
        );
        assert_eq!(sd.read_state().unwrap().lifecycle, Lifecycle::Stopped);
        watcher.join().expect("watcher thread");
    }

    #[test]
    fn signal_stop_gives_a_draining_guest_the_whole_quiesce_budget() {
        // A guest that completes the handshake at once and keeps draining sessions: the RPC must
        // wait until the quiesce deadline, not the half of the budget the connect was capped to.
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        crate::rpc_client::test_support::spawn_stalling_guest(
            &tmp.path().join(paths::SSH_SOCK_FILE),
        );

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(child.id()),
            started_at: Some(0),
            ..State::stopped()
        })
        .unwrap();
        let sd_dir = sd.dir().to_path_buf();
        let watcher = std::thread::spawn(move || {
            child.wait().expect("wait for signalled child");
            let signalled_at = Instant::now();
            let sd = StateDir::new(sd_dir).expect("StateDir::new");
            sd.write_state(&State::stopped()).expect("write Stopped");
            signalled_at
        });

        let bound = Duration::from_secs(10);
        let quiesce_budget = bound.checked_sub(SIGNAL_STOP_TEARDOWN_RESERVE).unwrap();
        let started = Instant::now();
        graceful_stop_from_signal(tmp.path().to_path_buf(), started + bound)
            .expect("graceful stop");
        let signalled_at = watcher.join().expect("watcher thread");
        assert!(
            signalled_at.duration_since(started)
                >= quiesce_budget
                    .checked_sub(Duration::from_millis(250))
                    .unwrap(),
            "the VMM was signalled {:?} into a {quiesce_budget:?} quiesce budget",
            signalled_at.duration_since(started)
        );
        assert!(
            started.elapsed() <= bound,
            "the signal stop overran its deadline: {:?}",
            started.elapsed()
        );
    }
}
