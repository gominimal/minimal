//! `minvmd stop` subcommand and the `run` supervisor's signal stop. The host-side stop, which the
//! `min` CLI runs too, is [`vmhost::stop`].

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use vmhost::stop::{GUEST_CONNECT_TIMEOUT, GuestQuiesce, VMM_SIGTERM_GRACE, quiesce_then_signal};
pub use vmhost::stop::{GUEST_SHUTDOWN_TIMEOUT, HostStop, stop_at};

use crate::lifecycle::Lifecycle;
use crate::state::{State, StateDir};

/// Bound on the whole signal stop, counted from the signal's arrival. It stays under launchd's
/// default `ExitTimeOut` (20 s) so the service manager does not SIGKILL the supervisor. The final
/// log flush adds about a second.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
pub(crate) const SIGNAL_STOP_BOUND: Duration = Duration::from_secs(15);

/// The part of a signal stop's budget kept back from the guest quiesce: [`VMM_SIGTERM_GRACE`] plus
/// the supervisor's `Stopped` write after it reaps the VMM.
const SIGNAL_STOP_TEARDOWN_RESERVE: Duration = Duration::from_secs(6);

#[tracing::instrument(name = "vm.stop", skip_all, fields(vm = %crate::state::vm_name(), otel.status_code = tracing::field::Empty))]
pub fn run() -> Result<()> {
    let span = tracing::Span::current();
    let failed = crate::telemetry::ErrorUnlessOk::new(&span);
    let stopped = stop_at(StateDir::default_path(), true).map(|_| ());
    if stopped.is_ok() {
        failed.ok();
    }
    stopped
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
/// main thread is in its READY wait and leaves a child that a stop ended to this path, so dying by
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
    fn minvmd_stop_still_ends_its_vm() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        let mut vmm = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(vmm.id()),
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");

        let outcome = stop_at(tmp.path().to_path_buf(), true).expect("the stop succeeds");

        assert_eq!(outcome, HostStop::GuestUnacknowledged);
        assert_eq!(sd.read_state().unwrap().lifecycle, Lifecycle::Stopped);
        let status = vmm.wait().unwrap();
        assert!(
            status.code().is_none(),
            "expected a signalled VMM, got {status:?}"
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
