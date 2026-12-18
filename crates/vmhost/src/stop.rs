//! The host side of stopping a VM: ask its guest to shut down, then signal the VMM child recorded
//! in `minvmd.toml` and reset the state to `Stopped`. It is idempotent, and it repairs stale active
//! state left by a dead daemon.
//!
//! The guest is asked over the bridge socket with a blocking one-shot RPC client. It wraps a
//! short-lived current-thread tokio runtime because the stop paths are synchronous.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use minimald_rpc::OneshotSshRpc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::lifecycle::Lifecycle;
use crate::state::{State, StateDir};

/// libkrun accepts the bridge UDS connect even when the guest is wedged, so the connect half of a
/// guest-shutdown ask needs its own short bound.
pub const GUEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the VMM child gets to exit after SIGTERM before it is sent SIGKILL.
pub const VMM_SIGTERM_GRACE: Duration = Duration::from_secs(5);

/// What a host-side stop did to the guest.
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
pub const GUEST_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(120);

/// Stops the VM whose host dir is `host_dir`, as `minvmd stop` does, and reports whether the guest
/// acknowledged Shutdown.
///
/// `quiesce_guest` false skips the guest Shutdown, for a caller whose own Shutdown RPC just failed.
///
/// # Errors
///
/// Fails when the state dir, its lifecycle lock or its state file cannot be used, or when the
/// recorded VMM pid is not a valid pid or cannot be signalled.
pub fn stop_at(host_dir: PathBuf, quiesce_guest: bool) -> Result<HostStop> {
    let state_dir = StateDir::new(host_dir).context("opening state dir")?;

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
            // The bridge socket comes from this state dir, not the process-global host dir: the CLI
            // process leaves that global unset, and a wrong-VM resolution could shut down a healthy
            // sibling VM's guest.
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
pub struct GuestQuiesce {
    /// The guest's bridge socket.
    pub uds_path: PathBuf,
    /// The bound on the connect, the SSH handshake and the auth.
    pub connect_timeout: Duration,
    /// The latest time the Shutdown RPC may run to.
    pub rpc_deadline: Option<Instant>,
}

/// Quiesces the guest, then SIGTERMs the VMM child and escalates to SIGKILL once `grace` has
/// passed. A quiesce failure of any kind does not stop the SIGTERM. `None` skips the quiesce.
///
/// Returns whether the guest acknowledged the Shutdown RPC: `false` when it
/// was not asked or did not answer.
///
/// # Errors
///
/// Fails when `pid` is not a valid pid or SIGTERM to it fails for a reason other than the process
/// being gone.
pub fn quiesce_then_signal(
    quiesce: Option<GuestQuiesce>,
    pid: u32,
    grace: Duration,
) -> Result<bool> {
    let acknowledged = quiesce.is_some_and(|q| {
        match shutdown_guest(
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

/// A cap on the response body, so a wedged or hostile guest cannot make the host buffer without
/// bound. The real payloads are small JSON status objects.
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

/// Accepts any host key: the daemon generates a fresh one on every boot and the connection is a
/// local UDS. Both `PublicKeyOrCertificate` variants are accepted and nothing is verified.
struct AnyHostKey;

impl russh::client::Handler for AnyHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// `connect_timeout` covers connect, SSH handshake and auth. It is short because libkrun accepts
/// the UDS connect even when the guest is wedged, so only a completed handshake proves a live
/// daemon. `rpc_timeout` covers the exchange and is long because the handler may do real work
/// before it answers. `rpc_deadline`, when set, is measured once the connect has finished, so a
/// fast connect hands its unused time to the RPC.
///
/// # Errors
///
/// Fails when the runtime cannot be built, when no daemon answers the SSH handshake within
/// `connect_timeout`, when the exchange fails or times out, or when the response is over 8 MiB or
/// does not decode.
pub fn call_oneshot_blocking<R: OneshotSshRpc>(
    uds_path: &Path,
    request: R::Request<'_>,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    rpc_deadline: Option<Instant>,
) -> anyhow::Result<R::Response> {
    // Read before the runtime: its tasks start with no current span.
    let traceparent = traceparent();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building RPC client runtime")?;
    rt.block_on(async {
        let mut handle = tokio::time::timeout(connect_timeout, connect(uds_path))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "no live minimald behind {} after {connect_timeout:?}",
                    uds_path.display()
                )
            })??;
        let rpc_timeout = rpc_deadline.map_or(rpc_timeout, |deadline| {
            rpc_timeout.min(deadline.saturating_duration_since(Instant::now()))
        });
        tokio::time::timeout(
            rpc_timeout,
            call_oneshot::<R>(&mut handle, request, traceparent.as_deref()),
        )
        .await
        // `Elapsed` says only "deadline has elapsed"; the deadline itself is
        // `rpc_timeout`, so the message names that and not the error.
        .map_err(|_elapsed| anyhow::anyhow!("RPC {} timed out after {rpc_timeout:?}", R::NAME))?
    })
}

/// `force: true` because the caller is tearing the VM down regardless: a refused non-force
/// shutdown would only trade a clean drain for an unclean SIGTERM.
///
/// # Errors
///
/// Fails as [`call_oneshot_blocking`] does.
#[tracing::instrument(name = "guest.shutdown", skip_all, fields(otel.status_code = tracing::field::Empty))]
pub fn shutdown_guest(
    uds_path: &Path,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    rpc_deadline: Option<Instant>,
) -> anyhow::Result<minimald_rpc::ShutdownResponse> {
    // A failed clean stop exports its span with an error status, since the caller goes on to
    // SIGTERM.
    let span = tracing::Span::current();
    let failed = ErrorUnlessOk::new(&span);
    let answer = call_oneshot_blocking::<minimald_rpc::Shutdown>(
        uds_path,
        minimald_rpc::ShutdownRequest { force: true },
        connect_timeout,
        rpc_timeout,
        rpc_deadline,
    );
    if answer.is_ok() {
        failed.ok();
    }
    answer
}

async fn connect(uds_path: &Path) -> anyhow::Result<russh::client::Handle<AnyHostKey>> {
    let stream = tokio::net::UnixStream::connect(uds_path)
        .await
        .with_context(|| format!("connect to minimald at {}", uds_path.display()))?;

    let config = Arc::new(russh::client::Config::default());
    let mut handle = russh::client::connect_stream(config, stream, AnyHostKey)
        .await
        .context("ssh connect")?;

    let auth = handle
        .authenticate_none("minvmd")
        .await
        .context("authenticate")?;
    if !auth.success() {
        anyhow::bail!("authentication rejected by daemon");
    }
    Ok(handle)
}

async fn call_oneshot<R: OneshotSshRpc>(
    handle: &mut russh::client::Handle<AnyHostKey>,
    request: R::Request<'_>,
    traceparent: Option<&str>,
) -> anyhow::Result<R::Response> {
    let channel = handle
        .channel_open_session()
        .await
        .with_context(|| format!("open channel for {}", R::NAME))?;
    // The same `TRACEPARENT` channel env the CLI's RPCs carry, so the guest's `rpc` span is a child
    // of this span. Best effort and reply-less: a daemon ignores env names it does not know.
    if let Some(tp) = traceparent {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best effort: a telemetry failure is a silent no-op"
        )]
        let _ = channel
            .set_env(false, minimald_rpc::trace::TRACEPARENT_ENV, tp)
            .await;
    }
    channel
        .request_subsystem(false, R::NAME)
        .await
        .with_context(|| format!("request subsystem {}", R::NAME))?;

    let body = serde_json_lenient::to_vec(&request).context("serialize request")?;
    let mut rpc = channel.into_stream();
    rpc.write_all(&body).await.context("write request")?;
    rpc.shutdown().await.context("shutdown write half")?;

    // Bound the response so a wedged or hostile guest cannot make the host buffer without limit.
    // `take` the cap plus one byte so hitting the cap is distinguishable from a response that fills
    // it.
    let mut resp_buf = Vec::with_capacity(256);
    (&mut rpc)
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut resp_buf)
        .await
        .context("read response")?;
    if resp_buf.len() as u64 > MAX_RESPONSE_BYTES {
        anyhow::bail!(
            "{} response too large: over {MAX_RESPONSE_BYTES} bytes",
            R::NAME
        );
    }

    serde_json_lenient::from_slice(&resp_buf)
        .with_context(|| format!("decode response for {}", R::NAME))
}

/// The current span's context as a W3C `traceparent`, when telemetry is on and the span is
/// exported. `None` otherwise.
#[must_use]
pub fn traceparent() -> Option<String> {
    let (trace, span, flags) = mlog::otel::align(&tracing::Span::current(), None)?;
    Some(minimald_rpc::trace::TraceContext::from_parts(trace, span, flags).traceparent())
}

/// Marks a span failed (`otel.status_code = ERROR`) when dropped, unless [`ErrorUnlessOk::ok`] was
/// called first, so every early return (`?`, `bail!`) fails it and only the path that reaches the
/// end clears it. The span must declare `otel.status_code`.
pub struct ErrorUnlessOk<'a>(Option<&'a tracing::Span>);

impl<'a> ErrorUnlessOk<'a> {
    /// Guards `span`, which is marked failed unless [`ErrorUnlessOk::ok`] is called.
    #[must_use]
    pub fn new(span: &'a tracing::Span) -> Self {
        Self(Some(span))
    }

    /// Clears the guard, so the span is not marked failed.
    pub fn ok(mut self) {
        self.0 = None;
    }
}

impl Drop for ErrorUnlessOk<'_> {
    fn drop(&mut self) {
        if let Some(span) = self.0 {
            span.record("otel.status_code", "ERROR");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::state::State;

    fn make_state_dir(tmp: &tempfile::TempDir) -> StateDir {
        StateDir::new(tmp.path().to_path_buf()).expect("StateDir::new")
    }

    #[test]
    fn stop_is_noop_when_not_provisioned() {
        let tmp = tempfile::tempdir().unwrap();
        stop_at(tmp.path().to_path_buf(), false).unwrap();
    }

    #[test]
    fn stop_is_noop_when_already_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State::stopped()).unwrap();
        stop_at(tmp.path().to_path_buf(), false).unwrap();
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
        stop_at(tmp.path().to_path_buf(), false).unwrap();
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
        stop_at(tmp.path().to_path_buf(), false).unwrap();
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
        stop_at(tmp.path().to_path_buf(), false).unwrap();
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
        assert!(stop_at(tmp.path().to_path_buf(), false).is_err());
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
        assert!(stop_at(tmp.path().to_path_buf(), false).is_err());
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
    fn stop_reports_a_host_that_does_not_answer() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        let sock = tmp.path().join(paths::SSH_SOCK_FILE);
        let _mute = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let (pid, ended) = stand_in_vmm("exec sleep 30");
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(pid),
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");

        let started = Instant::now();
        let outcome = stop_at(tmp.path().to_path_buf(), true).expect("the stop succeeds");

        assert_eq!(outcome, HostStop::GuestUnacknowledged);
        assert!(
            started.elapsed() < GUEST_CONNECT_TIMEOUT + VMM_SIGTERM_GRACE + Duration::from_secs(2),
            "a mute guest held the stop for {:?}",
            started.elapsed()
        );
        assert_eq!(sd.read_state().unwrap().lifecycle, Lifecycle::Stopped);
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(ended.join().unwrap().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn shutdown_guest_errors_fast_on_absent_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("no-such.sock");
        let started = std::time::Instant::now();
        let err = shutdown_guest(
            &missing,
            Duration::from_secs(5),
            Duration::from_secs(60),
            None,
        )
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "must fail on connect, not wait out the timeout"
        );
        assert!(
            err.to_string().contains("connect to minimald"),
            "got: {err:#}"
        );
    }

    #[test]
    fn a_failed_guest_shutdown_marks_its_span_error() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::layer::SubscriberExt as _;

        #[derive(Clone, Default)]
        struct Status(Arc<Mutex<Option<String>>>);
        struct Grab<'a>(&'a Mutex<Option<String>>);
        impl tracing::field::Visit for Grab<'_> {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "otel.status_code" {
                    *self.0.lock().unwrap() = Some(value.to_owned());
                }
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "otel.status_code" {
                    *self.0.lock().unwrap() =
                        Some(format!("{value:?}").trim_matches('"').to_owned());
                }
            }
        }
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Status {
            fn on_record(
                &self,
                _id: &tracing::span::Id,
                values: &tracing::span::Record<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                values.record(&mut Grab(&self.0));
            }
        }

        let status = Status::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(status.clone()));
        let missing =
            std::env::temp_dir().join(format!("minvmd-no-such-{}.sock", std::process::id()));
        shutdown_guest(
            &missing,
            Duration::from_millis(200),
            Duration::from_millis(200),
            None,
        )
        .unwrap_err();
        assert_eq!(status.0.lock().unwrap().as_deref(), Some("ERROR"));
    }

    #[test]
    fn guest_shutdown_opens_before_the_guest_is_dialed() {
        use std::sync::{Arc, Mutex};
        use std::time::Instant;
        use tracing_subscriber::layer::SubscriberExt as _;

        #[derive(Clone, Default)]
        struct Opened(Arc<Mutex<Option<Instant>>>);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Opened {
            fn on_new_span(
                &self,
                attrs: &tracing::span::Attributes<'_>,
                _id: &tracing::span::Id,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if attrs.metadata().name() == "guest.shutdown" {
                    self.0.lock().unwrap().get_or_insert_with(Instant::now);
                }
            }
        }

        let opened = Opened::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(opened.clone()));
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("guest.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let dialed = std::thread::spawn(move || {
            let (_conn, _) = listener.accept().unwrap();
            Instant::now()
        });
        let _failed = shutdown_guest(&sock, Duration::from_secs(5), Duration::from_secs(5), None)
            .unwrap_err();
        let dialed = dialed.join().unwrap();
        let opened = opened.0.lock().unwrap().expect("guest.shutdown was opened");
        assert!(
            opened < dialed,
            "guest.shutdown must open before the guest is dialed"
        );
    }

    #[test]
    fn shutdown_guest_fails_within_connect_deadline_on_mute_listener() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("mute.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let started = std::time::Instant::now();
        let err = shutdown_guest(
            &sock,
            Duration::from_millis(300),
            Duration::from_secs(60),
            None,
        )
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "must give up at the connect deadline, not the RPC deadline"
        );
        assert!(err.to_string().contains("no live minimald"), "got: {err:#}");
    }

    #[test]
    fn shutdown_guest_rpc_runs_to_its_deadline_after_a_fast_connect() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("stalling.sock");
        spawn_stalling_guest(&sock);

        let started = Instant::now();
        let deadline = started + Duration::from_secs(3);
        let err = shutdown_guest(
            &sock,
            Duration::from_millis(1500),
            Duration::from_secs(60),
            Some(deadline),
        )
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "got: {err:#}");
        assert!(
            Instant::now() >= deadline,
            "the RPC gave up {:?} before its deadline",
            deadline.saturating_duration_since(Instant::now())
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the RPC overran its deadline: {:?}",
            started.elapsed()
        );
    }

    use russh::keys::{Algorithm, PrivateKey, key::safe_rng};

    struct StallingGuest;

    impl russh::server::Handler for StallingGuest {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel: russh::ChannelId,
            _name: &str,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)
        }
    }

    fn spawn_stalling_guest(sock: &Path) {
        let listener = std::os::unix::net::UnixListener::bind(sock).expect("bind guest socket");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("guest runtime");
            rt.block_on(async move {
                let listener =
                    tokio::net::UnixListener::from_std(listener).expect("tokio listener");
                let key =
                    PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).expect("host key");
                let config = Arc::new(russh::server::Config {
                    keys: vec![key],
                    ..Default::default()
                });
                while let Ok((stream, _)) = listener.accept().await {
                    let config = config.clone();
                    tokio::spawn(async move {
                        if let Ok(session) =
                            russh::server::run_stream(config, stream, StallingGuest).await
                        {
                            drop(session.await);
                        }
                    });
                }
            });
        });
    }
}
