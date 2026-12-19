//! The host gvproxy switch: process supervision ([`GvproxySupervisor`]), a datapath liveness
//! monitor, and [`HostGvproxy`], which runs the switch with the egress gate and the Box Egress
//! Proxy peer on a dedicated runtime.
//!
//! `minvmd` owns only the gvproxy process. The in-guest `minimald` attaches each PTask over the
//! vsock shuttle and assigns its IP statically. Every switch lifecycle event is a `tracing` event.

use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

use minimald_rpc::IpProto;
pub use switch::{DEFAULT_MTU, MacAddr, SwitchSubnet, render_gvproxy_config};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;
use tracing::Instrument as _;

pub(crate) mod dns_pins;
pub(crate) mod drop_limiter;
pub(crate) mod egress_gate;
pub use egress_gate::EgressGate;
pub use zoneanswerer::answerer;
mod forward_revoke;
pub(crate) mod kernel_config;
mod kernel_facts;
mod kernel_names;
pub(crate) mod proxy_reclaim;
mod shuttle;
mod stale_gvproxy;
pub use shuttle::{VSOCK_GVPROXY_SHUTTLE_PORT, resolve_gate_sock, resolve_switch_sock};
#[cfg_attr(not(minvmd_libkrun), allow(unused_imports))]
pub(crate) use stale_gvproxy::reap_stale_gvproxy;
mod baseline;
pub(crate) mod host_exposures;
pub use baseline::{NodeBaselinePhase, NodePlaneBaseline};
pub use switch::bep_host::{BepBoxSource, BepWire};
pub use switch::{BepDevice, BepDeviceEnds, BepHost, BepPeer};
// Test and e2e only. `pub` so the stub build the `minimal` CLI links does not see it as dead code.
pub mod bep_stub;

/// Default time to wait for gvproxy to exit on SIGTERM before escalating to
/// SIGKILL.
pub const DEFAULT_TERM_TIMEOUT: Duration = Duration::from_secs(3);

/// Interval between datapath liveness probes ([`monitor_switch_datapath`]).
///
/// A lost datapath must be warned about within a minute and detection lands within
/// `interval + probe`, so the interval stays well under a minute.
pub const DEFAULT_DATAPATH_CHECK_INTERVAL: Duration = Duration::from_secs(30);

const SWITCH_SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(5);

async fn wait_for_switch_socket(sock: &Path, timeout: Duration) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match tokio::net::UnixStream::connect(sock).await {
            Ok(_) => return Ok(()),
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "the VM's network helper (gvproxy) was not accepting connections on its \
                         socket {} after {timeout:?}: {e}",
                        sock.display()
                    ),
                ));
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct GvproxyConfig {
    binary: PathBuf,
    switch_socket: PathBuf,
    config_path: PathBuf,
    subnet: SwitchSubnet,
    term_timeout: Duration,
    datapath_check_interval: Duration,
}

impl GvproxyConfig {
    #[must_use]
    pub fn new(binary: PathBuf, switch_socket: PathBuf) -> Self {
        let config_path = switch_socket
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("gvproxy.yaml");
        Self {
            binary,
            switch_socket,
            config_path,
            subnet: SwitchSubnet::default(),
            term_timeout: DEFAULT_TERM_TIMEOUT,
            datapath_check_interval: DEFAULT_DATAPATH_CHECK_INTERVAL,
        }
    }

    #[must_use]
    pub fn with_config_path(mut self, config_path: PathBuf) -> Self {
        self.config_path = config_path;
        self
    }

    /// Override the switch subnet (default `100.64.0.0/16`).
    #[must_use]
    pub fn with_subnet(mut self, subnet: SwitchSubnet) -> Self {
        self.subnet = subnet;
        self
    }

    #[must_use]
    pub fn with_term_timeout(mut self, term_timeout: Duration) -> Self {
        self.term_timeout = term_timeout;
        self
    }

    #[must_use]
    pub fn with_datapath_check_interval(mut self, datapath_check_interval: Duration) -> Self {
        self.datapath_check_interval = datapath_check_interval;
        self
    }

    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// `-ssh-port -1` disables gvproxy's default `127.0.0.1:2222 → :22` forward,
    /// which targets an address that does not exist on our custom subnet.
    #[must_use]
    pub fn argv(&self) -> Vec<String> {
        vec![
            "-config".to_string(),
            self.config_path.display().to_string(),
            "-listen".to_string(),
            format!("unix://{}", self.switch_socket.display()),
            "-ssh-port".to_string(),
            "-1".to_string(),
        ]
    }

    pub fn write_config(&self, leases: &[(Ipv4Addr, MacAddr)]) -> io::Result<()> {
        if let Some(dir) = self.config_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(
            &self.config_path,
            render_gvproxy_config(self.subnet, leases),
        )
    }

    /// Leases seed gvproxy's static-lease table at spawn only. Pass `&[]` for an empty table.
    ///
    /// Must be called within a tokio runtime, which runs the background supervision task.
    pub fn spawn(
        self,
        leases: &[(Ipv4Addr, MacAddr)],
    ) -> io::Result<(GvproxySupervisor, SwitchExit)> {
        self.write_config(leases)?;
        let child = Command::new(&self.binary).args(self.argv()).spawn()?;
        let (switch, exit) = GvproxySupervisor::supervise(
            child,
            self.term_timeout,
            self.switch_socket,
            self.datapath_check_interval,
        )?;
        tracing::info!(
            pid = switch.pid(),
            binary = %self.binary.display(),
            switch_socket = %switch.switch_socket().display(),
            config = %self.config_path.display(),
            "gvproxy switch spawned",
        );
        Ok((switch, exit))
    }
}

/// Dropping the handle without calling [`stop`](GvproxySupervisor::stop) SIGKILLs the process
/// without blocking, and the supervision task reaps it.
#[derive(Debug)]
pub struct GvproxySupervisor {
    /// The `Child` is owned by the supervision task, which is the sole reaper.
    pid: u32,
    /// A pidfd refers to the exact process instance, so signalling it never lands on a recycled
    /// PID. `pidfd_send_signal` returns `ESRCH` after the process exits.
    #[cfg(target_os = "linux")]
    pidfd: Arc<OwnedFd>,
    term_timeout: Duration,
    switch_socket: PathBuf,
    /// Set before any intentional teardown so the supervision task does not classify the child's
    /// exit as a crash.
    stopping: Arc<AtomicBool>,
    supervisor: Option<tokio::task::JoinHandle<()>>,
    datapath_monitor: Option<tokio::task::JoinHandle<()>>,
}

impl GvproxySupervisor {
    pub(crate) fn supervise(
        child: Child,
        term_timeout: Duration,
        switch_socket: PathBuf,
        datapath_check_interval: Duration,
    ) -> io::Result<(Self, SwitchExit)> {
        let pid = child
            .id()
            .expect("a freshly spawned child always has a PID before it is awaited");
        #[cfg(target_os = "linux")]
        let pidfd = {
            // SAFETY: syscall(SYS_pidfd_open, pid, 0) is the pidfd_open(2) syscall:
            // takes a pid_t and flags=0, touches no memory, returns an fd or -1.
            // Opening the pidfd before the supervision task is spawned guarantees
            // the child has not yet been reaped by any reaper.
            let raw = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_open,
                    pid as libc::c_long,
                    0i32 as libc::c_long,
                ) as libc::c_int
            };
            if raw < 0 {
                let err = io::Error::last_os_error();
                // No supervision task exists yet, so dropping `child` would not
                // reap it; kill it explicitly to avoid leaking the gvproxy process.
                let mut child = child;
                let _ = child.start_kill();
                return Err(err);
            }
            // SAFETY: raw is a valid file descriptor just returned by pidfd_open.
            Arc::new(unsafe { OwnedFd::from_raw_fd(raw) })
        };
        let stopping = Arc::new(AtomicBool::new(false));
        let (exit_tx, exit_rx) = oneshot::channel();
        // Each task runs in its own span that follows from this one. A task that kept the
        // `net.switch.start` span would hold the supervisor's start phase open (`telemetry::vm_task`).
        let supervisor = tokio::spawn(
            supervise_switch(child, pid, Arc::clone(&stopping), exit_tx)
                .instrument(crate::telemetry::vm_task("net.switch.supervise")),
        );
        let datapath_monitor = tokio::spawn(
            monitor_switch_datapath(
                switch_socket.clone(),
                datapath_check_interval,
                Arc::clone(&stopping),
            )
            .instrument(crate::telemetry::vm_task("net.switch.monitor")),
        );
        let switch = Self {
            pid,
            #[cfg(target_os = "linux")]
            pidfd,
            term_timeout,
            switch_socket,
            stopping,
            supervisor: Some(supervisor),
            datapath_monitor: Some(datapath_monitor),
        };
        Ok((switch, SwitchExit { rx: exit_rx }))
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    #[must_use]
    pub fn switch_socket(&self) -> &Path {
        &self.switch_socket
    }

    pub async fn stop(mut self) {
        // Mark the exit intentional before signalling so the supervision task classifies it as a
        // clean stop. `swap` pairs with the guard in `Drop`: if a drop already claimed teardown and
        // sent SIGKILL, the child may be reaped and its PID recycled, so `stop()` only awaits the
        // supervisor.
        let already_claimed = self.stopping.swap(true, Ordering::AcqRel);
        let Some(mut supervisor) = self.supervisor.take() else {
            return;
        };
        if let Some(monitor) = self.datapath_monitor.take() {
            monitor.abort();
        }
        if !already_claimed {
            #[cfg(target_os = "linux")]
            signal_via_pidfd(&self.pidfd, libc::SIGTERM, "SIGTERM");
            #[cfg(not(target_os = "linux"))]
            signal_child(self.pid as libc::pid_t, libc::SIGTERM, "SIGTERM");
        }
        if tokio::time::timeout(self.term_timeout, &mut supervisor)
            .await
            .is_err()
        {
            // Escalate even when another path already sent SIGTERM. Gating on `!already_claimed`
            // would let a gvproxy that ignores SIGTERM block `supervisor.await` and daemon shutdown
            // forever. On Linux the pidfd targets the exact process, so ESRCH after exit is benign.
            #[cfg(target_os = "linux")]
            signal_via_pidfd(&self.pidfd, libc::SIGKILL, "SIGKILL");
            #[cfg(not(target_os = "linux"))]
            signal_child(self.pid as libc::pid_t, libc::SIGKILL, "SIGKILL");
            let _ = supervisor.await;
        }
    }
}

impl Drop for GvproxySupervisor {
    fn drop(&mut self) {
        let Some(_supervisor) = self.supervisor.take() else {
            return;
        };
        if let Some(monitor) = self.datapath_monitor.take() {
            monitor.abort();
        }
        // `Drop` cannot await, so SIGKILL immediately and leave the supervision task to reap the
        // child. Only the first claimant of teardown signals: otherwise the child may be reaped and
        // its PID recycled, and the SIGKILL could land on an unrelated process.
        if !self.stopping.swap(true, Ordering::AcqRel) {
            #[cfg(target_os = "linux")]
            signal_via_pidfd(&self.pidfd, libc::SIGKILL, "SIGKILL");
            #[cfg(not(target_os = "linux"))]
            signal_child(self.pid as libc::pid_t, libc::SIGKILL, "SIGKILL");
            tracing::debug!(
                pid = self.pid,
                "gvproxy switch dropped without stop(); SIGKILL sent, reap deferred to supervisor",
            );
        }
    }
}

/// Notification that the supervised gvproxy switch exited unexpectedly, not through
/// [`GvproxySupervisor::stop`] or `Drop`.
#[derive(Debug)]
#[must_use = "await SwitchExit to learn when the gvproxy switch exits unexpectedly"]
pub struct SwitchExit {
    rx: oneshot::Receiver<ExitStatus>,
}

impl SwitchExit {
    /// `None` means the channel closed without a status: an intentional teardown, or `child.wait()`
    /// itself failed (logged in [`supervise_switch`]).
    pub async fn recv(self) -> Option<ExitStatus> {
        self.rx.await.ok()
    }
}

/// Awaits `child` and classifies its exit: with `stopping` set it is an orderly stop, otherwise it
/// is logged and sent on `exit_tx`. This task is the sole reaper of the child.
async fn supervise_switch(
    mut child: Child,
    pid: u32,
    stopping: Arc<AtomicBool>,
    exit_tx: oneshot::Sender<ExitStatus>,
) {
    match child.wait().await {
        Ok(status) => {
            if stopping.load(Ordering::Acquire) {
                tracing::info!(pid, code = status.code(), "gvproxy switch stopped");
            } else {
                tracing::error!(
                    pid,
                    code = status.code(),
                    "gvproxy switch exited unexpectedly",
                );
                // Receiver may already be dropped; the exit is logged regardless.
                let _ = exit_tx.send(status);
            }
        }
        Err(error) => {
            tracing::error!(pid, %error, "waiting on gvproxy switch failed");
        }
    }
}

/// Probes `socket` every `check_interval` and warns once when it stops accepting connections while
/// gvproxy still runs, which exit detection cannot see.
///
/// A hung accept loop with an empty backlog still completes a connect, so the probe cannot see it.
async fn monitor_switch_datapath(
    socket: PathBuf,
    check_interval: Duration,
    stopping: Arc<AtomicBool>,
) {
    // First probe one interval in: the startup readiness wait has already confirmed the socket
    // accepts connections.
    let mut lost = false;
    loop {
        tokio::time::sleep(check_interval).await;
        if stopping.load(Ordering::Acquire) {
            return;
        }
        match tokio::net::UnixStream::connect(&socket).await {
            Ok(stream) => {
                drop(stream);
                if lost {
                    tracing::info!(
                        switch_socket = %socket.display(),
                        "switch datapath recovered",
                    );
                    lost = false;
                }
            }
            Err(error) => {
                if !lost {
                    lost = true;
                    tracing::warn!(
                        switch_socket = %socket.display(),
                        %error,
                        "switch datapath lost: the gvproxy switch socket no longer accepts \
                         connections; guest attach and egress through this switch are down",
                    );
                }
            }
        }
    }
}

const RETIRED_HOST_EXPOSURE_ENV: &str = "MINVMD_HOST_EXPOSURE_PORTS";

/// Warns when the retired host-exposure variable is set and returns whether it was. Its value is
/// ignored.
fn warn_retired_host_exposure_env(value: Option<std::ffi::OsString>) -> bool {
    let Some(value) = value else {
        return false;
    };
    tracing::warn!(
        variable = RETIRED_HOST_EXPOSURE_ENV,
        value = %value.to_string_lossy(),
        "ignored MINVMD_HOST_EXPOSURE_PORTS: host.min.internal opens only the ports \
         that the [host-exposures] table of the client config.toml lists"
    );
    true
}

/// `ESRCH` after the process exits is silent, and the pidfd never lands on a recycled PID. Other
/// errors are logged.
#[cfg(target_os = "linux")]
fn signal_via_pidfd(pidfd: &OwnedFd, signal: libc::c_int, signal_name: &str) {
    // SAFETY: syscall(SYS_pidfd_send_signal, pidfd, sig, 0, 0) is the
    // pidfd_send_signal(2) syscall with a null siginfo_t (equivalent to kill(2));
    // it takes machine-word arguments, touches no memory, and returns 0 or -1.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd() as libc::c_long,
            signal as libc::c_long,
            0usize as libc::c_long, // null siginfo_t pointer
            0i32 as libc::c_long,   // flags = 0
        ) as libc::c_int
    };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            tracing::warn!(
                signal = signal_name,
                %error,
                "signal delivery to gvproxy switch failed via pidfd",
            );
        }
    }
}

/// `ESRCH` (the process already exited) is the expected teardown race and is silent. Teardown
/// cannot recover from another errno such as `EPERM`, so it is logged.
#[cfg(not(target_os = "linux"))]
fn signal_child(pid: libc::pid_t, signal: libc::c_int, signal_name: &str) {
    // SAFETY: `kill(2)` takes a pid and a signal number and touches no memory.
    let rc = unsafe { libc::kill(pid, signal) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            tracing::warn!(
                pid,
                signal = signal_name,
                %error,
                "signal delivery to gvproxy switch failed",
            );
        }
    }
}

/// A host gvproxy switch with its egress gate and Box Egress Proxy peer, running on a dedicated
/// current-thread tokio runtime.
///
/// The `minvmd` supervisor is synchronous, but [`GvproxyConfig::spawn`] and
/// [`GvproxySupervisor::stop`] need a tokio runtime. [`HostGvproxy::stop`] or `Drop` tears the
/// switch down and joins the runtime thread.
///
/// The static-lease table starts empty because the guest assigns IPs statically. gvproxy still
/// provides the subnet gateway and the host-loopback NAT alias from the config YAML.
#[derive(Debug)]
#[must_use = "dropping HostGvproxy stops the host gvproxy switch"]
pub struct HostGvproxy {
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    pid: u32,
}

impl HostGvproxy {
    /// Spawns the switch and its egress gate on a dedicated runtime. Returns once the gate is
    /// listening, the switch socket accepts connections and the peer is up. Supervision continues on the background runtime.
    ///
    /// `switch_sock` is gvproxy's `-listen` socket, and the gate binds the socket beside it
    /// ([`resolve_gate_sock`]). `registry` configures both halves: the switch gets its subnet and the
    /// gate gets a read-only view that shares its rows. Rows therefore cannot be compiled against a
    /// plan the switch does not serve, and later registrations reach the running gate. The gate
    /// starts before readiness is reported, so the guest meets a listening gate and never an open
    /// switch. A gate that cannot bind fails the bring-up instead of leaving egress unenforced.
    #[tracing::instrument(name = "net.switch.start", skip_all, fields(otel.status_code = tracing::field::Empty))]
    pub fn spawn(
        binary: PathBuf,
        switch_sock: PathBuf,
        datapath_check_interval: Duration,
        registry: &crate::box_registry::BoxRegistry,
        wire: BepWire,
        boxes: Arc<dyn BepBoxSource>,
    ) -> io::Result<Self> {
        // A failed start exports its span with an error status.
        let span = tracing::Span::current();
        let failed = crate::telemetry::ErrorUnlessOk::new(&span);
        let started = Self::spawn_inner(
            binary,
            switch_sock,
            datapath_check_interval,
            registry,
            wire,
            boxes,
        );
        if started.is_ok() {
            failed.ok();
        }
        started
    }

    fn spawn_inner(
        binary: PathBuf,
        switch_sock: PathBuf,
        datapath_check_interval: Duration,
        registry: &crate::box_registry::BoxRegistry,
        wire: BepWire,
        boxes: Arc<dyn BepBoxSource>,
    ) -> io::Result<Self> {
        let config = GvproxyConfig::new(binary, switch_sock)
            .with_datapath_check_interval(datapath_check_interval)
            // The switch serves the registry's address plan, so a lease the gate checks a frame's
            // source by is one the switch routes.
            .with_subnet(registry.subnet());
        let subnet = registry.subnet();
        let table = registry.table();
        // The retired variable no longer opens a port. The log line tells an operator who still sets
        // it why the alias stays closed.
        warn_retired_host_exposure_env(std::env::var_os(RETIRED_HOST_EXPOSURE_ENV));
        // The node-plane baseline covers what the in-VM daemon's own traffic may reach, built from the
        // same address plan as the rows. In force, the gate decides frames from the daemon's address
        // by it. Announced, the allow-all interim node row decides them instead. The host exposures
        // are a live table: the gate rereads it when the client `config.toml` changes.
        let baseline = NodePlaneBaseline::built_in(subnet)
            .with_host_exposures(host_exposures::HostExposures::client_config());
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<io::Result<u32>>();

        let thread = std::thread::Builder::new()
            .name("minvmd-gvproxy".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let (switch, exit) = match config.spawn(&[]) {
                        Ok(pair) => pair,
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                            return;
                        }
                    };
                    let pid = switch.pid();
                    // The gate starts beside the switch socket before anything reports ready: the
                    // guest's shuttle connects to it, not to the switch. `_gate` is held to the end of
                    // this block, so it lives and dies with the switch runtime, and dropping it stops
                    // the gate and every live relay.
                    let sock = switch.switch_socket().to_path_buf();
                    let _gate = match EgressGate::spawn(
                        shuttle::gate_sock_beside(&sock),
                        sock.clone(),
                        table,
                        baseline,
                    ) {
                        Ok(gate) => gate,
                        Err(e) => {
                            switch.stop().await;
                            drop(ready_tx.send(Err(e)));
                            return;
                        }
                    };
                    // A gvproxy that died during startup never binds its `-listen` socket, so the
                    // timeout turns it into an error instead of a ready report.
                    if let Err(e) = wait_for_switch_socket(&sock, SWITCH_SOCKET_READY_TIMEOUT).await
                    {
                        switch.stop().await;
                        drop(ready_tx.send(Err(e)));
                        return;
                    }
                    // Start the Box Egress Proxy peer once the switch socket accepts connections. It
                    // owns the proxy's address on the subnet and stops when this runtime drops. The
                    // supervisor supplies the wire and the registered boxes.
                    let _bep_peer = match BepPeer::spawn(&sock, subnet, wire, boxes).await {
                        Ok(peer) => peer,
                        Err(e) => {
                            tracing::error!(error = %e, "failed to start box egress proxy peer");
                            switch.stop().await;
                            drop(ready_tx.send(Err(e)));
                            return;
                        }
                    };
                    tracing::info!(
                        proxy_ip = %subnet.box_egress_proxy_address(),
                        proxy_mac = %subnet.bep_mac(),
                        "box egress proxy peer started",
                    );

                    if ready_tx.send(Ok(pid)).is_err() {
                        // Caller went away before learning the PID; tear down.
                        _bep_peer.shutdown().await;
                        switch.stop().await;
                        return;
                    }
                    // The peer goes first, so its reader is not the one to find the switch socket
                    // closed.
                    tokio::select! {
                        _ = stop_rx => {
                            _bep_peer.shutdown().await;
                            switch.stop().await;
                            drop(_gate);
                        }
                        status = exit.recv() => {
                            tracing::error!(
                                pid,
                                code = status.and_then(|s| s.code()),
                                "host gvproxy switch exited unexpectedly",
                            );
                            // gvproxy is already gone; drop the handles (no signal).
                            drop(_bep_peer);
                            drop(_gate);
                            drop(switch);
                        }
                    }
                });
            })?;

        match ready_rx.recv() {
            Ok(Ok(pid)) => Ok(Self {
                stop_tx: Some(stop_tx),
                thread: Some(thread),
                pid,
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            // The runtime thread panicked before reporting.
            Err(_) => {
                let _ = thread.join();
                Err(io::Error::other(
                    "the VM's network helper (gvproxy) stopped before it was ready",
                ))
            }
        }
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if let Some(stop_tx) = self.stop_tx.take() {
            // A failed send means the runtime thread already exited (e.g. gvproxy
            // crashed); nothing more to signal.
            let _ = stop_tx.send(());
        }
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::warn!(pid = self.pid, "host gvproxy supervisor thread panicked");
        }
    }
}

impl Drop for HostGvproxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// VM-wide egress policy: restricts all of a VM's traffic to the listed subnets, DNS hosts and
/// protocols. An empty policy imposes no restriction. Nothing enforces it yet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmEgressPolicy {
    allow_subnets: Vec<String>,
    allow_dns_hosts: Vec<String>,
    allow_protocols: Vec<IpProto>,
}

impl VmEgressPolicy {
    #[must_use]
    pub fn allow_all() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_subnets(mut self, subnets: impl IntoIterator<Item = String>) -> Self {
        self.allow_subnets = subnets.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_dns_hosts(mut self, hosts: impl IntoIterator<Item = String>) -> Self {
        self.allow_dns_hosts = hosts.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_protocols(mut self, protocols: impl IntoIterator<Item = IpProto>) -> Self {
        self.allow_protocols = protocols.into_iter().collect();
        self
    }

    #[must_use]
    pub fn is_allow_all(&self) -> bool {
        self.allow_subnets.is_empty()
            && self.allow_dns_hosts.is_empty()
            && self.allow_protocols.is_empty()
    }

    #[must_use]
    pub fn allow_subnets(&self) -> &[String] {
        &self.allow_subnets
    }

    #[must_use]
    pub fn allow_dns_hosts(&self) -> &[String] {
        &self.allow_dns_hosts
    }

    #[must_use]
    pub fn allow_protocols(&self) -> &[IpProto] {
        &self.allow_protocols
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tracing_subscriber::fmt::MakeWriter;

    #[test]
    fn retired_host_exposure_env_is_warned_when_set() {
        assert!(!warn_retired_host_exposure_env(None));
        assert!(warn_retired_host_exposure_env(Some("8080".into())));
    }

    fn spawn_sleep() -> Child {
        Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep")
    }

    fn pid_is_alive(pid: u32) -> bool {
        // signal 0 probes for existence without delivering a signal.
        // SAFETY: kill(pid, 0) touches no memory and only reports liveness.
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }

    /// A stand-in "gvproxy" that stays alive whatever argv [`HostGvproxy::spawn`] hands it. A bare
    /// `sleep` misparses those flags and exits within ~1 ms, which races the supervisor's reaper
    /// against the `pid_is_alive` assertions. This script `exec`s a long sleep and ignores its
    /// arguments.
    fn stayalive_gvproxy(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("stayalive-gvproxy.sh");
        std::fs::write(&path, "#!/bin/sh\nexec sleep 1000\n").expect("write stand-in gvproxy");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod stand-in gvproxy");
        path
    }

    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl CaptureWriter {
        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureWriter;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    async fn wait_for_log(buf: &CaptureWriter, needle: &str, deadline: tokio::time::Instant) {
        loop {
            let logged = buf.contents();
            if logged.contains(needle) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected {needle:?} in the captured log within the deadline, got: {logged}",
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn argv_listens_on_switch_socket() {
        let cfg = GvproxyConfig::new(
            PathBuf::from("/usr/bin/gvproxy"),
            PathBuf::from("/run/minvmd/switch.sock"),
        );
        assert_eq!(
            cfg.argv(),
            vec![
                "-config".to_string(),
                "/run/minvmd/gvproxy.yaml".to_string(),
                "-listen".to_string(),
                "unix:///run/minvmd/switch.sock".to_string(),
                "-ssh-port".to_string(),
                "-1".to_string(),
            ]
        );
        assert_eq!(cfg.config_path(), Path::new("/run/minvmd/gvproxy.yaml"));
    }

    #[test]
    fn config_yaml_carries_subnet_gateway_and_leases() {
        let ip = Ipv4Addr::new(100, 64, 0, 2);
        let mac = MacAddr::for_switch_ip(ip);
        let yaml = render_gvproxy_config(SwitchSubnet::default(), &[(ip, mac)]);
        assert!(yaml.contains("subnet: \"100.64.0.0/16\""));
        assert!(yaml.contains("gatewayIP: \"100.64.0.1\""));
        assert!(yaml.contains(&format!("\"{ip}\": \"{mac}\"")));
        // Host alias is NAT'd to loopback and never allocated.
        assert!(yaml.contains("\"100.64.255.254\": \"127.0.0.1\""));
        // The host switch answers `host.min.internal` in its static zone at the NAT'd alias.
        assert!(yaml.contains("    - name: \"min.internal.\"\n"));
        assert!(yaml.contains("        - name: \"host\"\n          ip: \"100.64.255.254\"\n"));
    }

    #[test]
    fn empty_config_still_emits_a_lease_map() {
        let yaml = render_gvproxy_config(SwitchSubnet::default(), &[]);
        assert!(yaml.contains("dhcpStaticLeases:"));
        assert!(yaml.contains("{}"));
    }

    #[test]
    fn write_config_creates_parent_and_file() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let cfg = GvproxyConfig::new(
            PathBuf::from("/usr/bin/gvproxy"),
            dir.path().join("nested/switch.sock"),
        );
        let ip = Ipv4Addr::new(100, 64, 0, 2);
        cfg.write_config(&[(ip, MacAddr::for_switch_ip(ip))])
            .expect("write config");
        let body = std::fs::read_to_string(cfg.config_path()).expect("read config");
        assert!(body.contains("100.64.0.0/16"));
        // The switch config raises the outbound TCP bounds so a burst of connections from a box is
        // not held to the built-in number of dials in flight.
        assert!(body.contains("\n  tcpMaxInFlight: 512\n"), "{body}");
        assert!(body.contains("\n  tcpConnectTimeout: 30\n"), "{body}");
    }

    fn supervise_sleep() -> (GvproxySupervisor, SwitchExit) {
        // A datapath check interval longer than any test run: these tests stand
        // in for the exit-detection half and must stay quiet about the socket
        // path not existing.
        GvproxySupervisor::supervise(
            spawn_sleep(),
            Duration::from_secs(2),
            PathBuf::from("/run/minvmd/switch.sock"),
            Duration::from_secs(3600),
        )
        .expect("supervise sleep")
    }

    async fn await_reaped(pid: u32) -> bool {
        for _ in 0..200 {
            if !pid_is_alive(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn stop_terminates_supervised_child() {
        let (switch, _exit) = supervise_sleep();
        let pid = switch.pid();
        assert!(pid_is_alive(pid), "child should be alive before stop");

        switch.stop().await;
        assert!(!pid_is_alive(pid), "child must be terminated after stop");
    }

    #[tokio::test]
    async fn drop_sigkills_supervised_child_without_blocking() {
        let (switch, _exit) = supervise_sleep();
        let pid = switch.pid();
        assert!(pid_is_alive(pid), "child should be alive before drop");

        drop(switch);
        assert!(
            await_reaped(pid).await,
            "child must be killed and reaped after drop",
        );
    }

    #[tokio::test]
    async fn unexpected_exit_fires_notify() {
        let (switch, exit) = GvproxySupervisor::supervise(
            Command::new("true").spawn().expect("spawn true"),
            Duration::from_secs(2),
            PathBuf::from("/run/minvmd/switch.sock"),
            Duration::from_secs(3600),
        )
        .expect("supervise true");

        let status = tokio::time::timeout(Duration::from_secs(5), exit.recv())
            .await
            .expect("unexpected-exit notify should fire within 5s");
        assert!(
            status.is_some(),
            "an unexpected exit must deliver an ExitStatus over the notify channel",
        );

        // `switch` is kept alive until after the notify so `stopping` stays
        // false while the supervisor classifies the exit.
        drop(switch);
    }

    /// A lost datapath is warned about while the gvproxy process keeps running, so exit detection
    /// never fires and the warning must come from the periodic check. The interval is tightened to
    /// 50 ms.
    #[tokio::test]
    async fn lost_datapath_warns_within_one_minute() {
        assert!(
            DEFAULT_DATAPATH_CHECK_INTERVAL < Duration::from_secs(60),
            "the default datapath check interval must stay under a minute \
             for the warning to land within NET-023's bound",
        );

        // A real listener stands in for gvproxy's `-listen` socket: the probe
        // needs only a connectable socket, never an accept.
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("switch.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind stand-in socket");

        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let (switch, _exit) = GvproxySupervisor::supervise(
            spawn_sleep(),
            Duration::from_secs(5),
            sock.clone(),
            Duration::from_millis(50),
        )
        .expect("supervise sleep");
        let pid = switch.pid();
        assert!(pid_is_alive(pid), "switch process must stay alive");

        tokio::time::sleep(Duration::from_millis(200)).await;
        let logged = buf.contents();
        assert!(
            !logged.contains("switch datapath lost"),
            "a healthy datapath must not warn, got: {logged}",
        );

        drop(listener);
        std::fs::remove_file(&sock).expect("remove switch socket");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        wait_for_log(&buf, "switch datapath lost", deadline).await;
        let logged = buf.contents();
        assert!(
            logged.contains(&sock.display().to_string()),
            "the datapath-lost warning must carry the switch socket, got: {logged}",
        );
        assert!(pid_is_alive(pid), "switch process must still be alive");

        let restored =
            std::os::unix::net::UnixListener::bind(&sock).expect("re-bind stand-in socket");
        wait_for_log(
            &buf,
            "switch datapath recovered",
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        drop(restored);

        switch.stop().await;
        assert!(!pid_is_alive(pid), "child must be terminated after stop");
    }

    /// A pidfd opened before the child is reaped refers to that process instance, so after the reap
    /// `pidfd_send_signal` returns `ESRCH` instead of hitting a recycled PID.
    #[cfg(target_os = "linux")]
    #[test]
    fn pidfd_signal_to_reaped_child_returns_esrch() {
        let mut child = std::process::Command::new("true")
            .spawn()
            .expect("spawn true");
        let pid = child.id();

        // SAFETY: syscall(SYS_pidfd_open, pid, 0) touches no memory and returns an fd or -1.
        let raw = unsafe {
            libc::syscall(
                libc::SYS_pidfd_open,
                pid as libc::c_long,
                0i32 as libc::c_long,
            ) as libc::c_int
        };
        assert!(
            raw >= 0,
            "pidfd_open should succeed for a running/zombie child"
        );
        // SAFETY: raw is the valid fd just returned by pidfd_open.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };

        let status = child.wait().expect("wait");
        assert!(status.success(), "true must exit 0");

        // SAFETY: syscall(SYS_pidfd_send_signal, ...) touches no memory; returns 0 or -1.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd() as libc::c_long,
                libc::SIGTERM as libc::c_long,
                0usize as libc::c_long,
                0i32 as libc::c_long,
            ) as libc::c_int
        };
        assert_eq!(rc, -1, "pidfd_send_signal to reaped child must fail");
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH),
            "errno must be ESRCH — not a recycled-PID hit",
        );
    }

    /// An empty registry: no frames flow through the stand-in switch.
    fn empty_box_registry() -> crate::box_registry::BoxRegistry {
        crate::box_registry::BoxRegistry::new(SwitchSubnet::default())
    }

    /// No box rides the stand-in switch. The wiring names an acceptor socket where nothing listens,
    /// which these tests do not observe.
    struct NoBoxes;

    impl BepBoxSource for NoBoxes {
        fn box_switch_addresses(&self) -> Vec<Ipv4Addr> {
            Vec::new()
        }
    }

    /// The delivery wiring the supervision tests hand the switch runtime:
    /// an acceptor path nothing listens at and a token nothing presents.
    fn idle_bep_wire(dir: &std::path::Path) -> BepWire {
        BepWire::new(
            dir.join("gvproxy-bep.sock"),
            [0u8; switch::bep_host::TOKEN_LEN],
        )
    }

    #[test]
    fn host_gvproxy_spawns_supervises_and_stops() {
        // A stay-alive script stands in for gvproxy. The supervisor probes the `-listen` socket
        // before reporting ready, so bind a stand-in listener (the script ignores its argv).
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("gvproxy-switch.sock");
        let _switch_listener =
            std::os::unix::net::UnixListener::bind(&sock).expect("bind stand-in switch socket");
        let gvproxy = HostGvproxy::spawn(
            stayalive_gvproxy(dir.path()),
            sock,
            DEFAULT_DATAPATH_CHECK_INTERVAL,
            &empty_box_registry(),
            idle_bep_wire(dir.path()),
            Arc::new(NoBoxes),
        )
        .expect("spawn host gvproxy");
        let pid = gvproxy.pid();
        assert!(
            pid_is_alive(pid),
            "host gvproxy should be alive after spawn"
        );
        gvproxy.stop();
        // `stop()` joins the runtime thread, which returns only once gvproxy has been reaped.
        assert!(
            !pid_is_alive(pid),
            "host gvproxy must be stopped after stop()"
        );
    }

    #[test]
    fn host_gvproxy_drop_stops_the_switch() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("gvproxy-switch.sock");
        let _switch_listener =
            std::os::unix::net::UnixListener::bind(&sock).expect("bind stand-in switch socket");
        let gvproxy = HostGvproxy::spawn(
            stayalive_gvproxy(dir.path()),
            sock,
            DEFAULT_DATAPATH_CHECK_INTERVAL,
            &empty_box_registry(),
            idle_bep_wire(dir.path()),
            Arc::new(NoBoxes),
        )
        .expect("spawn host gvproxy");
        let pid = gvproxy.pid();
        assert!(pid_is_alive(pid));
        drop(gvproxy);
        assert!(
            !pid_is_alive(pid),
            "dropping HostGvproxy must stop the switch"
        );
    }

    #[test]
    fn host_gvproxy_spawn_reports_launch_failure() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("gvproxy-switch.sock");
        let err = HostGvproxy::spawn(
            PathBuf::from("/nonexistent/definitely/not/gvproxy"),
            sock,
            DEFAULT_DATAPATH_CHECK_INTERVAL,
            &empty_box_registry(),
            idle_bep_wire(dir.path()),
            Arc::new(NoBoxes),
        )
        .expect_err("spawning a missing binary must fail");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// The gate listens beside the switch socket before the runtime reports the switch ready, so the
    /// guest can reach the switch only through it.
    #[test]
    fn host_gvproxy_starts_the_gate_beside_the_switch_socket() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("gvproxy-switch.sock");
        let _switch_listener =
            std::os::unix::net::UnixListener::bind(&sock).expect("bind stand-in switch socket");
        let gvproxy = HostGvproxy::spawn(
            stayalive_gvproxy(dir.path()),
            sock.clone(),
            DEFAULT_DATAPATH_CHECK_INTERVAL,
            &empty_box_registry(),
            idle_bep_wire(dir.path()),
            Arc::new(NoBoxes),
        )
        .expect("spawn host gvproxy");

        let gate_sock = dir.path().join("gvproxy-gate.sock");
        assert_eq!(
            gate_sock,
            shuttle::gate_sock_beside(&sock),
            "the gate binds the socket named beside the switch socket"
        );
        assert!(
            std::os::unix::net::UnixStream::connect(&gate_sock).is_ok(),
            "the gate is listening before the switch runtime reports ready"
        );

        gvproxy.stop();
    }

    /// The switch is configured with the registry's subnet, the plan the gate's rows compile
    /// against, not a default the two merely share.
    #[test]
    fn host_gvproxy_serves_the_registrys_subnet() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("gvproxy-switch.sock");
        let _switch_listener =
            std::os::unix::net::UnixListener::bind(&sock).expect("bind stand-in switch socket");
        // Not the default plan: the default is what the registry and the config
        // coincidentally use anyway, so it could not tell the coupling from
        // the coincidence.
        let subnet =
            SwitchSubnet::new(Ipv4Addr::new(100, 80, 0, 0), 16).expect("a /16 is a valid plan");
        let registry = crate::box_registry::BoxRegistry::new(subnet);
        let gvproxy = HostGvproxy::spawn(
            stayalive_gvproxy(dir.path()),
            sock,
            DEFAULT_DATAPATH_CHECK_INTERVAL,
            &registry,
            idle_bep_wire(dir.path()),
            Arc::new(NoBoxes),
        )
        .expect("spawn host gvproxy");

        let config = dir.path().join("gvproxy.yaml");
        let yaml = std::fs::read_to_string(&config).expect("the switch runtime wrote its config");
        assert!(
            yaml.contains("subnet: \"100.80.0.0/16\""),
            "the switch serves the registry's subnet, not a default one, got: {yaml}"
        );
        gvproxy.stop();
    }

    #[test]
    fn vm_egress_policy_allow_all_by_default() {
        assert!(VmEgressPolicy::allow_all().is_allow_all());
        let policy = VmEgressPolicy::allow_all()
            .with_subnets(["10.0.0.0/8".to_string()])
            .with_protocols([IpProto::Tcp]);
        assert!(!policy.is_allow_all());
        assert_eq!(policy.allow_subnets(), ["10.0.0.0/8"]);
        assert_eq!(policy.allow_protocols(), [IpProto::Tcp]);
        assert!(policy.allow_dns_hosts().is_empty());
    }
}
