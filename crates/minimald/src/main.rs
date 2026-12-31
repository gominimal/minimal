//! The minimal daemon, an SSH server which hosts sessions and
//! task/sandbox executions within them.
#![recursion_limit = "256"]

use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use paths::{CwdRelative, Daemon, DaemonAbsPath, sub_path};
use std::io::Write as _;
use tokio::{net::UnixListener, runtime::Builder};

use minimald::server::{Config, HostKey, Server};

mod logging;
use logging::{DaemonLogger, LogMode};

#[cfg(target_os = "linux")]
use minimald::cloexec_vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener};

/// Base AF_VSOCK port the guest relay listens on. Instance N listens on this plus N.
#[cfg(target_os = "linux")]
const DEFAULT_VSOCK_PORT_BASE: u32 = 2222;

/// Receive window installed on the guest's vsock listener, in bytes.
///
/// `virtio_transport_inc_rx_pkt` resets the connection with `ENOBUFS` when the queued
/// socket-buffer overhead exceeds the window (`(queue_len + 1) * SKB_TRUESIZE(0) > buf_alloc`).
/// Under receiver backpressure libkrun shrinks packets to roughly 540 bytes, below the 576-byte
/// per-skb overhead on arm64, so a workspace upload hits that ceiling at the 256 KiB default with
/// window still unused. 8 MiB keeps a normal upload clear of it, but a larger upload or a slower
/// reader can still reach it.
#[cfg(target_os = "linux")]
const VSOCK_RX_WINDOW_BYTES: u64 = 8 * 1024 * 1024;

/// Set by `spawn_detached` on the child, whose stdio is `/dev/null`, so `async_main` logs to a
/// rolling file.
const DETACHED_ENV: &str = "MINIMALD_DETACHED";

#[derive(Parser)]
#[command(name = "minimald", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "The Minimal daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,

    #[command(flatten)]
    global_args: GlobalArgs,
}

impl Cli {
    pub fn minimal_state_dir(&self) -> DaemonAbsPath {
        match &self.global_args.minimal_state_dir {
            Some(p) => p
                .resolve()
                .expect("could not resolve --minimal-state-dir against the current directory"),
            None => paths::minimal_state_dir(),
        }
    }

    pub fn minimal_cache_dir(&self) -> DaemonAbsPath {
        match &self.global_args.minimal_cache_dir {
            Some(p) => p
                .resolve()
                .expect("could not resolve --minimal-cache-dir against the current directory"),
            None => paths::minimal_cache_dir(),
        }
    }

    fn listen_args(&self) -> Option<&ListenArgs> {
        match &self.command {
            Command::Run(a) => Some(a),
            _ => None,
        }
    }

    fn instance_num(&self) -> u32 {
        self.listen_args().map(|a| a.instance_num).unwrap_or(0)
    }

    pub fn client_instance_dir(&self) -> DaemonAbsPath {
        paths::host_dir(
            &self.minimal_state_dir(),
            paths::HostKind::Minimald,
            self.instance_num(),
        )
    }

    /// The SSH options and values, and the ssh server name, for connecting to the UDS socket.
    pub fn ssh_args(&self) -> (Vec<(&'static str, String)>, String) {
        (
            vec![
                (
                    "ProxyCommand",
                    if cfg!(target_os = "macos") {
                        format!("nc -U {}", self.listen_on())
                    } else {
                        format!("socat - UNIX-CONNECT:{}", self.listen_on())
                    },
                ),
                (
                    "UserKnownHostsFile",
                    sub_path!(self.client_instance_dir(), "known_hosts")
                        .as_utf8_path()
                        .to_string(),
                ),
            ],
            paths::host_name(paths::HostKind::Minimald, self.instance_num()),
        )
    }

    pub fn listen_on(&self) -> DaemonAbsPath {
        self.client_instance_dir()
            .sub_path_unchecked(paths::SSH_SOCK_FILE)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Generate shell completion script
    #[command(
        long_about = "Generate a shell tab-completion script for the minimal daemon.\nSupported shells include bash, zsh, elvish and fish.\n\n   source <(minimald completions bash)"
    )]
    Completions(CompletionsArgs),
    /// Runs the minimald server in the foreground.
    Run(ListenArgs),
    /// Internal: join a box's namespaces and run a program there.
    ///
    /// Not a supported command line — this is the daemon re-execing itself to
    /// power launching a process in existing namespaces.
    #[command(name = minimald::nsenter::SUBCOMMAND, hide = true)]
    Nsenter(minimald::nsenter::ShimArgs),
}

/// The arguments for the completions subcommand.
#[derive(Debug, clap::Args)]
struct CompletionsArgs {
    /// The shell type for a CLI completion script should be printed
    #[arg(value_parser)]
    shell: Shell,
}

/// Shared arguments for all subcommands.
#[derive(Debug, Args)]
pub struct GlobalArgs {
    /// Override the directory where state is stored (default: $XDG_STATE_DIR/minimal)
    #[arg(long, alias = "minimal_dir")]
    minimal_state_dir: Option<CwdRelative<Daemon>>,
    /// Override the directory where artifacts are cached (default: $XDG_CACHE_DIR/minimal)
    #[arg(long)]
    minimal_cache_dir: Option<CwdRelative<Daemon>>,

    /// Load the minimal standard library from the given path instead
    #[arg(long)]
    #[clap(hide = true)]
    stdlib_dir: Option<CwdRelative<Daemon>>,

    /// Configure the number of parallel builds
    #[arg(short, long, global = true)]
    #[clap(hide = true)]
    num_parallel_builds: Option<usize>,
}

/// Arguments describing where minimald should listen for connections.
#[derive(Debug, Args)]
pub struct ListenArgs {
    /// Instance number for this minimald; determines client-relevant paths under
    /// `<minimal_state_dir>/providers/local-minimald<instance-num>`.
    ///
    /// The SSH socket is accessible as `ssh.sock`.
    #[arg(long, default_value_t = 0)]
    instance_num: u32,

    /// Host the SSH socket over vsock instead of UDS.
    ///
    /// The vsock port will be `DEFAULT_VSOCK_PORT_BASE` + `instance_num`.
    #[arg(long, default_value_t = false)]
    vsock: bool,

    /// Mount `/dev`. Only useful if minimald is a VM's init process.
    #[arg(long, default_value_t = false)]
    #[clap(hide = true)]
    mount_dev: bool,

    /// Mounts the given device as the rootfs and pivot to it. This also mounts
    /// standard puesdo-filesystems in the / including proc, sys, dev, and run.
    #[arg(long)]
    #[clap(hide = true)]
    mount_rootfs: Option<String>,

    /// Device to format-on-first-boot + mount as the writable state volume at
    /// `/var/lib/minimal` when running as a microVM init (R1.5/R1.6). When set
    /// and the mount succeeds, cache + state are relocated onto it. Only useful
    /// as a VM init process; `None` leaves state on the tmpfs default.
    #[arg(long)]
    #[clap(hide = true)]
    mk_mount_state_volume: Option<String>,

    /// Raise `RLIMIT_NOFILE`, soft and hard, to this many descriptors, which
    /// everything the daemon forks inherits. Only useful as a VM init process,
    /// where nothing else widens the kernel's 1024-fd default; `None` keeps the
    /// limits we were started with.
    #[arg(long)]
    #[clap(hide = true)]
    rlimit_nofile: Option<u64>,

    /// Vsock port to listen on for host time updates: 8-byte little-endian
    /// nanoseconds-since-epoch stamps, dialed in by the host half in `minvmd`
    /// (see `guest::run_timekeep_listener`). Only useful as a VM init process;
    /// `None` leaves the guest clock free-running.
    #[arg(long)]
    #[clap(hide = true)]
    timekeep_listener_port: Option<u32>,

    /// Port the host-side hostname proxy must listen on, when this deployment
    /// pins one — the port clients point `HTTP(S)_PROXY` at, whose documented
    /// default is 7654. Unset (the default) tries that default first and only
    /// when it is busy asks the OS for a free port, which the daemon reports
    /// wherever a client needs it: `min ls` prints it, and a second daemon on
    /// the same machine gets its own port instead of silently losing hostname
    /// routing. A pinned port that is busy stays a hard failure — the
    /// operator named it, and moving the listener would hide the loss.
    #[arg(long)]
    hostname_proxy_port: Option<u16>,

    /// Port the machine's box-zone answerer serves on (UDP), when this
    /// deployment pins one — the port the host's resolver is pointed at to
    /// answer `*.min.internal`, whose documented default is 7656. On a
    /// native host the daemon is first a client of the installed
    /// `minzoned` service (its rows publish over the machine-global
    /// channel and it hosts nothing); the port is the hook port it hosts
    /// the single-operator interim on while no service serves, and
    /// unlike the hostname proxy there is no select-when-busy for it: the
    /// address is the one the host's resolver is routed to, so a held
    /// hook port is a surfaced error, never a move.
    #[arg(long)]
    zone_answerer_port: Option<u16>,

    /// Daemonize: spawn minimald in a new session (setsid) and return once the
    /// SSH socket accepts connections, or an 8s timeout elapses. Used by the
    /// `min` CLI to auto-start a native daemon on Linux.
    #[arg(long, default_value_t = false)]
    detach: bool,

    /// Path to the gvproxy ("gvisor-tap-vsock") binary backing the per-host
    /// `OwnIp` switch. Defaults to the installed location when unset: the
    /// user-local `bin/gvproxy-min` the installer stamps, else the system
    /// install path. Point it at a local build to run own-IP without an
    /// install.
    #[arg(long)]
    gvproxy_bin: Option<std::path::PathBuf>,

    /// Keep the earlier allow-all egress default for a box that declares no
    /// `egress` section (NET-077). With the deny-all default in force (see
    /// [`boxes::EGRESS_DEFAULT_PHASE`]), an own-address box created with
    /// no egress declaration reaches nothing outside itself (NET-074) and
    /// shows `deny-all (default)` in `min session policy` (NET-075). Opt out
    /// to keep the prior default — a deployment that cannot carry the change
    /// yet — and retire the flag once yours declares its boxes' egress. A
    /// box that declares its own egress section is unaffected either way.
    /// `MINIMALD_EGRESS_DENY_ALL_OPT_OUT=1` in the environment opts out too,
    /// and survives the restarts `min` makes without the flag.
    #[arg(long, default_value_t = false)]
    egress_deny_all_opt_out: bool,
}

/// The environment fallback for `run --egress-deny-all-opt-out`.
/// `min` auto-starts the native daemon with no flags and the daemon inherits the environment, so
/// an exported value keeps the opt-out across restarts. The name is the boot token a VM host hands
/// its guest daemon ([`minimald::guest::HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN`]).
const EGRESS_DENY_ALL_OPT_OUT_ENV: &str = minimald::guest::HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN;

/// The daemon's deny-all opt-out: the `run` flag, or `env` read through the parse every opt-out
/// reader shares (`1`, `true`, `yes` or `on`).
fn egress_deny_all_opt_out(flag: bool, env: Option<&str>) -> bool {
    flag || boxes::egress_deny_all_opt_out_from_raw(env)
}

#[derive(Debug)]
pub enum MainError {
    IO(std::io::Error, &'static str),
    Other(String),
    /// A newer build wrote the box state. `main` prints the text as it is and exits non-zero.
    StateRefused(String),
}

/// The refusal text when a newer build wrote the box state under `state_dir`. Any other error of
/// the check is left to the store's own open.
fn state_refusal(state_dir: &DaemonAbsPath) -> Option<String> {
    let err = boxes::store::check_state_format(state_dir.as_utf8_path()).err()?;
    boxes::store::NewerStateFormat::from_io(&err).map(ToString::to_string)
}

impl From<russh::keys::ssh_key::Error> for MainError {
    fn from(value: russh::keys::ssh_key::Error) -> Self {
        Self::Other(format!("ssh key: {value}"))
    }
}
impl From<russh::keys::Error> for MainError {
    fn from(value: russh::keys::Error) -> Self {
        Self::Other(format!("ssh key: {value}"))
    }
}

/// Flattens an error and its `source()` chain into one line.
fn error_chain(err: &dyn std::error::Error) -> String {
    std::iter::successors(err.source(), |e| e.source()).fold(err.to_string(), |mut acc, e| {
        acc.push_str(&format!(": {e}"));
        acc
    })
}

/// The microVM guest's READY beacon span, a child of the `TRACEPARENT` minvmd put on the kernel
/// command line when telemetry is on. Its ids are recorded for the file log as `exec::adopt_trace`
/// does: the exported span's, else a child of the host's context, else fresh ones.
fn guest_ready_span() -> tracing::Span {
    use minimald_rpc::trace::{TRACEPARENT_ENV, TraceContext};
    let span = tracing::info_span!(
        "guest.ready",
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
    );
    let parent = mlog::otel::exporting()
        .then(|| std::env::var(TRACEPARENT_ENV).ok())
        .flatten()
        .and_then(|v| TraceContext::parse_traceparent(&v));
    let ctx = mlog::otel::align(&span, parent.as_ref().map(TraceContext::parts))
        .map(|(t, s, f)| TraceContext::from_parts(t, s, f))
        .unwrap_or_else(|| {
            parent
                .as_ref()
                .map(TraceContext::child)
                .unwrap_or_else(TraceContext::mint)
        });
    span.record("trace_id", tracing::field::display(ctx.trace_id_hex()));
    span.record("span_id", tracing::field::display(ctx.span_id_hex()));
    if let Some(parent) = &parent {
        span.record(
            "parent_span_id",
            tracing::field::display(parent.span_id_hex()),
        );
    }
    span
}

/// Sets `path` to `mode`, whatever the umask gave it. The daemon's socket
/// takes every command its user may run, and an un-enrolled host has no other
/// check on who connects, so the socket and the directory that holds it
/// must admit their owner alone.
fn restrict_to_owner(path: impl AsRef<std::path::Path>, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Open (creating if absent) a lock file; only its fd matters, for flock.
fn open_lock_file(path: impl AsRef<std::path::Path>) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
}

/// Gives `SIGCHLD` its default action. A process keeps the signals its caller ignored, across an
/// exec too, and the kernel keeps no exit status for the children of one that ignores `SIGCHLD`: a
/// daemon started that way would lose the status of every box and helper it waits for.
fn keep_exit_statuses() {
    // SAFETY: the default action runs no code of ours, and this process has one thread.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
}

fn main() -> Result<(), MainError> {
    // First, so the subcommands below and everything they start have it too.
    keep_exit_statuses();

    // We re-exec to power some machinery for joining namespaces, do that before async/other-threads
    // are setup.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == minimald::nsenter::SUBCOMMAND)
    {
        let Command::Nsenter(args) = Cli::parse().command else {
            unreachable!(
                "argv[1] is {}, so clap parsed that subcommand",
                minimald::nsenter::SUBCOMMAND
            )
        };
        let code =
            minimald::nsenter::shim_main(args).map_err(|e| MainError::Other(error_chain(&e)))?;
        std::process::exit(code);
    }

    // A build box's fetch process: one download, in the namespace the sandbox
    // gave it. Nothing of the daemon starts.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == op::build_box::BUILD_FETCH_SUBCOMMAND)
    {
        let args = std::env::args_os().skip(2).collect();
        minimald::build_boxes::fetch_main(args).map_err(MainError::Other)?;
        return Ok(());
    }

    // As the microVM's init, fork the daemon off while this process is still single-threaded. Pid
    // 1 stays behind to reap the orphans, which the daemon cannot do without stealing its own
    // children's exit statuses (see `minimald::reaper`). Returns in the daemon only.
    #[cfg(target_os = "linux")]
    if is_minimal_microvm() {
        minimald::reaper::split_init();
    }

    // What the kernel lets this daemon write into a box's id maps
    // (`boxlaunch::authority`), read while this process has one thread and
    // kept for its life. The microVM's daemon has no `/proc` yet, and reads
    // it once it is in its rootfs.
    #[cfg(target_os = "linux")]
    if !is_minimal_microvm() {
        let _ = boxlaunch::daemon_ids();
    }

    let runtime = Builder::new_multi_thread()
        .thread_name("minimald-worker")
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .unwrap();
    // The microVM's egress lives outside the server runtime so the final telemetry flush still
    // has a network. See [`GuestEgress`].
    let mut egress = GuestEgress::new(is_minimal_microvm());
    let result = runtime.block_on(async_main(&mut egress));

    // Drop the tasks still running when `async_main` returns before the final telemetry flush.
    // Their spans end as they are dropped and must reach the exporter, or the spans they parented
    // are orphans in their trace. Bounded so a stuck task cannot hold the exit.
    runtime.shutdown_timeout(std::time::Duration::from_secs(2));
    mlog::otel::shutdown(std::time::Duration::from_secs(5));
    // The guest's forwarded records: give the sender a moment to
    // write the spans that just ended to the host before the VM goes down.
    #[cfg(target_os = "linux")]
    if is_minimal_microvm()
        && !minimald::telemetry_forward::drain(std::time::Duration::from_millis(500))
    {
        tracing::warn!(
            "telemetry forward: records still queued at shutdown; the host spool keeps what arrived"
        );
    }
    egress.tear_down();

    // The microVM daemon must not return: exiting init panics the guest kernel and wedges the VM.
    // When the daemon runs as pid 1's fork, pid 1 would only take the VM down after it, without
    // this log line. So shut the VM down here, on a clean and a failed shutdown alike. Diverges
    // on success.
    #[cfg(target_os = "linux")]
    if is_minimal_microvm() {
        match &result {
            Ok(()) => tracing::info!("microVM init finished; shutting the VM down"),
            Err(e) => tracing::error!(error = ?e, "microVM init failed; shutting the VM down"),
        }
        let error = minimald::guest::shut_down_vm();
        // `reboot(2)` only fails for a caller without CAP_SYS_BOOT, which the microVM's pid-1 has.
        // Falling through to `return result` would exit init and panic the guest kernel, so park
        // instead: the kernel stays alive and idle, the console keeps working, and `minvmd
        // stop`'s SIGTERM can still reap the VMM.
        tracing::error!(%error, "shutting the VM down failed; parking pid-1 (exiting it would panic the guest kernel)");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }

    if let Err(MainError::StateRefused(text)) = &result {
        eprintln!("{text}");
        std::process::exit(1);
    }
    result
}

/// Re-exec this binary in a new session (`setsid`) with `--detach` stripped, then poll the SSH
/// socket until it accepts connections.
fn spawn_detached(cli: &Cli) -> Result<(), MainError> {
    use std::os::unix::process::CommandExt as _;
    use std::time::{Duration, Instant};

    // The child may first wait out a departing daemon's lock
    // (`SHUTDOWN_DEPARTURE_WAIT`) before its own startup.
    const DETACH_TIMEOUT_SECS: u64 = 8 + minimald_rpc::SHUTDOWN_DEPARTURE_WAIT.as_secs();

    // The detached child's stderr is null'd, so refuse a newer state here,
    // where the caller reads the text.
    if let Some(text) = state_refusal(&cli.minimal_state_dir()) {
        return Err(MainError::StateRefused(text));
    }
    let exe = std::env::current_exe().map_err(|e| MainError::IO(e, "resolving current exe"))?;
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--detach")
        .collect();
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .env(DETACHED_ENV, "1");
    // SAFETY: setsid() is async-signal-safe. In the child it starts a new
    // session so the daemon outlives the CLI and is unaffected by SIGHUP when
    // the invoking shell exits.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| MainError::IO(e, "spawning detached minimald"))?;

    // Ready = socket connectable AND a native minimald holds the instance
    // lock. ssh.sock is shared with the minvmd bridge, so a bare connect can
    // be satisfied by a live peer backend while our child's bail goes to
    // /dev/null. A child exit surfaces as an error instead of a timeout.
    let sock = cli.listen_on();
    let sock_path = std::path::Path::new(sock.as_utf8_path().as_str());
    let lock_path = cli
        .client_instance_dir()
        .sub_path_unchecked(paths::MINIMALD_LOCK_FILE);
    let deadline = Instant::now() + Duration::from_secs(DETACH_TIMEOUT_SECS);
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| MainError::IO(e, "polling detached minimald"))?
        {
            return Err(MainError::Other(format!(
                "detached minimald exited during startup ({status}); \
                 run without --detach to see the error"
            )));
        }
        if std::os::unix::net::UnixStream::connect(sock_path).is_ok()
            && lock_held(lock_path.as_utf8_path().as_std_path())
                .map_err(|e| MainError::IO(e, "probing instance lock"))?
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(MainError::Other(format!(
                "detached minimald did not start listening on {sock} within {DETACH_TIMEOUT_SECS}s"
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Waits up to `wait` while the lock at `lock_path` is held by a departing daemon: one whose
/// socket at `sock_path` refuses connections or is gone, because it closes its listener before it
/// drains. Returns at once when nothing holds the lock, or when the socket accepts, since that
/// holder is live and the caller's own lock attempt refuses beside it. When the wait runs out the
/// caller's lock attempt reports the holder.
async fn wait_for_departing_daemon(
    lock_path: &std::path::Path,
    sock_path: &std::path::Path,
    wait: std::time::Duration,
) -> std::io::Result<()> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut announced = false;
    while lock_held(lock_path)? {
        match tokio::net::UnixStream::connect(sock_path).await {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) => {}
            // Accepted, or an error that proves nothing: not a departing daemon.
            _ => return Ok(()),
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(());
        }
        if !announced {
            tracing::info!(
                wait = ?wait,
                "the instance lock is held by a daemon that has stopped listening; \
                 waiting for it to exit"
            );
            announced = true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Ok(())
}

/// Whether some process holds an exclusive advisory lock on `path`.
/// Read-only probe: a missing file means no holder.
fn lock_held(path: &std::path::Path) -> std::io::Result<bool> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    match fd_lock::RwLock::new(file).try_read() {
        Ok(_guard) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(true),
        Err(e) => Err(e),
    }
}

/// The microVM daemon's own egress: the root-netns tap relayed to the host gvproxy over the vsock
/// shuttle ([`minimald::guest::bring_up_root_egress`]).
///
/// `main` owns it and its relay runs on a runtime of its own. `main` shuts the server runtime
/// down before the final telemetry flush, and a relay on that runtime would take the flush's
/// network with it. [`GuestEgress::tear_down`] runs after the flush.
struct GuestEgress {
    /// The relay's runtime: `None` off the microVM, and the build error when it could not be
    /// built. Either way the relay then runs on the server runtime.
    runtime: Option<std::io::Result<tokio::runtime::Runtime>>,
    /// The relay, once [`GuestEgress::bring_up`] succeeded. Dropping it
    /// aborts the relay's tasks.
    relay: Option<minimald::net::switch::SwitchRelay>,
}

impl GuestEgress {
    /// Builds the relay's runtime when `in_microvm`. Nothing comes up until `bring_up`.
    fn new(in_microvm: bool) -> Self {
        let runtime = in_microvm.then(|| {
            Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name("minimald-egress")
                .enable_all()
                .build()
        });
        Self {
            runtime,
            relay: None,
        }
    }

    /// Holds the egress until [`GuestEgress::tear_down`]. A missing host gvproxy leaves the daemon
    /// serving without network.
    async fn bring_up(&mut self) {
        use minimald::guest::bring_up_root_egress;

        let relay = match &self.runtime {
            Some(Ok(runtime)) => match runtime
                .spawn(tracing::Instrument::in_current_span(bring_up_root_egress()))
                .await
            {
                Ok(relay) => relay,
                Err(join) => Err(std::io::Error::other(join)),
            },
            Some(Err(e)) => {
                tracing::warn!(
                    error = %e,
                    "no runtime of its own for the guest root egress; \
                     the final telemetry flush will go without network"
                );
                bring_up_root_egress().await
            }
            None => bring_up_root_egress().await,
        };
        match relay {
            Ok(relay) => self.relay = Some(relay),
            Err(e) => {
                tracing::warn!(error = %e, "guest root egress unavailable; serving without network");
            }
        }
    }

    /// Takes the egress down: aborts the relay's tasks, then drops its
    /// runtime without waiting (the relay keeps no state worth draining).
    /// Call outside any runtime, after the final telemetry flush.
    fn tear_down(self) {
        let Self { runtime, relay } = self;
        drop(relay);
        if let Some(Ok(runtime)) = runtime {
            runtime.shutdown_background();
        }
    }
}

async fn async_main(egress: &mut GuestEgress) -> Result<(), MainError> {
    // As the init process of a single-purpose microVM (`argv[0] == "/init"`), use hardcoded
    // configuration. Otherwise load it from CLI args.
    let cli = if is_minimal_microvm() {
        Cli {
            command: Command::Run(ListenArgs {
                instance_num: 0,
                vsock: true,
                mount_dev: true,
                mount_rootfs: Some("/dev/vda".to_string()),
                mk_mount_state_volume: Some("/dev/vdb".to_string()),
                detach: false,
                // No service manager above pid-1 to widen the kernel default.
                rlimit_nofile: Some(guest::DEFAULT_MICROVM_NOFILE_LIMIT),
                // Host time updates arrive on a vsock stream we listen on, from
                // minvmd. Always listen: the guest cannot see what the
                // host runs.
                timekeep_listener_port: Some(guest::TIMEKEEP_PORT),
                // In the VM the PTask attaches to the host gvproxy over the vsock shuttle, so no
                // in-guest gvproxy path is needed.
                gvproxy_bin: None,
                // The node ports are the host's: minvmd assigns them before the VM boots and hands
                // them on the kernel command line, so the guest binds what the host's box table
                // admits. A boot with no tokens falls back to the default port, then any free one.
                // The tokens are read once the log sink is live, below, because a token present
                // but unusable is a boot error that `Cli` construction has nowhere to raise.
                hostname_proxy_port: None,
                zone_answerer_port: None,
                // The host hands the pid-1 the operator's opt-out on the boot line, so the guest
                // runs the egress default its host was started with.
                egress_deny_all_opt_out: guest::handed_egress_deny_all_opt_out(),
            }),
            global_args: GlobalArgs {
                minimal_state_dir: Some(DaemonAbsPath::try_new("/run/minimal").unwrap().into()),
                minimal_cache_dir: Some(
                    DaemonAbsPath::try_new("/run/minimal/cache").unwrap().into(),
                ),
                num_parallel_builds: None,
                stdlib_dir: None,
            },
        }
    } else {
        Cli::parse()
    };

    // Handle non-{launch,run} commands.
    let mut cli = match cli.command {
        Command::Nsenter(_) => unreachable!("nsenter is intercepted before CLI args are parsed"),
        Command::Completions(CompletionsArgs { shell }) => {
            let mut cmd = Cli::command();
            let name = cmd.get_name().to_string();
            clap_complete::generate(shell, &mut cmd, name, &mut std::io::stdout());
            return Ok(());
        }
        _ => cli,
    };

    // A foreground run logs to stdout only. A detached native daemon (marked by
    // `MINIMALD_DETACHED`) and the microVM pid-1 log to a daily-rotated file, wired up by
    // `logger.activate` once the log directory is final (below). The activation yields a release
    // the server state runs at shutdown.
    let log_mode = if is_minimal_microvm() || std::env::var_os(DETACHED_ENV).is_some() {
        LogMode::File
    } else {
        LogMode::Console
    };
    let logger = DaemonLogger::install(log_mode)?;
    // The guest's telemetry sender is a no-op unless the boot line named a forward destination.
    #[cfg(target_os = "linux")]
    if is_minimal_microvm() {
        minimald::telemetry_forward::start();
    }

    let listen_args = cli.listen_args().unwrap();

    // The node ports this daemon listens on: the tokens the VM host handed on the boot line in a
    // microVM, the CLI's otherwise. A token present but unusable fails the boot here, because the
    // daemon would otherwise publish a listener the host's box table does not name. A handed port
    // that cannot bind also fails here, rather than after READY, when the host already believes
    // the VM healthy.
    //
    // The answerer port is `None` on a VM boot because the VM host daemon's answerer owns the
    // zone, so the boot line carries no answerer token.
    let (hostname_proxy_port, zone_answerer_port) = if is_minimal_microvm() {
        let proxy = guest::handed_proxy_port().map_err(|e| MainError::Other(e.to_string()))?;
        guest::probe_handed_node_port(proxy)
            .map_err(|e| MainError::IO(e, "binding the handed node port"))?;
        // Say what the guest runs with, so a diag bundle shows whether the deny-all default was
        // opted out.
        tracing::info!(
            egress_deny_all_opt_out = listen_args.egress_deny_all_opt_out,
            "guest egress deny-all opt-out from the boot line"
        );
        (proxy, None)
    } else {
        (
            listen_args.hostname_proxy_port,
            listen_args.zone_answerer_port,
        )
    };

    if listen_args.detach {
        // `spawn_detached` polls `cli.listen_on()` (a UDS) for readiness, but a
        // `--vsock` child binds the vsock listener instead, so the UDS never
        // appears and the parent would always hit the 8s timeout while leaving a
        // detached child running. Reject the combination up front.
        if listen_args.vsock {
            return Err(MainError::Other(
                "--detach is only supported for Unix-socket listeners (not --vsock)".to_string(),
            ));
        }
        return spawn_detached(&cli);
    }

    // Pin the path this daemon re-execs itself from as the `__nsenter` shim while the file is
    // certainly there. `current_exe()` reads `/proc/self/exe`, which the kernel reports as a
    // dangling `<path> (deleted)` once the binary has been replaced, so every lifecycle hook and
    // in-session exec would fail with `ENOENT` after a rebuild of a running daemon.
    //
    // Not in the microVM: pid-1's own path is the initramfs `/init`, which is unreachable after
    // the rootfs switch. The guest registers a runnable copy it stages, and registration is
    // first-wins.
    if !is_minimal_microvm() {
        match std::env::current_exe() {
            Ok(exe) => minimald::nsenter::set_shim_exe(exe),
            // Non-fatal: without a registration each injection resolves `current_exe()` itself.
            Err(e) => tracing::warn!(
                error = %e,
                "could not resolve this daemon's executable to register as the nsenter shim; \
                 in-session exec will re-resolve it per spawn",
            ),
        }
    }

    use minimald::guest;
    // Before anything forks from us and inherits the limits.
    if let Some(limit) = listen_args.rlimit_nofile {
        match guest::raise_nofile_limit(limit) {
            Ok(effective) if effective >= limit => {
                tracing::debug!(nofile = effective, "raised the open-file limit");
            }
            Ok(effective) => tracing::warn!(
                requested = limit,
                effective,
                "the open-file limit could not be raised as far as requested; fd-hungry builds \
                 may fail with EMFILE"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                requested = limit,
                "could not raise the open-file limit; fd-hungry builds may fail with EMFILE"
            ),
        }
    }
    if listen_args.mount_dev {
        guest::mount_dev();
    }
    if let Some(root_dev) = &listen_args.mount_rootfs
        && let Err(e) = guest::enter_rootfs(root_dev)
    {
        tracing::warn!(error = %e, "no rootfs disk; initramfs READY-only");
        guest::mount_pseudo_filesystems();
        let _ = guest::emit_simple_ready_marker().await;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    }
    // VM-wide kernel settings every session on the VM shares, before any box
    // starts. Never on a native daemon: those are the host's to set.
    if is_minimal_microvm() {
        guest::apply_microvm_sysctls();
        // The first reading of what this daemon may write into a box's id
        // maps, now that the rootfs's `/proc` is mounted; a reading that
        // fails is kept for the daemon's life.
        #[cfg(target_os = "linux")]
        let _ = boxlaunch::daemon_ids();
    }

    // Enter the daemon's own classifier leaf, so its traffic is decided as the daemon's and never
    // classed with a box's. The daemon sits in a sibling of every box leaf, never above them,
    // where a controller it enabled could make the box leaves domain invalid. Each box joins its
    // own leaf in the sandbox's pre-exec closure and unshares its cgroup namespace onto it, which
    // keeps a box out of every other leaf on the tree (see `sandbox::classifier`).
    //
    // In the guest this is pid 1, which mounts cgroup2 itself (`guest::enter_rootfs`) and so
    // builds the tree here. A tree it could not build is a broken image, and `box_runtime`
    // refuses a host-address box on it. Natively the installer installs the tree and delegates
    // it to this account, and the daemon can enter it only from inside the tree, through the
    // installer's `--pid` step or a `Delegate=yes` unit. A daemon left outside keeps running and
    // places no box: `create_session_leaf` decides that per launch by migrating a throwaway
    // child.
    let tree_root = std::path::Path::new(sandbox::classifier::TREE_ROOT);
    if let Err(e) = sandbox::classifier::enter_daemon_leaf(tree_root) {
        if guest::is_microvm_daemon() {
            tracing::error!(
                error = %e,
                tree = sandbox::classifier::TREE_ROOT,
                "entering the daemon's own classifier leaf: this guest image \
                 cannot decide per box, and host-address boxes will be refused"
            );
        } else {
            tracing::warn!(
                error = %e,
                tree = sandbox::classifier::TREE_ROOT,
                daemon_cgroup = ?sandbox::classifier::own_cgroup_path(),
                install = %sandbox::classifier::install_hint(),
                "entering the daemon's own classifier leaf failed, so every \
                 box launch now decides its placement by whether it can \
                 migrate into the tree: enter it with the installer's --pid \
                 step, or start the daemon from a Delegate=yes unit"
            );
        }
    }

    // Sweep the empty leaves a dead daemon left behind, so a leaf named by a box's id is never
    // mistaken for a leftover its next launch could take. A leaf that still holds a box
    // refuses its own removal and stays, which is the emptiness the sweep tests by.
    match sandbox::classifier::sweep_box_leaves(tree_root) {
        Ok(swept) if swept.is_empty() => {}
        Ok(swept) => tracing::info!(
            count = swept.len(),
            leaves = ?swept
                .iter()
                .map(|leaf| leaf.display().to_string())
                .collect::<Vec<_>>(),
            "swept the empty classifier leaves a previous daemon left behind"
        ),
        Err(e) => tracing::debug!(
            error = %e,
            "sweeping the box cohort at start"
        ),
    }

    // The guest loads its own classifier table, because its kernel is its image's alone and no
    // one can run an installer inside a microVM. This runs after the tree above exists and before
    // the start-up decision reads it. [`boot_guest_classifier`] brings loopback up first, because
    // the probe's listener binds 127.0.0.1 and nothing earlier brought `lo` up. The probe's
    // listeners are held for the daemon's life, because the probe's evidence is a port refused
    // whenever a launch looks. Nothing here branches on the load's outcome: a failed load reads
    // as unable to decide per box in `read_host_ip_enforcement_fact`, as on a native host without
    // the step.
    if guest::is_microvm_daemon() {
        // On a guest the cohort and the node plane share the daemon's own address, but the
        // render takes them as two inputs.
        let identity = std::net::IpAddr::V4(minimald::net::DEFAULT_SUBNET.daemon_ip());
        let render = minimald::net::classifier::GuestRender {
            tree_root,
            // The listener the deny subtree's DNS-port lookups are dstnat'd
            // onto: the guest's loopback answerer, which refuses
            // every name outside the box zone and forwards the zone's A
            // questions to the switch gateway alone.
            answerer_address: minimald::net::guest_dns::LISTENER_ADDRESS,
            answerer_port: minimald::net::guest_dns::LISTENER_PORT,
            cohort_address: identity,
            node_plane_address: identity,
            ct_mark_mask: minimald::net::classifier::GUEST_CT_MARK_MASK,
            // The proxy's listener, whose address the table refuses
            // to every box whose own leaf is not in the lane set.
            proxy_listener: std::net::SocketAddrV4::new(
                minimald::net::DEFAULT_SUBNET.box_egress_proxy_address(),
                boxes::core::egress::PROXY_LISTENER_PORT,
            ),
            mountinfo_override: None,
        };
        minimald::net::classifier::boot_guest_classifier(
            guest::bring_up_loopback,
            minimald::net::classifier::hold_probe_listeners,
            || {
                minimald::net::classifier::load_guest_table(
                    std::path::Path::new(minimald::net::classifier::GUEST_BASH),
                    std::path::Path::new(minimald::net::classifier::GUEST_NFT),
                    &render,
                )
            },
        );
        // The guest's DNS listener, after the boot above brought the
        // loopback up — its bind is on 127.0.0.1 — and after the table that
        // steers the deny subtree's lookups onto it loaded. The daemon's own
        // lookups are untouched: they are keyed by the cgroup the daemon runs
        // in, which the deny subtree's rules never match.
        minimald::net::guest_dns::start(minimald::net::DEFAULT_SUBNET).await;
    }

    // When the microVM config requested a data volume (`mk_mount_state_volume`), format it on
    // first boot, mount it and relocate cache and state onto it, so builds hardlinking from the
    // cache stay on one filesystem (EXDEV). Relocation waits for the mount to succeed, because
    // state pointed at an unmounted /var/lib/minimal would land on the read-only rootfs.
    //
    // A mount failure is terminal: emit MOUNT_FAILED instead of READY and park. Nothing
    // substitutes the /run/minimal tmpfs, because box state has no host copy and a silent
    // fallback would serve READY over a VM that loses everything on stop.
    let mut state_volume_mounted = false;
    if let Some(dev) = cli.listen_args().unwrap().mk_mount_state_volume.clone() {
        match guest::mount_state_volume(&dev, guest::STATE_VOLUME_MOUNTPOINT) {
            Ok(()) => {
                cli.global_args.minimal_state_dir = Some(
                    DaemonAbsPath::try_new(guest::STATE_VOLUME_MOUNTPOINT)
                        .unwrap()
                        .into(),
                );
                cli.global_args.minimal_cache_dir = Some(
                    DaemonAbsPath::try_new(format!("{}/cache", guest::STATE_VOLUME_MOUNTPOINT))
                        .unwrap()
                        .into(),
                );
                state_volume_mounted = true;
                tracing::info!(device = %dev, "cache + state relocated onto the data volume (/var/lib/minimal)");
            }
            // The MOUNT_FAILED beacon + park contract only makes sense with a
            // minvmd host watching the marker socket (the vsock transport);
            // a native daemon handed --mk-mount-state-volume must fail like
            // any other startup error instead of hanging forever.
            Err(e) if cli.listen_args().unwrap().vsock => {
                tracing::error!(error = %e, device = %dev, "data volume mount failed; refusing READY (R2.4)");
                if let Err(emit) = guest::emit_mount_failed_marker(&e.to_string()).await {
                    // The host will still fail this boot via its READY
                    // timeout; it just loses the mount-failure diagnosis.
                    tracing::error!(error = %emit, "emitting MOUNT_FAILED marker failed; host will see a READY timeout");
                }
                // Park like the no-rootfs degraded path above: exiting pid-1
                // tears the VMM down racing the host's marker read; the host
                // kills the child once it has consumed MOUNT_FAILED.
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                }
            }
            Err(e) => {
                return Err(MainError::IO(e, "mounting the state volume"));
            }
        }
    }

    // A newer build's box state is refused before this daemon writes
    // anything under the state dir. In the microVM the refusal goes to the
    // host as STATE_REFUSED in place of READY, and pid-1 parks as on a
    // mount failure. A native daemon exits non-zero with the text.
    if let Some(text) = state_refusal(&cli.minimal_state_dir()) {
        tracing::error!(state_dir = %cli.minimal_state_dir(), "box state is from a newer build; refusing READY");
        if cli.listen_args().unwrap().vsock {
            if let Err(emit) = guest::emit_state_refused_marker(&text).await {
                tracing::error!(error = %emit, "emitting STATE_REFUSED marker failed; host will see a READY timeout");
            }
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
        }
        return Err(MainError::StateRefused(text));
    }

    if let Err(e) = std::fs::create_dir_all(cli.minimal_state_dir())
        && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(MainError::IO(e, "creating minimal dir"));
    }

    // The telemetry spool follows the state dir once it is final (`<state>/telemetry/spool`),
    // because the microVM's pid-1 had no home for it until the state volume mounted. A no-op for
    // the native default.
    mlog::otel::relocate_spool(
        cli.minimal_state_dir()
            .as_utf8_path()
            .as_std_path()
            .join("telemetry")
            .join("spool"),
    );

    // The log directory is final under `<state>/logs`: the native daemon's from the start, the
    // microVM's once the state volume is mounted, where `min bug`'s guest collector reads it. The
    // release runs at shutdown, in the microVM before the quiesce, because the appender's open
    // write fd would hold the volume busy and defeat the clean unmount. A foreground logger has no
    // file and yields `None`. A failure falls back to console-only so it cannot wedge the daemon.
    let log_dir = cli
        .minimal_state_dir()
        .as_utf8_path()
        .as_std_path()
        .join("logs");
    let log_release = match logger.activate(&log_dir) {
        Ok(release) => {
            if release.is_some() {
                tracing::info!(
                    log_dir = %log_dir.display(),
                    "routing tracing output to daily-rotated log file",
                );
            }
            release
        }
        Err(e) => {
            tracing::warn!(
                error = ?e,
                "could not open the daemon log file; continuing with console logging only",
            );
            None
        }
    };

    // Adopt a `providers/local-<N>` dir into the kind-tagged scheme before resolving the instance
    // dir, so an upgraded daemon reuses its state.
    paths::migrate_legacy_host_dirs(&cli.minimal_state_dir());

    // The host-key path lives under the instance dir; ensure it exists for
    // both the UDS and vsock paths.
    if let Err(e) = std::fs::create_dir_all(cli.client_instance_dir())
        && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(MainError::IO(e, "creating provider dir"));
    }
    // A guest daemon is the only user of its VM, and its state volume is
    // mounted for it, so only a native daemon restricts its directory. The
    // minimal dir above it can be one the user names and shares, so its
    // mode stays as it is.
    if !minimald::guest::is_microvm_daemon() {
        restrict_to_owner(cli.client_instance_dir(), 0o700)
            .map_err(|e| MainError::IO(e, "restricting the provider dir to its owner"))?;
    }

    // Single-instance guard held for the daemon's lifetime (the kernel releases it on death), so
    // a second minimald cannot steal this instance's socket.
    //
    // As the microVM's pid-1 the lock lives on the /run tmpfs, not the host dir. The host dir is
    // on the persistent data volume, and a write fd held there pins the volume busy through the
    // shutdown quiesce and leaves a dirty ext4 journal on every clean stop. Nothing outside this
    // boot reads the guest's lock. The choice keys on being the VM init, not on `--vsock`,
    // because a native, possibly non-root, `--vsock` daemon may not be able to write /run and
    // keeps the host-dir lock.
    let instance_name = paths::host_name(paths::HostKind::Minimald, cli.instance_num());
    let instance_lock_path = if is_minimal_microvm() {
        DaemonAbsPath::try_new(format!("/run/minimald-{instance_name}.lock"))
            .expect("static /run lock path is absolute")
    } else {
        cli.client_instance_dir()
            .sub_path_unchecked(paths::MINIMALD_LOCK_FILE)
    };
    // A native daemon told to stop keeps the lock through its connection drain, after it stops
    // listening. A daemon started in that window waits for it rather than refusing. A holder
    // still listening is live, and the `try_write` below refuses at once.
    if !cli.listen_args().unwrap().vsock && !is_minimal_microvm() {
        let sock = cli.listen_on();
        wait_for_departing_daemon(
            instance_lock_path.as_utf8_path().as_std_path(),
            std::path::Path::new(sock.as_utf8_path().as_str()),
            // The departing daemon's drain, which it holds the lock
            // through, and a margin for its exit.
            minimald_rpc::SHUTDOWN_DEPARTURE_WAIT,
        )
        .await
        .map_err(|e| MainError::IO(e, "probing instance lock"))?;
    }
    let mut instance_lock = fd_lock::RwLock::new(
        open_lock_file(instance_lock_path)
            .map_err(|e| MainError::IO(e, "opening instance lock"))?,
    );
    let instance_guard = match instance_lock.try_write() {
        Ok(guard) => guard,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            return Err(MainError::Other(format!(
                "minimald {instance_name} is already running (instance lock held)"
            )));
        }
        Err(e) => return Err(MainError::IO(e, "acquiring instance lock")),
    };
    // Best-effort debug aid; the lock itself, not the contents, is authoritative.
    let _ = instance_guard
        .set_len(0)
        .and_then(|()| writeln!(&*instance_guard, "{}", std::process::id()));

    // Native minimald and minvmd own distinct host dirs, so this only guards a minvmd instance
    // pointed at this dir: don't steal a live VM's ssh.sock.
    if lock_held(
        cli.client_instance_dir()
            .sub_path_unchecked(paths::MINVMD_LOCK_FILE)
            .as_utf8_path()
            .as_std_path(),
    )
    .map_err(|e| MainError::IO(e, "probing minvmd lock"))?
    {
        return Err(MainError::Other(format!(
            "a minvmd VM is serving {instance_name}'s socket; stop it first (`minvmd stop`)"
        )));
    }

    // Which launcher runs a box's first process: hakoniwa unless
    // `MINIMALD_BOX_LAUNCHER=boxlaunch`, read once, here, for the daemon's
    // life. A value that names no launcher stops the start.
    let box_launcher =
        minimald::box_runtime::init_box_launcher_from_env().map_err(MainError::Other)?;
    tracing::info!(
        box_launcher = box_launcher.word(),
        "the launcher this daemon runs boxes' first processes with"
    );
    #[cfg(target_os = "linux")]
    if box_launcher == minimald::box_runtime::BoxLauncherChoice::Boxlaunch
        && let Err(unread) = boxlaunch::daemon_ids()
    {
        tracing::warn!(%unread, "the box launcher launches no box");
    }
    // Setup the server config (shared by the UDS and vsock transports).
    let mut config = Config {
        host_key: HostKey::OnDisk {
            path: sub_path!(cli.client_instance_dir(), "ssh_host_ed25519_key")
                .as_utf8_path()
                .into(),
            create_if_missing: true,
        },
        minimal_state_dir: cli.minimal_state_dir(),
        minimal_cache_dir: cli.minimal_cache_dir(),
        // Re-borrow `listen_args` here as the vsock branch does: the relocation above takes
        // `&mut cli`, which ends the original borrow.
        gvproxy_bin: cli.listen_args().unwrap().gvproxy_bin.clone(),
        // The vsock listen path is the libkrun-VM case: an `OwnIp` PTask must attach to the host
        // gvproxy over the vsock shuttle, not spawn gvproxy in-guest.
        in_microvm: cli.listen_args().unwrap().vsock,
        state_volume_mounted,
        // The node ports, resolved once above: the ones the VM host handed
        // in a microVM, the CLI's otherwise; `None` tries the documented
        // default and only when it is busy asks the OS for a free port.
        hostname_proxy_port,
        zone_answerer_port,
        // No CLI flag pins the switch /24 yet: it is derived from
        // the persisted daemon identity on native Linux, or from the
        // per-start instance id in a microVM.
        switch_subnet_octet: None,
        // Per instance, so each `--instance-num` on one state root keeps
        // its own identity and with it its own /24 across restarts.
        daemon_identity_dir: Some(cli.client_instance_dir()),
        // The deployment's opt-out of the deny-all egress default: the flag, or its environment
        // fallback, which a daemon `min` auto-starts inherits.
        deny_all_opt_out: egress_deny_all_opt_out(
            cli.listen_args()
                .expect("the daemon path is `run`, which carries listen args")
                .egress_deny_all_opt_out,
            std::env::var(EGRESS_DENY_ALL_OPT_OUT_ENV).ok().as_deref(),
        ),
        // Live: the create gate probes this process on every create.
        // The preflight below switches it off under
        // `MINIMALD_USERNS_GATE=off`.
        user_namespace_gate: minimald::server::UsernsGate::Live,
        // Where the create gate looks for the Box Egress Proxy's published
        // identity.
        home: std::env::home_dir(),
    };
    // Ensure the SSH host key is in an instance-specific known_hosts file. The key is loaded once
    // and reused in the vsock beacon.
    let host_private_key = config.host_key()?;
    let known_hosts = sub_path!(cli.client_instance_dir(), "known_hosts");
    // `learn_known_hosts_path` appends unconditionally; drop any prior entry for this host so
    // repeated daemon spawns record one current key instead of growing known_hosts without bound.
    // Best-effort: a prune failure must not block startup.
    if let Err(e) = paths::prune_known_hosts_entries(
        known_hosts.as_utf8_path().as_std_path(),
        &instance_name,
        22,
    ) {
        tracing::warn!(error = %e, "failed to prune stale known_hosts entries");
    }
    russh::keys::known_hosts::learn_known_hosts_path(
        &instance_name,
        22,
        host_private_key.public_key(),
        known_hosts.as_utf8_path(),
    )?;

    // Preflight: every session sandbox unshares an unprivileged user namespace, forked from this
    // process with no exec in between, so the kernel checks this process's own privileges and
    // AppArmor label. On a restricted host (stock Ubuntu 24.04+ with an unconfined daemon) that
    // denial otherwise surfaces only when the first attach dies writing /proc/self/uid_map. The
    // create gate refuses every session with the cause and the remedy, re-probing on each create,
    // so this start-up read only warns once. `MINIMALD_USERNS_GATE=off` switches the gate off for
    // a probe that misreads a host, and is itself warned about. The in-guest microVM daemon runs
    // as root, where no restriction binds, so this stays silent on the vsock path.
    #[cfg(target_os = "linux")]
    {
        const USERNS_GATE_ENV: &str = "MINIMALD_USERNS_GATE";
        if std::env::var(USERNS_GATE_ENV).is_ok_and(|v| v.trim().eq_ignore_ascii_case("off")) {
            config.user_namespace_gate = minimald::server::UsernsGate::Off;
            tracing::warn!(
                env = USERNS_GATE_ENV,
                "user-namespace gate switched off: a session this host refuses the namespace \
                 for fails at its first attach instead of at create"
            );
        } else if let Some(restriction) = sandbox::user_namespaces_restriction() {
            tracing::warn!(
                reason = %restriction,
                fix = minimald::userns_restriction_fix(restriction),
                docs = "https://docs.minimal.dev/reference/linux-host-setup",
                "sessions will fail to start: this host refuses the unprivileged user \
                 namespace every session sandbox needs"
            );
        }
    }

    // Track the host's wall clock, when configured.
    if let Some(port) = cli.listen_args().unwrap().timekeep_listener_port {
        minimald::traced::spawn(async move {
            match guest::run_timekeep_listener(port).await {
                // `Infallible`: the listener only ever returns by failing.
                Ok(never) => match never {},
                Err(e) => tracing::warn!(
                    error = %e,
                    port,
                    "host time updates unavailable; the guest clock will drift",
                ),
            }
        });
    }

    if !cli.listen_args().unwrap().vsock {
        // The host-side egress proxy is bound and served by `Server::run` on both this path and
        // the vsock path, so no startup bind happens here.

        if let Err(e) = std::fs::remove_file(cli.listen_on())
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(MainError::IO(e, "socket already in use"));
        }
        let listener = UnixListener::bind(cli.listen_on())
            .map_err(|e| MainError::IO(e, "listening to socket"))?;
        restrict_to_owner(cli.listen_on(), 0o600)
            .map_err(|e| MainError::IO(e, "restricting the socket to its owner"))?;

        tracing::info!("Started listening on {}", cli.listen_on());
        request_daemon_placement(tree_root).await;
        // A native daemon re-reads the fact each time its own cgroup changes, so a placement that
        // lands after the start-up reading (`min finalize-install` under a running daemon, a late
        // placer) reaches the creates that follow.
        minimald::box_runtime::read_fact_and_watch_placement(
            tree_root.to_path_buf(),
            None,
            minimald::guest::is_microvm_daemon(),
            minimald::box_runtime::OWN_CGROUP_POLL,
            sandbox::classifier::own_cgroup_path,
            || read_host_ip_enforcement_fact(tree_root),
        )
        .await;
        let (opts, ssh_name) = cli.ssh_args();
        tracing::info!(
            "Run the following to debug the socket:\n\nssh \\\n\t{} \\\n\t{}",
            opts.into_iter()
                .map(|(n, v)| format!("-o '{n}={v}'"))
                .collect::<Vec<String>>()
                .join(" \\\n\t"),
            ssh_name,
        );
        // TODO: When we have a daemonize command, daemonize here.

        Server::run(config, listener, log_release)
            .await
            .map_err(|e| MainError::IO(e, "serving on UDS"))
    } else {
        // Bind before emitting READY: the host treats READY as "the bridge is connectable", so
        // the listener must exist first. The backlog holds early connections until `Server::run`
        // starts accepting.
        let port_num = DEFAULT_VSOCK_PORT_BASE + cli.listen_args().unwrap().instance_num;
        let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, port_num))
            .map_err(|e| MainError::IO(e, "binding vsock port"))?;

        // Widen the receive window before anything connects: `__vsock_create` copies
        // `buffer_size` from the listening socket onto every socket it accepts, so this one call
        // covers every box. Best effort: a failure leaves the default window.
        match set_vsock_rx_window(&listener, VSOCK_RX_WINDOW_BYTES) {
            Ok(effective) if effective >= VSOCK_RX_WINDOW_BYTES => {
                tracing::debug!(bytes = effective, "raised the vsock receive window");
            }
            Ok(effective) => tracing::warn!(
                requested = VSOCK_RX_WINDOW_BYTES,
                effective,
                "vsock receive window clamped below the requested size; large uploads may still \
                 fail with ENOBUFS"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                "could not raise the vsock receive window; large uploads may fail with ENOBUFS"
            ),
        }

        tracing::info!("Started listening on vsock:{port_num}");
        read_host_ip_enforcement_fact(tree_root);

        if let Err(e) = tracing::Instrument::instrument(
            guest::emit_ready_marker(host_private_key.public_key()),
            guest_ready_span(),
        )
        .await
        {
            tracing::warn!(error = %e, "initramfs: READY marker failed");
        }

        // Held by `main` past the server's lifetime, through the final telemetry flush.
        egress.bring_up().await;

        Server::run(config, listener, log_release)
            .await
            .map_err(|e| MainError::IO(e, "serving on guest vsock"))
    }
}

/// Asks the placement unit `min finalize-install` installs to put this native daemon in its
/// classifier leaf, once the listener the placer finds it by is bound, and waits for it to
/// finish, so the start-up reading is taken from where the placement left the daemon. A daemon
/// already in its leaf asks for nothing. Each outcome is one line in the daemon's log.
async fn request_daemon_placement(tree_root: &std::path::Path) {
    use minimald::net::classifier::{self, PlaceRequest};
    if minimald::guest::is_microvm_daemon() || classifier::daemon_fetch_leaf(tree_root).is_some() {
        return;
    }
    let request = minimald::traced::spawn_blocking(|| {
        classifier::request_daemon_placement(
            std::path::Path::new(paths::PLACE_REQUEST_SOCKET),
            classifier::PLACE_REQUEST_WAIT,
        )
    })
    .await;
    match request {
        // A closed connection is not a placement: systemd also closes one it
        // will not serve (over the socket's `MaxConnections=`), and a placer
        // can exit without finding this daemon. Only the leaf says whether
        // the request placed it.
        Ok(PlaceRequest::Answered) if classifier::daemon_fetch_leaf(tree_root).is_some() => {
            tracing::info!(
                socket = paths::PLACE_REQUEST_SOCKET,
                "the placement unit placed this daemon in its classifier leaf"
            )
        }
        Ok(PlaceRequest::Answered) => tracing::warn!(
            socket = paths::PLACE_REQUEST_SOCKET,
            "the placement unit closed this daemon's placement request without placing it, \
             so it runs outside its classifier leaf"
        ),
        Ok(PlaceRequest::NoPlacer(e)) => tracing::info!(
            socket = paths::PLACE_REQUEST_SOCKET,
            error = %e,
            "no placement unit answers on this host, so nothing placed this daemon at start"
        ),
        Ok(PlaceRequest::NoAnswer(e)) => tracing::warn!(
            socket = paths::PLACE_REQUEST_SOCKET,
            error = %e,
            wait_secs = classifier::PLACE_REQUEST_WAIT.as_secs(),
            "the placement unit did not finish placing this daemon in time"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            "the placement request did not run"
        ),
    }
}

/// The start-time fact this daemon answers every create with: whether this host can decide a
/// host-address box's egress verdict per box, and why not when it cannot. It is read with its
/// probe attached, because the fact rests on the table's effect, and read again before each
/// host-address launch.
///
/// It runs after the control socket is bound and the daemon has entered its own classifier leaf.
/// A read before the daemon stands in its leaf finds no placement for the probe's child and reads
/// the table as unreadable. A create that still finds that cause re-reads the host itself
/// (`box_manager`).
///
/// The one info line names the probe's outcome on every host. On a host that cannot decide per
/// box it also names the cause, the command that ends it when one exists, and what this host
/// does with the boxes.
fn read_host_ip_enforcement_fact(tree_root: &std::path::Path) {
    let guest = minimald::guest::is_microvm_daemon();
    // The placement is read once, for both the fact and the log lines: the
    // placement unit answers asynchronously, so two reads could disagree.
    let daemon_leaf = sandbox::classifier::daemon_leaf(tree_root);
    let in_leaf = minimald::net::classifier::daemon_in_leaf(tree_root);
    // A membership read that failed for another reason than a missing leaf
    // proves neither placement nor absence: it gets its own line, and never
    // the absence line below.
    let membership_unknown = matches!(
        &in_leaf,
        Err(e) if e.kind() != std::io::ErrorKind::NotFound
    );
    if !guest
        && let Err(e) = &in_leaf
        && membership_unknown
    {
        tracing::warn!(
            error = %e,
            leaf = %daemon_leaf.display(),
            "reading this daemon's classifier leaf membership failed, so whether \
             it stands in its leaf is unknown. It counts as unplaced: a probe that \
             cannot read the table is then reported as the daemon's placement, \
             and a placed deny-all box is still refused"
        );
    }
    let placed = matches!(in_leaf, Ok(true));
    let unplaced = minimald::net::classifier::unplaced_over(&in_leaf);
    // An unreadable probe read by a daemon outside its own leaf is that
    // daemon's placement, not the table's: it places no box, so it refuses
    // none, and its fact says so.
    let classifier_decision = minimald::net::classifier::decide_now(
        tree_root,
        sandbox::classifier::own_mountinfo().as_deref(),
        guest,
    )
    .over_daemon_placement(guest, unplaced);
    // The daemon's node half of per-box egress enforcement: seeded here, so
    // the daemon's first create answer already names this host, and
    // refreshed by each host-address launch's own re-read.
    minimald::box_runtime::set_host_ip_enforcement_fact(&classifier_decision);
    // A native daemon outside its leaf on a host whose tree is installed has its own remedy, so
    // it gets its own line beside the probe's, which reads it only as a table whose effect could
    // not be read. A host without the step has no leaf to miss.
    if !guest
        && unplaced
        && !membership_unknown
        && (daemon_leaf.is_dir()
            || classifier_decision.cause()
                == Some(minimald::net::classifier::Cause::DaemonNotPlaced))
    {
        tracing::warn!(
            leaf = %daemon_leaf.display(),
            daemon_cgroup = ?sandbox::classifier::own_cgroup_path(),
            pid = std::process::id(),
            "this daemon is not in its classifier leaf, so it cannot decide a \
             host-address box's egress verdict per box. Run min finalize-install to \
             place it. It also reinstalls the unit that places the daemon at every \
             start when that unit is missing or out of date."
        );
    }
    match classifier_decision
        .cause()
        .filter(|_| !classifier_decision.can_decide_per_box())
    {
        Some(cause) => tracing::info!(
            tree = sandbox::classifier::TREE_ROOT,
            daemon_placed = placed,
            probe = "undecided",
            cause = cause.detail(),
            install = ?cause.install_command(),
            host_ip_enforcement = "none",
            "this host cannot decide a host-address box's egress verdict \
             per box, so {}",
            cause.host_ip_box_outcome(guest)
        ),
        None => tracing::info!(
            tree = sandbox::classifier::TREE_ROOT,
            daemon_placed = placed,
            probe = "decided",
            host_ip_enforcement = "per_box",
            "this host decides a host-address box's egress verdict per box"
        ),
    }
}

/// Raises the AF_VSOCK receive window on `listener` to `bytes`, returning the
/// window the kernel actually installed.
///
/// Two things make this less obvious than a single `setsockopt`:
///
/// - `SO_VM_SOCKETS_BUFFER_MAX_SIZE` has to be raised first.
///   `vsock_update_buffer_size` clamps the requested size to `buffer_max_size`,
///   whose default is the same 256 KiB as the size itself, so setting the size
///   alone succeeds having changed nothing.
/// - A clamped request is not an error. `setsockopt` returns 0 either way, so
///   the caller only learns what it got by reading the value back.
///
/// Both options take a `u64` at level `AF_VSOCK`.
#[cfg(target_os = "linux")]
fn set_vsock_rx_window(listener: &VsockListener, bytes: u64) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd as _;

    /// `SO_VM_SOCKETS_BUFFER_SIZE`, `include/uapi/linux/vm_sockets.h`.
    const SO_VM_SOCKETS_BUFFER_SIZE: libc::c_int = 0;
    /// `SO_VM_SOCKETS_BUFFER_MAX_SIZE`, ditto.
    const SO_VM_SOCKETS_BUFFER_MAX_SIZE: libc::c_int = 2;

    let fd = listener.as_raw_fd();

    let set = |option: libc::c_int| {
        // SAFETY: `fd` is borrowed from `listener`, which outlives this call.
        // The option value is a live `u64` and the length passed is its own, so
        // the kernel reads exactly the bytes that back it.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::AF_VSOCK,
                option,
                std::ptr::from_ref(&bytes).cast(),
                size_of::<u64>() as libc::socklen_t,
            )
        };
        (rc == 0)
            .then_some(())
            .ok_or_else(std::io::Error::last_os_error)
    };

    set(SO_VM_SOCKETS_BUFFER_MAX_SIZE)?;
    set(SO_VM_SOCKETS_BUFFER_SIZE)?;

    let mut effective: u64 = 0;
    let mut len = size_of::<u64>() as libc::socklen_t;
    // SAFETY: `fd` as above. `effective` and `len` are live for the duration of
    // the call, and `len` describes the buffer the kernel writes into, which is
    // `effective` itself.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::AF_VSOCK,
            SO_VM_SOCKETS_BUFFER_SIZE,
            std::ptr::from_mut(&mut effective).cast(),
            &raw mut len,
        )
    };
    (rc == 0)
        .then_some(effective)
        .ok_or_else(std::io::Error::last_os_error)
}

/// Whether this process is the microVM's daemon: the initramfs `/init` the
/// kernel ran as pid-1, or the daemon it forked off (see
/// [`minimald::reaper`]).
///
/// This also gates `reboot(2)` (see [`minimald::guest::shut_down_vm`]), so
/// it must not be spoofable: [`minimald::guest::is_microvm_daemon`] requires
/// pid-1 *and* an `argv[0]` of `init`, or the mark only that process sets.
fn is_minimal_microvm() -> bool {
    minimald::guest::is_microvm_daemon()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_and_its_directory_admit_their_owner_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let host_dir = dir.path().join("host");
        std::fs::create_dir(&host_dir).unwrap();
        std::fs::set_permissions(&host_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let sock = host_dir.join("ssh.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o775)).unwrap();

        restrict_to_owner(&host_dir, 0o700).unwrap();
        restrict_to_owner(&sock, 0o600).unwrap();

        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&host_dir), 0o700);
        assert_eq!(mode(&sock), 0o600);
    }

    fn test_cli(instance_num: u32) -> Cli {
        Cli {
            command: Command::Run(ListenArgs {
                instance_num,
                vsock: false,
                mount_dev: false,
                mount_rootfs: None,
                mk_mount_state_volume: None,
                rlimit_nofile: None,
                timekeep_listener_port: None,
                hostname_proxy_port: None,
                zone_answerer_port: None,
                detach: false,
                gvproxy_bin: None,
                egress_deny_all_opt_out: false,
            }),
            global_args: GlobalArgs {
                minimal_state_dir: Some(CwdRelative::from(
                    DaemonAbsPath::try_new("/tmp/minimald-test-state").unwrap(),
                )),
                minimal_cache_dir: Some(CwdRelative::from(
                    DaemonAbsPath::try_new("/tmp/minimald-test-cache").unwrap(),
                )),
                stdlib_dir: None,
                num_parallel_builds: None,
            },
        }
    }

    #[test]
    fn egress_opt_out_falls_back_to_the_environment() {
        assert_eq!(
            EGRESS_DENY_ALL_OPT_OUT_ENV,
            "MINIMALD_EGRESS_DENY_ALL_OPT_OUT"
        );
        assert!(egress_deny_all_opt_out(true, None));
        assert!(egress_deny_all_opt_out(false, Some("1")));
        assert!(egress_deny_all_opt_out(false, Some(" On ")));
        assert!(!egress_deny_all_opt_out(false, None));
        assert!(!egress_deny_all_opt_out(false, Some("0")));
        assert!(!egress_deny_all_opt_out(false, Some("off")));
    }

    #[test]
    fn cli_resolves_state_and_cache_overrides() {
        let cli = test_cli(0);
        assert_eq!(cli.minimal_state_dir().as_str(), "/tmp/minimald-test-state");
        assert_eq!(cli.minimal_cache_dir().as_str(), "/tmp/minimald-test-cache");
    }

    #[test]
    fn cli_instance_num_defaults_to_zero_without_run() {
        let cli = Cli {
            command: Command::Completions(CompletionsArgs { shell: Shell::Bash }),
            global_args: GlobalArgs {
                minimal_state_dir: None,
                minimal_cache_dir: None,
                stdlib_dir: None,
                num_parallel_builds: None,
            },
        };
        assert_eq!(cli.instance_num(), 0);
    }

    #[test]
    fn cli_instance_num_reads_run_args() {
        assert_eq!(test_cli(7).instance_num(), 7);
    }

    #[test]
    fn cli_ssh_args_proxy_targets_the_listen_socket() {
        let cli = test_cli(0);
        let (opts, name) = cli.ssh_args();
        let proxy = opts
            .iter()
            .find(|(k, _)| *k == "ProxyCommand")
            .expect("ssh_args must include a ProxyCommand");
        assert!(proxy.1.contains(cli.listen_on().as_str()));
        assert_eq!(name, "local-minimald0");
    }

    #[test]
    fn cli_listen_on_points_at_instance_ssh_sock() {
        let cli = test_cli(3);
        let sock = cli.listen_on();
        assert_eq!(
            sock.as_str(),
            "/tmp/minimald-test-state/providers/local-minimald3/ssh.sock"
        );
    }

    #[test]
    fn a_native_daemon_builds_no_egress_runtime() {
        let egress = GuestEgress::new(false);
        assert!(egress.runtime.is_none());
        assert!(egress.relay.is_none());
        egress.tear_down();
    }

    /// Holds the exclusive lock on `path` from another thread, the way a
    /// running daemon does, until the returned sender is dropped or sent to.
    fn hold_lock(path: &std::path::Path) -> std::sync::mpsc::Sender<()> {
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let file = open_lock_file(path).unwrap();
        std::thread::spawn(move || {
            let mut lock = fd_lock::RwLock::new(file);
            let _guard = lock.try_write().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        locked_rx.recv().unwrap();
        release_tx
    }

    #[tokio::test]
    async fn a_departing_daemons_lock_is_waited_for_until_it_is_released() {
        let dir = tempfile::TempDir::new().unwrap();
        let lock_path = dir.path().join("minimald.lock");
        let sock_path = dir.path().join("ssh.sock");
        // A socket file nothing listens on: what a departing daemon leaves.
        drop(std::os::unix::net::UnixListener::bind(&sock_path).unwrap());
        let release = hold_lock(&lock_path);
        let released_after = std::time::Duration::from_millis(400);
        std::thread::spawn(move || {
            std::thread::sleep(released_after);
            let _ = release.send(());
        });

        let started = std::time::Instant::now();
        wait_for_departing_daemon(&lock_path, &sock_path, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        let waited = started.elapsed();
        assert!(
            waited >= released_after,
            "returned after {waited:?}, before the holder released the lock"
        );
        assert!(
            waited < std::time::Duration::from_secs(3),
            "kept waiting {waited:?} after the lock was released"
        );
        let mut lock = fd_lock::RwLock::new(open_lock_file(&lock_path).unwrap());
        assert!(lock.try_write().is_ok(), "the lock is free after the wait");
    }

    #[tokio::test]
    async fn a_live_daemons_lock_is_not_waited_for() {
        let dir = tempfile::TempDir::new().unwrap();
        let lock_path = dir.path().join("minimald.lock");
        let sock_path = dir.path().join("ssh.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let _release = hold_lock(&lock_path);

        let started = std::time::Instant::now();
        wait_for_departing_daemon(&lock_path, &sock_path, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        let waited = started.elapsed();
        assert!(
            waited < std::time::Duration::from_secs(1),
            "waited {waited:?} on a live daemon's lock"
        );
        let mut lock = fd_lock::RwLock::new(open_lock_file(&lock_path).unwrap());
        let err = lock
            .try_write()
            .expect_err("a live daemon's lock stays held");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn the_wait_for_a_departing_daemon_is_bounded() {
        let dir = tempfile::TempDir::new().unwrap();
        let lock_path = dir.path().join("minimald.lock");
        let sock_path = dir.path().join("ssh.sock");
        let _release = hold_lock(&lock_path);

        let wait = std::time::Duration::from_millis(300);
        let started = std::time::Instant::now();
        wait_for_departing_daemon(&lock_path, &sock_path, wait)
            .await
            .unwrap();
        let waited = started.elapsed();
        assert!(waited >= wait, "gave up after {waited:?}, before {wait:?}");
        assert!(
            waited < std::time::Duration::from_secs(2),
            "waited {waited:?}, past its bound"
        );
    }

    #[test]
    fn the_microvm_egress_runtime_is_built_up_front_and_torn_down_cleanly() {
        let egress = GuestEgress::new(true);
        assert!(matches!(egress.runtime, Some(Ok(_))));
        egress.tear_down();
    }
}
