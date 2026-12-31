//! The low-level sandbox implementation.
//!
//! Build a [`Config`] and use it to construct a [`Sandbox`]. A [`WdSetup::Isolated`] sandbox has no
//! state directory, host file mappings or mapped cwd, for hermetic builds. A [`WdSetup::BoundDir`]
//! sandbox maps a host directory as the cwd, allows further mappings and a `/state` directory, and
//! brings default environment variables (like TERM) from the host, for task sandboxes.

pub mod config;
use config::Config;
pub mod network;
pub use network::{
    AbandonFuture, AttachFuture, HOST_MIN_INTERNAL, HostEntry, HostNet, NetGuard, NetPlan, Network,
    NetworkError, NoNet, PlanFuture, Resolver, SocketSeal, Spawned, TapSpec,
};
use std::fs::{self, Permissions};
#[cfg(target_os = "linux")]
use std::io::Read;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
pub mod error;
pub mod forker;
#[cfg(target_os = "linux")]
pub mod launch_plan;
#[cfg(target_os = "linux")]
use crate::config::Invocation;
use crate::config::WdSetup;
#[cfg(target_os = "linux")]
use crate::error::ExecutionError;
pub use error::Error;
#[cfg(target_os = "linux")]
pub use hakoniwa::Command;
#[cfg(target_os = "linux")]
pub use launch_plan::{BoxStreams, Mounted, Origin, PlanError, PlannedBox, PlannedMount, Refusal};

mod listener;
#[cfg(target_os = "linux")]
mod session_bind;

/// Something that handles line-oriented RPCs from within the sandbox.
pub trait Channel: Send {
    fn handle(&mut self, stream: &mut UnixStream, line: &str, rootfs: &Path);

    /// Handles a request line that was not valid UTF-8. `line` is its lossy decode and `raw` is the
    /// line as the box sent it. The default handles `line` as [`Channel::handle`] does.
    fn handle_lossy(&mut self, stream: &mut UnixStream, line: &str, raw: &[u8], rootfs: &Path) {
        let _ = raw;
        self.handle(stream, line, rootfs);
    }
}

impl Channel for () {
    fn handle(&mut self, stream: &mut UnixStream, _line: &str, _rootfs: &Path) {
        writeln!(stream, "error: no handler!").ok();
    }
}

/// The name of the working directory inside a session sandbox, unless the config overrides it.
pub const SESSION_DEFAULT_WD: &str = "workbench";

/// The name of the home directory inside a session sandbox.
pub const SESSION_HOME: &str = "home";

/// The prompt a session sandbox's commands start with when the composed `env_vars` set no `PS1`.
/// [`Container::withhold_env`] can withhold this value and no other.
pub const SESSION_PS1: &str = r"minimal:\w\$ ";

/// An initialized sandbox. Pass `()` as the channel to disable requests from inside the sandbox.
#[derive(Debug)]
pub struct Sandbox<C: Channel = ()> {
    pub(crate) base_dir: PathBuf,
    #[cfg(target_os = "linux")]
    pub(crate) state_dir: PathBuf,
    pub(crate) config: Config,

    keep_dir: bool,
    stdout: Option<fs::File>,
    stderr: Option<fs::File>,

    listener: Option<listener::Listener<C>>,
}

impl<C: Channel> Drop for Sandbox<C> {
    fn drop(&mut self) {
        drop(self.listener.take()); // drop the listener first to clean up the listening thread

        if let Some(stdout) = self.stdout.take() {
            if let Err(e) = stdout.sync_all() {
                tracing::warn!("Failed fsync of stdout file: {}", e,);
            }
            drop(stdout);
        }
        if let Some(stderr) = self.stderr.take() {
            if let Err(e) = stderr.sync_all() {
                tracing::warn!("Failed fsync of stderr file: {}", e,);
            }
            drop(stderr);
        }

        if !self.keep_dir
            && let Err(e) = common::remove_dir_all(&self.base_dir)
        {
            tracing::warn!(
                "Failed cleanup for sandbox at path {}: {}",
                self.base_dir.display(),
                e,
            );
        }
    }
}

/// The mirror directory a sandbox hardlinks into its rootfs root after its layers and its synth
/// directory, so its contents appear at top-level paths such as /cargo-vendor and /goproxy. It is
/// linked only with `MINIMAL_INTERNAL_CS_BUILD=1` and when the directory exists.
#[must_use]
pub fn cs_mirror_layer() -> Option<&'static Path> {
    let cs_mirror = Path::new("/root/.cache/minimal/cs-mirror");
    (std::env::var("MINIMAL_INTERNAL_CS_BUILD").as_deref() == Ok("1") && cs_mirror.exists())
        .then_some(cs_mirror)
}

impl<C: Channel> Sandbox<C> {
    /// The working directory a command in this sandbox starts in, as an absolute path inside the
    /// sandbox.
    pub fn command_cwd(&self) -> Result<String, Error> {
        self.config.command_cwd()
    }

    /// The environment a command in this sandbox is launched with, before any per-invocation
    /// additions.
    #[must_use]
    pub fn command_env(&self) -> std::collections::BTreeMap<String, String> {
        self.config.command_env()
    }

    /// The host-side path of the report file the box's pre-exec closure writes into its `/run`,
    /// named by `leaf`. It records which cover the box took over its classifier tree, or the errno
    /// the closure died on before the program ran.
    #[must_use]
    pub fn closure_report_path(&self, leaf: &config::ClassifierLeaf) -> PathBuf {
        let name = leaf
            .dir()
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .map(classifier::closure_report_name)
            .unwrap_or_else(|| classifier::closure_report_name("unnamed-leaf"));
        self.base_dir.join("run").join(name)
    }

    /// The host-side path of the file in the box's `/run` where the init reports that a signal
    /// ended the program: `signal <n>` and a newline, or nothing when the program exited by itself.
    /// Each launch truncates it.
    #[must_use]
    pub fn init_end_report_path(&self) -> PathBuf {
        self.base_dir.join("run").join(INIT_END_NAME)
    }

    /// Holds the program of every command `container` spawns until the returned [`StartGate`] is
    /// released or dropped. The pre-exec closure builds the whole box first. Each call makes a FIFO
    /// of its own, so releasing one gate starts no other container's program.
    #[cfg(target_os = "linux")]
    #[tracing::instrument(level = "info", skip_all, err)]
    pub fn hold_start(&self, container: &mut Container) -> Result<StartGate, Error> {
        container.hold_start()
    }

    #[tracing::instrument(level = "info", skip_all, err)]
    pub(crate) fn new(base_dir: PathBuf, config: Config, channel: C) -> Result<Self, Error> {
        let rootfs = base_dir.join("rootfs");
        fs::create_dir_all(&rootfs)
            .map_err(|e| Error::IO("create rootfs dir", rootfs.clone(), e))?;
        let hardlinking_start = SystemTime::now();
        // `layers`, in link order, identify the layer that won each recorded collision
        // (`log_rootfs_collisions`), and `labels` name them in its log lines. The order is
        // `Config::rootfs`'s, which puts named layers in name order, not host-path order.
        let mut collisions = common::LinkCollisions::recording();
        let mut layers: Vec<PathBuf> = Vec::with_capacity(config.rootfs.len() + 2);
        let mut labels: Vec<String> = Vec::with_capacity(config.rootfs.len() + 2);
        for i in config.rootfs.iter() {
            let layer = match &i.mapped {
                config::SandboxMapped::Dir(p) => p.as_path(),
                config::SandboxMapped::TempDir(td) => td.path(),
                config::SandboxMapped::File(p) | config::SandboxMapped::FileCopy { src: p, .. } => {
                    return Err(Error::MappedFile(p.clone()));
                }
            };
            hardlink_dir_contents_counted(layer, &rootfs, &mut collisions)?;
            labels.push(match &i.name {
                Some(name) => name.to_string(),
                None => layer_label(layer),
            });
            layers.push(layer.to_path_buf());
        }
        let synth = base_dir.join("synth");
        hardlink_dir_contents_counted(&synth, &rootfs, &mut collisions)?;
        labels.push(layer_label(&synth));
        layers.push(synth);

        if let Some(cs_mirror) = cs_mirror_layer() {
            hardlink_dir_contents_counted(cs_mirror, &rootfs, &mut collisions)?;
            labels.push(layer_label(cs_mirror));
            layers.push(cs_mirror.to_path_buf());
        }
        log_rootfs_collisions(&collisions, &layers, &labels, &rootfs);
        tracing::trace!("rootfs hardlinking took {:?}", hardlinking_start.elapsed());

        // Autotools and libtool default to lib64/ on aarch64. The usr/lib64 -> lib symlink makes
        // configure scripts use usr/lib/ instead. A sandbox with no `usr/` of its own, such as a
        // build box's fetch process, has nothing to link.
        let usr_lib64 = rootfs.join("usr").join("lib64");
        if fs::exists(rootfs.join("usr")).unwrap_or(false)
            && !fs::exists(&usr_lib64).unwrap_or(true)
        {
            std::os::unix::fs::symlink("lib", &usr_lib64)
                .map_err(|e| Error::IO("create usr/lib64 symlink", usr_lib64, e))?;
        }

        match &config.wd {
            WdSetup::Isolated { working_inputs } => {
                let b = base_dir.join("build");
                fs::create_dir_all(&b).map_err(|e| Error::IO("create build dir", b.clone(), e))?;

                let hardlinking_start = SystemTime::now();
                for i in working_inputs {
                    match i {
                        config::SandboxMapped::File(p) => {
                            let dest = &b.join(p.file_name().unwrap());
                            match fs::hard_link(p, dest) {
                                Ok(()) => Ok(()),
                                Err(e) => {
                                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                                        log_input_collision("linking", p, dest);
                                        Ok(())
                                    } else {
                                        Err(e)
                                    }
                                }
                            }
                            .map_err(|e| Error::IO("hardlinking input file", dest.clone(), e))?;
                        }
                        config::SandboxMapped::FileCopy { src, name } => {
                            stage_file_copy(&b, src, name)?;
                        }
                        config::SandboxMapped::Dir(p) => hardlink_dir_contents(p, &b)?,
                        config::SandboxMapped::TempDir(td) => hardlink_dir_contents(td.path(), &b)?,
                    }
                }
                tracing::trace!("input hardlinking took {:?}", hardlinking_start.elapsed());

                let output = b.join("output");
                fs::create_dir_all(&output)
                    .map_err(|e| Error::IO("create output dir", b.clone(), e))?;

                // The same symlink in the output directory, so DESTDIR installs targeting lib64/
                // land in lib/.
                let out_usr_lib = output.join("usr").join("lib");
                fs::create_dir_all(&out_usr_lib)
                    .map_err(|e| Error::IO("create output usr/lib", out_usr_lib.clone(), e))?;
                let out_usr_lib64 = output.join("usr").join("lib64");
                std::os::unix::fs::symlink("lib", &out_usr_lib64)
                    .map_err(|e| Error::IO("create output usr/lib64 symlink", out_usr_lib64, e))?;
            }
            WdSetup::BoundDir { .. } => {
                let rootfs_cwd = rootfs.join(config.wd.bound_dir_sandbox_cwd());
                fs::create_dir_all(&rootfs_cwd)
                    .map_err(|e| Error::IO("create shadow cwd tree", rootfs_cwd, e))?;
            }
            WdSetup::Session {
                working_name_override,
                ..
            } => {
                let rootfs_cwd = rootfs.join(
                    working_name_override
                        .as_ref()
                        .cloned()
                        .unwrap_or_else(|| SESSION_DEFAULT_WD.to_string()),
                );
                fs::create_dir_all(&rootfs_cwd)
                    .map_err(|e| Error::IO("create cwd", rootfs_cwd, e))?;
                let rootfs_home = rootfs.join(SESSION_HOME);
                fs::create_dir_all(&rootfs_home)
                    .map_err(|e| Error::IO("create home", rootfs_home.clone(), e))?;
            }
        }

        for m in config.wd.fs_mappings() {
            let sp = m.path_in_sandbox();
            let sp = match sp.strip_prefix("/") {
                Some(stripped) => stripped,
                None => &sp,
            };
            let p = rootfs.join(sp);

            if m.is_file {
                fs::create_dir_all(p.parent().unwrap())
                    .map_err(|e| Error::IO("create mapping parent", p, e))?;
            } else {
                fs::create_dir_all(&p).map_err(|e| Error::IO("create mapping target", p, e))?;
            }
        }

        let state_dir = match &config.state_dir {
            None => base_dir.join("state"),
            Some(s) => s.to_path_buf(),
        };

        if !matches!(&config.wd, WdSetup::Session { .. }) {
            fs::create_dir_all(state_dir.join("home"))
                .map_err(|e| Error::IO("mkdir /state/home", state_dir.join("home"), e))?;
            fs::create_dir_all(state_dir.join("data"))
                .map_err(|e| Error::IO("mkdir /state/data", state_dir.join("data"), e))?;
            fs::create_dir_all(state_dir.join("state"))
                .map_err(|e| Error::IO("mkdir /state/state", state_dir.join("state"), e))?;
        }
        fs::create_dir_all(state_dir.join("cache"))
            .map_err(|e| Error::IO("mkdir /state/cache", state_dir.join("cache"), e))?;

        let run_dir = base_dir.join("run");
        fs::create_dir_all(&run_dir).map_err(|e| Error::IO("mkdir /run", run_dir.clone(), e))?;
        fs::set_permissions(&run_dir, Permissions::from_mode(0o700))
            .map_err(|e| Error::IO("set perms /run", run_dir.clone(), e))?;
        let sock_path = run_dir.join("minenv_sock");
        let listener = listener::Listener::new(&sock_path, &rootfs, channel)
            .map_err(|e| Error::IO("creating env socket", sock_path, e))?;

        let stdout = fs::File::create(base_dir.join("stdout"))
            .map_err(|e| Error::IO("creating stdout", base_dir.join("stdout"), e))?;
        let stderr = fs::File::create(base_dir.join("stderr"))
            .map_err(|e| Error::IO("creating stderr", base_dir.join("stderr"), e))?;

        Ok(Self {
            base_dir,
            #[cfg(target_os = "linux")]
            state_dir,
            config,
            keep_dir: false,
            stdout: Some(stdout),
            stderr: Some(stderr),
            listener: Some(listener),
        })
    }

    #[cfg(target_os = "linux")]
    fn needs_lib64_symlink(&self) -> Result<bool, Error> {
        let lib64_p = self.rootfs().join("lib64");
        Ok(!fs::exists(&lib64_p)
            .map_err(|e| Error::IO("checking for lib64 directory", lib64_p, e))?)
    }
    #[cfg(target_os = "linux")]
    fn needs_lib_symlink(&self) -> Result<bool, Error> {
        let lib_p = self.rootfs().join("lib");
        Ok(!fs::exists(&lib_p).map_err(|e| Error::IO("checking for lib directory", lib_p, e))?)
    }
    #[cfg(target_os = "linux")]
    fn needs_bin_symlink(&self) -> Result<bool, Error> {
        let bin_p = self.rootfs().join("bin");
        Ok(!fs::exists(&bin_p).map_err(|e| Error::IO("checking for bin directory", bin_p, e))?)
    }

    /// Configures the sandbox to not delete itself when dropped.
    pub fn keep_dir(&mut self, keep_dir: bool) {
        self.keep_dir = keep_dir;
    }

    /// Path to the rootfs of the sandbox.
    pub fn rootfs(&self) -> PathBuf {
        self.base_dir.join("rootfs")
    }
}

/// An initialized sandbox environment.
#[cfg(target_os = "linux")]
pub struct Container {
    container: hakoniwa::Container,
    /// The libc-only seccomp-BPF filter installed before exec. It is `&'static` because a hakoniwa
    /// command closure is `'static`. One process-wide `OnceLock` build is shared by every container
    /// under the same seal.
    socket_family_filter: &'static SocketFamilyFilter,
    /// Whether the launch unshares a fresh network namespace, so the pre-exec closure brings its
    /// `lo` up.
    fresh_netns: bool,
    /// The path in the box (`/run/<START_GATE_NAME>-<n>`) of the start gate a command waits at
    /// before it execs. `None` runs the program at once.
    start_gate: Option<PathBuf>,
    /// The box's `/run` on the daemon's side.
    run_dir: PathBuf,
    /// Whether the pre-exec closure calls `setsid(2)` without taking a controlling terminal.
    new_session: bool,
    /// The attachments whose mount point is in the session's home or workbench, bound by the pre-exec
    /// closure through handles rather than by hakoniwa by path, sorted by where they land.
    session_binds: Vec<session_bind::SessionBind>,
    /// The status a command exits with when a setup step of its pre-exec closure fails.
    unstarted_code: i32,
    /// Whether the program runs under a small init as the PID namespace's first process.
    pid1_init: bool,
    /// The variables a command starts without while they hold the paired value.
    withheld_env: &'static [(&'static str, &'static str)],
}

/// The prefix of a start gate's FIFO name in the box's `/run`. Each gate adds its own number.
pub const START_GATE_NAME: &str = "minimal-start-gate";

/// The name, in the box's `/run`, of the file where the init reports the signal that ended the
/// program.
pub const INIT_END_NAME: &str = "minimal-init-end";

/// The daemon's half of a box's start gate: the one writer of the FIFO the box waits on before it
/// execs its program. The program starts when this is dropped or released, and also when the daemon
/// is gone, so the gate can delay the program but never wedge it.
#[derive(Debug)]
pub struct StartGate {
    _writer: std::os::fd::OwnedFd,
    /// The host-side FIFO, removed when the gate goes. A box that has not opened it by then runs at
    /// once.
    path: PathBuf,
}

impl StartGate {
    /// Makes a FIFO at `path` and holds it open as its one writer. A process that opens `path` for
    /// reading and reads waits until the gate is released or dropped.
    #[cfg(target_os = "linux")]
    pub fn create(path: PathBuf) -> Result<Self, Error> {
        use std::os::fd::FromRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;

        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| {
            Error::IO(
                "naming the start gate",
                path.clone(),
                std::io::Error::other(e),
            )
        })?;
        // SAFETY: `mkfifo(3)` with a NUL-terminated path and a mode.
        if unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) } != 0 {
            return Err(Error::IO(
                "creating the start gate",
                path,
                std::io::Error::last_os_error(),
            ));
        }
        // `O_RDWR` on a FIFO opens without waiting for a reader (Linux
        // `fifo(7)`), and makes this the writer whose close releases the box.
        // SAFETY: `open(2)` with a NUL-terminated path.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(Error::IO(
                "opening the start gate",
                path,
                std::io::Error::last_os_error(),
            ));
        }
        Ok(Self {
            // SAFETY: `fd` is a fresh descriptor nothing else owns.
            _writer: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
            path,
        })
    }

    /// Lets the gated program exec.
    pub fn release(self) {}
}

impl Drop for StartGate {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(target_os = "linux")]
/// `env` without each variable of `defaults` that holds its paired value. A variable of the same
/// name with any other value stays.
fn without_defaults(
    mut env: std::collections::BTreeMap<String, String>,
    defaults: &[(&str, &str)],
) -> std::collections::BTreeMap<String, String> {
    env.retain(|key, value| {
        !defaults
            .iter()
            .any(|(name, default)| key == name && value == default)
    });
    env
}

#[cfg(target_os = "linux")]
impl AsRef<hakoniwa::Container> for Container {
    fn as_ref(&self) -> &hakoniwa::Container {
        &self.container
    }
}

#[cfg(target_os = "linux")]
impl Container {
    /// Instructs the container to perform the setsid() & associate controlling
    /// terminal dance.
    pub fn set_session_leader(&mut self) {
        self.container.runctl(hakoniwa::Runctl::NewSession);
    }

    /// Makes each command the leader of a new session and process group, as
    /// [`Self::set_session_leader`] does, without a controlling terminal. For a program whose stdin
    /// is not a terminal, where hakoniwa's own session step fails on `TIOCSCTTY`.
    pub fn set_session_leader_without_terminal(&mut self) {
        self.new_session = true;
    }

    /// Makes each command exit with `code`, rather than [`UNSTARTED_PROGRAM_CODE`], when a step
    /// before the exec of its program fails. A failed exec exits 127 or 126 as
    /// [`exec_failure_code`] says, and a program that starts keeps its own exit code.
    pub fn set_unstarted_program_code(&mut self, code: i32) {
        self.unstarted_code = code;
    }

    /// Runs the program of each command under a small init, for a program that is the first process
    /// of the box's PID namespace. The kernel delivers a signal from outside the namespace to that
    /// process only when it has a handler, so a program with none, such as a shell running a
    /// script, would ignore a stop's SIGTERM. The init forwards the signals a stop or a timeout
    /// sends, reaps orphaned children, and exits with the program's status, `128 + n` for a program
    /// that signal `n` ended.
    pub fn run_program_under_init(&mut self) {
        self.pid1_init = true;
    }

    /// Starts each command without each variable of `defaults` while it holds its paired value. A
    /// different value from the configured `env_vars`, or a variable the command is given itself,
    /// still reaches the command.
    pub fn withhold_env(&mut self, defaults: &'static [(&'static str, &'static str)]) {
        self.withheld_env = defaults;
    }

    /// Holds the program of every command this container spawns at a start gate, as
    /// [`Sandbox::hold_start`] does, for a caller that has the container but not its sandbox.
    #[tracing::instrument(level = "info", skip_all, err)]
    pub fn hold_start(&mut self) -> Result<StartGate, Error> {
        static NEXT_GATE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!(
            "{START_GATE_NAME}-{}",
            NEXT_GATE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let path = self.run_dir.join(&name);
        // A FIFO left at this name by an earlier daemon process has no
        // writer; replace it rather than share it.
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::IO("removing a stale start gate", path, e)),
        }
        let gate = StartGate::create(path)?;
        self.start_gate = Some(Path::new("/run").join(&name));
        Ok(gate)
    }

    fn command_inner<C, I, IE, ArgS, EnvK, EnvV>(
        &self,
        sandbox: &Sandbox<C>,
        program: &str,
        args: I,
        envs: IE,
    ) -> Result<hakoniwa::Command, Error>
    where
        C: Channel,
        I: IntoIterator<Item = ArgS>,
        ArgS: AsRef<str>,
        IE: IntoIterator<Item = (EnvK, EnvV)>,
        EnvK: AsRef<str>,
        EnvV: AsRef<str>,
    {
        let mut command = self.container.command(program);
        command.args(args);
        // Derived from the config so that a process injected into a running sandbox (minimald's
        // `nsenter`) reproduces the same working directory and environment.
        command.current_dir(sandbox.config.command_cwd()?);
        command.envs(without_defaults(
            sandbox.config.command_env(),
            self.withheld_env,
        ));
        for (k, v) in envs.into_iter() {
            command.env(k.as_ref(), v.as_ref());
        }

        // The closure runs while the process still holds CAP_SETPCAP in its user namespace, the
        // only moment the capabilities no box may hold can be dropped from the bounding set, which
        // an exec does not clear. It installs the box's socket-family seal there, and joins the
        // classifier leaf while the process still sits in the daemon's cgroup namespace, where the
        // leaf is reachable.
        install_box_credentials(
            &self.container,
            &mut command,
            self.socket_family_filter,
            self.fresh_netns,
            sandbox.config.classifier_leaf.clone(),
            sandbox.config.force_cover_fallback,
            self.start_gate.clone(),
            self.new_session,
            self.session_binds.clone(),
            self.unstarted_code,
            self.pid1_init,
        )?;

        Ok(command)
    }
}

/// The classifier cgroup tree each host-address box's egress verdict is decided on: one tree per
/// daemon, with a leaf for the daemon and one leaf per box.
///
/// ```text
/// <TREE_ROOT>/        delegated to the daemon's account, holds no process, no controller enabled
///   daemon/           the daemon and its own helpers
///   boxes/            every box leaf lives under here, the daemon never places itself under it
///     deny/           boxes whose declaration admits no destination
///     allow/          every other box
///       <box-id>/     one leaf per box, created before the spawn and removed after the box is reaped
/// ```
///
/// No leaf may sit directly under `boxes/`: the deny-all packet-filter rule matches the `deny/`
/// subtree by cgroup path, so a leaf there would be decided by no rule. No controller is enabled on
/// the root, because a controller on a process-bearing cgroup makes every child `domain invalid`.
///
/// The kernel migrates a process between cgroups only for a writer of the `cgroup.procs` of their
/// common ancestor. A daemon started in `user.slice` shares only the root-owned cgroup2 mount root
/// with the tree, so natively it must be placed by the installer's `--pid` step or a `Delegate=yes`
/// unit. A daemon outside the tree places no boxes. In a microVM the guest daemon is pid 1 and
/// roots its own tree under its cgroup2 mount.
///
/// A box joins its leaf and then unshares its cgroup namespace, which roots the namespace at the
/// leaf. A sibling leaf is then unreachable, and with `nsdelegate` the root's `cgroup.procs` is not
/// writable from inside. The classifier tree bound at the conventional mountpoint for the join is
/// covered afterwards by a read-only cgroup2 mount of the namespace root, so the host's cgroup
/// mount stays out of the box's mount namespace. Where the kernel refuses that mount in the box's
/// user namespace, an empty read-only tmpfs covers it instead. That fallback is reported through
/// the sandbox's `/run` and marked in the box's environment as `MINIMAL_CLASSIFIER_COVER`. The
/// barrier is the namespace root, `nsdelegate` and the cover, not the uid, which the box shares
/// with the daemon.
pub mod classifier {
    use crate::config;
    use std::path::{Path, PathBuf};

    /// The daemon's tree root in the host's cgroup2 mount.
    pub const TREE_ROOT: &str = "/sys/fs/cgroup/minimald.slice";

    /// The leaf the daemon itself runs in: a sibling of every box leaf, never the tree root, so a
    /// controller enabled on the root can never make the box leaves unusable.
    pub const DAEMON_LEAF: &str = "daemon";

    /// The host-address cohort: every box leaf lives under here, and the daemon never places itself
    /// under it.
    pub const BOXES_DIR: &str = "boxes";

    /// The presence marker of the packet-filter table the privileged step installs: a cgroup
    /// directory under the tree root that holds no process, because a plain file cannot exist on
    /// cgroupfs. The step writes it after the `nft -f` transaction that loads the table succeeds.
    /// The daemon probes it read-only, because `nft list table` needs CAP_NET_ADMIN. The guest
    /// builds a tree but no table, so its marker is absent.
    pub const TABLE_MARKER: &str = "classifier-table";

    /// The conventional cgroup2 mountpoint, where the box's classifier tree is bound for the join
    /// and the cover is mounted over that bind once the join has run. It is the one place a
    /// cgroup-aware runtime looks. Under the read-only cgroup2 cover the box finds its own limit
    /// there and no other cgroup, under the tmpfs fallback no cgroup path at all.
    pub const CONVENTIONAL_CGROUP2_MOUNTPOINT: &str = "/sys/fs/cgroup";

    /// The daemon's own leaf under `root`.
    #[must_use]
    pub fn daemon_leaf(root: &Path) -> PathBuf {
        root.join(DAEMON_LEAF)
    }

    /// The cgroup.v2 names the kernel reserves for its own files: a leaf named
    /// `cgroup.procs` cannot be created and would shadow a migration target.
    const RESERVED_PREFIX: &str = "cgroup.";

    /// The box-id a session's name becomes: a single path component, derived because a session name
    /// is user input and the leaf is a directory in a root-owned tree.
    ///
    /// `[A-Za-z0-9][A-Za-z0-9._-]*`, truncated to 64 bytes, with no separator (a `..` or `/` would
    /// escape the cohort), no leading dot or dash, and never the kernel's own `cgroup.` prefix. A
    /// name that sanitizes to nothing still gets a leaf of its own.
    #[must_use]
    pub fn sanitize_box_id(name: &str) -> String {
        let mut id = String::new();
        for c in name.chars() {
            let ok = c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') && !id.is_empty();
            if !ok {
                continue;
            }
            if id.len() + c.len_utf8() >= 64 {
                break;
            }
            id.push(c);
        }
        if id.is_empty() {
            id.push_str("box");
        }
        if id.starts_with(RESERVED_PREFIX) {
            format!("box-{id}")
        } else {
            id
        }
    }

    /// The leaf for `box_id` under `root`: `<root>/boxes/<deny|allow>/<box-id>` with the subtree
    /// `verdict` picks, never directly under `boxes/`, where no rule would decide it.
    #[must_use]
    pub fn box_leaf(root: &Path, box_id: &str, verdict: config::Verdict) -> PathBuf {
        root.join(BOXES_DIR)
            .join(verdict.dir_name())
            .join(sanitize_box_id(box_id))
    }

    /// The name of the report file the box's pre-exec closure writes into the sandbox's `/run`,
    /// named by the leaf so two sessions never share one. The closure and the daemon spell it
    /// identically, see [`crate::Sandbox::closure_report_path`].
    #[must_use]
    pub fn closure_report_name(box_id: &str) -> String {
        format!("minimal-closure-{box_id}")
    }

    /// Creates the box's leaf under `root`, in the subtree `verdict` picks, before the box's first
    /// process exists. A missing cohort subtree is the `NotFound` that tells the daemon this host
    /// has no per-box classifier, and the box then runs unenforced. A leaf that already exists is
    /// an error, because it is named by the session's id and [`sweep_box_leaves`] already removed
    /// the empty leaves a daemon death leaves behind.
    pub fn create_box_leaf(
        root: &Path,
        box_id: &str,
        verdict: config::Verdict,
    ) -> std::io::Result<PathBuf> {
        let leaf = box_leaf(root, box_id, verdict);
        std::fs::create_dir(&leaf).map(|()| leaf)
    }

    /// Moves `pid` into the cgroup whose `cgroup.procs` is `procs`. A write is a migration command,
    /// so the kernel ignores the file's offset, and the pid is appended so that each call places
    /// one more process on cgroup2 or on a test's stand-in tree. A process inherits its cgroup at
    /// fork, so a box is placed by moving the processes forked before the leaf existed.
    ///
    /// The `cgroup.procs` is never created: a missing one means the leaf is not a cgroup, and the
    /// caller should see `NotFound`.
    pub fn place_pid(procs: &Path, pid: u32) -> std::io::Result<()> {
        use std::io::Write as _;

        let mut file = std::fs::OpenOptions::new().append(true).open(procs)?;
        file.write_all(format!("{pid}\n").as_bytes())
    }

    /// Moves a sandbox's supervisor, `pid`, into `leaf` and confirms the leaf lists it. hakoniwa
    /// forks the supervisor inside `spawn()` in the spawner's cgroup, so it never runs the pre-exec
    /// closure that joins the leaf. Both pids are in the spawner's PID namespace.
    ///
    /// A failure for a supervisor that already exited and is a zombie is `Ok`, because a box can
    /// fail to build before it reaches its start gate. `pid` must be the caller's own unreaped
    /// child.
    pub fn place_supervisor(leaf: &config::ClassifierLeaf, pid: u32) -> std::io::Result<()> {
        let placed = place_pid(&leaf.procs(), pid)
            .and_then(|()| std::fs::read_to_string(leaf.procs()))
            .and_then(|members| leaf_lists_pid(&members, pid));
        match placed {
            Err(_) if has_exited(pid) => Ok(()),
            placed => placed,
        }
    }

    /// `Ok` when `members`, the text of a leaf's `cgroup.procs`, lists `pid`:
    /// one pid per line, as the kernel writes it.
    pub fn leaf_lists_pid(members: &str, pid: u32) -> std::io::Result<()> {
        let pid_text = pid.to_string();
        if members.lines().any(|line| line.trim() == pid_text) {
            return Ok(());
        }
        Err(std::io::Error::other(format!(
            "the cgroup does not list process {pid} after the move"
        )))
    }

    /// Whether `pid` is a process that exited and waits to be reaped: its
    /// `/proc/<pid>/stat` state is `Z` or `X`. The state follows the last
    /// `)`, because the command name before it can hold any character.
    fn has_exited(pid: u32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                let (_, after) = stat.rsplit_once(')')?;
                after.split_whitespace().next().map(str::to_owned)
            })
            .is_some_and(|state| state == "Z" || state == "X")
    }

    /// What a refused join of a box's leaf most likely means, or `None` for an error that is not a
    /// refusal. The kernel moves a process only for a writer of the `cgroup.procs` of the closest
    /// cgroup the process's cgroup and the leaf share, so a refusal means the process was somewhere
    /// the daemon's tree does not reach.
    #[must_use]
    pub fn join_refusal_hint(err: &std::io::Error) -> Option<&'static str> {
        // `EACCES` and `EPERM` both read as `PermissionDenied`.
        if err.kind() != std::io::ErrorKind::PermissionDenied {
            return None;
        }
        Some(
            "the kernel refused the move; most likely the process was not in a cgroup of the \
             daemon's tree, and only a writer of the cgroup.procs of the closest cgroup the two \
             share may move it (/proc/<pid>/cgroup of the daemon and of the sandbox say where \
             each sits); otherwise the leaf's own cgroup.procs is not writable by the daemon",
        )
    }

    /// Removes the box's leaf once its last process is gone. `rmdir` refuses while the cgroup holds
    /// a process or a child cgroup, which is the failure a still-running box must produce. A leaf
    /// that is already gone is success.
    pub fn remove_box_leaf(leaf: &Path) -> std::io::Result<()> {
        match std::fs::remove_dir(leaf) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Removes the empty box leaves a daemon death leaves behind, with the same `rmdir`
    /// [`remove_box_leaf`] uses. The kernel's refusal while a cgroup holds a process is the test of
    /// emptiness, so a leaf that stays belongs to a session the daemon no longer knows, and its
    /// next launch reports the collision. A missing cohort is not an error.
    ///
    /// Sweeps only the `deny` and `allow` subtrees: `rmdir` on a direct child of the cohort would
    /// remove the subtrees themselves once both were empty.
    ///
    /// Returns the leaves it removed.
    pub fn sweep_box_leaves(root: &Path) -> std::io::Result<Vec<PathBuf>> {
        let mut swept = Vec::new();
        for subtree in [config::DENY_DIR, config::ALLOW_DIR] {
            let entries = match std::fs::read_dir(root.join(BOXES_DIR).join(subtree)) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for entry in entries {
                let Ok(entry) = entry else { continue };
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                // `rmdir` refuses with `EBUSY` over a real tree, or `ENOTEMPTY` over a stand-in
                // holding a `cgroup.procs`, while a session is in the leaf. That refusal is kept,
                // not an error.
                if std::fs::remove_dir(&path).is_ok() {
                    swept.push(path);
                }
            }
        }
        Ok(swept)
    }

    /// Whether this daemon can place a box process in a leaf under `root`, proved by migrating a
    /// throwaway child into a throwaway leaf and back out. The leaf is in the subtree `verdict`
    /// picks, the one the launch's own leaf will live in.
    ///
    /// The kernel gates the migration on write permission to the `cgroup.procs` of the common
    /// ancestor of source and destination. A daemon outside the delegated tree fails with the same
    /// `EACCES` the box's join would die on, so it places no box at all instead of spawning one
    /// that dies joining its leaf. Every launch pays one throwaway migration.
    #[cfg(target_os = "linux")]
    pub fn probe_child_placement(root: &Path, verdict: config::Verdict) -> std::io::Result<()> {
        // The leaf is named by this daemon's pid and a per-process counter, so concurrent probes
        // never share one.
        static PROBE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = PROBE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let leaf = box_leaf(
            root,
            &format!("placement-probe-{}-{}", std::process::id(), n),
            verdict,
        );
        std::fs::create_dir(&leaf)?;
        let placed = place_child_in(&leaf.join("cgroup.procs"));
        // Removal is best effort. A refusal is left alone, and `sweep_box_leaves` removes the empty
        // leaf at the next daemon start.
        let _ = std::fs::remove_dir(&leaf);
        placed
    }

    /// Forks a child that writes its own pid to `procs`. `Ok(())` when the write placed it, the
    /// write's own errno otherwise.
    #[cfg(target_os = "linux")]
    fn place_child_in(procs: &Path) -> std::io::Result<()> {
        let path = match std::ffi::CString::new(procs.as_os_str().as_encoded_bytes()) {
            Ok(path) => path,
            Err(_) => return Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
        };
        // SAFETY: `fork(2)` runs in this (possibly multithreaded) process,
        // and the child runs only async-signal-safe calls between the fork
        // and its `_exit` — open, write, close, getpid — so no allocator or
        // lock can be held across the fork by the child itself, in kind
        // with the pre-exec closure this probe models.
        let pid = unsafe { libc::fork() };
        if pid == -1 {
            return Err(std::io::Error::last_os_error());
        }
        if pid == 0 {
            // The child reports through its exit status: 0 for a placement made, the migration's
            // errno for one refused. `last_os_error` does not allocate, so the child may run it.
            let errno = match unsafe { place_self_in(path.as_ptr()) } {
                Some(()) => 0,
                None => std::io::Error::last_os_error().raw_os_error().unwrap_or(1),
            };
            // SAFETY: `_exit(2)` never returns, so the child ends here.
            unsafe { libc::_exit(errno as libc::c_int) };
        }
        let mut status = 0;
        // SAFETY: `waitpid(2)` waits on the child this function forked.
        if unsafe { libc::waitpid(pid, &mut status, 0) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::WIFEXITED(status) {
            let errno = libc::WEXITSTATUS(status);
            if errno == 0 {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(errno))
            }
        } else {
            Err(std::io::Error::other(
                "the placement probe's child did not exit on its own",
            ))
        }
    }

    /// The child half of the placement probe: writes this process's pid to `path` with raw
    /// syscalls, as the box's pre-exec closure does. `None` means a syscall failed, and errno holds
    /// why. No `O_CREAT`: a missing `cgroup.procs` is a missing leaf and is reported, not made.
    #[cfg(target_os = "linux")]
    unsafe fn place_self_in(path: *const libc::c_char) -> Option<()> {
        // SAFETY: `open(2)` reads its arguments; the flags are the append
        // the migration primitive uses, and `O_CLOEXEC` keeps the descriptor
        // from crossing the exec this child never reaches anyway.
        let fd = unsafe { libc::open(path, libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC) };
        if fd == -1 {
            return None;
        }
        // Formatted by hand into a stack buffer, because `format!` would allocate in the pre-exec
        // environment.
        let mut digits = [0u8; 12];
        let mut len = 0;
        let mut pid = unsafe { libc::getpid() };
        if pid == 0 {
            digits[len] = b'0';
            len += 1;
        }
        while pid > 0 && len < digits.len() {
            digits[len] = b'0' + (pid % 10) as u8;
            pid /= 10;
            len += 1;
        }
        digits[..len].reverse();
        digits[len] = b'\n';
        len += 1;
        // SAFETY: `write(2)` reads `digits`, which outlives the call, and the
        // length is the pid and its newline.
        if unsafe { libc::write(fd, digits.as_ptr().cast(), len) } == -1 {
            // SAFETY: `close(2)` consumes the descriptor just opened, even
            // on the failing path.
            unsafe { libc::close(fd) };
            return None;
        }
        // SAFETY: `close(2)` consumes the descriptor just opened.
        unsafe { libc::close(fd) };
        Some(())
    }

    /// This process's cgroup as the kernel names it: the `0::` line of `/proc/self/cgroup` without
    /// its prefix, which a v1 host does not carry. It is where the daemon stands, for a placement
    /// advisory.
    #[must_use]
    pub fn own_cgroup_path() -> Option<String> {
        std::fs::read_to_string("/proc/self/cgroup")
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .map(str::to_string)
    }

    /// The command to run on this host to give this daemon a classifier tree: `min
    /// finalize-install`, which carries the privileged step of the release it came from.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn install_hint() -> String {
        "min finalize-install".to_string()
    }

    /// Makes one level of the classifier layout, taking `AlreadyExists` as success, because the
    /// installer, a previous daemon and a restarted entry all build it. Every other errno is the
    /// caller's, unchanged. Says whether this call made the level.
    fn make_cgroup(dir: &Path) -> std::io::Result<bool> {
        match std::fs::create_dir(dir) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Moves this process into `root`'s [`DAEMON_LEAF`], as the daemon does at startup, so its own
    /// traffic is never classed with a box's and a controller it enabled cannot make the box leaves
    /// `domain invalid`.
    ///
    /// Creates the tree first where this process has the privilege to (the guest's pid 1). Natively
    /// the tree is the privileged step's to install, and a daemon that starts outside the delegated
    /// tree cannot migrate in. It keeps running with its boxes unenforced, and
    /// [`probe_child_placement`] tells a tree it can place a box in from one it cannot.
    ///
    /// Also asks the kernel, best effort, for the `memory` controller on the cohort and both of its
    /// subtrees, none of which holds a process. A leaf without it carries no `memory.max`. The
    /// controller reaches the cohort only from the tree root, and the root only from the cgroup
    /// above it. A root this entry made (the guest's) gets both, since the cgroup2 mount root above
    /// it is the one cgroup exempt from the internal-process rule. A root that was already there is
    /// the installer's to enable, as root, before anything is placed in it.
    pub fn enter_daemon_leaf(root: &Path) -> std::io::Result<()> {
        // The layout, top down: the tree root, the cohort, both subtrees, then the daemon's leaf.
        // `create_dir` makes no parent, so each level is made once the one above stands. Only the
        // guest's pid 1 can build a missing root. A native host's daemon is left outside it.
        // Already-there is the common case.
        let made_root = make_cgroup(root)?;
        let mut tree = vec![root.join(BOXES_DIR)];
        for dir in &tree {
            make_cgroup(dir)?;
        }
        for subtree in [config::DENY_DIR, config::ALLOW_DIR] {
            let dir = root.join(BOXES_DIR).join(subtree);
            make_cgroup(&dir)?;
            tree.push(dir);
        }
        let daemon = daemon_leaf(root);
        make_cgroup(&daemon)?;
        // Over a stand-in tree this writes a plain file. Over a real tree the kernel may refuse
        // `+memory`, on a host without the memory controller or with it threaded off, and the boxes
        // are still placed. Top down, because a controller reaches a cgroup only once the cgroup
        // above it has enabled it. A root that was already there stays out of the cascade: this
        // process is a member of it until the `place_pid` below moves it out, and a controller on a
        // cgroup that holds a process makes its children, the daemon's own leaf among them, `domain
        // invalid`. A root this entry made holds nothing, so it and the cgroup above it join the
        // cascade.
        if made_root {
            let mut above: Vec<PathBuf> =
                root.parent().map(Path::to_path_buf).into_iter().collect();
            above.push(root.to_path_buf());
            above.append(&mut tree);
            tree = above;
        }
        for dir in &tree {
            if let Err(e) = std::fs::write(dir.join("cgroup.subtree_control"), "+memory\n")
                && e.kind() != std::io::ErrorKind::NotFound
                && e.kind() != std::io::ErrorKind::PermissionDenied
            {
                tracing::warn!(
                    error = %e,
                    "enabling the memory controller on {} ; a box leaf \
                     may carry no memory.max for a reader to name its limit from",
                    dir.display()
                );
            }
        }
        place_pid(&daemon.join("cgroup.procs"), std::process::id())
    }

    /// The cgroup2 mounts named in a `mountinfo`(5) text, each with whether it carries the
    /// `nsdelegate` option that makes a cgroup namespace a delegation boundary. Pure over its
    /// input.
    #[must_use]
    pub fn host_cgroup2_mounts(mountinfo: &str) -> Vec<(PathBuf, bool)> {
        mountinfo
            .lines()
            .filter_map(|line| {
                // "ID PARENT MAJ:MIN ROOT MOUNTPOINT OPTIONS … - FSTYPE SOURCE SUPEROPTIONS"
                let (left, right) = line.split_once(" - ")?;
                let mut left = left.split_whitespace();
                left.next()?; // mount ID
                left.next()?; // parent ID
                left.next()?; // device major:minor
                left.next()?; // root of the mount within the filesystem
                let mountpoint = left.next()?;
                let mut right = right.split_whitespace();
                if right.next()? != "cgroup2" {
                    return None;
                }
                right.next()?; // source
                let superoptions = right.next().unwrap_or_default();
                let nsdelegate = superoptions.split(',').any(|option| option == "nsdelegate");
                Some((PathBuf::from(mountpoint), nsdelegate))
            })
            .collect()
    }

    /// The cgroup2 mount that decides where a tree named `root` lives: the deepest one containing
    /// it, with whether it has `nsdelegate`. A `root` under no cgroup2 mount is plain directories,
    /// whose `cgroup.procs` moves nothing. Pure over its input.
    #[must_use]
    pub fn cgroup2_covering(root: &Path, mountinfo: &str) -> Option<(PathBuf, bool)> {
        host_cgroup2_mounts(mountinfo)
            .into_iter()
            .filter(|(mountpoint, _)| root.starts_with(mountpoint))
            // Two mounts can both contain `root` (a nested overmount); the
            // deeper one is the one the tree actually sits on.
            .max_by_key(|(mountpoint, _)| mountpoint.components().count())
    }

    /// Whether the classifier tree at `root` can decide a box's verdict on this host. The tree must
    /// sit on a cgroup2 mount, because a box "placed" in plain directories is unenforced while
    /// looking placed. In a guest, whose boot path is the only thing that could have mounted that
    /// cgroup2, the mount must also carry `nsdelegate`. Natively a tree on a cgroup2 without
    /// `nsdelegate` still counts: the privileged step refuses to install one there, and the
    /// confinement does not rest on the host's mount options alone. Pure over its inputs.
    #[must_use]
    pub fn tree_is_real(root: &Path, mountinfo: Option<&str>, guest: bool) -> bool {
        match mountinfo.and_then(|mi| cgroup2_covering(root, mi)) {
            Some((_, true)) => true,
            Some((_, false)) => !guest,
            None => false,
        }
    }

    /// This host's mount table, as [`cgroup2_covering`] and [`host_cgroup2_mounts`] read it, or
    /// `None` where it cannot be read.
    #[must_use]
    pub fn own_mountinfo() -> Option<String> {
        std::fs::read_to_string("/proc/self/mountinfo").ok()
    }
}

/// Installs the box's classifier placement, credentials and socket-family seccomp-BPF filter into
/// a hakoniwa command as a program-closure. The closure runs after namespaces and credentials
/// are configured and before the program execs, then execs the original program.
/// `command_from_closure` starts a fresh `Command`, so the working directory and environment
/// already set on `command` are copied to it, and whatever a caller sets on the returned command
/// afterwards reaches the program the same way.
#[cfg(target_os = "linux")]
#[expect(
    clippy::too_many_arguments,
    reason = "one call site, which hands over each fact the closure captures"
)]
fn install_box_credentials(
    container: &hakoniwa::Container,
    command: &mut hakoniwa::Command,
    socket_family_filter: &'static SocketFamilyFilter,
    fresh_netns: bool,
    classifier_leaf: Option<config::ClassifierLeaf>,
    force_cover_fallback: bool,
    start_gate: Option<PathBuf>,
    new_session: bool,
    session_binds: Vec<session_bind::SessionBind>,
    unstarted_code: i32,
    pid1_init: bool,
) -> Result<(), Error> {
    // The init's image is made here, where a machine that cannot run it is an error of the launch.
    let init = if pid1_init {
        Some(boxinit::image().map_err(ExecutionError::NoInit)?)
    } else {
        None
    };
    let program = command.get_program().to_string();
    let args = command.get_args();
    let current_dir = command.get_current_dir().map(Path::to_path_buf);
    let envs = command.get_envs();
    // The leaf's `cgroup.procs` as the box spells it, through the tree bound at the conventional
    // mountpoint, the only place the leaf is reachable from inside. The write happens before the
    // cgroup namespace is unshared, and the cover mounted afterwards leaves no spelling of another
    // leaf, so this is the last spelling of this leaf that opens for a migration.
    let classifier_join = classifier_leaf.map(|leaf| {
        Path::new(classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT)
            .join(leaf.relative_dir())
            .join("cgroup.procs")
    });
    // The closure's report file in `/run`, named by the leaf like `Sandbox::closure_report_path`.
    // The closure knows the leaf only as the `cgroup.procs` it joins, so the name is derived from
    // that path.
    let closure_report = classifier_join.as_deref().and_then(|procs| {
        procs
            .parent()
            .and_then(Path::file_name)
            .and_then(std::ffi::OsStr::to_str)
            .map(|box_id| Path::new("/run").join(classifier::closure_report_name(box_id)))
    });
    // SAFETY: `command_from_closure` is unsafe because the closure runs in a
    // forked child.  `socket_family_filter` is `&'static`: it is one of the
    // process-wide `OnceLock` values, owned for the process's whole life, so
    // it outlives every command spawned from the container.  The closure is
    // not async-signal-safe: it allocates after the fork (the argv `CString`s,
    // a failure message), in kind with hakoniwa's own closure path, which
    // `format!`s its panic report at the same point.  The child is
    // single-threaded, so no allocator lock can be held across the fork.  The
    // closure never returns: it execs, or `_exit`s.
    let mut closure = unsafe {
        container.command_from_closure(move || {
            exec_box_program(
                &program,
                &args,
                socket_family_filter,
                fresh_netns,
                classifier_join.as_deref(),
                force_cover_fallback,
                closure_report.as_deref(),
                start_gate.as_deref(),
                new_session,
                &session_binds,
                unstarted_code,
                init,
            )
        })
    };
    if let Some(dir) = current_dir {
        closure.current_dir(dir);
    }
    closure.envs(envs);
    *command = closure;
    Ok(())
}

/// Writes the one line the box's pre-exec closure reports into `/run`: which cover the box took
/// over its classifier tree, or the errno that killed the closure before the program ran. Each
/// write replaces the line wholesale, so a failure after a cover line is the line the daemon logs.
///
/// The line appears whole or not at all, because the report is replaced whole. Best effort: a box
/// that cannot report still runs.
#[cfg(target_os = "linux")]
fn write_closure_report(report: Option<&Path>, line: &str) {
    replace_closure_report(report, &format!("{line}\n"));
}

/// Adds a line below whatever the closure report holds, for a finding that must not replace the
/// cover line, such as `lo-down`. A later [`write_closure_report`] still replaces everything.
#[cfg(target_os = "linux")]
fn append_closure_report(report: Option<&Path>, line: &str) {
    let Some(path) = report else { return };
    let mut content = std::fs::read_to_string(path).unwrap_or_default();
    content.push_str(line);
    content.push('\n');
    replace_closure_report(report, &content);
}

/// Replaces the closure report with `content` atomically (see
/// [`write_closure_report`]).
#[cfg(target_os = "linux")]
fn replace_closure_report(report: Option<&Path>, content: &str) {
    let Some(report) = report else { return };
    // This runs in the forked child on every box start, and the daemon reads the report while the
    // box runs. `paths::replace` would add a file sync, a directory sync and a directory scan to
    // each line, for durability across a crash that the report does not need.
    let name = report
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("closure-report");
    let temp = report.with_file_name(format!("{name}.tmp{}", std::process::id()));
    let written = std::fs::write(&temp, content).and_then(|()| std::fs::rename(&temp, report));
    // A failed rename leaves the line nowhere, so the temp must not linger.
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
}

/// Marks the cover the box took in its own environment as `MINIMAL_CLASSIFIER_COVER` (`cgroup2` or
/// `tmpfs-fallback`), so a process inside the box can learn which it runs under. `setenv(3)`
/// changes this forked child's `environ`, which the `execv(3)` below hands to the program.
#[cfg(target_os = "linux")]
fn set_box_cover_marker(cover: &'static str) {
    // A `&str` carries no NUL of its own, so the value is rebuilt as a
    // `CString` first: `setenv(3)` reads to the terminator, and a bare
    // `as_ptr()` would read past the literal into whatever rodata sits
    // behind it.
    let cover = std::ffi::CString::new(cover).expect("the cover name has no NUL in it");
    // SAFETY: `setenv(3)` with NUL-terminated literal name and value; it
    // allocates, which this closure's contract already allows (see
    // `install_box_credentials`).
    unsafe {
        libc::setenv(c"MINIMAL_CLASSIFIER_COVER".as_ptr(), cover.as_ptr(), 1);
    }
}

/// Brings the loopback interface up in the current network namespace. A fresh one starts with `lo`
/// down, and a none box has no provider to raise it from outside, so the pre-exec closure does it
/// before the socket-family filter, which would refuse the `AF_INET` socket the ioctl needs. The
/// caller reports the error.
#[cfg(target_os = "linux")]
fn bring_lo_up() -> std::io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // SAFETY: socket(2) with valid arguments; async-signal-safe.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, valid, owned socket fd.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    let fd = sock.as_raw_fd();

    #[repr(C)]
    struct IfReqFlags {
        name: [libc::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }

    let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    for (dst, b) in name_buf.iter_mut().zip(b"lo".iter()) {
        *dst = *b as libc::c_char;
    }

    let mut flags = IfReqFlags {
        name: name_buf,
        flags: 0,
        _pad: [0; 22],
    };

    // SAFETY: fd open; ifreq sized for the flags ioctls.
    if unsafe {
        libc::ioctl(
            fd,
            libc::SIOCGIFFLAGS as _,
            std::ptr::from_mut(&mut flags).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    flags.flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    // SAFETY: fd open; ifreq sized for the flags ioctls.
    if unsafe {
        libc::ioctl(
            fd,
            libc::SIOCSIFFLAGS as _,
            std::ptr::from_mut(&mut flags).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The body of the launch closure in [`install_box_credentials`], split out so each unsafe
/// operation sits in its own block. Never returns: a failure is reported on the child's stderr and
/// in the closure's report file, and exits the child.
#[cfg(target_os = "linux")]
#[expect(
    clippy::too_many_arguments,
    reason = "one call site, the closure, which hands over each fact it captured"
)]
fn exec_box_program(
    program: &str,
    args: &[String],
    socket_family_filter: &'static SocketFamilyFilter,
    fresh_netns: bool,
    classifier_join: Option<&Path>,
    force_cover_fallback: bool,
    closure_report: Option<&Path>,
    start_gate: Option<&Path>,
    new_session: bool,
    session_binds: &[session_bind::SessionBind],
    unstarted_code: i32,
    init: Option<&'static boxinit::Image>,
) -> ! {
    let exit = ChildExit {
        report: closure_report,
        code: unstarted_code,
    };
    // Binds the session's home and workbench attachments first. Each source and mount point is opened
    // once beneath its tree, refusing a path out of it, and the bind goes through those handles, so
    // a link the box swaps in after a check cannot redirect it. The box's user namespace still
    // holds CAP_SYS_ADMIN over this mount namespace. An attachment that cannot be bound ends the box.
    if let Err((what, e)) = session_bind::bind_all(session_binds) {
        exit_child(&what, &e, &exit);
    }
    // A new session and process group with no controlling terminal, so none of the box's processes
    // can open the daemon's terminal as `/dev/tty`.
    // SAFETY: `setsid(2)` takes no arguments and is async-signal-safe. It
    // fails only for a process group leader, which this forked child is not.
    if new_session && unsafe { libc::setsid() } == -1 {
        exit_child(
            "starting the box's own session",
            &std::io::Error::last_os_error(),
            &exit,
        );
    }
    // Caps the box's PTY count before the credentials drop. PTYs are a machine-wide pool and the
    // box's devpts was mounted without a per-instance `max=`, so one box could starve every other.
    // The remount needs CAP_SYS_ADMIN over this mount namespace, which the box's user namespace
    // still holds. Best effort: a refused remount leaves the box on the shared pool. A leaf-bearing
    // box records the refusal on its cover line, because the report holds one line and a later line
    // replaces an earlier one. A leaf-less box has no report, and nothing logs in the child,
    // because a subscriber lock held at fork never releases.
    //
    // A devpts remount resets every option it is not given, and a remount without
    // MS_NOSUID/MS_NOEXEC clears those flags, so the data and the flags restate what the box's
    // devpts was mounted with.
    // SAFETY: `mount(2)` with valid C strings; `data` carries the devpts
    // options and is read for the duration of the call.
    let devpts_refused = if unsafe {
        libc::mount(
            c"devpts".as_ptr(),
            c"/dev/pts".as_ptr(),
            c"devpts".as_ptr(),
            libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NOEXEC,
            config::BOX_DEVPTS_REMOUNT_DATA.as_ptr().cast(),
        )
    } == -1
    {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        format!("; devpts max={} errno {errno}", config::BOX_PTY_MAX)
    } else {
        String::new()
    };
    // Joins the leaf first and then unshares the cgroup namespace, so the namespace root is the
    // leaf the process just entered. The join is the last act that runs in the daemon's namespaces,
    // where the bound tree resolves. A box that cannot take the leaf its verdict is decided on must
    // not run.
    if let Some(procs) = classifier_join {
        if let Err(e) = classifier::place_pid(procs, std::process::id()) {
            exit_child_hinted(
                "joining the box's classifier leaf",
                &e,
                classifier::join_refusal_hint(&e),
                &exit,
            );
        }
        // SAFETY: `unshare(2)` with the cgroup-namespace flag only;
        // async-signal-safe.
        if unsafe { libc::unshare(libc::CLONE_NEWCGROUP) } == -1 {
            exit_child(
                "unsharing the cgroup namespace onto the box's leaf",
                &std::io::Error::last_os_error(),
                &exit,
            );
        }
        let target = std::ffi::CString::new(classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT)
            .expect("the cgroup mountpoint has no NUL in it");
        // The cover is a read-only cgroup2 mount of the namespace root at the one place a
        // cgroup-aware runtime looks. The box's user namespace holds CAP_SYS_ADMIN over this mount
        // namespace, so the mount is its own to make. Inside it the box reads its own `memory.max`
        // and reaches no other cgroup, and with `nsdelegate` on the host side the root's
        // `cgroup.procs` is unwritable, so leaving the leaf is impossible.
        //
        // Where the kernel refuses that mount, an empty read-only tmpfs covers the bind instead. No
        // cgroup path is left to write a migration to, but the box reads no limit either, so the
        // fallback is recorded in the report and the box's environment. The fallback failing too is
        // fatal, because the box would keep the writable tree bind.
        let mut refused: Option<String> = None;
        // Whether the first cgroup2 mount was refused with EBUSY: the one
        // refusal the retry over the fallback below is for.
        let mut refused_busy = false;
        if force_cover_fallback {
            // The test knob: the fallback branch, deterministically.
            refused = Some("forced".to_string());
        } else {
            // SAFETY: `mount(2)` with valid C strings and no data; the
            // cgroup2 view of a namespace root takes no options.
            // Async-signal-safe.
            if unsafe {
                libc::mount(
                    c"cgroup2".as_ptr(),
                    target.as_ptr(),
                    c"cgroup2".as_ptr(),
                    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    std::ptr::null(),
                )
            } == -1
            {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                refused_busy = errno == libc::EBUSY;
                refused = Some(format!("errno {errno}"));
            } else {
                write_closure_report(closure_report, &format!("cover cgroup2{devpts_refused}"));
                set_box_cover_marker("cgroup2");
            }
        }
        if let Some(why) = refused {
            write_closure_report(
                closure_report,
                &format!("cover tmpfs-fallback {why}{devpts_refused}"),
            );
            set_box_cover_marker("tmpfs-fallback");
            // SAFETY: `mount(2)` as above, with tmpfs, which takes no
            // options but the flags (an empty one is all the cover needs).
            if unsafe {
                libc::mount(
                    c"minimald-classifier-cover".as_ptr(),
                    target.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    std::ptr::null(),
                )
            } == -1
            {
                exit_child(
                    "covering the bound classifier tree with the recorded \
                     fallback tmpfs",
                    &std::io::Error::last_os_error(),
                    &exit,
                );
            }
            // After an EBUSY refusal, one more attempt at the cgroup2 cover over the fallback. The
            // EBUSY comes from the launch's own read-write bind of the classifier tree: cgroup2 has
            // one superblock per hierarchy, and `do_add_mount` refuses a fresh mount of the same
            // superblock at a mountpoint a bind already covers. The tmpfs makes the mountpoint a
            // different superblock, so the cgroup2 mount grafts cleanly and the box reads its
            // `memory.max`. A refusal here leaves the recorded fallback standing. Other errnos and
            // the forced knob never reach this, so their fallback is the one the report names.
            //
            // SAFETY: `mount(2)` exactly as the refused attempt above —
            // same source, target, and flags — only with the fallback
            // mounted over the bind first. Async-signal-safe.
            if refused_busy
                && unsafe {
                    libc::mount(
                        c"cgroup2".as_ptr(),
                        target.as_ptr(),
                        c"cgroup2".as_ptr(),
                        libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                        std::ptr::null(),
                    )
                } == 0
            {
                write_closure_report(closure_report, &format!("cover cgroup2{devpts_refused}"));
                set_box_cover_marker("cgroup2");
            }
        }
    }
    // Brings loopback up before the credentials drop, because the ioctl needs CAP_NET_ADMIN, which
    // `assume_box_credentials` removes from the bounding set. Only in a fresh namespace of the
    // box's own. Best effort: a failure is appended to the closure report, which the daemon logs at
    // warn.
    if fresh_netns && let Err(e) = bring_lo_up() {
        append_closure_report(
            closure_report,
            &format!("lo-down errno {}", e.raw_os_error().unwrap_or(0)),
        );
    }
    // Opened before the credentials drop, while the box still holds its user namespace's root,
    // because the box uid cannot open the FIFO in the daemon-owned `/run`. Waited on only after the
    // seal is in.
    let start_gate = start_gate.and_then(open_start_gate);
    // The init's report is opened while the box still holds its user namespace's root,
    // close-on-exec so the program never holds it. The program can still replace the file in
    // `/run`, so the daemon reads it as untrusted input. A box that cannot open it still runs.
    let init_end = if init.is_some() {
        open_init_end_report()
    } else {
        None
    };
    // SAFETY: `assume_box_credentials` is async-signal-safe; this is the
    // pre-exec moment it is for, with the namespace built and CAP_SETPCAP in
    // it still held.
    if let Err(e) = unsafe { assume_box_credentials() } {
        exit_child("taking the box credentials", &e, &exit);
    }
    {
        // SAFETY: `install_socket_family_filter` is async-signal-safe, and
        // `socket_family_filter` is `&'static`, so it stays valid for the call.
        if let Err(e) = unsafe { install_socket_family_filter(socket_family_filter) } {
            exit_child("installing the socket-family filter", &e, &exit);
        }
    }
    // Nothing past the standard streams goes with the exec. hakoniwa closes the descriptors it does
    // not keep before it builds the container, so this marks only what the container's own steps
    // opened since.
    // SAFETY: `mark_fds_cloexec_from` is async-signal-safe, and the
    // descriptors it marks are this child's own copies.
    if let Err(e) = unsafe { mark_fds_cloexec_from(FIRST_UNHANDED_FD) } {
        exit_child_hinted(
            "marking inherited descriptors close-on-exec",
            &e,
            cloexec_walk_refusal_hint(&e),
            &exit,
        );
    }
    // Under the init, the process made here goes on to the exec below, and this one becomes the
    // init by an exec of its own: it stays the namespace's first process until the program ends.
    if let Some(init) = init {
        use std::os::fd::AsRawFd as _;
        let report = init_end.as_ref().map(|report| report.as_raw_fd());
        // SAFETY: this child is single-threaded, and the call is async-signal-safe.
        if let Err(failed) = unsafe { init.fork_under_init(report) } {
            let e = std::io::Error::from_raw_os_error(failed.errno());
            exit_child("making the box's init", &e, &exit);
        }
    }
    // Held until the daemon releases the gate. The box is complete (placed, credentialed, sealed,
    // under its init when it has one), so processes injected into its namespaces find the box the
    // program will run in.
    if let Some(gate) = start_gate {
        wait_at_start_gate(gate);
    }
    exec_or_exit(program, args, &exit)
}

/// Execs `program` with `args`, or reports the failed exec and exits with
/// [`exec_failure_code`]. Once the exec succeeds, the program's own exit
/// code is the process's.
#[cfg(target_os = "linux")]
fn exec_or_exit(program: &str, args: &[String], exit: &ChildExit<'_>) -> ! {
    let e = execv_in_child(program, args);
    let exit = ChildExit {
        report: exit.report,
        code: exec_failure_code(&e, exit.code),
    };
    exit_child(&format!("exec {program}"), &e, &exit)
}

/// The status a failed exec of the box's program exits with: 127 when the
/// program is not found ([`PROGRAM_NOT_FOUND_CODE`]), 126 when it is found
/// but cannot be executed ([`PROGRAM_NOT_EXECUTABLE_CODE`]), and
/// `otherwise` for any other errno.
#[cfg(target_os = "linux")]
pub fn exec_failure_code(err: &std::io::Error, otherwise: i32) -> i32 {
    match err.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR) => PROGRAM_NOT_FOUND_CODE,
        Some(libc::EACCES | libc::ENOEXEC) => PROGRAM_NOT_EXECUTABLE_CODE,
        _ => otherwise,
    }
}

/// The status of a box's first process whose program was not found.
pub const PROGRAM_NOT_FOUND_CODE: i32 = 127;

/// The status of a box's first process whose program was found but cannot
/// be executed.
pub const PROGRAM_NOT_EXECUTABLE_CODE: i32 = 126;

/// The first descriptor a box process is not handed on purpose: 0, 1 and 2
/// are its standard streams, and every launch and injection hands it nothing
/// else.
#[cfg(target_os = "linux")]
pub const FIRST_UNHANDED_FD: libc::c_int = 3;

/// Marks every descriptor from `first` up close-on-exec, so the exec that follows hands the program
/// none of them. The daemon creates its descriptors close-on-exec, but a library can create one
/// without the flag, and a box must not depend on that.
///
/// Marked, not closed, because what runs before the exec still needs its descriptors, such as the
/// closure's report file and the pipe the spawn reports a failed exec on. `close_range(2)` with
/// `CLOSE_RANGE_CLOEXEC` does it in one call on Linux 5.11 and later. When it fails for any reason
/// (an older kernel answers `ENOSYS` or `EINVAL`, and a seccomp filter can answer `EPERM`), the
/// fallback marks each descriptor `/proc/self/fd` lists. Where that cannot be read either, it tries
/// every descriptor number below 2^20, the kernel's default `fs.nr_open`.
///
/// # Errors
///
/// A descriptor that is open could not be marked, or the number walk would
/// have to go past 2^20 (`EOVERFLOW`; see [`mark_fds_cloexec_by_number`]).
///
/// # Safety
///
/// Only async-signal-safe syscalls (`close_range`, `open`, `getdents64`,
/// `close`, `getrlimit`, `fcntl`) are made and nothing is allocated, so
/// this is safe to call from a
/// pre-exec closure. It is `unsafe` because it changes descriptors the
/// calling process may share with code that expects them to survive an exec.
#[cfg(target_os = "linux")]
pub unsafe fn mark_fds_cloexec_from(first: libc::c_int) -> std::io::Result<()> {
    /// `CLOSE_RANGE_CLOEXEC`, `include/uapi/linux/close_range.h`.
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
    let Ok(from) = libc::c_uint::try_from(first) else {
        return Err(std::io::Error::from_raw_os_error(libc::EBADF));
    };
    // SAFETY: `close_range(2)` reads only its three integer arguments.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            from,
            libc::c_uint::MAX,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    // SAFETY: as this function's own contract.
    match unsafe { mark_fds_cloexec_listed(first) } {
        Some(marked) => marked,
        // SAFETY: as this function's own contract.
        None => unsafe { mark_fds_cloexec_by_number(first) },
    }
}

/// Marks `fd` close-on-exec if it is open and not marked yet. A closed
/// descriptor (`EBADF`) is not an error; any other failure to read or set
/// the flag is, since the descriptor may be open and would then go with the
/// exec.
///
/// # Safety
///
/// As [`mark_fds_cloexec_from`].
#[cfg(target_os = "linux")]
unsafe fn mark_fd_cloexec(fd: libc::c_int) -> std::io::Result<()> {
    // SAFETY: `fcntl(2)` on a descriptor number; a closed one is `EBADF`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        let error = std::io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::EBADF) => Ok(()),
            _ => Err(error),
        };
    }
    if flags & libc::FD_CLOEXEC != 0 {
        return Ok(());
    }
    // SAFETY: as above, on a descriptor the call just found open.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// [`mark_fds_cloexec_from`] where `close_range(2)` fails: marks each descriptor from `first` up
/// that `/proc/self/fd` lists, one `fcntl` pair per open descriptor. `None` when the directory
/// cannot be opened or read (no `/proc`, a `/proc` of another pid namespace, or a seccomp filter
/// that refuses `getdents64`), for the caller to fall back on. Marking is idempotent, so the
/// fallback may revisit what a partial listing marked. A descriptor the listing found but could not
/// mark is an error, not a fallback.
///
/// # Safety
///
/// As [`mark_fds_cloexec_from`].
#[cfg(target_os = "linux")]
unsafe fn mark_fds_cloexec_listed(first: libc::c_int) -> Option<std::io::Result<()>> {
    // SAFETY: `open(2)` on a constant path.
    let dir = unsafe {
        libc::open(
            c"/proc/self/fd".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir < 0 {
        return None;
    }
    // SAFETY: `dir` is the descriptor just opened, read and closed here only.
    let marked = unsafe { mark_listed_in(dir, first) };
    // SAFETY: as above.
    unsafe { libc::close(dir) };
    match marked {
        Ok(()) => Some(Ok(())),
        Err(ListFailure::Read) => None,
        Err(ListFailure::Mark(error)) => Some(Err(error)),
    }
}

/// Why [`mark_listed_in`] stopped: the directory could not be read, which
/// the caller falls back from, or a listed descriptor could not be marked,
/// which it reports.
#[cfg(target_os = "linux")]
enum ListFailure {
    Read,
    Mark(std::io::Error),
}

/// The listing loop of [`mark_fds_cloexec_listed`]: `getdents64(2)` into a
/// buffer on the stack, each name parsed as a descriptor number.
///
/// # Safety
///
/// As [`mark_fds_cloexec_from`]; `dir` is an open directory descriptor.
#[cfg(target_os = "linux")]
unsafe fn mark_listed_in(dir: libc::c_int, first: libc::c_int) -> Result<(), ListFailure> {
    /// Where a `linux_dirent64`'s record length and name sit:
    /// `d_ino` (8 bytes), `d_off` (8), `d_reclen` (2), `d_type` (1), `d_name`.
    const RECLEN_AT: usize = 16;
    const NAME_AT: usize = 19;
    // Eight-byte aligned, as the kernel lays the records out.
    let mut buf = [0u64; 512];
    loop {
        // SAFETY: `getdents64(2)` writes at most the buffer's length into the
        // buffer, which outlives the call.
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir,
                buf.as_mut_ptr(),
                std::mem::size_of_val(&buf),
            )
        };
        let Ok(n) = usize::try_from(n) else {
            return Err(ListFailure::Read);
        };
        if n == 0 {
            return Ok(());
        }
        // SAFETY: the kernel filled the first `n` bytes, all within `buf`.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
        let mut at = 0;
        while let Some(record) = bytes.get(at..) {
            let (Some(&lo), Some(&hi)) = (record.get(RECLEN_AT), record.get(RECLEN_AT + 1)) else {
                break;
            };
            let reclen = usize::from(u16::from_ne_bytes([lo, hi]));
            if reclen == 0 {
                break;
            }
            if let Some(fd) = record
                .get(NAME_AT..reclen)
                .and_then(descriptor_number)
                .filter(|&fd| fd >= first && fd != dir)
            {
                // SAFETY: as this function's own contract.
                unsafe { mark_fd_cloexec(fd) }.map_err(ListFailure::Mark)?;
            }
            at += reclen;
        }
    }
}

/// The descriptor a `/proc/self/fd` entry names: its NUL-terminated name as
/// a decimal number, or `None` for `.`, `..` and anything else.
#[cfg(target_os = "linux")]
fn descriptor_number(name: &[u8]) -> Option<libc::c_int> {
    let digits = name.split(|&b| b == 0).next()?;
    if digits.is_empty() {
        return None;
    }
    let mut fd: libc::c_int = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        fd = fd
            .checked_mul(10)?
            .checked_add(libc::c_int::from(b - b'0'))?;
    }
    Some(fd)
}

/// [`mark_fds_cloexec_from`] where neither `close_range(2)` nor `/proc/self/fd` serves: one `fcntl`
/// pair per descriptor number below the kernel's default `fs.nr_open` (2^20), about a tenth of a
/// second. The walk does not stop at the current hard limit, because a descriptor can be open above
/// a limit lowered after it was opened. A descriptor above 2^20 opened before the limit was lowered
/// from above 2^20 is not marked.
///
/// A hard limit above 2^20 is refused with `EOVERFLOW` rather than walked: `LimitNOFILE=infinity`
/// gives `fs.nr_open`, which systemd raises to about 2^30, and that many `fcntl` calls would hold
/// the spawn for minutes before the exec. [`cloexec_walk_refusal_hint`] says what to do about it.
///
/// # Safety
///
/// As [`mark_fds_cloexec_from`].
#[cfg(target_os = "linux")]
unsafe fn mark_fds_cloexec_by_number(first: libc::c_int) -> std::io::Result<()> {
    /// The kernel's default `fs.nr_open`: the most a hard limit can be
    /// raised to unless that sysctl was raised too.
    const NR_OPEN_DEFAULT: libc::rlim_t = 1 << 20;
    // SAFETY: as this function's own contract.
    unsafe { mark_fds_cloexec_by_number_below(first, NR_OPEN_DEFAULT) }
}

/// [`mark_fds_cloexec_by_number`] with the bound as an argument, so a test
/// can reach the refusal without a hard limit above 2^20.
///
/// # Safety
///
/// As [`mark_fds_cloexec_from`].
#[cfg(target_os = "linux")]
unsafe fn mark_fds_cloexec_by_number_below(
    first: libc::c_int,
    most: libc::rlim_t,
) -> std::io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit(2)` writes one `rlimit` that outlives the call; on
    // failure the zeroed limit leaves the default bound.
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
    if limit.rlim_max > most {
        return Err(std::io::Error::from_raw_os_error(libc::EOVERFLOW));
    }
    let end = libc::c_int::try_from(most).unwrap_or(libc::c_int::MAX);
    for fd in first..end {
        // SAFETY: as this function's own contract.
        unsafe { mark_fd_cloexec(fd) }?;
    }
    Ok(())
}

/// What a failed [`mark_fds_cloexec_from`] most likely means, for the line the box's launch fails
/// with: `None` for any error but the number walk's refusal. Nothing else the mark calls returns
/// `EOVERFLOW`.
#[cfg(target_os = "linux")]
fn cloexec_walk_refusal_hint(err: &std::io::Error) -> Option<&'static str> {
    if err.raw_os_error() != Some(libc::EOVERFLOW) {
        return None;
    }
    Some(
        "the daemon's hard open-file limit is above 1048576. On this host, a box starts only \
         when that limit is at most 1048576. Stop the daemon with `min host stop <host>`, \
         which stops each running box first. `min host list` names the host. Then lower both \
         limits in the shell you run min from: ulimit -Sn 1048576 && ulimit -Hn 1048576. The \
         next min command starts the daemon with them. A daemon that a service unit starts \
         takes LimitNOFILE=1048576 in that unit instead.",
    )
}

/// Takes the credentials every box process execs with: sets `no_new_privs`, drops each capability
/// no box may hold ([`config::BOX_FORBIDDEN_CAPABILITIES`]) from the bounding set, clears the
/// remaining capability sets, and switches to the box uid and gid ([`config::BOX_UID`],
/// [`config::BOX_GID`]).
///
/// The bounding set is the one capability set an exec does not clear, so a capability dropped from
/// it can never be granted back, not by a file capability or a setuid bit, which `no_new_privs`
/// makes the kernel ignore at exec.
///
/// The caller must still hold `CAP_SETPCAP` in the user namespace it is about to exec in, and
/// `CAP_SETUID`/`CAP_SETGID` unless the box ids are already its own. The launch path's pre-exec
/// closure holds them in the box's new user namespace, and `nsenter` holds them after joining a
/// box's user namespace.
///
/// # Safety
///
/// Only async-signal-safe syscalls (`prctl`, `capset`, `setgid`, `setuid`) are
/// used, so this is safe to call from a pre-exec closure; it is `unsafe`
/// because it takes over the calling process's credentials.
#[cfg(target_os = "linux")]
pub unsafe fn assume_box_credentials() -> std::io::Result<()> {
    // no_new_privs, first: nothing that follows, and no file the box execs
    // later, can grant a privilege the process does not already hold.
    set_no_new_privs()?;

    // The bounding set, dropped while CAP_SETPCAP is still held: it survives
    // exec, so it is the only set that has to be dropped rather than cleared.
    drop_forbidden_from_bounding_set()?;

    // Every other set, cleared by hand: exec recomputes them empty for a
    // process that is not root in its user namespace and carries no file
    // capabilities, but doing it here makes that hold by construction instead
    // of resting on the uid and the no_new_privs bit staying as they are.
    clear_capability_sets()?;

    // The box uid and gid, last: both resolve through the namespace's map onto
    // the daemon's own ids, so this asserts the identity the box's rootfs and
    // its plan describe, and fails the launch rather than exec a box that is
    // someone else.
    // SAFETY: setgid with a valid id; async-signal-safe.
    if unsafe { libc::setgid(config::BOX_GID) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: setuid with a valid id; async-signal-safe.
    if unsafe { libc::setuid(config::BOX_UID) } == -1 {
        return Err(std::io::Error::last_os_error());
    }

    Ok(())
}

/// Sets `no_new_privs` on this process. Async-signal-safe.
#[cfg(target_os = "linux")]
fn set_no_new_privs() -> std::io::Result<()> {
    // SAFETY: prctl with valid arguments; async-signal-safe.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Drops each capability no box may hold
/// ([`config::BOX_FORBIDDEN_CAPABILITIES`]) from this process's bounding
/// set. Needs `CAP_SETPCAP`. Async-signal-safe.
#[cfg(target_os = "linux")]
fn drop_forbidden_from_bounding_set() -> std::io::Result<()> {
    for cap in config::BOX_FORBIDDEN_CAPABILITIES {
        // SAFETY: prctl with valid arguments; async-signal-safe.
        if unsafe {
            libc::prctl(
                libc::PR_CAPBSET_DROP,
                libc::c_ulong::from(cap.number),
                0,
                0,
                0,
            )
        } == -1
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// [`assume_box_credentials`] for a process that joined the user namespace
/// of a box with a range of ids. It holds every capability in the namespace
/// and an id the box's map does not hold, so it is not yet the box user and
/// [`assume_box_credentials`], which clears the capability sets before it
/// asserts the ids, would leave it unable to become that user.
///
/// It becomes the namespace's root, as that box's first process is born,
/// and takes the steps of the launch's own plan from there, in the plan's
/// order ([`boxplan::creds::drop_plan`] for a namespace's root): the
/// supplementary groups, the gid and the uid change while the capabilities
/// that allow it are held, and a new session keyring is joined as the box
/// user. The plan's steps that are not about credentials are the caller's.
///
/// An id switch clears the parent-death signal. The one the caller armed is
/// armed again where the plan arms it.
///
/// # Safety
///
/// Only async-signal-safe syscalls are used, so this is safe to call from a
/// pre-exec closure; it is `unsafe` because it takes over the calling
/// process's credentials.
#[cfg(target_os = "linux")]
pub unsafe fn assume_box_credentials_from_outside_the_map() -> std::io::Result<()> {
    use boxplan::creds::{DropStep, StartsAs, drop_plan};
    const KEYCTL_JOIN_SESSION_KEYRING: libc::c_int = 1;
    let failed = |returned: libc::c_long| -> std::io::Result<()> {
        if returned == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };

    let mut armed: libc::c_int = 0;
    // SAFETY: prctl writes the signal's number into `armed`, on this stack.
    failed(libc::c_long::from(unsafe {
        libc::prctl(libc::PR_GET_PDEATHSIG, &raw mut armed)
    }))?;

    // SAFETY: both take three ids and no pointer; async-signal-safe.
    failed(libc::c_long::from(unsafe { libc::setresgid(0, 0, 0) }))?;
    // SAFETY: as above.
    failed(libc::c_long::from(unsafe { libc::setresuid(0, 0, 0) }))?;

    for step in drop_plan(StartsAs::NamespaceRoot) {
        match step {
            DropStep::NoNewPrivs => set_no_new_privs()?,
            DropStep::DropBoundingSet => drop_forbidden_from_bounding_set()?,
            DropStep::ClearGroups => {
                // SAFETY: setgroups with no groups reads no memory.
                failed(libc::c_long::from(unsafe {
                    libc::setgroups(0, std::ptr::null())
                }))?;
            }
            DropStep::SetGid => {
                let gid = config::BOX_GID;
                // SAFETY: setresgid with three ids.
                failed(libc::c_long::from(unsafe {
                    libc::setresgid(gid, gid, gid)
                }))?;
            }
            DropStep::SetUid => {
                let uid = config::BOX_UID;
                // SAFETY: setresuid with three ids.
                failed(libc::c_long::from(unsafe {
                    libc::setresuid(uid, uid, uid)
                }))?;
            }
            DropStep::NewKeyring => {
                // SAFETY: keyctl with a null name makes an anonymous keyring
                // and touches no memory of ours.
                let joined = unsafe {
                    libc::syscall(
                        libc::SYS_keyctl,
                        KEYCTL_JOIN_SESSION_KEYRING,
                        std::ptr::null::<libc::c_char>(),
                    )
                };
                // A kernel built without keyrings has none to leave.
                if joined == -1
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            DropStep::KeepCapabilities => {
                // SAFETY: prctl with valid arguments; async-signal-safe.
                failed(libc::c_long::from(unsafe {
                    libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0)
                }))?;
            }
            DropStep::ClearDumpable => {
                // SAFETY: prctl with valid arguments; async-signal-safe.
                failed(libc::c_long::from(unsafe {
                    libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0)
                }))?;
            }
            DropStep::ClearCapabilitySets => clear_capability_sets()?,
            DropStep::ArmParentDeathSignal => {
                // SAFETY: prctl with a signal number it gave; async-signal-safe.
                failed(libc::c_long::from(unsafe {
                    libc::prctl(libc::PR_SET_PDEATHSIG, armed, 0, 0, 0)
                }))?;
            }
            // The caller's own: the session or group, the working directory,
            // the descriptors, the filter and the exec.
            DropStep::SetLimits
            | DropStep::SetUmask
            | DropStep::ResetSignals
            | DropStep::NewSession
            | DropStep::EnterWorkingDirectory
            | DropStep::MarkDescriptors
            | DropStep::InstallSeccomp
            | DropStep::Exec
            | DropStep::ExecUnderInit => {}
        }
    }
    Ok(())
}

/// Clears this process's inheritable, permitted and effective capability sets
/// with one `capset(2)`, and its ambient set with `PR_CAP_AMBIENT_CLEAR_ALL`.
/// Dropping capabilities needs no privilege, so this works for a process that
/// holds none.
///
/// The kernel's `capset` payload is plain `u32` words: an 8-byte header
/// (`version`, `pid`) followed by two 12-byte structs of (`effective`,
/// `permitted`, `inheritable`), the second covering capabilities 32..63. They
/// are spelled here as arrays rather than `repr(C)` structs so the layout is
/// fixed by construction.
#[cfg(target_os = "linux")]
fn clear_capability_sets() -> std::io::Result<()> {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let header = [LINUX_CAPABILITY_VERSION_3, 0];
    let data = [0; 6];
    // SAFETY: capset reads the header and the zeroed data words, both of which
    // outlive the call; it is async-signal-safe.
    if unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: prctl with valid arguments; async-signal-safe, and clearing the
    // ambient set needs no privilege either.
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    } == -1
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Exec into `program` with `args` from the forked child of a hakoniwa
/// `command_from_closure` closure; returns only when the exec failed.  The
/// environment is not passed explicitly: `execv` hands the program the
/// `environ` hakoniwa rebuilt from the command's final `envs` just before
/// running the closure.
#[cfg(target_os = "linux")]
fn execv_in_child(program: &str, args: &[String]) -> std::io::Error {
    let argv_c: Result<Vec<std::ffi::CString>, _> = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(std::ffi::CString::new)
        .collect();
    let argv_c = match argv_c {
        Ok(argv) => argv,
        Err(_) => return std::io::Error::from_raw_os_error(libc::EINVAL),
    };
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    // SAFETY: execv only touches the C strings we just built, which `argv_c`
    // keeps alive for the call.
    unsafe { libc::execv(argv_c[0].as_ptr(), argv_ptrs.as_ptr()) };
    std::io::Error::last_os_error()
}

/// Opens the box's init report in its `/run` for writing, created and
/// emptied, close-on-exec. `None` when it cannot be opened. A program of
/// the box can write `/run`: the open does not wait on a FIFO, and anything
/// but a regular file is no report.
#[cfg(target_os = "linux")]
fn open_init_end_report() -> Option<std::os::fd::OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let report = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(Path::new("/run").join(INIT_END_NAME))
        .ok()?;
    report
        .metadata()
        .ok()?
        .file_type()
        .is_file()
        .then(|| std::os::fd::OwnedFd::from(report))
}

/// Opens the box's end of its start gate, read-only. Non-blocking for the
/// open, so a gate the daemon already released (no writer left) cannot park
/// the child in `open(2)`; blocking again for the read, so
/// [`wait_at_start_gate`] waits for the release. A gate that cannot be
/// opened is not waited on: the gate may delay the program, never stop it
/// from running.
#[cfg(target_os = "linux")]
fn open_start_gate(path: &Path) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `open(2)` with a NUL-terminated path; it reads no other memory.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor this child owns.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    // SAFETY: `fcntl(2)` on a descriptor this child owns.
    let cleared = unsafe {
        let flags = libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&fd), libc::F_GETFL);
        flags >= 0
            && libc::fcntl(
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                libc::F_SETFL,
                flags & !libc::O_NONBLOCK,
            ) == 0
    };
    cleared.then_some(fd)
}

/// Waits until the daemon releases the start gate: a read on the FIFO
/// returns end-of-file once its last writer, the daemon's [`StartGate`],
/// closes. Any other outcome — a byte, an error — ends the wait too.
#[cfg(target_os = "linux")]
fn wait_at_start_gate(gate: std::os::fd::OwnedFd) {
    let mut byte = 0u8;
    loop {
        // SAFETY: `read(2)` into a one-byte buffer that outlives the call.
        let n = unsafe {
            libc::read(
                std::os::fd::AsRawFd::as_raw_fd(&gate),
                (&raw mut byte).cast(),
                1,
            )
        };
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
}

/// Reports a failure of the forked child on its stderr and exits with `exit.code`, so a spawn that
/// never reached the program is distinguishable from the program's own exit codes. The failure goes
/// into the closure's report file first, with its errno, because the box's stderr is the session's
/// own stdio and reaches no daemon log. It uses `write(2)` and `_exit(2)` because it runs after the
/// fork.
#[cfg(target_os = "linux")]
fn exit_child(what: &str, err: &std::io::Error, exit: &ChildExit<'_>) -> ! {
    exit_child_hinted(what, err, None, exit)
}

/// Where a failed pre-exec closure reports, and the status a failed setup
/// step exits with: [`UNSTARTED_PROGRAM_CODE`] unless the container sets
/// another ([`Container::set_unstarted_program_code`]). A failed exec exits
/// with [`exec_failure_code`].
#[cfg(target_os = "linux")]
struct ChildExit<'a> {
    report: Option<&'a Path>,
    code: i32,
}

/// The status a box's first process exits with when a step before the
/// exec of its program failed: 127, the shell's "cannot run" status.
pub const UNSTARTED_PROGRAM_CODE: i32 = 127;

/// [`exit_child`], with what the failure most likely means appended to the
/// stderr line only: the report file's line keeps the one shape the daemon
/// parses (`failed <what> errno <n>`).
#[cfg(target_os = "linux")]
fn exit_child_hinted(
    what: &str,
    err: &std::io::Error,
    hint: Option<&str>,
    exit: &ChildExit<'_>,
) -> ! {
    write_closure_report(
        exit.report,
        &format!(
            "failed {what} errno {}",
            session_bind::errno_of(err).unwrap_or(0)
        ),
    );
    let msg = match hint {
        Some(hint) => format!("minimal: sandbox: {what} failed: {err}: {hint}\n"),
        None => format!("minimal: sandbox: {what} failed: {err}\n"),
    };
    // SAFETY: `write` and `_exit` are async-signal-safe; `msg` outlives the
    // write, and `_exit` does not return.
    unsafe {
        libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
        libc::_exit(exit.code)
    }
}

/// Options for [`Sandbox::bind_mount`].
#[derive(Debug, Default, Clone, Copy)]
#[cfg(target_os = "linux")]
struct BindOpts {
    read_only: bool,
    recursive: bool,
}

/// Called with the stdin pipe of a run's first invocation, once that process
/// runs and before its output is read. An error kills the process and fails
/// the run.
pub type StdinSlot = Box<dyn FnOnce(fs::File) -> std::io::Result<()> + Send>;

/// Called with the pid of each invocation's container once it is spawned,
/// before the run waits on it. The value it returns is held while the
/// container runs, and dropped as soon as the container is reaped, before
/// its network is torn down: a reaped pid can name another process. An error kills
/// and reaps the container and fails the run, so no later invocation starts.
pub type SpawnHook = Box<dyn FnMut(u32) -> std::io::Result<Box<dyn std::any::Any + Send>> + Send>;

/// How [`Sandbox::run_with_cancel`] runs its invocations.
#[derive(Default)]
pub struct RunOptions {
    /// Kills the running invocation and ends the run when it fires.
    pub cancel: tokio_util::sync::CancellationToken,
    /// The directory, inside the sandbox, that every invocation starts in.
    /// `None` keeps the sandbox's own working directory.
    pub current_dir: Option<String>,
    /// Gives the first invocation a stdin pipe, and receives it.
    pub stdin: Option<StdinSlot>,
    /// Told the pid of each invocation's container ([`SpawnHook`]).
    pub on_spawn: Option<SpawnHook>,
}

impl From<tokio_util::sync::CancellationToken> for RunOptions {
    fn from(cancel: tokio_util::sync::CancellationToken) -> Self {
        Self {
            cancel,
            ..Self::default()
        }
    }
}

impl std::fmt::Debug for RunOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunOptions")
            .field("cancel", &self.cancel)
            .field("current_dir", &self.current_dir)
            .field("stdin", &self.stdin.is_some())
            .field("on_spawn", &self.on_spawn.is_some())
            .finish()
    }
}

/// Sets the [`RunOptions`] on the command of one invocation. The command
/// starts in `current_dir` when it is set. The command gets a stdin pipe when
/// `stdin` still holds a slot, and the slot moves out to the caller. So only
/// the first invocation of a run gets the slot, and the later ones get none.
#[cfg(target_os = "linux")]
fn apply_run_options(
    cmd: &mut hakoniwa::Command,
    current_dir: Option<&str>,
    stdin: &mut Option<StdinSlot>,
) -> Option<StdinSlot> {
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }
    let slot = stdin.take();
    if slot.is_some() {
        cmd.stdin(hakoniwa::Stdio::piped());
    }
    slot
}

#[cfg(target_os = "linux")]
impl<C: Channel> Sandbox<C> {
    fn bind_mount(
        path: &Path,
        container_path: &str,
        opts: BindOpts,
        container: &mut hakoniwa::Container,
    ) -> Result<(), Error> {
        let mut flags = hakoniwa::MountOptions::BIND
            | hakoniwa::MountOptions::NOSUID
            | locked_mount_flags(path);
        if opts.recursive {
            flags |= hakoniwa::MountOptions::REC;
        }
        if opts.read_only {
            flags |= hakoniwa::MountOptions::RDONLY;
        }
        container.mount(
            path.to_str().ok_or_else(|| {
                Error::Execution(ExecutionError::MountError {
                    msg: "Unable to convert path to unicode string",
                    path: path.to_path_buf(),
                })
            })?,
            container_path,
            "",
            flags,
        );
        Ok(())
    }

    /// The network plan this sandbox's own configuration implies: its
    /// [`plan`](config::Config::plan), carrying the host resolver when
    /// [`setup_dns_config`](config::Config::setup_dns_config) asks for one.
    #[must_use]
    pub fn built_in_plan(&self) -> network::NetPlan {
        plan_from_config(&self.config)
    }

    /// Step 1 of a launch: ask the provider what this sandbox needs. A sandbox
    /// with no provider is planned by its own configuration, through the same
    /// sequence. From here the plan's release is owed; see [`PlannedLaunch`].
    ///
    /// Not an `async fn`: that would hold `&Sandbox<C>` across the await and
    /// impose `C: Sync` on every caller's future, which the build path does
    /// not satisfy.
    ///
    /// # Errors
    ///
    /// Propagates the provider's planning failure.
    pub fn plan_launch(
        &self,
    ) -> impl Future<Output = Result<PlannedLaunch, Error>> + Send + 'static {
        let network = self
            .config
            .network
            .clone()
            .unwrap_or_else(|| std::sync::Arc::new(self.built_in_plan()));
        PlannedLaunch::begin(network)
    }

    /// Builds the hakoniwa [`Container`] for this sandbox, configured for
    /// `plan`.
    ///
    /// Spawning this container (`Command::spawn`) does a bare in-process `fork()`
    /// on the calling thread and arms `PR_SET_PDEATHSIG(SIGKILL)`, tying the
    /// child's lifetime to that thread. See [`run_with_cancel`](Self::run_with_cancel)
    /// for the thread-affinity constraints this imposes on callers.
    #[cfg(target_os = "linux")]
    pub fn new_container(&self, plan: &network::NetPlan) -> Result<Container, Error> {
        let mut container = hakoniwa::Container::new();
        container
            .rootfs(self.rootfs())
            .unwrap()
            // The box's uid and gid inside its user namespace, mapped onto the daemon's own. Every
            // box execs as this unprivileged uid with no_new_privs set, so the kernel clears its
            // capability sets at exec.
            .uidmap(config::BOX_UID)
            .gidmap(config::BOX_GID)
            .devfsmount("/dev")
            .tmpfsmount("/tmp")
            .runctl(hakoniwa::Runctl::IgnoreCgroupSetupFailed);

        // The IPC namespace is part of box isolation whatever the network plan. Every box maps onto
        // the daemon's one kernel uid, so IPC permission bits cannot keep boxes apart and only the
        // namespace does. A `host_ip` box shares the network namespace, never this one. An mqueue
        // filesystem is bound to the namespace it was mounted in, so a box that mounts
        // `/dev/mqueue` must do it after this unshare.
        container.unshare(hakoniwa::Namespace::Ipc);

        // A box with no classifier leaf unshares the cgroup namespace here, so its root is the
        // daemon's leaf, which has no children. On a host with no per-box classifier that is the
        // whole confinement. A box with a leaf unshares it in the pre-exec closure after joining
        // the leaf (see `exec_box_program`), and the tree the join writes through must be bound
        // while the process is still in the daemon's namespaces, where its paths resolve.
        if self.config.classifier_leaf.is_none() {
            container.unshare(hakoniwa::Namespace::Cgroup);
        }

        // The launch posture the pre-exec closure applies to every command spawned from this
        // container: an unprivileged box uid with no_new_privs, so the kernel clears every
        // capability set at exec and ignores file capabilities and setuid bits, and the
        // capabilities no box may hold dropped from the bounding set. Logged once per launch so a
        // diagnostics bundle carries it.
        tracing::info!(
            uid = config::BOX_UID,
            gid = config::BOX_GID,
            no_new_privs = true,
            cleared_sets = "inheritable,permitted,effective,ambient",
            bounding_set_dropped = %config::forbidden_capability_names(),
            "sandbox launch: box execs as the box uid with no capability a box may not hold"
        );

        // The box's classifier leaf: the cgroup its egress verdict is decided on and the one every
        // process of the box must stay in. The tree is bound at the conventional cgroup mountpoint
        // so the pre-exec closure can write its way into the leaf. The closure then covers the
        // bind, so the host's cgroup mount stays out of the box's mount namespace. The host's own
        // cgroup2 mount is never bound into the box.
        if let Some(leaf) = self.config.classifier_leaf.clone() {
            let mountpoint = classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT;
            let in_rootfs = self.rootfs().join(
                Path::new(mountpoint)
                    .strip_prefix("/")
                    .unwrap_or(Path::new(mountpoint)),
            );
            std::fs::create_dir_all(&in_rootfs).map_err(|e| {
                Error::IO(
                    "creating the cgroup mountpoint in the box rootfs",
                    in_rootfs,
                    e,
                )
            })?;
            Self::bind_mount(
                &leaf.tree_root(),
                mountpoint,
                BindOpts {
                    read_only: false,
                    recursive: true,
                },
                &mut container,
            )?;

            // The host's cgroup2 mounts, for the launch log. None of them is the box's to see, and
            // which carries `nsdelegate` is what a diagnostics bundle looks for first.
            //
            // The cover branch is not named here, because this line is written before the pre-exec
            // closure runs. The closure reports its cover through `/run`, which the daemon's watch
            // logs.
            let mountinfo = classifier::own_mountinfo().unwrap_or_default();
            let host_mounts = classifier::host_cgroup2_mounts(&mountinfo);
            let named = if host_mounts.is_empty() {
                "none on this host".to_string()
            } else {
                host_mounts
                    .iter()
                    .map(|(mountpoint, nsdelegate)| {
                        format!(
                            "{}{}",
                            mountpoint.display(),
                            if *nsdelegate { " (nsdelegate)" } else { "" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            tracing::info!(
                leaf = %leaf.dir().display(),
                join_procs = %Path::new(mountpoint).join(leaf.relative_dir()).join("cgroup.procs").display(),
                host_cgroup_mount = %format!("hidden from the box: {named}"),
                "sandbox launch: box joins its classifier leaf before its \
                 cgroup namespace is unshared onto it"
            );
        }

        // An isolating plan gets a fresh network namespace with only a down `lo`, and wiring it is
        // the provider's job after the process exists. This is a security boundary, so it fails
        // closed when the host cannot make the namespace.
        let isolate = isolation_decision(plan, network_namespaces_available())?;
        if isolate {
            container.unshare(hakoniwa::Namespace::Network);
        }

        // Socket-family seal for every plan. AF_VSOCK is not subject to the network namespace, so a
        // process in any box could otherwise reach the host over vsock. The seal is an allowlist.
        // The `none` plan's seal admits the families its own network namespace confines (unix,
        // inet, inet6, netlink route) only when `isolate` says this launch unshares that namespace
        // (`SocketSeal::in_netns`), and AF_UNIX alone otherwise. Every other plan's seal adds
        // AF_PACKET, which the missing CAP_NET_RAW refuses anyway. A family that reaches past the
        // namespace is refused in every box. The filter is installed in the child after hakoniwa
        // has set up namespaces and credentials and before exec, using `prctl` and `seccomp` via
        // libc only. A caller on the 32-bit compat ABI (i386 on x86_64, arm on aarch64) is judged
        // against its own socket/socketpair numbers, and its socketcall(2) socket and socketpair
        // sub-calls return ENOSYS. Only a foreign ABI, or x32, dies with SIGSYS on its first
        // syscall.
        #[cfg(target_os = "linux")]
        let socket_family_filter = {
            let filter = socket_family_filter_for_plan(plan, isolate);
            tracing::info!(
                network_plan = %plan,
                socket_seal = %filter.seal,
                refusing = filter.refused_families,
                "sandbox launch: box sealed against the socket families its namespace does not confine"
            );
            filter
        };

        // hakoniwa creates and configures the TAP inside the sandbox's user and net namespace
        // (rootless). `network()` does not imply the netns unshare, so it follows the `unshare`
        // above, which a tap-carrying plan guarantees.
        if let Some(tap) = plan.tap() {
            container.network(
                hakoniwa::RustSlirp::default()
                    // L2: the gvproxy relay is HyperKit-framed Ethernet, not L3.
                    .mode(hakoniwa::RustSlirpMode::TAP)
                    .address(tap.address)
                    .netmask(tap.netmask)
                    // Next-hop default route (`0.0.0.0/0 via gateway`); gvproxy is a
                    // real gateway and does not proxy-ARP, so an on-link route fails.
                    .gateway(hakoniwa::RustSlirpGateway::IfaceWithAddr(tap.gateway))
                    .mtu(tap.mtu)
                    .clone(),
            );
        }

        let rec = BindOpts {
            recursive: true,
            read_only: false,
        };
        Self::bind_mount(&self.state_dir, "/state", rec, &mut container)?;
        Self::bind_mount(&self.base_dir.join("run"), "/run", rec, &mut container)?;

        // MINIMAL_INTERNAL_CS_BUILD=1 binds the outer /proc into the sandbox and enables
        // `Runctl::MountFallback`. Containers of a GCP Confidential Space workload have OCI
        // MaskedPaths (tmpfs over /proc/kcore and others), and the kernel's anti-unmask guard
        // refuses a nested procfs mount over a masked parent, so hakoniwa's implicit
        // `procfsmount("/proc")` returns EPERM. The already-masked outer /proc is bound instead.
        // MountFallback is required because hakoniwa emits a mandatory MS_REMOUNT after every bind,
        // which also fails on the masked /proc until it retries with the source mount's existing
        // flags. MountFallback is container-global, so every bind in the sandbox may end up with
        // the source's flags instead of the ones asked for.
        if std::env::var("MINIMAL_INTERNAL_CS_BUILD").as_deref() == Ok("1") {
            container.bindmount_rw("/proc", "/proc");
            container.runctl(hakoniwa::Runctl::MountFallback);
        }

        // Read-only host paths: a build box's fetch process runs the daemon's
        // own program, so it needs that program's libraries and the trust
        // roots. A path that a bind fills is no symlink's to fill.
        let bound_host_path = |path: &str| {
            self.config
                .read_only_host_paths
                .iter()
                .any(|bound| bound == Path::new(path) && bound.exists())
        };
        for path in &self.config.read_only_host_paths {
            if !path.exists() {
                continue;
            }
            let in_rootfs = self.rootfs().join(path.strip_prefix("/").unwrap_or(path));
            if path.parent().is_some_and(|parent| parent != Path::new("/")) {
                std::fs::create_dir_all(&in_rootfs).map_err(|e| {
                    Error::IO("creating a read-only bind's target", in_rootfs.clone(), e)
                })?;
            }
            let target = path.to_str().ok_or_else(|| {
                Error::Execution(ExecutionError::MountError {
                    msg: "Unable to convert path to unicode string",
                    path: path.clone(),
                })
            })?;
            Self::bind_mount(
                path,
                target,
                BindOpts {
                    recursive: true,
                    read_only: true,
                },
                &mut container,
            )?;
        }
        for (host, target) in &self.config.read_only_files {
            Self::bind_mount(
                host,
                target,
                BindOpts {
                    recursive: false,
                    read_only: true,
                },
                &mut container,
            )?;
        }

        if self.needs_bin_symlink()? && !bound_host_path("/bin") {
            container.symlink("/usr/bin", "/bin");
        }
        if self.needs_lib64_symlink()? && !bound_host_path("/lib64") {
            container.symlink("/usr/lib", "/lib64");
        }
        if self.needs_lib_symlink()? && !bound_host_path("/lib") {
            container.symlink("/usr/lib", "/lib");
        }

        match &self.config.wd {
            WdSetup::Isolated { .. } => {
                Self::bind_mount(&self.base_dir.join("build"), "/build", rec, &mut container)?;
            }
            WdSetup::BoundDir {
                path, read_only, ..
            } => {
                let sandbox_cwd = self.config.wd.bound_dir_sandbox_cwd();
                let sandbox_cwd = sandbox_cwd.to_str().ok_or_else(|| {
                    Error::IO(
                        "bound-dir cwd is not valid UTF-8",
                        sandbox_cwd.to_path_buf(),
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, "non-UTF-8 path"),
                    )
                })?;
                let container_path = format!("/{sandbox_cwd}");
                let opts = BindOpts {
                    recursive: true,
                    read_only: *read_only,
                };
                Self::bind_mount(path, &container_path, opts, &mut container)?;
            }
            WdSetup::Session {
                home,
                working,
                working_name_override,
                ..
            } => {
                Self::bind_mount(
                    home,
                    &format!("/{SESSION_HOME}"),
                    BindOpts {
                        recursive: true,
                        read_only: false,
                    },
                    &mut container,
                )?;
                Self::bind_mount(
                    working,
                    &format!(
                        "/{}",
                        working_name_override
                            .as_ref()
                            .cloned()
                            .unwrap_or_else(|| SESSION_DEFAULT_WD.to_string())
                    ),
                    BindOpts {
                        recursive: true,
                        read_only: false,
                    },
                    &mut container,
                )?;
            }
        }
        // hakoniwa applies mounts sorted by target, and the closure's binds below follow the same
        // order.
        //
        // A mapping whose source or mount point is in a session's home or workbench is bound by the
        // pre-exec closure through handles (see `session_bind`), after every mount here, because
        // the box owns those trees and can swap a path in them for a link between a check and a
        // bind made by path. A mapping from outside the trees is bound here onto a stage the
        // closure moves it from. hakoniwa makes no mount in a tree, so the order of the closure's
        // binds among themselves is the whole of the layering under `/home` and `/workbench`.
        let trees = match &self.config.wd {
            WdSetup::Session {
                home,
                working,
                working_name_override,
                ..
            } => session_bind::Tree::session(
                home,
                working,
                working_name_override
                    .as_deref()
                    .unwrap_or(SESSION_DEFAULT_WD),
            ),
            _ => Vec::new(),
        };
        let mounts = session_bind::plan(&trees, self.config.wd.fs_mappings(), locked_ms_flags)
            .map_err(|path| {
                Error::Execution(ExecutionError::MountError {
                    msg: session_bind::LANDS_OUTSIDE_THE_TREES,
                    path,
                })
            })?;
        if mounts.stages() {
            container.tmpfsmount(session_bind::STAGE);
        }
        for (m, target) in &mounts.by_path {
            let opts = BindOpts {
                recursive: !m.is_file,
                read_only: m.read_only,
            };
            Self::bind_mount(Path::new(&m.host_path), target, opts, &mut container)?;
        }
        let session_binds = mounts.binds;

        if let Some(hn) = &self.config.hostname {
            write_etc_hostname(&self.rootfs(), hn)?;
            container.unshare(hakoniwa::Namespace::Uts);
            container.hostname(hn);
        }

        // The resolver the plan names, written to the rootfs before spawn like
        // `/etc/hostname` above: hakoniwa binds `/etc` read-only from
        // `<rootfs>/etc`, so an in-sandbox write would hit a read-only fs.
        write_resolv_conf(&self.rootfs(), plan.resolver())?;
        // The plan's static hosts entries, written the same way — a name the
        // box's resolver does not know still answers from `/etc/hosts`.
        write_hosts(&self.rootfs(), plan.hosts(), ipv6_disabled())?;

        // A weight's scope would move the box's first process out of the daemon's tree before the
        // closure joins the leaf, which the kernel then refuses (see
        // `Config::hakoniwa_cpu_weight`). Without systemd no weight is applied, so there is nothing
        // to drop and nothing to log.
        if let Some(weight) = self.config.cpu_weight
            && booted_with_systemd()
        {
            match self.config.hakoniwa_cpu_weight() {
                Some(s) => {
                    container.cgroups_resources({
                        let mut resources = hakoniwa::cgroups::Resources::default();
                        resources.cpu({
                            let mut cpu = hakoniwa::cgroups::Cpu::default();
                            cpu.shares(s);
                            cpu
                        });
                        resources
                    });
                }
                None => tracing::debug!(
                    leaf = ?self.config.classifier_leaf.as_ref().map(|l| l.dir()),
                    cpu_weight = weight,
                    "sandbox launch: the build's CPU weight is not applied: it runs in the box's \
                     classifier leaf, which a cgroup scope of its own would take it out of"
                ),
            }
        }

        Ok(Container {
            container,
            socket_family_filter,
            fresh_netns: isolate,
            start_gate: None,
            run_dir: self.base_dir.join("run"),
            new_session: false,
            session_binds,
            unstarted_code: UNSTARTED_PROGRAM_CODE,
            pid1_init: false,
            withheld_env: &[],
        })
    }

    /// Initializes a hakoniwa command structure.
    #[cfg(target_os = "linux")]
    pub fn command<I, ArgS, IE, EnvK, EnvV>(
        &mut self,
        container: &Container,
        program: &str,
        args: I,
        env_vars: IE,
    ) -> Result<hakoniwa::Command, Error>
    where
        I: IntoIterator<Item = ArgS>,
        ArgS: AsRef<str>,
        IE: IntoIterator<Item = (EnvK, EnvV)>,
        EnvK: AsRef<str>,
        EnvV: AsRef<str>,
    {
        let program = self.resolve_program(program)?;
        container.command_inner(self, &program, args, env_vars)
    }

    /// The program a command names, as the box execs it: one that is not
    /// absolute becomes `/usr/bin/{program}` when it is not a file in the
    /// working directory and `/usr/bin/{program}` exists in the rootfs.
    /// Shared by [`Self::command`] and the box launcher's plan, so the two
    /// launch paths exec the same file.
    pub(crate) fn resolve_program(&self, program: &str) -> Result<String, Error> {
        let rootfs = self.rootfs();
        let mut program = program.to_string();

        // Add /usr/bin/ for commands that are not absolute, and don't shadow anything in cwd
        if !program.starts_with("/") {
            let cwd = match &self.config.wd {
                WdSetup::Isolated { .. } => self.base_dir.join("build"),
                WdSetup::BoundDir { path, .. } => path.clone(),
                WdSetup::Session { working, .. } => working.clone(),
            };
            let in_cwd = cwd.join(&program);
            let in_usr_bin = rootfs.join("usr/bin").join(&program);
            if !fs::exists(&in_cwd)
                .map_err(|e| Error::IO("checking program in cwd", in_cwd.clone(), e))?
                && fs::exists(&in_usr_bin)
                    .map_err(|e| Error::IO("checking program in usr/bin", in_usr_bin.clone(), e))?
            {
                program = format!("/usr/bin/{program}");
            }
        }
        Ok(program)
    }

    /// Runs the invocations in the sandbox to completion.
    ///
    /// Delegates to [`run_with_cancel`](Self::run_with_cancel) — see its docs for
    /// the important thread-affinity constraint on the sandbox container.
    #[cfg(target_os = "linux")]
    pub async fn run<W1, W2>(
        &mut self,
        invocations: Vec<Invocation>,
        stdout_writer: Option<W1>,
        stderr_writer: Option<W2>,
    ) -> Result<(), Error>
    where
        W1: tokio::io::AsyncWrite + Unpin + Send,
        W2: tokio::io::AsyncWrite + Unpin + Send,
    {
        self.run_with_cancel(
            invocations,
            stdout_writer,
            stderr_writer,
            tokio_util::sync::CancellationToken::new(),
        )
        .await
    }

    /// Runs the invocations in the sandbox, killing the container if `cancel` fires.
    #[cfg(target_os = "linux")]
    pub async fn run_with_cancel<W1, W2>(
        &mut self,
        invocations: Vec<Invocation>,
        mut stdout_writer: Option<W1>,
        mut stderr_writer: Option<W2>,
        options: impl Into<RunOptions>,
    ) -> Result<(), Error>
    where
        W1: tokio::io::AsyncWrite + Unpin + Send,
        W2: tokio::io::AsyncWrite + Unpin + Send,
    {
        let RunOptions {
            cancel,
            current_dir,
            mut stdin,
            mut on_spawn,
        } = options.into();
        for (i, exec) in invocations.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(Error::Execution(ExecutionError::Cancelled));
            }

            // hakoniwa unshares per `spawn()`, so each invocation has its own netns and needs
            // its own plan.
            let planned = self.plan_launch().await?;
            let mut container = self.new_container(planned.plan())?;
            // The program waits at a start gate until its supervisor is in the leaf too.
            let leaf = self.config.classifier_leaf.clone();
            let gate = match &leaf {
                Some(_) => Some(self.hold_start(&mut container)?),
                None => None,
            };

            let mut cmd = self.command(&container, &exec.executable, &exec.args, &exec.envs)?;
            let stdin_slot = apply_run_options(&mut cmd, current_dir.as_deref(), &mut stdin);
            cmd.stderr(hakoniwa::Stdio::MakePipe);
            cmd.stdout(hakoniwa::Stdio::MakePipe);
            // The arguments are not logged: an argument can be a secret of no known shape.
            tracing::debug!(args = exec.args.len(), "Executing: {}", &exec.executable);

            // hakoniwa arms PR_SET_PDEATHSIG(SIGKILL), which fires when the forking thread
            // exits, so the fork runs on the never-retired fork thread.
            let mut child = forker::on_fork_thread(move || cmd.spawn())
                .map_err(|e| Error::Execution(ExecutionError::SpawnFailed(e)))?;

            // The supervisor never runs the pre-exec closure that moves the program into the
            // leaf, so it is moved here. A `hakoniwa::Child` does not terminate on drop.
            if let Some(leaf) = &leaf {
                let supervisor = child.id();
                if let Err(e) = classifier::place_supervisor(leaf, supervisor) {
                    tracing::error!(
                        leaf = %leaf.dir().display(),
                        supervisor,
                        error = %e,
                        "placing the run's supervisor in its classifier leaf failed; \
                         the run is stopped",
                    );
                    // A `hakoniwa::Child` never closes the tap descriptor, so adopt it to close it.
                    drop(network::Spawned::from_child(&mut child));
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::IO(
                        "moving the sandbox's supervisor process into its cgroup",
                        leaf.procs(),
                        e,
                    ));
                }
                tracing::debug!(
                    leaf = %leaf.dir().display(),
                    supervisor,
                    "placed the run's supervisor in its classifier leaf",
                );
            }
            // Dropped as soon as the process is reaped, before anything awaits: a reaped PID can
            // belong to another process.
            let mut spawned = match on_spawn.as_mut().map(|hook| hook(child.id())) {
                None => None,
                Some(Ok(held)) => Some(held),
                Some(Err(e)) => {
                    // A `hakoniwa::Child` never closes the tap descriptor, so adopt it to close it.
                    drop(network::Spawned::from_child(&mut child));
                    // The process may have exited already, so the reap runs whatever kill returns.
                    if let Err(error) = child.kill() {
                        tracing::debug!(%error, "killing a refused process");
                    }
                    if let Err(error) = child.wait() {
                        tracing::debug!(%error, "reaping a refused process");
                    }
                    return Err(Error::Execution(ExecutionError::SpawnRefused(e)));
                }
            };

            // A refused process never runs its program because it waits at the gate until here.
            if let Some(gate) = gate {
                gate.release();
            }

            // A process that ended before its attach failed was reaped by that check, so the hook's
            // held value is dropped before the release awaits.
            let net_guard = match planned
                .attach_child(&mut child, || drop(spawned.take()))
                .await
            {
                Ok(guard) => guard,
                Err(e) => {
                    // `wait` runs even if `kill` fails: the process may have exited already.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e);
                }
            };

            // The slot gets stdin before output is read, so what it sends its caller comes before
            // any output line.
            if let Some(slot) = stdin_slot {
                let started = match child.stdin.take() {
                    Some(pipe) => slot(fs::File::from(std::os::fd::OwnedFd::from(pipe))),
                    None => Err(std::io::Error::other("the process has no stdin pipe")),
                };
                if let Err(e) = started {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(spawned.take());
                    if let Some(net_guard) = net_guard {
                        net_guard.teardown().await;
                    }
                    return Err(Error::IO("passing stdin to the process", PathBuf::new(), e));
                }
            }

            let child_stdout = child.stdout.take();
            let child_stderr = child.stderr.take();

            // The thread keeps a rolling tail of the last ~4 KiB for InvocationFailed.
            let stdout_file = self.stdout.take();
            let (stdout_tx, mut stdout_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
            let stdout_thread =
                std::thread::spawn(move || -> Result<(Option<fs::File>, Vec<u8>), Error> {
                    let mut file = stdout_file;
                    let mut tail = Vec::new();
                    if let Some(mut pipe) = child_stdout {
                        let mut buf = [0u8; 8192];
                        loop {
                            let n = pipe.read(&mut buf).map_err(|e| {
                                Error::IO("reading stdout pipe", Default::default(), e)
                            })?;
                            if n == 0 {
                                break;
                            }
                            if let Some(f) = file.as_mut() {
                                f.write_all(&buf[..n]).map_err(|e| {
                                    Error::IO("writing stdout", Default::default(), e)
                                })?;
                            }
                            tail.extend_from_slice(&buf[..n]);
                            if tail.len() > 8192 {
                                let start = tail.len() - 4096;
                                tail = tail[start..].to_vec();
                            }
                            // The receiver is dropped if the async writer errored, and the pipe is
                            // still drained.
                            let _ = stdout_tx.blocking_send(buf[..n].to_vec());
                        }
                        if let Some(f) = file.as_mut() {
                            f.flush()
                                .map_err(|e| Error::IO("flushing stdout", Default::default(), e))?;
                        }
                    }
                    if tail.len() > 4096 {
                        let start = tail.len() - 4096;
                        tail = tail[start..].to_vec();
                    }
                    Ok((file, tail))
                });

            let stderr_file = self.stderr.take();
            let (stderr_tx, mut stderr_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
            let stderr_thread =
                std::thread::spawn(move || -> Result<(Option<fs::File>, Vec<u8>), Error> {
                    let mut file = stderr_file;
                    let mut tail = Vec::new();
                    if let Some(mut pipe) = child_stderr {
                        let mut buf = [0u8; 8192];
                        loop {
                            let n = pipe.read(&mut buf).map_err(|e| {
                                Error::IO("reading stderr pipe", Default::default(), e)
                            })?;
                            if n == 0 {
                                break;
                            }
                            if let Some(f) = file.as_mut() {
                                f.write_all(&buf[..n]).map_err(|e| {
                                    Error::IO("writing stderr", Default::default(), e)
                                })?;
                            }
                            tail.extend_from_slice(&buf[..n]);
                            if tail.len() > 8192 {
                                let start = tail.len() - 4096;
                                tail = tail[start..].to_vec();
                            }
                            let _ = stderr_tx.blocking_send(buf[..n].to_vec());
                        }
                        if let Some(f) = file.as_mut() {
                            f.flush()
                                .map_err(|e| Error::IO("flushing stderr", Default::default(), e))?;
                        }
                    }
                    if tail.len() > 4096 {
                        let start = tail.len() - 4096;
                        tail = tail[start..].to_vec();
                    }
                    Ok((file, tail))
                });

            use tokio::io::AsyncWriteExt;
            let stdout_fwd = async {
                while let Some(chunk) = stdout_rx.recv().await {
                    if let Some(w) = stdout_writer.as_mut() {
                        w.write_all(&chunk).await.map_err(|e| {
                            Error::IO("writing to stdout writer", Default::default(), e)
                        })?;
                    }
                }
                Ok::<(), Error>(())
            };
            let stderr_fwd = async {
                while let Some(chunk) = stderr_rx.recv().await {
                    if let Some(w) = stderr_writer.as_mut() {
                        w.write_all(&chunk).await.map_err(|e| {
                            Error::IO("writing to stderr writer", Default::default(), e)
                        })?;
                    }
                }
                Ok::<(), Error>(())
            };

            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let _ = child.kill();

                    // Killing the child closes its pipes, so the reader threads finish promptly.
                    if let Ok(Ok((f, _tail))) = stdout_thread.join() {
                        self.stdout = f;
                    }
                    if let Ok(Ok((f, _tail))) = stderr_thread.join() {
                        self.stderr = f;
                    }

                    let _ = child.wait();
                    drop(spawned.take());
                    if let Some(net_guard) = net_guard {
                        net_guard.teardown().await;
                    }
                    return Err(Error::Execution(ExecutionError::Cancelled));
                }
                (stdout_fwd_res, stderr_fwd_res) = async { tokio::join!(stdout_fwd, stderr_fwd) } => {
                    // An early error return from the closure leaves the child unreaped, and it may
                    // still run.
                    let mut reaped = false;
                    let outcome: Result<(), Error> = (|| {
                        let (stdout_file, stdout_tail) = stdout_thread
                            .join()
                            .expect("stdout reader thread panicked")?;
                        let (stderr_file, stderr_tail) = stderr_thread
                            .join()
                            .expect("stderr reader thread panicked")?;

                        self.stdout = stdout_file;
                        self.stderr = stderr_file;

                        stdout_fwd_res?;
                        stderr_fwd_res?;

                        let status = child
                            .wait()
                            .map_err(|e| Error::Execution(ExecutionError::SpawnFailed(e)))?;
                        reaped = true;

                        if !status.success() {
                            let stderr_str = String::from_utf8_lossy(&stderr_tail).into_owned();
                            let stdout_str = String::from_utf8_lossy(&stdout_tail).into_owned();
                            return Err(Error::Execution(ExecutionError::InvocationFailed {
                                idx: i,
                                code: status.code,
                                reason: status.reason.clone(),
                                stderr: stderr_str,
                                stdout: stdout_str,
                            }));
                        }
                        Ok(())
                    })();
                    // On an error before the reap, end and reap the process before releasing what
                    // the spawn hook returned.
                    if !reaped {
                        if let Err(error) = child.kill() {
                            tracing::debug!(%error, "killing an invocation after an output error");
                        }
                        if let Err(error) = child.wait() {
                            tracing::debug!(%error, "reaping an invocation after an output error");
                        }
                    }
                    drop(spawned.take());

                    if let Some(net_guard) = net_guard {
                        net_guard.teardown().await;
                    }
                    outcome?;
                }
            }
        }
        Ok(())
    }
}

impl Sandbox {
    /// Copies the output files that match the globset into `dest_dir`.
    ///
    /// # Errors
    ///
    /// Fails when a matching symlink points outside the output, or on an I/O error.
    pub fn match_outputs_into<P: AsRef<Path>>(
        &self,
        matcher: globset::GlobSet,
        dest_dir: P,
    ) -> Result<(), Error> {
        use error::OutputError;

        let output_dir = self.base_dir.join("build").join("output");
        let dest_dir = dest_dir.as_ref();

        for entry in common::walk::new(&output_dir) {
            let entry = entry.map_err(|e| {
                Error::IO(
                    "walking outputs",
                    output_dir.clone(),
                    common::walk::io_error(e),
                )
            })?;
            let path = entry.path();
            let file_type = entry.file_type();

            if file_type.is_dir() {
                continue;
            }

            let rel_path = path
                .strip_prefix(&output_dir)
                .expect("path should be under output_dir");

            if !matcher.is_match(rel_path) {
                continue;
            }

            let dest_path = dest_dir.join(rel_path);
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| Error::IO("creating dest directory", parent.to_path_buf(), e))?;
            }

            if file_type.is_symlink() {
                let target = fs::read_link(path)
                    .map_err(|e| Error::IO("reading symlink", path.to_path_buf(), e))?;

                let resolved_target = path.parent().unwrap().join(&target);
                let is_internal = if let Ok(canonical_target) = resolved_target.canonicalize() {
                    canonical_target.starts_with(&output_dir)
                } else {
                    false
                };
                if !is_internal {
                    return Err(Error::Output(OutputError::ExternalSymlink {
                        symlink: path.to_path_buf(),
                        target,
                    }));
                }

                std::os::unix::fs::symlink(&target, &dest_path)
                    .map_err(|e| Error::IO("creating symlink", dest_path.clone(), e))?;
            } else if file_type.is_file() {
                fs::copy(path, &dest_path)
                    .map_err(|e| Error::IO("copying file", dest_path.clone(), e))?;
            }
        }

        Ok(())
    }
}

// Mirrors the systemd check in libcgroups, which panics unless cpu resources are set only when
// this check holds.
#[cfg(target_os = "linux")]
fn booted_with_systemd() -> bool {
    std::fs::symlink_metadata("/run/systemd/system")
        .map(|p| p.is_dir())
        .unwrap_or_default()
}

/// Copies `src` into `build_dir` under `name`, which a linked package file needs because the
/// build refers to it by that name. `name` must be one file name, so a copy cannot land outside
/// `build_dir`. An entry already at the name is left as it is.
fn stage_file_copy(build_dir: &Path, src: &Path, name: &std::ffi::OsStr) -> Result<(), Error> {
    let dest = build_dir.join(name);
    let mut parts = Path::new(name).components();
    let one_name = matches!(
        (parts.next(), parts.next()),
        (Some(std::path::Component::Normal(_)), None)
    );
    if !one_name {
        return Err(Error::IO(
            "copying input file",
            dest,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the name to copy it under is not one file name",
            ),
        ));
    }
    if !copy_input_file(src, &dest).map_err(|e| Error::IO("copying input file", dest.clone(), e))? {
        log_input_collision("copying", src, &dest);
    }
    Ok(())
}

/// Copies `src` to `dest` as a new file with `src`'s permission bits. Returns `false`, touching
/// nothing, when `dest` already exists, so the first of two inputs with one basename is kept.
/// `fs::copy` would truncate an existing `dest`, and a `dest` hardlinked in from a mapped
/// directory shares its inode with that directory's source, so the copy would rewrite the source.
fn copy_input_file(src: &Path, dest: &Path) -> std::io::Result<bool> {
    let mut out = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut input = fs::File::open(src)?;
    std::io::copy(&mut input, &mut out)?;
    out.set_permissions(input.metadata()?.permissions())?;
    Ok(true)
}

fn hardlink_dir_contents(src_dir: &Path, dst_parent_dir: &Path) -> Result<(), Error> {
    common::hardlink_dir_contents(src_dir, dst_parent_dir).map_err(Error::HardlinkFailed)
}

fn hardlink_dir_contents_counted(
    src_dir: &Path,
    dst_parent_dir: &Path,
    counts: &mut common::LinkCollisions,
) -> Result<(), Error> {
    common::hardlink_dir_contents_counted(src_dir, dst_parent_dir, counts)
        .map_err(Error::HardlinkFailed)
}

/// How a rootfs log line names a layer that has no [`config::LayerName`]: its directory's name.
fn layer_label(layer: &Path) -> String {
    layer.file_name().map_or_else(
        || layer.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Logs the paths that more than one rootfs layer shipped. When some differ, one WARN per box
/// sums them up by (winner, loser) layer pair, with a few example paths each
/// ([`differing_by_pair`]); each differing path gets its own line at debug. When all match, the
/// usual case, the summary is at debug. `labels` name `layers`, index for index: a package
/// layer by its package and outputs.
fn log_rootfs_collisions(
    c: &common::LinkCollisions,
    layers: &[PathBuf],
    labels: &[String],
    rootfs: &Path,
) {
    if c.differ > 0 {
        let pairs = differing_by_pair(c, layers, labels, rootfs);
        // Differing paths past the first `DIFFERING_KEPT` are only counted, so no pair has them.
        let kept = c.differing.len();
        tracing::warn!(
            same = c.same,
            unchecked = c.unchecked,
            differ = c.differ,
            named = kept,
            unnamed = c.differ.saturating_sub(kept as u64),
            pairs = %format_collision_pairs(&pairs),
            layers = %labels.join(","),
            "rootfs: layers ship paths with different contents; the first-linked file, the \
             winner's, stays"
        );
    } else if c.total() > 0 {
        tracing::debug!(
            same = c.same,
            unchecked = c.unchecked,
            differ = c.differ,
            "rootfs: paths shipped by more than one layer; the first-linked file stays"
        );
    }
}

/// Example paths a [`CollisionPair`] keeps.
const PAIR_EXAMPLES: usize = 3;
/// Pairs the rootfs WARN names; the rest are counted.
const PAIRS_SHOWN: usize = 8;

/// The named differing paths one layer won over another.
#[derive(Debug, PartialEq, Eq)]
struct CollisionPair {
    winner: String,
    loser: String,
    count: u64,
    /// The first [`PAIR_EXAMPLES`] paths, in the order found.
    examples: Vec<PathBuf>,
}

/// Groups the named differing paths of `c` by the layer whose file stays and the layer whose
/// copy was refused, most paths first (ties in the order first found), and logs each path at
/// debug. A winner [`collision_winner`] cannot name is `unknown`.
fn differing_by_pair(
    c: &common::LinkCollisions,
    layers: &[PathBuf],
    labels: &[String],
    rootfs: &Path,
) -> Vec<CollisionPair> {
    let label = |p: &Path| {
        layers
            .iter()
            .position(|l| l == p)
            .and_then(|i| labels.get(i))
            .cloned()
            .unwrap_or_else(|| p.display().to_string())
    };
    let mut pairs: Vec<CollisionPair> = Vec::new();
    for d in &c.differing {
        let winner =
            collision_winner(rootfs, layers, &d.rel).map_or_else(|| "unknown".to_string(), label);
        let loser = label(d.loser.as_path());
        tracing::debug!(
            path = %d.rel.display(),
            winner = %winner,
            loser = %loser,
            why = d.why,
            "rootfs: two layers ship this path with different contents; the \
             first-linked file, the winner's, stays"
        );
        match pairs
            .iter_mut()
            .find(|p| p.winner == winner && p.loser == loser)
        {
            Some(p) => {
                p.count += 1;
                if p.examples.len() < PAIR_EXAMPLES {
                    p.examples.push(d.rel.clone());
                }
            }
            None => pairs.push(CollisionPair {
                winner,
                loser,
                count: 1,
                examples: vec![d.rel.clone()],
            }),
        }
    }
    // A stable sort keeps the first-found order among equal counts.
    pairs.sort_by_key(|p| std::cmp::Reverse(p.count));
    pairs
}

/// The rootfs WARN's `pairs` field: the first [`PAIRS_SHOWN`] pairs as
/// `winner over loser: count (path, ...)`, then how many more pairs there are. Labels carry
/// brackets of their own (`gcc-runtime[libgcc,libstdcpp]`), so the examples go in parentheses.
fn format_collision_pairs(pairs: &[CollisionPair]) -> String {
    let mut out = pairs
        .iter()
        .take(PAIRS_SHOWN)
        .map(|p| {
            let examples: Vec<String> =
                p.examples.iter().map(|e| e.display().to_string()).collect();
            let more = if p.count > p.examples.len() as u64 {
                ", ..."
            } else {
                ""
            };
            format!(
                "{} over {}: {} ({}{more})",
                p.winner,
                p.loser,
                p.count,
                examples.join(", ")
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    if pairs.len() > PAIRS_SHOWN {
        out.push_str(&format!("; and {} more pairs", pairs.len() - PAIRS_SHOWN));
    }
    out
}

/// The layer whose file stands at `rel` in the assembled `rootfs`.
///
/// The winner is the first of `layers`, in link order, whose `rel` is the same inode as the
/// placed one. A symlink is made anew, so its winner is the first layer whose link points where
/// the placed one does. A copied file has an inode of its own, so its winner is the first layer
/// that ships the path, and only when the link pass's comparison calls the two the same. `None`
/// when the placed file came from outside `layers`, or the sizes are equal above the compare limit
/// ([`common::LinkCollision::Unchecked`]), which proves nothing about who placed it.
fn collision_winner<'a>(rootfs: &Path, layers: &'a [PathBuf], rel: &Path) -> Option<&'a Path> {
    use std::os::unix::fs::MetadataExt as _;
    let at = rootfs.join(rel);
    let placed = fs::symlink_metadata(&at).ok()?;
    if placed.is_symlink() {
        let target = fs::read_link(&at).ok()?;
        return layers
            .iter()
            .find(|layer| fs::read_link(layer.join(rel)).is_ok_and(|t| t == target))
            .map(PathBuf::as_path);
    }
    let linked = layers.iter().find(|layer| {
        fs::symlink_metadata(layer.join(rel))
            .is_ok_and(|m| m.dev() == placed.dev() && m.ino() == placed.ino())
    });
    if let Some(layer) = linked {
        return Some(layer.as_path());
    }
    let first = layers
        .iter()
        .find(|layer| fs::symlink_metadata(layer.join(rel)).is_ok())?;
    let shipped = first.join(rel);
    let is_the_copy = fs::symlink_metadata(&shipped).is_ok_and(|m| m.is_file())
        && common::link_collision(&shipped, &at) == common::LinkCollision::Same;
    is_the_copy.then_some(first.as_path())
}

/// Logs an input not placed at `dest` because something is already there: debug when the two
/// match or are too large to compare, a WARN when they differ. `verb` is "linking" or "copying".
fn log_input_collision(verb: &str, src: &Path, dest: &Path) {
    match common::link_collision(src, dest) {
        common::LinkCollision::Differs(why) => tracing::warn!(
            "Not {verb} {} => {}, already exists ({why}; the first one stays)",
            src.display(),
            dest.display()
        ),
        same_or_unchecked => tracing::debug!(
            "Not {verb} {} => {}, already exists ({})",
            src.display(),
            dest.display(),
            same_or_unchecked.note()
        ),
    }
}

/// Returns the kernel-locked mount flags for the mount containing `path`.
///
/// In a user namespace, remounting a bind mount must preserve every flag the kernel has locked
/// (CL_UNPRIVILEGED), or the kernel returns EPERM. Passing them to hakoniwa makes the remount
/// succeed in nested sandboxes without MountFallback, which can silently drop requested
/// restrictions like RDONLY.
#[cfg(target_os = "linux")]
fn locked_mount_flags(path: &Path) -> hakoniwa::MountOptions {
    let ms = locked_ms_flags(path);
    let mut opts = hakoniwa::MountOptions::empty();
    for (bit, opt) in [
        (libc::MS_RDONLY, hakoniwa::MountOptions::RDONLY),
        (libc::MS_NOSUID, hakoniwa::MountOptions::NOSUID),
        (libc::MS_NODEV, hakoniwa::MountOptions::NODEV),
        (libc::MS_NOEXEC, hakoniwa::MountOptions::NOEXEC),
    ] {
        if ms & bit != 0 {
            opts |= opt;
        }
    }
    opts
}

#[cfg(target_os = "linux")]
pub(crate) fn locked_ms_flags(path: &Path) -> libc::c_ulong {
    use nix::sys::statfs::statfs;
    use nix::sys::statvfs::FsFlags;

    let stat = match statfs(path) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                "statfs({}) failed: {e}, not adding locked mount flags",
                path.to_string_lossy()
            );
            return 0;
        }
    };

    let flags = stat.flags();
    let mut ms = 0;
    for (flag, bit) in [
        (FsFlags::ST_RDONLY, libc::MS_RDONLY),
        (FsFlags::ST_NOSUID, libc::MS_NOSUID),
        (FsFlags::ST_NODEV, libc::MS_NODEV),
        (FsFlags::ST_NOEXEC, libc::MS_NOEXEC),
    ] {
        if flags.contains(flag) {
            ms |= bit;
        }
    }
    ms
}

/// A missing `/proc/sys/user/max_net_namespaces` or a zero limit means network namespaces are
/// unavailable, so [`new_container`](Sandbox::new_container) fails closed for
/// [`NetworkMode::NoNet`] and [`NetworkMode::OwnIp`] rather than sharing the host network. A
/// positive quota can still be denied at `unshare` time, which surfaces as a spawn error.
#[cfg(target_os = "linux")]
fn network_namespaces_available() -> bool {
    std::fs::read_to_string("/proc/sys/user/max_net_namespaces")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .is_some_and(|n| n > 0)
}

/// A host-level obstruction to creating the unprivileged user namespace every
/// sandbox needs, as diagnosed by [`user_namespaces_restriction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UsernsRestriction {
    /// User namespaces are unavailable outright: `/proc/sys/user/
    /// max_user_namespaces` is missing (kernel built without
    /// `CONFIG_USER_NS`) or zero (administratively disabled).
    Disabled,
    /// `kernel.apparmor_restrict_unprivileged_userns=1` (stock Ubuntu 24.04+)
    /// and this process is unconfined, so the kernel will deny the unshare.
    ApparmorUnconfined,
}

impl std::fmt::Display for UsernsRestriction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => {
                write!(
                    f,
                    "user namespaces are unavailable (user.max_user_namespaces is 0 or missing)"
                )
            }
            Self::ApparmorUnconfined => {
                write!(
                    f,
                    "kernel.apparmor_restrict_unprivileged_userns=1 and this process is unconfined"
                )
            }
        }
    }
}

/// The binary a [`UsernsRestriction::remedy`] is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemedyTarget<'a> {
    /// `minimald`. The remedy names `min finalize-install`, which loads the profile at the path
    /// the installer wrote, and the loader with `--path` for `bin`, because a daemon built from
    /// source runs elsewhere and no cheap check tells the two apart. A profile attaches at exec,
    /// so a running daemon stays unconfined until it is restarted.
    Daemon { bin: &'a str },
    /// A `mip` binary, which the installer's profile does not cover. `bin` is the binary's path
    /// and `data_dir` is the installer's data prefix, where the loader lands.
    Mip { bin: &'a str, data_dir: &'a str },
}

impl UsernsRestriction {
    /// The cause in the words a person reads inside a refusal.
    #[must_use]
    pub fn cause(self) -> &'static str {
        match self {
            Self::Disabled => {
                "user namespaces are switched off (user.max_user_namespaces=0 or no kernel support)"
            }
            Self::ApparmorUnconfined => "Ubuntu restricts unprivileged user namespaces",
        }
    }

    /// The remedy this restriction takes for `target`, one sentence a person can act on.
    ///
    /// The AppArmor restriction is lifted by the profile, never by `sudo sysctl`, which switches
    /// the protection off for every program and is lost at boot.
    #[must_use]
    pub fn remedy(self, target: RemedyTarget<'_>) -> String {
        match (self, target) {
            (Self::Disabled, _) => "Set user.max_user_namespaces above 0: sudo sysctl -w \
                                    user.max_user_namespaces=15000 takes effect now, a \
                                    /etc/sysctl.d drop-in keeps it across reboots; or use a \
                                    kernel with CONFIG_USER_NS."
                .to_string(),
            (Self::ApparmorUnconfined, RemedyTarget::Daemon { bin }) => {
                let bin = shell_word(bin);
                format!(
                    "Finish the install to allow it for Minimal only: min finalize-install   (see \
                     what it changes first: min finalize-install --show). The profile takes effect \
                     when the daemon next starts: run min host stop <host>, then your command \
                     again.\n\
                     A daemon built from source is not covered: attach the profile to this \
                     binary instead, from a checkout: sudo scripts/install-apparmor-profile.sh \
                     --path {bin}, then the same restart."
                )
            }
            (Self::ApparmorUnconfined, RemedyTarget::Mip { bin, data_dir }) => {
                let loader =
                    shell_word(&format!("{data_dir}/apparmor/install-apparmor-profile.sh"));
                let bin = shell_word(bin);
                format!(
                    "Attach the AppArmor profile to mip (one-time, needs root): sudo bash \
                     {loader} --path {bin} (from a checkout: \
                     sudo scripts/install-apparmor-profile.sh --path {bin})."
                )
            }
        }
    }
}

/// A path as one shell word for a remedy the operator pastes, so a space in
/// it does not split the command. A path with a NUL cannot be quoted for a
/// shell at all; it is shown bare.
fn shell_word(path: &str) -> String {
    shlex::try_quote(path).map_or_else(|_| path.to_string(), |q| q.into_owned())
}

/// Probes whether this host will refuse the unprivileged user namespace every sandbox starts by
/// unsharing.
///
/// Returns the obstruction it finds, or `None` when none is visible. The sandbox child is forked
/// from the calling process with no exec in between, so the caller's own privileges and AppArmor
/// label are what the kernel checks at `unshare`/`uid_map` time: probe from the daemon, not from
/// a helper. Seccomp or LSM policy can still deny at spawn time, which surfaces as a spawn error.
///
/// `minimald` refuses every session create while this returns `Some`, unless
/// `MINIMALD_USERNS_GATE=off`, so a false `Some` refuses every session on the host. Each fact is read live from `/proc` on every call, so a remedy
/// applied to a running host takes effect at the next create.
#[cfg(target_os = "linux")]
#[must_use]
pub fn user_namespaces_restriction() -> Option<UsernsRestriction> {
    userns_restriction_from(
        std::fs::read_to_string("/proc/sys/user/max_user_namespaces").ok(),
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").ok(),
        nix::unistd::geteuid().is_root(),
        apparmor_label().as_deref(),
    )
}

/// This process's AppArmor label, e.g. `unconfined` or `minimald (unconfined)`.
///
/// The `apparmor/` subdir is the modern location; older kernels expose only
/// the shared `attr/current`. Unreadable (AppArmor absent) is `None`.
#[cfg(target_os = "linux")]
fn apparmor_label() -> Option<String> {
    [
        "/proc/self/attr/apparmor/current",
        "/proc/self/attr/current",
    ]
    .iter()
    .find_map(|p| std::fs::read_to_string(p).ok())
}

/// Decision core of [`user_namespaces_restriction`], on pre-read inputs.
#[cfg(target_os = "linux")]
fn userns_restriction_from(
    max_user_namespaces: Option<String>,
    apparmor_restrict: Option<String>,
    euid_is_root: bool,
    apparmor_label: Option<&str>,
) -> Option<UsernsRestriction> {
    if max_user_namespaces
        .and_then(|s| s.trim().parse::<u64>().ok())
        .is_none_or(|n| n == 0)
    {
        return Some(UsernsRestriction::Disabled);
    }
    // The AppArmor restriction below only binds unprivileged processes; a
    // root daemon (e.g. the in-guest microVM pid-1) is exempt from it.
    if euid_is_root {
        return None;
    }
    let restricted = apparmor_restrict
        .and_then(|s| s.trim().parse::<u32>().ok())
        .is_some_and(|v| v != 0);
    // The label reads `unconfined` or `<profile> (<mode>)`, possibly
    // NUL/newline-terminated. An unreadable label on a kernel that has the
    // restriction sysctl means no profile is attached — which the kernel
    // treats as unconfined, so we do too.
    let unconfined =
        apparmor_label.is_none_or(|l| l.trim_end_matches(['\n', '\0']).trim() == "unconfined");
    (restricted && unconfined).then_some(UsernsRestriction::ApparmorUnconfined)
}

/// A launch between its plan and its attach, owing the plan's release exactly once:
/// [`attach`](Self::attach) hands the obligation to the returned [`NetGuard`],
/// [`abandon`](Self::abandon) releases it, and `Drop` releases it for a cancelled launch.
pub struct PlannedLaunch {
    network: std::sync::Arc<dyn network::Network>,
    plan: network::NetPlan,
    /// Whether the release is still owed. Cleared by `attach` and `abandon`.
    owed: bool,
}

impl std::fmt::Debug for PlannedLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlannedLaunch")
            .field("plan", &self.plan)
            .field("owed", &self.owed)
            .finish_non_exhaustive()
    }
}

impl PlannedLaunch {
    /// Asks the provider for its plan, and takes on its release.
    ///
    /// # Errors
    ///
    /// Propagates the provider's planning failure; a plan that failed reserved
    /// nothing.
    pub async fn begin(network: std::sync::Arc<dyn network::Network>) -> Result<Self, Error> {
        let plan = network.plan().await.map_err(Error::Network)?;
        Ok(Self {
            network,
            plan,
            owed: true,
        })
    }

    #[must_use]
    pub fn plan(&self) -> &network::NetPlan {
        &self.plan
    }

    /// Wires the process's namespace. The returned guard owns the release, so no abandon follows.
    ///
    /// # Errors
    ///
    /// Propagates the provider's attach failure; the plan's release stays owed
    /// and the drop of `self` runs it.
    pub async fn attach(mut self, spawned: network::Spawned) -> Result<Box<dyn NetGuard>, Error> {
        let guard = self.network.attach(spawned).await.map_err(Error::Network)?;
        self.owed = false;
        Ok(guard)
    }

    /// [`attach`](Self::attach) for a process that can end before the wiring does. `None` means
    /// it ended, and the plan's release has run by then.
    ///
    /// The check that the process ended reaps it, and `on_reaped` runs then, before the release
    /// awaits: once reaped, its pid can belong to another process.
    ///
    /// # Errors
    ///
    /// Propagates the provider's attach failure while the process still runs.
    #[cfg(target_os = "linux")]
    pub async fn attach_child(
        self,
        child: &mut hakoniwa::Child,
        on_reaped: impl FnOnce(),
    ) -> Result<Option<Box<dyn NetGuard>>, Error> {
        let spawned = network::Spawned::from_child(child);
        self.attach_unless_ended(spawned, || {
            let ended = matches!(child.try_wait(), Ok(Some(_)));
            if ended {
                on_reaped();
            }
            ended
        })
        .await
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    async fn attach_unless_ended(
        mut self,
        spawned: network::Spawned,
        ended: impl FnOnce() -> bool,
    ) -> Result<Option<Box<dyn NetGuard>>, Error> {
        match self.network.attach(spawned).await {
            Ok(guard) => {
                self.owed = false;
                Ok(Some(guard))
            }
            Err(error) => {
                let error = Error::Network(error);
                if !ended() {
                    return Err(error);
                }
                tracing::debug!(%error, "the process ended before its network attach did");
                self.abandon().await;
                Ok(None)
            }
        }
    }

    /// Releases the plan when the process never existed.
    pub async fn abandon(mut self) {
        self.owed = false;
        self.network.abandon().await;
    }
}

impl Drop for PlannedLaunch {
    fn drop(&mut self) {
        if !self.owed {
            return;
        }
        let network = std::sync::Arc::clone(&self.network);
        // `Drop` cannot `await`; with no runtime there is nothing to release to.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { network.abandon().await });
        }
    }
}

#[cfg(target_os = "linux")]
fn plan_from_config(config: &config::Config) -> network::NetPlan {
    // A resolver the plan names wins over `setup_dns_config`.
    if config.setup_dns_config && *config.plan.resolver() == network::Resolver::None {
        return config.plan.clone().with_resolver(network::Resolver::Host);
    }
    config.plan.clone()
}

/// Whether to unshare the network namespace, or an error rather than host networking.
#[cfg(target_os = "linux")]
fn isolation_decision(plan: &network::NetPlan, netns_available: bool) -> Result<bool, Error> {
    if plan.isolates_netns() && !netns_available {
        return Err(Error::Execution(
            ExecutionError::NetworkIsolationUnavailable,
        ));
    }
    Ok(plan.isolates_netns())
}

/// The audit-architecture identifier of the ABI this binary is built for. `libc` does not expose
/// it. It is chosen at compile time so an unsupported target fails to build rather than at launch.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

/// The 32-bit compat ABI the kernel also answers to on this architecture. The filter admits it
/// under the same family rules as the native ABI, or 32-bit binaries would die with SIGSYS.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const COMPAT_AUDIT_ARCH: u32 = 0x4000_0003; // AUDIT_ARCH_I386
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const COMPAT_AUDIT_ARCH: u32 = 0x4000_0028; // AUDIT_ARCH_ARM

/// The x32 ABI shares `AUDIT_ARCH_X86_64` and marks its syscalls by setting this bit in `nr`, so
/// a plain compare against `SYS_socket` would let an x32 caller through. The filter kills it.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// The socket-family seccomp filter as a classic BPF program, installed by a pre-exec closure so
/// it survives both the sandbox spawn and any later `nsenter` injection into the box.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct SocketFamilyFilter {
    program: Vec<libc::sock_filter>,
    /// The seal the filter is; the launch and injection logs name it.
    pub seal: network::SocketSeal,
    /// The families the seal refuses, named for the launch log.
    pub refused_families: &'static str,
}

#[cfg(target_os = "linux")]
impl SocketFamilyFilter {
    /// The filter's classic BPF program, as the kernel's `sock_filter`
    /// instructions: for a launcher that installs the filter itself (the box
    /// launcher's `Confinement`) rather than through
    /// [`install_socket_family_filter`].
    #[must_use]
    pub fn program(&self) -> &[libc::sock_filter] {
        &self.program
    }
}

#[cfg(target_os = "linux")]
const SYS_SOCKET: i64 = libc::SYS_socket;
#[cfg(target_os = "linux")]
const SYS_SOCKETPAIR: i64 = libc::SYS_socketpair;
/// The compat ABI numbers its syscalls from its own table, so a compat caller is compared against
/// these, never against the native `SYS_socket`/`SYS_socketpair` (41 on x86_64 is `dup` on i386).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const COMPAT_SYS_SOCKET: u32 = 359; // __NR_socket, i386
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const COMPAT_SYS_SOCKETPAIR: u32 = 360; // __NR_socketpair, i386
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const COMPAT_SYS_SOCKET: u32 = 281; // __NR_socket, arm EABI
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const COMPAT_SYS_SOCKETPAIR: u32 = 288; // __NR_socketpair, arm EABI
/// `io_uring_setup(2)`: since Linux 5.19 an `IORING_OP_SOCKET` on a ring creates a socket without
/// passing through `socket(2)`, so seccomp never sees its family. The filter refuses the ring
/// itself with `ENOSYS`, the answer of a kernel built without io_uring. The number is 425 on
/// every architecture's table, the compat ones included.
#[cfg(target_os = "linux")]
const SYS_IO_URING_SETUP: i64 = libc::SYS_io_uring_setup;
#[cfg(target_os = "linux")]
const COMPAT_SYS_IO_URING_SETUP: u32 = 425; // __NR_io_uring_setup, i386 and arm EABI
/// The 32-bit multiplexed socket entry point. The filter returns `ENOSYS` for its
/// socket-creating sub-calls on the compat ABI because seccomp cannot read their address-family
/// argument (it sits behind a pointer). Every other sub-call acts on an fd the seal already
/// judged, so it stays allowed. Nr 102 is `__NR_socketcall` on i386 and `sys_ni_syscall` on arm
/// EABI, so the rule only bites on x86_64.
#[cfg(target_os = "linux")]
const COMPAT_SYS_SOCKETCALL: u32 = 102;
/// The `socketcall(2)` sub-call numbers in `<linux/net.h>` that create a socket.
#[cfg(target_os = "linux")]
const SOCKETCALL_SOCKET: u32 = 1;
#[cfg(target_os = "linux")]
const SOCKETCALL_SOCKETPAIR: u32 = 8;

/// The address families `seal` admits, in the order the verdict tail compares them. No seal lists
/// `AF_VSOCK`: the family reaches the host whatever network namespace the caller sits in, so the
/// VM host's vsock doors are the guest daemon's alone.
#[cfg(target_os = "linux")]
const fn admitted_families(seal: network::SocketSeal) -> &'static [u32] {
    match seal {
        network::SocketSeal::Full => &[
            libc::AF_UNIX as u32,
            libc::AF_INET as u32,
            libc::AF_INET6 as u32,
            libc::AF_NETLINK as u32,
        ],
        network::SocketSeal::UnixOnly => &[libc::AF_UNIX as u32],
        network::SocketSeal::ConfinedFamilies => &[
            libc::AF_UNIX as u32,
            libc::AF_INET as u32,
            libc::AF_INET6 as u32,
            libc::AF_NETLINK as u32,
            libc::AF_PACKET as u32,
        ],
    }
}

/// Builds the classic BPF seccomp program that admits `socket()`/`socketpair()` for the families
/// the seal lists and refuses the rest with `EAFNOSUPPORT`. Within netlink only `NETLINK_ROUTE`
/// is admitted. `io_uring_setup(2)`, the one path that creates sockets without `socket(2)`, is
/// refused with `ENOSYS` on both ABIs.
#[cfg(target_os = "linux")]
fn build_socket_family_filter(seal: network::SocketSeal) -> SocketFamilyFilter {
    let refuse_action = libc::SECCOMP_RET_ERRNO | (libc::EAFNOSUPPORT as u32);
    // The kernel answers the same for a netlink protocol it does not provide, whereas
    // EAFNOSUPPORT would tell the caller netlink as a whole is missing.
    let proto_refuse_action = libc::SECCOMP_RET_ERRNO | (libc::EPROTONOSUPPORT as u32);
    let allow_action = libc::SECCOMP_RET_ALLOW;
    // For socketcall(2)'s socket and socketpair sub-calls on the compat ABI. Seccomp cannot read
    // their address-family argument (it sits behind a pointer), so this fails closed: a 32-bit
    // libc gets no new sockets through socketcall(2) rather than unsealed ones.
    let enosys_action = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
    // A foreign ABI or x32 has syscall numbers that mean something else, so the filter kills
    // rather than guessing.
    let kill_action = libc::SECCOMP_RET_KILL_PROCESS;

    // `AF_PACKET` in the confined-families seal is refused by the missing `CAP_NET_RAW` no box
    // holds, not by this filter.
    let admitted = admitted_families(seal);

    // Offsets into struct seccomp_data in bytes.
    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;
    const OFFSET_ARG0: u32 = 16;
    // arg2's low word: socket(2)'s protocol argument, truncated to int by the
    // kernel, holds the netlink protocol the verdict tail judges.
    const OFFSET_ARG2: u32 = 32;

    let load = |offset: u32| libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_ABS | libc::BPF_W) as u16,
        jt: 0,
        jf: 0,
        k: offset,
    };
    let jeq = |k: u32, jt: u8, jf: u8| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let ret = |action: u32| libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: action,
    };

    // The dispatch and verdict tail for one ABI, with the syscall number already loaded. Relative
    // jumps keep it correct wherever it is placed.
    let socket_verdict = |socket_nr: u32, socketpair_nr: u32| {
        // A plain family costs two instructions and the netlink entry four. The family refuse
        // return follows the entries, so `refuse_index` tells every refusal jump where to land.
        let netlink_entry_extra = if admitted.contains(&(libc::AF_NETLINK as u32)) {
            2
        } else {
            0
        };
        let refuse_index = 3 + 2 * admitted.len() + netlink_entry_extra;
        let total = refuse_index + 3;
        let mut tail = vec![
            // socket() -> load arg0; else -> check socketpair.
            jeq(socket_nr, 1, 0),
            // socketpair() -> load arg0; anything else jumps past the whole verdict tail to the
            // default allow.
            jeq(
                socketpair_nr,
                0,
                u8::try_from(total - 3).expect("seccomp jump offset fits u8"),
            ),
            // Load arg0 (the address family).
            load(OFFSET_ARG0),
        ];
        for family in admitted {
            if *family == libc::AF_NETLINK as u32 {
                let pos = tail.len();
                // No match skips the entry's remaining three instructions: a one-instruction skip
                // would compare the stale family against the route protocol.
                tail.push(jeq(*family, 0, 3));
                // Load arg2 (the netlink protocol).
                tail.push(load(OFFSET_ARG2));
                // route -> the allow return; other protocols -> the protocol refuse return, one
                // past the family refuse return.
                let jf =
                    u8::try_from(refuse_index + 1 - pos - 3).expect("seccomp jump offset fits u8");
                tail.push(jeq(libc::NETLINK_ROUTE as u32, 0, jf));
            } else {
                // A mismatch falls through to the next comparison, or to the refuse return.
                tail.push(jeq(*family, 0, 1));
            }
            tail.push(ret(allow_action));
        }
        tail.push(ret(refuse_action));
        tail.push(ret(proto_refuse_action));
        // The default allow for every syscall that creates no socket.
        tail.push(ret(allow_action));
        // The jump offsets assume AF_NETLINK appears at most once in `admitted` and is the only
        // protocol-gated family.
        debug_assert_eq!(tail.len(), total, "seccomp verdict tail length");
        tail
    };

    // `jt` and `jf` are the number of instructions to skip after the current one. Each ABI is
    // judged against its own syscall table, because one shared dispatch would let a compat
    // socket(AF_VSOCK) through as an unrelated native number.
    let mut native: Vec<libc::sock_filter> = vec![load(OFFSET_NR)];
    #[cfg(target_arch = "x86_64")]
    {
        // nr >= X32_SYSCALL_BIT -> kill: x32 ABI; else -> the socket verdict.
        native.push(libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        native.push(ret(kill_action));
    }
    // io_uring_setup() -> ENOSYS; else -> the socket verdict.
    native.push(jeq(SYS_IO_URING_SETUP as u32, 0, 1));
    native.push(ret(enosys_action));
    native.extend(socket_verdict(SYS_SOCKET as u32, SYS_SOCKETPAIR as u32));

    let mut compat: Vec<libc::sock_filter> = vec![
        load(OFFSET_NR),
        // io_uring_setup() -> ENOSYS; else -> the socketcall dispatch.
        jeq(COMPAT_SYS_IO_URING_SETUP, 0, 1),
        ret(enosys_action),
        // socketcall(2) -> load its call number; else -> the compat socket verdict.
        jeq(COMPAT_SYS_SOCKETCALL, 0, 5),
        load(OFFSET_ARG0),
        jeq(SOCKETCALL_SOCKET, 1, 0),
        jeq(SOCKETCALL_SOCKETPAIR, 0, 1),
        ret(enosys_action),
        ret(allow_action),
    ];
    compat.extend(socket_verdict(COMPAT_SYS_SOCKET, COMPAT_SYS_SOCKETPAIR));

    let mut filter: Vec<libc::sock_filter> = vec![
        load(OFFSET_ARCH),
        // native ABI -> native block (skip 2).
        jeq(AUDIT_ARCH, 2, 0),
        // compat ABI -> compat block (skip the kill and the native block).
        jeq(
            COMPAT_AUDIT_ARCH,
            u8::try_from(1 + native.len()).expect("seccomp jump offset fits u8"),
            0,
        ),
        ret(kill_action),
    ];
    filter.extend(native);
    filter.extend(compat);

    SocketFamilyFilter {
        program: filter,
        seal,
        refused_families: match seal {
            network::SocketSeal::Full => "every family but unix, inet, inet6, netlink route",
            network::SocketSeal::UnixOnly => "every family but unix",
            network::SocketSeal::ConfinedFamilies => {
                "every family but unix, inet, inet6, netlink route, packet"
            }
        },
    }
}

/// Installs a seccomp-BPF filter in this process after setting `PR_SET_NO_NEW_PRIVS`.
///
/// # Safety
///
/// `filter` must remain valid and immutable for the duration of this call.
/// The function is otherwise async-signal-safe and only uses libc syscalls.
#[cfg(target_os = "linux")]
pub unsafe fn install_socket_family_filter(filter: &SocketFamilyFilter) -> std::io::Result<()> {
    // SAFETY: prctl is async-signal-safe and the arguments are valid.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == -1 {
        return Err(std::io::Error::last_os_error());
    }

    let prog = libc::sock_fprog {
        len: filter.program.len() as u16,
        filter: filter.program.as_ptr().cast_mut(),
    };

    // SAFETY: syscall is async-signal-safe; the seccomp_set_mode_filter
    // arguments point at a valid sock_fprog whose filter bytes are pinned.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER as i64,
            0i64,
            &prog as *const libc::sock_fprog as i64,
        )
    };
    if rc == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Returns the built-in filter for the full `none` seal. It is also re-installed during `nsenter`
/// injection, because a process that joins the namespaces later does not inherit it.
#[cfg(target_os = "linux")]
#[must_use]
pub fn socket_family_filter_for_none_box() -> &'static SocketFamilyFilter {
    static FILTER: std::sync::OnceLock<SocketFamilyFilter> = std::sync::OnceLock::new();
    FILTER.get_or_init(|| build_socket_family_filter(network::SocketSeal::Full))
}

/// Returns the built-in confined-families filter: unix, inet, inet6, netlink (`NETLINK_ROUTE`
/// only) and packet are admitted, and every other family, `AF_VSOCK` included, is refused.
#[cfg(target_os = "linux")]
#[must_use]
pub fn socket_family_filter_for_confined_families() -> &'static SocketFamilyFilter {
    static FILTER: std::sync::OnceLock<SocketFamilyFilter> = std::sync::OnceLock::new();
    FILTER.get_or_init(|| build_socket_family_filter(network::SocketSeal::ConfinedFamilies))
}

/// Returns the built-in unix-only filter, which admits `AF_UNIX` alone. A `none` box runs under
/// it wherever it is not in a fresh network namespace (see [`SocketSeal::in_netns`]).
#[cfg(target_os = "linux")]
#[must_use]
pub fn socket_family_filter_for_unix_only() -> &'static SocketFamilyFilter {
    static FILTER: std::sync::OnceLock<SocketFamilyFilter> = std::sync::OnceLock::new();
    FILTER.get_or_init(|| build_socket_family_filter(network::SocketSeal::UnixOnly))
}

/// Returns the built-in socket-family filter for `seal`.
#[cfg(target_os = "linux")]
#[must_use]
pub fn socket_family_filter_for_seal(seal: network::SocketSeal) -> &'static SocketFamilyFilter {
    match seal {
        network::SocketSeal::Full => socket_family_filter_for_none_box(),
        network::SocketSeal::UnixOnly => socket_family_filter_for_unix_only(),
        network::SocketSeal::ConfinedFamilies => socket_family_filter_for_confined_families(),
    }
}

#[cfg(target_os = "linux")]
fn socket_family_filter_for_plan(
    plan: &network::NetPlan,
    fresh_netns: bool,
) -> &'static SocketFamilyFilter {
    socket_family_filter_for_seal(plan.seal().in_netns(fresh_netns))
}

/// Writes `<rootfs>/etc/hostname` with the box's host name unless the rootfs
/// already has one: before the launch, because the box's `/etc` is bound
/// read-only.
#[cfg(target_os = "linux")]
fn write_etc_hostname(rootfs: &Path, hostname: &str) -> Result<(), Error> {
    let etc_hostname = rootfs.join("etc").join("hostname");
    if !std::fs::exists(&etc_hostname)
        .map_err(|e| Error::IO("checking for /etc/hostname", etc_hostname.clone(), e))?
    {
        std::fs::write(&etc_hostname, format!("{hostname}\n"))
            .map_err(|e| Error::IO("writing /etc/hostname", etc_hostname.clone(), e))?;
    }
    Ok(())
}

/// The host's resolver is synthesized only if the rootfs has none. Named servers replace whatever
/// is there, unlinking first because the rootfs is a hardlink farm over the package cache.
#[cfg(target_os = "linux")]
fn write_resolv_conf(rootfs: &Path, resolver: &network::Resolver) -> Result<(), Error> {
    let etc_resolv = rootfs.join("etc").join("resolv.conf");
    match resolver {
        network::Resolver::None => Ok(()),
        network::Resolver::Host => {
            if fs::exists(&etc_resolv)
                .map_err(|e| Error::IO("checking for /etc/resolv.conf", etc_resolv.clone(), e))?
            {
                return Ok(());
            }
            common::synth_dns_config(rootfs)
                .map_err(|e| Error::IO("synthesizing /etc/resolv.conf", etc_resolv, e))
        }
        network::Resolver::Nameservers(servers) => {
            fs::create_dir_all(rootfs.join("etc"))
                .map_err(|e| Error::IO("creating /etc", rootfs.join("etc"), e))?;
            match fs::remove_file(&etc_resolv) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error::IO("replacing /etc/resolv.conf", etc_resolv, e)),
            }
            let body: String = servers
                .iter()
                .map(|s| format!("nameserver {s}\n"))
                .collect();
            fs::write(&etc_resolv, body)
                .map_err(|e| Error::IO("writing /etc/resolv.conf", etc_resolv, e))
        }
    }
}

/// Appends the plan's static entries to `<rootfs>/etc/hosts`, keeping what the rootfs ships. The
/// file is replaced rather than appended to in place, because the rootfs is a hardlink farm over
/// the package cache and an in-place append would write through the link.
///
/// With `strip_ipv6` set (see [`ipv6_disabled`]), the shipped IPv6 entries are dropped even when
/// the plan has no entries: a guest booted with `ipv6.disable=1` still has `localhost` mapped to
/// `::1` in its base image, and a program that binds that address fails with `EAFNOSUPPORT`.
///
/// Idempotent, because `new_container` runs once per invocation over the same rootfs. The rewrite
/// is atomic (temp file, then rename), and writers in this process are serialized across the whole
/// read-merge-rename, each with its own temp name.
#[cfg(target_os = "linux")]
fn write_hosts(rootfs: &Path, hosts: &[network::HostEntry], strip_ipv6: bool) -> Result<(), Error> {
    static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    if hosts.is_empty() && !strip_ipv6 {
        return Ok(());
    }
    // A poisoned lock leaves the file whole because the rename is atomic.
    let _guard = WRITE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let etc_hosts = rootfs.join("etc").join("hosts");
    let shipped = match fs::read(&etc_hosts) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(Error::IO("reading /etc/hosts", etc_hosts.clone(), e)),
    };
    let mut body = String::from_utf8_lossy(&shipped).into_owned();
    if strip_ipv6 {
        body = strip_ipv6_hosts_entries(&body);
    }
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    for entry in hosts {
        if hosts_entry_present(&body, entry) {
            continue;
        }
        body.push_str(&format!("{}\t{}\n", entry.address, entry.name));
    }
    if body.as_bytes() == shipped.as_slice() {
        return Ok(());
    }
    fs::create_dir_all(rootfs.join("etc"))
        .map_err(|e| Error::IO("creating /etc", rootfs.join("etc"), e))?;
    paths::replace::replace_file(&etc_hosts, body.as_bytes(), 0o644)
        .map_err(|e| Error::IO("writing /etc/hosts", etc_hosts, e.into_io_error()))
}

/// Whether the daemon's own network namespace has no IPv6 address configured. The file
/// `/proc/net/if_inet6` is absent when the kernel booted with `ipv6.disable=1` and empty when
/// sysctl turned IPv6 off. An unreadable `/proc` counts as disabled, since stripping only drops the
/// `::1` lines and keeps the IPv4 `localhost` mapping.
#[cfg(target_os = "linux")]
fn ipv6_disabled() -> bool {
    #[cfg(target_os = "linux")]
    {
        match fs::read("/proc/net/if_inet6") {
            Ok(data) => data.is_empty(),
            Err(_) => true,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Drops the lines of a hosts file `body` whose address is IPv6, zoned ones included, and the
/// `ip6-*` aliases on IPv4 lines. Comments, blank lines and other entries survive.
#[cfg(target_os = "linux")]
fn strip_ipv6_hosts_entries(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    for line in body.lines() {
        let (data, comment) = match line.find('#') {
            Some(i) => (&line[..i], Some(&line[i..])),
            None => (line, None),
        };
        let mut fields = data.split_whitespace();
        let Some(address) = fields.next() else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let bare = address.split_once('%').map_or(address, |(a, _)| a);
        if bare.parse::<std::net::Ipv6Addr>().is_ok() {
            continue;
        }
        let names: Vec<&str> = fields.collect();
        let kept: Vec<&str> = names
            .iter()
            .copied()
            .filter(|name| !name.to_ascii_lowercase().starts_with("ip6-"))
            .collect();
        if kept.len() == names.len() {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if kept.is_empty() {
            continue;
        }
        out.push_str(address);
        out.push('\t');
        out.push_str(&kept.join(" "));
        if let Some(comment) = comment {
            out.push(' ');
            out.push_str(comment);
        }
        out.push('\n');
    }
    out
}

/// Whether a line of `body` carries both the address and the name of `entry`.
#[cfg(target_os = "linux")]
fn hosts_entry_present(body: &str, entry: &network::HostEntry) -> bool {
    let address = entry.address.to_string();
    body.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.contains(&address.as_str()) && fields.contains(&entry.name.as_str())
    })
}

/// True, with the reason printed, when the suite runs inside a minimal box. A box has no IPv6 and
/// its seccomp filter and `NoNewPrivs` refuse the bind remounts, so tests of those host
/// capabilities skip there.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn skip_in_minimal_box(test: &str) -> bool {
    if std::env::var_os("MINIMAL_SESSION_NAME").is_none() {
        return false;
    }
    eprintln!(
        "skipping {test}: this suite runs inside a minimal box, which has no IPv6 and refuses \
         the nested mounts the test makes"
    );
    true
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn withheld_names_leave_the_command_environment() {
        const MOTD: &str = "eval \"$MINIMAL_MOTD\"";
        let defaults = [("PS1", super::SESSION_PS1), ("PROMPT_COMMAND", MOTD)];
        let env = std::collections::BTreeMap::from([
            ("PS1".to_string(), super::SESSION_PS1.to_string()),
            ("PROMPT_COMMAND".to_string(), MOTD.to_string()),
            ("TERM".to_string(), "xterm-256color".to_string()),
            ("HOME".to_string(), "/home/u".to_string()),
        ]);
        let kept = super::without_defaults(env.clone(), &defaults);
        assert_eq!(
            kept.keys().map(String::as_str).collect::<Vec<_>>(),
            ["HOME", "TERM"]
        );
        assert_eq!(super::without_defaults(env.clone(), &[]), env);

        let mut configured = env.clone();
        configured.insert("PS1".to_string(), "dev> ".to_string());
        configured.insert("PROMPT_COMMAND".to_string(), "history -a".to_string());
        assert_eq!(
            super::without_defaults(configured.clone(), &defaults),
            configured,
            "a configured PS1 and PROMPT_COMMAND reach the command"
        );
    }

    #[test]
    fn collision_winner_is_the_layer_whose_inode_the_rootfs_carries() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        let rootfs = tmp.path().join("rootfs");
        for layer in [&a, &b] {
            std::fs::create_dir_all(layer.join("usr/lib/node_modules/npm")).unwrap();
        }
        std::fs::write(
            a.join("usr/lib/node_modules/npm/package.json"),
            b"{\"v\":1}",
        )
        .unwrap();
        std::fs::write(
            b.join("usr/lib/node_modules/npm/package.json"),
            b"{\"v\":22}",
        )
        .unwrap();
        let mut counts = common::LinkCollisions::recording();
        super::hardlink_dir_contents_counted(&a, &rootfs, &mut counts).unwrap();
        super::hardlink_dir_contents_counted(&b, &rootfs, &mut counts).unwrap();
        assert_eq!(counts.differ, 1);
        let d = &counts.differing[0];
        assert_eq!(
            d.rel,
            std::path::Path::new("usr/lib/node_modules/npm/package.json")
        );
        assert_eq!(d.loser, b);
        assert_eq!(d.why, "different size");
        let layers = [a.clone(), b.clone()];
        assert_eq!(
            super::collision_winner(&rootfs, &layers, &d.rel),
            Some(a.as_path()),
            "the first-linked layer's inode is the one the rootfs carries"
        );
        assert_eq!(
            super::collision_winner(&rootfs, &layers, std::path::Path::new("usr/lib/none")),
            None
        );
    }

    #[test]
    fn collision_winner_of_a_copied_file_is_the_first_layer_that_ships_it() {
        let tmp = tempfile::tempdir().unwrap();
        let rel = std::path::Path::new("usr/share/man/man1/node.1");
        let [a, b, c] = ["a", "b", "c"].map(|name| tmp.path().join(name));
        let rootfs = tmp.path().join("rootfs");
        for dir in [&b, &c, &rootfs] {
            std::fs::create_dir_all(dir.join(rel.parent().unwrap())).unwrap();
        }
        std::fs::create_dir_all(a.join("usr")).unwrap();
        std::fs::write(b.join(rel), b".TH NODE 1 22").unwrap();
        std::fs::write(c.join(rel), b".TH NODE 1 20, another").unwrap();
        // the cross-filesystem branch of the link pass: a copy, not a link
        std::fs::copy(b.join(rel), rootfs.join(rel)).unwrap();
        let layers = [a.clone(), b.clone(), c.clone()];
        assert_eq!(
            super::collision_winner(&rootfs, &layers, rel),
            Some(b.as_path()),
            "the first layer to ship the path is the one whose copy stays"
        );

        std::fs::write(c.join(rel), b".TH NODE 1 22").unwrap();
        assert_eq!(
            super::collision_winner(&rootfs, &layers, rel),
            Some(b.as_path())
        );

        std::fs::write(rootfs.join(rel), b"placed by something else").unwrap();
        assert_eq!(super::collision_winner(&rootfs, &layers, rel), None);
    }

    #[test]
    fn collision_winner_of_an_unchecked_copy_names_no_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let rel = std::path::Path::new("usr/lib/libbig.so");
        let [a, b] = ["a", "b"].map(|name| tmp.path().join(name));
        let rootfs = tmp.path().join("rootfs");
        for dir in [&a, &b, &rootfs] {
            std::fs::create_dir_all(dir.join(rel.parent().unwrap())).unwrap();
        }
        // Sparse files well above the compare limit, so the test writes only a few bytes.
        let size = 64 << 20;
        std::fs::write(rootfs.join(rel), b"another source").unwrap();
        for dir in [&a, &b, &rootfs] {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(dir.join(rel))
                .unwrap()
                .set_len(size)
                .unwrap();
        }
        assert_eq!(
            common::link_collision(&a.join(rel), &rootfs.join(rel)),
            common::LinkCollision::Unchecked,
            "the comparison must reach the unchecked branch"
        );
        let layers = [a.clone(), b.clone()];
        assert_eq!(super::collision_winner(&rootfs, &layers, rel), None);
    }

    #[test]
    fn collision_winner_of_a_symlink_is_the_layer_whose_target_the_rootfs_carries() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        let rootfs = tmp.path().join("rootfs");
        for layer in [&a, &b] {
            std::fs::create_dir_all(layer.join("usr/bin")).unwrap();
        }
        symlink("python3.12", a.join("usr/bin/python3")).unwrap();
        symlink("python3.13", b.join("usr/bin/python3")).unwrap();
        let mut counts = common::LinkCollisions::recording();
        super::hardlink_dir_contents_counted(&a, &rootfs, &mut counts).unwrap();
        super::hardlink_dir_contents_counted(&b, &rootfs, &mut counts).unwrap();
        assert_eq!(counts.differ, 1);
        let d = &counts.differing[0];
        assert_eq!(d.rel, std::path::Path::new("usr/bin/python3"));
        assert_eq!(d.loser, b);
        assert_eq!(d.why, "another target");
        let layers = [a.clone(), b.clone()];
        assert_eq!(
            super::collision_winner(&rootfs, &layers, &d.rel),
            Some(a.as_path()),
            "the first-linked layer's target is the one the rootfs link carries"
        );
    }

    #[test]
    fn differing_paths_sum_up_by_layer_pair_with_bounded_examples() {
        let tmp = tempfile::tempdir().unwrap();
        let [gcc, runtime, bash, boot] =
            ["gcc", "gcc-runtime", "bash", "bash-bootstrap"].map(|n| tmp.path().join(n));
        let rootfs = tmp.path().join("rootfs");
        let libs = [
            "libgcc_s.so.1",
            "libstdc++.so",
            "libstdc++.so.6",
            "libgomp.so",
            "libgomp.so.1",
        ];
        for lib in libs {
            for (layer, body) in [(&gcc, "gcc's"), (&runtime, "the runtime's copy")] {
                let p = layer.join("usr/lib").join(lib);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, body).unwrap();
            }
        }
        for (layer, body) in [(&bash, "bash 5.3"), (&boot, "bootstrap bash")] {
            std::fs::create_dir_all(layer.join("usr/bin")).unwrap();
            std::fs::write(layer.join("usr/bin/bash"), body).unwrap();
            // Identical in both: counted as same, in no pair.
            std::fs::write(layer.join("usr/bin/bashbug"), "same").unwrap();
        }
        let layers = [gcc, runtime, bash, boot];
        let labels = [
            "gcc",
            "gcc-runtime[libgcc,libstdcpp]",
            "bash",
            "bash-bootstrap",
        ]
        .map(String::from);
        let mut c = common::LinkCollisions::recording();
        for layer in &layers {
            super::hardlink_dir_contents_counted(layer, &rootfs, &mut c).unwrap();
        }
        assert_eq!((c.differ, c.same), (6, 1));

        let pairs = super::differing_by_pair(&c, &layers, &labels, &rootfs);
        assert_eq!(pairs.len(), 2);
        assert_eq!(
            (
                pairs[0].winner.as_str(),
                pairs[0].loser.as_str(),
                pairs[0].count
            ),
            ("gcc", "gcc-runtime[libgcc,libstdcpp]", 5)
        );
        assert_eq!(pairs[0].examples.len(), super::PAIR_EXAMPLES);
        for e in &pairs[0].examples {
            assert!(
                e.starts_with("usr/lib"),
                "{e:?} is one of the pair's own paths"
            );
        }
        assert_eq!(
            (
                pairs[1].winner.as_str(),
                pairs[1].loser.as_str(),
                pairs[1].count
            ),
            ("bash", "bash-bootstrap", 1)
        );
        assert_eq!(pairs[1].examples, [std::path::Path::new("usr/bin/bash")]);

        let line = super::format_collision_pairs(&pairs);
        assert!(
            line.starts_with("gcc over gcc-runtime[libgcc,libstdcpp]: 5 (usr/lib/"),
            "{line}"
        );
        assert!(
            line.ends_with(", ...); bash over bash-bootstrap: 1 (usr/bin/bash)"),
            "{line}"
        );
        assert!(!line.contains("more pairs"), "{line}");
    }

    #[test]
    fn the_pair_summary_names_a_bounded_number_of_pairs() {
        let pairs: Vec<super::CollisionPair> = (0..super::PAIRS_SHOWN + 3)
            .map(|i| super::CollisionPair {
                winner: format!("w{i}"),
                loser: format!("l{i}"),
                count: 1,
                examples: vec![std::path::PathBuf::from(format!("p{i}"))],
            })
            .collect();
        let line = super::format_collision_pairs(&pairs);
        assert_eq!(line.matches(" over ").count(), super::PAIRS_SHOWN, "{line}");
        assert!(line.ends_with("; and 3 more pairs"), "{line}");
    }

    use super::*;

    #[test]
    fn a_refused_leaf_join_carries_a_hint_and_other_errors_do_not() {
        for errno in [13, 1] {
            let hint = classifier::join_refusal_hint(&std::io::Error::from_raw_os_error(errno))
                .expect("a refusal is explained");
            assert!(
                hint.contains("closest cgroup the two share"),
                "the hint names the rule the kernel applied: {hint}"
            );
        }
        for errno in [2, 16, 22] {
            assert_eq!(
                classifier::join_refusal_hint(&std::io::Error::from_raw_os_error(errno)),
                None,
                "errno {errno} is not a refusal"
            );
        }
    }

    #[test]
    fn stage_file_copy_uses_the_given_name_not_the_source_name() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("a.patch");
        fs::write(&src, b"payload").unwrap();
        let build = tmp.path().join("build");
        fs::create_dir(&build).unwrap();
        stage_file_copy(&build, &src, std::ffi::OsStr::new("link.patch")).unwrap();
        assert_eq!(fs::read(build.join("link.patch")).unwrap(), b"payload");
        assert!(
            !build.join("a.patch").exists(),
            "staged under the source's name"
        );
        stage_file_copy(&build, &src, std::ffi::OsStr::new("a.patch")).unwrap();
        assert_eq!(fs::read(build.join("a.patch")).unwrap(), b"payload");
    }

    #[test]
    fn stage_file_copy_refuses_a_name_that_is_not_one_file_name() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("a.patch");
        fs::write(&src, b"payload").unwrap();
        let build = tmp.path().join("build");
        fs::create_dir(&build).unwrap();
        for name in ["../out.patch", "sub/out.patch", "/out.patch", "..", ".", ""] {
            let refused = stage_file_copy(&build, &src, std::ffi::OsStr::new(name));
            assert!(
                matches!(refused, Err(Error::IO("copying input file", _, _))),
                "{name:?} was not refused: {refused:?}"
            );
        }
        assert!(!tmp.path().join("out.patch").exists());
        assert_eq!(
            fs::read_dir(&build).unwrap().count(),
            0,
            "something was staged"
        );
    }

    #[test]
    fn copy_input_file_copies_bytes_and_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src.tar.gz");
        fs::write(&src, b"payload").unwrap();
        fs::set_permissions(&src, Permissions::from_mode(0o640)).unwrap();
        let dest = tmp.path().join("dest.tar.gz");
        assert!(copy_input_file(&src, &dest).unwrap());
        assert_eq!(fs::read(&dest).unwrap(), b"payload");
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn copy_input_file_never_writes_through_an_existing_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("cached-from-a-dep");
        fs::write(&shared, b"shared bytes").unwrap();
        let dest = tmp.path().join("build-dest");
        fs::hard_link(&shared, &dest).unwrap();
        let src = tmp.path().join("other-source");
        fs::write(&src, b"other").unwrap();
        assert!(!copy_input_file(&src, &dest).unwrap());
        assert_eq!(fs::read(&shared).unwrap(), b"shared bytes");
        assert_eq!(fs::read(&dest).unwrap(), b"shared bytes");
    }
    use config::{Config, SandboxMapped};

    #[test]
    fn daemon_apparmor_remedy_names_finalize_install_and_this_binary() {
        let remedy = UsernsRestriction::ApparmorUnconfined.remedy(RemedyTarget::Daemon {
            bin: "/home/me/src/minimal/target/debug/minimald",
        });
        assert_eq!(
            remedy,
            "Finish the install to allow it for Minimal only: min finalize-install   (see what \
             it changes first: min finalize-install --show). The profile takes effect when the \
             daemon next starts: run min host stop <host>, then your command again.\n\
             A daemon built from source is not covered: attach the profile to this binary \
             instead, from a checkout: sudo scripts/install-apparmor-profile.sh --path \
             /home/me/src/minimal/target/debug/minimald, then the same restart."
        );
        let spaced = UsernsRestriction::ApparmorUnconfined.remedy(RemedyTarget::Daemon {
            bin: "/opt/my tools/minimald",
        });
        assert!(
            spaced.contains("--path '/opt/my tools/minimald', then"),
            "a path with a space is one shell word: {spaced}"
        );
    }

    #[test]
    fn mip_apparmor_remedy_quotes_paths_with_spaces() {
        let remedy = UsernsRestriction::ApparmorUnconfined.remedy(RemedyTarget::Mip {
            bin: "/opt/my tools/mip",
            data_dir: "/home/me/.local/share/minimal",
        });
        assert!(
            remedy.contains(
                "sudo bash /home/me/.local/share/minimal/apparmor/install-apparmor-profile.sh \
                 --path '/opt/my tools/mip' (from a checkout: \
                 sudo scripts/install-apparmor-profile.sh --path '/opt/my tools/mip')."
            ),
            "paths with spaces are single-quoted, plain ones bare: {remedy}"
        );

        let plain = UsernsRestriction::ApparmorUnconfined.remedy(RemedyTarget::Mip {
            bin: "/usr/local/bin/mip",
            data_dir: "/usr/local/share/minimal",
        });
        assert!(
            plain.contains("--path /usr/local/bin/mip (from a checkout"),
            "a plain path is not quoted: {plain}"
        );

        let spaced_dir = UsernsRestriction::ApparmorUnconfined.remedy(RemedyTarget::Mip {
            bin: "/usr/local/bin/mip",
            data_dir: "/home/me/My Data/minimal",
        });
        assert!(
            spaced_dir.contains(
                "sudo bash '/home/me/My Data/minimal/apparmor/install-apparmor-profile.sh' \
                 --path /usr/local/bin/mip (from a checkout"
            ),
            "a data dir with a space is one shell word: {spaced_dir}"
        );
    }

    // /proc is mounted nosuid,nodev on essentially every Linux distro. NOEXEC is not universal,
    // so it is not asserted.
    #[cfg(target_os = "linux")]
    #[test]
    fn locked_mount_flags_reads_proc_flags() {
        let opts = locked_mount_flags(Path::new("/proc"));
        assert!(opts.contains(hakoniwa::MountOptions::NOSUID));
        assert!(opts.contains(hakoniwa::MountOptions::NODEV));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn locked_mount_flags_empty_on_statfs_failure() {
        let opts = locked_mount_flags(Path::new("/nonexistent-path-for-statfs-test"));
        assert!(opts.is_empty());
    }

    #[derive(Debug, Default)]
    struct Recorder {
        events: std::sync::Mutex<Vec<&'static str>>,
        attach_fails: bool,
    }

    impl Recorder {
        fn events(&self) -> Vec<&'static str> {
            self.events.lock().unwrap().clone()
        }
        fn push(&self, e: &'static str) {
            self.events.lock().unwrap().push(e);
        }
    }

    impl network::Network for Recorder {
        fn plan(&self) -> network::PlanFuture<'_> {
            self.push("plan");
            Box::pin(std::future::ready(Ok(network::NetPlan::isolated())))
        }
        fn attach(&self, spawned: network::Spawned) -> network::AttachFuture<'_> {
            self.push("attach");
            if self.attach_fails {
                return Box::pin(std::future::ready(Err(network::NetworkError::new(
                    std::io::Error::other("attach refused"),
                ))));
            }
            drop(spawned);
            Box::pin(std::future::ready(Ok(network::noop_guard())))
        }
        fn abandon(&self) -> network::AbandonFuture<'_> {
            self.push("abandon");
            Box::pin(std::future::ready(()))
        }
    }

    fn planned_with(rec: &std::sync::Arc<Recorder>) -> PlannedLaunch {
        PlannedLaunch {
            network: rec.clone(),
            plan: network::NetPlan::isolated(),
            owed: true,
        }
    }

    #[tokio::test]
    async fn network_phases_run_in_order() {
        let rec = std::sync::Arc::new(Recorder::default());
        let planned = PlannedLaunch::begin(rec.clone()).await.expect("planning");
        assert_eq!(rec.events(), vec!["plan"]);
        assert!(
            planned.plan().isolates_netns(),
            "the provider's plan is carried forward"
        );

        let guard = planned.attach(network::Spawned::new(4242)).await.unwrap();
        assert_eq!(rec.events(), vec!["plan", "attach"]);
        guard.teardown().await;
    }

    #[tokio::test]
    async fn abandoned_launch_releases_the_plan() {
        let rec = std::sync::Arc::new(Recorder::default());
        rec.push("plan");
        planned_with(&rec).abandon().await;
        // The explicit abandon consumes the launch; its drop must not release again.
        assert_eq!(rec.events(), vec!["plan", "abandon"]);

        let rec = std::sync::Arc::new(Recorder {
            events: std::sync::Mutex::new(vec!["plan"]),
            attach_fails: true,
        });
        assert!(
            planned_with(&rec)
                .attach(network::Spawned::new(1))
                .await
                .is_err()
        );
        tokio::task::yield_now().await;
        assert_eq!(
            rec.events(),
            vec!["plan", "attach", "abandon"],
            "a failed attach must still release the plan"
        );
    }

    #[tokio::test]
    async fn a_process_that_ended_during_attach_is_no_attach_failure() {
        let failing = || {
            std::sync::Arc::new(Recorder {
                events: std::sync::Mutex::new(vec!["plan"]),
                attach_fails: true,
            })
        };
        let rec = failing();
        let attached = planned_with(&rec)
            .attach_unless_ended(network::Spawned::new(1), || true)
            .await;
        assert!(matches!(attached, Ok(None)));
        assert_eq!(rec.events(), vec!["plan", "attach", "abandon"]);

        let rec = failing();
        let attached = planned_with(&rec)
            .attach_unless_ended(network::Spawned::new(1), || false)
            .await;
        assert!(attached.is_err(), "the process still runs");

        let rec = std::sync::Arc::new(Recorder::default());
        let attached = planned_with(&rec)
            .attach_unless_ended(network::Spawned::new(1), || {
                panic!("a good attach never asks")
            })
            .await;
        assert!(matches!(attached, Ok(Some(_))));
    }

    #[tokio::test]
    async fn cancelled_launch_releases_the_plan() {
        let rec = std::sync::Arc::new(Recorder::default());
        rec.push("plan");
        drop(planned_with(&rec));
        tokio::task::yield_now().await;
        assert_eq!(rec.events(), vec!["plan", "abandon"]);
    }

    #[test]
    fn the_tap_descriptor_goes_to_the_provider_once() {
        use std::os::fd::AsRawFd as _;
        let (read_end, _write_end) = std::io::pipe().expect("pipe");
        let fd = std::os::fd::OwnedFd::from(read_end);
        let raw = fd.as_raw_fd();

        let mut spawned = network::Spawned::new(7).with_tap_fd(fd);
        assert_eq!(spawned.take_tap_fd().expect("first take").as_raw_fd(), raw);
        assert!(
            spawned.take_tap_fd().is_none(),
            "a second take gets nothing"
        );
        assert!(network::Spawned::new(7).take_tap_fd().is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn both_spawn_paths_apply_the_network() {
        let recorder = std::sync::Arc::new(Recorder::default());
        let (_tmp, base) = make_base_with_synth();
        let config = Config::new("test-both-paths")
            .with_network(recorder.clone() as std::sync::Arc<dyn network::Network>);
        let sandbox = Sandbox::new(base, config, ()).unwrap();

        let from_invocation = sandbox.plan_launch().await.expect("plan");
        let from_caller = PlannedLaunch::begin(recorder.clone()).await.expect("plan");
        assert_eq!(
            recorder.events(),
            vec!["plan", "plan"],
            "each path asks once"
        );
        assert_eq!(from_invocation.plan(), from_caller.plan());
        from_invocation.abandon().await;
        from_caller.abandon().await;
        assert_eq!(
            recorder.events(),
            vec!["plan", "plan", "abandon", "abandon"]
        );

        let (_tmp, base) = make_base_with_synth();
        let config = Config::new("test-both-paths-bare").with_plan(network::NetPlan::isolated());
        let sandbox = Sandbox::new(base, config, ()).unwrap();
        let from_invocation = sandbox.plan_launch().await.expect("plan");
        let from_caller = PlannedLaunch::begin(std::sync::Arc::new(sandbox.built_in_plan()))
            .await
            .expect("plan");
        assert!(from_invocation.plan().isolates_netns());
        assert_eq!(from_invocation.plan(), from_caller.plan());
    }

    fn tap_spec() -> network::TapSpec {
        network::TapSpec {
            address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            netmask: std::net::Ipv4Addr::new(255, 255, 0, 0),
            gateway: std::net::Ipv4Addr::new(100, 64, 0, 1),
            mtu: 1500,
        }
    }

    #[test]
    fn a_tap_plan_always_isolates() {
        assert!(network::NetPlan::isolated_with_tap(tap_spec()).isolates_netns());
        assert!(
            network::NetPlan::isolated_with_tap(tap_spec())
                .with_resolver(network::Resolver::Host)
                .isolates_netns()
        );
        assert!(network::NetPlan::host().tap().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_mode_bounds_the_network_access() {
        let plan_for = |plan, dns| {
            let mut cfg = Config::new("t").with_plan(plan);
            cfg.setup_dns_config = dns;
            plan_from_config(&cfg)
        };

        let host = plan_for(network::NetPlan::host(), true);
        assert!(!host.isolates_netns() && host.tap().is_none());
        assert_eq!(host.resolver(), &network::Resolver::Host);
        assert_eq!(
            plan_for(network::NetPlan::host(), false).resolver(),
            &network::Resolver::None
        );

        let isolated = plan_for(network::NetPlan::isolated(), false);
        assert!(isolated.isolates_netns() && isolated.tap().is_none());
        assert_eq!(isolated.resolver(), &network::Resolver::None);

        let named = network::Resolver::Nameservers(vec![std::net::Ipv4Addr::new(100, 64, 0, 1)]);
        let own_ip = network::NetPlan::isolated_with_tap(tap_spec()).with_resolver(named.clone());
        assert_eq!(plan_for(own_ip, true).resolver(), &named);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_plan_names_the_resolver_the_rootfs_gets() {
        let tmp = tempfile::TempDir::new().unwrap();
        let rootfs = tmp.path();
        let resolv = rootfs.join("etc").join("resolv.conf");
        fs::create_dir_all(rootfs.join("etc")).unwrap();

        write_resolv_conf(rootfs, &network::Resolver::None).unwrap();
        assert!(!resolv.exists(), "None must write nothing");

        write_resolv_conf(rootfs, &network::Resolver::Host).unwrap();
        assert!(resolv.exists(), "Host must synthesize a resolver");

        fs::write(&resolv, "nameserver 192.0.2.1\n").unwrap();
        write_resolv_conf(rootfs, &network::Resolver::Host).unwrap();
        assert_eq!(
            fs::read_to_string(&resolv).unwrap(),
            "nameserver 192.0.2.1\n",
            "Host must not replace a resolver the rootfs already has"
        );

        let switch = std::net::Ipv4Addr::new(100, 64, 0, 1);
        write_resolv_conf(rootfs, &network::Resolver::Nameservers(vec![switch])).unwrap();
        assert_eq!(
            fs::read_to_string(&resolv).unwrap(),
            "nameserver 100.64.0.1\n",
            "named servers must replace what is there"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hosts_entry_names_host_min_internal() {
        let plan = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(network::HostNet.plan())
            .expect("HostNet plans do not fail");
        let hosts = plan.hosts();
        assert_eq!(
            hosts.len(),
            1,
            "the native host-address plan carries one entry"
        );
        assert_eq!(hosts[0].name, network::HOST_MIN_INTERNAL);
        assert_eq!(hosts[0].address, std::net::Ipv4Addr::LOCALHOST);

        let tmp = tempfile::TempDir::new().unwrap();
        let rootfs = tmp.path();
        let etc_hosts = rootfs.join("etc").join("hosts");
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        let cache = tmp.path().join("package-etc-hosts");
        fs::write(&cache, "127.0.0.1\tlocalhost\n").unwrap();
        fs::hard_link(&cache, &etc_hosts).unwrap();

        write_hosts(rootfs, hosts, false).unwrap();
        assert_eq!(
            fs::read_to_string(&etc_hosts).unwrap(),
            "127.0.0.1\tlocalhost\n127.0.0.1\thost.min.internal\n",
            "shipped content kept, entry appended"
        );
        write_hosts(rootfs, hosts, false).unwrap();
        assert_eq!(
            fs::read_to_string(&etc_hosts).unwrap(),
            "127.0.0.1\tlocalhost\n127.0.0.1\thost.min.internal\n",
            "a repeat write does not grow the file a line per invocation"
        );
        assert_eq!(
            fs::read_to_string(&cache).unwrap(),
            "127.0.0.1\tlocalhost\n",
            "the package cache file must be untouched"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strip_ipv6_hosts_entries_drops_only_ipv6() {
        let shipped = "\
127.0.0.1\tlocalhost
::1\tlocalhost ip6-localhost ip6-loopback
ff02::1\tip6-allnodes
ff02::2\tip6-allrouters
# a comment

127.0.1.1\thostname
";
        let stripped = strip_ipv6_hosts_entries(shipped);
        assert_eq!(
            stripped, "127.0.0.1\tlocalhost\n# a comment\n\n127.0.1.1\thostname\n",
            "IPv6 entries removed, IPv4 entries, blank lines and comments kept"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strip_ipv6_hosts_entries_drops_bare_v6_addresses() {
        let shipped = "127.0.0.1 localhost\n::1 localhost\nfe80::1%eth0 link\n";
        assert_eq!(
            strip_ipv6_hosts_entries(shipped),
            "127.0.0.1 localhost\n",
            "every IPv6-addressed line is dropped"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strip_ipv6_hosts_entries_keeps_ipv4_names_beside_ip6_aliases() {
        let shipped = "127.0.0.1 localhost ip6-localhost # loopback\n127.0.0.2 ip6-only\n";
        assert_eq!(
            strip_ipv6_hosts_entries(shipped),
            "127.0.0.1\tlocalhost # loopback\n",
            "only the ip6-* alias is removed; a line left without names goes"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_hosts_strips_ipv6_without_plan_entries() {
        let tmp = tempfile::TempDir::new().unwrap();
        let rootfs = tmp.path();
        let etc_hosts = rootfs.join("etc").join("hosts");
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        let cache = tmp.path().join("package-etc-hosts");
        fs::write(&cache, "127.0.0.1\tlocalhost\n::1\tlocalhost\n").unwrap();
        fs::hard_link(&cache, &etc_hosts).unwrap();

        write_hosts(rootfs, &[], false).unwrap();
        assert_eq!(
            fs::read_to_string(&etc_hosts).unwrap(),
            "127.0.0.1\tlocalhost\n::1\tlocalhost\n",
            "with IPv6 available, an empty plan leaves the file alone"
        );

        write_hosts(rootfs, &[], true).unwrap();
        assert_eq!(
            fs::read_to_string(&etc_hosts).unwrap(),
            "127.0.0.1\tlocalhost\n",
            "with no IPv6 stack, the shipped ::1 entry is stripped"
        );
        assert_eq!(
            fs::read_to_string(&cache).unwrap(),
            "127.0.0.1\tlocalhost\n::1\tlocalhost\n",
            "the package cache file must be untouched"
        );

        let empty = tempfile::TempDir::new().unwrap();
        write_hosts(empty.path(), &[], true).unwrap();
        assert!(
            !empty.path().join("etc").join("hosts").exists(),
            "an absent file with nothing to write stays absent"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_hosts_concurrent_writers_lose_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        let rootfs = tmp.path().to_path_buf();
        let etc_hosts = rootfs.join("etc").join("hosts");
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        fs::write(&etc_hosts, "127.0.0.1\tlocalhost\n").unwrap();

        let writers: Vec<_> = (0..16u8)
            .map(|i| {
                let rootfs = rootfs.clone();
                std::thread::spawn(move || {
                    let entry = network::HostEntry {
                        name: format!("box{i}.min.internal"),
                        address: std::net::Ipv4Addr::new(10, 0, 0, i),
                    };
                    write_hosts(&rootfs, &[entry], false)
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap().expect("no writer fails");
        }

        let body = fs::read_to_string(&etc_hosts).unwrap();
        assert!(body.starts_with("127.0.0.1\tlocalhost\n"), "{body}");
        for i in 0..16u8 {
            assert!(
                body.contains(&format!("10.0.0.{i}\tbox{i}.min.internal\n")),
                "entry {i} missing: {body}"
            );
        }
        let leftovers: Vec<_> = fs::read_dir(rootfs.join("etc"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n != "hosts")
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_namespace_support_fails_closed() {
        let err = isolation_decision(&network::NetPlan::isolated(), false)
            .expect_err("an isolating plan on a host without namespaces must fail");
        assert!(
            matches!(
                err,
                Error::Execution(ExecutionError::NetworkIsolationUnavailable)
            ),
            "expected NetworkIsolationUnavailable, got {err:?}"
        );
        assert!(
            isolation_decision(&network::NetPlan::isolated_with_tap(tap_spec()), false,).is_err()
        );
        assert!(!isolation_decision(&network::NetPlan::host(), false).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userns_restricted_and_unconfined_is_diagnosed() {
        let got = userns_restriction_from(
            Some("15000\n".into()),
            Some("1\n".into()),
            false,
            Some("unconfined\n"),
        );
        assert_eq!(got, Some(UsernsRestriction::ApparmorUnconfined));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userns_restricted_but_confined_is_clear() {
        let got = userns_restriction_from(
            Some("15000\n".into()),
            Some("1\n".into()),
            false,
            Some("minimald (unconfined)\n"),
        );
        assert_eq!(got, None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userns_restricted_but_root_is_clear() {
        let got = userns_restriction_from(
            Some("15000\n".into()),
            Some("1\n".into()),
            true,
            Some("unconfined\n"),
        );
        assert_eq!(got, None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userns_unrestricted_is_clear() {
        for sysctl in [Some("0\n".to_string()), None] {
            let got = userns_restriction_from(
                Some("15000\n".into()),
                sysctl,
                false,
                Some("unconfined\n"),
            );
            assert_eq!(got, None);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userns_zero_or_missing_quota_is_disabled() {
        for quota in [Some("0\n".to_string()), None] {
            let got = userns_restriction_from(quota, Some("0\n".into()), true, None);
            assert_eq!(got, Some(UsernsRestriction::Disabled));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userns_restricted_with_unreadable_label_is_diagnosed() {
        let got = userns_restriction_from(Some("15000\n".into()), Some("1\n".into()), false, None);
        assert_eq!(got, Some(UsernsRestriction::ApparmorUnconfined));
    }

    #[cfg(target_os = "linux")]
    const CWD_PROBE_C: &str = r#"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char dir[4096];
    if (!getcwd(dir, sizeof dir)) return 2;
    printf("cwd:%s\n", dir);
    fflush(stdout);
    if (argc > 1 && strcmp(argv[1], "stdin") == 0) {
        char buf[4096];
        ssize_t n;
        while ((n = read(0, buf, sizeof buf)) > 0) fwrite(buf, 1, (size_t)n, stdout);
    }
    return 0;
}
"#;

    /// A directory that can hold a sandbox: one that is not `nodev` or
    /// `noexec`, since the sandbox remounts its rootfs and runs from it.
    #[cfg(target_os = "linux")]
    pub(crate) fn sandbox_base_dir() -> Option<PathBuf> {
        use nix::sys::statvfs::{FsFlags, statvfs};
        let target_tmp = std::env::var_os("CARGO_TARGET_DIR")
            .map(|dir| PathBuf::from(dir).join("tmp"))
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp"));
        let _ = fs::create_dir_all(&target_tmp);
        [
            std::env::temp_dir(),
            PathBuf::from("/var/tmp"),
            PathBuf::from("/run"),
            PathBuf::from("/state"),
            target_tmp,
        ]
        .into_iter()
        .find(|dir| {
            tempfile::tempdir_in(dir).is_ok()
                && statvfs(dir).is_ok_and(|st| {
                    !st.flags()
                        .intersects(FsFlags::ST_NODEV | FsFlags::ST_NOEXEC)
                })
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn run_with_cancel_starts_in_the_given_dir_on_each_built_command() {
        let container = hakoniwa::Container::new();
        let given = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let slot_saw = given.clone();
        let mut stdin: Option<StdinSlot> = Some(Box::new(move |mut pipe: fs::File| {
            pipe.write_all(b"from the slot\n")?;
            slot_saw.lock().unwrap().extend_from_slice(b"called");
            Ok(())
        }));

        let mut first = container.command("/usr/bin/probe");
        let first_slot = apply_run_options(&mut first, Some("/start/here"), &mut stdin);
        let mut second = container.command("/usr/bin/probe");
        let second_slot = apply_run_options(&mut second, Some("/start/here"), &mut stdin);

        assert_eq!(first.get_current_dir(), Some(Path::new("/start/here")));
        assert_eq!(second.get_current_dir(), Some(Path::new("/start/here")));
        assert!(
            second_slot.is_none(),
            "a later invocation gets no stdin slot"
        );
        assert!(
            stdin.is_none(),
            "the run keeps no slot after the first command"
        );

        let pipe = tempfile::tempfile().unwrap();
        first_slot.expect("the first invocation gets the slot")(pipe)
            .expect("the slot takes the pipe");
        assert_eq!(
            &*given.lock().unwrap(),
            b"called",
            "it is the caller's slot"
        );

        let mut plain = container.command("/usr/bin/probe");
        let mut none: Option<StdinSlot> = None;
        assert!(apply_run_options(&mut plain, None, &mut none).is_none());
        assert_eq!(
            plain.get_current_dir(),
            None,
            "no dir keeps the sandbox's own"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_with_cancel_starts_in_the_given_dir() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping run_with_cancel_starts_in_the_given_dir: this host denies the \
                 unprivileged user namespace every sandbox starts by unsharing: {reason}"
            );
            return;
        }
        let Some(base_dir) = sandbox_base_dir() else {
            eprintln!("no directory on this host can hold a sandbox — skipping");
            return;
        };
        let base = tempfile::tempdir_in(&base_dir).unwrap();
        let src = base.path().join("probe.c");
        fs::write(&src, CWD_PROBE_C).unwrap();
        let rootfs = base.path().join("rootfs-src");
        let usr_bin = rootfs.join("usr").join("bin");
        fs::create_dir_all(&usr_bin).unwrap();
        fs::create_dir_all(rootfs.join("usr").join("lib")).unwrap();
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        fs::create_dir_all(rootfs.join("start").join("here")).unwrap();
        match std::process::Command::new("gcc")
            .args(["-static", "-o"])
            .arg(usr_bin.join("probe"))
            .arg(&src)
            .status()
        {
            Ok(status) => assert!(status.success(), "gcc failed: {status:?}"),
            Err(e) => {
                eprintln!("no gcc to build the probe with — skipping: {e}");
                return;
            }
        }

        let mut sandbox = Config::new("cwd-probe")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_plan(network::NetPlan::isolated())
            .build(base.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");

        let given = std::sync::Arc::new(std::sync::Mutex::new(false));
        let slot_saw = given.clone();
        let options = RunOptions {
            current_dir: Some("/start/here".to_string()),
            stdin: Some(Box::new(move |mut pipe: fs::File| {
                *slot_saw.lock().unwrap() = true;
                pipe.write_all(b"from the slot\n")
            })),
            ..RunOptions::default()
        };
        let invocation = |arg: &str| Invocation {
            executable: "/usr/bin/probe".to_string(),
            args: vec![arg.to_string()],
            envs: Default::default(),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        sandbox
            .run_with_cancel(
                vec![invocation("stdin"), invocation("stdin")],
                Some(&mut out),
                Some(&mut err),
                options,
            )
            .await
            .expect("the run passes");

        assert!(*given.lock().unwrap(), "the slot gets the stdin pipe");
        assert_eq!(
            String::from_utf8_lossy(&out),
            "cwd:/start/here\nfrom the slot\ncwd:/start/here\n",
            "both invocations start in the given dir, and only the first reads the slot's \
             stdin; stderr: {}",
            String::from_utf8_lossy(&err),
        );

        let mut out = Vec::new();
        sandbox
            .run_with_cancel(
                vec![invocation("none")],
                Some(&mut out),
                None::<Vec<u8>>,
                tokio_util::sync::CancellationToken::new(),
            )
            .await
            .expect("the run passes");
        assert!(
            !String::from_utf8_lossy(&out).contains("/start/here"),
            "a run without a dir keeps the sandbox's own: {}",
            String::from_utf8_lossy(&out),
        );

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u32, bool)>::new()));
        let (hook_seen, dropped) = (seen.clone(), std::sync::Arc::new(()));
        let held = dropped.clone();
        let options = RunOptions {
            on_spawn: Some(Box::new(move |pid| {
                let overlapping = std::sync::Arc::strong_count(&held) > 2;
                hook_seen.lock().unwrap().push((pid, overlapping));
                Ok(Box::new(held.clone()) as Box<dyn std::any::Any + Send>)
            })),
            ..RunOptions::default()
        };
        sandbox
            .run_with_cancel(
                vec![invocation("none"), invocation("none")],
                None::<Vec<u8>>,
                None::<Vec<u8>>,
                options,
            )
            .await
            .expect("the run passes");
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "the hook sees both invocations: {seen:?}");
        assert!(seen.iter().all(|(pid, _)| *pid > 0));
        assert!(
            seen.iter().all(|(_, overlapping)| !overlapping),
            "each invocation's held value is dropped before the next starts: {seen:?}"
        );
        assert_eq!(
            std::sync::Arc::strong_count(&dropped),
            1,
            "nothing the hook returned outlives the run"
        );

        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let options = RunOptions {
            on_spawn: Some(Box::new(move |_pid| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(std::io::Error::other("refused"))
            })),
            ..RunOptions::default()
        };
        let mut out = Vec::new();
        let refused = sandbox
            .run_with_cancel(
                vec![invocation("none"), invocation("none")],
                Some(&mut out),
                None::<Vec<u8>>,
                options,
            )
            .await;
        assert!(refused.is_err(), "a refused spawn fails the run");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "no invocation starts after the refused one"
        );
    }

    #[cfg(target_os = "linux")]
    #[derive(Debug)]
    struct TeardownProbe {
        live: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        seen: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
    }

    #[cfg(target_os = "linux")]
    struct LiveRecord(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    #[cfg(target_os = "linux")]
    impl Drop for LiveRecord {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(target_os = "linux")]
    impl network::Network for TeardownProbe {
        fn plan(&self) -> network::PlanFuture<'_> {
            Box::pin(std::future::ready(Ok(network::NetPlan::isolated())))
        }
        fn attach(&self, spawned: network::Spawned) -> network::AttachFuture<'_> {
            drop(spawned);
            struct Guard {
                live: std::sync::Arc<std::sync::atomic::AtomicUsize>,
                seen: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
            }
            impl network::NetGuard for Guard {
                fn teardown(
                    self: Box<Self>,
                ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
                {
                    let released = self.live.load(std::sync::atomic::Ordering::SeqCst) == 0;
                    self.seen.lock().unwrap().push(released);
                    Box::pin(std::future::ready(()))
                }
            }
            Box::pin(std::future::ready(Ok(Box::new(Guard {
                live: self.live.clone(),
                seen: self.seen.clone(),
            })
                as Box<dyn network::NetGuard>)))
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reaped_invocation_leaves_no_record_before_its_teardown() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping a_reaped_invocation_leaves_no_record_before_its_teardown: this host \
                 denies the unprivileged user namespace every sandbox starts by unsharing: \
                 {reason}"
            );
            return;
        }
        let Some(base_dir) = sandbox_base_dir() else {
            eprintln!("no directory on this host can hold a sandbox — skipping");
            return;
        };
        let base = tempfile::tempdir_in(&base_dir).unwrap();
        let src = base.path().join("probe.c");
        fs::write(&src, CWD_PROBE_C).unwrap();
        let rootfs = base.path().join("rootfs-src");
        let usr_bin = rootfs.join("usr").join("bin");
        fs::create_dir_all(&usr_bin).unwrap();
        fs::create_dir_all(rootfs.join("usr").join("lib")).unwrap();
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        match std::process::Command::new("gcc")
            .args(["-static", "-o"])
            .arg(usr_bin.join("probe"))
            .arg(&src)
            .status()
        {
            Ok(status) => assert!(status.success(), "gcc failed: {status:?}"),
            Err(e) => {
                eprintln!("no gcc to build the probe with — skipping: {e}");
                return;
            }
        }

        let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let probe = TeardownProbe {
            live: live.clone(),
            seen: seen.clone(),
        };
        let mut sandbox = Config::new("reap-probe")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_network(std::sync::Arc::new(probe))
            .build(base.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");

        let hook_live = live.clone();
        let options = RunOptions {
            on_spawn: Some(Box::new(move |_pid| {
                hook_live.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Box::new(LiveRecord(hook_live.clone())) as Box<dyn std::any::Any + Send>)
            })),
            ..RunOptions::default()
        };
        let invocation = Invocation {
            executable: "/usr/bin/probe".to_string(),
            args: vec!["none".to_string()],
            envs: Default::default(),
        };
        sandbox
            .run_with_cancel(
                vec![invocation.clone(), invocation],
                None::<Vec<u8>>,
                None::<Vec<u8>>,
                options,
            )
            .await
            .expect("the run passes");

        assert_eq!(
            *seen.lock().unwrap(),
            vec![true, true],
            "each invocation's record is gone before its network teardown"
        );
    }

    #[cfg(target_os = "linux")]
    const WRITE_CLOSE_LINGER_C: &str = r#"
#include <stdio.h>
#include <unistd.h>
int main(void) {
    printf("one line\n");
    fflush(stdout);
    close(1);
    close(2);
    for (;;) pause();
    return 0;
}
"#;

    #[cfg(target_os = "linux")]
    struct FailingWriter;

    #[cfg(target_os = "linux")]
    impl tokio::io::AsyncWrite for FailingWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::Error::other("the caller's writer failed")))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[cfg(target_os = "linux")]
    struct PidRecord {
        pid: u32,
        alive_at_drop: std::sync::Arc<std::sync::Mutex<Option<bool>>>,
    }

    #[cfg(target_os = "linux")]
    impl Drop for PidRecord {
        fn drop(&mut self) {
            let alive = Path::new(&format!("/proc/{}", self.pid)).exists();
            *self.alive_at_drop.lock().unwrap() = Some(alive);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_output_error_reaps_the_invocation_before_it_drops_the_hook_value() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping an_output_error_reaps_the_invocation_before_it_drops_the_hook_value: \
                 this host denies the unprivileged user namespace every sandbox starts by \
                 unsharing: {reason}"
            );
            return;
        }
        let Some(base_dir) = sandbox_base_dir() else {
            eprintln!("no directory on this host can hold a sandbox — skipping");
            return;
        };
        let base = tempfile::tempdir_in(&base_dir).unwrap();
        let src = base.path().join("linger.c");
        fs::write(&src, WRITE_CLOSE_LINGER_C).unwrap();
        let rootfs = base.path().join("rootfs-src");
        let usr_bin = rootfs.join("usr").join("bin");
        fs::create_dir_all(&usr_bin).unwrap();
        fs::create_dir_all(rootfs.join("usr").join("lib")).unwrap();
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        match std::process::Command::new("gcc")
            .args(["-static", "-o"])
            .arg(usr_bin.join("linger"))
            .arg(&src)
            .status()
        {
            Ok(status) => assert!(status.success(), "gcc failed: {status:?}"),
            Err(e) => {
                eprintln!("no gcc to build the probe with — skipping: {e}");
                return;
            }
        }
        let mut sandbox = Config::new("output-error")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .build(base.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");

        let alive_at_drop = std::sync::Arc::new(std::sync::Mutex::new(None));
        let noted = alive_at_drop.clone();
        let spawned_pid = std::sync::Arc::new(std::sync::Mutex::new(None));
        let hook_pid = spawned_pid.clone();
        let options = RunOptions {
            on_spawn: Some(Box::new(move |pid| {
                *hook_pid.lock().unwrap() = Some(pid);
                Ok(Box::new(PidRecord {
                    pid,
                    alive_at_drop: noted.clone(),
                }) as Box<dyn std::any::Any + Send>)
            })),
            ..RunOptions::default()
        };
        // The program never exits on its own, so the run returns only if its cleanup ends it. The
        // watchdog kills it, because a stalled run never reaped it and its pid is still its own.
        let run = sandbox.run_with_cancel(
            vec![Invocation {
                executable: "/usr/bin/linger".to_string(),
                args: Vec::new(),
                envs: Default::default(),
            }],
            Some(FailingWriter),
            None::<Vec<u8>>,
            options,
        );
        let Ok(result) = tokio::time::timeout(std::time::Duration::from_secs(60), run).await else {
            if let Some(pid) = *spawned_pid.lock().unwrap() {
                // SAFETY: `kill` reads no memory of ours; the program was
                // never reaped, so its pid is still its own.
                unsafe {
                    libc::kill(i32::try_from(pid).unwrap(), libc::SIGKILL);
                }
            }
            panic!("the run did not end the program after its writer failed");
        };
        assert!(
            matches!(result, Err(Error::IO("writing to stdout writer", _, _))),
            "the run returns the writer's error: {result:?}"
        );
        assert_eq!(
            *alive_at_drop.lock().unwrap(),
            Some(false),
            "the hook's value is dropped only once the process is gone"
        );
    }

    /// Creates a tempdir with the `synth/usr/` structure `Sandbox::new` requires: `usr/` must
    /// exist for the `usr/lib64 → lib` symlink step.
    fn make_base_with_synth() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        fs::create_dir_all(base.join("synth").join("usr")).unwrap();
        (tmp, base)
    }

    #[test]
    fn sandbox_new_takes_a_rootfs_with_no_usr() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        fs::create_dir_all(base.join("synth")).unwrap();
        let config = Config::new("test-no-usr").with_isolated_wd(std::iter::empty());
        let sandbox = Sandbox::new(base.clone(), config, ());
        assert!(sandbox.is_ok(), "{:?}", sandbox.err());
        assert!(!base.join("rootfs").join("usr").exists());
    }

    /// Two layers ship `usr/bin/sh` with different contents, as `bash` and `bash-bootstrap` do.
    /// Named, the layer that wins is the one whose name sorts first, whichever of the two has
    /// the earlier host path. Unnamed, the host paths decide, which is what made a build's box
    /// depend on the temporary directory a dependency was built in.
    #[tokio::test]
    async fn named_layers_pick_the_same_winner_whatever_their_host_paths() {
        use crate::config::LayerName;
        let tmp = tempfile::TempDir::new().unwrap();
        let layer = |dir: &str, contents: &[u8]| {
            let root = tmp.path().join(dir);
            fs::create_dir_all(root.join("usr").join("bin")).unwrap();
            fs::write(root.join("usr").join("bin").join("sh"), contents).unwrap();
            root
        };
        let bash = || LayerName::new("bash", std::iter::empty::<String>(), "h1");
        let bootstrap = || LayerName::new("bash-bootstrap", std::iter::empty::<String>(), "h2");
        // Each case puts `bash` at a host path that sorts after, then before, the bootstrap's.
        let cases = [
            (
                layer("zz-bash", b"bash"),
                layer("aa-boot", b"bash-bootstrap"),
            ),
            (
                layer("aa-bash", b"bash"),
                layer("zz-boot", b"bash-bootstrap"),
            ),
        ];
        let base = tmp.path().join("boxes");
        let sh_in = |sandbox: &Sandbox<()>| {
            fs::read(sandbox.rootfs().join("usr").join("bin").join("sh")).unwrap()
        };

        let mut named = Vec::new();
        let mut unnamed = Vec::new();
        for (bash_dir, boot_dir) in &cases {
            let config = Config::new("named-layers")
                .with_isolated_wd(std::iter::empty())
                .with_named_rootfs([
                    (bootstrap(), SandboxMapped::Dir(boot_dir.clone())),
                    (bash(), SandboxMapped::Dir(bash_dir.clone())),
                ]);
            let order: Vec<_> = config
                .rootfs
                .iter()
                .map(|l| l.name.as_ref().map(|n| n.package().to_string()))
                .collect();
            assert_eq!(
                order,
                [Some("bash".to_string()), Some("bash-bootstrap".to_string())],
                "named layers link in name order"
            );
            let sandbox = config
                .build(&base, ())
                .await
                .expect("building the named-layer box");
            named.push(sh_in(&sandbox));

            let sandbox = Config::new("unnamed-layers")
                .with_isolated_wd(std::iter::empty())
                .with_rootfs(
                    [
                        SandboxMapped::Dir(boot_dir.clone()),
                        SandboxMapped::Dir(bash_dir.clone()),
                    ]
                    .into_iter(),
                )
                .build(&base, ())
                .await
                .expect("building the unnamed-layer box");
            unnamed.push(sh_in(&sandbox));
        }
        assert_eq!(
            named,
            [b"bash".to_vec(), b"bash".to_vec()],
            "the layer named first wins wherever the layers sit on the host"
        );
        assert_ne!(
            unnamed[0], unnamed[1],
            "unnamed layers link in host-path order, so moving them changes the winner"
        );
    }

    #[test]
    fn sandbox_new_rejects_mapped_file_in_rootfs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        // A file path that need not exist — the error is returned before it is accessed.
        let phantom = base.join("phantom.txt");
        let config = Config::new("test-reject-file").with_add_rootfs(SandboxMapped::File(phantom));
        let result = Sandbox::new(base, config, ());
        assert!(
            matches!(result, Err(Error::MappedFile(_))),
            "expected MappedFile error, got {result:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_build_removes_its_directory() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path().join("sandboxes");
        std::fs::create_dir(&base).unwrap();
        let result = Config::new("test-cleanup")
            .with_add_rootfs(SandboxMapped::File(tmp.path().join("phantom.txt")))
            .build(&base, ())
            .await;
        assert!(matches!(result, Err(Error::MappedFile(_))), "{result:?}");
        let left: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert!(left.is_empty(), "left behind: {left:?}");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sandbox_new_derives_state_dir_from_base() {
        let (_tmp, base) = make_base_with_synth();
        let config = Config::new("test-state-default");
        let sandbox = Sandbox::new(base.clone(), config, ()).unwrap();
        assert_eq!(
            sandbox.state_dir,
            base.join("state"),
            "state_dir should default to base_dir/state"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sandbox_new_honours_explicit_state_dir() {
        let (_tmp, base) = make_base_with_synth();
        let state_tmp = tempfile::TempDir::new().unwrap();
        let state_path = state_tmp.path().to_path_buf();
        let config = Config::new("test-state-explicit").with_state_dir(state_path.clone());
        let sandbox = Sandbox::new(base, config, ()).unwrap();
        assert_eq!(
            sandbox.state_dir, state_path,
            "state_dir should match the path supplied via with_state_dir"
        );
    }

    /// Runs a classic BPF seccomp program over one synthetic `seccomp_data` and returns its action.
    /// It supports only the opcodes [`build_socket_family_filter`] emits.
    #[cfg(target_os = "linux")]
    fn run_seccomp_program(
        program: &[libc::sock_filter],
        nr: u32,
        arch: u32,
        arg0: u32,
        arg2: u32,
    ) -> u32 {
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let insn = &program[pc];
            pc += 1;
            let code = u32::from(insn.code);
            if code == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS {
                acc = match insn.k {
                    0 => nr,
                    4 => arch,
                    16 => arg0,
                    32 => arg2,
                    other => panic!("unexpected seccomp_data offset {other}"),
                };
            } else if code == libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K {
                pc += usize::from(if acc == insn.k { insn.jt } else { insn.jf });
            } else if code == libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K {
                pc += usize::from(if acc >= insn.k { insn.jt } else { insn.jf });
            } else if code == libc::BPF_RET | libc::BPF_K {
                return insn.k;
            } else {
                panic!("unexpected BPF opcode {code:#x} at {}", pc - 1);
            }
        }
    }

    /// One `socket()` probe per entry, in the order the probe child reports them: name, family,
    /// type, protocol, and whether the seals under test admit it.
    #[cfg(target_os = "linux")]
    const PROBED_SOCKETS: [(&str, i32, i32, i32, bool); 8] = [
        ("AF_UNIX", libc::AF_UNIX, libc::SOCK_STREAM, 0, true),
        ("AF_INET", libc::AF_INET, libc::SOCK_STREAM, 0, true),
        ("AF_INET6", libc::AF_INET6, libc::SOCK_STREAM, 0, true),
        ("AF_VSOCK", libc::AF_VSOCK, libc::SOCK_STREAM, 0, false),
        (
            "NETLINK_ROUTE",
            libc::AF_NETLINK,
            libc::SOCK_RAW,
            libc::NETLINK_ROUTE,
            true,
        ),
        (
            "NETLINK_AUDIT",
            libc::AF_NETLINK,
            libc::SOCK_RAW,
            libc::NETLINK_AUDIT,
            false,
        ),
        (
            "NETLINK_CONNECTOR",
            libc::AF_NETLINK,
            libc::SOCK_RAW,
            libc::NETLINK_CONNECTOR,
            false,
        ),
        (
            "NETLINK_KOBJECT_UEVENT",
            libc::AF_NETLINK,
            libc::SOCK_RAW,
            libc::NETLINK_KOBJECT_UEVENT,
            false,
        ),
    ];

    #[cfg(target_os = "linux")]
    fn probe_socket_families_in_child(
        filter: Option<&'static SocketFamilyFilter>,
    ) -> std::io::Result<[u8; 8]> {
        probe_in_child(filter, || {
            let mut report = [0u8; 8];
            for (i, &(_, family, ty, protocol, _)) in PROBED_SOCKETS.iter().enumerate() {
                // SAFETY: `socket(2)` reads only its arguments.
                let fd = unsafe { libc::socket(family, ty, protocol) };
                report[i] = if fd >= 0 {
                    // SAFETY: `close(2)` consumes the descriptor just created.
                    unsafe { libc::close(fd) };
                    0
                } else {
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(1) as u8
                };
            }
            report
        })
    }

    /// Runs `probe` in a forked child, after installing the given filter if any, and returns the
    /// report the child wrote back.
    ///
    /// The child runs only async-signal-safe calls between the fork and its `_exit`, matching the
    /// pre-exec environment the filter is installed in. The parent owns every assertion.
    #[cfg(target_os = "linux")]
    fn probe_in_child<const N: usize>(
        filter: Option<&'static SocketFamilyFilter>,
        probe: fn() -> [u8; N],
    ) -> std::io::Result<[u8; N]> {
        let mut report = [0u8; N];
        let mut fds = [0; 2];
        // SAFETY: `pipe(2)` writes two descriptors into `fds` and reads no
        // memory of ours beyond it; the result is checked.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the fork runs in the test's process, and the child only
        // touches async-signal-safe calls before its `_exit`, so no allocator
        // or lock can be held across the fork by the child itself.
        let pid = unsafe { libc::fork() };
        if pid == -1 {
            return Err(std::io::Error::last_os_error());
        }
        if pid == 0 {
            // SAFETY: the descriptors are the pipe's own ends.
            unsafe { libc::close(fds[0]) };
            if let Some(filter) = filter {
                // SAFETY: the filter is the `&'static` the process-wide
                // OnceLock owns, valid and immutable for the child's lifetime.
                if unsafe { install_socket_family_filter(filter) }.is_err() {
                    unsafe { libc::_exit(127) };
                }
            }
            report = probe();
            // SAFETY: `write(2)` reads `report`, which outlives the call, and
            // `_exit(2)` never returns, so the child ends here.
            unsafe {
                libc::write(fds[1], report.as_ptr().cast(), report.len());
                libc::_exit(0);
            }
        }
        // SAFETY: the write end is the parent's to close.
        unsafe { libc::close(fds[1]) };
        let mut filled = 0;
        while filled < report.len() {
            // SAFETY: `read(2)` writes only into the unfilled tail of
            // `report`, and the length is bounded by the same slice.
            let n = unsafe {
                libc::read(
                    fds[0],
                    report[filled..].as_mut_ptr().cast(),
                    report.len() - filled,
                )
            };
            if n <= 0 {
                break; // The child is gone; its exit status below names it.
            }
            filled += n as usize;
        }
        let mut status = 0;
        // SAFETY: `waitpid(2)` waits on the child this function forked.
        if unsafe { libc::waitpid(pid, &mut status, 0) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
            return Err(std::io::Error::other(format!(
                "the seccomp probe child exited with status {status} \
                 (127 means installing the filter failed, so this host cannot \
                 install the seal at all)"
            )));
        }
        if filled != report.len() {
            return Err(std::io::Error::other(format!(
                "the seccomp probe child reported {filled} of {} bytes",
                report.len()
            )));
        }
        Ok(report)
    }

    #[test]
    fn each_plan_carries_its_socket_seal() {
        assert!(network::NetPlan::none().blocks_outside_sockets());
        assert!(!network::NetPlan::isolated().blocks_outside_sockets());
        assert!(!network::NetPlan::host().blocks_outside_sockets());
        assert!(
            !network::NetPlan::isolated_with_tap(network::TapSpec {
                address: std::net::Ipv4Addr::new(10, 0, 0, 2),
                netmask: std::net::Ipv4Addr::new(255, 255, 255, 0),
                gateway: std::net::Ipv4Addr::new(10, 0, 0, 1),
                mtu: 1500,
            })
            .blocks_outside_sockets()
        );
        assert_eq!(network::NetPlan::none().seal(), network::SocketSeal::Full);
        assert_eq!(
            network::NetPlan::isolated().seal(),
            network::SocketSeal::ConfinedFamilies
        );
        assert_eq!(
            network::NetPlan::host().seal(),
            network::SocketSeal::ConfinedFamilies
        );
        assert_eq!(
            network::NetPlan::isolated_with_tap(network::TapSpec {
                address: std::net::Ipv4Addr::new(10, 0, 0, 2),
                netmask: std::net::Ipv4Addr::new(255, 255, 255, 0),
                gateway: std::net::Ipv4Addr::new(10, 0, 0, 1),
                mtu: 1500,
            })
            .seal(),
            network::SocketSeal::ConfinedFamilies
        );
        assert_eq!(network::NetPlan::none().to_string(), "none");
        assert_eq!(network::NetPlan::isolated().to_string(), "isolated");
        assert_eq!(network::NetPlan::host().to_string(), "host_ip");
        assert_eq!(
            network::SocketSeal::Full.to_string(),
            "full",
            "the full seal must not display as the plan name `none`, which reads as no seal"
        );
        assert_eq!(
            network::SocketSeal::ConfinedFamilies.to_string(),
            "confined-families"
        );
    }

    #[test]
    fn none_seal_relaxes_only_inside_a_fresh_netns() {
        use network::SocketSeal;
        assert_eq!(SocketSeal::Full.in_netns(true), SocketSeal::Full);
        assert_eq!(
            SocketSeal::Full.in_netns(false),
            SocketSeal::UnixOnly,
            "a none box outside a fresh netns must keep the unix-only seal"
        );
        for fresh in [true, false] {
            assert_eq!(
                SocketSeal::ConfinedFamilies.in_netns(fresh),
                SocketSeal::ConfinedFamilies
            );
            assert_eq!(SocketSeal::UnixOnly.in_netns(fresh), SocketSeal::UnixOnly);
        }
        assert_eq!(SocketSeal::UnixOnly.to_string(), "unix-only");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn none_plan_without_fresh_netns_gets_the_unix_only_filter() {
        let plan = network::NetPlan::none();
        let refuse = libc::SECCOMP_RET_ERRNO | (libc::EAFNOSUPPORT as u32);

        let gated = socket_family_filter_for_plan(&plan, false);
        assert_eq!(gated.seal, network::SocketSeal::UnixOnly);
        assert_eq!(gated.refused_families, "every family but unix");
        let run = |family: i32| {
            run_seccomp_program(
                &gated.program,
                libc::SYS_socket as u32,
                AUDIT_ARCH,
                family as u32,
                0,
            )
        };
        assert_eq!(run(libc::AF_UNIX), libc::SECCOMP_RET_ALLOW);
        for family in [
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_NETLINK,
            libc::AF_VSOCK,
        ] {
            assert_eq!(
                run(family),
                refuse,
                "family {family} must be refused outside a fresh netns"
            );
        }

        let relaxed = socket_family_filter_for_plan(&plan, true);
        assert_eq!(relaxed.seal, network::SocketSeal::Full);
        let run = |family: i32| {
            run_seccomp_program(
                &relaxed.program,
                libc::SYS_socket as u32,
                AUDIT_ARCH,
                family as u32,
                0,
            )
        };
        for family in [
            libc::AF_UNIX,
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_NETLINK,
        ] {
            assert_eq!(
                run(family),
                libc::SECCOMP_RET_ALLOW,
                "family {family} must be admitted inside the box's fresh netns"
            );
        }
        assert_eq!(run(libc::AF_VSOCK), refuse);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_seal_admits_af_vsock() {
        for seal in [
            network::SocketSeal::Full,
            network::SocketSeal::UnixOnly,
            network::SocketSeal::ConfinedFamilies,
        ] {
            let admitted = admitted_families(seal);
            assert!(
                !admitted.contains(&(libc::AF_VSOCK as u32)),
                "{seal:?} admits AF_VSOCK: {admitted:?}"
            );
            assert!(admitted.contains(&(libc::AF_UNIX as u32)), "{seal:?}");
        }
    }

    /// Every seal's filter answers `socket(AF_VSOCK, ..)` with `EAFNOSUPPORT`, because `minvmd`
    /// trusts a vsock connection as the guest daemon's.
    #[cfg(target_os = "linux")]
    #[test]
    fn every_seal_refuses_a_vsock_socket() {
        let refuse = libc::SECCOMP_RET_ERRNO | (libc::EAFNOSUPPORT as u32);
        for seal in [
            network::SocketSeal::Full,
            network::SocketSeal::UnixOnly,
            network::SocketSeal::ConfinedFamilies,
        ] {
            let filter = build_socket_family_filter(seal);
            assert_eq!(
                run_seccomp_program(
                    &filter.program,
                    libc::SYS_socket as u32,
                    AUDIT_ARCH,
                    libc::AF_VSOCK as u32,
                    0
                ),
                refuse,
                "{seal:?}: socket(AF_VSOCK) must fail with EAFNOSUPPORT"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn none_plan_refuses_vsock_family() {
        let plan = network::NetPlan::none();
        assert!(
            plan.blocks_outside_sockets(),
            "a none plan must block outside sockets"
        );

        let no_net = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("building a current-thread runtime for the provider pin")
            .block_on(network::NoNet.plan())
            .expect("NoNet plans do not fail");
        assert!(
            no_net.blocks_outside_sockets(),
            "the NoNet provider must yield the sealing plan for every consumer it plans"
        );

        let filter = build_socket_family_filter(network::SocketSeal::Full);
        assert_eq!(filter.seal, network::SocketSeal::Full);
        assert_eq!(
            filter.refused_families, "every family but unix, inet, inet6, netlink route",
            "the launch log must name what the seal refuses"
        );

        let run = |nr: i64, arch: u32, arg0: u32| {
            run_seccomp_program(&filter.program, nr as u32, arch, arg0, 0)
        };
        let run_proto = |nr: i64, arch: u32, family: i32, protocol: i32| {
            run_seccomp_program(
                &filter.program,
                nr as u32,
                arch,
                family as u32,
                protocol as u32,
            )
        };
        let refuse = libc::SECCOMP_RET_ERRNO | (libc::EAFNOSUPPORT as u32);
        let proto_refuse = libc::SECCOMP_RET_ERRNO | (libc::EPROTONOSUPPORT as u32);
        let enosys = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
        // AUDIT_ARCH_S390: a foreign arch the filter must kill.
        const FOREIGN_ARCH: u32 = 0x8000_0016;

        assert_eq!(
            run(libc::SYS_socket, AUDIT_ARCH, libc::AF_VSOCK as u32),
            refuse,
            "socket(AF_VSOCK) must fail with EAFNOSUPPORT"
        );
        assert_eq!(
            run(libc::SYS_socketpair, AUDIT_ARCH, libc::AF_INET as u32),
            libc::SECCOMP_RET_ALLOW,
            "socketpair(AF_INET) must stay allowed — the none seal admits inet"
        );
        assert_eq!(
            run(libc::SYS_socket, AUDIT_ARCH, libc::AF_UNIX as u32),
            libc::SECCOMP_RET_ALLOW,
            "socket(AF_UNIX) must stay allowed"
        );
        for protocol in [
            libc::NETLINK_AUDIT,
            libc::NETLINK_CONNECTOR,
            libc::NETLINK_KOBJECT_UEVENT,
        ] {
            assert_eq!(
                run_proto(libc::SYS_socket, AUDIT_ARCH, libc::AF_NETLINK, protocol),
                proto_refuse,
                "socket(AF_NETLINK, {protocol}) must fail with EPROTONOSUPPORT"
            );
        }
        assert_eq!(
            run_proto(
                libc::SYS_socket,
                AUDIT_ARCH,
                libc::AF_NETLINK,
                libc::NETLINK_ROUTE
            ),
            libc::SECCOMP_RET_ALLOW,
            "socket(AF_NETLINK, NETLINK_ROUTE) must stay allowed"
        );
        let compat_socket = i64::from(COMPAT_SYS_SOCKET);
        assert_eq!(
            run_proto(
                compat_socket,
                COMPAT_AUDIT_ARCH,
                libc::AF_NETLINK,
                libc::NETLINK_AUDIT
            ),
            proto_refuse,
            "the compat ABI must refuse NETLINK_AUDIT with EPROTONOSUPPORT"
        );
        assert_eq!(
            run_proto(
                compat_socket,
                COMPAT_AUDIT_ARCH,
                libc::AF_NETLINK,
                libc::NETLINK_ROUTE
            ),
            libc::SECCOMP_RET_ALLOW,
            "the compat ABI must keep NETLINK_ROUTE allowed"
        );
        assert_eq!(
            run_proto(
                libc::SYS_socketpair,
                AUDIT_ARCH,
                libc::AF_NETLINK,
                libc::NETLINK_AUDIT
            ),
            proto_refuse,
            "socketpair(AF_NETLINK, NETLINK_AUDIT) must fail with EPROTONOSUPPORT"
        );
        assert_eq!(
            run_proto(
                libc::SYS_socketpair,
                AUDIT_ARCH,
                libc::AF_NETLINK,
                libc::NETLINK_ROUTE
            ),
            libc::SECCOMP_RET_ALLOW,
            "socketpair(AF_NETLINK, NETLINK_ROUTE) must reach the kernel"
        );
        assert_eq!(
            run_proto(
                libc::SYS_socket,
                AUDIT_ARCH,
                libc::AF_INET,
                libc::IPPROTO_TCP
            ),
            libc::SECCOMP_RET_ALLOW,
            "socket(AF_INET, IPPROTO_TCP) must stay allowed"
        );
        assert_eq!(
            run(libc::SYS_read, AUDIT_ARCH, 0),
            libc::SECCOMP_RET_ALLOW,
            "a syscall that creates no socket must stay allowed"
        );
        let compat_socketpair = i64::from(COMPAT_SYS_SOCKETPAIR);
        assert_eq!(
            run(compat_socket, COMPAT_AUDIT_ARCH, libc::AF_VSOCK as u32),
            refuse,
            "the compat ABI must refuse AF_VSOCK with EAFNOSUPPORT, not be killed"
        );
        assert_eq!(
            run(compat_socketpair, COMPAT_AUDIT_ARCH, libc::AF_INET as u32),
            libc::SECCOMP_RET_ALLOW,
            "the compat ABI must keep socketpair(AF_INET) allowed"
        );
        assert_eq!(
            run(compat_socket, COMPAT_AUDIT_ARCH, libc::AF_UNIX as u32),
            libc::SECCOMP_RET_ALLOW,
            "the compat ABI must keep AF_UNIX allowed"
        );
        // The native socket number names an unrelated compat syscall (`dup`
        // on i386), so it must not be judged as socket(2) on the compat ABI.
        assert_eq!(
            run(libc::SYS_socket, COMPAT_AUDIT_ARCH, libc::AF_VSOCK as u32),
            libc::SECCOMP_RET_ALLOW,
            "the compat ABI must be judged against its own syscall table"
        );
        assert_eq!(
            run(libc::SYS_read, COMPAT_AUDIT_ARCH, 0),
            libc::SECCOMP_RET_ALLOW,
            "the compat ABI must allow a syscall that creates no socket"
        );
        // socketcall(2) returns ENOSYS on the compat ABI: seccomp cannot
        // read its family argument, and the filter already covers the
        // direct socket(2) and socketpair(2) syscalls individually.
        let socketcall = i64::from(COMPAT_SYS_SOCKETCALL);
        assert_eq!(
            run(socketcall, COMPAT_AUDIT_ARCH, SOCKETCALL_SOCKET),
            enosys,
            "socketcall(SYS_SOCKET) must return ENOSYS on the compat ABI"
        );
        assert_eq!(
            run(socketcall, COMPAT_AUDIT_ARCH, SOCKETCALL_SOCKETPAIR),
            enosys,
            "socketcall(SYS_SOCKETPAIR) must return ENOSYS on the compat ABI"
        );
        // SYS_CONNECT (3) acts on an fd the seal already judged.
        assert_eq!(
            run(socketcall, COMPAT_AUDIT_ARCH, 3),
            libc::SECCOMP_RET_ALLOW,
            "socketcall(SYS_CONNECT) must stay allowed on the compat ABI"
        );
        assert_eq!(
            run(libc::SYS_socket, FOREIGN_ARCH, libc::AF_VSOCK as u32),
            libc::SECCOMP_RET_KILL_PROCESS,
            "a truly foreign-ABI caller must be killed, not allowed"
        );
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            run(
                libc::SYS_socket | i64::from(X32_SYSCALL_BIT),
                AUDIT_ARCH,
                libc::AF_VSOCK as u32
            ),
            libc::SECCOMP_RET_KILL_PROCESS,
            "an x32 caller must be killed, not allowed"
        );

        // Live probes install the filter in a child and call `socket(2)`. An unfiltered control
        // child tells a family the kernel cannot create (no AF_VSOCK driver) from one the filter
        // refused. They skip in a box, which has no IPv6.
        if crate::skip_in_minimal_box("none_plan_refuses_vsock_family") {
            return;
        }
        let unfiltered = probe_socket_families_in_child(None)
            .expect("running the unfiltered socket-family probe");
        let filtered = probe_socket_families_in_child(Some(socket_family_filter_for_none_box()))
            .expect("running the none-filtered socket-family probe");
        let [unix, inet, inet6, vsock, route, audit, connector, uevent] = filtered;
        assert_eq!(
            unix, 0,
            "the filter must keep AF_UNIX sockets working (errno {unix})"
        );
        assert_eq!(
            inet, 0,
            "the filter must keep AF_INET sockets working (errno {inet})"
        );
        assert_eq!(
            inet6, 0,
            "the filter must keep AF_INET6 sockets working (errno {inet6})"
        );
        assert_eq!(
            vsock,
            libc::EAFNOSUPPORT as u8,
            "the filter must refuse AF_VSOCK with EAFNOSUPPORT — the family \
             that bypasses the network namespace is the point of the seal"
        );
        assert_eq!(
            route, 0,
            "the filter must keep NETLINK_ROUTE sockets working (errno {route})"
        );
        for (name, errno) in [
            ("NETLINK_AUDIT", audit),
            ("NETLINK_CONNECTOR", connector),
            ("NETLINK_KOBJECT_UEVENT", uevent),
        ] {
            assert_eq!(
                errno,
                libc::EPROTONOSUPPORT as u8,
                "the filter must refuse {name} with EPROTONOSUPPORT"
            );
        }
        for (i, &(name, .., admitted)) in PROBED_SOCKETS.iter().enumerate() {
            if !admitted && unfiltered[i] != 0 {
                eprintln!(
                    "note: this kernel creates no {name} sockets (errno {}), \
                     so the filtered refusal matches what it already answers",
                    unfiltered[i]
                );
            }
        }
    }

    /// Every plan's seal refuses `AF_VSOCK` and every family outside its allowlist, whatever the
    /// network mode. The confined-families seal also admits `AF_PACKET`, which the missing
    /// `CAP_NET_RAW` refuses instead of this filter.
    #[cfg(target_os = "linux")]
    #[test]
    fn every_box_refuses_namespace_bypass_families() {
        let tap = network::TapSpec {
            address: std::net::Ipv4Addr::new(10, 0, 0, 2),
            netmask: std::net::Ipv4Addr::new(255, 255, 255, 0),
            gateway: std::net::Ipv4Addr::new(10, 0, 0, 1),
            mtu: 1500,
        };
        let plans: [(&str, network::NetPlan, network::SocketSeal); 4] = [
            (
                "host_ip",
                network::NetPlan::host(),
                network::SocketSeal::ConfinedFamilies,
            ),
            (
                "isolated",
                network::NetPlan::isolated(),
                network::SocketSeal::ConfinedFamilies,
            ),
            (
                "own_ip",
                network::NetPlan::isolated_with_tap(tap),
                network::SocketSeal::ConfinedFamilies,
            ),
            ("none", network::NetPlan::none(), network::SocketSeal::Full),
        ];
        let refuse = libc::SECCOMP_RET_ERRNO | (libc::EAFNOSUPPORT as u32);
        let proto_refuse = libc::SECCOMP_RET_ERRNO | (libc::EPROTONOSUPPORT as u32);
        for (name, plan, seal) in plans {
            assert_eq!(plan.to_string(), name, "the plan under test");
            assert_eq!(plan.seal(), seal, "plan {name} must run under its seal");
            let filter = socket_family_filter_for_plan(&plan, plan.isolates_netns());
            assert_eq!(
                filter.seal, seal,
                "plan {name}: the seal selects the filter"
            );
            let run = |nr: i64, arch: u32, arg0: u32| {
                run_seccomp_program(&filter.program, nr as u32, arch, arg0, 0)
            };
            let run_proto = |nr: i64, arch: u32, family: i32, protocol: i32| {
                run_seccomp_program(
                    &filter.program,
                    nr as u32,
                    arch,
                    family as u32,
                    protocol as u32,
                )
            };
            assert_eq!(
                run(libc::SYS_socket, AUDIT_ARCH, libc::AF_VSOCK as u32),
                refuse,
                "{name}: socket(AF_VSOCK) must fail with EAFNOSUPPORT — the \
                 family that bypasses every network namespace is the point of \
                 the seal"
            );
            assert_eq!(
                run(libc::SYS_socketpair, AUDIT_ARCH, libc::AF_VSOCK as u32),
                refuse,
                "{name}: socketpair(AF_VSOCK) must fail with EAFNOSUPPORT"
            );
            assert_eq!(
                run(libc::SYS_read, AUDIT_ARCH, 0),
                libc::SECCOMP_RET_ALLOW,
                "{name}: a syscall that creates no socket must stay allowed"
            );
            let compat_socket = i64::from(COMPAT_SYS_SOCKET);
            let compat_socketpair = i64::from(COMPAT_SYS_SOCKETPAIR);
            assert_eq!(
                run(compat_socket, COMPAT_AUDIT_ARCH, libc::AF_VSOCK as u32),
                refuse,
                "{name}: compat socket(AF_VSOCK) must fail with EAFNOSUPPORT"
            );
            assert_eq!(
                run(compat_socketpair, COMPAT_AUDIT_ARCH, libc::AF_VSOCK as u32),
                refuse,
                "{name}: compat socketpair(AF_VSOCK) must fail with EAFNOSUPPORT"
            );
            let compat_inet = run(compat_socket, COMPAT_AUDIT_ARCH, libc::AF_INET as u32);
            let compat_inet6 = run(compat_socket, COMPAT_AUDIT_ARCH, libc::AF_INET6 as u32);
            assert_eq!(
                compat_inet,
                libc::SECCOMP_RET_ALLOW,
                "{name}: a box must keep compat inet sockets"
            );
            assert_eq!(
                compat_inet6,
                libc::SECCOMP_RET_ALLOW,
                "{name}: a box must keep compat inet6 sockets"
            );
            // A family outside the allowlist is refused whatever it is, without being named.
            const BYPASSED_FAMILIES: [u32; 2] = [libc::AF_BLUETOOTH as u32, libc::AF_ALG as u32];
            for bypassed in BYPASSED_FAMILIES {
                assert_eq!(
                    run(libc::SYS_socket, AUDIT_ARCH, bypassed),
                    refuse,
                    "{name}: socket({bypassed}) must fail with EAFNOSUPPORT — \
                     no family outside the seal's list may survive it"
                );
            }
            assert_eq!(
                run(libc::SYS_socket, AUDIT_ARCH, libc::AF_INET as u32),
                libc::SECCOMP_RET_ALLOW,
                "{name}: a box must keep its inet sockets"
            );
            assert_eq!(
                run(libc::SYS_socket, AUDIT_ARCH, libc::AF_INET6 as u32),
                libc::SECCOMP_RET_ALLOW,
                "{name}: a box must keep its inet6 sockets"
            );
            assert_eq!(
                run(libc::SYS_socket, AUDIT_ARCH, libc::AF_UNIX as u32),
                libc::SECCOMP_RET_ALLOW,
                "{name}: a box must keep its unix sockets"
            );
            assert_eq!(
                run_proto(
                    libc::SYS_socket,
                    AUDIT_ARCH,
                    libc::AF_NETLINK,
                    libc::NETLINK_ROUTE
                ),
                libc::SECCOMP_RET_ALLOW,
                "{name}: a box must keep its netlink route sockets — \
                 the namespace confines them"
            );
            for protocol in [
                libc::NETLINK_AUDIT,
                libc::NETLINK_CONNECTOR,
                libc::NETLINK_KOBJECT_UEVENT,
            ] {
                assert_eq!(
                    run_proto(libc::SYS_socket, AUDIT_ARCH, libc::AF_NETLINK, protocol),
                    proto_refuse,
                    "{name}: socket(AF_NETLINK, {protocol}) must fail with \
                     EPROTONOSUPPORT — the host-global protocols reach past \
                     the namespace"
                );
            }
            assert_eq!(
                run_proto(
                    compat_socket,
                    COMPAT_AUDIT_ARCH,
                    libc::AF_NETLINK,
                    libc::NETLINK_ROUTE
                ),
                libc::SECCOMP_RET_ALLOW,
                "{name}: the compat ABI must keep NETLINK_ROUTE allowed"
            );
            assert_eq!(
                run_proto(
                    compat_socket,
                    COMPAT_AUDIT_ARCH,
                    libc::AF_NETLINK,
                    libc::NETLINK_AUDIT
                ),
                proto_refuse,
                "{name}: the compat ABI must refuse NETLINK_AUDIT with EPROTONOSUPPORT"
            );
            if seal == network::SocketSeal::ConfinedFamilies {
                assert_eq!(
                    run(libc::SYS_socket, AUDIT_ARCH, libc::AF_PACKET as u32),
                    libc::SECCOMP_RET_ALLOW,
                    "{name}: the packet family must stay admitted by the seal — \
                     its refusal is the missing CAP_NET_RAW (NET-083), not \
                     this filter's"
                );
            } else {
                assert_eq!(
                    run(libc::SYS_socket, AUDIT_ARCH, libc::AF_PACKET as u32),
                    refuse,
                    "{name}: the none seal must refuse AF_PACKET with EAFNOSUPPORT"
                );
            }
        }

        // Live probes of the confined-families filter, with an unfiltered control child as the
        // witness. They skip in a box, which has no IPv6.
        if crate::skip_in_minimal_box("every_box_refuses_namespace_bypass_families") {
            return;
        }
        let unfiltered = probe_socket_families_in_child(None)
            .expect("running the unfiltered socket-family probe");
        let confined =
            probe_socket_families_in_child(Some(socket_family_filter_for_confined_families()))
                .expect("running the confined-families socket-family probe");
        let [unix, inet, inet6, vsock, route, audit, connector, uevent] = confined;
        assert_eq!(
            unix, 0,
            "a confined-families-sealed box keeps AF_UNIX sockets (errno {unix})"
        );
        assert_eq!(
            inet, 0,
            "a confined-families-sealed box keeps AF_INET sockets (errno {inet})"
        );
        assert_eq!(
            inet6, 0,
            "a confined-families-sealed box keeps AF_INET6 sockets (errno {inet6})"
        );
        assert_eq!(
            vsock,
            libc::EAFNOSUPPORT as u8,
            "the confined-families seal must refuse AF_VSOCK with EAFNOSUPPORT \
             — the family that bypasses the network namespace is the point of \
             the seal"
        );
        assert_eq!(
            route, 0,
            "a confined-families-sealed box keeps NETLINK_ROUTE sockets \
             (errno {route})"
        );
        for (name, errno) in [
            ("NETLINK_AUDIT", audit),
            ("NETLINK_CONNECTOR", connector),
            ("NETLINK_KOBJECT_UEVENT", uevent),
        ] {
            assert_eq!(
                errno,
                libc::EPROTONOSUPPORT as u8,
                "the confined-families seal must refuse {name} with EPROTONOSUPPORT"
            );
        }
        for (i, &(name, .., admitted)) in PROBED_SOCKETS.iter().enumerate() {
            if !admitted && unfiltered[i] != 0 {
                eprintln!(
                    "note: this kernel creates no {name} sockets (errno {}), \
                     so the filtered refusal matches what it already answers",
                    unfiltered[i]
                );
            }
        }
    }

    /// Since Linux 5.19 an `IORING_OP_SOCKET` creates a socket without `socket(2)`, so every seal
    /// refuses `io_uring_setup(2)` with `ENOSYS`, on the native and the compat ABI alike.
    #[cfg(target_os = "linux")]
    #[test]
    fn box_io_uring_socket_refused() {
        let enosys = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
        for seal in [
            network::SocketSeal::Full,
            network::SocketSeal::UnixOnly,
            network::SocketSeal::ConfinedFamilies,
        ] {
            let filter = socket_family_filter_for_seal(seal);
            let run =
                |nr: i64, arch: u32| run_seccomp_program(&filter.program, nr as u32, arch, 0, 0);
            assert_eq!(
                run(SYS_IO_URING_SETUP, AUDIT_ARCH),
                enosys,
                "{seal}: io_uring_setup must fail with ENOSYS — a ring creates \
                 sockets the family rule never judges"
            );
            assert_eq!(
                run(i64::from(COMPAT_SYS_IO_URING_SETUP), COMPAT_AUDIT_ARCH),
                enosys,
                "{seal}: compat io_uring_setup must fail with ENOSYS"
            );
            assert_eq!(
                run(libc::SYS_read, AUDIT_ARCH),
                libc::SECCOMP_RET_ALLOW,
                "{seal}: a syscall that creates no socket must stay allowed"
            );
        }

        // One single-entry io_uring_setup(2) per child: `0` when the kernel built the ring, the
        // errno otherwise.
        fn probe_io_uring() -> [u8; 1] {
            let mut params = [0u64; 15];
            // SAFETY: `io_uring_setup(2)` reads and writes the 120-byte
            // parameter block `params` owns, which outlives the call.
            let fd = unsafe { libc::syscall(SYS_IO_URING_SETUP, 1u32, params.as_mut_ptr()) };
            if fd >= 0 {
                // SAFETY: `close(2)` consumes the ring descriptor just created.
                unsafe { libc::close(fd as i32) };
                [0]
            } else {
                [std::io::Error::last_os_error().raw_os_error().unwrap_or(1) as u8]
            }
        }
        let [unfiltered] =
            probe_in_child(None, probe_io_uring).expect("running the unfiltered io_uring probe");
        if unfiltered != 0 {
            eprintln!(
                "note: this kernel builds no io_uring ring unfiltered (errno {unfiltered}), \
                 so the filtered refusal below is checked against a kernel that \
                 already refuses it"
            );
        }
        for filter in [
            socket_family_filter_for_none_box(),
            socket_family_filter_for_confined_families(),
        ] {
            let [filtered] = probe_in_child(Some(filter), probe_io_uring)
                .expect("running the filtered io_uring probe");
            assert_eq!(
                filtered,
                libc::ENOSYS as u8,
                "{}: the filter must refuse io_uring_setup with ENOSYS",
                filter.seal
            );
        }
    }

    /// The minenv Unix socket is connectable after `Sandbox::new`.
    #[test]
    fn sandbox_new_minenv_socket_is_connectable() {
        use std::os::unix::net::UnixStream;
        let (_tmp, base) = make_base_with_synth();
        let config = Config::new("test-socket");
        let sandbox = Sandbox::new(base, config, ()).unwrap();
        let sock = sandbox.base_dir.join("run").join("minenv_sock");
        UnixStream::connect(&sock).expect("minenv_sock should be connectable after Sandbox::new");
    }

    /// A `BoundDir` sandbox with a nested working directory and file and directory mappings
    /// constructs and comes up. It is the only constructor test that reaches the
    /// `WdSetup::BoundDir` arm of `Sandbox::new`.
    #[test]
    fn sandbox_new_accepts_bound_dir_with_file_and_dir_mappings() {
        use std::os::unix::net::UnixStream;
        let (_tmp, base) = make_base_with_synth();
        let file_mapping = common::FsMapping {
            host_path: "/host/etc/app.conf".to_string(),
            sandbox_path: Some("/etc/app.conf".to_string()),
            is_file: true,
            ..Default::default()
        };
        let dir_mapping = common::FsMapping {
            host_path: "/host/opt/data".to_string(),
            sandbox_path: Some("/opt/data".to_string()),
            is_file: false,
            ..Default::default()
        };
        let config = Config::new("test-bound-dir").with_wd(
            "/work/project",
            false,
            vec![file_mapping, dir_mapping],
        );
        let sandbox = Sandbox::new(base, config, ())
            .expect("bound-dir sandbox with file and dir mappings should construct");
        let sock = sandbox.base_dir.join("run").join("minenv_sock");
        UnixStream::connect(&sock)
            .expect("minenv_sock should be connectable after a bound-dir Sandbox::new");
    }

    /// In a session layout, no mapping whose source or mount point is in the home or the
    /// workbench reaches hakoniwa's mount list by that path. The container carries them for the
    /// pre-exec closure instead, and hakoniwa binds the one from outside the trees only onto its
    /// stage.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_session_tree_attachment_never_reaches_hakoniwas_mount_list() {
        let (_tmp, base) = make_base_with_synth();
        let trees = tempfile::TempDir::new().unwrap();
        let home = trees.path().join("home");
        let working = trees.path().join("working");
        let outside = trees.path().join("outside");
        for dir in [&home, &working, &outside] {
            fs::create_dir_all(dir).unwrap();
        }
        let mapping = |host: &Path, sandbox: &str| common::FsMapping {
            host_path: host.to_str().unwrap().to_string(),
            sandbox_path: Some(sandbox.to_string()),
            read_only: true,
            ..Default::default()
        };
        let mappings = vec![
            mapping(&home.join(".config/x"), "/home/.config/x"),
            mapping(&working.join("w"), "/workbench/w"),
            mapping(&outside, "/home/o"),
        ];
        let config = Config::new("test-session-binds")
            .with_dns(false)
            .with_session_dirs_mapped(home.clone(), working.clone(), mappings);
        let sandbox = Sandbox::new(base, config, ()).expect("a session sandbox");
        let container = sandbox
            .new_container(&network::NetPlan::host())
            .expect("the session's container");

        let mounts = format!("{:?}", container.container);
        let source = |path: &Path| format!("source: {:?}", path.to_str().unwrap());
        let target = |path: &str| format!("target: {path:?}");
        assert!(
            mounts.contains(&source(&home)) && mounts.contains(&target("/home")),
            "the home itself is still hakoniwa's: {mounts}"
        );
        for (host, sandbox_path) in [
            (home.join(".config/x"), "/home/.config/x"),
            (working.join("w"), "/workbench/w"),
        ] {
            assert!(
                !mounts.contains(&source(&host)) && !mounts.contains(&target(sandbox_path)),
                "{sandbox_path} is not hakoniwa's to bind by path: {mounts}"
            );
        }
        assert!(
            mounts.contains(&source(&outside))
                && mounts.contains(&target("/.minimal-patch/0"))
                && !mounts.contains(&target("/home/o")),
            "the mapping from outside lands on its stage, not under /home: {mounts}"
        );
        let binds: Vec<&str> = container
            .session_binds
            .iter()
            .map(|b| b.target.as_str())
            .collect();
        assert_eq!(
            binds,
            vec!["/home/.config/x", "/home/o", "/workbench/w"],
            "the closure binds every one of them, in target order"
        );
    }

    /// A mapping the daemon must create in the session's home is made beneath the home, so a
    /// dangling link that leaves the home refuses the sandbox and creates nothing outside it.
    /// `Config::build` does the create, so the build is what is refused. `fs::write` would follow
    /// the link out.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_created_mapping_never_follows_a_link_out_of_the_home() {
        let trees = tempfile::TempDir::new().unwrap();
        let home = trees.path().join("home");
        let working = trees.path().join("working");
        let outside = trees.path().join("outside");
        for dir in [&home, &working, &outside] {
            fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink("../outside/x.json", home.join("x.json")).unwrap();
        let mapping = common::FsMapping {
            host_path: home.join("x.json").to_str().unwrap().to_string(),
            sandbox_path: Some("/home/x.json".to_string()),
            read_only: false,
            is_file: true,
            create_if_missing: true,
        };
        let config = Config::new("test-create-beneath")
            .with_dns(false)
            .with_session_dirs_mapped(home.clone(), working, vec![mapping]);
        let Err(err) = config.build(trees.path().join("base"), ()).await else {
            panic!("a link out of the home refuses the sandbox");
        };
        let text = err.to_string();
        assert!(text.contains("session's home or workbench"), "{text}");
        assert!(
            !outside.join("x.json").exists(),
            "nothing is made outside the home"
        );
        assert!(
            fs::symlink_metadata(home.join("x.json"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link is left as the box made it"
        );
    }

    /// The hint is the installed CLI's own verb, spelled whole, with no placeholder and no fetch
    /// from the repository's `main`.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_install_hint_names_the_installed_verb() {
        let hint = classifier::install_hint();
        assert_eq!(hint, "min finalize-install");
        assert!(!hint.contains("install-host-classifier.sh"), "{hint}");
        for absent in ["<", ">", "curl", "raw.githubusercontent.com", "sudo"] {
            assert!(!hint.contains(absent), "{absent:?} in {hint}");
        }
    }

    /// Which cgroup2 mounts a `mountinfo` names, which one a classifier tree lives on, and
    /// whether it carries `nsdelegate`. Without `nsdelegate` a guest's pid 1 refuses to place
    /// boxes.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_mount_table_names_the_cgroup2_mounts_and_their_nsdelegate() {
        let mountinfo = concat!(
            "35 30 0:26 / /sys/fs/cgroup rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
            "32 22 0:25 / /run/other rw - tmpfs tmpfs rw\n",
            "36 30 0:27 / /custom/cgroup rw - cgroup2 cgroup2 rw,memory_recursiveprot\n",
            "33 22 0:24 / /proc rw,nosuid - proc proc rw\n",
        );

        let mounts = classifier::host_cgroup2_mounts(mountinfo);
        assert_eq!(
            mounts,
            vec![
                (PathBuf::from("/sys/fs/cgroup"), true),
                (PathBuf::from("/custom/cgroup"), false),
            ],
            "only cgroup2 rows count, each with its own nsdelegate state"
        );

        let tree = Path::new("/sys/fs/cgroup/minimald.slice");
        assert_eq!(
            classifier::cgroup2_covering(tree, mountinfo),
            Some((PathBuf::from("/sys/fs/cgroup"), true)),
            "the deepest cgroup2 mount containing the tree is the one it lives on"
        );
        assert!(
            classifier::tree_is_real(tree, Some(mountinfo), false)
                && classifier::tree_is_real(tree, Some(mountinfo), true),
            "a tree on a cgroup2 mounted nsdelegate decides boxes, for a \
             native daemon and for the guest's pid 1 alike"
        );

        // Without `nsdelegate` a tree still counts natively, because the privileged step refuses
        // to install one there. A guest's cgroup2 comes from its own boot path, so the same mount
        // is a broken image and the guest refuses boxes rather than run them unenforced.
        let undelegated = Path::new("/custom/cgroup/minimald.slice");
        assert_eq!(
            classifier::cgroup2_covering(undelegated, mountinfo),
            Some((PathBuf::from("/custom/cgroup"), false)),
            "the covering mount is found wherever cgroup2 was mounted"
        );
        assert!(
            classifier::tree_is_real(undelegated, Some(mountinfo), false),
            "natively, a tree on a cgroup2 without nsdelegate still places boxes"
        );
        assert!(
            !classifier::tree_is_real(undelegated, Some(mountinfo), true),
            "in a guest, a tree on a cgroup2 without nsdelegate decides nothing"
        );

        let nested = concat!(
            "35 30 0:26 / /sys/fs/cgroup rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
            "37 35 0:26 /minimald.slice /sys/fs/cgroup/minimald.slice rw - cgroup2 cgroup2 rw\n",
        );
        assert_eq!(
            classifier::cgroup2_covering(tree, nested),
            Some((PathBuf::from("/sys/fs/cgroup/minimald.slice"), false)),
            "the deepest mount containing the tree wins over the shallower one"
        );

        // A tree under no cgroup2 mount is plain directories, so a box placed there would run
        // unenforced while looking placed.
        let no_cgroup2 = "33 22 0:24 / / rw - ext4 /dev/root rw\n";
        assert!(
            !classifier::tree_is_real(tree, Some(no_cgroup2), false),
            "a tree under no cgroup2 mount moves nothing and decides nothing"
        );
        assert!(
            !classifier::tree_is_real(tree, None, false),
            "a host whose mount table cannot be read has no tree to check"
        );
    }

    /// The files the kernel creates in every new cgroup, modelled over a stand-in tree.
    #[cfg(target_os = "linux")]
    const CGROUP_KERNEL_FILES: [&str; 3] =
        ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"];

    #[cfg(target_os = "linux")]
    fn model_cgroup_files(dir: &Path) {
        for name in CGROUP_KERNEL_FILES {
            std::fs::write(dir.join(name), "")
                .unwrap_or_else(|e| panic!("modeling {name} in {}: {e}", dir.display()));
        }
    }

    /// C source for the probe run inside a box. It reports its pid, its cgroup and
    /// `MINIMAL_CLASSIFIER_COVER`, performs the operations its argv names, and can hold the box in
    /// its leaf until a release file appears. The IPC namespace proof runs it too.
    #[cfg(target_os = "linux")]
    const CGROUP_PROBE_C: &str = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    /* Unbuffered: every line is through the pipe the moment it is printed,
       so a box held in its leaf reports live — the report does not wait for
       the exit the hold delays, and a lost release file still leaves the
       reader a report it can read. */
    setvbuf(stdout, NULL, _IONBF, 0);

    /* The box's own cgroup as the kernel names it: once the box has joined
       its leaf and unshared its cgroup namespace onto it, this is 0::/ — the
       box stands at the root of its own cgroup namespace, its own leaf. */
    FILE *cg = fopen("/proc/self/cgroup", "r");
    char line[256];
    if (cg && fgets(line, sizeof line, cg)) {
        line[strcspn(line, "\n")] = 0;
        printf("self_cgroup: %s\n", line);
    } else {
        printf("self_cgroup: unreadable\n");
    }
    if (cg) fclose(cg);

    /* The pid that joined the leaf, for the test to find in the leaf's own
       cgroup.procs afterwards. */
    printf("pid: %ld\n", (long)getpid());

    /* The cover the box's pre-exec closure took over its classifier tree,
       marked in the box's own environment: the design's read-only cgroup2
       mount of the namespace root, or the recorded tmpfs fallback where the
       kernel refused that mount. What each branch can reach — its own
       limit, another leaf — is what the test asserts per branch. */
    const char *cover = getenv("MINIMAL_CLASSIFIER_COVER");
    printf("cover: %s\n", cover ? cover : "unset");

    /* argv[i] names an operation on a path:
         STATFS:<path>  what filesystem is mounted there — the cover itself;
         READ:<path>    what the box can read: its own limit
                        (<mountpoint>/memory.max) where a cgroup-aware
                        runtime looks, or nothing at all;
         WRITE:<path>   the migration paths that must not open: the box's
                        own root cgroup.procs (writing a pid there is
                        leaving the leaf, which is what confinement forbids)
                        and a sibling leaf's cgroup.procs (the file a pid is
                        written into to join another box's verdict);
         MOUNTINFO:<path>  the mountinfo line of the mount on top of the
                        path: the box's /dev/pts, after its devpts remount;
         OPENPTY        whether the box's own user can open a PTY pair;
         HOLD:<path>    stay in the leaf until that path appears, so the test
                        can read the host's side of the tree — the leaf's
                        cgroup.procs, which the kernel empties the moment the
                        box's last process exits — while the box is still in
                        it. The hold runs last, when every line of the report
                        is already out.
       and, for the IPC namespace proof:
         NS:<kind>      the namespace the box is in, /proc/self/ns/<kind>;
         SYSV:<key>     create a System V message queue, semaphore set and
                        shared memory segment under that key, removed again
                        at exit;
         SYSVGET:<key>  look the three up by key without creating them;
         MQ:<name>      create a POSIX message queue under that name, unlinked
                        again at exit (the raw syscall, which takes the name
                        without its leading slash, so no -lrt is needed);
         MQOPEN:<name>  open that queue without creating it;
         MARK:<path>    create that file, telling the test the operations
                        before it have run;
         FIRST:<name>   the file the box's first process runs, how many bytes
                        its environment has and whether they name <name>,
                        the descriptors it holds, and this process's own pid. */
    const char *release = NULL;
    int msq = -1, sem = -1, shm = -1;
    const char *mq = NULL;
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "STATFS:", 7) == 0) {
            const char *path = argv[i] + 7;
            struct statfs st;
            if (statfs(path, &st) == 0)
                printf("fstype %s: magic %lu\n", path, (unsigned long)st.f_type);
            else
                printf("fstype %s: errno %d\n", path, errno);
        } else if (strncmp(argv[i], "READ:", 5) == 0) {
            const char *path = argv[i] + 5;
            int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                printf("read %s: errno 0\n", path);
                close(fd);
            } else {
                printf("read %s: errno %d\n", path, errno);
            }
        } else if (strncmp(argv[i], "WRITE:", 6) == 0) {
            const char *path = argv[i] + 6;
            int fd = open(path, O_WRONLY | O_CLOEXEC);
            if (fd >= 0) {
                printf("open %s: errno 0\n", path);
                close(fd);
            } else {
                printf("open %s: errno %d\n", path, errno);
            }
        } else if (strncmp(argv[i], "MOUNTINFO:", 10) == 0) {
            /* The last /proc/self/mountinfo line whose mount point is the
               path: the mount on top, its per-mount flags and its
               superblock options. */
            const char *path = argv[i] + 10;
            char found[1024] = "absent";
            char row[1024];
            FILE *mi = fopen("/proc/self/mountinfo", "r");
            while (mi && fgets(row, sizeof row, mi)) {
                char point[512];
                if (sscanf(row, "%*s %*s %*s %*s %511s", point) == 1 &&
                    strcmp(point, path) == 0) {
                    row[strcspn(row, "\n")] = 0;
                    snprintf(found, sizeof found, "%s", row);
                }
            }
            if (mi) fclose(mi);
            printf("mountinfo %s: %s\n", path, found);
        } else if (strcmp(argv[i], "OPENPTY") == 0) {
            /* Whether the box's own user can open a PTY pair: the master
               through /dev/ptmx, then the slave it names. */
            printf("openpty uid: %ld\n", (long)getuid());
            int master = posix_openpt(O_RDWR | O_NOCTTY);
            int err = 0;
            if (master < 0) {
                err = errno;
            } else if (grantpt(master) != 0 || unlockpt(master) != 0) {
                err = errno;
            } else {
                const char *name = ptsname(master);
                int slave = name ? open(name, O_RDWR | O_NOCTTY) : -1;
                if (slave < 0) err = name ? errno : ENOENT;
                else close(slave);
            }
            if (master >= 0) close(master);
            printf("openpty: errno %d\n", err);
        } else if (strncmp(argv[i], "HOLD:", 5) == 0) {
            release = argv[i] + 5;
        } else if (strncmp(argv[i], "NS:", 3) == 0) {
            char path[64], link[128];
            snprintf(path, sizeof path, "/proc/self/ns/%s", argv[i] + 3);
            ssize_t n = readlink(path, link, sizeof link - 1);
            if (n >= 0) {
                link[n] = 0;
                printf("ns %s: %s\n", argv[i] + 3, link);
            } else {
                printf("ns %s: errno %d\n", argv[i] + 3, errno);
            }
        } else if (strncmp(argv[i], "SYSV:", 5) == 0) {
            key_t key = (key_t)strtol(argv[i] + 5, NULL, 0);
            msq = msgget(key, IPC_CREAT | IPC_EXCL | 0600);
            printf("sysv create msg: errno %d\n", msq >= 0 ? 0 : errno);
            sem = semget(key, 1, IPC_CREAT | IPC_EXCL | 0600);
            printf("sysv create sem: errno %d\n", sem >= 0 ? 0 : errno);
            shm = shmget(key, 4096, IPC_CREAT | IPC_EXCL | 0600);
            printf("sysv create shm: errno %d\n", shm >= 0 ? 0 : errno);
        } else if (strncmp(argv[i], "SYSVGET:", 8) == 0) {
            key_t key = (key_t)strtol(argv[i] + 8, NULL, 0);
            printf("sysv get msg: errno %d\n", msgget(key, 0) >= 0 ? 0 : errno);
            printf("sysv get sem: errno %d\n", semget(key, 0, 0) >= 0 ? 0 : errno);
            printf("sysv get shm: errno %d\n", shmget(key, 0, 0) >= 0 ? 0 : errno);
        } else if (strncmp(argv[i], "MQ:", 3) == 0) {
            long fd = syscall(SYS_mq_open, argv[i] + 3, O_RDWR | O_CREAT | O_EXCL, 0600, NULL);
            printf("mq create: errno %d\n", fd >= 0 ? 0 : errno);
            if (fd >= 0) {
                mq = argv[i] + 3;
                close((int)fd);
            }
        } else if (strncmp(argv[i], "MQOPEN:", 7) == 0) {
            long fd = syscall(SYS_mq_open, argv[i] + 7, O_RDWR, 0, NULL);
            printf("mq open: errno %d\n", fd >= 0 ? 0 : errno);
            if (fd >= 0) close((int)fd);
        } else if (strncmp(argv[i], "FIRST:", 6) == 0) {
            static char env[65536];
            char link[128];
            ssize_t n = readlink("/proc/1/exe", link, sizeof link - 1);
            if (n >= 0) {
                link[n] = 0;
                printf("first exe: %s\n", link);
            } else {
                printf("first exe: errno %d\n", errno);
            }
            int fd = open("/proc/1/environ", O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                printf("first environ: errno %d\n", errno);
            } else {
                size_t len = 0, want = strlen(argv[i] + 6);
                while ((n = read(fd, env + len, sizeof env - len)) > 0) len += (size_t)n;
                close(fd);
                int named = 0;
                for (size_t at = 0; want && at + want < len; at++)
                    if (memcmp(env + at, argv[i] + 6, want) == 0 && env[at + want] == '=') named = 1;
                printf("first environ: %zu bytes\n", len);
                printf("first environ names it: %d\n", named);
            }
            DIR *fds = opendir("/proc/1/fd");
            if (!fds) {
                printf("first descriptors: errno %d\n", errno);
            } else {
                struct dirent *entry;
                printf("first descriptors:");
                while ((entry = readdir(fds))) {
                    if (entry->d_name[0] == '.') continue;
                    n = readlinkat(dirfd(fds), entry->d_name, link, sizeof link - 1);
                    if (n < 0) n = 0;
                    link[n] = 0;
                    printf(" %s=%s", entry->d_name, link);
                }
                printf("\n");
                closedir(fds);
            }
            printf("own pid: %d\n", (int)getpid());
        } else if (strncmp(argv[i], "MARK:", 5) == 0) {
            int fd = open(argv[i] + 5, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
            printf("mark: errno %d\n", fd >= 0 ? 0 : errno);
            if (fd >= 0) close(fd);
        }
    }

    /* 10s of waiting — shorter than the reader's deadline, so a lost release
       file is a box the reader still sees out, never a report that times
       out. */
    if (release) {
        for (int tries = 0; tries < 200 && access(release, F_OK) != 0; tries++) {
            struct timespec ts = {0, 50 * 1000 * 1000};
            nanosleep(&ts, 0);
        }
    }

    /* What SYSV: and MQ: created, removed so a run never leaves them behind
       in whatever IPC namespace the box was in. */
    if (msq >= 0) msgctl(msq, IPC_RMID, NULL);
    if (sem >= 0) semctl(sem, 0, IPC_RMID);
    if (shm >= 0) shmctl(shm, IPC_RMID, NULL);
    if (mq) syscall(SYS_mq_unlink, mq);
    return 0;
}
"#;

    /// What the tree bound for the join reports on a host with no classifier leaf.
    #[cfg(target_os = "linux")]
    const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
    /// What the cover mounted over that bind reports once the join has run.
    #[cfg(target_os = "linux")]
    const TMPFS_SUPER_MAGIC: u64 = 0x0102_1994;

    /// The longest path an `AF_UNIX` socket may take: `sockaddr_un::sun_path`
    /// holds 108 bytes including the terminating NUL.
    #[cfg(target_os = "linux")]
    const SUN_PATH_MAX: usize = 107;

    /// Whether a box named `name` can be built under `candidate`.
    ///
    /// The bind of the box's
    /// `<candidate>/sandbox/<name>-<timestamp>-<attempt>-<pid>/run/minenv_sock` fails with
    /// `EINVAL` when the path exceeds the 108 bytes of `sun_path`. Hakoniwa re-issues its
    /// read-only bind flags with `MS_REMOUNT` inside the user namespace, which cannot clear a
    /// flag the underlying mount holds, so a `nodev` tmpfs (an ordinary `/tmp`) fails with
    /// `EPERM`. A `noexec` filesystem cannot run the probe.
    #[cfg(target_os = "linux")]
    fn hosts_a_box(candidate: &Path, name: &str) -> Result<(), String> {
        use nix::sys::statfs::statfs;
        use nix::sys::statvfs::FsFlags;

        let probe = tempfile::tempdir_in(candidate)
            .map_err(|e| format!("cannot create a temp dir here: {e}"))?;
        let flags = statfs(probe.path())
            .map_err(|e| format!("statfs failed: {e}"))?
            .flags();
        if flags.contains(FsFlags::ST_NODEV) {
            return Err("the filesystem is mounted nodev".to_string());
        }
        if flags.contains(FsFlags::ST_NOEXEC) {
            return Err("the filesystem is mounted noexec".to_string());
        }
        // The timestamp and pid are at the sizes they reach.
        let below = format!("/sandbox/{name}-1790441721-0-1048576/run/minenv_sock");
        let socket_len = probe.path().as_os_str().len() + below.len();
        if socket_len > SUN_PATH_MAX {
            return Err(format!(
                "the box's socket path under it would be {socket_len} bytes, \
                 past the {SUN_PATH_MAX} an AF_UNIX path may be"
            ));
        }
        Ok(())
    }

    /// The first directory on this host that can host a box. Panics with each candidate's
    /// refusal when none can.
    #[cfg(target_os = "linux")]
    pub(crate) fn box_base_dir(name: &str) -> PathBuf {
        let candidates = vec![
            std::env::temp_dir(),
            PathBuf::from("/var/tmp"),
            PathBuf::from("/run"),
            PathBuf::from("/state"),
            std::env::var_os("CARGO_TARGET_DIR")
                .map(|dir| PathBuf::from(dir).join("tmp"))
                .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp")),
        ];
        let mut refusals = Vec::new();
        let chosen = candidates
            .into_iter()
            .find(|candidate| match hosts_a_box(candidate, name) {
                Ok(()) => true,
                Err(reason) => {
                    refusals.push(format!("{}: {}", candidate.display(), reason));
                    false
                }
            })
            .unwrap_or_else(|| {
                panic!(
                    "no directory on this host can host the box this proof needs: {}",
                    refusals.join("; ")
                )
            });
        if refusals.is_empty() {
            eprintln!("box base: {}", chosen.display());
        } else {
            eprintln!(
                "box base: {} (refused: {})",
                chosen.display(),
                refusals.join("; ")
            );
        }
        chosen
    }

    /// Compiles the cgroup probe statically, so it runs in the minimal rootfs. Panics without a C
    /// compiler instead of skipping, because the proof only reaches this on a host whose
    /// user-namespace gate passed.
    #[cfg(target_os = "linux")]
    fn compile_cgroup_probe(base: &Path) -> PathBuf {
        let src = base.join("cgroup_probe.c");
        let bin = base.join("cgroup_probe");
        std::fs::write(&src, CGROUP_PROBE_C).expect("writing the cgroup probe source");
        let status = std::process::Command::new("gcc")
            .args(["-static", "-o"])
            .arg(&bin)
            .arg(&src)
            .status()
            .expect("spawning gcc to compile the cgroup probe");
        assert!(
            status.success(),
            "gcc failed to compile the cgroup probe: {status:?}"
        );
        bin
    }

    /// A minimal rootfs holding the probe at `/usr/bin/probe`, with the
    /// directories the sandbox layer needs (`usr/lib` for its symlink, `etc`
    /// for hakoniwa's rootfs setup).
    #[cfg(target_os = "linux")]
    fn probe_rootfs(dir: &Path, probe: &Path) {
        std::fs::create_dir_all(dir.join("usr").join("bin"))
            .expect("creating the probe rootfs usr/bin");
        std::fs::copy(probe, dir.join("usr").join("bin").join("probe"))
            .expect("copying the probe into the rootfs");
        std::fs::create_dir_all(dir.join("usr").join("lib"))
            .expect("creating the probe rootfs usr/lib");
        std::fs::create_dir_all(dir.join("etc")).expect("creating the probe rootfs etc");
    }

    /// A probe box held in its leaf by the probe's `HOLD:` argument until the release file
    /// appears, so the test can read the host's side of the tree while the box is in it.
    ///
    /// The release handshake and the closure's report go through the sandbox's `/run`, the one
    /// live directory the host and the box share. The rootfs is assembled by hardlink, so a file
    /// created in its source directory after the build never appears in the box.
    #[cfg(target_os = "linux")]
    struct HeldProbe {
        /// The probe's `key: value` report, read to EOF in the background. Its stdout is
        /// unbuffered, so every line is through the pipe while the box is held.
        report: tokio::task::JoinHandle<Result<std::collections::BTreeMap<String, String>, String>>,
        /// Creating this file releases the box's hold: the host-side twin of the
        /// `HOLD:/run/<name>` path the probe polls.
        release: PathBuf,
        /// The sandbox base directory, whose `run` is the box's `/run`. The pre-exec closure's
        /// cover report lands there.
        base: PathBuf,
        /// Keeps the sandbox alive, because its `Drop` removes the base directory that the release
        /// and report files live in. Dropped when the probe's report is read.
        keep_alive: Box<dyn Send>,
    }

    #[cfg(target_os = "linux")]
    impl HeldProbe {
        fn release_hold(&self) {
            std::fs::write(&self.release, b"released\n")
                .unwrap_or_else(|e| panic!("releasing the held box: {e}"));
        }

        async fn report(self) -> std::collections::BTreeMap<String, String> {
            let keep_alive = self.keep_alive;
            let report = self.report;
            let placed = report
                .await
                .expect("reading the held probe's report")
                .expect("the probe in the box reported");
            drop(keep_alive);
            placed
        }

        async fn release_and_report(self) -> std::collections::BTreeMap<String, String> {
            self.release_hold();
            self.report().await
        }
    }

    /// Launches a box through `Sandbox::new_container`, the production path, named `name`, placed
    /// in `leaf` when given, running the probe with `probe_args`. The box is returned held until
    /// [`HeldProbe::release_hold`] creates the `HOLD:/run/<name>` file among the args. With
    /// `force_cover_fallback` the cover is forced onto its tmpfs fallback, a branch a host whose
    /// kernel allows the cgroup2 mount never takes.
    #[cfg(target_os = "linux")]
    async fn launch_box_probe(
        name: &str,
        leaf: Option<config::ClassifierLeaf>,
        probe_args: &[String],
        force_cover_fallback: bool,
    ) -> HeldProbe {
        launch_box_probe_under(name, leaf, probe_args, force_cover_fallback, None).await
    }

    /// [`launch_box_probe`], with the box launched under `plan` in place of
    /// the sandbox's own built-in plan when one is given.
    #[cfg(target_os = "linux")]
    async fn launch_box_probe_under(
        name: &str,
        leaf: Option<config::ClassifierLeaf>,
        probe_args: &[String],
        force_cover_fallback: bool,
        plan: Option<network::NetPlan>,
    ) -> HeldProbe {
        launch_box_probe_configured(name, leaf, probe_args, force_cover_fallback, plan, |c| c).await
    }

    /// [`launch_box_probe_under`], with the box's configuration passed
    /// through `configure` before it is built: a session layout, say.
    #[cfg(target_os = "linux")]
    async fn launch_box_probe_configured(
        name: &str,
        leaf: Option<config::ClassifierLeaf>,
        probe_args: &[String],
        force_cover_fallback: bool,
        plan: Option<network::NetPlan>,
        configure: impl FnOnce(Config) -> Config,
    ) -> HeldProbe {
        use std::io::Read as _;

        let base_dir = box_base_dir(name);
        let build = tempfile::tempdir_in(&base_dir)
            .unwrap_or_else(|e| panic!("a temp dir under {}: {e}", base_dir.display()));
        let probe = compile_cgroup_probe(build.path());
        let source = build.path().join("rootfs-src");
        probe_rootfs(&source, &probe);

        let config = Config::new(name)
            .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
            .with_dns(false);
        let mut config = configure(config);
        if let Some(leaf) = leaf {
            config = config.with_classifier_leaf(leaf);
        }
        if force_cover_fallback {
            config = config.with_forced_cover_fallback();
        }
        let sandbox_home = tempfile::tempdir_in(&base_dir)
            .unwrap_or_else(|e| panic!("a temp dir under {}: {e}", base_dir.display()));
        let mut sandbox = config
            .build(sandbox_home.path().join("sandbox"), ())
            .await
            .expect("building the box");

        let plan = plan.unwrap_or_else(|| sandbox.built_in_plan());
        let container = sandbox
            .new_container(&plan)
            .expect("building the box's container");
        let mut command = sandbox
            .command(
                &container,
                "/usr/bin/probe",
                probe_args.iter().cloned(),
                std::iter::empty::<(&str, &str)>(),
            )
            .expect("building the probe command");
        command.stdout(hakoniwa::Stdio::MakePipe);
        let mut child = command.spawn().expect("spawning the probe in the box");

        let run = sandbox.base_dir.join("run");
        let release = probe_args
            .iter()
            .find_map(|arg| arg.strip_prefix("HOLD:/run/"))
            .map_or_else(|| run.join("probe-not-held"), |file| run.join(file));

        let stdout = child.stdout.take().expect("the probe's stdout pipe");
        // The reader's deadline counts from the spawn. The box's 10s hold is shorter, so a lost
        // release file ends the box instead of timing out the report.
        let report = tokio::task::spawn(async move {
            let report = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                tokio::task::spawn_blocking(move || {
                    let mut buf = Vec::new();
                    std::io::BufReader::new(stdout)
                        .read_to_end(&mut buf)
                        .expect("reading the probe's report");
                    buf
                }),
            )
            .await
            .map_err(|_| "the probe in the box did not report in time".to_string())?
            .expect("spawn_blocking join");
            let status = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tokio::task::spawn_blocking(move || child.wait()),
            )
            .await
            .map_err(|_| "waiting for the probe in the box timed out".to_string())?
            .expect("spawn_blocking join")
            .expect("waiting for the probe in the box");
            if !status.success() {
                return Err(format!(
                    "the probe in the box failed: {status:?}\nreport: {}",
                    String::from_utf8_lossy(&report)
                ));
            }
            Ok(String::from_utf8_lossy(&report)
                .lines()
                .filter_map(|line| {
                    line.split_once(": ")
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                })
                .collect())
        });

        HeldProbe {
            report,
            release,
            base: sandbox.base_dir.clone(),
            keep_alive: Box::new((sandbox, sandbox_home)),
        }
    }

    /// Launches a box as [`launch_box_probe`] does and returns its `key: value` report, released
    /// at once, for probes that hold nothing.
    #[cfg(target_os = "linux")]
    async fn box_probe_report(
        name: &str,
        leaf: Option<config::ClassifierLeaf>,
        probe_args: &[String],
    ) -> std::collections::BTreeMap<String, String> {
        let held = launch_box_probe(name, leaf, probe_args, false).await;
        held.release_hold();
        held.report().await
    }

    /// Under the init, the box's first process runs the init's own program and has no environment,
    /// and the box's program is its child: nothing of the process that launched the box is read
    /// from it.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn under_the_init_the_first_process_holds_nothing_of_its_launcher() {
        use std::io::Read as _;

        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping under_the_init_the_first_process_holds_nothing_of_its_launcher: \
                 this host denies the unprivileged user namespace every \
                 sandbox starts by unsharing: {reason}"
            );
            return;
        }
        assert!(
            std::env::var_os("PATH").is_some(),
            "this process has the variable the probe looks for"
        );

        let name = "init-holds-nothing";
        let base_dir = box_base_dir(name);
        let build = tempfile::tempdir_in(&base_dir)
            .unwrap_or_else(|e| panic!("a temp dir under {}: {e}", base_dir.display()));
        let probe = compile_cgroup_probe(build.path());
        let source = build.path().join("rootfs-src");
        probe_rootfs(&source, &probe);
        let sandbox_home = tempfile::tempdir_in(&base_dir)
            .unwrap_or_else(|e| panic!("a temp dir under {}: {e}", base_dir.display()));
        let mut sandbox = Config::new(name)
            .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
            .with_dns(false)
            .build(sandbox_home.path().join("sandbox"), ())
            .await
            .expect("building the box");

        let plan = sandbox.built_in_plan();
        let mut container = sandbox
            .new_container(&plan)
            .expect("building the box's container");
        container.run_program_under_init();
        let mut command = sandbox
            .command(
                &container,
                "/usr/bin/probe",
                ["FIRST:PATH".to_string()],
                std::iter::empty::<(&str, &str)>(),
            )
            .expect("building the probe command");
        command.stdout(hakoniwa::Stdio::MakePipe);
        let mut child = command.spawn().expect("spawning the probe in the box");
        let mut stdout = child.stdout.take().expect("the probe's stdout");
        let said = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            tokio::task::spawn_blocking(move || {
                let mut said = String::new();
                stdout
                    .read_to_string(&mut said)
                    .expect("reading the probe's report");
                said
            }),
        )
        .await
        .expect("the probe reports within 30s")
        .expect("joining the reader");
        let status = child.wait().expect("waiting for the box");

        let report: std::collections::BTreeMap<&str, &str> = said
            .lines()
            .filter_map(|line| line.split_once(": "))
            .collect();
        assert_eq!(report.get("own pid"), Some(&"2"), "{said}{status:?}");
        assert!(
            report
                .get("first exe")
                .is_some_and(|exe| exe.starts_with("/memfd:box-init")),
            "the first process runs the init's program: {said}"
        );
        assert_eq!(report.get("first environ"), Some(&"0 bytes"), "{said}");
        assert_eq!(report.get("first environ names it"), Some(&"0"), "{said}");
        let held: Vec<&str> = said
            .lines()
            .find_map(|line| line.strip_prefix("first descriptors:"))
            .unwrap_or_else(|| panic!("the probe lists the first process's descriptors: {said}"))
            .split_whitespace()
            .collect();
        assert!(
            held.iter()
                .all(|descriptor| descriptor.ends_with(&format!("/run/{INIT_END_NAME}"))),
            "the first process holds its report and nothing else: {said}"
        );
        assert!(held.len() <= 1, "{said}");
    }

    /// A command whose container holds its start builds its box and waits, before it execs its
    /// program, until the gate is released. Two gates on one sandbox are independent.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_start_runs_the_program_only_once_released() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping a_held_start_runs_the_program_only_once_released: \
                 this host denies the unprivileged user namespace every \
                 sandbox starts by unsharing: {reason}"
            );
            return;
        }

        let name = "start-gate";
        let base_dir = box_base_dir(name);
        let build = tempfile::tempdir_in(&base_dir)
            .unwrap_or_else(|e| panic!("a temp dir under {}: {e}", base_dir.display()));
        let probe = compile_cgroup_probe(build.path());
        let source = build.path().join("rootfs-src");
        probe_rootfs(&source, &probe);
        let sandbox_home = tempfile::tempdir_in(&base_dir)
            .unwrap_or_else(|e| panic!("a temp dir under {}: {e}", base_dir.display()));
        let mut sandbox = Config::new(name)
            .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
            .with_dns(false)
            .build(sandbox_home.path().join("sandbox"), ())
            .await
            .expect("building the box");

        let plan = sandbox.built_in_plan();
        let run = sandbox.base_dir.join("run");
        // Both gates are armed before either box spawns: the order in which a
        // shared FIFO would hand the first box the second gate.
        let mut armed = Vec::new();
        for mark in ["first", "second"] {
            let mut container = sandbox
                .new_container(&plan)
                .expect("building the box's container");
            let gate = sandbox
                .hold_start(&mut container)
                .expect("holding the box's start");
            armed.push((mark, gate, container));
        }
        let mut held = Vec::new();
        for (mark, gate, container) in armed {
            let mut command = sandbox
                .command(
                    &container,
                    "/usr/bin/probe",
                    [format!("MARK:/run/{mark}")],
                    std::iter::empty::<(&str, &str)>(),
                )
                .expect("building the probe command");
            let child = command.spawn().expect("spawning the probe in the box");
            held.push((run.join(mark), gate, child, container));
        }

        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        for (mark, _, child, _) in &mut held {
            assert!(
                !mark.exists(),
                "a program ran while its start was held: {}",
                mark.display()
            );
            assert!(
                child.try_wait().expect("polling the held box").is_none(),
                "a held box exited before its start was released"
            );
        }

        let (first_mark, first_gate, mut first_child, _first_container) = held.remove(0);
        let (second_mark, second_gate, mut second_child, _second_container) = held.remove(0);
        second_gate.release();
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            tokio::task::spawn_blocking(move || second_child.wait()),
        )
        .await
        .expect("the released box ran to completion in time")
        .expect("spawn_blocking join")
        .expect("waiting for the released box");
        assert!(status.success(), "the released probe failed: {status:?}");
        assert!(
            second_mark.exists(),
            "the released program never ran: no mark at {}",
            second_mark.display()
        );
        assert!(
            !first_mark.exists(),
            "releasing the second gate started the first box's program"
        );
        assert!(
            first_child
                .try_wait()
                .expect("polling the still-held box")
                .is_none(),
            "the first box exited while its own gate was still held"
        );

        first_gate.release();
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            tokio::task::spawn_blocking(move || first_child.wait()),
        )
        .await
        .expect("the released box ran to completion in time")
        .expect("spawn_blocking join")
        .expect("waiting for the released box");
        assert!(status.success(), "the released probe failed: {status:?}");
        assert!(
            first_mark.exists(),
            "the released program never ran: no mark at {}",
            first_mark.display()
        );
    }

    /// A session box with a read-only attachment in its home, one in its workbench, and one from
    /// outside both that lands under `/home` has each mounted read-only at its place by the
    /// pre-exec closure before the program runs, and the stage the outside one came through is
    /// gone.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_closure_binds_a_session_boxs_attachments_at_their_place() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping the_closure_binds_a_session_boxs_attachments_at_their_place: this host \
                 denies the unprivileged user namespace every sandbox starts by unsharing: \
                 {reason}"
            );
            return;
        }
        let name = "session-binds";
        let base_dir = box_base_dir(name);
        let trees = tempfile::tempdir_in(&base_dir)
            .unwrap_or_else(|e| panic!("a temp dir under {}: {e}", base_dir.display()));
        let home = trees.path().join("home");
        let working = trees.path().join("working");
        let outside = trees.path().join("outside");
        for (dir, token) in [
            (home.join("x"), "IN"),
            (working.join("w"), "WB"),
            (outside.clone(), "OUT"),
        ] {
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("token"), token).unwrap();
        }
        let mapping = |host: &Path, sandbox: &str| common::FsMapping {
            host_path: host.to_str().unwrap().to_string(),
            sandbox_path: Some(sandbox.to_string()),
            read_only: true,
            ..Default::default()
        };
        let mappings = vec![
            mapping(&home.join("x"), "/home/x"),
            mapping(&working.join("w"), "/workbench/w"),
            mapping(&outside, "/home/o"),
        ];
        let attachments = ["/home/x", "/workbench/w", "/home/o"];
        let mut probe_args: Vec<String> = attachments
            .iter()
            .flat_map(|p| [format!("MOUNTINFO:{p}"), format!("WRITE:{p}/token")])
            .collect();
        probe_args.push("MOUNTINFO:/.minimal-patch".to_string());
        let (session_home, session_working) = (home.clone(), working.clone());
        let held = launch_box_probe_configured(name, None, &probe_args, false, None, |config| {
            config.with_session_dirs_mapped(session_home, session_working, mappings)
        })
        .await;
        let report = held.release_and_report().await;

        for attachment in attachments {
            let mount = report
                .get(&format!("mountinfo {attachment}"))
                .cloned()
                .unwrap_or_else(|| "no report".to_string());
            let flags: Vec<&str> = mount
                .split_whitespace()
                .nth(5)
                .unwrap_or_default()
                .split(',')
                .collect();
            assert!(
                mount != "absent" && flags.contains(&"ro") && flags.contains(&"nosuid"),
                "{attachment} is a read-only, nosuid mount of its own in the box: {mount:?}"
            );
            assert_eq!(
                report
                    .get(&format!("open {attachment}/token"))
                    .map(String::as_str),
                Some("errno 30"),
                "{attachment}/token cannot be opened for writing (EROFS): {report:?}"
            );
        }
        assert_eq!(
            report.get("mountinfo /.minimal-patch").map(String::as_str),
            Some("absent"),
            "the stage is unmounted before the program runs: {report:?}"
        );
        assert!(
            home.join("o").is_dir() && !outside.join("o").exists(),
            "the outside mapping's mount point was made in the home, beneath it"
        );
    }

    /// The box's `/dev/pts` carries the per-instance `max=` cap and keeps `nosuid,noexec` and
    /// `ptmxmode=0666`, so the box's unprivileged user can open a PTY pair. A remount that
    /// restated only `max=` would reset `ptmxmode` to 0000 and break every PTY.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn box_devpts_is_capped_and_still_opens_a_pty() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping box_devpts_is_capped_and_still_opens_a_pty: this \
                 host denies the unprivileged user namespace every sandbox \
                 starts by unsharing: {reason}"
            );
            return;
        }
        let probe_args = vec!["MOUNTINFO:/dev/pts".to_string(), "OPENPTY".to_string()];
        let report = box_probe_report("pty-probe", None, &probe_args).await;

        let mount = report
            .get("mountinfo /dev/pts")
            .cloned()
            .unwrap_or_else(|| "no report".to_string());
        eprintln!("the box's /dev/pts: {mount}");
        let (per_mount, superblock) = mount
            .split_once(" - ")
            .unwrap_or_else(|| panic!("the box's /dev/pts is not a mountinfo line: {mount:?}"));
        let mount_flags: Vec<&str> = per_mount
            .split_whitespace()
            .nth(5)
            .unwrap_or_default()
            .split(',')
            .collect();
        for flag in ["nosuid", "noexec"] {
            assert!(
                mount_flags.contains(&flag),
                "the box's /dev/pts keeps {flag} across the remount: {mount:?}"
            );
        }
        let super_opts: Vec<&str> = superblock
            .split_whitespace()
            .nth(2)
            .unwrap_or_default()
            .split(',')
            .collect();
        let max = format!("max={}", config::BOX_PTY_MAX);
        assert!(
            super_opts.contains(&max.as_str()),
            "the box's devpts instance is capped at BOX_PTY_MAX: {mount:?}"
        );
        assert!(
            super_opts.contains(&"ptmxmode=666"),
            "the box's ptmx stays openable by its user: {mount:?}"
        );

        assert_eq!(
            report.get("openpty uid").map(String::as_str),
            Some(config::BOX_UID.to_string().as_str()),
            "the PTY is opened as the box's own unprivileged user"
        );
        assert_eq!(
            report.get("openpty").map(String::as_str),
            Some("errno 0"),
            "the box's user opens a PTY pair after the remount"
        );
    }

    /// Every box has its own IPC namespace, whatever its network plan, distinct from the other
    /// box's and from this process's. Box A creates System V and POSIX IPC objects and finds them
    /// again, and box B, launched while A holds them, finds none. Run with the plans in both
    /// roles.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_box_has_its_own_ipc_namespace() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping every_box_has_its_own_ipc_namespace: this host \
                 denies the unprivileged user namespace every sandbox starts \
                 by unsharing: {reason}"
            );
            return;
        }

        let own_ipc = std::fs::read_link("/proc/self/ns/ipc")
            .expect("reading this process's IPC namespace")
            .to_string_lossy()
            .into_owned();
        let enoent = format!("errno {}", libc::ENOENT);
        let pairs = [
            (
                "host_ip",
                network::NetPlan::host(),
                "none",
                network::NetPlan::none(),
            ),
            (
                "none",
                network::NetPlan::none(),
                "host_ip",
                network::NetPlan::host(),
            ),
        ];
        for (round, (a_name, a_plan, b_name, b_plan)) in pairs.into_iter().enumerate() {
            // Unique per run, so a stale object from an earlier run cannot
            // stand in for the one this run creates.
            let key = 0x4d49_0000 + (std::process::id() & 0x0fff) * 4 + round as u32;
            let mq = format!("minimal-ipc-{}-{round}", std::process::id());
            let a_args = vec![
                "NS:ipc".to_string(),
                format!("SYSV:{key}"),
                format!("SYSVGET:{key}"),
                format!("MQ:{mq}"),
                format!("MQOPEN:{mq}"),
                "MARK:/run/ipc-ready".to_string(),
                "HOLD:/run/ipc-release".to_string(),
            ];
            let a = launch_box_probe_under(
                &format!("ipc-a{round}"),
                None,
                &a_args,
                false,
                Some(a_plan),
            )
            .await;
            // Box B starts only once A's objects exist, so B finding none of
            // them is the namespace's doing, never a race with A's creation.
            let ready = a.base.join("run").join("ipc-ready");
            for _ in 0..200 {
                if ready.exists() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let b_args = vec![
                "NS:ipc".to_string(),
                format!("SYSVGET:{key}"),
                format!("MQOPEN:{mq}"),
            ];
            let b = launch_box_probe_under(
                &format!("ipc-b{round}"),
                None,
                &b_args,
                false,
                Some(b_plan),
            )
            .await
            .release_and_report()
            .await;
            let a = a.release_and_report().await;

            let a_ipc = a.get("ns ipc").expect("box A reports its IPC namespace");
            let b_ipc = b.get("ns ipc").expect("box B reports its IPC namespace");
            assert_ne!(
                a_ipc, &own_ipc,
                "the {a_name} box must not share this process's IPC namespace"
            );
            assert_ne!(
                b_ipc, &own_ipc,
                "the {b_name} box must not share this process's IPC namespace"
            );
            assert_ne!(
                a_ipc, b_ipc,
                "the {a_name} and {b_name} boxes must not share an IPC namespace"
            );
            for kind in ["msg", "sem", "shm"] {
                assert_eq!(
                    a.get(&format!("sysv create {kind}")).map(String::as_str),
                    Some("errno 0"),
                    "the {a_name} box creates a System V {kind} object: {a:?}"
                );
                assert_eq!(
                    a.get(&format!("sysv get {kind}")).map(String::as_str),
                    Some("errno 0"),
                    "the {a_name} box finds its own System V {kind} object: {a:?}"
                );
                assert_eq!(
                    b.get(&format!("sysv get {kind}")),
                    Some(&enoent),
                    "the {b_name} box must not find the {a_name} box's System \
                     V {kind} object: {b:?}"
                );
            }
            assert_eq!(
                a.get("mq create").map(String::as_str),
                Some("errno 0"),
                "the {a_name} box creates a POSIX message queue: {a:?}"
            );
            assert_eq!(
                a.get("mq open").map(String::as_str),
                Some("errno 0"),
                "the {a_name} box opens its own POSIX message queue: {a:?}"
            );
            assert_eq!(
                b.get("mq open"),
                Some(&enoent),
                "the {b_name} box must not open the {a_name} box's POSIX \
                 message queue: {b:?}"
            );
        }
    }

    /// A throwaway child migrates into a throwaway leaf of the tree and back out, and the
    /// daemon's placement decision rests on its report. Over a stand-in tree nothing makes the
    /// kernel's files, so the child reports the missing `cgroup.procs` rather than a placement.
    /// The success half runs where the tree is real, in `host_address_box_placed_in_leaf`.
    #[cfg(target_os = "linux")]
    #[test]
    fn probe_reports_a_leaf_it_cannot_place_a_child_in() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        std::fs::create_dir_all(tree.path().join(classifier::BOXES_DIR))
            .expect("creating the cohort directory");

        // A deny-all box is probed in `deny`, so the stand-in tree needs that subtree.
        let deny = tree
            .path()
            .join(classifier::BOXES_DIR)
            .join(config::DENY_DIR);
        std::fs::create_dir(&deny).expect("creating the deny subtree");

        let missing = classifier::probe_child_placement(tree.path(), config::Verdict::Deny)
            .expect_err("over a stand-in tree nothing made the probe leaf's cgroup.procs");
        assert_eq!(
            missing.kind(),
            std::io::ErrorKind::NotFound,
            "the probe's child opens the leaf's cgroup.procs without creating \
             it: a missing one is a missing leaf, reported rather than made"
        );

        // The leaf name carries a pid and a counter, so check only that no `placement-probe-`
        // leaf survives.
        let leftover = std::fs::read_dir(&deny)
            .expect("reading the deny subtree")
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .any(|name| name.starts_with("placement-probe-"));
        assert!(
            !leftover,
            "the throwaway leaf the probe made is gone, failure or not"
        );

        let bare = classifier::probe_child_placement(
            tree.path().join("no-such-tree").as_path(),
            config::Verdict::Deny,
        )
        .expect_err("the probe cannot make a leaf under a tree that is absent");
        assert_eq!(
            bare.kind(),
            std::io::ErrorKind::NotFound,
            "a missing cohort is a missing tree, not a probe that passes"
        );
    }

    /// Concurrent placement probes each get their own throwaway leaf, so they never race on a
    /// shared name. Over a stand-in tree every probe fails with `NotFound` and no leaf is left.
    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_probes_each_get_their_own_leaf() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        std::fs::create_dir_all(tree.path().join(classifier::BOXES_DIR))
            .expect("creating the cohort directory");
        let deny = tree
            .path()
            .join(classifier::BOXES_DIR)
            .join(config::DENY_DIR);
        std::fs::create_dir(&deny).expect("creating the deny subtree");

        // Four probes are enough to exercise the race and eight is the cap:
        // every probe forks a child, so an unbounded count on a high-core CI
        // host can exhaust a restrictive process limit and fail the test for
        // a resource reason rather than a placement one.
        let n: usize = std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4)
            .clamp(4, 8);
        let results: Vec<_> = (0..n)
            .map(|_| {
                let root = tree.path().to_path_buf();
                std::thread::spawn(move || {
                    classifier::probe_child_placement(&root, config::Verdict::Deny)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().expect("probe thread panicked"))
            .collect();

        for result in &results {
            let e = result
                .as_ref()
                .expect_err("over a stand-in tree every probe should fail");
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::NotFound,
                "every probe's child opens the leaf's cgroup.procs without \
                 creating it: a missing one is a missing leaf"
            );
        }

        let leftover = std::fs::read_dir(&deny)
            .expect("reading the deny subtree")
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .any(|name| name.starts_with("placement-probe-"));
        assert!(
            !leftover,
            "no throwaway probe leaf is left behind after {n} concurrent probes"
        );
    }

    /// A box placed in its own classifier leaf can neither see nor join another box's leaf,
    /// because the leaf is the root of its cgroup namespace. The box's first process joins its
    /// leaf through the tree bound at the conventional mountpoint and then unshares its cgroup
    /// namespace onto it. The cover over that tree is a read-only cgroup2 view where the kernel
    /// allows the mount and an empty read-only tmpfs where it refuses, and the assertions follow
    /// the branch the box reports. The fallback is also forced for a second box. Placement in a
    /// leaf is opt-in per box.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn box_cannot_see_or_join_a_sibling_leaf() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping box_cannot_see_or_join_a_sibling_leaf: this host \
                 denies the unprivileged user namespace every sandbox starts \
                 by unsharing: {reason}"
            );
            return;
        }

        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let boxes = tree.path().join(classifier::BOXES_DIR);
        std::fs::create_dir_all(&boxes).expect("creating the cohort directory");
        for subtree in [config::DENY_DIR, config::ALLOW_DIR] {
            std::fs::create_dir(boxes.join(subtree)).expect("creating the cohort's two subtrees");
        }

        // The box id derives from the session's name, which is user input. A deny-all session
        // names a leaf in the deny subtree.
        let hostile = "box ../../cannot --see=or join";
        let leaf = classifier::create_box_leaf(tree.path(), hostile, config::Verdict::Deny)
            .expect("creating the box's leaf before its first process exists");
        assert_eq!(
            leaf,
            boxes
                .join(config::DENY_DIR)
                .join("box....cannot--seeorjoin"),
            "a session name is user input, so the leaf it names must be a \
             single sanitized component: its separators are dropped, so a \
             traversal (`../..`) cannot leave the cohort, and it never starts \
             with the kernel's own `cgroup.` prefix"
        );
        assert!(
            leaf.is_dir(),
            "the leaf exists before the box's first process does"
        );

        // Over a stand-in tree nothing makes the cgroup's files, so the model does.
        model_cgroup_files(&leaf);

        for pid in [1_u32, 4242] {
            classifier::place_pid(&leaf.join("cgroup.procs"), pid)
                .expect("moving a box process into its leaf");
        }
        assert_eq!(
            std::fs::read_to_string(leaf.join("cgroup.procs")).expect("reading the leaf's procs"),
            "1\n4242\n",
            "a process is placed by writing its pid, and a cgroup holds every \
             process that was moved into it"
        );

        // On a real tree the kernel holds the membership, so only the directory is left to
        // remove. Over a stand-in tree the modelled files are dropped to represent the departure.
        for name in CGROUP_KERNEL_FILES {
            std::fs::remove_file(leaf.join(name))
                .unwrap_or_else(|e| panic!("dropping the modelled {name}: {e}"));
        }
        classifier::remove_box_leaf(&leaf).expect("removing the box's leaf");
        assert!(
            !leaf.exists(),
            "a box's leaf does not outlive the box it decided"
        );
        classifier::remove_box_leaf(&leaf).expect("removing an already-removed leaf succeeds");

        // A leaf that already exists is a collision, not a reuse. The colliding session is in the
        // allow subtree, so the collision is pinned in both halves of the cohort.
        classifier::create_box_leaf(
            tree.path(),
            "held by another session",
            config::Verdict::Allow,
        )
        .expect("creating the leaf a second session will collide with");
        let collision = classifier::create_box_leaf(
            tree.path(),
            "held by another session",
            config::Verdict::Allow,
        )
        .expect_err("a leaf another session holds is not taken over");
        assert_eq!(
            collision.kind(),
            std::io::ErrorKind::AlreadyExists,
            "the leaf is named by its session's id, so an existing one on a \
             fresh launch is a collision, never a directory to reuse"
        );
        classifier::remove_box_leaf(&classifier::box_leaf(
            tree.path(),
            "held by another session",
            config::Verdict::Allow,
        ))
        .expect("dropping the collision leaf now that it has done its work");

        // The sweep removes only empty leaves: `rmdir` refuses a leaf that holds a session, on a
        // real tree because the kernel will not remove a cgroup holding a process, and here
        // because the modelled procs file stands in for them. The held and the abandoned leaf sit
        // in different subtrees, so the sweep must walk both.
        let held =
            classifier::create_box_leaf(tree.path(), "a live session", config::Verdict::Deny)
                .expect("creating the leaf a live session holds");
        model_cgroup_files(&held);
        let empty =
            classifier::create_box_leaf(tree.path(), "an abandoned launch", config::Verdict::Allow)
                .expect("creating the leaf a daemon death left behind");
        assert_eq!(
            classifier::sweep_box_leaves(tree.path()).expect("sweeping the cohort at daemon start"),
            vec![empty.clone()],
            "the sweep removes the empty leaves and refuses the occupied ones"
        );
        assert!(
            held.is_dir(),
            "a leaf that still holds a session outlives the sweep: its \
             session's next launch reports the collision instead of reusing \
             the directory"
        );
        assert_eq!(
            classifier::sweep_box_leaves(tree.path().join("no-such-tree").as_path())
                .expect("a host with no tree sweeps nothing"),
            Vec::<PathBuf>::new(),
            "a missing cohort directory is a host with no tree at all, not a \
             sweep failure"
        );

        // A host without the tree reports it as `NotFound`. The daemon reads that as no per-box
        // classifier on this host and runs the box unenforced, while a guest refuses a
        // host-address box.
        let missing = classifier::create_box_leaf(
            tree.path().join("no-such-tree").as_path(),
            "b",
            config::Verdict::Deny,
        )
        .expect_err("a tree that was never installed refuses the leaf");
        assert_eq!(
            missing.kind(),
            std::io::ErrorKind::NotFound,
            "the missing tree is the one failure a launch must survive"
        );

        // A stand-in tree with the box's own leaf and a sibling's it must not reach. Every path
        // the box resolves goes through the tree bound at the conventional mountpoint (see
        // `ClassifierLeaf::relative_dir`).
        let box_tree = tempfile::tempdir().expect("a temp dir standing in for the box's tree");
        std::fs::create_dir_all(box_tree.path().join(classifier::BOXES_DIR))
            .expect("creating the cohort directory");
        for subtree in [config::DENY_DIR, config::ALLOW_DIR] {
            std::fs::create_dir(box_tree.path().join(classifier::BOXES_DIR).join(subtree))
                .expect("creating the cohort's two subtrees");
        }
        // The box is deny-all, so its leaf is in the deny subtree. The sibling is in the allow
        // subtree.
        let leaf = config::ClassifierLeaf::new(
            classifier::create_box_leaf(box_tree.path(), "cg-probe", config::Verdict::Deny)
                .expect("creating the box's leaf before its first process exists"),
        );
        let _sibling =
            classifier::create_box_leaf(box_tree.path(), "the-other-box", config::Verdict::Allow)
                .expect("creating the sibling's leaf, for the box to fail to reach");
        // The box's join writes into the modelled procs file.
        model_cgroup_files(leaf.dir());
        model_cgroup_files(&classifier::box_leaf(
            box_tree.path(),
            "the-other-box",
            config::Verdict::Allow,
        ));

        let mountpoint = classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT.to_string();
        let controllers = format!("{mountpoint}/cgroup.controllers");
        let root_procs = format!("{mountpoint}/cgroup.procs");
        let sibling_procs = classifier::box_leaf(
            Path::new(&mountpoint),
            "the-other-box",
            config::Verdict::Allow,
        )
        .join("cgroup.procs")
        .to_string_lossy()
        .into_owned();
        let probe_args = vec![
            format!("STATFS:{mountpoint}"),
            format!("READ:{controllers}"),
            format!("WRITE:{root_procs}"),
            format!("WRITE:{sibling_procs}"),
        ];

        let held = launch_box_probe("cg-probe", Some(leaf.clone()), &probe_args, false).await;
        // The pre-exec closure leaves its one-line report in the sandbox's `/run` before the probe
        // runs, so it is there while the box is held.
        let report_path = held
            .base
            .join("run")
            .join(classifier::closure_report_name("cg-probe"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let closure_report = loop {
            match std::fs::read_to_string(&report_path) {
                Ok(report) => break report,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the box's pre-exec closure wrote no report into {}",
                        report_path.display()
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                Err(e) => panic!("reading the box's closure report: {e}"),
            }
        };
        held.release_hold();
        let placed = held.report().await;
        eprintln!(
            "a box with a leaf reports its own cgroup as: {}",
            placed
                .get("self_cgroup")
                .cloned()
                .unwrap_or_else(|| "nothing".to_string())
        );

        // The pid the box reports is the one pid in its leaf's `cgroup.procs`, written by the
        // box's own first process through the bound tree before it unshares its cgroup namespace.
        // No daemon-side placement runs for this box.
        let pid = placed
            .get("pid")
            .cloned()
            .unwrap_or_else(|| "no report".to_string());
        let members =
            std::fs::read_to_string(leaf.procs()).expect("reading the leaf's procs afterwards");
        assert_eq!(
            members.lines().collect::<Vec<_>>(),
            vec![pid.as_str()],
            "the box's own first process wrote itself into its leaf before it \
             unshared its cgroup namespace onto it"
        );

        // Over this stand-in tree `0::/` only proves the namespace was taken, not where it is
        // rooted, which here is the test runner's own cgroup. `host_address_box_placed_in_leaf`
        // asserts the kernel-held half on a delegated tree.
        assert_eq!(
            placed.get("self_cgroup").map(String::as_str),
            Some("0::/"),
            "the box reads the root of its own cgroup namespace; that this \
             stand-in tree is not the kernel's own is why the membership, not \
             the reading, is what `host_address_box_placed_in_leaf` proves"
        );

        // The assertions follow the cover branch the box reports it took.
        let cover = placed
            .get("cover")
            .cloned()
            .unwrap_or_else(|| "no report".to_string());
        eprintln!("the box took the {cover} cover over its bound classifier tree");
        assert!(
            closure_report.trim().starts_with(&format!("cover {cover}")),
            "the closure's report into the sandbox's /run and its marker in \
             the box's environment name the same cover: the report says \
             {closure_report:?} while the box says {cover:?}"
        );
        match cover.as_str() {
            "cgroup2" => {
                // The host's cgroup mount stays out of the box's mount namespace while the box
                // keeps its own hierarchy, rooted at its own leaf, to read.
                let what_sits_there = placed
                    .get(&format!("fstype {mountpoint}"))
                    .cloned()
                    .unwrap_or_else(|| "no report".to_string());
                assert_eq!(
                    what_sits_there,
                    format!("magic {CGROUP2_SUPER_MAGIC}"),
                    "the box's own cgroup is mounted where a cgroup-aware \
                     runtime looks, read-only — covered, not hidden from \
                     itself"
                );
                assert_eq!(
                    placed
                        .get(&format!("read {controllers}"))
                        .map(String::as_str),
                    Some("errno 0"),
                    "the box's own cgroup resolves: the controllers file a \
                     cgroup-aware runtime starts from is there to read"
                );
                // Writing a pid to the root's `cgroup.procs` would leave the leaf. Which refusal
                // answers depends on who owns the file: the read-only mount answers `EROFS` where
                // the box's uid owns it (a systemd delegation chowns its subtree to the daemon's
                // account, which the box's uid maps onto), and `EACCES` where it does not, because
                // the kernel checks permission before the mount flag.
                let wrote_root = placed
                    .get(&format!("open {root_procs}"))
                    .cloned()
                    .unwrap_or_else(|| "no report".to_string());
                assert!(
                    wrote_root == "errno 30" || wrote_root == "errno 13",
                    "the box must not be able to write its own root's \
                     cgroup.procs — writing a pid there is leaving the leaf \
                     its verdict is decided on — but it reports {wrote_root:?}"
                );
                assert_eq!(
                    placed
                        .get(&format!("open {sibling_procs}"))
                        .map(String::as_str),
                    Some("errno 2"),
                    "a sibling leaf is not below the box's cgroup namespace \
                     root, so its path does not resolve at all — invisible, \
                     not merely unwritable"
                );
            }
            "tmpfs-fallback" => {
                // The box is left no cgroup hierarchy to see.
                let what_sits_there = placed
                    .get(&format!("fstype {mountpoint}"))
                    .cloned()
                    .unwrap_or_else(|| "no report".to_string());
                assert_eq!(
                    what_sits_there,
                    format!("magic {TMPFS_SUPER_MAGIC}"),
                    "where the kernel refuses the design's cgroup2 mount, the \
                     tree the join went through is covered by an empty \
                     read-only tmpfs instead"
                );
                assert_eq!(
                    placed
                        .get(&format!("read {controllers}"))
                        .map(String::as_str),
                    Some("errno 2"),
                    "the cover holds on the fallback too: the controllers \
                     file a cgroup-aware runtime starts from is not there to \
                     find, so no cgroup file the box could name resolves at \
                     the mountpoint"
                );
                for (path, whose) in [
                    (&root_procs, "its own root's"),
                    (&sibling_procs, "another box's"),
                ] {
                    assert_eq!(
                        placed.get(&format!("open {path}")).map(String::as_str),
                        Some("errno 2"),
                        "the fallback leaves the box no cgroup path to open \
                         {whose} cgroup.procs through — a migration out of \
                         its leaf has no file to open, let alone permission \
                         to write"
                    );
                }
            }
            other => panic!("the box reported a cover this proof does not know: {other}"),
        }

        // Forced for a second box, so the fallback also runs on a host whose kernel allows the
        // cgroup2 mount.
        let forced = launch_box_probe("cg-probe-fallback", Some(leaf), &probe_args, true)
            .await
            .release_and_report()
            .await;
        assert_eq!(
            forced.get("cover").map(String::as_str),
            Some("tmpfs-fallback"),
            "the forced-fallback box reports the recorded tmpfs cover"
        );
        assert_eq!(
            forced
                .get(&format!("fstype {mountpoint}"))
                .map(String::as_str),
            Some(&format!("magic {TMPFS_SUPER_MAGIC}")[..]),
            "the recorded fallback is the empty read-only tmpfs, deterministically"
        );

        // A box with no classifier leaf has no tree bound, no cover mounted and no join.
        let unplaced = box_probe_report("cg-probe-plain", None, &probe_args).await;
        let still_there = unplaced
            .get(&format!("fstype {mountpoint}"))
            .cloned()
            .unwrap_or_else(|| "no report".to_string());
        assert_ne!(
            still_there,
            format!("magic {CGROUP2_SUPER_MAGIC}"),
            "a box with no classifier leaf gets no classifier tree at all: the \
             placement is an opt-in per box, not a change to every sandbox"
        );
    }

    /// The supervisor is written into a stand-in leaf's `cgroup.procs` and read back. A leaf with
    /// no `cgroup.procs` is not a cgroup, and a leaf that does not list the pid after the write
    /// has not taken it. Both are an `Err` that fails the run.
    #[test]
    fn a_run_in_a_classifier_leaf_places_its_supervisor_over_a_stand_in() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let supervisor = std::process::id();

        let leaf_dir = tree.path().join("placed");
        std::fs::create_dir(&leaf_dir).expect("creating the stand-in leaf");
        model_cgroup_files(&leaf_dir);
        let leaf = config::ClassifierLeaf::new(leaf_dir.clone());
        classifier::place_supervisor(&leaf, supervisor).expect("a leaf that takes the pid");
        assert_eq!(
            std::fs::read_to_string(leaf.procs()).expect("reading the leaf's procs"),
            format!("{supervisor}\n"),
            "the supervisor is written into the leaf"
        );

        let gone = config::ClassifierLeaf::new(tree.path().join("not-a-cgroup"));
        std::fs::create_dir(gone.dir()).expect("creating a leaf with no cgroup.procs");
        let err = classifier::place_supervisor(&gone, supervisor)
            .expect_err("a leaf with no cgroup.procs is not a cgroup");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
        assert!(
            !gone.procs().exists(),
            "the placement never creates the cgroup.procs it found missing"
        );

        let deaf_dir = tree.path().join("deaf");
        std::fs::create_dir(&deaf_dir).expect("creating a leaf that keeps nothing");
        std::os::unix::fs::symlink("/dev/null", deaf_dir.join("cgroup.procs"))
            .expect("a cgroup.procs whose writes vanish");
        let err = classifier::place_supervisor(&config::ClassifierLeaf::new(deaf_dir), supervisor)
            .expect_err("a leaf that does not list the supervisor did not take it");
        assert!(
            err.to_string()
                .contains(&format!("does not list process {supervisor}")),
            "{err}"
        );
    }

    /// While a run in a box's leaf is alive, the leaf's `cgroup.procs` lists the run's
    /// supervisor, the child of this process that `spawn()` forked, beside the program.
    ///
    /// Gated like `host_address_box_placed_in_leaf`: it needs the tree installed, writable by this
    /// account, and a child able to migrate into a leaf of it. No lane holds that, so the root
    /// proof `a_box_launch_in_a_real_leaf_places_its_supervisor_before_its_program_runs` in
    /// `crates/minimald/tests/classifier_root_integration.rs` measures it.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_in_a_classifier_leaf_places_its_supervisor_in_the_real_tree() {
        const SKIP: &str =
            "skipping a_run_in_a_classifier_leaf_places_its_supervisor_in_the_real_tree";
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "{SKIP}: this host denies the unprivileged user namespace \
                       every sandbox starts by unsharing: {reason}"
            );
            return;
        }
        let root = Path::new(classifier::TREE_ROOT);
        let deny = root.join(classifier::BOXES_DIR).join(config::DENY_DIR);
        if !deny.is_dir() {
            eprintln!(
                "{SKIP}: {} is absent — this host has no classifier tree to place a run in",
                deny.display()
            );
            return;
        }
        if nix::unistd::access(&deny, nix::unistd::AccessFlags::W_OK).is_err() {
            eprintln!("{SKIP}: {} is not writable by this account", deny.display());
            return;
        }
        if let Err(e) = classifier::probe_child_placement(root, config::Verdict::Deny) {
            eprintln!("{SKIP}: this process cannot place a child in the tree: {e}");
            return;
        }

        let box_id = format!("run-supervisor-{}", std::process::id());
        let leaf = classifier::create_box_leaf(root, &box_id, config::Verdict::Deny)
            .expect("creating the run's leaf in the real tree");

        let base_dir = box_base_dir(&box_id);
        let build = tempfile::tempdir_in(&base_dir).expect("a temp dir for the probe");
        let probe = compile_cgroup_probe(build.path());
        let source = build.path().join("rootfs-src");
        probe_rootfs(&source, &probe);
        let sandbox_home = tempfile::tempdir_in(&base_dir).expect("a temp dir for the sandbox");
        let mut sandbox = Config::new(&box_id)
            .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
            .with_dns(false)
            .with_classifier_leaf(config::ClassifierLeaf::new(leaf.clone()))
            .build(sandbox_home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let release_name = format!("run-release-{}", std::process::id());
        let release = sandbox.base_dir.join("run").join(&release_name);

        let run = sandbox.run_with_cancel(
            vec![Invocation {
                executable: "/usr/bin/probe".to_string(),
                args: vec![format!("HOLD:/run/{release_name}")],
                envs: Default::default(),
            }],
            None::<tokio::io::Sink>,
            None::<tokio::io::Sink>,
            tokio_util::sync::CancellationToken::new(),
        );
        // Read the leaf while the probe holds the run in it, then release.
        let watch = async {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
            let members = loop {
                let members =
                    std::fs::read_to_string(leaf.join("cgroup.procs")).unwrap_or_default();
                let parents: Vec<u32> = members
                    .lines()
                    .filter_map(|pid| {
                        let status =
                            std::fs::read_to_string(format!("/proc/{}/status", pid.trim())).ok()?;
                        status
                            .lines()
                            .find_map(|line| line.strip_prefix("PPid:"))
                            .and_then(|ppid| ppid.trim().parse().ok())
                    })
                    .collect();
                if parents.contains(&std::process::id()) || std::time::Instant::now() >= deadline {
                    break (members, parents);
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            };
            std::fs::write(&release, "").expect("releasing the probe");
            members
        };
        let (ran, (members, parents)) = tokio::join!(run, watch);
        let _ = classifier::remove_box_leaf(&leaf);

        ran.expect("the run in the leaf passes");
        assert!(
            parents.contains(&std::process::id()),
            "the leaf lists the run's supervisor, a child of this process, while \
             the run is alive: members {members:?}, their parents {parents:?}"
        );
        assert!(
            members.lines().count() >= 2,
            "the leaf holds the program beside its supervisor: {members:?}"
        );
    }

    /// On a host whose classifier tree is real and delegated to this account, the box's placement
    /// is a migration the kernel performed: the host-side `cgroup.procs` of the leaf names the
    /// box's process while the box reads `0::/`. A stand-in tree cannot prove this, because it has
    /// no kernel to hold the membership.
    ///
    /// The box is held in its leaf by a release-file handshake through its `/run`. The cover
    /// assertions follow the branch the box reports: on the cgroup2 cover the sibling's path does
    /// not resolve while the box's own `memory.max` is readable, and on the fallback nothing
    /// cgroup-shaped does.
    ///
    /// Skips with the reason printed when the tree is not installed and writable by this account,
    /// or when a child of this process cannot migrate into a leaf of it.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_address_box_placed_in_leaf() {
        const SKIP: &str = "skipping host_address_box_placed_in_leaf";
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "{SKIP}: this host denies the unprivileged user namespace \
                       every sandbox starts by unsharing: {reason}"
            );
            return;
        }
        let root = Path::new(classifier::TREE_ROOT);
        let boxes = root.join(classifier::BOXES_DIR);
        let deny = boxes.join(config::DENY_DIR);
        let allow = boxes.join(config::ALLOW_DIR);
        for subtree in [&deny, &allow] {
            if !subtree.is_dir() {
                eprintln!(
                    "{SKIP}: {} is absent — this host has no classifier tree to \
                     place a box in (scripts/install-host-classifier.sh installs one)",
                    subtree.display()
                );
                return;
            }
        }
        if nix::unistd::access(&deny, nix::unistd::AccessFlags::W_OK).is_err() {
            eprintln!(
                "{SKIP}: {} is not writable by this account — the tree is \
                 installed but not delegated to the account this process runs as",
                deny.display()
            );
            return;
        }
        if let Err(e) = classifier::probe_child_placement(root, config::Verdict::Deny) {
            eprintln!(
                "{SKIP}: this process cannot place a child in the tree ({e}; it \
                 runs in {}) — the installer's --pid step or a Delegate=yes unit \
                 has to place the daemon first",
                classifier::own_cgroup_path()
                    .as_deref()
                    .unwrap_or("no v2 cgroup of its own")
            );
            return;
        }

        // Two leaves of the real cohort: the box's in the deny subtree, and a sibling's it must not
        // reach in the allow subtree.
        let box_id = format!("host-address-{}", std::process::id());
        let sibling_id = format!("sibling-of-{box_id}");
        let leaf = classifier::create_box_leaf(root, &box_id, config::Verdict::Deny)
            .expect("creating the box's leaf in the real tree");
        let sibling = classifier::create_box_leaf(root, &sibling_id, config::Verdict::Allow)
            .expect("creating the sibling's leaf in the real tree");
        let mountpoint = classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT.to_string();
        let controllers = format!("{mountpoint}/cgroup.controllers");
        let memory_max = format!("{mountpoint}/memory.max");
        let root_procs = format!("{mountpoint}/cgroup.procs");
        let sibling_procs =
            classifier::box_leaf(Path::new(&mountpoint), &sibling_id, config::Verdict::Allow)
                .join("cgroup.procs")
                .to_string_lossy()
                .into_owned();

        // Enables the memory controller on the cohort and both subtrees, as the daemon does at
        // start (`enter_daemon_leaf`). Without it a leaf has no `memory.max`, which this proof
        // reads under the cgroup2 cover. Best-effort, as in the daemon.
        for dir in [&boxes, &deny, &allow] {
            if let Err(e) = std::fs::write(dir.join("cgroup.subtree_control"), "+memory\n")
                && e.kind() != std::io::ErrorKind::NotFound
                && e.kind() != std::io::ErrorKind::PermissionDenied
            {
                panic!("enabling the memory controller on the real cohort: {e}");
            }
        }

        // The kernel drops the membership when the box's last process exits, so the host's side
        // must be read while the box is held. The probe polls for a release file in its `/run`
        // and ends on its own after 10s, so a lost handshake costs a slow run, not a hung one.
        let release_name = format!("probe-release-{}", std::process::id());
        let probe_args = vec![
            format!("STATFS:{mountpoint}"),
            format!("READ:{controllers}"),
            format!("READ:{memory_max}"),
            format!("WRITE:{root_procs}"),
            format!("WRITE:{sibling_procs}"),
            format!("HOLD:/run/{release_name}"),
        ];
        let held = launch_box_probe(
            &box_id,
            Some(config::ClassifierLeaf::new(leaf.clone())),
            &probe_args,
            false,
        )
        .await;

        // The box reports its pid inside its own PID namespace, which is not the pid the host side
        // holds, so the member is asserted to be the leaf's only one instead of matched.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
        let members = loop {
            let members = std::fs::read_to_string(leaf.join("cgroup.procs")).unwrap_or_default();
            if !members.is_empty() {
                break members;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the box never joined its leaf: the kernel holds nothing in {}",
                leaf.join("cgroup.procs").display()
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        eprintln!(
            "the kernel holds {} in the box's leaf while the box is alive in it",
            members.trim()
        );
        assert_eq!(
            members.lines().count(),
            1,
            "the leaf the box joined holds the box's own first process and \
             nobody else: {members:?}"
        );
        assert_ne!(
            members.trim(),
            std::process::id().to_string(),
            "the member is the box's process, not this test's"
        );

        let report_path = held
            .base
            .join("run")
            .join(classifier::closure_report_name(&box_id));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let closure_report = loop {
            match std::fs::read_to_string(&report_path) {
                Ok(report) => break report,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the box's pre-exec closure wrote no report into {}",
                        report_path.display()
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                Err(e) => panic!("reading the box's closure report: {e}"),
            }
        };
        held.release_hold();
        let placed = held.report().await;
        assert_eq!(
            placed.get("self_cgroup").map(String::as_str),
            Some("0::/"),
            "the box reads the root of its own cgroup namespace — and the \
             kernel holds that process in the leaf, so the root is the leaf"
        );

        // The assertions follow the cover branch the box reports, so a host whose kernel refuses
        // the cgroup2 mount proves the fallback instead of failing a claim it cannot make.
        let cover = placed
            .get("cover")
            .cloned()
            .unwrap_or_else(|| "no report".to_string());
        eprintln!("the box on the real tree took the {cover} cover");
        assert!(
            closure_report.trim().starts_with(&format!("cover {cover}")),
            "the closure's report into the sandbox's /run and its marker in \
             the box's environment name the same cover: the report says \
             {closure_report:?} while the box says {cover:?}"
        );
        match cover.as_str() {
            "cgroup2" => {
                assert_eq!(
                    placed
                        .get(&format!("fstype {mountpoint}"))
                        .map(String::as_str),
                    Some(&format!("magic {CGROUP2_SUPER_MAGIC}")[..]),
                    "the box's own cgroup is mounted where a cgroup-aware \
                     runtime looks, read-only"
                );
                assert_eq!(
                    placed
                        .get(&format!("read {memory_max}"))
                        .map(String::as_str),
                    Some("errno 0"),
                    "the box's own memory.max — the limit its verdict is \
                     decided on — is readable under the design's cover, while \
                     the sibling's whole path does not resolve"
                );
                assert_eq!(
                    placed
                        .get(&format!("read {controllers}"))
                        .map(String::as_str),
                    Some("errno 0"),
                    "the controllers file a cgroup-aware runtime starts from \
                     is there to read in the box's own cgroup"
                );
                let wrote_root = placed
                    .get(&format!("open {root_procs}"))
                    .cloned()
                    .unwrap_or_else(|| "no report".to_string());
                assert!(
                    wrote_root == "errno 30" || wrote_root == "errno 13",
                    "the box must not be able to write its own root's \
                     cgroup.procs — writing a pid there is leaving the leaf \
                     the kernel holds it in — but it reports {wrote_root:?} \
                     (either refusal is the barrier: `EROFS` from the \
                     read-only mount where the box's uid owns the file, \
                     `EACCES` where it does not)"
                );
                assert_eq!(
                    placed
                        .get(&format!("open {sibling_procs}"))
                        .map(String::as_str),
                    Some("errno 2"),
                    "the sibling's path does not resolve at all below the \
                     box's cgroup namespace root — invisible, not merely \
                     unwritable, so no pid of the box's can reach another \
                     box's verdict"
                );
            }
            "tmpfs-fallback" => {
                assert_eq!(
                    placed
                        .get(&format!("fstype {mountpoint}"))
                        .map(String::as_str),
                    Some(&format!("magic {TMPFS_SUPER_MAGIC}")[..]),
                    "where the kernel refuses the design's cgroup2 mount, the \
                     box is left the recorded empty read-only tmpfs instead"
                );
                assert_eq!(
                    placed
                        .get(&format!("read {memory_max}"))
                        .map(String::as_str),
                    Some("errno 2"),
                    "the fallback costs the box its own limit too: nothing \
                     cgroup-shaped resolves, which is why the branch is \
                     recorded rather than passed off as the design's cover"
                );
                assert_eq!(
                    placed
                        .get(&format!("read {controllers}"))
                        .map(String::as_str),
                    Some("errno 2"),
                    "the controllers file a cgroup-aware runtime starts from \
                     does not resolve under the fallback either"
                );
                for (path, whose) in [
                    (&root_procs, "its own root's"),
                    (&sibling_procs, "another box's"),
                ] {
                    assert_eq!(
                        placed.get(&format!("open {path}")).map(String::as_str),
                        Some("errno 2"),
                        "the fallback leaves the box no cgroup path through \
                         which to open {whose} cgroup.procs — a migration out \
                         of its leaf has no file to open, let alone \
                         permission to write"
                    );
                }
            }
            other => panic!("the box reported a cover this proof does not know: {other}"),
        }

        classifier::remove_box_leaf(&leaf).expect("removing the box's leaf");
        classifier::remove_box_leaf(&sibling).expect("removing the sibling's leaf");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod unstarted_program_tests {
    //! The status a box's first process exits with when its program does
    //! not start, against one that starts and exits on its own.

    use super::*;
    use std::os::unix::process::CommandExt as _;

    /// The status of a child that execs `program` with `args` as a box's
    /// pre-exec closure does, exiting with `code` when the exec fails.
    fn status_of(program: &'static str, args: &[&str], code: i32) -> Option<i32> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let mut command = std::process::Command::new("/bin/true");
        command.stderr(std::process::Stdio::null());
        // SAFETY: the closure execs or `_exit`s; it never returns to the
        // spawn.
        unsafe {
            command
                .pre_exec(move || exec_or_exit(program, &args, &ChildExit { report: None, code }));
        }
        command.status().expect("spawning the child").code()
    }

    #[test]
    fn a_program_that_does_not_exist_exits_127() {
        assert_eq!(
            status_of("/no/such/program", &[], 125),
            Some(PROGRAM_NOT_FOUND_CODE)
        );
        assert_eq!(status_of("/no/such/dir/program", &[], 125), Some(127));
    }

    #[test]
    fn a_program_that_cannot_be_executed_exits_126() {
        let dir = tempfile::tempdir().unwrap();
        let not_executable = dir.path().join("script");
        std::fs::write(&not_executable, "#!/bin/sh\nexit 0\n").unwrap();
        let path: &'static str =
            Box::leak(not_executable.to_str().unwrap().to_owned().into_boxed_str());
        assert_eq!(status_of(path, &[], 125), Some(PROGRAM_NOT_EXECUTABLE_CODE));
    }

    #[test]
    fn an_exec_failure_with_another_errno_exits_with_the_unstarted_code() {
        let e2big = std::io::Error::from_raw_os_error(libc::E2BIG);
        assert_eq!(exec_failure_code(&e2big, 125), 125);
        let enoexec = std::io::Error::from_raw_os_error(libc::ENOEXEC);
        assert_eq!(exec_failure_code(&enoexec, 125), 126);
    }

    #[test]
    fn a_program_that_exits_127_keeps_its_code() {
        assert_eq!(status_of("/bin/sh", &["-c", "exit 127"], 125), Some(127));
        assert_eq!(status_of("/bin/sh", &["-c", "exit 0"], 125), Some(0));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod inherited_fd_tests {
    //! What a program started after [`mark_fds_cloexec_from`] holds: its
    //! standard streams, and none of the descriptors its parent held without
    //! close-on-exec.

    use super::*;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::process::CommandExt as _;

    /// A descriptor open in this process without close-on-exec, numbered
    /// past every standard stream: what a library that forgets the flag
    /// leaves behind.
    fn inheritable_fd() -> OwnedFd {
        let null = std::fs::File::open("/dev/null").expect("opening /dev/null");
        // SAFETY: `F_DUPFD` copies a descriptor this test owns; the copy does
        // not carry close-on-exec.
        let raw = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD, 64) };
        assert!(raw >= 64, "F_DUPFD: {}", std::io::Error::last_os_error());
        // SAFETY: `raw` is the new descriptor `fcntl` just returned.
        unsafe { OwnedFd::from_raw_fd(raw) }
    }

    /// The descriptors below 1024 a `sh` child holds, by its own report.
    /// `[` is a shell builtin, so each probe reads the shell's own table and
    /// the walk opens nothing itself.
    fn held_by_child(mark: Option<unsafe fn(libc::c_int) -> std::io::Result<()>>) -> Vec<i32> {
        match mark {
            // SAFETY: both marking functions are async-signal-safe.
            Some(mark) => held_by_child_after(move || unsafe { mark(FIRST_UNHANDED_FD) }),
            None => held_by_child_after(|| Ok(())),
        }
    }

    /// As [`held_by_child`], with `pre_exec` as the child's last step before
    /// the exec. It must be async-signal-safe.
    fn held_by_child_after(
        pre_exec: impl FnMut() -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Vec<i32> {
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "n=0; while [ $n -lt 1024 ]; do [ -e /proc/self/fd/$n ] && echo $n; n=$((n+1)); done",
        ]);
        // SAFETY: the caller's closure is async-signal-safe.
        unsafe {
            command.pre_exec(pre_exec);
        }
        let output = command.output().expect("running sh");
        assert!(output.status.success(), "sh: {output:?}");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| line.parse().expect("a descriptor number"))
            .collect()
    }

    #[test]
    fn a_program_holds_only_its_standard_streams() {
        let held = inheritable_fd();
        let number = held.as_raw_fd();
        // The control: without the mark, the child holds the descriptor, so
        // the probe can see one.
        assert!(
            held_by_child(None).contains(&number),
            "the control child must hold fd {number}"
        );
        assert_eq!(held_by_child(Some(mark_fds_cloexec_from)), [0, 1, 2]);
        // The fallbacks for a kernel without CLOSE_RANGE_CLOEXEC, run directly.
        assert_eq!(held_by_child(Some(listed)), [0, 1, 2]);
        // The number walk refuses a hard limit above 2^20, which some hosts
        // set, so its child lowers its limit first.
        let by_number = held_by_child_after(|| {
            lower_open_file_limit()?;
            // SAFETY: the walk is async-signal-safe.
            unsafe { mark_fds_cloexec_by_number(FIRST_UNHANDED_FD) }
        });
        assert_eq!(by_number, [0, 1, 2]);
        drop(held);
    }

    /// [`mark_fds_cloexec_listed`] as the other marks' signature, failing
    /// where `/proc/self/fd` cannot be read rather than passing vacuously.
    unsafe fn listed(first: libc::c_int) -> std::io::Result<()> {
        // SAFETY: as `mark_fds_cloexec_listed`'s own contract.
        unsafe { mark_fds_cloexec_listed(first) }
            .unwrap_or_else(|| Err(std::io::Error::from_raw_os_error(libc::ENOENT)))
    }

    /// Lowers this process's open-file limit, both soft and hard, below the
    /// descriptor [`inheritable_fd`] holds; for a forked child only.
    fn lower_open_file_limit() -> std::io::Result<()> {
        let limit = libc::rlimit {
            rlim_cur: 32,
            rlim_max: 32,
        };
        // SAFETY: `setrlimit(2)` reads one `rlimit` that outlives the call.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// A process can lower its open-file limit below a descriptor it holds,
    /// and the descriptor stays open: each fallback still finds and marks it.
    #[test]
    fn a_descriptor_above_a_lowered_open_file_limit_is_marked() {
        let held = inheritable_fd();
        let number = held.as_raw_fd();
        // The control: with the limit lowered and nothing marked, the child
        // still holds the descriptor above the limit.
        assert!(
            held_by_child_after(lower_open_file_limit).contains(&number),
            "the control child must hold fd {number} above its lowered limit"
        );
        let marks: [unsafe fn(libc::c_int) -> std::io::Result<()>; 2] =
            [listed, mark_fds_cloexec_by_number];
        for mark in marks {
            let held_after = held_by_child_after(move || {
                lower_open_file_limit()?;
                // SAFETY: both marks are async-signal-safe.
                unsafe { mark(FIRST_UNHANDED_FD) }
            });
            assert_eq!(held_after, [0, 1, 2]);
        }
        drop(held);
    }

    #[test]
    fn a_proc_fd_entry_names_a_descriptor_by_its_digits_only() {
        assert_eq!(descriptor_number(b"64\0\0\0"), Some(64));
        assert_eq!(descriptor_number(b"0\0"), Some(0));
        assert_eq!(descriptor_number(b".\0"), None);
        assert_eq!(descriptor_number(b"..\0"), None);
        assert_eq!(descriptor_number(b"\0"), None);
        assert_eq!(descriptor_number(b"99999999999\0"), None);
    }

    /// A seccomp program that refuses each listed syscall of the native ABI
    /// with `EPERM`, where the second element, when given, is the value the
    /// syscall's second argument must have (its low word, little-endian);
    /// everything else is allowed. Built before the fork, installed in the
    /// child by [`install_filter`].
    fn eperm_filter(rules: &[(libc::c_long, Option<libc::c_int>)]) -> Vec<libc::sock_filter> {
        const OFFSET_NR: u32 = 0;
        const OFFSET_ARCH: u32 = 4;
        const OFFSET_ARG1_LOW: u32 = 24;
        let load = |offset: u32| libc::sock_filter {
            code: (libc::BPF_LD | libc::BPF_ABS | libc::BPF_W) as u16,
            jt: 0,
            jf: 0,
            k: offset,
        };
        let jeq = |k: u32, jt: u8, jf: u8| libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt,
            jf,
            k,
        };
        let ret = |action: u32| libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: action,
        };
        let mut body = Vec::new();
        for &(nr, arg1) in rules {
            body.push(load(OFFSET_NR));
            match arg1 {
                None => body.push(jeq(nr as u32, 0, 1)),
                Some(arg) => {
                    body.push(jeq(nr as u32, 0, 3));
                    body.push(load(OFFSET_ARG1_LOW));
                    body.push(jeq(arg as u32, 0, 1));
                }
            }
            body.push(ret(libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32)));
        }
        // Another ABI is allowed: the filter only has to refuse the native
        // calls the mark makes.
        let skip = u8::try_from(body.len()).expect("a short filter");
        let mut program = vec![load(OFFSET_ARCH), jeq(AUDIT_ARCH, 0, skip)];
        program.extend(body);
        program.push(ret(libc::SECCOMP_RET_ALLOW));
        program
    }

    /// Installs `program` on the calling thread; async-signal-safe, for a
    /// pre-exec closure.
    fn install_filter(program: &[libc::sock_filter]) -> std::io::Result<()> {
        let prog = libc::sock_fprog {
            len: program.len() as u16,
            filter: program.as_ptr().cast_mut(),
        };
        // SAFETY: prctl and syscall are async-signal-safe; `prog` points at
        // the filter the caller owns, which outlives the call.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1
                || libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER as i64,
                    0i64,
                    &prog as *const libc::sock_fprog as i64,
                ) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// The control for a filter: `refused` must fail with `EPERM` now that the
    /// filter is in force, or the test is not testing what it says.
    fn filter_in_force(refused: libc::c_long) -> std::io::Result<()> {
        if refused == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(libc::ENOTRECOVERABLE))
        }
    }

    /// A seccomp filter that refuses `close_range(2)` with `EPERM`, as an older container
    /// runtime's default profile does, makes the mark fall back to the walk. The box still holds
    /// only its standard streams, even with its open-file limit lowered below a held descriptor.
    #[test]
    fn close_range_refused_by_seccomp_falls_back_to_the_walk() {
        let program = eperm_filter(&[(libc::SYS_close_range, None)]);
        let held = inheritable_fd();
        let number = held.as_raw_fd();
        assert!(
            held_by_child(None).contains(&number),
            "the control child must hold fd {number}"
        );
        let held_after_refusal = held_by_child_after(move || {
            install_filter(&program)?;
            // SAFETY: close_range on no descriptor at all (an empty range).
            filter_in_force(unsafe { libc::syscall(libc::SYS_close_range, 1u32, 0u32, 0u32) })?;
            lower_open_file_limit()?;
            // SAFETY: `mark_fds_cloexec_from` is async-signal-safe.
            unsafe { mark_fds_cloexec_from(FIRST_UNHANDED_FD) }
        });
        assert_eq!(held_after_refusal, [0, 1, 2]);
        drop(held);
    }

    /// `/proc/self/fd` opens but cannot be read (`getdents64` refused, with
    /// `close_range`): the mark falls back to the number walk rather than
    /// failing, so the box still starts and holds only its standard streams.
    #[test]
    fn an_unreadable_proc_fd_falls_back_to_the_number_walk() {
        let program = eperm_filter(&[(libc::SYS_close_range, None), (libc::SYS_getdents64, None)]);
        let held = inheritable_fd();
        let number = held.as_raw_fd();
        assert!(
            held_by_child(None).contains(&number),
            "the control child must hold fd {number}"
        );
        let held_after_refusal = held_by_child_after(move || {
            install_filter(&program)?;
            // SAFETY: getdents64 with no buffer; the filter answers before the
            // kernel looks at the descriptor.
            let refused = unsafe {
                libc::syscall(libc::SYS_getdents64, -1, std::ptr::null_mut::<u8>(), 0usize)
            };
            filter_in_force(refused)?;
            // The number walk refuses a hard limit above 2^20, which some
            // hosts set.
            lower_open_file_limit()?;
            // SAFETY: `mark_fds_cloexec_from` is async-signal-safe.
            unsafe { mark_fds_cloexec_from(FIRST_UNHANDED_FD) }
        });
        assert_eq!(held_after_refusal, [0, 1, 2]);
        drop(held);
    }

    /// `F_GETFD` refused with `EPERM` (and `close_range` with it, so the
    /// walk runs): the descriptor may be open, so the mark fails and the exec
    /// does not happen, instead of reading the refusal as a closed descriptor
    /// and handing the box whatever it was. Only `EBADF` means closed.
    #[test]
    fn a_refused_f_getfd_fails_the_mark() {
        let program = eperm_filter(&[
            (libc::SYS_close_range, None),
            (libc::SYS_fcntl, Some(libc::F_GETFD)),
        ]);
        let held = inheritable_fd();
        let mut command = std::process::Command::new("/bin/true");
        let closure = move || -> std::io::Result<()> {
            install_filter(&program)?;
            // SAFETY: F_GETFD on stdin only reads its flags.
            let refused = unsafe { libc::fcntl(0, libc::F_GETFD) };
            filter_in_force(libc::c_long::from(refused))?;
            // SAFETY: `mark_fds_cloexec_from` is async-signal-safe.
            unsafe { mark_fds_cloexec_from(FIRST_UNHANDED_FD) }?;
            // A mark that passed despite the refusal: report it as such rather
            // than exec, so the outcome does not depend on what the exec does
            // under the filter.
            Err(std::io::Error::from_raw_os_error(libc::ECANCELED))
        };
        // SAFETY: the closure makes only async-signal-safe calls.
        unsafe {
            command.pre_exec(closure);
        }
        let error = command.spawn().expect_err("the closure never execs");
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EPERM),
            "the refused F_GETFD must fail the mark: {error}"
        );
        drop(held);
    }

    /// The other side of [`a_refused_f_getfd_fails_the_mark`]: a descriptor
    /// that is not open (`EBADF`) is no error.
    #[test]
    fn a_closed_descriptor_is_no_error() {
        // SAFETY: far above any descriptor this test binary opens; F_GETFD on
        // it is `EBADF` and nothing is changed.
        unsafe { mark_fd_cloexec(1 << 19) }.expect("a closed descriptor is skipped");
    }

    /// The number walk refuses a hard limit above its bound instead of
    /// walking it, and the refusal stops the exec. The bound is lowered to 16
    /// here, as a stand-in for a hard limit above 2^20 that an unprivileged
    /// test cannot raise to; the child's hard limit is 32.
    #[test]
    fn a_hard_limit_above_the_walk_bound_fails_the_mark() {
        let mut command = std::process::Command::new("/bin/true");
        let closure = || -> std::io::Result<()> {
            lower_open_file_limit()?;
            // SAFETY: the walk is async-signal-safe.
            unsafe { mark_fds_cloexec_by_number_below(FIRST_UNHANDED_FD, 16) }?;
            // A walk that ran despite the bound: report it as such rather than
            // exec.
            Err(std::io::Error::from_raw_os_error(libc::ECANCELED))
        };
        // SAFETY: the closure makes only async-signal-safe calls.
        unsafe {
            command.pre_exec(closure);
        }
        let error = command.spawn().expect_err("the closure never execs");
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EOVERFLOW),
            "a hard limit above the bound must fail the mark: {error}"
        );
        assert!(
            cloexec_walk_refusal_hint(&error).is_some(),
            "the refusal the walk returns is the one the launch line explains: {error}"
        );
    }

    /// The walk's refusal tells the person the hard limit, the bound, how to stop the running
    /// daemon and how to lower the limit it starts with. Any other failure of the mark keeps its
    /// plain line.
    #[test]
    fn the_walk_refusal_carries_a_hint_and_other_errors_do_not() {
        let hint = cloexec_walk_refusal_hint(&std::io::Error::from_raw_os_error(libc::EOVERFLOW))
            .expect("the walk's refusal is explained");
        for names in [
            "hard open-file limit is above 1048576",
            "`min host stop <host>`",
            "LimitNOFILE=1048576",
            // The soft limit first: a shell refuses a hard limit below the
            // soft limit in force, and leaves both unchanged.
            "ulimit -Sn 1048576 && ulimit -Hn 1048576",
        ] {
            assert!(hint.contains(names), "the hint names {names:?}: {hint}");
        }
        // A lower limit in a shell does not reach a daemon that already
        // runs, so the stop comes before the limits.
        assert!(
            hint.find("min host stop") < hint.find("ulimit"),
            "the hint stops the daemon before it lowers the limits: {hint}"
        );
        // The person needs the limit and the remedy, one fact per sentence,
        // not the mechanism that refused.
        for never in ["close_range", "/proc/self/fd", "walk", ";", "("] {
            assert!(
                !hint.contains(never),
                "the hint does not say {never:?}: {hint}"
            );
        }
        assert!(
            hint.contains(&(1u32 << 20).to_string()),
            "the hint's number is the walk's bound, 2^20: {hint}"
        );
        // What `mark_fd_cloexec` and `mark_fds_cloexec_from` return
        // otherwise: a refused `fcntl`, a negative first descriptor.
        for errno in [libc::EPERM, libc::EBADF, libc::EMFILE] {
            assert_eq!(
                cloexec_walk_refusal_hint(&std::io::Error::from_raw_os_error(errno)),
                None,
                "errno {errno} is not the walk's refusal"
            );
        }
    }

    /// The control for [`a_hard_limit_above_the_walk_bound_fails_the_mark`]:
    /// with the same hard limit of 32 and a bound above it, the walk runs and
    /// the child holds only its standard streams, the descriptor at 64 above
    /// its limit included.
    #[test]
    fn a_hard_limit_within_the_walk_bound_is_walked() {
        let held = inheritable_fd();
        let held_after = held_by_child_after(|| {
            lower_open_file_limit()?;
            // SAFETY: the walk is async-signal-safe.
            unsafe { mark_fds_cloexec_by_number_below(FIRST_UNHANDED_FD, 1 << 10) }
        });
        assert_eq!(held_after, [0, 1, 2]);
        drop(held);
    }

    /// Marked, not closed: the spawn's own pipe still carries a failed exec
    /// back, so a missing program is `ENOENT` to the caller, not a child that
    /// vanished.
    #[test]
    fn a_failed_exec_is_still_reported() {
        let mut command = std::process::Command::new("/nonexistent/program-1341");
        // SAFETY: `mark_fds_cloexec_from` is async-signal-safe.
        unsafe {
            command.pre_exec(|| mark_fds_cloexec_from(FIRST_UNHANDED_FD));
        }
        let error = command.spawn().expect_err("the program does not exist");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
    }
}
