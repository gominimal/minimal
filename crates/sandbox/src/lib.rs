//! The low-level sandbox implementation.
//!
//! Build a [`Config`] and use it to construct a [`Sandbox`].
//!
//! There are two main variants of sandboxes:
//!
//!  * those configured with [`WdSetup::Isolated`], which have no state directory, file mappings to the host system,
//!    or mapped cwd. These are 'cleanroom' sandboxes, for hermetic builds.
//!  * those configured with [`WdSetup::BoundDir`], which map a directory from the host for the cwd, allow additional
//!    filesystem mappings into the sandbox, allows wiring a `/state` directory, and brings across a host of default
//!    environment variables (like TERM) from the host. These are for task sandboxes.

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
use crate::config::Invocation;
use crate::config::WdSetup;
#[cfg(target_os = "linux")]
use crate::error::ExecutionError;
pub use error::Error;
/// Re-export so downstream crates (e.g. `mctx`) can use the command type
/// without depending on `hakoniwa` directly.
#[cfg(target_os = "linux")]
pub use hakoniwa::Command;

mod listener;
#[cfg(target_os = "linux")]
mod session_bind;

/// Something that handles line-oriented RPCs from within the sandbox.
pub trait Channel: Send {
    // Return true to close the connection.
    fn handle(&mut self, stream: &mut UnixStream, line: &str, rootfs: &Path);

    /// Handles a request line that was not valid UTF-8. `line` is its lossy
    /// decode, with each invalid byte replaced by U+FFFD, and `raw` is the
    /// line as the box sent it, so a channel can tell which values held an
    /// invalid byte. The default handles `line` as [`Channel::handle`] does.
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

/// The name of the working directory inside a session sandbox: the host
/// directory given to [`Config::with_session_dirs`] is bind-mounted at
/// `/{SESSION_DEFAULT_WD}` unless the config overrides the name.
///
/// Exported so callers that have to translate between a path typed inside the
/// sandbox and the host directory backing it agree with the mount on where it
/// lives.
///
/// [`Config::with_session_dirs`]: config::Config::with_session_dirs
pub const SESSION_DEFAULT_WD: &str = "workbench";

/// The name of the home directory inside a session sandbox: the host directory
/// given to [`Config::with_session_dirs`] is bind-mounted at `/{SESSION_HOME}`.
///
/// Exported for the same reason as [`SESSION_DEFAULT_WD`].
///
/// [`Config::with_session_dirs`]: config::Config::with_session_dirs
pub const SESSION_HOME: &str = "home";

/// An initialized sandbox.
///
/// Sandboxes can have a [`Channel`] wired to the outside world for interactive operations and mutations
/// to the sandbox itself that originate from inside the sandbox. Pass `()` as the channel to have this
/// be effectively disabled.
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

// Sandbox initialization
impl<C: Channel> Sandbox<C> {
    /// The working directory a command in this sandbox starts in, as an
    /// absolute path inside the sandbox.
    ///
    /// Exposed so a caller that runs a process in this sandbox by some route
    /// other than [`Self::command`] — minimald joining a live session's
    /// namespaces — starts it where the sandbox's own process started.
    pub fn command_cwd(&self) -> Result<String, Error> {
        self.config.command_cwd()
    }

    /// The environment a command in this sandbox is launched with, before any
    /// per-invocation additions. Companion to [`Self::command_cwd`].
    #[must_use]
    pub fn command_env(&self) -> std::collections::BTreeMap<String, String> {
        self.config.command_env()
    }

    /// The host-side twin of the report file a leaf-bearing box's pre-exec
    /// closure writes into its daemon run directory (`/run/.minimal`, see
    /// [`DAEMON_RUN_DIR_NAME`]) — the same file, through that directory's
    /// bind, named by the leaf ([`classifier::closure_report_name`]).
    ///
    /// For the daemon to read after the spawn: which cover the box took over
    /// its classifier tree (the design's read-only cgroup2 mount of the
    /// namespace root, or the recorded tmpfs fallback, with the errno that
    /// forced it), or the errno the closure died on where the box never
    /// reached its program — the `127` the spawn then reports, whose stderr
    /// is the box's own stdio and reaches no daemon log without this file.
    ///
    /// `leaf` names a leaf this sandbox's box was placed in; the caller that
    /// created the leaf is the caller that reads the report.
    #[must_use]
    pub fn closure_report_path(&self, leaf: &config::ClassifierLeaf) -> PathBuf {
        let name = leaf
            .dir()
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .map(classifier::closure_report_name)
            .unwrap_or_else(|| classifier::closure_report_name("unnamed-leaf"));
        daemon_run_dir(&self.base_dir).join(name)
    }

    /// Holds the program of every command `container` spawns at a start gate:
    /// the command's pre-exec closure builds the whole box — namespaces,
    /// classifier placement, credentials, seal — and then waits, before it
    /// execs the program, until the returned [`StartGate`] is released or
    /// dropped.
    ///
    /// For a launch whose box must exist before its program may run: minimald
    /// runs a session's activate hooks in the namespaces of a box it launched
    /// for them, and the box's program is the session's interactive shell,
    /// whose startup files are the user's own and must not run before those
    /// hooks have.
    ///
    /// The gate is a FIFO in the box's daemon run directory (`/run/.minimal`,
    /// see [`DAEMON_RUN_DIR_NAME`]), which the daemon creates and
    /// holds open for writing; the box opens it for reading and waits for
    /// end-of-file, which the kernel delivers when the last writer closes.
    /// Each call makes a FIFO of its own, so two gates on one sandbox never
    /// share one: a container's commands wait at the gate its own call
    /// returned, and releasing one gate starts no other container's program.
    #[cfg(target_os = "linux")]
    #[tracing::instrument(level = "info", skip_all, err)]
    pub fn hold_start(&self, container: &mut Container) -> Result<StartGate, Error> {
        container.hold_start()
    }

    /// Creates a new sandbox, containing all filesystem state within `base_dir`.
    #[tracing::instrument(level = "info", skip_all, err)]
    pub(crate) fn new(base_dir: PathBuf, config: Config, channel: C) -> Result<Self, Error> {
        // Setup the rootfs
        let rootfs = base_dir.join("rootfs");
        fs::create_dir_all(&rootfs)
            .map_err(|e| Error::IO("create rootfs dir", rootfs.clone(), e))?;
        let hardlinking_start = SystemTime::now();
        // The record names each differing path with the layer that lost;
        // the layers, in link order, are what finds the one that won
        // (`log_rootfs_collisions`).
        let mut collisions = common::LinkCollisions::recording();
        let mut layers: Vec<PathBuf> = Vec::with_capacity(config.rootfs.len() + 2);
        for i in config.rootfs.iter() {
            let layer = match i {
                config::SandboxMapped::Dir(p) => p.as_path(),
                config::SandboxMapped::TempDir(td) => td.path(),
                config::SandboxMapped::File(p) | config::SandboxMapped::FileCopy { src: p, .. } => {
                    return Err(Error::MappedFile(p.clone()));
                }
            };
            hardlink_dir_contents_counted(layer, &rootfs, &mut collisions)?;
            layers.push(layer.to_path_buf());
        }
        let synth = base_dir.join("synth");
        hardlink_dir_contents_counted(&synth, &rootfs, &mut collisions)?;
        layers.push(synth);

        // MINIMAL_INTERNAL_CS_BUILD bundle: when the env var is "1"
        // AND the convention path exists on host, hardlink that
        // directory's contents into the sandbox rootfs root. This is
        // the same mechanism the public `extra_rootfs` field used to
        // provide; it now happens behind the (undocumented) CS flag
        // with a hardcoded convention path, so there's no new public
        // API surface.
        //
        // Convention: minimalmertic's hermetic-builder-rs stages its
        // CS-only cache bundle (cargo-vendor, npm-cache, pnpm-store,
        // bun-cache, pip-wheels, rust-stage0, goproxy) at
        // /root/.cache/minimal/cs-mirror/. Inside the sandbox these
        // appear at /cargo-vendor, /goproxy, etc. — top-level paths
        // matching the existing pkg-build.sh offline-cache idiom.
        //
        // Inert when env var unset or the convention path doesn't
        // exist (tests, dev environments, non-CS callers).
        if std::env::var("MINIMAL_INTERNAL_CS_BUILD").as_deref() == Ok("1") {
            let cs_mirror = Path::new("/root/.cache/minimal/cs-mirror");
            if cs_mirror.exists() {
                hardlink_dir_contents_counted(cs_mirror, &rootfs, &mut collisions)?;
                layers.push(cs_mirror.to_path_buf());
            }
        }
        log_rootfs_collisions(&collisions, &layers, &rootfs);
        tracing::trace!("rootfs hardlinking took {:?}", hardlinking_start.elapsed());

        // On aarch64, autotools/libtool defaults to installing libraries
        // into lib64/. Create a usr/lib64 → lib symlink in the rootfs so
        // configure scripts detect it and use usr/lib/ instead. Also create
        // the same symlink in the output directory so DESTDIR installs that
        // still target lib64/ land in lib/ transparently. A sandbox with no
        // `usr/` of its own, such as a build box's fetch process, has nothing
        // to link.
        let usr_lib64 = rootfs.join("usr").join("lib64");
        if fs::exists(rootfs.join("usr")).unwrap_or(false)
            && !fs::exists(&usr_lib64).unwrap_or(true)
        {
            std::os::unix::fs::symlink("lib", &usr_lib64)
                .map_err(|e| Error::IO("create usr/lib64 symlink", usr_lib64, e))?;
        }

        // Setup the working directory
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

                // Mirror the usr/lib64 → lib symlink into the output dir so
                // that DESTDIR installs targeting lib64/ land in lib/.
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

        // Create bind-mount targets for the file mappings (none for an
        // isolated working directory).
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

        // Setup /state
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

        // Create /run/minenv_sock as the pipe to higher-level functions.
        let run_dir = base_dir.join("run");
        fs::create_dir_all(&run_dir).map_err(|e| Error::IO("mkdir /run", run_dir.clone(), e))?;
        fs::set_permissions(&run_dir, Permissions::from_mode(0o700))
            .map_err(|e| Error::IO("set perms /run", run_dir.clone(), e))?;
        let sock_path = run_dir.join("minenv_sock");
        let listener = listener::Listener::new(&sock_path, &rootfs, channel)
            .map_err(|e| Error::IO("creating env socket", sock_path, e))?;
        // When the box runs as the box kernel ids (`BoxIds::Kernel`), `/run`
        // is the one writable bind of the box that is not idmapped (the
        // launch closure writes below it, in `/run/.minimal`, as the
        // namespace's root, which no idmap maps). The directory and the
        // socket are given to the box kernel ids, so the box reaches the
        // socket and owns the directory.
        #[cfg(target_os = "linux")]
        if box_ids()? == BoxIds::Kernel {
            give_run_dir_to(
                &run_dir,
                c"minenv_sock",
                config::BOX_KERNEL_UID,
                config::BOX_KERNEL_GID,
            )
            .map_err(|e| {
                Error::IO(
                    "giving the box's /run directory to the box's user",
                    run_dir.clone(),
                    e,
                )
            })?;
        }
        // The daemon run directory (`DAEMON_RUN_DIR_NAME`): where the closure
        // report and the start gates live, out of the box's reach under a root
        // daemon. Made here, after the chown above, so it stays the daemon's:
        // nothing gives it to the box's ids on either path. Under an
        // unprivileged daemon the box's kernel uid is the daemon's own, which
        // owns this directory as it owns the rest of `/run`.
        let daemon_run = daemon_run_dir(&base_dir);
        use std::os::unix::fs::DirBuilderExt as _;
        match fs::DirBuilder::new().mode(0o700).create(&daemon_run) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Only a real directory (not a symlink) the daemon owns is
                // reused; anything else at the name is refused, not followed.
                let meta = fs::symlink_metadata(&daemon_run)
                    .map_err(|e| Error::IO("inspecting /run/.minimal", daemon_run.clone(), e))?;
                #[cfg(target_os = "linux")]
                let owned =
                    std::os::unix::fs::MetadataExt::uid(&meta) == nix::unistd::geteuid().as_raw();
                #[cfg(not(target_os = "linux"))]
                let owned = true;
                if !meta.file_type().is_dir() || !owned {
                    return Err(Error::IO(
                        "reusing /run/.minimal",
                        daemon_run,
                        std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            "the entry is not a directory the daemon owns",
                        ),
                    ));
                }
            }
            Err(e) => return Err(Error::IO("mkdir /run/.minimal", daemon_run, e)),
        }
        fs::set_permissions(&daemon_run, Permissions::from_mode(0o700))
            .map_err(|e| Error::IO("set perms /run/.minimal", daemon_run.clone(), e))?;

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
    /// The libc-only seccomp-BPF filter installed by this container before
    /// exec. Stored as a `&'static` because a hakoniwa command closure is
    /// `'static` and the filter must live as long as any command spawned from
    /// this container.  The value is one of the process-wide `OnceLock`
    /// builds ([`socket_family_filter_for_none_box`], or the
    /// confined-families one), shared by every container running under that
    /// seal; nothing is leaked per sandbox.
    socket_family_filter: &'static SocketFamilyFilter,
    /// Whether the launch unshares a fresh network namespace for the box, so
    /// its pre-exec closure brings that namespace's `lo` up.  A box sharing
    /// the host's (or VM's) namespace leaves its `lo` alone.
    fresh_netns: bool,
    /// The start gate a command from this container waits at before it execs
    /// its program, as the box spells it (`/run/.minimal/<START_GATE_NAME>-<n>`). Set by
    /// [`Sandbox::hold_start`]; `None` runs the program at once.
    start_gate: Option<PathBuf>,
    /// The box's daemon run directory on the daemon's side
    /// ([`daemon_run_dir`]), where [`Self::hold_start`] makes the start
    /// gate's FIFO.
    run_dir: PathBuf,
    /// Whether a command from this container calls `setsid(2)` in its
    /// pre-exec closure, without taking a controlling terminal. Set by
    /// [`Container::set_session_leader_without_terminal`].
    new_session: bool,
    /// The patches whose mount point is in the session's home or workbench,
    /// bound by a command's pre-exec closure through handles rather than by
    /// hakoniwa by path, sorted by where they land (inbox#1152; see the
    /// `session_bind` module).
    session_binds: Vec<session_bind::SessionBind>,
}

/// The prefix of a start gate's FIFO name in the box's daemon run directory
/// ([`DAEMON_RUN_DIR_NAME`]); each gate adds its own number. See
/// [`Sandbox::hold_start`].
pub const START_GATE_NAME: &str = "minimal-start-gate";

/// The directory below the box's `/run` that holds the two files the daemon's
/// side of a launch writes and reads: the closure report
/// ([`Sandbox::closure_report_path`]) and the start gates
/// ([`Sandbox::hold_start`]).
///
/// Under a root daemon the box owns `/run` itself (see `Sandbox::new`), so an
/// entry there is one the box can rename, remove or replace between two
/// launches of the same sandbox, and the root-side writers and readers would
/// follow whatever it left. This directory is the daemon's: mode 0700, never
/// given to the box's ids, and bound into the box as a mountpoint of its own,
/// which the box can neither rename nor unlink, and as a uid other than its
/// owner cannot traverse. Under an unprivileged daemon the box holds the
/// daemon's own kernel uid, so it can reach this directory as it reaches the
/// rest of `/run`.
///
/// Spelled host-side by [`daemon_run_dir`] and in the box by
/// `daemon_run_dir_in_box`.
pub const DAEMON_RUN_DIR_NAME: &str = ".minimal";

/// The host side of the daemon run directory ([`DAEMON_RUN_DIR_NAME`]) of the
/// sandbox whose base directory is `base_dir`.
#[must_use]
pub fn daemon_run_dir(base_dir: &Path) -> PathBuf {
    base_dir.join("run").join(DAEMON_RUN_DIR_NAME)
}

/// The daemon run directory ([`DAEMON_RUN_DIR_NAME`]) as the box spells it.
#[cfg(target_os = "linux")]
fn daemon_run_dir_in_box() -> PathBuf {
    Path::new("/run").join(DAEMON_RUN_DIR_NAME)
}

/// The daemon's half of a box's start gate: the one writer of the FIFO the
/// box's first process waits on, just before it execs its program. The
/// program runs once every writer has closed, so dropping this — or calling
/// [`Self::release`], which says so at the call site — lets it start. A
/// daemon that loses the gate any other way (its host dropped, the daemon
/// gone) releases it too: the gate can delay the program, never wedge it.
#[derive(Debug)]
pub struct StartGate {
    _writer: std::os::fd::OwnedFd,
    /// The FIFO, host-side, removed when the gate goes. A box that has not
    /// opened it by then finds no gate and runs at once, which is what a
    /// released gate means anyway.
    path: PathBuf,
    /// Never sent on: it is dropped with the gate, after the writer, which is
    /// how [`Self::released`] learns that the program may exec.
    released: tokio::sync::watch::Sender<()>,
}

impl StartGate {
    /// Lets the gated program exec.
    pub fn release(self) {}

    /// Resolves once this gate is released or dropped: the moment from which
    /// the gated program may exec. It holds nothing of the gate, so it can
    /// outlive it, and resolves at once when awaited after the gate is gone.
    pub fn released(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut gate = self.released.subscribe();
        async move { while gate.changed().await.is_ok() {} }
    }
}

impl Drop for StartGate {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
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

    /// Makes each command from this container the leader of a new session
    /// and process group, as [`Self::set_session_leader`] does, without a
    /// controlling terminal. For a program whose stdin is not a terminal:
    /// hakoniwa's own session step fails there, on `TIOCSCTTY`, before the
    /// program runs.
    pub fn set_session_leader_without_terminal(&mut self) {
        self.new_session = true;
    }

    /// Holds the program of every command this container spawns at a start
    /// gate, as [`Sandbox::hold_start`] does. For a caller that has the
    /// container but not its sandbox: the task launch, whose sandbox
    /// `mctx::Env` keeps.
    #[tracing::instrument(level = "info", skip_all, err)]
    pub fn hold_start(&mut self) -> Result<StartGate, Error> {
        use std::os::fd::FromRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;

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
        // `O_NOFOLLOW` and `O_NOCTTY`: the open is the one just made, never
        // a symlink or a terminal something else put at the name.
        // SAFETY: `open(2)` with a NUL-terminated path.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY,
            )
        };
        if fd < 0 {
            return Err(Error::IO(
                "opening the start gate",
                path,
                std::io::Error::last_os_error(),
            ));
        }
        self.start_gate = Some(daemon_run_dir_in_box().join(&name));
        Ok(StartGate {
            // SAFETY: `fd` is a fresh descriptor nothing else owns.
            _writer: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
            path,
            released: tokio::sync::watch::channel(()).0,
        })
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
        // Both are derived from the config rather than built here, so that a
        // process injected into a *running* sandbox (minimald's `nsenter`) can
        // reproduce the same working directory and environment without a second
        // definition of them drifting from this one.
        command.current_dir(sandbox.config.command_cwd()?);
        command.envs(sandbox.config.command_env());
        for (k, v) in envs.into_iter() {
            command.env(k.as_ref(), v.as_ref());
        }

        // Every box execs with the same credentials: as the unprivileged box
        // uid inside its user namespace, with no_new_privs set and the
        // capabilities no box may hold dropped from its bounding set — the one
        // capability set an exec does not clear. The closure below runs at the
        // only moment that is possible, while the process still holds
        // CAP_SETPCAP in its user namespace, and installs the box's
        // socket-family seal there at the same moment hakoniwa would load a
        // libseccomp filter. A box with a classifier leaf also joins it in the
        // same closure — the last moment the process still sits in the
        // daemon's cgroup namespace, where the leaf is reachable.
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
        )?;

        Ok(command)
    }
}

/// The classifier tree each host-address box's egress verdict is decided on
/// (NET-079, design §4.1): one cgroup tree per daemon, holding a leaf for the
/// daemon itself and one leaf per box.
///
/// ```text
/// <TREE_ROOT>/            delegated to the daemon's account — the directory
///                         plus its cgroup.procs, cgroup.threads and
///                         cgroup.subtree_control, the whole v2 delegation
///                         contract. The kernel reads a write to a
///                         cgroup.procs as a migration that needs write on
///                         the *common ancestor* of source and destination,
///                         so the contract is what makes the daemon's own
///                         entry (and each box's) possible at all — and the
///                         mount root above the tree, whose `cgroup.procs`
///                         the contract does not cover, is the one file a
///                         process outside the tree cannot write to get in.
///                         No process ever lives here and no controller is
///                         ever enabled on it (the no-internal-process rule —
///                         a controller on a process-bearing cgroup makes
///                         every child below it `domain invalid`, spike
///                         finding F)
///   daemon/               the daemon and its own helpers; entered at startup
///   boxes/                every box leaf lives under here, and the daemon
///                         never places itself under it (NET-078's two
///                         identities)
///     deny/               the subtree a box whose declaration admits no
///                         destination lives in: the packet-filter rule that
///                         refuses a deny-all box's connections matches this
///                         subtree by cgroup path, so no leaf may sit
///                         directly under `boxes/` — one there would be
///                         decided by no rule at all (NET-079)
///     allow/              every other box, whatever it declared: the shipped
///                         allow-all included, and its traffic is one of the
///                         cohort's (NET-078)
///       <box-id>/         one leaf per box, named by its session id, created
///                         before the spawn and removed after the box is
///                         reaped; an empty one a daemon death left behind is
///                         swept at the next daemon start
/// ```
///
/// Natively the tree is installed by the privileged step
/// (`scripts/install-host-classifier.sh`), which delegates it to the daemon's
/// account and leaves the cgroup2 mount root above it root-owned. Delegation
/// does not move the daemon itself: a process cannot migrate itself into the
/// tree from `user.slice`, where the daemon's first hop's common ancestor is
/// the root-owned mount root, so natively the daemon must be *placed* — the
/// installer's `--pid` step for a running daemon, or a systemd unit with
/// `Delegate=yes` for one it starts — and a daemon that is not inside the
/// tree does not place its boxes either (NET-079's exception: unenforced,
/// never refused, and never a box that dies joining a leaf it cannot join).
/// In a microVM the guest daemon is pid 1 and roots its own tree under the
/// cgroup2 mount the guest boot path makes with namespace delegation.
///
/// **Why a box stays in its leaf.** The box's leaf is the root of its cgroup
/// namespace (architecture, *Box Resources*): the box's first process joins
/// the leaf in its pre-exec closure, *then* unshares the cgroup namespace —
/// `unshare(CLONE_NEWCGROUP)` roots the new namespace at the cgroup the
/// caller stands in, so the namespace is rooted where the box already stands.
/// Any cgroup view the box could mount after that starts at the namespace
/// root — the leaf itself — so a sibling leaf is neither visible nor
/// reachable, and with cgroup2 mounted `nsdelegate` the root's own
/// `cgroup.procs` is not writable from inside the namespace (it is a
/// delegation boundary, and the process running as the delegated account
/// inside it holds no capability over it). The tree the sandbox binds at the
/// conventional mountpoint for the join is *covered* once the join has run —
/// with the design's own cover, a read-only cgroup2 mount of the namespace
/// root, so the host's cgroup mount stays out of the box's mount namespace
/// while the box keeps exactly the view a cgroup-aware runtime expects to
/// find: its own limit readable (`memory.max`) at the conventional place, no
/// cgroup but its own reachable, its own root's `cgroup.procs` not writable.
/// Where the kernel refuses that mount inside the box's user namespace, the
/// bind is covered by an empty read-only tmpfs instead — a *recorded
/// fallback*, never the design's cover: the box still has no cgroup path to
/// write a migration to, but none to read a limit from either, which is why
/// the fallback is reported through the sandbox's `/run` for the daemon to
/// warn, marked in the box's own environment (`MINIMAL_CLASSIFIER_COVER`),
/// and asserted by the tests branch by branch rather than passed off as the
/// design. The barrier against a box is therefore its cgroup-namespace root
/// plus `nsdelegate` plus that cover — not the slice's uid, which the box
/// shares with the daemon. Of those layers, the cover is the one the
/// stand-in-tree tests can assert per branch (nothing resolves under the
/// fallback's tmpfs; under the design's cover the box's own `memory.max`
/// resolves and a sibling's path does not); the namespace root needs the
/// kernel's own bookkeeping to see, which is what the delegated-tree test
/// asserts: the host-side `cgroup.procs` holds the box's pid while the box
/// reads `0::/`.
pub mod classifier {
    use crate::config;
    use std::path::{Path, PathBuf};

    /// The daemon's tree root: where the host's cgroup2 mount carries the
    /// tree — `/sys/fs/cgroup/minimald.slice` natively and in the guest, whose
    /// daemon mounts cgroup2 at the conventional place itself.
    pub const TREE_ROOT: &str = "/sys/fs/cgroup/minimald.slice";

    /// The leaf the daemon itself runs in: a **sibling** of every box leaf,
    /// never the tree root (spike finding F), so the daemon's own fetches are
    /// decided as node-plane traffic (NET-080) and a controller enabled on
    /// the root can never make the box leaves unusable.
    pub const DAEMON_LEAF: &str = "daemon";

    /// The host-address cohort: every box leaf lives under here, and the
    /// daemon never places itself under it (NET-078's two identities).
    pub const BOXES_DIR: &str = "boxes";

    /// The presence marker of the packet-filter table the privileged step
    /// installs (NET-079): a cgroup directory under the tree root — on real
    /// cgroupfs a plain file cannot exist, so the marker is a cgroup that
    /// holds no process, and on the stand-in trees a test rehearses against
    /// it is a directory. The step writes it *after* the one `nft -f`
    /// transaction that loads the table succeeds, so it records "the table
    /// that decides a deny-all box's connections is loaded" — and the daemon
    /// probes it read-only, because listing a table needs the very
    /// capability the step runs with (`nft list table` is CAP_NET_ADMIN).
    /// Nothing else creates it: the guest builds its own tree but no table,
    /// so a guest's marker is honestly absent and its recorded state says
    /// the table is not there.
    pub const TABLE_MARKER: &str = "classifier-table";

    /// The conventional cgroup2 mountpoint: where the box's classifier tree
    /// is bound for the join, and where the cover — the design's read-only
    /// cgroup2 mount of the box's own namespace root, or the recorded empty
    /// read-only tmpfs fallback — is mounted over that bind once the join
    /// has run. It is the one place a cgroup-aware runtime looks, so it is
    /// the one place the cover has to hold: under the design's cover the
    /// box finds its own limit there and no cgroup but its own; under the
    /// fallback it finds no cgroup path at all — none to read a limit
    /// from, and none to write a migration to.
    pub const CONVENTIONAL_CGROUP2_MOUNTPOINT: &str = "/sys/fs/cgroup";

    /// The daemon's own leaf under `root`.
    #[must_use]
    pub fn daemon_leaf(root: &Path) -> PathBuf {
        root.join(DAEMON_LEAF)
    }

    /// The cgroup.v2 names the kernel reserves for its own files: a leaf named
    /// `cgroup.procs` cannot be created and would shadow a migration target.
    const RESERVED_PREFIX: &str = "cgroup.";

    /// The box-id a session's name becomes: a single path component the kernel
    /// will accept, derived rather than trusted, because a session name is
    /// user input and the leaf is a directory in a root-owned tree.
    ///
    /// `[A-Za-z0-9][A-Za-z0-9._-]*`, truncated to the 64 bytes a cgroup name
    /// is expected to fit in: no separator (a `..` or a `/` would escape the
    /// cohort), no leading dot or dash (a hidden name is never the intent),
    /// and never the kernel's own `cgroup.` prefix. A name that sanitizes to
    /// nothing at all still gets a leaf of its own, not the cohort directory
    /// itself.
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

    /// The leaf for `box_id` under `root`, in the cohort subtree `verdict`
    /// picks — `<root>/boxes/<deny|allow>/<box-id>`, never
    /// `<root>/boxes/<box-id>`: both subtrees share one depth, so the
    /// cohort's source-identity match (NET-078) covers a leaf in either
    /// subtree at the same level, and the deny-all refusal (NET-079) matches
    /// the `deny` subtree alone — a leaf directly under the cohort would be
    /// decided by no rule at all, which is why none may sit there. A
    /// directory in the daemon's own namespaces, resolved before any of the
    /// box's namespaces exist.
    #[must_use]
    pub fn box_leaf(root: &Path, box_id: &str, verdict: config::Verdict) -> PathBuf {
        root.join(BOXES_DIR)
            .join(verdict.dir_name())
            .join(sanitize_box_id(box_id))
    }

    /// The name of the report file the box's pre-exec closure writes into
    /// the sandbox's read-write `/run`, named by the leaf the box is placed
    /// in so two sessions never share one. Spelled identically from both
    /// sides of the `/run` bind: by the closure, which knows the leaf only
    /// as the `cgroup.procs` it joined, and by the daemon, which knows the
    /// leaf directory it created — see [`crate::Sandbox::closure_report_path`]
    /// for the host-side twin. The report carries what nothing else can:
    /// which cover the box took over its classifier tree, or the errno the
    /// closure died on before the program ran.
    #[must_use]
    pub fn closure_report_name(box_id: &str) -> String {
        format!("minimal-closure-{box_id}")
    }

    /// Creates the box's leaf under `root`, in the subtree `verdict` picks,
    /// before the box's first process exists. Requires the tree the
    /// privileged step installs (or the guest daemon builds): the cohort's
    /// two subtrees must already exist and be delegated to the daemon's
    /// account, and their absence is the `NotFound` that tells the daemon
    /// this host has no per-box classifier at all — the box then runs
    /// unenforced, never refused (NET-079's exception).
    ///
    /// A leaf that already exists is surfaced, not reused: the leaf is named
    /// by its session's id, so on a fresh launch an existing one is a
    /// collision — another session holds it — and [`sweep_box_leaves`] has
    /// already taken the empty directories a daemon death leaves behind.
    pub fn create_box_leaf(
        root: &Path,
        box_id: &str,
        verdict: config::Verdict,
    ) -> std::io::Result<PathBuf> {
        let leaf = box_leaf(root, box_id, verdict);
        std::fs::create_dir(&leaf).map(|()| leaf)
    }

    /// Moves `pid` into the cgroup whose `cgroup.procs` is `procs` — the one
    /// migration primitive the whole placement rests on. A write is a
    /// migration command, not file content, so the kernel ignores the file's
    /// offset entirely; the pid is therefore *appended*, so that over any
    /// filesystem — cgroup2, where the kernel holds the membership, or the
    /// stand-in tree a test builds — each call places one more process rather
    /// than replacing the last. A process inherits its cgroup at fork, so a
    /// box is placed by moving the processes that were forked before the leaf
    /// existed, and everything they fork later lands in it without help.
    ///
    /// The `cgroup.procs` is never created here: a missing one means the leaf
    /// is not a cgroup at all, and that is the `NotFound` the caller should
    /// see, not a stray file a later write would fill.
    pub fn place_pid(procs: &Path, pid: u32) -> std::io::Result<()> {
        use std::io::Write as _;

        let mut file = std::fs::OpenOptions::new().append(true).open(procs)?;
        file.write_all(format!("{pid}\n").as_bytes())
    }

    /// Moves a sandbox's supervisor, `pid`, into `leaf` and confirms it
    /// there: the one function every launch in a box's leaf — a box's own
    /// launch, a sandbox run, a task — places its supervisor with.
    ///
    /// The supervisor is the one process of a sandbox that never runs the
    /// pre-exec closure that joins the leaf: hakoniwa forks it inside
    /// `spawn()`, in the cgroup of whoever spawned it. So the spawner writes
    /// it in, from its own namespaces, and then reads the leaf's
    /// `cgroup.procs` back, which must list it. Both name pids in the
    /// spawner's PID namespace, where `pid` is the one the spawn returned.
    ///
    /// A supervisor that already exited is no process of the run left
    /// outside the leaf, so a failure for a supervisor that is a zombie is
    /// `Ok`. Every launch in a leaf holds its program at a start gate until
    /// this returns, but the supervisor can still end first: the box can
    /// fail to build before it reaches its gate.
    /// `pid` must be the caller's own unreaped child, so that it still names
    /// the supervisor. Any other `Err` means the supervisor is not in the
    /// leaf.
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

    /// What a refused join of a box's leaf most likely means, for the line
    /// the box's launch fails with: `None` for an error that is not a
    /// refusal. The kernel moves a process into a cgroup only for a writer
    /// of the `cgroup.procs` of the closest cgroup the process's own cgroup
    /// and the leaf share, so a refusal says the process was somewhere the
    /// daemon's tree does not reach — the scope a CPU weight put a box's
    /// build in, before gominimal/inbox#1219, was such a place.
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

    /// Removes the box's leaf, once its last process is gone: a cgroup
    /// directory is removed with `rmdir` and refuses while it holds a process
    /// or a child cgroup, which is the failure a still-running box must
    /// produce. A leaf that is already gone is success — removal is owed
    /// once, not exactly once.
    pub fn remove_box_leaf(leaf: &Path) -> std::io::Result<()> {
        match std::fs::remove_dir(leaf) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Removes the empty box leaves a daemon death leaves behind: a box's
    /// leaf is removed when its launch is abandoned and when its process is
    /// reaped, but nothing removes one when the daemon is killed first, and a
    /// leaf named by its session's id must never be mistaken for a leftover
    /// one the next launch of that id could take. Each is removed with the
    /// same `rmdir` [`remove_box_leaf`] uses, and the kernel's refusal while
    /// a cgroup holds a process is the sweep's own test of emptiness: a leaf
    /// that goes was nobody's, and a leaf that stays belongs to a session the
    /// daemon no longer knows — which is the collision its next launch
    /// reports rather than a directory it reuses. A missing cohort is not an
    /// error; it is the host with no tree at all.
    ///
    /// Sweeps *both* subtrees and nothing else: a box's leaf is always under
    /// one of them (NET-079), so the cohort's own direct children — the two
    /// subtrees the step installs — are not the sweep's to test. A leaf left
    /// directly under the cohort by a daemon predating the subtrees is not
    /// swept either: `rmdir` on a direct child would remove the subtrees
    /// themselves the moment both were empty, so the sweep keeps to the
    /// leaves it could own.
    ///
    /// Returns the leaves it removed, so the caller can say what it swept.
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
                // `rmdir` refuses — `EBUSY` over a real tree, `ENOTEMPTY`
                // over a stand-in holding a `cgroup.procs` — whatever still
                // has a session in it, and that refusal is kept, not an
                // error: the sweep owes a leaf its removal only when the
                // leaf is empty.
                if std::fs::remove_dir(&path).is_ok() {
                    swept.push(path);
                }
            }
        }
        Ok(swept)
    }

    /// Whether this daemon can place a box process in a leaf under `root` —
    /// the daemon-side half of the placement, proved by doing it: a
    /// throwaway child of this process migrates into a throwaway leaf and
    /// back out, and the probe succeeding is the only evidence that the join
    /// the box's own pre-exec closure makes can succeed. The leaf is made in
    /// the subtree `verdict` picks, the same one the launch's own leaf will
    /// live in: the subtrees share one delegation, but the probe answers for
    /// the cgroup the box is actually about to be placed in.
    ///
    /// The kernel gates that migration on write permission to the
    /// `cgroup.procs` of the *common ancestor* of source and destination, so
    /// the probe is exactly the question that matters: a daemon outside the
    /// delegated tree — one systemd starts in `user.slice`, whose first hop's
    /// common ancestor is the root-owned cgroup2 mount root — fails with the
    /// same `EACCES` the box's join would die on, and its daemon then knows
    /// to place no box at all rather than to spawn one that dies taking a
    /// leaf it cannot take (NET-079's exception, decided at the launch
    /// rather than in the box). A daemon inside the tree — placed by the
    /// installer's `--pid` step or a `Delegate=yes` unit, or entered by its
    /// own pid-1 hand in the guest — needs no help, and every launch pays
    /// one throwaway migration for the proof.
    #[cfg(target_os = "linux")]
    pub fn probe_child_placement(root: &Path, verdict: config::Verdict) -> std::io::Result<()> {
        // A throwaway leaf under the cohort, in the verdict's subtree, named
        // by this daemon's pid and a per-process counter so two concurrent
        // probes in one daemon never share one. The counter is a static
        // atomic: the probe is called from a single daemon process, and the
        // counter's only job is to make each probe's leaf unique within that
        // process.
        static PROBE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = PROBE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let leaf = box_leaf(
            root,
            &format!("placement-probe-{}-{}", std::process::id(), n),
            verdict,
        );
        std::fs::create_dir(&leaf)?;
        let placed = place_child_in(&leaf.join("cgroup.procs"));
        // The throwaway leaf is owed its removal. The child is gone by now,
        // so over a real tree the kernel allows it; a refusal here is left
        // alone — the probe has its answer, and the empty leaf is swept at
        // the next daemon start by `sweep_box_leaves`.
        let _ = std::fs::remove_dir(&leaf);
        placed
    }

    /// Forks a child that writes its own pid to `procs`, and reports the
    /// child's migration: `Ok(())` when the write placed it, the write's own
    /// errno otherwise. Never called but by [`probe_child_placement`].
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
            // The child's report is its exit status: 0 for a placement made,
            // the migration's own errno for one refused. `Error::last_os_error`
            // is `Error::Os(RawOsError)` around this thread's errno — no
            // allocation, so it belongs to the async-signal-safe set the
            // child may run.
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

    /// The child half of the placement probe: this process writes its own
    /// pid to `path` with the raw syscalls, the same migration the box's
    /// pre-exec closure makes. `Ok(())` is a placement made; an `Err` carries
    /// the failing syscall's errno for the exit status. No `O_CREAT`: a
    /// missing `cgroup.procs` is a missing leaf and is reported, not made.
    #[cfg(target_os = "linux")]
    unsafe fn place_self_in(path: *const libc::c_char) -> Option<()> {
        // SAFETY: `open(2)` reads its arguments; the flags are the append
        // the migration primitive uses, and `O_CLOEXEC` keeps the descriptor
        // from crossing the exec this child never reaches anyway.
        let fd = unsafe { libc::open(path, libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC) };
        if fd == -1 {
            return None;
        }
        // The pid is formatted by hand into a stack buffer: `format!` would
        // allocate, and this is the pre-exec environment.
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

    /// This process's cgroup as the kernel names it: the `0::` line of
    /// `/proc/self/cgroup`, without its prefix — the v2 spelling, which a
    /// v1 host does not carry. This is where the *daemon* stands, and what a
    /// placement advisory can name: a daemon outside the delegated tree
    /// reads the cgroup its supervisor put it in, and a daemon inside it
    /// reads the leaf it entered.
    #[must_use]
    pub fn own_cgroup_path() -> Option<String> {
        std::fs::read_to_string("/proc/self/cgroup")
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .map(str::to_string)
    }

    /// The command a person runs on this host to give this daemon a
    /// classifier tree: the installed CLI's own verb, `min finalize-install`
    /// (NET-122), which carries the privileged step itself and installs it
    /// for the account this daemon runs as. The hint spells the whole
    /// command: no placeholder — an un-enrolled host has no source identity
    /// to be told (NET-078: its two identities are the classifier's own
    /// cgroup matches, translated to nothing) — and no remote fetch, because
    /// the step the CLI carries is the step of the release it came from.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn install_hint() -> String {
        "min finalize-install".to_string()
    }

    /// Makes one level of the classifier layout, taking `AlreadyExists` as
    /// success: more than one hand builds the layout — the installer's,
    /// a previous daemon's, this entry's own on a restart — and a level is
    /// owed exactly one maker, so an entry that finds one made is not an
    /// error to report but the common case to build on. Every other errno is
    /// the caller's, unchanged: a `NotFound` is a parent this entry could not
    /// make, a `PermissionDenied` a tree this account has no privilege over.
    ///
    /// Says whether this call made the level: `true` for a cgroup that was
    /// not there, `false` for one found made.
    fn make_cgroup(dir: &Path) -> std::io::Result<bool> {
        match std::fs::create_dir(dir) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Moves this process into `root`'s [`DAEMON_LEAF`], as the daemon does at
    /// startup: its own traffic then leaves from a leaf of its own (NET-080),
    /// never classed with a box's, and the daemon sits in a *sibling* of every
    /// box leaf — never above them, where a controller it enabled for its own
    /// benefit could make the box leaves `domain invalid` (spike finding F).
    ///
    /// Creates the tree first where this process has the privilege to (the
    /// guest's pid 1). Natively the tree is the privileged step's to install,
    /// and entering it is a migration: the daemon's first hop out of
    /// `user.slice` has the root-owned cgroup2 mount root as its common
    /// ancestor, so a daemon that starts outside the delegated tree cannot
    /// make it itself — the installer's `--pid` step or a `Delegate=yes`
    /// unit places it. A daemon left outside keeps running, with its boxes
    /// unenforced: [`probe_child_placement`] is what tells an installed tree
    /// it can place a box in from one it cannot, and nothing boxes into a
    /// leaf before that.
    ///
    /// Also asks the kernel for the `memory` controller on the cohort and on
    /// both of its subtrees — best-effort, and safe: none of them holds a
    /// process, so enabling a controller on any of them breaks no
    /// internal-process rule. A leaf without it carries no `memory.max` at
    /// all, so no reader — a diagnostics bundle on the host side, or the box
    /// itself under the design's own cover — can name the limit a box's
    /// verdict is decided on. The controller reaches the cohort only from
    /// the tree root, and the tree root only from the cgroup above it: a root
    /// this entry made (the guest's) gets both, since nothing stands in a
    /// cgroup it just made and the cgroup2 mount root above it, which holds
    /// this process, is the one cgroup exempt from the internal-process rule.
    /// A root that was already there is the installer's to enable, as root,
    /// before anything is placed in it.
    pub fn enter_daemon_leaf(root: &Path) -> std::io::Result<()> {
        // The layout, top down: the tree root, the cohort, both of its
        // subtrees, then this daemon's own leaf. `create_dir` makes no
        // parent, so each level is made only once the one above it stands —
        // and the guest's pid 1, the one entry that has the privilege to
        // build any of it, boots into a cgroup2 with nothing in it,
        // `minimald.slice` included: the installer is the only other maker
        // of that root, and natively this account cannot make it, so a root
        // that is not there is the guest's to build and a native host's to
        // be left outside. Already-there is the common case everywhere else
        // (the installer made the root, a previous daemon made the rest).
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
        // Over a stand-in tree (a test's) this writes a plain file; over a
        // real tree the kernel takes `+memory` as a subtree_control command
        // and may refuse it — a host without the memory controller, or one
        // that has it threaded off, still gets its boxes placed. Top down:
        // over a real tree a controller reaches a cgroup only once the cgroup
        // above it has enabled it, so the cascade order is the only one that
        // works. A tree root that was already there is not in the cascade
        // and must not be: this process is still a member of it until the
        // `place_pid` below moves it out, and a controller enabled on a
        // cgroup that holds a process makes its children `domain invalid` —
        // the daemon's own leaf among them, the very cgroup this entry exists
        // to take. A root this entry made holds nothing, so it joins the
        // cascade, and so does the cgroup above it: the guest's pid 1 made
        // the root under the cgroup2 mount root it boots in, whose children
        // get a controller only once it is enabled there, and the mount root
        // is the one cgroup the internal-process rule exempts.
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

    /// The cgroup2 mounts named in a `mountinfo`(5) text, with whether each
    /// carries the `nsdelegate` option that makes a cgroup namespace a
    /// delegation boundary — the property a box's confinement rests on.
    ///
    /// Pure over its input so a daemon can report it and a test can read the
    /// mount table a host actually gave it.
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

    /// The cgroup2 mount that decides where a tree named `root` actually
    /// lives: the deepest one containing it, with whether that mount treats
    /// cgroup namespaces as delegation boundaries (`nsdelegate`). A `root`
    /// under no cgroup2 mount is not a cgroup tree at all — plain
    /// directories, whose `cgroup.procs` moves nothing.
    ///
    /// Pure over its input, so the daemon can refuse exactly the hosts whose
    /// "tree" decides nothing and a test can pin the shape it refuses.
    #[must_use]
    pub fn cgroup2_covering(root: &Path, mountinfo: &str) -> Option<(PathBuf, bool)> {
        host_cgroup2_mounts(mountinfo)
            .into_iter()
            .filter(|(mountpoint, _)| root.starts_with(mountpoint))
            // Two mounts can both contain `root` (a nested overmount); the
            // deeper one is the one the tree actually sits on.
            .max_by_key(|(mountpoint, _)| mountpoint.components().count())
    }

    /// Whether the classifier tree at `root` can decide a box's verdict on
    /// this host: the tree must sit on a cgroup2 mount — a directory tree
    /// anywhere else is plain directories, and a box "placed" there is
    /// unenforced while looking placed — and in a guest, where this daemon is
    /// pid 1 and its own boot path is the only thing that could have mounted
    /// that cgroup2, the mount must carry `nsdelegate`: a guest tree without
    /// namespace delegation is a broken image, not a deployment state
    /// (design §7.1).
    ///
    /// Natively a tree on a cgroup2 mounted without `nsdelegate` still
    /// counts: the privileged step refuses to install one there, so a tree
    /// that exists anyway was built by hand, and the confinement does not
    /// rest on the host's mount options alone — see [`Self`]'s placement
    /// order. Pure over its inputs, so the exact hosts a daemon must run
    /// unenforced on — or refuse, in the guest — are pinned by a test.
    #[must_use]
    pub fn tree_is_real(root: &Path, mountinfo: Option<&str>, guest: bool) -> bool {
        match mountinfo.and_then(|mi| cgroup2_covering(root, mi)) {
            Some((_, true)) => true,
            Some((_, false)) => !guest,
            None => false,
        }
    }

    /// This host's mount table, as [`cgroup2_covering`] and
    /// [`host_cgroup2_mounts`] read it. `None` where it cannot be read — a
    /// host whose mount table cannot be read has no cgroup2 to build a tree
    /// on either.
    #[must_use]
    pub fn own_mountinfo() -> Option<String> {
        std::fs::read_to_string("/proc/self/mountinfo").ok()
    }
}

/// Install the box's classifier placement, credentials — and, for a none box,
/// its seccomp-BPF filter — into a hakoniwa command as a program-closure.
///
/// The closure runs after namespaces and credentials are configured but before
/// the supervised program execs, which is the correct moment for all three.
/// For a box with a classifier leaf it joins the leaf, unshares the cgroup
/// namespace onto it, and covers the tree the join went through — with the
/// design's read-only cgroup2 mount of the namespace root, or the recorded
/// tmpfs fallback where the kernel refuses that mount; it takes the box's
/// credentials, loads the `&'static` seal filter the `Container` holds, and
/// then execs the original program, since
/// `command_from_closure` otherwise replaces the program entirely.
///
/// `command_from_closure` starts a fresh `Command`, so the working directory
/// and environment already set on `command` are carried over to it: hakoniwa
/// `chdir`s and rebuilds the child's `environ` from the command it spawns, and
/// the exec in the closure inherits both.  Whatever a caller sets on the
/// returned command afterwards (`SHELL`, `PS1`, stdio) lands on the closure
/// command and reaches the program the same way.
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
) -> Result<(), Error> {
    let program = command.get_program().to_string();
    let args = command.get_args();
    let current_dir = command.get_current_dir().map(Path::to_path_buf);
    let envs = command.get_envs();
    // The leaf's `cgroup.procs` as the box itself will spell it: through the
    // tree the sandbox bound at the conventional mountpoint, the only place
    // the leaf is reachable from inside the box. The write happens before the
    // cgroup namespace is unshared, and the cover mounted over the tree
    // afterwards leaves no spelling of another leaf at all — so this is also
    // the last spelling of *this* leaf that ever opens for a migration.
    let classifier_join = classifier_leaf.map(|leaf| {
        Path::new(classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT)
            .join(leaf.relative_dir())
            .join("cgroup.procs")
    });
    // The closure's report file, in the box's daemon run directory
    // (`/run/.minimal`, see `DAEMON_RUN_DIR_NAME`), named by the leaf so two
    // sessions never share one: the closure knows the leaf
    // only as the `cgroup.procs` it joins, so the name is derived from that
    // path here, and the daemon derives the same name from the leaf
    // directory it created — see [`Sandbox::closure_report_path`], the
    // host-side twin.
    let closure_report = classifier_join.as_deref().and_then(|procs| {
        procs
            .parent()
            .and_then(Path::file_name)
            .and_then(std::ffi::OsStr::to_str)
            .map(|box_id| daemon_run_dir_in_box().join(classifier::closure_report_name(box_id)))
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

/// Writes the one line the box's pre-exec closure reports into the box's
/// daemon run directory (`/run/.minimal`, see [`DAEMON_RUN_DIR_NAME`]) — the
/// one directory the closure and the daemon share, and the box does not — so
/// the daemon can say, after the spawn, what nothing else can carry: which
/// cover the box took over its classifier tree, or the errno that killed the
/// closure before the program ran (the `127` the spawn then reports, whose
/// stderr reaches only the box's own stdio, never a daemon log). Each write
/// replaces the line wholesale, so a closure that covered and then failed
/// leaves the failure — the line worth reading is the one that says the box
/// never reached its program — and the daemon holds the file until the box's
/// fate is known, so a failure that lands after a cover line is still the
/// line it logs.
///
/// The line appears whole or not at all: `fs::write` creates the report
/// empty before it fills it, and a reader that caught that window would log
/// an empty line and take the file away before the real one landed. A temp
/// file beside the report, renamed over it, leaves no such window —
/// `rename(2)` is atomic, and the temp sits in the same directory, the one
/// both sides share.
///
/// Under a root daemon the closure can open files here only while it is still
/// the namespace's root: once `assume_box_credentials` has switched it to the
/// box kernel ids, the directory is closed to it. So the closure opens the
/// report before the switch ([`hold_closure_report`]), and a failure from the
/// switch on is appended through that descriptor ([`exit_child_held`]).
///
/// Best-effort by design: a box that cannot say what it did still runs, and
/// the daemon says so when the report never appears.
#[cfg(target_os = "linux")]
fn write_closure_report(report: Option<&Path>, line: &str) {
    replace_closure_report(report, &format!("{line}\n"));
}

/// Adds a line to the closure report below whatever it already holds, for a
/// finding that must not replace the cover line before it: a `lo-down` line
/// leaves the closure heading for its exec just as a cover line does, so the
/// daemon reads both.  A later [`write_closure_report`] (a `failed` line)
/// still replaces everything, which is the line worth reading then.
#[cfg(target_os = "linux")]
fn append_closure_report(report: Option<&Path>, line: &str) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let Some(path) = report else { return };
    // `O_NOFOLLOW`: what is read back is the report itself, never a file a
    // symlink at its name points to.
    let mut content = String::new();
    let _read = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .and_then(|mut file| file.read_to_string(&mut content));
    content.push_str(line);
    content.push('\n');
    replace_closure_report(report, &content);
}

/// Replaces the closure report with `content` atomically (see
/// [`write_closure_report`]).
#[cfg(target_os = "linux")]
fn replace_closure_report(report: Option<&Path>, content: &str) {
    let Some(report) = report else { return };
    let name = report
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("closure-report");
    let temp = report.with_file_name(format!("{name}.tmp{}", std::process::id()));
    // The temp is always a new file: `create_new` (`O_EXCL`) and `O_NOFOLLOW`
    // refuse anything already at its name, symlink or not, so the write lands
    // in a file this closure made. A temp an earlier launch left behind (one
    // killed between the write and the rename: the pid is the box's own, and
    // repeats) is removed and the create tried once more.
    let create = || {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)
    };
    let file = create().or_else(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            std::fs::remove_file(&temp)?;
            create()
        } else {
            Err(e)
        }
    });
    let written = file
        .and_then(|mut file| file.write_all(content.as_bytes()))
        .and_then(|()| std::fs::rename(&temp, report));
    // A rename that failed leaves the line nowhere — the state the daemon's
    // watch already names — so the temp never lingers either.
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
}

/// Marks the cover the box took in its own environment
/// (`MINIMAL_CLASSIFIER_COVER`: the design's `cgroup2`, or the recorded
/// `tmpfs-fallback`) — the box-visible half of the fallback being recorded
/// at all: a process inside the box can learn which it runs under, which is
/// the question a cgroup-aware runtime in the box would ask first.
///
/// `setenv(3)` mutates this forked child's own `environ`, which the `execv(3)`
/// below hands to the program, so the marker reaches everything the box
/// execs after it.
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

/// Brings the loopback interface up in the current network namespace.
///
/// A fresh network namespace starts with `lo` down.  The networked path
/// brings it up from outside the box (`switch.rs:207`), but a none box has
/// no provider to do that — so the pre-exec closure does it here, before
/// the socket-family filter is installed (the `AF_INET` socket the ioctl
/// needs would be refused by the filter).  Best-effort: a none box whose
/// `lo` stays down still runs, just without loopback; the caller reports the
/// error so the daemon can warn.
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

/// The body of the launch closure in [`install_box_credentials`]: place the
/// box in its classifier leaf, cover the tree the join went through, take
/// the box's credentials, install the box's socket-family seal, then exec
/// the program the caller asked for.  Never returns; a failure is reported
/// on the child's stderr, into the closure's report file, and exits the
/// child with the shell's "cannot run" status.
///
/// Split out of the closure so each unsafe operation sits in its own block
/// rather than inheriting the one around `command_from_closure`.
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
) -> ! {
    // The patches in the session's home and workbench first, before anything
    // else the box is given: each source and each mount point is opened once
    // beneath its tree, refusing a path out of it, and the bind goes through
    // those handles, so a link the box swaps in after any check cannot
    // redirect it (inbox#1152). The box's user namespace still holds
    // CAP_SYS_ADMIN over this mount namespace here. A patch that cannot be
    // bound so ends the box: it must not run with a patch missing or
    // misplaced.
    if let Err((what, e)) = session_bind::bind_all(session_binds) {
        exit_child(&what, &e, closure_report);
    }
    // A new session and process group for the program, with no controlling
    // terminal: the box's own processes then share neither with the daemon,
    // and none of them can open the daemon's terminal as `/dev/tty`.
    // SAFETY: `setsid(2)` takes no arguments and is async-signal-safe. It
    // fails only for a process group leader, which this forked child is not.
    if new_session && unsafe { libc::setsid() } == -1 {
        exit_child(
            "starting the box's own session",
            &std::io::Error::last_os_error(),
            closure_report,
        );
    }
    // Cap the box's PTY count before the credentials drop: PTYs are a
    // machine-wide pool, and the box's devpts instance was mounted without a
    // per-instance `max=`, so it draws from the one kernel-wide counter and a
    // single box can starve every other box and the session host's own
    // shells. The remount needs CAP_SYS_ADMIN over this mount namespace,
    // which the box's user namespace still holds here, as it does for the
    // classifier cover below. Best-effort: a box whose remount is refused
    // still runs, on the shared pool as today. A leaf-bearing box records the
    // refusal on its cover line for the daemon to warn; a leaf-less box has
    // no report to record it in, so its refusal goes unreported (no in-child
    // log: this runs between fork and exec, where a subscriber lock held at
    // fork never releases). The refusal rides on the cover line rather than
    // a line of its own because the report holds one line, and a later line
    // replaces an earlier one.
    //
    // A devpts remount resets every option it is not given, and a remount
    // without MS_NOSUID/MS_NOEXEC clears those flags, so both the data and
    // the flags restate what the box's devpts was mounted with.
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
    // The box's classifier leaf (NET-079), taken in the order the
    // confinement rests on: join first, *then* unshare the cgroup namespace,
    // so its root is the leaf the process just entered — the box's own view
    // of the hierarchy starts at the one cgroup its verdict is decided on.
    // The join is the last act that still runs in the daemon's namespaces,
    // where the tree the sandbox bound resolves; what covers that bind once
    // the join has run is what keeps the host's cgroup mount out of the
    // box's mount namespace — the design's own cgroup2 view of the
    // namespace root, or the recorded tmpfs fallback below. Failures exit
    // the child: a box that cannot take the leaf its verdict is decided on
    // must not run.
    if let Some(procs) = classifier_join {
        if let Err(e) = classifier::place_pid(procs, std::process::id()) {
            exit_child_hinted(
                "joining the box's classifier leaf",
                &e,
                classifier::join_refusal_hint(&e),
                closure_report,
            );
        }
        // SAFETY: `unshare(2)` with the cgroup-namespace flag only;
        // async-signal-safe.
        if unsafe { libc::unshare(libc::CLONE_NEWCGROUP) } == -1 {
            exit_child(
                "unsharing the cgroup namespace onto the box's leaf",
                &std::io::Error::last_os_error(),
                closure_report,
            );
        }
        let target = std::ffi::CString::new(classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT)
            .expect("the cgroup mountpoint has no NUL in it");
        // The cover the design asks for (architecture, *Box Resources*): a
        // read-only cgroup2 mount of the namespace root — the box's own
        // leaf, the cgroup its verdict is decided on — at the one place a
        // cgroup-aware runtime looks. No data string, and the box's user
        // namespace still holds CAP_SYS_ADMIN over this mount namespace, so
        // the mount is the box's own to make. Inside it the box reads its
        // own limit where a runtime looks for it (`memory.max`) and reaches
        // no cgroup but its own: a sibling leaf is not below the namespace
        // root and its path does not resolve, and the read-only mount (with
        // `nsdelegate` on the host's side) leaves the root's own
        // `cgroup.procs` unwritable, which is what makes leaving the leaf —
        // let alone joining another box's — impossible.
        //
        // Where the kernel refuses that mount, the recorded fallback covers
        // the bind with an empty read-only tmpfs instead: the host's cgroup
        // mount still stays out of the box's mount namespace and no process
        // the box runs is left a cgroup path to write a migration to, at
        // the cost of the box reading no limit of its own either. That
        // trade is why the fallback is *recorded* — reported through
        // `/run` for the daemon to warn, marked in the box's environment —
        // and never passed off as the design's cover. The fallback failing
        // too is fatal, and not only in kind: a leaf-bearing box whose
        // cover never came would keep the tree bind, writable, in its mount
        // namespace.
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
                    closure_report,
                );
            }
            // One more attempt at the design's cover, over the fallback,
            // made only when the first mount was refused with EBUSY: that
            // refusal comes from the launch's own bind, not from a cause
            // a second mount would share. cgroup2 has one superblock per
            // hierarchy, and `do_add_mount` refuses a fresh mount of the
            // same superblock at a mountpoint its bind already covers —
            // which the launch's own read-write bind of the classifier
            // tree is, since the tree lives on the host's cgroup2, the
            // same superblock a new mount would reuse. A tmpfs on top
            // breaks that cover: the mountpoint is now the fallback's own
            // superblock, so the cgroup2 mount grafts cleanly under it
            // and the box reads its `memory.max` where a runtime looks —
            // the bind, and the fallback beneath the new mount, stay
            // hidden. A refusal here leaves the recorded fallback standing
            // untouched, as the only cover the box got. Any other errno, and
            // the forced knob, never reach this, so the fallback they get is
            // the one the report names and the knob's tests assert on.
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
    // Bring loopback up before taking the box credentials: the ioctl needs
    // CAP_NET_ADMIN, which `assume_box_credentials` drops from the bounding
    // set.  A none box has no provider to do this from outside; the networked
    // path does it in `switch.rs:207`.  Only in a fresh namespace of the
    // box's own: a box sharing the host's (or VM's) leaves that `lo` alone.
    // Best-effort: a box whose lo stays down still runs, just without
    // loopback, and the failure is appended to the closure report, which
    // the daemon logs at warn.
    if fresh_netns && let Err(e) = bring_lo_up() {
        append_closure_report(
            closure_report,
            &format!("lo-down errno {}", e.raw_os_error().unwrap_or(0)),
        );
    }
    // Opened before the credentials drop, while the box still holds its
    // user namespace's root: the FIFO sits in the daemon run directory
    // (`/run/.minimal`), which under a root daemon the box uid cannot open.
    // Waited on only after the seal is in, the last step before the exec.
    let start_gate = start_gate.and_then(open_start_gate);
    // The closure report, held open from here for the same reason: once the
    // credentials switch, the box uid cannot open the daemon run directory,
    // so a failure from the switch on (the credentials themselves, the
    // socket-family filter, the exec) is appended through this descriptor.
    // It closes at the exec (`O_CLOEXEC`), so the program never holds it.
    let held_report = hold_closure_report(closure_report);
    let held_report = held_report.as_ref();
    // SAFETY: `assume_box_credentials` is async-signal-safe; this is the
    // pre-exec moment it is for, with the namespace built and CAP_SETPCAP in
    // it still held.
    if let Err(e) = unsafe { assume_box_credentials() } {
        exit_child_held(
            "taking the box credentials",
            &e,
            held_report,
            closure_report,
        );
    }
    {
        // SAFETY: `install_socket_family_filter` is async-signal-safe, and
        // `socket_family_filter` is `&'static`, so it stays valid for the call.
        if let Err(e) = unsafe { install_socket_family_filter(socket_family_filter) } {
            exit_child_held(
                "installing the socket-family filter",
                &e,
                held_report,
                closure_report,
            );
        }
    }
    // Held here until the daemon releases the gate (see
    // [`Sandbox::hold_start`]): the box is complete — placed, credentialed,
    // sealed — so processes injected into its namespaces run in the box they
    // would find once the program is up, while the program itself has not
    // started.
    if let Some(gate) = start_gate {
        wait_at_start_gate(gate);
    }
    // Nothing past the standard streams goes with the exec (inbox#1341).
    // hakoniwa closes the descriptors it does not keep before it builds the
    // container, so this marks only what the container's own steps opened
    // since; it is here so that what the box program holds is decided at the
    // exec, not by every step before it.
    // SAFETY: `mark_fds_cloexec_from` is async-signal-safe, and the
    // descriptors it marks are this child's own copies.
    if let Err(e) = unsafe { mark_fds_cloexec_from(FIRST_UNHANDED_FD) } {
        exit_child_hinted(
            "marking inherited descriptors close-on-exec",
            &e,
            cloexec_walk_refusal_hint(&e),
            closure_report,
        );
    }
    // `command_from_closure` replaces the program with this closure; exec
    // into the real program so the spawn runs what the caller asked for, now
    // with the box's credentials and its socket-family seal in place.
    let e = execv_in_child(program, args);
    exit_child_held(&format!("exec {program}"), &e, held_report, closure_report)
}

/// The first descriptor a box process is not handed on purpose: 0, 1 and 2
/// are its standard streams, and every launch and injection hands it nothing
/// else.
#[cfg(target_os = "linux")]
pub const FIRST_UNHANDED_FD: libc::c_int = 3;

/// Marks every descriptor from `first` up close-on-exec, so the exec that
/// follows hands the program none of them (inbox#1341).
///
/// A process forked from the daemon holds a copy of every descriptor the
/// daemon had open at the fork, and the exec keeps each one that is not
/// close-on-exec. The daemon creates its own descriptors close-on-exec, but a
/// library can create one without the flag, and a box must not depend on
/// every library getting that right: a descriptor the box was never meant to
/// have is the box's to use. So the last step before a box's program runs
/// marks the rest of the table, whatever it holds.
///
/// Marked, not closed: whatever runs between this and the exec still has its
/// descriptors — the closure's report file, and the pipe the spawn reports a
/// failed exec on — and the exec itself closes them all. `close_range(2)`
/// with `CLOSE_RANGE_CLOEXEC` does it in one call on Linux 5.11 and later.
/// When it fails for any reason (an older kernel answers `ENOSYS` or
/// `EINVAL`, and a seccomp filter the daemon runs under, such as an older
/// container runtime's default profile, can answer `EPERM` or any other
/// error), the fallback reads `/proc/self/fd` and marks each descriptor it
/// lists, one `fcntl` pair per open descriptor. Where `/proc/self/fd`
/// cannot be read either, it tries every descriptor number below 2^20, the
/// kernel's default `fs.nr_open`. Each fallback does the same job, so no
/// answer from `close_range` alone stops a box from starting.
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

/// [`mark_fds_cloexec_from`] where `close_range(2)` fails: marks each
/// descriptor from `first` up that `/proc/self/fd` lists, so the cost is one
/// `fcntl` pair per open descriptor, whatever the open-file limit. `None`
/// when the directory cannot be opened (no `/proc`, or a `/proc` of another
/// pid namespace) or read (a seccomp filter that refuses `getdents64`), for
/// the caller to fall back on; marking is idempotent, so the fallback may
/// revisit what a partial listing marked. A descriptor the listing found but
/// could not mark is an error, not a fallback.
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

/// [`mark_fds_cloexec_from`] where neither `close_range(2)` nor
/// `/proc/self/fd` serves: one `fcntl` pair per descriptor number below
/// the kernel's default `fs.nr_open` (2^20), about a tenth of a second. A
/// descriptor can be open above the current hard limit, which a process may
/// lower after opening it, so the walk does not stop at the limit. It stops
/// at 2^20 whatever the limit was: the check below reads the hard limit in
/// force now, so a descriptor above 2^20, opened before the limit was
/// lowered from above 2^20, is not marked.
///
/// A hard limit above 2^20 is refused with `EOVERFLOW` rather than walked: a
/// container runtime whose service sets `LimitNOFILE=infinity` gets
/// `fs.nr_open`, which systemd raises to about 2^30, and a billion `fcntl`
/// calls would hold the spawn for minutes before the exec. Failing names the
/// problem: the line the box's launch fails with says the hard limit is above
/// 2^20, how to stop the daemon and how to lower the limit
/// ([`cloexec_walk_refusal_hint`]). A walk that stopped at 2^20 would leave
/// any descriptor above it open across the exec.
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

/// What a failed [`mark_fds_cloexec_from`] most likely means, for the line
/// the box's launch fails with: `None` for any error but the number walk's
/// refusal. Nothing else the mark calls returns `EOVERFLOW`: a failed
/// `close_range(2)` or `/proc/self/fd` read is fallen back from, and
/// `fcntl`'s `F_GETFD` and `F_SETFD` do not return it.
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

/// Takes the credentials every box process execs with: sets `no_new_privs`,
/// drops each capability no box may hold
/// ([`config::BOX_FORBIDDEN_CAPABILITIES`]) from the bounding set, switches to
/// the box uid and gid ([`config::BOX_UID`], [`config::BOX_GID`]) with no
/// supplementary groups, clears the remaining capability sets, and arms the
/// parent-death signal (`PR_SET_PDEATHSIG`, `SIGKILL`) again. When the switch
/// is a real change of ids (a root daemon), the box uid is first given its
/// standard streams (`give_stdio_to_box_user`), so it can open them again
/// by path.
///
/// The re-arm is there because a credential change clears that signal: the
/// kernel's `commit_creds` resets a task's parent-death signal whenever its
/// effective or filesystem uid or gid changes. Both callers arm it before this
/// runs (hakoniwa in the box's program process, `nsenter` in the injected
/// process), and under an unprivileged daemon the ids never change, so it
/// survives; under a root daemon the switch to the box kernel ids is a real
/// change and clears it, which would let the process outlive the parent meant
/// to end it. Arming it costs no privilege. Between the switch and the re-arm
/// the signal is unset for a few instructions, and a parent that dies in that
/// window is not seen afterwards: both callers run in a PID namespace their
/// parent sits outside of (the launch's program is that namespace's init, and
/// the injected process joined it), so `getppid` reads 0 whether or not the
/// parent lives, and no check here can tell. An abandoned launch does not rely
/// on the signal: minimald kills the box's processes before it lets their
/// supervisor go. An injected process ends with the box's PID namespace.
///
/// The bounding set is the one capability set an exec does not clear, so a
/// capability dropped from it can never be granted back — not by the process
/// once it holds no capabilities, and not by a file capability or a setuid
/// bit, which `no_new_privs` makes the kernel ignore at exec. The other sets
/// are cleared here too, so the program that execs next holds no capability at
/// all whatever the daemon's own credential state was.
///
/// Two starting points reach this, and the order serves both. Under a root
/// daemon the box's user namespace maps its root onto the daemon's root and
/// [`config::BOX_UID`] onto [`config::BOX_KERNEL_UID`], so the caller is root
/// in the namespace and the switch is a real change of ids: it needs
/// `CAP_SETGID` for `setgroups` and `setgid`, then `CAP_SETUID` for `setuid`,
/// so the sets are cleared only after it. `setgroups(0, NULL)` drops the
/// daemon's supplementary groups, which the box must not keep, and has to
/// succeed. Under an unprivileged daemon the namespace maps only the box ids
/// onto the daemon's own, so the caller already holds them: `setgroups` is
/// denied in such a namespace and there are no groups to drop, so it is
/// skipped when the real uid is already [`config::BOX_UID`], and `setgid` and
/// `setuid` to the caller's own ids need no capability.
///
/// The caller must still hold `CAP_SETPCAP` in the user namespace it is about
/// to exec in — the drops need it — and `CAP_SETUID`/`CAP_SETGID` unless the
/// box ids are already its own. Both hold for the two call sites: the launch
/// path runs this in its pre-exec closure, where the process has just created
/// the box's user namespace and therefore holds every capability in it, and
/// `nsenter` runs it after joining a box's user namespace, which grants the
/// joiner the same.
///
/// # Safety
///
/// Only async-signal-safe syscalls (`prctl`, `getuid`, `fstat`, `fchown`,
/// `setgroups`, `setgid`, `setuid`, `capset`) are used, and nothing is
/// allocated, so this is safe to call from a pre-exec
/// closure; it is `unsafe` because it takes over the calling process's
/// credentials. The parent-death signal it leaves armed is `SIGKILL`, whatever
/// the caller had set: a credential change clears the signal, so it is armed
/// again at the end rather than left to the caller.
#[cfg(target_os = "linux")]
pub unsafe fn assume_box_credentials() -> std::io::Result<()> {
    // no_new_privs, first: nothing that follows, and no file the box execs
    // later, can grant a privilege the process does not already hold.
    // SAFETY: prctl with valid arguments; async-signal-safe.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == -1 {
        return Err(std::io::Error::last_os_error());
    }

    // The bounding set, dropped while CAP_SETPCAP is still held: it survives
    // exec, so it is the only set that has to be dropped rather than cleared.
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

    // A caller that is not yet the box uid is root in a namespace a root
    // daemon made, and the switch below gives it a kernel uid of its own
    // (`config::BOX_KERNEL_UID`). A caller that already is the box uid sits
    // in a namespace an unprivileged daemon made and keeps the daemon's own
    // kernel uid, so neither step in this block applies to it.
    // SAFETY: getuid takes no arguments, cannot fail and is async-signal-safe.
    if unsafe { libc::getuid() } != config::BOX_UID {
        // The box's standard streams, given to the box uid before the switch,
        // while CAP_CHOWN is still held: the daemon made them as kernel uid 0
        // with modes that give others nothing, so after the switch the box
        // could use the descriptors it inherits but not open them again by
        // path (`/dev/stdout`, `/proc/self/fd/2`). See
        // `give_stdio_to_box_user`.
        give_stdio_to_box_user()?;

        // No supplementary groups, while CAP_SETGID is still held: the caller
        // carries the daemon's groups. In a namespace an unprivileged daemon
        // made, setgroups is denied and there are none to drop, which is why
        // the call sits in this block.
        // SAFETY: setgroups with an empty list; async-signal-safe.
        if unsafe { libc::setgroups(0, std::ptr::null()) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }

    // The box uid and gid: both resolve through the namespace's map, onto
    // the daemon's own ids or onto the box kernel ids, so this asserts the
    // identity the box's rootfs and its plan describe, and fails the launch
    // rather than exec a box that is someone else. The gid goes first, while
    // the process still holds CAP_SETGID.
    // SAFETY: setgid with a valid id; async-signal-safe.
    if unsafe { libc::setgid(config::BOX_GID) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: setuid with a valid id; async-signal-safe.
    if unsafe { libc::setuid(config::BOX_UID) } == -1 {
        return Err(std::io::Error::last_os_error());
    }

    // Every other set, cleared by hand and last, since the switch above may
    // need CAP_SETUID and CAP_SETGID: exec recomputes them empty for a
    // process that is not root in its user namespace and carries no file
    // capabilities, but doing it here makes that hold by construction instead
    // of resting on the uid and the no_new_privs bit staying as they are.
    clear_capability_sets()?;

    // The parent-death signal, armed again after the switch: `commit_creds`
    // clears it when the effective or filesystem ids change, which the switch
    // above does under a root daemon. No privilege is needed to set it.
    // SAFETY: prctl with valid arguments; async-signal-safe.
    if unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::c_ulong::from(libc::SIGKILL.unsigned_abs()),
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

/// Gives the box uid ([`config::BOX_UID`]) ownership of the calling process's
/// standard streams, descriptors 0, 1 and 2, before
/// [`assume_box_credentials`] switches to it under a root daemon.
///
/// The daemon makes a box's streams as kernel uid 0: the pipes of a task run,
/// a `min session exec` or a build step, and the terminal of a session or a
/// tty exec. A pipe's mode is 0600 and a terminal's 0620, so once the box runs
/// as [`config::BOX_KERNEL_UID`] it can still use the descriptors it inherits
/// but cannot open the same files again by path, which is what `/dev/stdout`,
/// `/dev/stderr` and `/proc/self/fd/N` do (`tee /dev/stderr` fails with
/// `EACCES`). Under an unprivileged daemon the box holds the daemon's own
/// kernel uid, which owns them, and this is never called. Container runtimes
/// do the same before they switch to the container's user (runc's
/// `fixStdioPermissions`).
///
/// The uid passed to `fchown` is read in the caller's user namespace, which
/// is the box's: there [`config::BOX_UID`] names the box user (the namespace
/// maps it onto [`config::BOX_KERNEL_UID`]), while
/// [`config::BOX_KERNEL_UID`] itself is not mapped and would be refused with
/// `EINVAL`. The group is left as it is: a terminal's group is the `tty`
/// group, and owning the file is all a re-open needs.
///
/// A stream is given only when it is a kind the daemon makes for one box and
/// for nothing else: a pipe, a socket or a Unix 98 pty slave (see
/// [`stream_handover_for`]). Everything else is left alone. A regular file is
/// never given: it may be a file the daemon or a caller redirected a box's
/// stdin or stdout to, such as a root-owned log, and a change of its owner
/// would outlast the box. The box can still read or write such a file through
/// the descriptor it inherits, which was opened before the switch; only
/// opening it again by path (`/dev/stdout`) may be refused, which is
/// accepted. `/dev/null` (the held network's stdio, a detached exec's stdin)
/// is the machine's one null device, and a console the daemon itself
/// inherited is not the box's to own. See
/// [`give_stream_to_box_user`] for the errors that leave a stream as it is.
///
/// # Errors
///
/// The first `fstat` or `fchown` error that is not one of those, which fails
/// the launch: it means the descriptor is in a state nothing here expects.
#[cfg(target_os = "linux")]
fn give_stdio_to_box_user() -> std::io::Result<()> {
    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        give_stream_to_box_user(fd, config::BOX_UID)?;
    }
    Ok(())
}

/// What [`give_stream_to_box_user`] did with one descriptor.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamHandover {
    /// The descriptor's file is now owned by the uid.
    Given,
    /// The uid owned it already.
    AlreadyOwned,
    /// Not a pipe, socket or pty slave (a regular file, `/dev/null`, a
    /// console), so left as it is.
    LeftAlone,
    /// The descriptor is not open (`EBADF` from `fstat`): nothing to give.
    Closed,
    /// The kernel refused the change with an errno that says it cannot be made
    /// here (`EPERM`, `EROFS`); the stream is left as it is.
    Refused,
}

/// Whether a stream of this file type (`st_mode`) and device (`st_rdev`) is
/// one a box owns: [`StreamHandover::Given`] for a pipe (`S_IFIFO`), a socket
/// (`S_IFSOCK`) or a Unix 98 pty slave, the kinds the daemon makes for one box
/// alone, and [`StreamHandover::LeftAlone`] for every other kind.
///
/// A regular file (`S_IFREG`) is always left alone. It is not made for the box:
/// a box's stdin or stdout can be a file the daemon or a caller redirected,
/// root-owned and `0600`, and `fchown` would hand it to the box kernel uid
/// for good, past the box's end and a failed launch alike. The box keeps
/// reading or writing it through the descriptor it inherits, opened before
/// the credentials drop; only an open by path (`/dev/stdout`,
/// `/proc/self/fd/1`) may be refused with `EACCES`, which is the accepted
/// cost. Directories, block devices and character devices other than a pty
/// slave (`/dev/null`, a console) are left alone for the same reason.
///
/// Async-signal-safe: arithmetic on its arguments only.
#[cfg(target_os = "linux")]
fn stream_handover_for(mode: libc::mode_t, rdev: libc::dev_t) -> StreamHandover {
    // The Unix 98 pty slave majors: `UNIX98_PTY_SLAVE_MAJOR` (136) and the
    // seven after it (`UNIX98_PTY_MAJOR_COUNT`, `include/uapi/linux/major.h`).
    const PTY_SLAVE_MAJORS: std::ops::RangeInclusive<libc::c_uint> = 136..=143;

    let the_boxs = match mode & libc::S_IFMT {
        libc::S_IFIFO | libc::S_IFSOCK => true,
        libc::S_IFCHR => PTY_SLAVE_MAJORS.contains(&libc::major(rdev)),
        _ => false,
    };
    if the_boxs {
        StreamHandover::Given
    } else {
        StreamHandover::LeftAlone
    }
}

/// Gives `uid` (an id of the caller's user namespace) ownership of the file
/// open on `fd`, when it is a kind a box owns (see [`give_stdio_to_box_user`]).
///
/// Two refusals of the `fchown` are tolerated, as runc tolerates them, because
/// each means the change cannot be made here rather than that something is
/// wrong, and the box can still use the descriptor it inherits:
///
/// * `EPERM`: the file's current owner or group is not mapped in the caller's
///   namespace, so the namespace's root holds no `CAP_CHOWN` over it (a
///   terminal whose group is `tty`, which the box's two-line gid map leaves
///   out);
/// * `EROFS`: the file sits on a read-only filesystem.
///
/// A closed descriptor (`EBADF` from `fstat`) is tolerated too: there is no
/// stream to give. Every other error is returned.
///
/// Async-signal-safe: `fstat` and `fchown` with a buffer on the stack, and no
/// allocation.
#[cfg(target_os = "linux")]
fn give_stream_to_box_user(fd: libc::c_int, uid: libc::uid_t) -> std::io::Result<StreamHandover> {
    // SAFETY: `stat` is a plain C struct, for which all zeroes is a valid
    // value; `fstat` overwrites it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat with a live out-pointer; async-signal-safe.
    if unsafe { libc::fstat(fd, &mut st) } == -1 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::EBADF) => Ok(StreamHandover::Closed),
            _ => Err(e),
        };
    }
    if st.st_uid == uid {
        return Ok(StreamHandover::AlreadyOwned);
    }
    if stream_handover_for(st.st_mode, st.st_rdev) == StreamHandover::LeftAlone {
        return Ok(StreamHandover::LeftAlone);
    }
    // SAFETY: fchown on a descriptor this process holds, with the group left
    // as it is (`(gid_t)-1`); async-signal-safe.
    if unsafe { libc::fchown(fd, uid, libc::gid_t::MAX) } == -1 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::EPERM | libc::EROFS) => Ok(StreamHandover::Refused),
            _ => Err(e),
        };
    }
    Ok(StreamHandover::Given)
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
    // execv returns only on failure.
    std::io::Error::last_os_error()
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
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY,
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

/// Reports a failure of the forked child on its stderr and exits it with 127,
/// the shell's "cannot run" status, so a spawn that never reached the program
/// is distinguishable from the program's own exit codes.  The failure is
/// reported into the closure's report file first, with its errno: the box's
/// stderr is the session's own stdio, so without that line a `127` reaches no
/// daemon log at all.  Called after the fork, so it uses `write(2)` and
/// `_exit(2)` rather than the Rust stdio and exit machinery.
#[cfg(target_os = "linux")]
fn exit_child(what: &str, err: &std::io::Error, report: Option<&Path>) -> ! {
    exit_child_hinted(what, err, None, report)
}

/// [`exit_child`], with what the failure most likely means appended to the
/// stderr line only: the report file's line keeps the one shape the daemon
/// parses (`failed <what> errno <n>`).
#[cfg(target_os = "linux")]
fn exit_child_hinted(
    what: &str,
    err: &std::io::Error,
    hint: Option<&str>,
    report: Option<&Path>,
) -> ! {
    write_closure_report(report, &failure_line(what, err));
    exit_127(what, err, hint)
}

/// [`exit_child`] for a failure past the credentials switch: the line goes
/// through `held`, the report opened before the switch
/// ([`hold_closure_report`]), and is appended below the lines already there,
/// where the daemon reads it as the box's fate. Without a held report it is
/// written by path, as [`exit_child`] does.
#[cfg(target_os = "linux")]
fn exit_child_held(
    what: &str,
    err: &std::io::Error,
    held: Option<&fs::File>,
    report: Option<&Path>,
) -> ! {
    let line = failure_line(what, err);
    match held {
        Some(file) => append_held_report(file, &line),
        None => write_closure_report(report, &line),
    }
    exit_127(what, err, None)
}

/// The closure report's line for a failed step: `failed <what> errno <n>`,
/// the one shape the daemon parses.
#[cfg(target_os = "linux")]
fn failure_line(what: &str, err: &std::io::Error) -> String {
    format!(
        "failed {what} errno {}",
        session_bind::errno_of(err).unwrap_or(0)
    )
}

/// Opens the closure report for appending, while the closure can still open
/// files in the daemon run directory: before the credentials switch. Only
/// the regular file the closure wrote is held: the open does not follow a
/// symlink (`O_NOFOLLOW`), does not wait on a FIFO (`O_NONBLOCK`), and does
/// not create the file, which a cover line has made by now. `None` when
/// there is no report or it cannot be held, and a later failure is then
/// written by path, best-effort, as before the switch.
#[cfg(target_os = "linux")]
fn hold_closure_report(report: Option<&Path>) -> Option<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = fs::OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(report?)
        .ok()?;
    file.metadata().ok()?.file_type().is_file().then_some(file)
}

/// Appends `line` to the held closure report in one `write(2)`, so the
/// daemon never reads half of it. Best-effort, as every report write is.
#[cfg(target_os = "linux")]
fn append_held_report(file: &fs::File, line: &str) {
    use std::os::fd::AsRawFd as _;
    let line = format!("{line}\n");
    // SAFETY: `write(2)` on a live descriptor, with a buffer that outlives
    // the call; async-signal-safe.
    let _ = unsafe { libc::write(file.as_raw_fd(), line.as_ptr().cast(), line.len()) };
}

/// Writes the failure of `what` to the closure's stderr and exits with 127.
#[cfg(target_os = "linux")]
fn exit_127(what: &str, err: &std::io::Error, hint: Option<&str>) -> ! {
    let msg = match hint {
        Some(hint) => format!("minimal: sandbox: {what} failed: {err}: {hint}\n"),
        None => format!("minimal: sandbox: {what} failed: {err}\n"),
    };
    // SAFETY: `write` and `_exit` are async-signal-safe; `msg` outlives the
    // write, and `_exit` does not return.
    unsafe {
        libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
        libc::_exit(127)
    }
}

/// How a process whose effective uid is 0 runs its boxes, set once with
/// [`set_root_box_ids`] before its first box. A process that never sets it
/// gets [`RootBoxIds::Kernel`] with no program named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootBoxIds {
    /// A root process that runs boxes for others (`minimald`): when its uid 0
    /// is the kernel's, a box runs as the box kernel ids and never as kernel
    /// uid 0, and a process that cannot do that is refused. `program` names
    /// the process in the refusal, which tells the user to start it
    /// differently.
    Kernel {
        /// The process's name as the user starts it, such as `minimald`.
        program: Option<&'static str>,
    },
    /// A root process that runs boxes for the person who started it (`mip`):
    /// a box maps onto the process's own ids, root included. Such a box holds
    /// no capability, and its kernel uid is the caller's own.
    Caller,
}

/// The [`RootBoxIds`] of this process: set by [`set_root_box_ids`], or
/// fixed at the default by the first launch's decision.
static ROOT_BOX_IDS: std::sync::OnceLock<RootBoxIds> = std::sync::OnceLock::new();

/// Sets how this process runs its boxes when its effective uid is 0. Call it
/// once, before the first sandbox is made: the first launch decides the box
/// ids for the life of the process.
///
/// # Errors
///
/// The setting given back, when one was set before or a launch has already
/// decided with the default.
pub fn set_root_box_ids(ids: RootBoxIds) -> Result<(), RootBoxIds> {
    ROOT_BOX_IDS.set(ids)
}

/// Whether this process's boxes run as the box kernel ids
/// ([`config::BOX_KERNEL_UID`] and [`config::BOX_KERNEL_GID`], with
/// idmapped binds) rather than mapped onto the process's own ids: the
/// decision every launch in this process takes, for a caller (a test) whose
/// expectations depend on it.
///
/// # Errors
///
/// [`Error::BoxIdsRefused`] when this process can launch no box at all.
#[cfg(target_os = "linux")]
pub fn boxes_run_as_kernel_ids() -> Result<bool, Error> {
    Ok(box_ids()? == BoxIds::Kernel)
}

/// The ids a box runs under, decided from what the daemon can do ([`box_ids`]).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoxIds {
    /// The box's user namespace maps only the box ids, onto the daemon's own
    /// uid and gid, and its binds are plain: a daemon that is not the
    /// kernel's root, whose own uid is then the box's kernel uid.
    Daemon,
    /// The box's user namespace maps the box ids onto
    /// [`config::BOX_KERNEL_UID`] and [`config::BOX_KERNEL_GID`], and every
    /// bind it owns is idmapped: a daemon that is the kernel's root, whose
    /// own uid must never be a box's.
    Kernel,
}

/// What [`decide_box_ids`] reads about the daemon, each from `/proc/self`
/// or the kernel.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct DaemonPowers<'a> {
    /// How this process runs its boxes as root ([`set_root_box_ids`]).
    root_box_ids: RootBoxIds,
    /// The daemon's effective uid is 0.
    euid_root: bool,
    /// `/proc/self/uid_map` and `/proc/self/gid_map`, `None` when unreadable.
    uid_map: Option<&'a str>,
    gid_map: Option<&'a str>,
    /// The `CapEff` mask from `/proc/self/status`, `None` when unreadable.
    cap_eff: Option<u64>,
    /// The kernel has `mount_setattr(2)` (Linux 5.12), which idmapped
    /// mounts need.
    mount_setattr: bool,
    /// The owner, as this namespace sees it, of a procfs file the kernel's
    /// uid 0 owns (`/proc/version`): 0 when the kernel's root is this
    /// namespace's uid 0, the overflow uid when the kernel's root is not
    /// mapped here at all. `None` when the file cannot be read or is not on
    /// procfs.
    kernel_root_file_owner: Option<u32>,
}

/// `CAP_SYS_ADMIN`'s bit in a capability mask: idmapping a mount needs it
/// over the filesystem the mount is on.
#[cfg(target_os = "linux")]
const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;

/// The id `id` of this namespace, translated through `map` (a
/// `/proc/self/uid_map` or `gid_map`) into the parent namespace's id, or
/// `None` when no line of the map covers it.
#[cfg(target_os = "linux")]
fn map_id_outward(map: &str, id: u32) -> Option<u64> {
    map.lines().find_map(|line| {
        let mut fields = line.split_whitespace().map(str::parse::<u64>);
        let (Some(Ok(inner)), Some(Ok(outer)), Some(Ok(count))) =
            (fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        let id = u64::from(id);
        (inner <= id && id < inner.saturating_add(count)).then(|| outer + (id - inner))
    })
}

/// Decides which ids a box runs under from what the daemon can do, and
/// refuses the launch when it can do neither safely.
///
/// A daemon whose effective uid is not 0 maps the box onto its own uid
/// ([`BoxIds::Daemon`]). So does a root process that runs boxes for the
/// person who started it ([`RootBoxIds::Caller`], `mip`), whatever its uid 0
/// is. So does a root daemon whose uid 0 is not the
/// kernel's uid 0, root in a user namespace that does not map the kernel's
/// root onto its own 0 (a rootless container): its own uid is not the
/// kernel's root, so a box that holds it passes no root check. A file the
/// kernel's root owns tells which it is, since it shows as uid 0 only where
/// the kernel's root is uid 0. The namespace's own map names only the parent
/// namespace's id, so it can say either thing wrongly: a namespace nested in a
/// rootless one can map 0 onto 0 and not be the kernel's root, and one nested
/// in a namespace that maps its uid 1000 onto the kernel's 0 can map 0 onto
/// that 1000 and be it. The map decides only when that file cannot be read.
///
/// A daemon whose uid 0 is the kernel's must not give that uid to a box, so
/// the box runs as the box kernel ids ([`BoxIds::Kernel`]). That needs the
/// box kernel uid and gid mapped in the daemon's own namespace, for the box
/// namespace's map lines to name them; `CAP_SYS_ADMIN` in the daemon's
/// effective set, for the idmapped mounts; and `mount_setattr(2)` in the
/// kernel. A root daemon without one of them (a container with the default
/// capability set, a kernel older than 5.12) is refused with an error that
/// names what is missing, rather than run a box as kernel uid 0 or fail
/// later inside the launch. A map that cannot be read is read as the
/// kernel's root, so the refusal is the safe answer.
#[cfg(target_os = "linux")]
fn decide_box_ids(powers: DaemonPowers<'_>) -> Result<BoxIds, String> {
    let program = match powers.root_box_ids {
        RootBoxIds::Kernel { program } => program,
        RootBoxIds::Caller => return Ok(BoxIds::Daemon),
    };
    if !powers.euid_root {
        return Ok(BoxIds::Daemon);
    }
    // The owner of a file the kernel's root owns says it directly; the map,
    // which names only the parent namespace's id, decides only when that
    // file cannot be read.
    let kernel_root = match powers.kernel_root_file_owner {
        Some(owner) => owner == 0,
        None => powers
            .uid_map
            .is_none_or(|map| map_id_outward(map, 0) == Some(0)),
    };
    if !kernel_root {
        return Ok(BoxIds::Daemon);
    }
    let mut missing = Vec::new();
    let mapped = |map: Option<&str>, id: u32| map.is_some_and(|m| map_id_outward(m, id).is_some());
    // The process as the refusal names it: the program its caller named, or
    // no name, since nothing here proves which program this is.
    let (subject, owner) = match program {
        Some(name) => (name.to_string(), format!("{name}'s")),
        None => ("this process".to_string(), "its".to_string()),
    };
    if !mapped(powers.uid_map, config::BOX_KERNEL_UID) {
        missing.push(format!(
            "uid {} mapped in {owner} user namespace",
            config::BOX_KERNEL_UID
        ));
    }
    if !mapped(powers.gid_map, config::BOX_KERNEL_GID) {
        missing.push(format!(
            "gid {} mapped in {owner} user namespace",
            config::BOX_KERNEL_GID
        ));
    }
    if powers
        .cap_eff
        .is_none_or(|caps| caps & CAP_SYS_ADMIN_BIT == 0)
    {
        missing.push(format!("CAP_SYS_ADMIN in {owner} effective capabilities"));
    }
    if !powers.mount_setattr {
        missing.push("mount_setattr(2) in the kernel, which needs Linux 5.12".to_string());
    }
    if missing.is_empty() {
        return Ok(BoxIds::Kernel);
    }
    Err(format!(
        "{subject} runs as root, so a box runs as uid {}, which needs: {}. Start {subject} \
         as an unprivileged user, or give it what is missing.",
        config::BOX_KERNEL_UID,
        missing.join("; ")
    ))
}

/// [`decide_box_ids`] for this process, read once: what it reads (the
/// daemon's id maps, its capabilities, the kernel's syscalls) does not change
/// while the daemon runs.
///
/// # Errors
///
/// [`Error::BoxIdsRefused`]: a root daemon that cannot run a box as the
/// box kernel ids; the error says what is missing.
#[cfg(target_os = "linux")]
fn box_ids() -> Result<BoxIds, Error> {
    static DECIDED: std::sync::OnceLock<Result<BoxIds, String>> = std::sync::OnceLock::new();
    let decided = DECIDED.get_or_init(|| {
        let uid_map = fs::read_to_string("/proc/self/uid_map").ok();
        let gid_map = fs::read_to_string("/proc/self/gid_map").ok();
        let cap_eff = fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix("CapEff:"))
                    .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            });
        decide_box_ids(DaemonPowers {
            root_box_ids: *ROOT_BOX_IDS.get_or_init(|| RootBoxIds::Kernel { program: None }),
            euid_root: nix::unistd::geteuid().is_root(),
            uid_map: uid_map.as_deref(),
            gid_map: gid_map.as_deref(),
            cap_eff,
            mount_setattr: kernel_has_mount_setattr(),
            kernel_root_file_owner: kernel_root_file_owner(),
        })
    });
    decided.clone().map_err(Error::BoxIdsRefused)
}

/// The owner, as this namespace reads it, of `/proc/version`, a file the
/// kernel's uid 0 owns in every namespace: 0 where that uid is this
/// namespace's uid 0, the overflow uid where it is not mapped. `None` when
/// the file cannot be opened or is not on procfs (a bind over it), which
/// [`decide_box_ids`] reads as the kernel's root.
#[cfg(target_os = "linux")]
fn kernel_root_file_owner() -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    let file = fs::File::open("/proc/version").ok()?;
    let on = nix::sys::statfs::fstatfs(&file).ok()?;
    if on.filesystem_type() != nix::sys::statfs::PROC_SUPER_MAGIC {
        return None;
    }
    Some(file.metadata().ok()?.uid())
}

/// Whether the kernel has `mount_setattr(2)`: a call with a descriptor that
/// is never valid fails with `ENOSYS` on a kernel without it and with
/// another errno on one that has it.
#[cfg(target_os = "linux")]
fn kernel_has_mount_setattr() -> bool {
    // SAFETY: `mount_setattr(2)` with descriptor -1, an empty path, no flags
    // and a null attribute of size 0: the kernel rejects the descriptor or the
    // size before it reads anything, and the call changes no mount.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            -1,
            c"".as_ptr(),
            0,
            std::ptr::null_mut::<libc::c_void>(),
            0,
        )
    };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
}

/// Gives the directory `dir` and its entry `entry` to `uid` and `gid`,
/// following a symlink at neither: the directory is opened with
/// `O_NOFOLLOW` and changed through that descriptor, and the entry is changed
/// relative to it with `AT_SYMLINK_NOFOLLOW`, so a link the box put at
/// either name is what changes owner, never what it points to.
///
/// # Errors
///
/// The open or either change of owner; a symlink at `dir` is refused by the
/// open (`ENOTDIR`: `O_DIRECTORY` with `O_NOFOLLOW` does not take a link).
#[cfg(target_os = "linux")]
fn give_run_dir_to(dir: &Path, entry: &std::ffi::CStr, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    std::os::unix::fs::fchown(&dir, Some(uid), Some(gid))?;
    // SAFETY: `fchownat(2)` with a live directory descriptor and a
    // NUL-terminated name; `AT_SYMLINK_NOFOLLOW` changes a link itself.
    if unsafe {
        libc::fchownat(
            dir.as_raw_fd(),
            entry.as_ptr(),
            uid,
            gid,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == -1
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The user namespace every box's idmapped binds map through: on-disk id 0
/// onto the box kernel ids ([`config::BOX_KERNEL_UID`],
/// [`config::BOX_KERNEL_GID`]). It holds no process and maps the same ids for
/// every box, so one per daemon process serves every launch.
#[cfg(target_os = "linux")]
fn box_idmap_userns() -> Result<std::sync::Arc<std::os::fd::OwnedFd>, Error> {
    static USERNS: std::sync::OnceLock<std::sync::Arc<std::os::fd::OwnedFd>> =
        std::sync::OnceLock::new();
    if let Some(userns) = USERNS.get() {
        return Ok(std::sync::Arc::clone(userns));
    }
    let userns = hakoniwa::idmap_userns(
        &[(0, config::BOX_KERNEL_UID, 1)],
        &[(0, config::BOX_KERNEL_GID, 1)],
    )
    .map_err(|e| Error::BoxIdmapFailed(Box::new(e)))?;
    // Two launches racing here each made one; either maps the same ids, and
    // the one that lost the race is closed when it drops.
    let _lost_race = USERNS.set(std::sync::Arc::new(userns));
    Ok(std::sync::Arc::clone(
        USERNS
            .get()
            .expect("the idmap namespace was set just above"),
    ))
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
/// the first invocation of a run gets the slot. Every invocation without one
/// reads `/dev/null`: the later invocations of a run, and the first as well
/// when the run's caller gave no slot.
///
/// A command whose stdin is left unset inherits descriptor 0 of the process
/// that runs the box, which is not the box's: under `minimald` it may be the
/// terminal the daemon was started from, and under `mip` it is the terminal
/// of the person who started `mip`, which a build or a nested task run in
/// `mip`'s process has no use for. Under a root daemon the launch would also
/// offer it to the box uid with the streams it does own
/// (`give_stdio_to_box_user`). So every invocation's stdin is one this
/// function chose, whatever process runs the box.
///
/// This covers `run_with_cancel` and the runs built on it. A command that its
/// caller takes from `Sandbox::command` and spawns itself, as `mip run` does,
/// keeps the stdin that caller sets, or inherits the caller's own.
///
/// # Errors
///
/// Opening `/dev/null` for an invocation without a slot.
#[cfg(target_os = "linux")]
fn apply_run_options(
    cmd: &mut hakoniwa::Command,
    current_dir: Option<&str>,
    stdin: &mut Option<StdinSlot>,
) -> std::io::Result<Option<StdinSlot>> {
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }
    let slot = stdin.take();
    if slot.is_some() {
        cmd.stdin(hakoniwa::Stdio::piped());
    } else {
        cmd.stdin(hakoniwa::Stdio::from(fs::File::open("/dev/null")?));
    }
    Ok(slot)
}

// Sandbox usage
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

    /// Binds `path` at `container_path` for the box to use as its own. With
    /// `idmapped` (a root daemon) the bind goes through the box idmap, so
    /// on-disk root reads as the box's kernel uid inside it and the box's
    /// writes land on disk as root, and the bind is recorded in `owned` for
    /// [`precreate_mount_target`](Self::precreate_mount_target). Without it
    /// this is a plain [`bind_mount`](Self::bind_mount).
    ///
    /// hakoniwa's idmapped binds take no flags: they are always recursive and
    /// `nosuid`, so a file mapping's non-recursive bind becomes a recursive
    /// one (the same thing for a file), and the source mount's locked flags
    /// are hakoniwa's to keep.
    fn bind_box_mount(
        path: &Path,
        container_path: &str,
        opts: BindOpts,
        idmapped: bool,
        owned: &mut Vec<(String, PathBuf)>,
        container: &mut hakoniwa::Container,
    ) -> Result<(), Error> {
        if !idmapped {
            return Self::bind_mount(path, container_path, opts, container);
        }
        let host = path.to_str().ok_or_else(|| {
            Error::Execution(ExecutionError::MountError {
                msg: "Unable to convert path to unicode string",
                path: path.to_path_buf(),
            })
        })?;
        if opts.read_only {
            container.bindmount_ro_idmapped(host, container_path);
        } else {
            container.bindmount_rw_idmapped(host, container_path);
        }
        owned.push((container_path.to_string(), path.to_path_buf()));
        Ok(())
    }

    /// Makes the mount target `target` (a file when `is_file`) in the host
    /// directory it will appear in inside the box, when that directory is
    /// one of the idmapped binds in `owned` or the box rootfs, whose
    /// top-level directories are idmapped binds too. hakoniwa would create
    /// it at launch as kernel uid 0, which the box idmap does not map, so
    /// the create would be refused. An entry that already exists is left as
    /// it is. A target directly under `/` lands in hakoniwa's own root, a
    /// plain directory, and needs nothing.
    ///
    /// The host directories are ones a box writes, and this runs as root, so
    /// the target is made by the walk a session patch's path is made by
    /// ([`session_bind::create_beneath`]): one name at a time, beneath the
    /// bind's source, each missing name made with `mkdirat` or an exclusive,
    /// `O_NOFOLLOW` create. A relative link that stays in the bind (a
    /// `lib64 -> lib` alias) is followed from where it is, as the launch's
    /// mount follows it. A link that leaves the bind, an absolute link, a
    /// `..` above the bind, and a file target through a link whose target
    /// ends in `/` are not followed: nothing is made behind them, and
    /// the target is left to hakoniwa with a warning, since the launch fails
    /// if it does not already exist.
    fn precreate_mount_target(
        &self,
        owned: &[(String, PathBuf)],
        target: &str,
        is_file: bool,
    ) -> Result<(), Error> {
        let target_path = Path::new(target);
        // The longest bind that holds the target, other than the target's
        // own: hakoniwa mounts in target order, so that bind is in place
        // when the target is created.
        let covering = owned
            .iter()
            .filter(|(at, _)| Path::new(at) != target_path)
            .filter(|(at, _)| target_path.starts_with(at))
            .max_by_key(|(at, _)| Path::new(at).components().count());
        let (base, shown, rel) = match covering {
            Some((at, host)) => (
                host.clone(),
                at.as_str(),
                target_path
                    .strip_prefix(at)
                    .unwrap_or(target_path)
                    .to_path_buf(),
            ),
            None => {
                let rel = target_path
                    .strip_prefix("/")
                    .unwrap_or(target_path)
                    .to_path_buf();
                if rel.components().count() < 2 {
                    return Ok(());
                }
                (self.rootfs(), "/", rel)
            }
        };
        if rel.components().next().is_none() {
            return Ok(());
        }
        let view = session_bind::TreeView {
            shown,
            name: "bind",
        };
        match session_bind::create_beneath(&base, view, &rel, is_file, b"") {
            Ok(()) => Ok(()),
            Err(e)
                if session_bind::refusal(&e).is_some()
                    || matches!(
                        e.raw_os_error(),
                        Some(libc::EXDEV | libc::ELOOP | libc::ENOTDIR)
                    ) =>
            {
                tracing::warn!(
                    mount_target = %target,
                    error = %e,
                    "sandbox launch: a mount target lies behind a link that leaves its \
                     idmapped bind, an absolute one, or one naming a directory where a file \
                     goes; it is not made ahead of the launch, which fails if it is missing"
                );
                Ok(())
            }
            Err(e) => Err(Error::IO("making a mount target", base.join(&rel), e)),
        }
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
        // A daemon that is the kernel's root must not run a box as kernel uid
        // 0 (see `config::BOX_KERNEL_UID`), so the box runs as the box kernel
        // ids: every bind it owns is idmapped and its root and `/dev/shm` are
        // opened up for a uid that does not own them. Any other daemon maps
        // only the box ids, onto its own, and uses plain binds. `box_ids`
        // decides which, and refuses the launch when neither is possible.
        let box_kernel_ids = box_ids()? == BoxIds::Kernel;
        if box_kernel_ids {
            // The box uid and gid inside its user namespace, mapped onto the
            // box kernel ids, with the namespace's root mapped onto the
            // daemon's: the launch closure runs as that root, which is what
            // lets it switch to the box ids (see `assume_box_credentials`).
            container.uidmaps(&[(0, 0, 1), (config::BOX_UID, config::BOX_KERNEL_UID, 1)]);
            container.gidmaps(&[(0, 0, 1), (config::BOX_GID, config::BOX_KERNEL_GID, 1)]);
            // What the daemon wrote as root reads as the box's own inside the
            // idmapped binds, and what the box writes there lands as root.
            //
            // Idmapped mounts need `mount_setattr(2)` (Linux 5.12) and a
            // filesystem that supports them. The root daemon is the VM
            // provider's guest, which runs the guest kernel the release pins,
            // so the documented 5.10 floor, which is for the host, does not
            // reach this path: there the daemon runs unprivileged and takes the
            // plain binds below. `box_ids` refuses a root daemon whose kernel
            // has no `mount_setattr(2)`; a filesystem that cannot be idmapped
            // fails the bind below, with the path in the error.
            container.idmap(box_idmap_userns()?);
            container.rootfs_idmapped(self.rootfs()).map_err(|e| {
                Error::IO(
                    "mapping the box's root filesystem onto the box's user",
                    self.rootfs(),
                    std::io::Error::other(e.to_string()),
                )
            })?;
            // hakoniwa's default root is a fresh 0700 directory the daemon
            // owns, which the box uid could not traverse. The tempdir is the
            // launch's own, so a mode on it reaches no other launch.
            container.dir("/", 0o755);
            // The devfs `/dev/shm` is created 0755 by the namespace's root;
            // POSIX shared memory needs the sticky world-writable mode.
            container.dir("/dev/shm", 0o1777);
        } else {
            container
                .rootfs(self.rootfs())
                .unwrap()
                // The box's uid and gid inside its user namespace, mapped onto
                // the daemon's own. Every box execs as this unprivileged uid
                // with no_new_privs set, so the kernel clears its capability
                // sets at exec; see `assume_box_credentials` for what the
                // launch applies on top of the map, and `config::BOX_UID` for
                // why this uid.
                .uidmap(config::BOX_UID)
                .gidmap(config::BOX_GID);
        }
        container
            .devfsmount("/dev")
            .tmpfsmount("/tmp")
            .runctl(hakoniwa::Runctl::IgnoreCgroupSetupFailed);

        // The IPC namespace is part of box isolation, whatever the network
        // plan: every box gets its own System V message queues, semaphores
        // and shared memory segments, and its own POSIX message queues. Every
        // box maps onto one kernel uid (the daemon's own, or the box kernel
        // uid under a root daemon), so IPC permission bits cannot keep boxes
        // apart; only the namespace does. A `host_ip` box
        // shares the network namespace, never this one. An mqueue filesystem
        // is bound to the namespace it was mounted in, so a box that ever
        // mounts `/dev/mqueue` has to do it after this unshare.
        container.unshare(hakoniwa::Namespace::Ipc);

        // The cgroup namespace, whose root decides what the box can ever
        // reach. A box with no classifier leaf takes it here, in the one
        // `unshare()` every namespace goes through: its root is then the
        // cgroup its forking parent sits in — the daemon's leaf, which has
        // no children, and on a host with no per-box classifier is the
        // whole of the confinement. A box *with* a leaf does not unshare it
        // here: the pre-exec closure joins the leaf first and unshares the
        // namespace second, so the root is the leaf itself (see
        // `exec_box_program`) — and the tree the join writes through has to
        // be bound into the box while the process still sits in the
        // daemon's namespaces, where the tree's paths resolve.
        if self.config.classifier_leaf.is_none() {
            container.unshare(hakoniwa::Namespace::Cgroup);
        }

        // Every box's launch posture (NET-083), applied by the pre-exec
        // closure on every command spawned from this container: exec as the
        // unprivileged box uid with no_new_privs set — so the kernel clears
        // every capability set at exec and ignores any file capability or
        // setuid bit — with the capabilities no box may hold dropped from the
        // bounding set, the one set an exec does not clear, so they cannot
        // come back. Logged once per launch, so a diagnostics bundle's daemon
        // log tail carries the posture the box was launched with.
        tracing::info!(
            uid = config::BOX_UID,
            gid = config::BOX_GID,
            no_new_privs = true,
            cleared_sets = "inheritable,permitted,effective,ambient",
            bounding_set_dropped = %config::forbidden_capability_names(),
            "sandbox launch: box execs as the box uid with no capability a box may not hold"
        );

        // The box's classifier leaf (NET-079): the cgroup its egress verdict
        // is decided on, and the one every process of the box must stay in.
        // The tree the leaf belongs to is bound at the conventional cgroup
        // mountpoint, so the box's own pre-exec closure can write its way
        // into the leaf — the one migration primitive the whole placement
        // rests on — and the closure then covers the bind with a read-only
        // cgroup2 mount of the box's own namespace root, or with an empty
        // read-only tmpfs where the kernel refuses that mount, so the
        // host's cgroup mount stays out of the box's mount namespace either
        // way. The host's own cgroup2 mount is never bound into the box.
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

            // What the host's mount table says about cgroup2, for the launch
            // log. The line's own claim is the hiding: none of these mounts
            // is the box's to see — the tree bound for the join is the only
            // cgroup2 the box is ever given, and it is covered over once the
            // join has run — and which of them carries `nsdelegate` is what a
            // diagnostics bundle would look for first (the confinement holds
            // without it; its absence is the first thing to rule out).
            //
            // The cover branch is not this line's to name: the line is
            // written before the box's pre-exec closure runs, and which
            // cover the closure took — the design's cgroup2 view of the
            // box's own namespace root, or the recorded tmpfs where the
            // kernel refuses that mount — is the closure's own report into
            // `/run`, which the daemon's watch logs and warns about when no
            // report comes.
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

        // Network isolation (R1.4/R1.7). An isolating plan gets a fresh network
        // namespace with only a down `lo`; wiring it is the provider's job,
        // after the process exists. Unlike the cgroup-setup fallback above this
        // is a *security* boundary, so it fails closed when the host cannot
        // make the namespace (spec R1.2).
        let isolate = isolation_decision(plan, network_namespaces_available())?;
        if isolate {
            container.unshare(hakoniwa::Namespace::Network);
        }

        // Socket-family seal for every plan. A fresh network namespace blocks
        // IP/UNIX flows, but AF_VSOCK is not subject to the network namespace,
        // so a process in any box could still reach the host over vsock.  The
        // seal is an allowlist: the `none` plan's seal admits the families its
        // own network namespace confines (unix, inet, inet6, netlink route), so the
        // box can use its own loopback — but only when `isolate` says this
        // launch unshares that namespace (hakoniwa fails the spawn if the
        // unshare fails), and AF_UNIX alone otherwise, so a none box never
        // holds inet sockets in a namespace that is not its own
        // (`SocketSeal::in_netns`).  Every other plan's seal adds
        // AF_PACKET (refused by the missing CAP_NET_RAW no box holds, per
        // NET-083, not by this filter).  A family that reaches past the
        // namespace is refused in every box.  The filter is installed in the
        // child after hakoniwa has set up namespaces and credentials but
        // before exec, using `prctl` + `seccomp` via libc only.  A caller on
        // the 32-bit compat ABI (i386 on x86_64, arm on aarch64) is judged
        // against its own socket/socketpair numbers, and its socketcall(2)
        // socket and socketpair sub-calls return ENOSYS; only a truly foreign
        // ABI, or x32, dies with SIGSYS on its first syscall.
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

        // Have hakoniwa create + configure the TAP inside the sandbox's user+net
        // namespace (rootless). `network()` does not imply the netns unshare,
        // so it must follow the `unshare` above — which a tap-carrying plan
        // guarantees, since `NetPlan` cannot describe a tap without isolation.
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
        // The binds the box owns go through the box idmap under a root daemon
        // (`box_kernel_ids`), and each is recorded with its host source, so
        // the mount targets hakoniwa would otherwise create inside one can be
        // made before the launch (see `precreate_mount_target`).
        let mut owned_binds: Vec<(String, PathBuf)> = Vec::new();
        Self::bind_box_mount(
            &self.state_dir,
            "/state",
            rec,
            box_kernel_ids,
            &mut owned_binds,
            &mut container,
        )?;
        // `/run` stays a plain bind: the launch closure writes its report
        // below it as the namespace's root, which no idmap maps. `Sandbox::new`
        // gives the directory and its socket to the box kernel ids instead.
        Self::bind_mount(&self.base_dir.join("run"), "/run", rec, &mut container)?;
        // The daemon run directory (`DAEMON_RUN_DIR_NAME`: the closure report
        // and the start gates) gets a plain bind of its own on top, never
        // idmapped and never given to the box's ids. A mountpoint is one entry
        // the box cannot rename or unlink, even in the `/run` it owns under a
        // root daemon, and the directory's 0700 keeps the box uid from
        // traversing it there. hakoniwa mounts in order of target path, so
        // this lands after `/run` (a prefix sorts first) and on top of it.
        Self::bind_mount(
            &daemon_run_dir(&self.base_dir),
            &daemon_run_dir_in_box().to_string_lossy(),
            rec,
            &mut container,
        )?;

        // MINIMAL_INTERNAL_CS_BUILD: undocumented bundle of behaviors
        // needed for running minimal as a library inside a GCP
        // Confidential Space workload. Not for general callers; we
        // expose it as a private "I am the trusted CS builder" flag so
        // it can't accidentally enable non-hermetic behavior in normal
        // `minimal package <pkg>` invocations.
        //
        // What the bundle does:
        //
        // 1. Bind-mount the outer /proc into the sandbox + enable
        //    Runctl::MountFallback. CS workload containers get OCI
        //    MaskedPaths (containerd's default — tmpfs over
        //    /proc/{kcore,scsi,keys,...}). The Linux kernel's
        //    anti-unmask guard then refuses any nested procfsmount
        //    over a masked parent, so hakoniwa's implicit
        //    `Container::new()::procfsmount("/proc")` returns EPERM.
        //    Workaround: bind the outer (already-masked) /proc instead
        //    of trying to mount a fresh procfs. The MountFallback
        //    runctl is required for the same reason — hakoniwa emits
        //    a mandatory MS_REMOUNT after every bind, which also
        //    fails on the masked /proc until we let it retry with the
        //    source mount's existing flags.
        //
        //    Caveat (noted by @twitchyliquid64 on the PR): MountFallback
        //    is a container-global runctl, not per-mount. It applies
        //    to every bind in the sandbox — a sandbox that wanted to
        //    assert e.g. NOEXEC on a target may silently end up with
        //    the source's existing flags instead. Acceptable inside
        //    the CS attested boundary where outer isolation handles
        //    the actual security property; the inner hakoniwa is for
        //    build-script reproducibility, not isolation. Filed
        //    upstream to see if hakoniwa would accept a per-mount
        //    runctl that would let us scope this to /proc only.
        //
        // 2. (Cache delivery for hermetic-builder's ecosystem caches —
        //    cargo-vendor, npm-cache, pnpm-store, bun-cache,
        //    pip-wheels, rust-stage0, goproxy — happens in Sandbox::new
        //    via hardlink_dir_contents from the convention path
        //    /root/.cache/minimal/cs-mirror/. Earlier iteration of
        //    this PR used /state/cs-mirror-pointing symlinks here,
        //    but /state inside each sandbox is per-build state, not
        //    shared with the orchestrator's outer state_dir, so the
        //    symlinks pointed at unreachable paths. The hardlink
        //    mechanism (matching the old extra_rootfs behavior) does
        //    the right thing without expanding public API surface.)
        //
        // Inert when the env var is unset; default `minimal package`
        // invocations see no behavior change.
        if std::env::var("MINIMAL_INTERNAL_CS_BUILD").as_deref() == Ok("1") {
            container.bindmount_rw("/proc", "/proc");
            container.runctl(hakoniwa::Runctl::MountFallback);
            // Cache delivery (cargo-vendor, npm-cache, ...) is handled
            // by the hardlink_dir_contents call in Sandbox::new — see
            // lib.rs near line ~105. Earlier iteration of this PR
            // used /state/<...>-pointing symlinks here, but /state
            // inside each sandbox is per-build state (created via
            // base_dir.join("state") in Sandbox::new), not shared with
            // the orchestrator's outer state_dir, so the symlinks
            // pointed at unreachable paths. The hardlink mechanism
            // replaces them.
        }

        // Read-only host paths: a build box's fetch process runs the daemon's
        // own program, so it needs that program's libraries and the trust
        // roots (NET-155). A path that a bind fills is no symlink's to fill.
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

        // Mount in the working directory
        match &self.config.wd {
            WdSetup::Isolated { .. } => {
                Self::bind_box_mount(
                    &self.base_dir.join("build"),
                    "/build",
                    rec,
                    box_kernel_ids,
                    &mut owned_binds,
                    &mut container,
                )?;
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
                Self::bind_box_mount(
                    path,
                    &container_path,
                    opts,
                    box_kernel_ids,
                    &mut owned_binds,
                    &mut container,
                )?;
            }
            WdSetup::Session {
                home,
                working,
                working_name_override,
                ..
            } => {
                // mount the given home path to /{SESSION_HOME}
                Self::bind_box_mount(
                    home,
                    &format!("/{SESSION_HOME}"),
                    BindOpts {
                        recursive: true,
                        read_only: false,
                    },
                    box_kernel_ids,
                    &mut owned_binds,
                    &mut container,
                )?;
                // mount the given working directory to /{SESSION_DEFAULT_WD} (unless overridden)
                Self::bind_box_mount(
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
                    box_kernel_ids,
                    &mut owned_binds,
                    &mut container,
                )?;
            }
        }
        // Mount in any file mappings. hakoniwa applies mounts sorted by
        // target, and the closure's binds below follow the same order.
        //
        // A mapping whose source or mount point is in a session's home or
        // workbench is not given to hakoniwa by that path: the box owns those
        // trees and can swap any path in them for a link between a check and
        // a bind made by path. The command's pre-exec closure binds it through
        // handles instead (inbox#1152; see [`session_bind`]), after every
        // mount here; one from outside the trees is bound here onto a stage
        // the closure moves it from. hakoniwa makes no mount in a tree, so
        // the order of the closure's binds among themselves is the whole of
        // the layering under `/home` and `/workbench`.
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
        // Not `plan`: that is the network plan this function was given, whose
        // resolver and hosts are written below.
        let mounts = session_bind::plan(&trees, self.config.wd.fs_mappings(), locked_ms_flags)
            .map_err(|path| {
                Error::Execution(ExecutionError::MountError {
                    msg: "a patch read from the session's home or workbench must land in the \
                          home or workbench. Put the entry's path under one of them",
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
            Self::bind_box_mount(
                Path::new(&m.host_path),
                target,
                opts,
                box_kernel_ids,
                &mut owned_binds,
                &mut container,
            )?;
        }
        // A mapping's target inside another idmapped bind (under `/opt` in the
        // rootfs, say) cannot be created by hakoniwa: it creates targets as the
        // namespace's root, kernel uid 0, which the box idmap does not map, so
        // the kernel refuses the create. The daemon makes each one here, in
        // the host directory it will appear in, before the launch. Targets
        // directly in the rootfs were made by `Sandbox::new` except for a
        // file's own entry, which is made here too. A target on the stage is
        // in the stage's own tmpfs, which is not idmapped, and a mount point
        // in a session tree is made by the closure (`session_bind::bind_all`),
        // as the box's ids.
        if box_kernel_ids {
            for (m, target) in &mounts.by_path {
                if Path::new(target).starts_with(session_bind::STAGE) {
                    continue;
                }
                self.precreate_mount_target(&owned_binds, target, m.is_file)?;
            }
            // A read-only file's mount point (`read_only_files`) inside an
            // idmapped bind is made the same way, and only now, with every
            // bind the box owns recorded: one under `/build`, the session's
            // home or workbench lands in that bind's source, which hakoniwa
            // mounts first, and not in the rootfs beneath it.
            for (_, target) in &self.config.read_only_files {
                self.precreate_mount_target(&owned_binds, target, true)?;
            }
        }
        let session_binds = mounts.binds;

        if let Some(hn) = &self.config.hostname {
            let etc_hostname = self.rootfs().join("etc").join("hostname");
            if !std::fs::exists(&etc_hostname)
                .map_err(|e| Error::IO("checking for /etc/hostname", etc_hostname.clone(), e))?
            {
                std::fs::write(&etc_hostname, format!("{}\n", hn))
                    .map_err(|e| Error::IO("writing /etc/hostname", etc_hostname.clone(), e))?;
            }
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

        // A box's leaf is the one cgroup its processes may sit in, and a
        // weight's scope would move the first of them out of the daemon's
        // tree before the closure joins the leaf, which the kernel then
        // refuses (gominimal/inbox#1219). See `Config::hakoniwa_cpu_weight`.
        // Without systemd no weight is ever applied, so there is nothing to
        // drop and nothing to log.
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
            run_dir: daemon_run_dir(&self.base_dir),
            new_session: false,
            session_binds,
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

        container.command_inner(self, &program, args, env_vars)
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

    /// Runs the invocations in the sandbox, killing the container if `cancel`
    /// fires.
    ///
    /// # Container lifetime (hakoniwa `PR_SET_PDEATHSIG`)
    ///
    /// The forked container arms `PR_SET_PDEATHSIG(SIGKILL)`, which Linux
    /// delivers when the forking *thread* exits, so every container is forked
    /// on the process-wide fork thread ([`forker::on_fork_thread`]) rather than
    /// on the caller's. That thread is never retired, so this future may be
    /// driven from any runtime thread, worker or blocking-pool; see the
    /// [`forker`] module docs for the failure the fork thread rules out.
    ///
    /// `options` is a [`RunOptions`], or only its cancellation token. Every
    /// invocation starts in [`RunOptions::current_dir`] when it is set. The
    /// first invocation gets a stdin pipe when [`RunOptions::stdin`] is set,
    /// and the slot gets that pipe once the process runs. The later
    /// invocations get no stdin.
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

            // One launch per invocation: hakoniwa unshares per `spawn()`, so
            // each invocation has its own netns and needs its own plan.
            let planned = self.plan_launch().await?;
            let mut container = self.new_container(planned.plan())?;
            // A run in a box's classifier leaf holds its program at a start
            // gate until its supervisor is in the leaf too, so the supervisor
            // is alive for the move and the program never runs beside a
            // supervisor outside the leaf.
            let leaf = self.config.classifier_leaf.clone();
            let gate = match &leaf {
                Some(_) => Some(self.hold_start(&mut container)?),
                None => None,
            };

            let mut cmd = self.command(&container, &exec.executable, &exec.args, &exec.envs)?;
            let stdin_slot = apply_run_options(&mut cmd, current_dir.as_deref(), &mut stdin)
                .map_err(|e| {
                    Error::IO("opening /dev/null as a run's stdin", "/dev/null".into(), e)
                })?;
            cmd.stderr(hakoniwa::Stdio::MakePipe);
            cmd.stdout(hakoniwa::Stdio::MakePipe);
            // The arguments are not logged: a log line is free text, where
            // only the list of known secret shapes applies, and an argument
            // can be a secret of no known shape (spec 10 R5.8).
            tracing::debug!(args = exec.args.len(), "Executing: {}", &exec.executable);

            let mut child = forker::on_fork_thread(move || cmd.spawn())
                .map_err(|e| Error::Execution(ExecutionError::SpawnFailed(e)))?;

            // NET-079: every process of a run in a box's leaf is in the leaf.
            // The program joined it in its pre-exec closure; the supervisor
            // never runs that closure, so it is moved here. A supervisor
            // that is not in the leaf after the move fails the run: kill and
            // reap it (a `hakoniwa::Child` does not terminate on drop).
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
                    // No attach adopts the tap descriptor now, and a
                    // `hakoniwa::Child` never closes it: adopt it here so
                    // it closes with this.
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
            // Held while the process can be signalled, and dropped the moment
            // it is reaped, before anything awaits: once reaped, its PID can
            // belong to another process.
            let mut spawned = match on_spawn.as_mut().map(|hook| hook(child.id())) {
                None => None,
                Some(Ok(held)) => Some(held),
                Some(Err(e)) => {
                    // No attach adopts the tap descriptor now, and a
                    // `hakoniwa::Child` never closes it: adopt it here so
                    // it closes with this.
                    drop(network::Spawned::from_child(&mut child));
                    // The process may have exited already: the reap below
                    // runs whatever the kill answers.
                    if let Err(error) = child.kill() {
                        tracing::debug!(%error, "killing a refused process");
                    }
                    if let Err(error) = child.wait() {
                        tracing::debug!(%error, "reaping a refused process");
                    }
                    return Err(Error::Execution(ExecutionError::SpawnRefused(e)));
                }
            };

            // The program stays at its gate until the supervisor is placed
            // and the spawn hook has the process, so a refused process never
            // runs its program.
            if let Some(gate) = gate {
                gate.release();
            }

            // Step 3: wire this invocation's netns. Torn down explicitly once
            // the invocation completes (both arms).
            // A process that ended before its attach failed was reaped by
            // that check: what the hook returned goes before the release
            // awaits.
            let net_guard = match planned
                .attach_child(&mut child, || drop(spawned.take()))
                .await
            {
                Ok(guard) => guard,
                Err(e) => {
                    // Attach failed after spawn: kill+reap the child so it
                    // doesn't outlive its sandbox (a `hakoniwa::Child` does
                    // not terminate on drop). `wait` runs regardless of
                    // `kill` (the process may have already exited).
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e);
                }
            };

            // Hand the stdin pipe to its slot before the output is read, so
            // what the slot sends its caller comes before any output line.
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

            // Take pipes from the child so threads can stream them into the stdout/stderr
            // files, as well as to the caller-provided writers if applicable.
            let child_stdout = child.stdout.take();
            let child_stderr = child.stderr.take();

            // Stdout thread — like stderr, capture a rolling tail of the
            // last ~4 KiB so the caller can include it in InvocationFailed
            // when a build script swallows its stderr (mesa's pip install
            // 2>/dev/null pattern) but emits the real diagnostic to stdout.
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
                            // Ignore send errors: the receiver may have been dropped
                            // if the async writer errored, but we still drain the pipe.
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

            // Stderr thread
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

            // Forward chunks from the channels to the optional async writers.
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

            // Race the forwarding against cancellation. When cancelled, kill the
            // child process — this closes its pipes, which unblocks the reader
            // threads, which drop the senders, which completes the fwd futures.
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let _ = child.kill();

                    // Recover stdout/stderr files from the reader threads.
                    // The threads will finish promptly now that pipes are closed.
                    if let Ok(Ok((f, _tail))) = stdout_thread.join() {
                        self.stdout = f;
                    }
                    if let Ok(Ok((f, _tail))) = stderr_thread.join() {
                        self.stderr = f;
                    }

                    // Reap the child process, then tear down its network.
                    let _ = child.wait();
                    drop(spawned.take());
                    if let Some(net_guard) = net_guard {
                        net_guard.teardown().await;
                    }
                    return Err(Error::Execution(ExecutionError::Cancelled));
                }
                (stdout_fwd_res, stderr_fwd_res) = async { tokio::join!(stdout_fwd, stderr_fwd) } => {
                    // Compute the invocation outcome with a closure so every
                    // failure path (reader-thread error, async writer error, wait
                    // error, non-zero exit) funnels through one point; then tear
                    // the network down unconditionally *before* propagating, so a
                    // switch attachment is never leaked on an error return.
                    // Whether the closure reaped the child. An early error
                    // return leaves it unreaped, and it may still run.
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

                        // Propagate any async writer errors.
                        stdout_fwd_res?;
                        stderr_fwd_res?;

                        // The pipes are drained, so the child should have exited.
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
                    // What the spawn hook returned is held while the process
                    // can be signalled. On an error before the reap, end the
                    // process and reap it first, then release it.
                    if !reaped {
                        if let Err(error) = child.kill() {
                            tracing::debug!(%error, "killing an invocation after an output error");
                        }
                        if let Err(error) = child.wait() {
                            tracing::debug!(%error, "reaping an invocation after an output error");
                        }
                    }
                    drop(spawned.take());

                    // The invocation's process has exited; tear down its network
                    // before propagating any error.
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

// Output collection
impl Sandbox {
    /// Copies all output files into the given destination directory that match the globset.
    ///
    /// Symlinks are copied if they point to a file within the output, otherwise an error is returned.
    pub fn match_outputs_into<P: AsRef<Path>>(
        &self,
        matcher: globset::GlobSet,
        dest_dir: P,
    ) -> Result<(), Error> {
        use error::OutputError;

        let output_dir = self.base_dir.join("build").join("output");
        let dest_dir = dest_dir.as_ref();

        for entry in walkdir::WalkDir::new(&output_dir) {
            let entry =
                entry.map_err(|e| Error::IO("walking outputs", output_dir.clone(), e.into()))?;
            let path = entry.path();
            let file_type = entry.file_type();

            // Skip directories
            if file_type.is_dir() {
                continue;
            }

            // Get relative path from output_dir for glob matching
            let rel_path = path
                .strip_prefix(&output_dir)
                .expect("path should be under output_dir");

            // Check if this entry matches the glob
            if !matcher.is_match(rel_path) {
                continue;
            }

            // Create destination directory structure
            let dest_path = dest_dir.join(rel_path);
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| Error::IO("creating dest directory", parent.to_path_buf(), e))?;
            }

            if file_type.is_symlink() {
                // Read the symlink target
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

                // Recreate the symlink with the same target
                std::os::unix::fs::symlink(&target, &dest_path)
                    .map_err(|e| Error::IO("creating symlink", dest_path.clone(), e))?;
            } else if file_type.is_file() {
                // Copy the file
                fs::copy(path, &dest_path)
                    .map_err(|e| Error::IO("copying file", dest_path.clone(), e))?;
            }
        }

        Ok(())
    }
}

// Matches the logic in the libcgroups crate. If we do not conditionally
// set cpu resources, the underlying code in libcgroups will panic :(
#[cfg(target_os = "linux")]
fn booted_with_systemd() -> bool {
    std::fs::symlink_metadata("/run/systemd/system")
        .map(|p| p.is_dir())
        .unwrap_or_default()
}

/// Stages one copied input in the working directory `build_dir`: the bytes
/// and mode of `src`, under `name`.
///
/// The copy takes the declared name, not the name of `src`: a package file
/// reached through a link is read from its target but keeps the name its
/// build refers to it by. `name` must be one file name. A name with a
/// separator, `.`, `..` or nothing in it is refused, so a copy cannot be put
/// outside `build_dir`. An entry already at the name is left as it is.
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

/// Copy `src` to `dest` as a new file with `src`'s permission bits. Returns
/// `false`, touching nothing, when `dest` already exists: two inputs with one
/// basename keep the first, as a hardlinked `File` input does. `fs::copy`
/// would truncate an existing `dest`, and a `dest` hardlinked in from a mapped
/// directory shares its inode with that directory's source, so the copy would
/// have rewritten the source in place.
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

/// The lines for the paths that more than one rootfs layer shipped. Each
/// differing path on record gets a WARN naming both layers: the one whose
/// file stays, found by the inode the assembled path carries among
/// `layers` in link order, and the one whose copy was refused
/// (gominimal/inbox#1226: the per-file line used to name the loser alone,
/// and finding the pair meant re-assembling the box). The summary is INFO
/// when some paths differ, and names the layers; an overlap where every
/// path matches is the usual case, at debug.
fn log_rootfs_collisions(c: &common::LinkCollisions, layers: &[PathBuf], rootfs: &Path) {
    for d in &c.differing {
        let winner = collision_winner(rootfs, layers, &d.rel);
        tracing::warn!(
            path = %d.rel.display(),
            winner = winner.map(|w| w.display().to_string()).as_deref().unwrap_or("unknown"),
            loser = %d.loser.display(),
            why = d.why,
            "rootfs: two layers ship this path with different contents; the \
             first-linked file, the winner's, stays"
        );
    }
    if c.differ > 0 {
        // the record holds the first `DIFFERING_KEPT` differing paths; past
        // that a path is counted, and `unnamed` says how many got no line
        let kept = c.differing.len();
        tracing::info!(
            same = c.same,
            unchecked = c.unchecked,
            differ = c.differ,
            named = kept,
            unnamed = c.differ.saturating_sub(kept as u64),
            layers = %layers
                .iter()
                .map(|l| l.file_name().map_or_else(|| l.display().to_string(), |n| n.to_string_lossy().into_owned()))
                .collect::<Vec<_>>()
                .join(","),
            "rootfs: paths shipped by more than one layer; the first-linked file stays"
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

/// The layer whose file stands at `rel` in the assembled `rootfs`: the
/// first of `layers`, in link order, whose own `rel` is the same inode as
/// the assembled one (the link pass hardlinks, so the winner's file and
/// the rootfs path are one). A symlink is made anew in the rootfs, not
/// linked, so it shares no inode with its layer: its winner is the first
/// layer whose link points where the placed one does.
///
/// A file the assembly copied (the cache and the rootfs on different
/// filesystems) has an inode of its own, so no layer matches it that way.
/// The first-linked file stays, so its winner is the first layer, in link
/// order, that ships the path, and that layer is named only when the link
/// pass's own comparison calls its file the same as the placed one. `None`
/// otherwise: the placed file came from somewhere other than `layers`, or
/// the two have equal sizes above the compare limit
/// ([`common::LinkCollision::Unchecked`]), which proves nothing about who
/// placed it, so no layer is named rather than a possibly wrong one.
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

/// Logs a working input that was not placed at `dest` because something is
/// already there, by the rootfs rule: debug when the two match or are too
/// large to compare, a WARN when they differ. `verb` is "linking" or
/// "copying".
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
/// In a user namespace, remounting a bind mount requires preserving all
/// flags that the kernel has locked (CL_UNPRIVILEGED). If the remount
/// omits a locked flag the kernel returns EPERM. By proactively reading
/// these flags and including them in the mount options we hand to
/// hakoniwa, the remount succeeds even in nested sandboxes—without
/// resorting to MountFallback (which can silently drop requested
/// restrictions like RDONLY).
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

/// The kernel-locked flags of the mount `path` is on, as `MS_*` bits:
/// read-only, `nosuid`, `nodev`, `noexec`. The one reading of them, for
/// hakoniwa's binds ([`locked_mount_flags`]) and for the session binds the
/// pre-exec closure remounts itself (`session_bind`). A path whose mount
/// cannot be read gives none, with a warning; the remount then says whether
/// one was needed.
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

/// Best-effort probe for whether this host can create network namespaces.
///
/// Reads `/proc/sys/user/max_net_namespaces`: a missing file or a zero limit
/// means network namespaces are unavailable, so [`new_container`](Sandbox::new_container)
/// fails closed for [`NetworkMode::NoNet`] and [`NetworkMode::OwnIp`] rather
/// than silently sharing the host network. The quota is a necessary, not
/// sufficient, signal — a positive quota can still be denied at `unshare` time
/// by capability or seccomp policy — but with the fail-closed contract above a
/// false positive surfaces as a spawn error, never as a silent loss of
/// isolation.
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
    /// Loading an AppArmor profile that grants this process `userns` lifts
    /// the restriction for it alone (`packaging/apparmor/minimald`).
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

/// The binary a [`UsernsRestriction::remedy`] is written for. The AppArmor
/// profile attaches by binary path, so the step that lifts that restriction
/// differs per binary; the sysctl remedy does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemedyTarget<'a> {
    /// `minimald`. `min finalize-install` loads the profile for the daemon
    /// at the path the installer wrote; a daemon built from source runs
    /// elsewhere, so the remedy also names the loader with `--path` for
    /// `bin`, this daemon's own path. No cheap check tells the two apart
    /// here, so both forms are always printed. A profile attaches at exec,
    /// so the daemon that is running stays unconfined until it is
    /// restarted.
    Daemon { bin: &'a str },
    /// A `mip` binary, which the installer's profile does not cover: the
    /// loader script is run with `--path` for it. `bin` is the binary's
    /// path; `data_dir` is the installer's data prefix, where the loader
    /// lands (`<data_dir>/apparmor/install-apparmor-profile.sh`).
    Mip { bin: &'a str, data_dir: &'a str },
}

impl UsernsRestriction {
    /// The cause in the words a person reads inside a refusal — never the
    /// sysctl key alone, which names the mechanism rather than the fact.
    #[must_use]
    pub fn cause(self) -> &'static str {
        match self {
            Self::Disabled => {
                "user namespaces are switched off (user.max_user_namespaces=0 or no kernel support)"
            }
            Self::ApparmorUnconfined => "Ubuntu restricts unprivileged user namespaces",
        }
    }

    /// The remedy this restriction takes for `target`, one sentence a person
    /// can act on. The AppArmor restriction is lifted by the profile — the
    /// install step for the daemon, the loader with `--path` for `mip` —
    /// never by `sudo sysctl`, which switches the protection off for every
    /// program, is lost at boot, and leaves the install's record unchanged.
    /// Switched-off namespaces no profile can lift: the sysctl set now (the
    /// gate re-reads it on the next create) and made persistent, or a kernel
    /// built with them.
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

/// Probe for whether this host will refuse the unprivileged user namespace
/// every sandbox starts by unsharing — the counterpart of the network probe
/// above, for the namespace that has no fallback.
///
/// Returns the obstruction it finds, or `None` when none is visible. The
/// sandbox child is forked from the calling process with no exec in between,
/// so the caller's own privileges and AppArmor label are exactly what the
/// kernel will check at `unshare`/`uid_map` time — probe from the daemon,
/// not from a helper. Like the network probe this is a necessary-not-
/// sufficient signal (seccomp or LSM policy can still deny at spawn time):
/// a false `None` surfaces later as the spawn error it always was, never as
/// a loss of isolation.
///
/// A `Some` is not advisory: `minimald` gates every session create on it
/// (NET-143), refusing the create with this cause and its remedy, so a false
/// `Some` — a host whose kernel would in fact allow the unshare — refuses
/// every session on that host. Three facts are read, each live from `/proc`
/// on every call, so a remedy applied to a running host takes effect at the
/// next create without a restart; a daemon that must run anyway sets
/// `MINIMALD_USERNS_GATE=off` to skip the gate.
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

/// A launch between its plan and its attach, owing the plan's release.
///
/// A value rather than a closure, because the session path builds its
/// environment asynchronously between the two steps. Every way out releases
/// the plan exactly once: [`attach`](Self::attach) hands the obligation to the
/// returned [`NetGuard`], [`abandon`](Self::abandon) releases it, and `Drop`
/// releases it — which is what catches a cancelled launch.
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
    /// Step 1: ask the provider for its plan, and take on its release. Split
    /// from [`Sandbox::plan_launch`] so the sequence is reachable without a
    /// `Sandbox`.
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

    /// What the sandbox needs; the container is built from it.
    #[must_use]
    pub fn plan(&self) -> &network::NetPlan {
        &self.plan
    }

    /// The process exists: wire its namespace. The returned guard owns the
    /// release from here, so no abandon follows.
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

    /// [`attach`](Self::attach) for a process that runs while its namespace
    /// is wired, as a short build step does: the process can end before the
    /// wiring does, and its namespace goes with it. Nothing is left to wire
    /// then, and the process's own exit status is the result, so `None`
    /// stands for that outcome. The plan's release has run by then, because
    /// a next step's plan can replace what the release gives back.
    ///
    /// The check that the process ended reaps it, and `on_reaped` runs then,
    /// before the release awaits: once reaped, its pid can belong to another
    /// process.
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

    /// Give up before the process exists, releasing the plan.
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

/// The network plan a sandbox's built-in configuration implies. See
/// [`Sandbox::built_in_plan`].
#[cfg(target_os = "linux")]
fn plan_from_config(config: &config::Config) -> network::NetPlan {
    // A resolver the plan names wins; `setup_dns_config` fills in the host's
    // only where the plan is silent.
    if config.setup_dns_config && *config.plan.resolver() == network::Resolver::None {
        return config.plan.clone().with_resolver(network::Resolver::Host);
    }
    config.plan.clone()
}

/// Whether to unshare the network namespace, or the error that says we will not
/// hand back host networking instead. Takes what the probe found so 017-011 is
/// provable on any host.
#[cfg(target_os = "linux")]
fn isolation_decision(plan: &network::NetPlan, netns_available: bool) -> Result<bool, Error> {
    if plan.isolates_netns() && !netns_available {
        return Err(Error::Execution(
            ExecutionError::NetworkIsolationUnavailable,
        ));
    }
    Ok(plan.isolates_netns())
}

/// The audit-architecture identifier of the ABI this binary is built for.  A
/// kernel ABI constant (`AUDIT_ARCH_*` in `linux/audit.h`) that the `libc`
/// crate does not expose; chosen at compile time so an unsupported target
/// fails to build rather than panicking at launch.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

/// The 32-bit compat ABI the kernel also answers to on this architecture.
/// The filter admits it under the same family rules as the native ABI so
/// 32-bit binaries (gcc -m32, wine, i386 toolchain helpers) run inside a
/// box instead of dying with SIGSYS on their first syscall.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const COMPAT_AUDIT_ARCH: u32 = 0x4000_0003; // AUDIT_ARCH_I386
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const COMPAT_AUDIT_ARCH: u32 = 0x4000_0028; // AUDIT_ARCH_ARM

/// The x32 ABI shares `AUDIT_ARCH_X86_64` and marks its syscalls by setting
/// this bit in `nr`, so a plain compare against `SYS_socket` would let an x32
/// caller through.  The filter kills any such call instead.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// The socket-family seccomp filter as a classic BPF program.  It is installed
/// via `prctl(PR_SET_NO_NEW_PRIVS, 1)` and `seccomp(SECCOMP_SET_MODE_FILTER, 0,
/// &prog)` by a pre-exec closure so it survives both the sandbox spawn and any
/// later `nsenter` injection into the box.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct SocketFamilyFilter {
    program: Vec<libc::sock_filter>,
    /// The seal the filter is; the launch and injection logs name it.
    pub seal: network::SocketSeal,
    /// The families the seal refuses, named for the launch log.
    pub refused_families: &'static str,
}

/// Syscall numbers for the socket-family filters.  `libc` exposes these per-arch.
#[cfg(target_os = "linux")]
const SYS_SOCKET: i64 = libc::SYS_socket;
#[cfg(target_os = "linux")]
const SYS_SOCKETPAIR: i64 = libc::SYS_socketpair;
/// The compat ABI numbers its syscalls from its own table, so the filter
/// compares a compat caller against these, never against the native
/// `SYS_socket`/`SYS_socketpair` (41 on x86_64 is `dup` on i386).  Kernel ABI
/// constants the `libc` crate does not expose for the compat table.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const COMPAT_SYS_SOCKET: u32 = 359; // __NR_socket, i386
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const COMPAT_SYS_SOCKETPAIR: u32 = 360; // __NR_socketpair, i386
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const COMPAT_SYS_SOCKET: u32 = 281; // __NR_socket, arm EABI
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const COMPAT_SYS_SOCKETPAIR: u32 = 288; // __NR_socketpair, arm EABI
/// `io_uring_setup(2)`: since Linux 5.19 an `IORING_OP_SOCKET` on a ring
/// creates a socket without passing through `socket(2)`, so seccomp never
/// sees its family.  The filter refuses the ring itself with `ENOSYS` (the
/// answer of a kernel built without io_uring, which libuv, tokio, and glibc
/// users already fall back on), so no box can open a socket the seal would
/// refuse through it (NET-137).  425 on every architecture's table,
/// the compat ones included (the unified numbering new syscalls share).
#[cfg(target_os = "linux")]
const SYS_IO_URING_SETUP: i64 = libc::SYS_io_uring_setup;
#[cfg(target_os = "linux")]
const COMPAT_SYS_IO_URING_SETUP: u32 = 425; // __NR_io_uring_setup, i386 and arm EABI
/// The 32-bit multiplexed socket entry point.  The filter returns `ENOSYS`
/// for its socket-creating sub-calls on the compat ABI because seccomp cannot
/// read their address-family argument (it sits behind a pointer), so a compat
/// caller creates sockets only through the direct `socket(2)`/`socketpair(2)`
/// the filter judges.  Every other sub-call acts on an fd the seal already
/// judged, so it stays allowed.  Nr 102 is `__NR_socketcall` on i386; on
/// arm EABI (and so the aarch64 compat table) it is `sys_ni_syscall`, so the
/// rule only bites on x86_64.
#[cfg(target_os = "linux")]
const COMPAT_SYS_SOCKETCALL: u32 = 102;
/// The `socketcall(2)` sub-call numbers (`SYS_SOCKET`, `SYS_SOCKETPAIR` in
/// `<linux/net.h>`) that create a socket from a caller-chosen family.
#[cfg(target_os = "linux")]
const SOCKETCALL_SOCKET: u32 = 1;
#[cfg(target_os = "linux")]
const SOCKETCALL_SOCKETPAIR: u32 = 8;

/// Build the socket-family filter for a seal: a classic BPF seccomp program
/// that admits the `socket()`/`socketpair()` calls whose address family the
/// seal lists and refuses the rest with `EAFNOSUPPORT`.  Both seals are
/// allowlists.  The `none` seal admits the families its own network
/// namespace confines — `AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK` —
/// so the box can use its own loopback; the confined-families seal adds
/// `AF_PACKET` (refused by the missing `CAP_NET_RAW` no box holds, per
/// NET-083, not by this filter).  Within the netlink family only the
/// `NETLINK_ROUTE` protocol is admitted — the protocols a box needs to
/// configure its own namespace's interfaces — and every other netlink
/// protocol is refused with `EPROTONOSUPPORT`, the kernel's own answer for
/// a netlink protocol it does not provide, so a caller never reads the
/// refusal as netlink itself missing.  `io_uring_setup(2)`, the one path
/// that creates sockets without `socket(2)`, is refused with `ENOSYS` on
/// both ABIs.  No family that reaches past the namespace survives either
/// seal.
///
/// This program is the first instalment of the seccomp profile applied
/// inside boxes (architecture.md AT9, open gap 2): the family list is
/// published here, reviewable where the design promised it.
/// The address families `seal` admits, in the order the verdict tail
/// compares them. No seal lists `AF_VSOCK`: the family reaches the host
/// whatever network namespace the caller sits in, so the VM host's vsock
/// doors (the guest daemon's telemetry port among them, spec 25 TEL-034)
/// are the guest daemon's alone.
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

#[cfg(target_os = "linux")]
fn build_socket_family_filter(seal: network::SocketSeal) -> SocketFamilyFilter {
    // Return EAFNOSUPPORT for a socket() or socketpair() the seal refuses.
    let refuse_action = libc::SECCOMP_RET_ERRNO | (libc::EAFNOSUPPORT as u32);
    // Return EPROTONOSUPPORT for an admitted family's refused protocol: the
    // netlink protocols other than NETLINK_ROUTE.  The kernel answers the
    // same for a netlink protocol it does not provide, whereas EAFNOSUPPORT
    // would tell the caller netlink as a whole is missing.
    let proto_refuse_action = libc::SECCOMP_RET_ERRNO | (libc::EPROTONOSUPPORT as u32);
    // Return the default allow action when the syscall is not one we restrict
    // or when the address family is allowed.
    let allow_action = libc::SECCOMP_RET_ALLOW;
    // Return ENOSYS for socketcall(2)'s socket and socketpair sub-calls on
    // the compat ABI: seccomp cannot read their address-family argument (it
    // sits behind a pointer), so a compat caller creates sockets only through
    // the direct socket(2) and socketpair(2) the filter judges.  This fails
    // closed: a 32-bit libc built to create sockets via socketcall(2) gets no
    // new sockets rather than unsealed ones, while its connect/send/recv and
    // the other sub-calls on already-judged fds keep working.
    let enosys_action = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
    // A caller on a truly foreign ABI (neither the native audit arch nor its
    // 32-bit compat ABI), or on x32 on x86_64, dies with SIGSYS on its first
    // syscall: the syscall numbers would not mean the same thing, so the
    // filter kills rather than guessing.
    let kill_action = libc::SECCOMP_RET_KILL_PROCESS;

    // The families the seal admits, in the order the verdict tail compares
    // them.  The `none` seal admits the families its own network namespace
    // confines — unix, inet, inet6, netlink (route protocol only) — so the
    // box can use its own loopback; the confined-families seal adds
    // `AF_PACKET` (refused by the missing `CAP_NET_RAW` no box holds, per
    // NET-083, not by this filter).
    let admitted = admitted_families(seal);

    // Offsets into struct seccomp_data in bytes:
    //   int nr;                  // 0
    //   __u32 arch;              // 4
    //   __u64 instruction_pointer; // 8
    //   __u64 args[6];           // 16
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

    // The socket dispatch and verdict tail for one ABI, given that ABI's
    // `socket` and `socketpair` numbers, with the syscall number already
    // loaded.  Relative jumps keep it correct wherever it is placed.
    let socket_verdict = |socket_nr: u32, socketpair_nr: u32| {
        // Plain families cost one comparison and one allow return; the
        // netlink entry costs four — family match, protocol load, protocol
        // comparison, allow return.  The family refuse return follows the
        // entries and the protocol refuse return follows it, so its index
        // tells every refusal jump where to land.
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
            // socketpair() -> load arg0; anything else jumps past the whole
            // verdict tail to the default allow — one skip per verdict pair,
            // four for the netlink entry, plus the two refuse returns.
            jeq(
                socketpair_nr,
                0,
                u8::try_from(total - 3).expect("seccomp jump offset fits u8"),
            ),
            // Load arg0 (the address family).
            load(OFFSET_ARG0),
        ];
        // The verdict tail: both seals are allowlists, so each admitted family
        // gets an allow return and whatever is left over is refused.
        for family in admitted {
            if *family == libc::AF_NETLINK as u32 {
                // Netlink is admitted for NETLINK_ROUTE only: the family
                // comparison admits the load of arg2 (the netlink protocol),
                // and only the route protocol reaches the allow return.
                let pos = tail.len();
                // No match -> skip the entry's remaining three instructions;
                // a one-instruction skip would compare the stale family
                // against the route protocol.
                tail.push(jeq(*family, 0, 3));
                // Load arg2 (the netlink protocol).
                tail.push(load(OFFSET_ARG2));
                // route -> the allow return; other protocols -> the protocol
                // refuse return, one past the family refuse return.
                let jf =
                    u8::try_from(refuse_index + 1 - pos - 3).expect("seccomp jump offset fits u8");
                tail.push(jeq(libc::NETLINK_ROUTE as u32, 0, jf));
            } else {
                // family matches -> the allow return; anything else falls
                // through to the next comparison, or to the refuse return.
                tail.push(jeq(*family, 0, 1));
            }
            tail.push(ret(allow_action));
        }
        // The seal's verdict for every family it does not admit, EAFNOSUPPORT.
        tail.push(ret(refuse_action));
        // The verdict for a netlink protocol other than the route protocol,
        // EPROTONOSUPPORT.
        tail.push(ret(proto_refuse_action));
        // The default allow for every syscall that creates no socket.
        tail.push(ret(allow_action));
        // The jump offsets above assume AF_NETLINK appears at most once in
        // `admitted` and is the only protocol-gated family; a miscounted tail
        // fails here instead of misjudging sockets at runtime.
        debug_assert_eq!(tail.len(), total, "seccomp verdict tail length");
        tail
    };

    // Classic BPF seccomp program.  `jt` and `jf` are the number of
    // instructions to skip after the current one (0 means "fall through to the
    // next instruction").
    //
    //   0: load arch
    //   1: native ABI -> native block
    //   2: compat ABI -> compat block
    //   3: kill (a truly foreign ABI: its numbers would mean other syscalls)
    //   native block: load nr, x32 guard (x86_64), io_uring_setup -> ENOSYS,
    //                 native socket verdict
    //   compat block: load nr, io_uring_setup -> ENOSYS,
    //                 socketcall(SOCKET|SOCKETPAIR) -> ENOSYS,
    //                 compat socket verdict
    //
    // Each ABI is judged against its own syscall table: the compat ABI's
    // numbers differ from the native ones, so one shared dispatch would let a
    // compat socket(AF_VSOCK) through as an unrelated native number.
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
        // socketcall(2) -> load its call number; else -> the compat socket
        // verdict past the sub-call dispatch.
        jeq(COMPAT_SYS_SOCKETCALL, 0, 5),
        // Load arg0 (the socketcall call number).
        load(OFFSET_ARG0),
        // SYS_SOCKET -> ENOSYS; else -> check SYS_SOCKETPAIR.
        jeq(SOCKETCALL_SOCKET, 1, 0),
        // SYS_SOCKETPAIR -> ENOSYS; any other sub-call -> allow.
        jeq(SOCKETCALL_SOCKETPAIR, 0, 1),
        ret(enosys_action),
        // Every other sub-call acts on an fd the seal already judged.
        ret(allow_action),
    ];
    compat.extend(socket_verdict(COMPAT_SYS_SOCKET, COMPAT_SYS_SOCKETPAIR));

    let mut filter: Vec<libc::sock_filter> = vec![
        // 0: load arch.
        load(OFFSET_ARCH),
        // 1: native ABI -> native block (skip 2); else -> 2.
        jeq(AUDIT_ARCH, 2, 0),
        // 2: compat ABI -> compat block (skip the kill and the native block).
        jeq(
            COMPAT_AUDIT_ARCH,
            u8::try_from(1 + native.len()).expect("seccomp jump offset fits u8"),
            0,
        ),
        // 3: kill: truly foreign ABI.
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

/// Install a seccomp-BPF filter in this process by enabling
/// `PR_SET_NO_NEW_PRIVS` and loading the filter with the kernel.  This must run
/// after the namespace/credential setup and before the supervised program
/// starts, and it must be async-signal-safe (it only calls `prctl(2)` and
/// `syscall(2)`).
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

/// Returns a pointer to the built-in socket-family filter for a seal — the
/// full `none` seal, or the confined-families seal every other box launches
/// under.  Used both when launching a box and when re-installing the same
/// filter during `nsenter` injection (the filter is inherited by children,
/// not by processes that join the namespaces later).
#[cfg(target_os = "linux")]
#[must_use]
pub fn socket_family_filter_for_none_box() -> &'static SocketFamilyFilter {
    static FILTER: std::sync::OnceLock<SocketFamilyFilter> = std::sync::OnceLock::new();
    FILTER.get_or_init(|| build_socket_family_filter(network::SocketSeal::Full))
}

/// Returns a pointer to the built-in confined-families socket-family filter:
/// it admits the families the box's own network namespace confines — unix,
/// inet, inet6, netlink (the `NETLINK_ROUTE` protocol only), packet — and
/// refuses the other netlink protocols with `EPROTONOSUPPORT` and every
/// other family with `EAFNOSUPPORT`, `AF_VSOCK` (the family that reaches the
/// host whatever network namespace the caller sits in) included, so an
/// own-address or host-address box keeps its inet sockets and cannot reach
/// past its namespace.
#[cfg(target_os = "linux")]
#[must_use]
pub fn socket_family_filter_for_confined_families() -> &'static SocketFamilyFilter {
    static FILTER: std::sync::OnceLock<SocketFamilyFilter> = std::sync::OnceLock::new();
    FILTER.get_or_init(|| build_socket_family_filter(network::SocketSeal::ConfinedFamilies))
}

/// Returns a pointer to the built-in unix-only socket-family filter: it
/// admits `AF_UNIX` alone and refuses everything else with `EAFNOSUPPORT`.
/// The fail-closed seal a `none` box runs under wherever it is not in a
/// fresh network namespace of its own (see [`SocketSeal::in_netns`]).
#[cfg(target_os = "linux")]
#[must_use]
pub fn socket_family_filter_for_unix_only() -> &'static SocketFamilyFilter {
    static FILTER: std::sync::OnceLock<SocketFamilyFilter> = std::sync::OnceLock::new();
    FILTER.get_or_init(|| build_socket_family_filter(network::SocketSeal::UnixOnly))
}

/// Returns a pointer to the built-in socket-family filter for `seal`.
#[cfg(target_os = "linux")]
#[must_use]
pub fn socket_family_filter_for_seal(seal: network::SocketSeal) -> &'static SocketFamilyFilter {
    match seal {
        network::SocketSeal::Full => socket_family_filter_for_none_box(),
        network::SocketSeal::UnixOnly => socket_family_filter_for_unix_only(),
        network::SocketSeal::ConfinedFamilies => socket_family_filter_for_confined_families(),
    }
}

/// The socket-family filter a box runs under, decided by its plan and by
/// whether the launch unshares a fresh network namespace for it: the full
/// `none` seal for [`NetPlan::none`] in that namespace, the unix-only seal
/// for a `none` plan without one (fail closed, [`SocketSeal::in_netns`]),
/// and the confined-families seal for every other plan.
#[cfg(target_os = "linux")]
fn socket_family_filter_for_plan(
    plan: &network::NetPlan,
    fresh_netns: bool,
) -> &'static SocketFamilyFilter {
    socket_family_filter_for_seal(plan.seal().in_netns(fresh_netns))
}

/// Puts the plan's resolver into `<rootfs>/etc/resolv.conf`. The host's is
/// synthesized only if the rootfs has none; named servers replace whatever is
/// there, unlinking first because the rootfs is a hardlink farm over the
/// package cache.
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

/// Appends the plan's static entries to `<rootfs>/etc/hosts`, preserving
/// whatever the rootfs ships. The file is replaced rather than appended in
/// place, unlinking first for the same reason [`write_resolv_conf`] does: the
/// rootfs is a hardlink farm over the package cache, and an in-place append
/// would write through the link into the cached package.
///
/// With `strip_ipv6` set (no IPv6 address in the daemon's namespace, see
/// [`ipv6_disabled`]), the shipped IPv6 entries are dropped first, even when
/// the plan carries no entries of its own: a VM guest boots with
/// `ipv6.disable=1`, but its base image's `/etc/hosts` still maps `localhost`
/// to `::1`, and a program that binds what the resolver hands back then fails
/// with `EAFNOSUPPORT`.
///
/// Idempotent: `new_container` runs once per task invocation over the same
/// rootfs, so an entry a previous invocation already wrote is skipped instead
/// of growing the file a line per exec, and a file that needs no change is
/// left alone.
///
/// The rewrite is atomic: the body is written to a temp file in the same
/// directory and renamed over the target, so a concurrent writer or reader
/// never sees a truncated or missing file. Writers within this process are
/// serialized across the whole read-merge-rename, and each call stages under
/// its own temp name, so concurrent calls neither collide on the temp nor
/// drop an entry another call merged in.
#[cfg(target_os = "linux")]
fn write_hosts(rootfs: &Path, hosts: &[network::HostEntry], strip_ipv6: bool) -> Result<(), Error> {
    static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    if hosts.is_empty() && !strip_ipv6 {
        return Ok(());
    }
    // A poisoned lock only means another writer panicked mid-call; the file
    // on disk is still whole (the rename is atomic), so carry on.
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
    let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = etc_hosts.with_file_name(format!("hosts.tmp{}.{seq}", std::process::id()));
    let written = fs::write(&temp, &body)
        .map_err(|e| Error::IO("writing /etc/hosts temp", temp.clone(), e))
        .and_then(|()| {
            fs::rename(&temp, &etc_hosts)
                .map_err(|e| Error::IO("renaming /etc/hosts into place", etc_hosts, e))
        });
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

/// Whether the daemon's own network namespace has no IPv6 address configured.
/// On Linux this is read from `/proc/net/if_inet6`: the file is absent when the
/// kernel booted with `ipv6.disable=1`, and empty when IPv6 is compiled in but
/// turned off by sysctl (`net.ipv6.conf.all.disable_ipv6=1`). An unreadable
/// `/proc` also counts as disabled on purpose, since stripping only drops the
/// `::1` lines and keeps the IPv4 `localhost` mapping. On other platforms IPv6
/// is always assumed available (the caller is Linux-only in practice).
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

/// Strips the IPv6 entries from a hosts file `body`: a line whose address
/// parses as IPv6 (`::1`, `ff02::1`, a zoned `fe80::1%eth0`) is dropped, and
/// an `ip6-*` alias on an IPv4 line is removed while the line's other names
/// are kept. Comments, blank lines, and every other IPv4 entry survive.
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

/// Whether `body` already answers `entry` — a line whose whitespace-separated
/// fields carry both the address and the name, in tab- or space-separated
/// form, and whether it was written by this function or shipped by the rootfs.
#[cfg(target_os = "linux")]
fn hosts_entry_present(body: &str, entry: &network::HostEntry) -> bool {
    let address = entry.address.to_string();
    body.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.contains(&address.as_str()) && fields.contains(&entry.name.as_str())
    })
}

/// Test-only: true, with the reason printed, when the test suite runs inside a
/// minimal box (the daemon seeds `MINIMAL_SESSION_NAME` in every box). A box is
/// already a sandbox: it has no IPv6 and its seccomp filter and `NoNewPrivs`
/// refuse the bind remounts, so tests that assert those host capabilities skip
/// there rather than fail on a setup the box cannot give.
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
    /// Two layers ship one path with different bytes: the record names the
    /// loser, and the winner is the layer whose inode the assembled path
    /// carries, found in link order (gominimal/inbox#1226).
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

    /// With the cache and the rootfs on different filesystems the link pass
    /// copies, and a copy has an inode of its own: the winner is then the
    /// first layer, in link order, that ships the path, named when its file
    /// is the placed one's bytes. A placed file that is not that layer's has
    /// no winner among the layers.
    #[test]
    fn collision_winner_of_a_copied_file_is_the_first_layer_that_ships_it() {
        let tmp = tempfile::tempdir().unwrap();
        let rel = std::path::Path::new("usr/share/man/man1/node.1");
        let [a, b, c] = ["a", "b", "c"].map(|name| tmp.path().join(name));
        let rootfs = tmp.path().join("rootfs");
        for dir in [&b, &c, &rootfs] {
            std::fs::create_dir_all(dir.join(rel.parent().unwrap())).unwrap();
        }
        // `a` does not ship the path; `b` ships it first, `c` after it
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

        // the same bytes in a later layer do not make it the winner
        std::fs::write(c.join(rel), b".TH NODE 1 22").unwrap();
        assert_eq!(
            super::collision_winner(&rootfs, &layers, rel),
            Some(b.as_path())
        );

        // what stands in the rootfs is not the first shipper's file
        std::fs::write(rootfs.join(rel), b"placed by something else").unwrap();
        assert_eq!(super::collision_winner(&rootfs, &layers, rel), None);
    }

    /// A copied file above the compare limit, of the same size as the first
    /// shipper's, is only `Unchecked` by the link pass's comparison: equal
    /// sizes prove nothing about who placed it, so no layer is named.
    #[test]
    fn collision_winner_of_an_unchecked_copy_names_no_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let rel = std::path::Path::new("usr/lib/libbig.so");
        let [a, b] = ["a", "b"].map(|name| tmp.path().join(name));
        let rootfs = tmp.path().join("rootfs");
        for dir in [&a, &b, &rootfs] {
            std::fs::create_dir_all(dir.join(rel.parent().unwrap())).unwrap();
        }
        // sparse files well above the compare limit, so the test writes no
        // more than a few bytes: `a` ships zeros, `b` ships the path too, and
        // the placed file is another source's, of equal size, other bytes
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

    /// Two layers ship one path as symlinks to different targets. The link
    /// pass makes the rootfs symlink anew rather than linking it, so no
    /// layer shares its inode: the winner is the layer whose link points
    /// where the placed one does, in link order.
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

    use super::*;

    /// gominimal/inbox#1219: a refused join of a box's leaf says why on the
    /// line the launch fails with; any other failure keeps its plain line.
    #[test]
    fn a_refused_leaf_join_carries_a_hint_and_other_errors_do_not() {
        // EACCES and EPERM (13 and 1, on Linux and macOS alike), as the
        // join's write returns them.
        for errno in [13, 1] {
            let hint = classifier::join_refusal_hint(&std::io::Error::from_raw_os_error(errno))
                .expect("a refusal is explained");
            assert!(
                hint.contains("closest cgroup the two share"),
                "the hint names the rule the kernel applied: {hint}"
            );
        }
        // ENOENT, EBUSY, EINVAL.
        for errno in [2, 16, 22] {
            assert_eq!(
                classifier::join_refusal_hint(&std::io::Error::from_raw_os_error(errno)),
                None,
                "errno {errno} is not a refusal"
            );
        }
    }

    /// A copied input is staged under the name it is given, not under the name
    /// of the file its bytes come from. Without that, a package file declared
    /// as `link.patch` and read from `files/a.patch` would be staged as
    /// `a.patch`, and the build that names `link.patch` would not find it.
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
        // The control: a copy given the source's own name is staged under it.
        stage_file_copy(&build, &src, std::ffi::OsStr::new("a.patch")).unwrap();
        assert_eq!(fs::read(build.join("a.patch")).unwrap(), b"payload");
    }

    /// A name that is not one file name is refused, and nothing is written: a
    /// copy cannot be put outside the working directory.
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

    /// A copied input is a new file with the source's bytes and mode.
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

    /// An existing destination is left alone, even one that is a hardlink to
    /// another file: `fs::copy` would truncate it and so rewrite that file.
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

    /// The daemon's AppArmor remedy names the install step for the
    /// installed daemon and, on its own line, the loader with `--path` for
    /// this daemon's own path, so a source-built daemon is covered too
    /// (NET-143).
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

    /// The mip AppArmor remedy is a command the operator pastes, so a data
    /// dir or binary path with a space stays one shell word, while a plain
    /// path is shown bare (NET-143).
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

        // The loader's path is built from the data dir, so a space there
        // (a custom XDG_DATA_HOME) is quoted the same way.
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

    // /proc is mounted with nosuid,nodev on essentially every Linux distro;
    // if either stops showing up we've broken the FsFlags → MountOptions
    // mapping and a nested sandbox would silently lose those locked flags
    // again. NOEXEC is also common but skipped here since it's not
    // universal.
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

    /// The owner of the file open on `fd`, as `fstat` reports it.
    #[cfg(target_os = "linux")]
    fn fd_owner(fd: std::os::fd::RawFd) -> libc::uid_t {
        // SAFETY: an all-zero `stat` is a valid value; `fstat` overwrites it.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat with a live out-pointer.
        let rc = unsafe { libc::fstat(fd, &mut st) };
        assert_eq!(rc, 0, "fstat {fd}: {}", std::io::Error::last_os_error());
        st.st_uid
    }

    /// A box's stdio handover leaves `/dev/null` alone, whoever asks, and
    /// passes over a descriptor that is not open: neither is a stream the box
    /// owns, and neither may fail a launch.
    #[cfg(target_os = "linux")]
    #[test]
    fn stdio_handover_leaves_dev_null_and_a_closed_descriptor() {
        use std::os::fd::AsRawFd as _;

        let null = std::fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .expect("opening /dev/null");
        let owner = fd_owner(null.as_raw_fd());
        assert_eq!(
            give_stream_to_box_user(null.as_raw_fd(), config::BOX_KERNEL_UID)
                .expect("the handover of /dev/null"),
            StreamHandover::LeftAlone,
            "/dev/null is the machine's one null device, never the box's"
        );
        assert_eq!(
            fd_owner(null.as_raw_fd()),
            owner,
            "/dev/null kept its owner"
        );

        // No process holds this many descriptors, so it is never open; a
        // descriptor closed here could be reopened by another test's thread.
        assert_eq!(
            give_stream_to_box_user(libc::c_int::MAX, config::BOX_KERNEL_UID)
                .expect("the handover of a closed descriptor"),
            StreamHandover::Closed,
        );
    }

    /// The classifier gives a box only the stream kinds the daemon makes for
    /// one box: a pipe, a socket, a Unix 98 pty slave. A regular file is left
    /// alone, as are `/dev/null`, a console and a directory: changing their
    /// owner would outlast the box.
    #[cfg(target_os = "linux")]
    #[test]
    fn stdio_handover_classifier_gives_streams_and_leaves_regular_files() {
        let null = libc::makedev(1, 3);
        let pty_slave = libc::makedev(136, 4);
        let console = libc::makedev(5, 1);
        for (what, mode, rdev, expected) in [
            (
                "a regular file",
                libc::S_IFREG | 0o600,
                0,
                StreamHandover::LeftAlone,
            ),
            ("a fifo", libc::S_IFIFO | 0o600, 0, StreamHandover::Given),
            ("a socket", libc::S_IFSOCK | 0o777, 0, StreamHandover::Given),
            (
                "a pty slave",
                libc::S_IFCHR | 0o620,
                pty_slave,
                StreamHandover::Given,
            ),
            (
                "/dev/null",
                libc::S_IFCHR | 0o666,
                null,
                StreamHandover::LeftAlone,
            ),
            (
                "/dev/console",
                libc::S_IFCHR | 0o600,
                console,
                StreamHandover::LeftAlone,
            ),
            (
                "a directory",
                libc::S_IFDIR | 0o700,
                0,
                StreamHandover::LeftAlone,
            ),
            (
                "a block device",
                libc::S_IFBLK | 0o660,
                libc::makedev(8, 0),
                StreamHandover::LeftAlone,
            ),
        ] {
            assert_eq!(stream_handover_for(mode, rdev), expected, "{what}");
        }
    }

    /// A regular file passed as a box's stream keeps its owner whoever asks:
    /// it may be a file a caller redirected, and the change would outlast the
    /// box.
    #[cfg(target_os = "linux")]
    #[test]
    fn stdio_handover_leaves_a_regular_file_alone() {
        use std::os::fd::AsRawFd as _;

        let file = tempfile::tempfile().expect("making a temp file");
        let fd = file.as_raw_fd();
        let owner = fd_owner(fd);
        let other = config::BOX_KERNEL_UID;
        assert_ne!(owner, other, "the test needs a uid the file's owner is not");
        assert_eq!(
            give_stream_to_box_user(fd, other).expect("the handover of a regular file"),
            StreamHandover::LeftAlone,
        );
        assert_eq!(fd_owner(fd), owner, "the regular file kept its owner");
    }

    /// A pipe is a stream the box owns: one the uid owns already is left as it
    /// is, and one it does not is given to it, or, where this process may not
    /// give it away (an unprivileged test run, `EPERM`), left without failing.
    #[cfg(target_os = "linux")]
    #[test]
    fn stdio_handover_gives_a_pipe_or_tolerates_the_refusal() {
        use std::os::fd::AsRawFd as _;

        let (reader, _writer) = std::io::pipe().expect("making a pipe");
        let fd = reader.as_raw_fd();
        let me = nix::unistd::geteuid().as_raw();
        assert_eq!(
            give_stream_to_box_user(fd, me).expect("the handover to the pipe's owner"),
            StreamHandover::AlreadyOwned,
        );

        let other = config::BOX_KERNEL_UID;
        assert_ne!(me, other, "the test needs a uid the pipe's owner is not");
        let handover = give_stream_to_box_user(fd, other);
        // Root gives the pipe away only where the box kernel uid is mapped,
        // which is where its boxes run as the box kernel ids; root whose uid 0
        // is not the kernel's has it unmapped, and the kernel says EINVAL.
        if me == 0 && !matches!(box_ids(), Ok(BoxIds::Kernel)) {
            eprintln!(
                "skipping the handover to uid {other}: root here does not run its boxes as \
                 the box kernel ids, so that uid need not be mapped ({handover:?})"
            );
            return;
        }
        let handover = handover.expect("the handover of a pipe");
        if me == 0 {
            assert_eq!(handover, StreamHandover::Given);
            assert_eq!(fd_owner(fd), other, "the pipe is the other uid's now");
        } else {
            assert_eq!(
                handover,
                StreamHandover::Refused,
                "an unprivileged process may not give its pipe away (EPERM), and \
                 the handover must tolerate that rather than fail the launch"
            );
            assert_eq!(
                fd_owner(fd),
                me,
                "a refused handover leaves the pipe as it was"
            );
        }
    }

    /// A provider that records which operations ran, in order, so the sequence
    /// itself can be asserted rather than its effects.
    #[derive(Debug, Default)]
    struct Recorder {
        events: std::sync::Mutex<Vec<&'static str>>,
        /// When set, `attach` fails — the path that must still leave the plan's
        /// release owed.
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

    /// 017-001. A full launch records `plan` then `attach`, nothing between.
    /// The order is structural: `new_container` takes a `&NetPlan` and `attach`
    /// takes a [`network::Spawned`], which only a spawned process yields.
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

    /// 017-002. A launch that gives up between plan and attach releases the
    /// plan exactly once, and a failed attach still leaves the release owed.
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

    /// A process that ended while its namespace was being wired leaves its
    /// own exit status as the result, and the plan's release has run when the
    /// attach returns, so the next step's plan cannot overtake it. A failed
    /// attach of a process that still runs stays a failure.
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

    /// 017-002 sub-requirement: the launch future going away is the one exit a
    /// caller cannot handle, so the release rides on `Drop`.
    #[tokio::test]
    async fn cancelled_launch_releases_the_plan() {
        let rec = std::sync::Arc::new(Recorder::default());
        rec.push("plan");
        drop(planned_with(&rec));
        tokio::task::yield_now().await;
        assert_eq!(rec.events(), vec!["plan", "abandon"]);
    }

    /// 017-010. The descriptor reaches the provider once: a second take yields
    /// nothing rather than a second owner of the same fd.
    #[test]
    fn the_tap_descriptor_goes_to_the_provider_once() {
        use std::os::fd::AsRawFd as _;
        // A pipe end stands in for the tap; any real fd proves ownership moved.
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

    /// 017-004. Both ways a sandbox process starts — the invocation path
    /// ([`Sandbox::plan_launch`]) and the caller-spawn path `minimald` uses
    /// ([`PlannedLaunch::begin`]) — reach the same provider through one
    /// sequence; with no provider, both plan from the sandbox's own config.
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

    /// 017-007. A plan with tap parameters isolates, however it was built:
    /// `NetPlan` has no constructor that pairs a tap with a shared namespace.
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

    /// 017-006, for the plans the sandbox layer handles by itself: a shared
    /// namespace gets no tap and the host's resolver only when asked; an
    /// isolated one gets no tap and no resolver; a resolver the plan names is
    /// kept. The mode half is `minimald::net::provider`.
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

    /// The plan's resolver is what reaches `/etc/resolv.conf`.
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

    /// NET-003: a host-address box resolves `host.min.internal` through a
    /// static `/etc/hosts` entry — the plan carries it and the container build
    /// writes it, keeping whatever the rootfs ships and leaving the hardlinked
    /// package cache untouched.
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
        // The rootfs's hosts file is hardlinked from the package cache.
        let cache = tmp.path().join("package-etc-hosts");
        fs::write(&cache, "127.0.0.1\tlocalhost\n").unwrap();
        fs::hard_link(&cache, &etc_hosts).unwrap();

        write_hosts(rootfs, hosts, false).unwrap();
        assert_eq!(
            fs::read_to_string(&etc_hosts).unwrap(),
            "127.0.0.1\tlocalhost\n127.0.0.1\thost.min.internal\n",
            "shipped content kept, entry appended"
        );
        // `new_container` runs once per task invocation on the same rootfs, so
        // a second write over an already-present entry must not duplicate it.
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

    /// A VM guest boots with `ipv6.disable=1`, but its base image's
    /// `/etc/hosts` still ships IPv6 entries. Stripping them keeps resolvers
    /// from handing out `::1` for `localhost`, which makes programs fail with
    /// `EAFNOSUPPORT`. IPv4 entries, comments, and blank lines survive.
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

    /// A bare `::1 localhost` line carries no `ip6-*` alias, so only parsing
    /// the address as IPv6 catches it; zoned link-local addresses go too.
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

    /// An `ip6-*` alias on an IPv4 line goes, but the line's other names stay:
    /// dropping the whole line would lose the IPv4 `localhost` mapping.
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

    /// A plan with no entries of its own still has the shipped IPv6 entries
    /// stripped, and an unchanged file is not rewritten.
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

    /// Concurrent `write_hosts` calls over one rootfs keep the shipped lines
    /// and every call's entry, and none fails on a shared temp file.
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

    /// 017-011. A host that cannot make the namespace the plan needs fails the
    /// launch rather than handing back the host's network.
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

    /// The Ubuntu 24.04+ default: restriction sysctl on, daemon unconfined —
    /// the one case the AppArmor profile exists to fix.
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

    /// With the minimald profile attached the label is no longer bare
    /// `unconfined`, so the restriction does not bind — no warning.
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

    /// Root is exempt from the AppArmor restriction (the in-guest microVM
    /// daemon runs as root and must stay silent).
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

    /// Most distros: the restriction sysctl reads 0 (or does not exist on
    /// non-AppArmor kernels) — unconfined is fine.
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

    /// A zero or missing user-namespace quota means no sandbox can start at
    /// all, root or not, regardless of AppArmor.
    #[cfg(target_os = "linux")]
    #[test]
    fn userns_zero_or_missing_quota_is_disabled() {
        for quota in [Some("0\n".to_string()), None] {
            let got = userns_restriction_from(quota, Some("0\n".into()), true, None);
            assert_eq!(got, Some(UsernsRestriction::Disabled));
        }
    }

    /// An unreadable label on a kernel that enforces the restriction means no
    /// profile is attached: the kernel treats that as unconfined, so the probe
    /// must as well.
    #[cfg(target_os = "linux")]
    #[test]
    fn userns_restricted_with_unreadable_label_is_diagnosed() {
        let got = userns_restriction_from(Some("15000\n".into()), Some("1\n".into()), false, None);
        assert_eq!(got, Some(UsernsRestriction::ApparmorUnconfined));
    }

    /// A program that prints its working directory on one line, then copies
    /// its stdin to its stdout when its one argument is `stdin`.
    #[cfg(target_os = "linux")]
    const CWD_PROBE_C: &str = r#"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char dir[4096];
    if (!getcwd(dir, sizeof dir)) return 2;
    printf("cwd:%s\n", dir);
    fflush(stdout);
    if (argc > 1 && strcmp(argv[1], "fd0") == 0) {
        struct stat st;
        if (fstat(0, &st) != 0) printf("fd0:closed\n");
        else if (S_ISCHR(st.st_mode))
            printf("fd0:chr:%u:%u\n", major(st.st_rdev), minor(st.st_rdev));
        else if (S_ISFIFO(st.st_mode)) printf("fd0:fifo\n");
        else printf("fd0:other\n");
    }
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

    /// The options of `run_with_cancel` reach the command that each
    /// invocation builds. Every command starts in the run's working
    /// directory. Only the first command takes the stdin slot, and it is the
    /// slot the caller gave. This test builds commands and spawns nothing, so
    /// it needs no user namespace and runs on every Linux host.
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
        let first_slot = apply_run_options(&mut first, Some("/start/here"), &mut stdin)
            .expect("applying the first invocation's options");
        let mut second = container.command("/usr/bin/probe");
        let second_slot = apply_run_options(&mut second, Some("/start/here"), &mut stdin)
            .expect("applying the second invocation's options");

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
        assert!(
            apply_run_options(&mut plain, None, &mut none)
                .expect("applying no options")
                .is_none()
        );
        assert_eq!(
            plain.get_current_dir(),
            None,
            "no dir keeps the sandbox's own"
        );
    }

    /// `run_with_cancel` starts every invocation in the run's working
    /// directory, and gives the first one a stdin pipe through its slot. The
    /// later invocation reads no stdin. An inherit_cwd task and a task that
    /// forwards its stdin run through this one path.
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

        // Only a cancellation token: the sandbox's own working directory.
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

        // The spawn hook is told each invocation's container, and what it
        // returns is dropped once that invocation is done.
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u32, bool)>::new()));
        let (hook_seen, dropped) = (seen.clone(), std::sync::Arc::new(()));
        let held = dropped.clone();
        let options = RunOptions {
            on_spawn: Some(Box::new(move |pid| {
                // A second strong count while the previous one is held.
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

        // A hook that refuses ends the run: the refused container is killed
        // and no later invocation starts.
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

    /// Set for the child test that
    /// `a_run_without_a_slot_gives_its_first_invocation_dev_null` starts with a
    /// held pipe as its stdin.
    #[cfg(target_os = "linux")]
    const SLOTLESS_RUN_CHILD: &str = "SANDBOX_TEST_SLOTLESS_RUN_CHILD";

    /// A run whose caller gives no stdin slot gives its first invocation
    /// `/dev/null` as stdin, not the stdin of the process that runs the box.
    /// The run happens in a child test whose stdin is a pipe that this test
    /// holds open, so a box that inherited it would see a pipe: the check
    /// tells the two apart whatever this test's own stdin is.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_run_without_a_slot_gives_its_first_invocation_dev_null() {
        let exe = std::env::current_exe().expect("the test binary's path");
        let mut child = std::process::Command::new(exe)
            .args([
                "tests::slotless_run_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SLOTLESS_RUN_CHILD, "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("starting the child test");
        // Held open and never written until the child is done.
        let held = child.stdin.take();
        let out = child
            .wait_with_output()
            .expect("waiting for the child test");
        drop(held);
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "the child test failed: {said}");
        if said.contains("slotless-run-child: skipping") {
            eprintln!("skipping a_run_without_a_slot_gives_its_first_invocation_dev_null: {said}");
            return;
        }
        assert!(
            said.contains("slotless-run-child: checked"),
            "the child test ran no check: {said}"
        );
    }

    /// The run of `a_run_without_a_slot_gives_its_first_invocation_dev_null`:
    /// does nothing unless that test started it.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slotless_run_child() {
        use std::os::unix::fs::FileTypeExt;
        if std::env::var_os(SLOTLESS_RUN_CHILD).is_none() {
            return;
        }
        let own = fs::metadata("/proc/self/fd/0").expect("this process's stdin");
        assert!(
            own.file_type().is_fifo(),
            "the child test's stdin is the parent's pipe"
        );
        if let Some(reason) = user_namespaces_restriction() {
            println!("slotless-run-child: skipping: no user namespace: {reason}");
            return;
        }
        let Some(base_dir) = sandbox_base_dir() else {
            println!("slotless-run-child: skipping: no directory can hold a sandbox");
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
                println!("slotless-run-child: skipping: no gcc to build the probe with: {e}");
                return;
            }
        }

        let mut sandbox = Config::new("slotless-probe")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_plan(network::NetPlan::isolated())
            .build(base.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let invocation = || Invocation {
            executable: "/usr/bin/probe".to_string(),
            args: vec!["fd0".to_string()],
            envs: Default::default(),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        sandbox
            .run_with_cancel(
                vec![invocation(), invocation()],
                Some(&mut out),
                Some(&mut err),
                RunOptions::default(),
            )
            .await
            .expect("the run passes");
        let out = String::from_utf8_lossy(&out);
        let seen: Vec<&str> = out.lines().filter(|l| l.starts_with("fd0:")).collect();
        assert_eq!(
            seen,
            ["fd0:chr:1:3", "fd0:chr:1:3"],
            "both invocations, the first included, read /dev/null (char 1:3); stderr: {}",
            String::from_utf8_lossy(&err),
        );
        println!("slotless-run-child: checked");
    }

    /// A network whose teardown notes whether the spawn hook's value for that
    /// invocation was already dropped: `live` counts the values held.
    #[cfg(target_os = "linux")]
    #[derive(Debug)]
    struct TeardownProbe {
        live: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        seen: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
    }

    /// What the probe's spawn hook returns: counted in `live` while held.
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

    /// Once an invocation's container is reaped its pid is free for another
    /// process, so the run drops what the spawn hook returned before the
    /// network teardown awaits. A stop that reads the record then never
    /// signals a reaped pid.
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

    /// A program that writes one line, closes its stdout and stderr, and
    /// then waits for a release that never comes: only a signal ends it.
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

    /// A writer whose every write fails.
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

    /// What the spawn hook returns in the output-error test: when dropped,
    /// it notes whether the invocation's process still existed.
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

    /// A run whose output writer fails ends the invocation's process and
    /// reaps it before it drops what the spawn hook returned, then returns
    /// the writer's error. The hook's value is held while the process can be
    /// signalled, and a process that closed its output can still run.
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
        // The program never exits on its own, so the run returns only if its
        // cleanup ends it. The watchdog fails a stalled run instead of
        // hanging: the dropped run never reaped the program, so its pid is
        // still the program's, and the watchdog kills it.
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

    /// Creates a tempdir with the `synth/usr/` structure required by
    /// `Sandbox::new`. The `synth/` dir is hardlinked into the rootfs;
    /// `usr/` must be present so the subsequent `usr/lib64 → lib` symlink
    /// step can succeed.
    fn make_base_with_synth() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        fs::create_dir_all(base.join("synth").join("usr")).unwrap();
        (tmp, base)
    }

    /// NET-155: a sandbox with no rootfs of its own, as a build box's fetch
    /// process has, starts: it has no `usr/` to link inside.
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

    /// `Sandbox::new` must reject a `SandboxMapped::File` entry in `config.rootfs`
    /// with `Error::MappedFile`. Files cannot be hardlinked at the rootfs level —
    /// only directories are valid rootfs entries.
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

    /// A build that fails after its directory was created leaves nothing
    /// behind: `Sandbox::new` rejecting a file in the rootfs comes after
    /// `Config::build` made the directory and its synth config.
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

    /// When no explicit `state_dir` is configured, `Sandbox::new` derives it
    /// as `base_dir/state`. The caller relies on this to bind-mount `/state`
    /// into the container at the correct host path.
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

    /// When an explicit `state_dir` is supplied via `Config::with_state_dir`,
    /// `Sandbox::new` must store that path verbatim so the container bind-mounts
    /// the caller's chosen directory rather than an auto-generated one.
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

    /// Runs a classic BPF seccomp program over one synthetic `seccomp_data`
    /// and returns the action it terminates with.  Supports exactly the
    /// opcodes [`build_socket_family_filter`] emits: `LD|W|ABS`, `JMP|JEQ|K`,
    /// `JMP|JGE|K`, and `RET|K`.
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
                // Offsets into `struct seccomp_data`: nr, arch, and the low
                // words of args[0] and args[2].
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

    /// The sockets the filter's live-kernel behaviour is probed for, in the
    /// order the probe child reports them: one `socket()` per entry, with the
    /// family, type, and protocol the probe passes, and whether the seals
    /// under test admit it.  The netlink probes cover the seal's protocol
    /// split — `NETLINK_ROUTE` is admitted, the host-global audit, connector,
    /// and uevent protocols are not.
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

    /// Probes [`PROBED_SOCKETS`] in a forked child, installing the given
    /// production filter first when one is supplied, and returns one errno
    /// byte per probe: `0` when the child created that socket, the raw errno
    /// otherwise.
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

    /// Runs `probe` in a forked child, installing the given production
    /// filter first when one is supplied, and returns the report the child
    /// wrote back.
    ///
    /// The child runs only async-signal-safe calls between the fork and its
    /// `_exit` (`prctl`, the raw `seccomp` syscall, `socket`, `close`, `write`,
    /// `_exit`), matching the pre-exec environment the production filter is
    /// installed in; the parent owns every assertion, so a failure is reported
    /// with the test's own messages rather than a bare child exit code.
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
            // Child: the production filter, then the probe's report.
            // SAFETY: the descriptors are the pipe's own ends.
            unsafe { libc::close(fds[0]) };
            if let Some(filter) = filter {
                // SAFETY: the filter is the `&'static` the process-wide
                // OnceLock owns, valid and immutable for the child's lifetime.
                if unsafe { install_socket_family_filter(filter) }.is_err() {
                    // Distinguishable in the parent's failure message: no
                    // install, no probe. This host cannot install the seal.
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
        // Parent: drain the report, then reap the child.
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

    /// NET-038. The none-box filter refuses `AF_VSOCK` sockets (which bypass the
    /// network namespace) while still allowing the local `AF_UNIX` sockets the
    /// sandbox's own minenv socket depends on and the `AF_INET`/`AF_INET6`
    /// sockets the box's own loopback needs, leaves every other syscall alone,
    /// admits the 32-bit compat ABI under the same family rules as the native
    /// ABI, and kills a caller on a truly foreign ABI rather than letting it
    /// through.  The production runtime effect is proved by
    /// `network_none_blocks_all_outside_sockets` in the minimald root integration
    /// harness; this unit test evaluates the program
    /// [`build_socket_family_filter`] produces and installs the production
    /// filter against the live kernel this test runs on, so the shipped BPF is
    /// exercised by real `socket(2)` calls on every host that runs the suite,
    /// not only where the root harness can.
    /// Every plan carries a seal, and only the none plan's refuses the
    /// families it does not need: every other plan's box is sealed to the
    /// families its own namespace confines, so it keeps the inet sockets an
    /// own-address or host-address box exists to open (see
    /// `every_box_refuses_namespace_bypass_families`). An isolated
    /// plan without a tap is also what an own-address box starts from inside
    /// a microVM, where the daemon moves the tap in after spawn; giving it
    /// the none seal would refuse the `AF_INET` sockets that box needs.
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

    /// The fail-closed gate on the none seal: it admits inet and netlink only
    /// because the box's own fresh network namespace confines them, so
    /// wherever the box is not in one it falls back to `AF_UNIX` alone, and
    /// no other seal moves.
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

    /// The gate as the launch applies it: the filter a none plan gets with
    /// no fresh netns refuses inet, inet6 and netlink and admits unix alone;
    /// inside one, the relaxed none seal admits them.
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

    /// No seal admits `AF_VSOCK`: a box, in any network mode, cannot open
    /// a vsock socket, so the VM host's guest-to-host doors (the guest
    /// daemon's telemetry port, spec 25 TEL-034) hear from the guest daemon
    /// alone.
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

    /// The refusal itself, not only the family list: every seal's filter
    /// answers `socket(AF_VSOCK, ..)` with `EAFNOSUPPORT`, the
    /// `ConfinedFamilies` seal the isolated and host plans run under as well
    /// as the `none` plan's. The guest telemetry door in `minvmd` trusts a
    /// vsock connection as the guest daemon's on this (spec 25 TEL-034).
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

        // The provider is the consumer-facing surface: `network_for` maps every
        // no-net consumer — a `--network none` session's interactive box and a
        // no-net task's sandbox alike (`task_network` goes through the same
        // mapping) — to `NoNet`, so pinning that its plan seals is pinning the
        // task path, not just the session path.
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
        // The same program judged with the netlink protocol as arg2: the
        // socket(2) protocol argument the live kernel passes.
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
        // AUDIT_ARCH_S390: a truly foreign arch the filter must still kill.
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
        // Netlink is admitted for the route protocol alone; the host-global
        // audit, connector, and uevent protocols get the kernel's answer for
        // a protocol it does not provide, not the refused-family errno.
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
        // The compat ABI judges the netlink protocol under the same rule.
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
        // socketpair(2) carries its protocol in the same argument, so it is
        // judged by the same netlink rule as socket(2).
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
        // Only the netlink entry reads the protocol: an inet socket with an
        // explicit protocol stays allowed.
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
        // The compat ABI is admitted under the same family rules as native,
        // judged against its own syscall numbers.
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
        // A truly foreign arch is still killed.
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

        // The program above is what ships; these probes run the shipped
        // filter against the kernel this test executes on, exactly the way a
        // none-box child experiences it: install via `prctl` + `seccomp`,
        // then call `socket(2)` for real.  A control child runs unfiltered,
        // so a family the kernel itself cannot create (no AF_VSOCK driver,
        // say) is told apart from one the filter refused.
        //
        // Everything above runs the program in a simulator, so it runs in a
        // box too. Only the live probes skip there: the box has no IPv6.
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
        // Where the control child could create the socket at all, the filter
        // is what refused it; where the kernel never could, the refusal above
        // matches what the kernel already answers and says so, so a missing
        // driver on the host is never mistaken for the seal working.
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

    /// Every box refuses the socket families its network namespace does not
    /// confine, whatever its network mode.  The plan picks the seal — the
    /// full `none` seal for [`NetPlan::none`], the confined-families seal for
    /// every other plan — and the seal picks the filter.  Both are
    /// allowlists: the none seal admits the families its own network
    /// namespace confines (`AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK`
    /// with `NETLINK_ROUTE` only);
    /// the confined-families seal adds `AF_PACKET` (refused by the missing
    /// `CAP_NET_RAW` no box holds, per NET-083, not by this filter).  Both
    /// refuse `AF_VSOCK` — the family that reaches the host whatever
    /// namespace the caller sits in — along with every other family outside
    /// their lists, without needing any of them named: the simulated
    /// families below include `AF_BLUETOOTH` and `AF_ALG`, refused because
    /// the allowlist does not carry them.  The confined seal's program is
    /// what ships; these probes run the shipped filter against the kernel
    /// this test executes on, exactly the way a host-address or own-address
    /// box experiences it: install via `prctl` + `seccomp`, then call
    /// `socket(2)` for real.  A control child runs unfiltered, so a family
    /// the kernel itself cannot create (no AF_VSOCK driver, say) is told
    /// apart from one the filter refused.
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
            // The compat ABI runs under the same seal, judged against its
            // own syscall numbers.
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
            // The allowlist is what meets "every family the namespace does
            // not confine" without enumerating it: a family outside the
            // list is refused whatever it is, the bypass families the old
            // denylist named beside AF_VSOCK included.  The family numbers
            // are cast where they are known-positive constants, the same
            // shape the seal's admitted list uses.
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
            // The compat ABI judges the netlink protocol under the same rule.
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

        // The confined-families seal, against the live kernel: the shipped
        // filter is installed in a forked child and every probed family is
        // asked for for real, with the unfiltered control child from above as
        // the witness for what the kernel could do on its own.
        //
        // The per-plan loop above runs the programs in a simulator, so it
        // runs in a box too. Only the live probes skip there: the box has no
        // IPv6.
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

    /// NET-137's io_uring clause.  Since Linux 5.19 an `IORING_OP_SOCKET`
    /// creates a socket without passing through `socket(2)`, so the family
    /// rule above never sees it; every seal therefore refuses the ring
    /// itself — `io_uring_setup(2)` answers `ENOSYS`, as a kernel without
    /// io_uring would — on the native and the compat ABI alike, while the
    /// syscalls around it stay untouched.  The shipped filters are then
    /// installed against the live kernel, with an unfiltered control child
    /// as the witness for what the kernel answers on its own.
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

        // One io_uring_setup(2) per child, a single-entry ring with zeroed
        // parameters: `0` when the kernel built the ring, the errno
        // otherwise.  The parameter block is `struct io_uring_params`, 120
        // bytes, which the kernel reads and writes back.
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

    /// After a successful `Sandbox::new`, the minenv Unix socket must be connectable.
    /// This exercises the channel listener thread: if the thread failed to bind or
    /// is not running, the connect call would fail.
    #[test]
    fn sandbox_new_minenv_socket_is_connectable() {
        use std::os::unix::net::UnixStream;
        let (_tmp, base) = make_base_with_synth();
        let config = Config::new("test-socket");
        let sandbox = Sandbox::new(base, config, ()).unwrap();
        let sock = sandbox.base_dir.join("run").join("minenv_sock");
        UnixStream::connect(&sock).expect("minenv_sock should be connectable after Sandbox::new");
    }

    /// A `BoundDir` (task) sandbox configured with a nested working directory
    /// and a mix of file and directory mappings must construct successfully and
    /// come up fully operational. This drives the `WdSetup::BoundDir` arm of
    /// `Sandbox::new` — shadow-cwd creation and the fs-mapping target loop —
    /// which every other constructor test (all `Isolated`) leaves unexercised.
    /// The asserted contract mirrors the `Isolated` socket test: `new` returns
    /// `Ok` and the minenv socket is connectable, proving the constructor ran to
    /// completion for a bound-dir config rather than panicking or erroring in
    /// the bound-dir branch.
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

    /// inbox#1152's wiring: in a session layout, no mapping whose source or
    /// mount point is in the home or the workbench reaches hakoniwa's mount
    /// list by that path. The container carries them for the pre-exec
    /// closure instead, and hakoniwa binds the one from outside the trees
    /// only onto its stage.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_session_tree_patch_never_reaches_hakoniwas_mount_list() {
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

    /// inbox#1152, the daemon's side: a mapping it must create in the
    /// session's home is made beneath the home, so a dangling link there that
    /// leaves the home refuses the sandbox and makes nothing outside it. The
    /// create is `Config::build`'s, before `Sandbox::new`, so the build is
    /// what is refused here. A revert of that path to `fs::write` would
    /// follow the link out, and this is the test that fails then.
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

    /// Which ids a box runs under follows from what the daemon can do, not
    /// from its effective uid alone. A daemon that is not root, or is root
    /// only in a user namespace whose uid 0 is not the kernel's, maps the box
    /// onto its own uid. The kernel's root runs the box as the box kernel ids
    /// when it can, and is refused with what is missing when it cannot: the
    /// box kernel ids unmapped (a container's `0 0 65536`), no
    /// `CAP_SYS_ADMIN` (a container's default set), no `mount_setattr(2)`
    /// (a kernel before 5.12), or a map it cannot read. A root daemon nested
    /// in a rootless namespace can map 0 onto its parent's 0: a file the
    /// kernel's root owns that does not show as uid 0 there says it is not
    /// the kernel's root, and one that cannot be read keeps the refusal. A
    /// root process that runs boxes for its caller (`mip`) maps the box onto
    /// its own uid whatever it can do. The refusal names the program its
    /// caller named, and no program when none was named.
    #[cfg(target_os = "linux")]
    #[test]
    fn box_ids_follow_what_the_daemon_can_do() {
        const INIT: &str = "         0          0 4294967295\n";
        const ROOTLESS: &str = "         0     100000      65536\n";
        const SHORT: &str = "         0          0      65536\n";
        const NESTED: &str = "         0       1000          1\n";
        let root = DaemonPowers {
            root_box_ids: RootBoxIds::Kernel {
                program: Some("minimald"),
            },
            euid_root: true,
            uid_map: Some(INIT),
            gid_map: Some(INIT),
            cap_eff: Some(u64::MAX),
            mount_setattr: true,
            kernel_root_file_owner: Some(0),
        };
        assert_eq!(decide_box_ids(root), Ok(BoxIds::Kernel));
        assert_eq!(
            decide_box_ids(DaemonPowers {
                euid_root: false,
                ..root
            }),
            Ok(BoxIds::Daemon),
            "an unprivileged daemon maps the box onto its own uid"
        );
        for kernel_root_file_owner in [Some(65534), None] {
            assert_eq!(
                decide_box_ids(DaemonPowers {
                    uid_map: Some(ROOTLESS),
                    gid_map: Some(ROOTLESS),
                    cap_eff: Some(0),
                    mount_setattr: false,
                    kernel_root_file_owner,
                    ..root
                }),
                Ok(BoxIds::Daemon),
                "root whose uid 0 is not the kernel's maps the box onto its own uid \
                 (the kernel root's file read as {kernel_root_file_owner:?})"
            );
        }
        assert_eq!(
            decide_box_ids(DaemonPowers {
                uid_map: Some(SHORT),
                gid_map: Some(SHORT),
                cap_eff: Some(0),
                mount_setattr: false,
                kernel_root_file_owner: Some(65534),
                ..root
            }),
            Ok(BoxIds::Daemon),
            "root nested in a rootless namespace maps 0 onto its parent's 0, but the \
             kernel's root is not mapped there, so the box takes the daemon's own uid"
        );
        for powers in [
            root,
            DaemonPowers {
                uid_map: Some(SHORT),
                gid_map: Some(SHORT),
                cap_eff: Some(0),
                mount_setattr: false,
                ..root
            },
        ] {
            assert_eq!(
                decide_box_ids(DaemonPowers {
                    root_box_ids: RootBoxIds::Caller,
                    ..powers
                }),
                Ok(BoxIds::Daemon),
                "a root process that runs boxes for its caller maps the box onto its own \
                 uid, whether or not it could idmap"
            );
        }
        let kernel_uid = format!("uid {}", config::BOX_KERNEL_UID);
        let kernel_gid = format!("gid {}", config::BOX_KERNEL_GID);
        for (powers, names) in [
            (
                DaemonPowers {
                    uid_map: Some(SHORT),
                    gid_map: Some(SHORT),
                    ..root
                },
                vec![kernel_uid.as_str(), kernel_gid.as_str()],
            ),
            (
                DaemonPowers {
                    cap_eff: Some(!CAP_SYS_ADMIN_BIT),
                    ..root
                },
                vec!["CAP_SYS_ADMIN"],
            ),
            (
                DaemonPowers {
                    cap_eff: None,
                    ..root
                },
                vec!["CAP_SYS_ADMIN"],
            ),
            (
                DaemonPowers {
                    mount_setattr: false,
                    ..root
                },
                vec!["mount_setattr(2)"],
            ),
            (
                DaemonPowers {
                    uid_map: None,
                    ..root
                },
                vec![kernel_uid.as_str()],
            ),
            (
                DaemonPowers {
                    uid_map: Some(SHORT),
                    gid_map: Some(SHORT),
                    kernel_root_file_owner: None,
                    ..root
                },
                vec![kernel_uid.as_str(), kernel_gid.as_str()],
            ),
            // Nested in a namespace that maps its uid 1000 onto the kernel's
            // 0, with 0 mapped onto that 1000: the map points away from 0,
            // and the kernel root's file shows as 0, so this is the kernel's
            // root and is not let run a box as its own uid.
            (
                DaemonPowers {
                    uid_map: Some(NESTED),
                    gid_map: Some(NESTED),
                    cap_eff: Some(0),
                    ..root
                },
                vec![kernel_uid.as_str(), kernel_gid.as_str(), "CAP_SYS_ADMIN"],
            ),
        ] {
            let refusal = decide_box_ids(powers)
                .expect_err("the kernel's root that cannot idmap is refused, not run as uid 0");
            assert!(refusal.starts_with("minimald runs as root"), "{refusal}");
            for name in names {
                assert!(refusal.contains(name), "{name} missing from: {refusal}");
            }
        }
        // The whole text the caller passes up as the box-start error: the
        // refusal alone, with no I/O wording or path around it.
        let shown = |powers: DaemonPowers<'_>| {
            Error::BoxIdsRefused(decide_box_ids(powers).expect_err("refused")).to_string()
        };
        assert_eq!(
            shown(DaemonPowers {
                cap_eff: Some(!CAP_SYS_ADMIN_BIT),
                ..root
            }),
            "minimald runs as root, so a box runs as uid 66536, which needs: CAP_SYS_ADMIN in \
             minimald's effective capabilities. Start minimald as an unprivileged user, or give \
             it what is missing."
        );
        assert_eq!(
            shown(DaemonPowers {
                uid_map: Some(SHORT),
                gid_map: Some(SHORT),
                cap_eff: Some(0),
                mount_setattr: false,
                ..root
            }),
            "minimald runs as root, so a box runs as uid 66536, which needs: uid 66536 mapped in \
             minimald's user namespace; gid 66536 mapped in minimald's user namespace; \
             CAP_SYS_ADMIN in minimald's effective capabilities; mount_setattr(2) in the kernel, \
             which needs Linux 5.12. Start minimald as an unprivileged user, or give it what is \
             missing."
        );
        assert_eq!(
            shown(DaemonPowers {
                root_box_ids: RootBoxIds::Kernel { program: None },
                uid_map: Some(SHORT),
                gid_map: Some(SHORT),
                cap_eff: Some(0),
                mount_setattr: false,
                ..root
            }),
            "this process runs as root, so a box runs as uid 66536, which needs: uid 66536 \
             mapped in its user namespace; gid 66536 mapped in its user namespace; CAP_SYS_ADMIN \
             in its effective capabilities; mount_setattr(2) in the kernel, which needs Linux \
             5.12. Start this process as an unprivileged user, or give it what is missing."
        );
    }

    /// An id map's lines translate an id of this namespace into the parent's,
    /// and an id no line covers has no translation.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_id_map_translates_only_the_ids_it_covers() {
        let map = "         0       1000          1\n         1     100000      65536\n";
        assert_eq!(map_id_outward(map, 0), Some(1000));
        assert_eq!(map_id_outward(map, 5), Some(100_004));
        assert_eq!(map_id_outward(map, 65536), Some(165_535));
        assert_eq!(map_id_outward(map, 65537), None);
        assert_eq!(map_id_outward("", 0), None);
    }

    /// `Sandbox::new` gives `/run` and its socket entry to the box kernel ids
    /// as root, in a directory the box can write. A symlink the box left at
    /// the entry's name is changed itself: its target keeps its ctime, which
    /// any change of owner, even to the same owner, would move. A symlink at
    /// the directory's own name is refused by the open.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_run_dir_handover_follows_no_symlink() {
        use std::os::unix::fs::MetadataExt as _;
        let tmp = tempfile::tempdir().expect("a temp dir");
        let run = tmp.path().join("run");
        fs::create_dir(&run).expect("the run directory");
        let target = tmp.path().join("not-the-box's");
        fs::write(&target, b"x").expect("the link's target");
        std::os::unix::fs::symlink(&target, run.join("minenv_sock")).expect("the link");
        let ctime = |path: &Path| {
            let meta = fs::metadata(path).expect("the target's metadata");
            (meta.ctime(), meta.ctime_nsec())
        };
        let before = ctime(&target);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let (uid, gid) = (
            nix::unistd::getuid().as_raw(),
            nix::unistd::getgid().as_raw(),
        );
        give_run_dir_to(&run, c"minenv_sock", uid, gid).expect("the handover");
        assert_eq!(
            ctime(&target),
            before,
            "the link's target is untouched: the handover changed the link"
        );
        assert!(
            fs::symlink_metadata(run.join("minenv_sock"))
                .expect("the link")
                .file_type()
                .is_symlink()
        );
        let linked = tmp.path().join("run-link");
        std::os::unix::fs::symlink(&run, &linked).expect("a link to the directory");
        let refused = give_run_dir_to(&linked, c"minenv_sock", uid, gid)
            .expect_err("a link at the directory's name is refused");
        // `O_NOFOLLOW` alone refuses a link with `ELOOP`; with `O_DIRECTORY`
        // Linux answers `ENOTDIR`, since the link itself is not a directory.
        assert!(
            matches!(refused.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)),
            "{refused}"
        );
    }

    /// `Sandbox::new` reuses `/run/.minimal` only when it is a real directory
    /// the daemon owns. A symlink at the name and a regular file are refused,
    /// and the symlink's target keeps its mode, which the `0700` set on the
    /// directory would change through a followed link. Run as root, a
    /// directory another uid owns is refused too; an unprivileged run cannot
    /// give a directory away, so it says so and checks the rest.
    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_new_refuses_a_daemon_run_dir_it_does_not_own() {
        let refused = |base: &Path| match Sandbox::new(
            base.to_path_buf(),
            Config::new("test-daemon-run-dir"),
            (),
        ) {
            Ok(_) => panic!("{} was reused", daemon_run_dir(base).display()),
            Err(Error::IO(what, at, _)) => {
                assert_eq!(what, "reusing /run/.minimal");
                assert_eq!(at, daemon_run_dir(base));
            }
            Err(other) => panic!("refused for another reason: {other}"),
        };

        let (_link_tmp, base) = make_base_with_synth();
        fs::create_dir(base.join("run")).expect("the run directory");
        let elsewhere = base.join("elsewhere");
        fs::create_dir(&elsewhere).expect("the link's target");
        fs::set_permissions(&elsewhere, Permissions::from_mode(0o755)).expect("its mode");
        std::os::unix::fs::symlink(&elsewhere, daemon_run_dir(&base)).expect("the link");
        refused(&base);
        assert!(
            fs::symlink_metadata(daemon_run_dir(&base))
                .expect("the link")
                .file_type()
                .is_symlink(),
            "the link is left as it was"
        );
        assert_eq!(
            fs::metadata(&elsewhere)
                .expect("the target")
                .permissions()
                .mode()
                & 0o7777,
            0o755,
            "the link's target keeps its mode"
        );

        let (_file_tmp, base) = make_base_with_synth();
        fs::create_dir(base.join("run")).expect("the run directory");
        fs::write(daemon_run_dir(&base), b"").expect("a file at the name");
        refused(&base);

        if !nix::unistd::geteuid().is_root() {
            eprintln!(
                "sandbox_new_refuses_a_daemon_run_dir_it_does_not_own: not root, so the case \
                 of a directory another uid owns is not checked here"
            );
            return;
        }
        let (_theirs_tmp, base) = make_base_with_synth();
        fs::create_dir(base.join("run")).expect("the run directory");
        fs::create_dir(daemon_run_dir(&base)).expect("the directory");
        // Root in a user namespace that maps no other id (a rootless
        // container's) cannot give the directory away: the kernel says
        // EINVAL for an id it does not map.
        match nix::unistd::chown(
            &daemon_run_dir(&base),
            Some(nix::unistd::Uid::from_raw(65534)),
            Some(nix::unistd::Gid::from_raw(65534)),
        ) {
            Ok(()) => refused(&base),
            Err(nix::errno::Errno::EINVAL) => eprintln!(
                "sandbox_new_refuses_a_daemon_run_dir_it_does_not_own: uid 65534 is not \
                 mapped here, so the case of a directory another uid owns is not checked here"
            ),
            Err(e) => panic!("giving the directory to another uid: {e}"),
        }
    }

    /// A box idmap that cannot be made is shown as its own text: that the box
    /// cannot start, and the cause, with no I/O wording or path around it. The
    /// cause stays the error's source.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_box_idmap_is_shown_as_itself() {
        let cause = std::io::Error::from_raw_os_error(libc::EPERM);
        let shown = cause.to_string();
        let failed = Error::BoxIdmapFailed(Box::new(cause));
        assert_eq!(
            failed.to_string(),
            format!(
                "the box cannot start: the daemon could not set up the id mapping that lets a \
                 box use its own files: {shown}"
            )
        );
        let source = std::error::Error::source(&failed).expect("the cause, as the source");
        assert_eq!(source.to_string(), shown);
        assert_eq!(
            source
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(libc::EPERM),
            "the source is the cause itself, not its text"
        );
    }

    /// `precreate_mount_target` runs as root in directories a box writes, so
    /// its walk follows no symlink. A link at a parent of a target, in a bind
    /// or in the rootfs, and a dangling link at a file target's own name are
    /// each left alone: nothing is made behind them, and the call succeeds,
    /// leaving the target to the launch. The same targets with no link are
    /// made, so the walk did run.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mount_target_is_not_made_behind_a_symlink() {
        let (_tmp, base) = make_base_with_synth();
        let sandbox = Sandbox::new(base.clone(), Config::new("test-precreate-link"), ())
            .unwrap_or_else(|e| panic!("the sandbox: {e}"));
        let outside = base.join("outside");
        let home = base.join("home");
        for dir in [&outside, &home] {
            fs::create_dir(dir).expect("a directory");
        }
        std::os::unix::fs::symlink(&outside, home.join("link")).expect("a link in the bind");
        std::os::unix::fs::symlink(&outside, sandbox.rootfs().join("linked"))
            .expect("a link in the rootfs");
        std::os::unix::fs::symlink(outside.join("through-the-leaf"), home.join("leaf"))
            .expect("a dangling link at a file target");
        let owned = vec![("/home/box".to_string(), home.clone())];
        for (target, is_file) in [
            ("/home/box/link/made/here", false),
            ("/home/box/link/file", true),
            ("/linked/made/here", false),
            ("/linked/file", true),
            ("/home/box/leaf", true),
        ] {
            sandbox
                .precreate_mount_target(&owned, target, is_file)
                .unwrap_or_else(|e| panic!("{target}: a target behind a link is left alone: {e}"));
        }
        let made: Vec<_> = fs::read_dir(&outside)
            .expect("the link's target")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert!(made.is_empty(), "made behind a link: {made:?}");

        sandbox
            .precreate_mount_target(&owned, "/home/box/real/made/here", false)
            .unwrap_or_else(|e| panic!("a directory target: {e}"));
        sandbox
            .precreate_mount_target(&owned, "/home/box/real/file", true)
            .unwrap_or_else(|e| panic!("a file target: {e}"));
        assert!(home.join("real/made/here").is_dir());
        assert!(home.join("real/file").is_file());
    }

    /// A relative link that stays in its bind, or in the rootfs, is followed
    /// from where it is, as the launch's mount follows it: a missing target
    /// behind a `lib64 -> lib` alias is made where the alias leads. A
    /// relative link that climbs out of the bind is not followed, and nothing
    /// is made where it leads.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mount_target_is_made_through_a_link_that_stays_in_its_bind() {
        let (_tmp, base) = make_base_with_synth();
        let sandbox = Sandbox::new(base.clone(), Config::new("test-precreate-alias"), ())
            .unwrap_or_else(|e| panic!("the sandbox: {e}"));
        let outside = base.join("outside");
        let home = base.join("home");
        let opt = sandbox.rootfs().join("opt");
        for dir in [&outside, &home, &home.join("lib"), &opt, &opt.join("real")] {
            fs::create_dir_all(dir).expect("a directory");
        }
        std::os::unix::fs::symlink("lib", home.join("lib64")).expect("an alias in the bind");
        std::os::unix::fs::symlink("../outside", home.join("up")).expect("a link out of the bind");
        std::os::unix::fs::symlink("real", opt.join("alias")).expect("an alias in the rootfs");
        let owned = vec![("/home/box".to_string(), home.clone())];
        for (target, is_file) in [
            ("/home/box/lib64/settings.ini", true),
            ("/home/box/lib64/conf/made", false),
            ("/opt/alias/probe-file", true),
            ("/home/box/up/escaped", true),
        ] {
            sandbox
                .precreate_mount_target(&owned, target, is_file)
                .unwrap_or_else(|e| panic!("{target}: {e}"));
        }
        assert!(
            home.join("lib/settings.ini").is_file(),
            "a file target behind an alias in the bind is made where the alias leads"
        );
        assert!(
            home.join("lib/conf/made").is_dir(),
            "a directory target behind an alias in the bind is made where the alias leads"
        );
        assert!(
            opt.join("real/probe-file").is_file(),
            "a target behind an alias in the rootfs is made where the alias leads"
        );
        let made: Vec<_> = fs::read_dir(&outside)
            .expect("the outside directory")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert!(
            made.is_empty(),
            "made through a link out of the bind: {made:?}"
        );
    }

    /// A file target whose name is a link to a path ending in `/` is not
    /// made: the link names a directory, so a file there would only fail the
    /// mount and stay behind in the bind. The call succeeds and leaves the
    /// target to the launch, as for a link out of the bind.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_target_is_not_made_through_a_link_that_names_a_directory() {
        let (_tmp, base) = make_base_with_synth();
        let sandbox = Sandbox::new(base.clone(), Config::new("test-precreate-dir-link"), ())
            .unwrap_or_else(|e| panic!("the sandbox: {e}"));
        let home = base.join("home");
        fs::create_dir(&home).expect("the bind's source");
        std::os::unix::fs::symlink("missing/", home.join("settings.ini")).expect("the link");
        let owned = vec![("/home/box".to_string(), home.clone())];
        sandbox
            .precreate_mount_target(&owned, "/home/box/settings.ini", true)
            .unwrap_or_else(|e| panic!("a target through a directory link is left alone: {e}"));
        assert!(
            fs::symlink_metadata(home.join("missing")).is_err(),
            "nothing was made where the link leads"
        );
    }

    /// A failure past the credentials switch still reaches the closure
    /// report: the closure opens the report before the switch and appends the
    /// failure below its cover line, where the daemon reads the box's fate.
    /// Under a root daemon the switch closes the daemon run directory to the
    /// box uid, so a write by path there is refused; the held descriptor is
    /// the one path under either daemon, so this runs wherever a box can.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_exec_is_appended_to_the_closure_report() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping a_failed_exec_is_appended_to_the_closure_report: this \
                 host denies the unprivileged user namespace every sandbox \
                 starts by unsharing: {reason}"
            );
            return;
        }
        let name = "exec-fails";
        let box_tree = tempfile::tempdir().expect("a temp dir standing in for the box's tree");
        let boxes = box_tree.path().join(classifier::BOXES_DIR);
        for subtree in [config::DENY_DIR, config::ALLOW_DIR] {
            fs::create_dir_all(boxes.join(subtree)).expect("creating the cohort's subtrees");
        }
        let leaf = config::ClassifierLeaf::new(
            classifier::create_box_leaf(box_tree.path(), name, config::Verdict::Deny)
                .expect("creating the box's leaf"),
        );
        model_cgroup_files(leaf.dir());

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
            .with_classifier_leaf(leaf)
            .build(sandbox_home.path().join("sandbox"), ())
            .await
            .expect("building the box");
        let plan = sandbox.built_in_plan();
        let container = sandbox
            .new_container(&plan)
            .expect("building the box's container");
        let mut command = sandbox
            .command(
                &container,
                "/usr/bin/no-such-program",
                std::iter::empty::<String>(),
                std::iter::empty::<(&str, &str)>(),
            )
            .expect("building the command");
        command.stdout(hakoniwa::Stdio::MakePipe);
        command.stderr(hakoniwa::Stdio::MakePipe);
        let mut child = command.spawn().expect("spawning the box");
        // Polled, with the child kept here: a box that stalls is killed and
        // reaped before the test fails, so no blocking wait outlives it.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().expect("polling the box") {
                break status;
            }
            if tokio::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the box did not end in time");
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        assert!(
            !status.success(),
            "a missing program cannot run: {status:?}"
        );

        let report = fs::read_to_string(
            daemon_run_dir(&sandbox.base_dir).join(classifier::closure_report_name(name)),
        )
        .expect("the closure report");
        let lines: Vec<&str> = report.lines().collect();
        assert!(
            lines.first().is_some_and(|line| line.starts_with("cover ")),
            "the cover line stays first: {report:?}"
        );
        assert_eq!(
            lines.last().copied(),
            Some("failed exec /usr/bin/no-such-program errno 2"),
            "the exec's failure is appended, with its errno: {report:?}"
        );
    }

    // ---------------------------------------------------------------------
    // NET-079: each host-address box in its own classifier leaf, kept there.
    // ---------------------------------------------------------------------

    /// NET-122: the hint is the installed CLI's own verb, spelled whole —
    /// no placeholder a person cannot fill, and no fetch from the
    /// repository's `main`, which is not the release they installed.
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

    /// The mount-table half of the confinement: which cgroup2 mounts a host's
    /// `mountinfo` names, which one a classifier tree lives on, and whether
    /// it carries `nsdelegate` — the option that makes a cgroup namespace a
    /// delegation boundary, without which a guest's pid 1 refuses to place
    /// boxes at all (design §7.1). Pure over its input, so the reading a
    /// real host's mount table gives can be asserted against a mount table
    /// this test controls.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_mount_table_names_the_cgroup2_mounts_and_their_nsdelegate() {
        // A real mount table's shape, with the decoys: other filesystems,
        // another cgroup2 mounted elsewhere, and one mounted without
        // `nsdelegate` — the host a box's confinement silently rests on
        // nothing (D3) must be told apart from one mounted with it.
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

        // A tree on a cgroup2 without `nsdelegate`: natively still a tree —
        // the privileged step refuses to install one there, so whatever is
        // found under it is treated as one, the box's own read-only view
        // being the barrier in front of it either way — but for a guest,
        // whose own boot path is the only thing that could have mounted that
        // cgroup2, it is a broken image, and the guest refuses boxes rather
        // than run them unenforced (design §7.1).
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

        // A deeper cgroup2 mount the tree could sit under is the one that
        // decides — a nested mount changes where the tree's files live.
        let nested = concat!(
            "35 30 0:26 / /sys/fs/cgroup rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
            "37 35 0:26 /minimald.slice /sys/fs/cgroup/minimald.slice rw - cgroup2 cgroup2 rw\n",
        );
        assert_eq!(
            classifier::cgroup2_covering(tree, nested),
            Some((PathBuf::from("/sys/fs/cgroup/minimald.slice"), false)),
            "the deepest mount containing the tree wins over the shallower one"
        );

        // And the states that decide nothing at all: a directory tree under
        // no cgroup2 mount is plain directories — a box "placed" there would
        // run unenforced while looking placed — and a mount table that cannot
        // be read is a host nothing can be checked against.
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

    /// The files the kernel makes when a cgroup is created, modelled over a
    /// stand-in tree: `cgroup.procs` and `cgroup.threads` — the two migration
    /// files, empty because a fresh cgroup holds no process — and
    /// `cgroup.subtree_control`, which the kernel puts in every cgroup. A real
    /// tree is never asked to have these made for it: the kernel makes them
    /// at `mkdir` time, and their absence over a stand-in is the one gap in
    /// the model.
    #[cfg(target_os = "linux")]
    const CGROUP_KERNEL_FILES: [&str; 3] =
        ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"];

    /// Stands in for the kernel over a stand-in tree: writes
    /// [`CGROUP_KERNEL_FILES`] into `dir`, empty, as the kernel leaves them
    /// when it makes a cgroup.
    #[cfg(target_os = "linux")]
    fn model_cgroup_files(dir: &Path) {
        for name in CGROUP_KERNEL_FILES {
            std::fs::write(dir.join(name), "")
                .unwrap_or_else(|e| panic!("modeling {name} in {}: {e}", dir.display()));
        }
    }

    /// C source for the probe this proof runs inside a box. It reports its
    /// own pid (the one that wrote itself into its leaf), the box's own
    /// cgroup as the kernel names it, the cover its pre-exec closure took
    /// (`MINIMAL_CLASSIFIER_COVER`: the design's `cgroup2` view of its own
    /// namespace root, or the recorded `tmpfs-fallback`), and then whatever
    /// its argv asks of the mountpoint — what filesystem sits there, what
    /// the box can read there, which migration paths open for writing — and
    /// can hold the box in its leaf until a release file appears, so the
    /// test can read the host's side of the tree while the box is still in
    /// it. The IPC namespace proof runs it too: it reports the box's
    /// namespaces and creates or looks up System V and POSIX IPC objects.
    #[cfg(target_os = "linux")]
    const CGROUP_PROBE_C: &str = r#"
#define _GNU_SOURCE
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
                        before it have run. */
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

    /// `CGROUP2_SUPER_MAGIC` — what the tree bound for the join reports on a
    /// host with no classifier leaf: the box launched without a placement is
    /// launched exactly as before, and the mountpoint still names the tree
    /// the sandbox would have bound.
    ///
    /// `TMPFS_SUPER_MAGIC` — what the cover mounted over that bind reports
    /// once the join has run: the box is left no cgroup path to resolve at
    /// all, and the host's cgroup mount stays out of the box's mount
    /// namespace.
    #[cfg(target_os = "linux")]
    const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
    #[cfg(target_os = "linux")]
    const TMPFS_SUPER_MAGIC: u64 = 0x0102_1994;

    /// The longest path an `AF_UNIX` socket may take: `sockaddr_un::sun_path`
    /// holds 108 bytes including the terminating NUL.
    #[cfg(target_os = "linux")]
    const SUN_PATH_MAX: usize = 107;

    /// Whether a box can be built under `candidate`, for a box named `name`.
    ///
    /// The box's environment socket lives at
    /// `<candidate>/sandbox/<name>-<timestamp>-<attempt>-<pid>/run/minenv_sock`,
    /// and the bind is refused with `EINVAL` when that path does not fit the
    /// 108 bytes `sun_path` holds. Hakoniwa also re-issues its read-only bind
    /// flags with `MS_REMOUNT` inside the user namespace, which may not
    /// *clear* a flag the underlying mount holds — so a `nodev` tmpfs (an
    /// ordinary `/tmp`) refuses with `EPERM`, and a `noexec` filesystem could
    /// not run the probe either.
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
        // The real name shape: `<name>-<timestamp>-<attempt>-<pid>`, with the
        // timestamp and pid at the sizes they actually reach.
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

    /// The first directory on this host that can host a box: the host's tmp
    /// first, then the conventional scratch and runtime directories, then the
    /// cargo target directory's tmp. A host with nowhere is told what every
    /// candidate was refused for.
    #[cfg(target_os = "linux")]
    fn box_base_dir(name: &str) -> PathBuf {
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

    /// Compiles the cgroup probe statically, so it runs in the minimal rootfs
    /// this proof builds for the box. Panics when no C compiler is on `PATH`
    /// rather than skipping: the proof only reaches this on a host whose
    /// user-namespace gate passed, so a missing compiler is a host that
    /// promised to run it and cannot.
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

    /// A probe box this proof launched and is holding in its leaf: the
    /// report is not read yet — the probe's `HOLD:` argument keeps the box
    /// in its leaf until the release file appears — so the test can read the
    /// host's side of the tree while the box is still in it.
    ///
    /// The release handshake and the closure's report both run through the
    /// sandbox's `/run`: it is the one live directory the host and the box
    /// share — the bind is of the same directory, not a copy — where the
    /// rootfs is assembled by hardlink, so a file created in its source
    /// directory after the build never appears inside the box at all.
    #[cfg(target_os = "linux")]
    struct HeldProbe {
        /// The probe's `key: value` report, read to EOF in the background:
        /// the read finishes when the box exits, which the hold delays, and
        /// the probe's stdout is unbuffered, so every line it prints is
        /// already through the pipe while the box is held.
        report: tokio::task::JoinHandle<Result<std::collections::BTreeMap<String, String>, String>>,
        /// Creating this file releases the box's hold: the host-side twin of
        /// the `HOLD:/run/<name>` path the probe polls.
        release: PathBuf,
        /// The box's sandbox base directory, whose `run` is the box's `/run`
        /// — also where the pre-exec closure's cover report lands.
        base: PathBuf,
        /// Keeps the box's sandbox — and with it that base directory —
        /// alive: the sandbox's own `Drop` removes the directory, and a held
        /// probe reads the release and report files out of it. Dropped when
        /// the probe's report is read.
        keep_alive: Box<dyn Send>,
    }

    #[cfg(target_os = "linux")]
    impl HeldProbe {
        /// Ends the box's hold: creates the file the box is polling for.
        fn release_hold(&self) {
            std::fs::write(&self.release, b"released\n")
                .unwrap_or_else(|e| panic!("releasing the held box: {e}"));
        }

        /// The probe's report, once the box has run to its end.
        async fn report(self) -> std::collections::BTreeMap<String, String> {
            // The box's sandbox stays alive until the report is in: the
            // report is read from the child's stdout, and the tests read the
            // base directory's other files — the closure's report, the
            // hold's release — while the box is still held, which is this
            // value's whole purpose.
            let keep_alive = self.keep_alive;
            let report = self.report;
            let placed = report
                .await
                .expect("reading the held probe's report")
                .expect("the probe in the box reported");
            drop(keep_alive);
            placed
        }

        /// Releases the box and reads what it printed, in one step — for the
        /// boxes held only to keep their launch alive for the assertions.
        async fn release_and_report(self) -> std::collections::BTreeMap<String, String> {
            self.release_hold();
            self.report().await
        }
    }

    /// Launches a box — from the production launch path, the same
    /// `Sandbox::new_container` every session runs — named `name`, placed in
    /// `leaf` when there is one, running the probe with `probe_args` — and
    /// hands the box back *held*: the probe holds (`HOLD:/run/<name>` among
    /// its args) until [`HeldProbe::release_hold`] creates that file, and
    /// [`HeldProbe::report`] reads what the probe printed. With
    /// `force_cover_fallback` the box's cover is forced onto its tmpfs
    /// fallback — the branch a host whose kernel allows the design's
    /// cgroup2 mount would otherwise never take.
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

        // The box's own `/run`, host-side: the hold's release file lands
        // here, and so does the report the box's pre-exec closure wrote.
        let run = sandbox.base_dir.join("run");
        let release = probe_args
            .iter()
            .find_map(|arg| arg.strip_prefix("HOLD:/run/"))
            .map_or_else(|| run.join("probe-not-held"), |file| run.join(file));

        let stdout = child.stdout.take().expect("the probe's stdout pipe");
        // The reader runs in the background: its EOF is the box's exit, which
        // the hold delays — this is the handshake's point — and its deadline
        // counts from the spawn. The box's 10s hold is the shorter of the
        // two, so a lost release file is a box that leaves on its own, never
        // a report that times out.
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
            // The box's sandbox stays alive for as long as the probe holds
            // the box: its own `Drop` removes the base directory, and the
            // two files this harness reads out of it — the closure's report
            // and the hold's release — live in that directory's `/run`.
            keep_alive: Box::new((sandbox, sandbox_home)),
        }
    }

    /// Launches a box — from the production launch path, the same
    /// `Sandbox::new_container` every session runs — named `name`, placed in
    /// `leaf` when there is one, running the probe with `probe_args`, and
    /// returns its `key: value` report: released at once, for the probes
    /// that hold nothing.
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

    /// The start gate (#2118): a command whose container holds its start
    /// builds its box and then waits, before it execs its program, until the
    /// gate is released. While the gate is held the box's process is alive
    /// and the program has done nothing; released, the program runs to
    /// completion. Two gates on one sandbox are independent: releasing the
    /// second starts only its own box, and the first waits for its own.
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

        // Released in reverse: the second gate starts only the second box.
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

    /// inbox#1152, end to end through the production launch: a session box
    /// with a read-only patch in its home, one in its workbench, and one from
    /// outside both that lands under `/home` has each of them mounted
    /// read-only at its place by the pre-exec closure before the program
    /// runs, and the stage the outside one came through is gone.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_closure_binds_a_session_boxs_patches_at_their_place() {
        if let Some(reason) = user_namespaces_restriction() {
            eprintln!(
                "skipping the_closure_binds_a_session_boxs_patches_at_their_place: this host \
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
        let patches = ["/home/x", "/workbench/w", "/home/o"];
        let mut probe_args: Vec<String> = patches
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

        for patch in patches {
            let mount = report
                .get(&format!("mountinfo {patch}"))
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
                "{patch} is a read-only, nosuid mount of its own in the box: {mount:?}"
            );
            assert_eq!(
                report
                    .get(&format!("open {patch}/token"))
                    .map(String::as_str),
                Some("errno 30"),
                "{patch}/token cannot be opened for writing (EROFS): {report:?}"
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

    /// The devpts remount, in a real box launched from the production path:
    /// the box's `/dev/pts` carries the per-instance `max=` cap, keeps the
    /// `nosuid,noexec` it was mounted with, and keeps `ptmxmode=0666`, so the
    /// box's own unprivileged user can still open a PTY pair. A remount that
    /// restated only `max=` would reset `ptmxmode` to 0000 and break every
    /// PTY in every box; this is the test that catches it.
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

    /// Every box has its own IPC namespace, whatever its network plan: a
    /// `host_ip` box, which shares the network namespace, and a `none` box
    /// each sit in a namespace of their own, distinct from each other and
    /// from this process's. Box A creates a System V message queue,
    /// semaphore set and shared memory segment under one key, and a POSIX
    /// message queue under one name, and finds all four again from inside;
    /// box B, launched while A still holds them, finds none of them. Run in
    /// both directions, so neither plan can reach the other's objects.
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

    /// The daemon-side probe: a throwaway child of this process migrates
    /// into a throwaway leaf of the tree and back out, and the daemon's
    /// placement decision rests on what it reports — the same migration the
    /// box's own join makes, performed by a child that is gone before the
    /// box is spawned.
    ///
    /// Over a stand-in tree the probe can only be caught failing, and that
    /// failure is the one the design owes: nothing behind the stand-in makes
    /// the kernel's files when the probe makes its leaf, so the child
    /// reports the missing `cgroup.procs` rather than a placement — the probe
    /// never makes what it is looking for, which is what keeps it honest on
    /// a host whose tree is not a tree. The success half runs where the tree
    /// is real: it is the gate of `host_address_box_placed_in_leaf`.
    #[cfg(target_os = "linux")]
    #[test]
    fn probe_reports_a_leaf_it_cannot_place_a_child_in() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        std::fs::create_dir_all(tree.path().join(classifier::BOXES_DIR))
            .expect("creating the cohort directory");

        // The probe asks its question in the subtree the box it is about is
        // declared into: a deny-all box is probed in `deny`, so that is the
        // cohort the stand-in tree needs and the one the throwaway leaf
        // lands in.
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

        // The leaf the probe made is not left behind by the failure either:
        // the probe owes the throwaway its removal whatever the answer was.
        // The leaf is named by pid and a per-process counter, so the exact
        // name is not knowable here; what is knowable is that no
        // `placement-probe-` leaf survives the probe.
        let leftover = std::fs::read_dir(&deny)
            .expect("reading the deny subtree")
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .any(|name| name.starts_with("placement-probe-"));
        assert!(
            !leftover,
            "the throwaway leaf the probe made is gone, failure or not"
        );

        // A host with no cohort directory at all says the same thing one step
        // earlier: the probe never made its leaf.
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

    /// Concurrent placement probes each get their own throwaway leaf, so
    /// they never race on a shared name. N probes over a stand-in tree all
    /// report the same answer (the tree has no cgroup.procs, so every probe
    /// fails with `NotFound`), and no probe leaf is left behind.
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

        // Every probe reports the same answer: the stand-in tree has no
        // cgroup.procs, so every child's write fails with NotFound.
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

        // No probe leaf is left behind.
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

    /// NET-079. A box placed in its own classifier leaf can neither see nor
    /// join another box's leaf: the leaf is the root of its cgroup namespace.
    ///
    /// Three parts, each asserting the layer it owns:
    ///
    /// * **placement**, over a stand-in tree: the daemon's half is plain
    ///   filesystem work — the leaf created before the spawn, a process
    ///   moved by writing its pid to the leaf's `cgroup.procs`, the leaf
    ///   removed once the box is gone — asserted exactly, so the
    ///   daemon-side flow that mirrors it cannot drift from the primitive it
    ///   rests on.
    /// * **join order**, in a real box: the box's own first process joins
    ///   its leaf, through the tree the sandbox binds at the conventional
    ///   mountpoint, and *then* unshares its cgroup namespace onto it — so
    ///   the pid the box reports is the one in its leaf's `cgroup.procs`,
    ///   written by itself, and `/proc/self/cgroup` reads `0::/`: the box
    ///   stands at the root of its own cgroup namespace, which on a
    ///   tree-bearing host is its own leaf.
    /// * **visibility**, in the same box, asserted per branch: the box's
    ///   cover over the tree it joined through is the design's read-only
    ///   cgroup2 view of its own namespace root where the kernel allows
    ///   that mount, and the empty read-only tmpfs recorded as a fallback
    ///   where it refuses it — the branch the box reports it took, in its
    ///   environment and in the one-line report its pre-exec closure leaves
    ///   for the daemon in the sandbox's `/run`, is the one whose assertions
    ///   run. On the design's branch the host's cgroup mount stays out of
    ///   the box's mount namespace while the box's own hierarchy is there
    ///   to read, a sibling leaf's path does not resolve, and the root's
    ///   own `cgroup.procs` is readable but not writable (writing a pid
    ///   there is leaving the leaf, which is what confinement forbids); on
    ///   the fallback no cgroup file resolves at all, so no migration
    ///   write has a file to open. The fallback branch is also forced for
    ///   a second box, so it is exercised wherever the tests run rather
    ///   than only on a host the design's mount refuses.
    ///
    /// A box *without* a leaf is launched exactly as before: the placement is
    /// an opt-in per box, not a change to every sandbox (NET-079's exception).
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

        // --- placement: the daemon's half, over a stand-in tree -----------
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let boxes = tree.path().join(classifier::BOXES_DIR);
        std::fs::create_dir_all(&boxes).expect("creating the cohort directory");
        for subtree in [config::DENY_DIR, config::ALLOW_DIR] {
            std::fs::create_dir(boxes.join(subtree)).expect("creating the cohort's two subtrees");
        }

        // The box-id is derived from the session's name, which is user input.
        // A deny-all session names a leaf in the deny subtree — the one
        // subtree a session's declaration can land it in.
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

        // The kernel makes a cgroup's files when it makes the cgroup; over a
        // stand-in tree nothing does, so the model stands in for the kernel
        // before any placement writes into them.
        model_cgroup_files(&leaf);

        // A process is moved by writing its pid to the leaf's cgroup.procs —
        // the one migration primitive the whole placement rests on, the same
        // one the box's own first process and an injected process both use.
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

        // The leaf is removed once the box is gone, and removal is owed once
        // rather than exactly once. On a real tree the kernel holds the
        // membership itself, so nothing but the directory is ever left to
        // remove; over a stand-in tree the procs file the placements went
        // into stands in for them, so the model is dropped to represent
        // their departure.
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

        // A leaf that already exists is a collision, not a reuse: the leaf is
        // named by the session that holds it, so a fresh launch finding one
        // is told — and the sweep below has already taken what a daemon
        // death left behind. The colliding session here is declared into
        // the allow subtree, so the collision is pinned in the other half of
        // the cohort too.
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

        // The sweep at daemon start takes the empty leaves a daemon death
        // leaves behind — and only those: a leaf that still holds a session
        // is refused by its `rmdir`, over a real tree because the kernel
        // will not remove a cgroup holding a process, and over this stand-in
        // because the modelled procs file stands in for them. The held leaf
        // and the abandoned one are deliberately in different subtrees, so
        // the sweep is proved to walk both and to refuse the occupied one
        // wherever it sits.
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

        // A host without the tree says so in the error, not in a refusal: the
        // daemon reads this as "no per-box classifier on this host" and runs
        // the box unenforced (NET-079's exception) — or, in the guest, refuses
        // a host-address box rather than run it unenforced (design §7.1).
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

        // --- in a real box: the box's own half -----------------------------
        // A tree with two leaves in it, standing in for the one the
        // privileged step installs: the box's own, and a sibling's it must
        // not be able to reach. Every path the box resolves below goes
        // through the tree bound at the conventional mountpoint — the same
        // spelling on a real tree and on a stand-in (see
        // `ClassifierLeaf::relative_dir`).
        let box_tree = tempfile::tempdir().expect("a temp dir standing in for the box's tree");
        std::fs::create_dir_all(box_tree.path().join(classifier::BOXES_DIR))
            .expect("creating the cohort directory");
        for subtree in [config::DENY_DIR, config::ALLOW_DIR] {
            std::fs::create_dir(box_tree.path().join(classifier::BOXES_DIR).join(subtree))
                .expect("creating the cohort's two subtrees");
        }
        // The box is declared deny-all, so its leaf is in the deny subtree;
        // the sibling it must not reach sits in the allow subtree, the
        // farthest leaf from it the cohort offers.
        let leaf = config::ClassifierLeaf::new(
            classifier::create_box_leaf(box_tree.path(), "cg-probe", config::Verdict::Deny)
                .expect("creating the box's leaf before its first process exists"),
        );
        let _sibling =
            classifier::create_box_leaf(box_tree.path(), "the-other-box", config::Verdict::Allow)
                .expect("creating the sibling's leaf, for the box to fail to reach");
        // The kernel made both leaves' files when it made the leaves; over a
        // stand-in tree nothing did, and the box's own join — the write its
        // pre-exec closure makes through the tree the sandbox bound — is
        // into the modelled procs file.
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
        // The channel the daemon reads, proved end to end: the box's
        // pre-exec closure leaves its one-line report in the sandbox's
        // `/run/.minimal`, spelled there from the join path and here from the leaf
        // directory, so the daemon can say after the spawn which cover the
        // box took — or why it never reached its program. The closure has
        // written it before the probe it execs runs at all, so it is there
        // while the box is held.
        let report_path =
            daemon_run_dir(&held.base).join(classifier::closure_report_name("cg-probe"));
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

        // The join, in the order the confinement rests on: the pid the box
        // reports is the one pid in its leaf's `cgroup.procs`, written by
        // the box's own first process through the tree the sandbox bound —
        // the daemon no longer places the program, the box places itself,
        // and it does so *before* it unshares its cgroup namespace onto the
        // leaf. Nothing else writes the file: no daemon-side placement runs
        // for this box, and a supervisor that never exec'd never reaches the
        // closure that joins.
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

        // The box stands at the root of its own cgroup namespace — `0::/`.
        // Over this stand-in tree that reading is what any process reports
        // after `unshare(CLONE_NEWCGROUP)` and proves the namespace was
        // taken, not where it is rooted: the root is the test runner's own
        // cgroup here. The kernel-held half — the host-side leaf's
        // `cgroup.procs` naming the box while the box reads `0::/` — is what
        // `host_address_box_placed_in_leaf` asserts on a delegated tree, the
        // only place the namespace root is pinned to the leaf by the kernel
        // itself.
        assert_eq!(
            placed.get("self_cgroup").map(String::as_str),
            Some("0::/"),
            "the box reads the root of its own cgroup namespace; that this \
             stand-in tree is not the kernel's own is why the membership, not \
             the reading, is what `host_address_box_placed_in_leaf` proves"
        );

        // The cover over the tree the box just joined through, asserted per
        // branch: the branch the box reports it took — in its environment
        // and in the closure's report — is the one whose assertions run, so
        // neither branch is pinned by claims the other disproves.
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
                // The design's cover: the host's cgroup mount stays out of
                // the box's mount namespace — the design's own wording of
                // the obligation — while the box keeps the view a
                // cgroup-aware runtime expects of a box: its own hierarchy,
                // rooted at its own leaf, there to read.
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
                // And the barrier, on this branch asked of a kernel that
                // holds the memberships: the root's own cgroup.procs is
                // there to read but not to write — writing a pid there is
                // leaving the leaf — and which refusal answers depends on
                // who owns the file: the read-only mount answers `EROFS`
                // where the box's uid owns it (a systemd delegation chowns
                // its subtree to the daemon's account, which the box's uid
                // maps onto), and `EACCES` where it does not, the kernel
                // checking permission before the mount's flag. Either way
                // the migration is refused, not granted.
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
                // The recorded fallback: the box is left no cgroup hierarchy
                // to see at all, which is why the branch is recorded rather
                // than passed off as the design's cover.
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

        // The fallback branch is exercised deterministically wherever the
        // tests run, including on a host whose kernel allows the design's
        // mount: forced there for a second box, so the recorded branch is
        // never the one only a refusing host gets to see.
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

        // The placement is an opt-in per box: a box with no classifier leaf
        // is launched exactly as it always was — no tree bound, no cover
        // mounted, no join — so a host that cannot decide per box keeps
        // launching boxes (NET-079's exception).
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

    /// NET-079, the placement half of a run in a box's leaf, over a stand-in
    /// leaf: the supervisor is written into the leaf's `cgroup.procs` and
    /// read back from it. A leaf with no `cgroup.procs` is not a cgroup, and
    /// a leaf that does not list the pid after the write has not taken it:
    /// both are an `Err` that fails the run.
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

    /// NET-079 against the kernel's own bookkeeping: while a run in a box's
    /// leaf is alive, the leaf's `cgroup.procs` lists the run's supervisor —
    /// the child of this process that `spawn()` forked — beside the program.
    ///
    /// Gated, with the reason printed, as `host_address_box_placed_in_leaf`
    /// is: the tree installed, writable by this account, and a child of this
    /// process able to migrate into a leaf of it. No lane holds that, so the
    /// lane's measurement of this placement is the root proof
    /// `a_box_launch_in_a_real_leaf_places_its_supervisor_before_its_program_runs`
    /// in `crates/minimald/tests/classifier_root_integration.rs`, which
    /// installs a scratch tree of its own.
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

    /// NET-079 against the kernel's own bookkeeping: on a host whose
    /// classifier tree is real and delegated to this account, and where this
    /// process is inside it, the box's placement is a migration the kernel
    /// performed — the host-side `cgroup.procs` of the leaf names the box's
    /// process while the box reads `0::/` — which no stand-in tree can prove,
    /// because a stand-in has no kernel to hold the membership.
    ///
    /// The box is held in its leaf by a real release-file handshake through
    /// its own `/run` while the kernel's half is read, and the cover it took
    /// — the design's cgroup2 view of its own namespace root, or the recorded
    /// tmpfs where the kernel refuses that mount — is asserted per branch,
    /// against the branch the box itself reports: on the design's branch the
    /// sibling's path does not resolve while the box's own `memory.max` is
    /// readable, and on the fallback nothing cgroup-shaped is.
    ///
    /// Gated, with the reason printed, on the two halves the kernel needs:
    /// the tree installed and writable by this account, and a child of this
    /// process actually migrating into a leaf of it — the same probe the
    /// daemon's placement decision runs. Any host that never prepared the
    /// tree is told so, and a host that did not place its *daemon* in it is
    /// told that too, so the skip is the deployment's own state, not a
    /// silent pass.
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

        // Two leaves of the real cohort, this test's own: the box's, and a
        // sibling's the box must not reach. The box is declared deny-all, so
        // its leaf is in the deny subtree; the sibling sits in the allow
        // subtree, the farthest leaf from it the cohort offers.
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

        // The memory controller on the cohort and on both of its subtrees,
        // the same enabling a running daemon performs at its start
        // (`enter_daemon_leaf`): without it a leaf carries no `memory.max` at
        // all, and this proof reads the box's own limit under the design's
        // cover — the assertion that the box's verdict is where a runtime
        // looks. Best-effort and warned, as in the daemon; a host without the
        // controller is one the design's own diagnostics already tell.
        for dir in [&boxes, &deny, &allow] {
            if let Err(e) = std::fs::write(dir.join("cgroup.subtree_control"), "+memory\n")
                && e.kind() != std::io::ErrorKind::NotFound
                && e.kind() != std::io::ErrorKind::PermissionDenied
            {
                panic!("enabling the memory controller on the real cohort: {e}");
            }
        }

        // The probe holds the box in its leaf for a while — the kernel drops
        // the membership the moment the box's last process exits, so the
        // host's side of the tree has to be read while the box is still in
        // it, and the box's build takes its own time to get there. The hold
        // is a real handshake: the probe polls for a release file in its own
        // `/run` — the one live directory the box and the host share — and
        // ends on its own after 10s if no file appears, so a lost handshake
        // costs a slow run, not a hung one.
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

        // The kernel's own half of the placement: the leaf's `cgroup.procs`
        // on the host side, holding the box's own first process. The box
        // names its pid as it reads it — inside its own PID namespace, which
        // is not the pid the host side holds — so the member is not matched
        // against the report but asserted to be the leaf's one and only.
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

        // The closure's one-line report, read on the host side while the box
        // is still held: the channel the daemon reads after every launch, on
        // the real tree too — the cover the box took is not something the
        // daemon has to guess from the absence of a 127.
        let report_path = daemon_run_dir(&held.base).join(classifier::closure_report_name(&box_id));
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

        // The cover, per branch — the branch the box reports it took, in its
        // environment and in the closure's report, is the one asserted, so a
        // host whose kernel refuses the design's cgroup2 mount proves the
        // recorded fallback here rather than failing a claim it was never in
        // a position to make.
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

        // The box is out, so its leaf is empty and removable — and this test
        // owes the real tree both of the leaves it made in it.
        classifier::remove_box_leaf(&leaf).expect("removing the box's leaf");
        classifier::remove_box_leaf(&sibling).expect("removing the sibling's leaf");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod inherited_fd_tests {
    //! What a program started after [`mark_fds_cloexec_from`] holds: its
    //! standard streams, and none of the descriptors its parent held without
    //! close-on-exec (inbox#1341).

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

    /// A seccomp filter that refuses `close_range(2)` with `EPERM`, as an
    /// older container runtime's default profile does: the mark falls back to
    /// the walk, so the box still starts and still holds only its standard
    /// streams, even with its open-file limit lowered below a descriptor it
    /// holds.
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

    /// The walk's refusal reaches the person with what it means and what to
    /// do: the hard limit, the bound, how to stop the daemon that runs now,
    /// and how to lower the limit it starts with next. Any other failure of
    /// the mark keeps its plain line.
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
