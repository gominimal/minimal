use crate::network::{NetPlan, Network};
use crate::{Error, Sandbox};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::hash::Hash;
use std::path::{Path, PathBuf};

/// The uid every box execs as inside its user namespace.
///
/// `Sandbox::new_container` maps it onto the daemon's own uid. The process is not root there, so
/// the kernel clears its effective and permitted capabilities
/// at exec. `common::synth_user_group_config` writes the box's `/etc/passwd` entry for the same
/// uid. `common` cannot depend on this crate, so
/// `the_synth_passwd_entry_names_the_box_uid_and_gid` checks that the two agree.
pub const BOX_UID: u32 = 1000;

/// The gid every box execs as inside its user namespace, mapped like [`BOX_UID`].
pub const BOX_GID: u32 = 1000;

/// The most PTYs one box may hold at once.
///
/// A devpts instance mounted without `max=` draws from the kernel-wide pool
/// (`kernel.pty.max` minus `kernel.pty.reserve`), so one box could starve every other box. The
/// launch path remounts the box's `/dev/pts` with `max=<BOX_PTY_MAX>` (see `exec_box_program`).
/// Only the guest VM raises `kernel.pty.max`, so on a native Linux host a few boxes at this cap can
/// still exhaust the pool.
pub const BOX_PTY_MAX: u32 = 1024;

/// The data string the launch path remounts the box's `/dev/pts` with.
///
/// A devpts remount resets every option it is not given to the kernel default (`ptmxmode=0000`,
/// `mode=0600`), so the string restates the options hakoniwa mounted with and adds `max=`. Without
/// `ptmxmode=0666` the box's `/dev/ptmx` is unopenable for its unprivileged user.
pub const BOX_DEVPTS_REMOUNT_DATA: &std::ffi::CStr = c"ptmxmode=0666,mode=620,max=1024";

/// A capability no box may hold, by kernel number and name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForbiddenCapability {
    pub name: &'static str,
    pub number: u32,
}

/// The capabilities dropped from every box's bounding set, in the order the launch log names them.
///
/// The bounding set is the one capability set an exec does not clear, so a dropped capability
/// cannot come back through a file capability or a setuid bit. `CAP_NET_RAW` would let a box forge
/// its source address and `CAP_NET_ADMIN` would let it re-address its own interface.
pub const BOX_FORBIDDEN_CAPABILITIES: &[ForbiddenCapability] = &[
    ForbiddenCapability {
        name: "CAP_NET_RAW",
        number: 13,
    },
    ForbiddenCapability {
        name: "CAP_NET_ADMIN",
        number: 12,
    },
];

/// The forbidden capabilities as the launch log line names them, e.g. `CAP_NET_RAW, CAP_NET_ADMIN`.
#[must_use]
pub fn forbidden_capability_names() -> String {
    BOX_FORBIDDEN_CAPABILITIES
        .iter()
        .map(|cap| cap.name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Something in the FS that needs to be mapped into the sandbox.
#[derive(Debug)]
pub enum SandboxMapped {
    File(PathBuf),
    Dir(PathBuf),
    TempDir(tempfile::TempDir),
    /// Special case of [`SandboxMapped::File`] where the file is
    /// copied-in + permissions applied, rather than hardlinked.
    FileCopy {
        /// The file whose bytes and mode are copied. For a package file this is the resolved path,
        /// never a link.
        src: PathBuf,
        /// The file name the copy gets in the working directory. It differs from the name of `src`
        /// when the declared path is a link inside the package.
        name: OsString,
    },
}

impl SandboxMapped {
    /// A [`SandboxMapped::FileCopy`] of `src` under its own file name, or
    /// `None` if `src` has none (it ends in `..` or is a root).
    pub fn file_copy(src: PathBuf) -> Option<Self> {
        let name = src.file_name()?.to_os_string();
        Some(Self::FileCopy { src, name })
    }
}

impl PartialEq for SandboxMapped {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::File(f1), Self::File(f2)) => f1.eq(f2),
            (Self::Dir(d1), Self::Dir(d2)) => d1.eq(d2),
            (Self::TempDir(d1), Self::TempDir(d2)) => d1.path().eq(d2.path()),
            (Self::FileCopy { src: s1, name: n1 }, Self::FileCopy { src: s2, name: n2 }) => {
                s1.eq(s2) && n1.eq(n2)
            }
            _ => false,
        }
    }
}
impl Eq for SandboxMapped {}

// Ordered on (variant tag, path, copy name), like `PartialEq` and `Hash`. Rootfs assembly is
// first-writer-wins hardlinking, so the iteration order must be the same in every process.
impl PartialOrd for SandboxMapped {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for SandboxMapped {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        fn key(m: &SandboxMapped) -> (u8, &Path, &OsStr) {
            let none = OsStr::new("");
            match m {
                SandboxMapped::File(p) => (0, p, none),
                SandboxMapped::Dir(p) => (1, p, none),
                SandboxMapped::TempDir(t) => (2, t.path(), none),
                SandboxMapped::FileCopy { src, name } => (3, src, name),
            }
        }
        key(self).cmp(&key(other))
    }
}

impl Hash for SandboxMapped {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::File(p) => {
                "f".hash(state);
                p.hash(state);
            }
            Self::Dir(p) => {
                "d".hash(state);
                p.hash(state);
            }
            Self::TempDir(p) => {
                "t".hash(state);
                p.path().hash(state);
            }
            Self::FileCopy { src, name } => {
                "fc".hash(state);
                src.hash(state);
                name.hash(state);
            }
        }
    }
}

/// What a rootfs layer is, for link order: the package it comes from, the outputs of a subset of
/// that package (none for the whole package), and an id that tells apart two layers agreeing on
/// both, such as the layer's spec hash.
///
/// Layers are hardlinked into the rootfs first-writer-wins, so their order decides which file
/// stays at a path that two layers ship. Named layers link in ascending `LayerName` order:
/// package name, then outputs, then id. The order depends only on what the box declares, never on
/// where a layer sits on the host, so the same inputs give the same box whether a dependency was
/// cached, fetched or built in this run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LayerName {
    package: String,
    outputs: Vec<String>,
    id: String,
}

impl LayerName {
    /// The name of a layer of `package`, or of the subset of it made of `outputs` when there are
    /// any. The outputs are sorted, so their order in a declaration does not matter.
    pub fn new<O, S>(package: impl Into<String>, outputs: O, id: impl Into<String>) -> Self
    where
        O: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut outputs: Vec<String> = outputs.into_iter().map(Into::into).collect();
        outputs.sort();
        outputs.dedup();
        Self {
            package: package.into(),
            outputs,
            id: id.into(),
        }
    }

    /// The package the layer comes from.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    /// The outputs of the subset the layer is, sorted; empty for a whole package.
    #[must_use]
    pub fn outputs(&self) -> &[String] {
        &self.outputs
    }
}

impl std::fmt::Display for LayerName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.package)?;
        if !self.outputs.is_empty() {
            write!(f, "[{}]", self.outputs.join(","))?;
        }
        Ok(())
    }
}

/// A layer of the rootfs. A set of them iterates in link order: unnamed layers first, by host
/// path, then named layers by [`LayerName`].
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootfsLayer {
    /// What the layer is. `None` for a layer that only has a host path, such as a session's;
    /// such a layer is ordered by that path.
    pub name: Option<LayerName>,
    /// Where the layer's contents are on the host.
    pub mapped: SandboxMapped,
}

/// The different ways the working directory in the sandbox is to be setup.
#[derive(Debug)]
pub enum WdSetup {
    /// An empty directory `/build` is created, which is setup according to `working_inputs`.
    Isolated {
        /// The set of files that should be mapped into the working directory of the sandbox.
        working_inputs: Vec<SandboxMapped>,
    },
    /// The host filesystem up to the given path is recreated with empty directories, and
    /// the given path is bind-mounted into the sandbox.
    BoundDir {
        path: PathBuf,
        read_only: bool,
        fs_mappings: Vec<common::FsMapping>,
    },
    /// The layout used for a minimal session.
    ///
    /// The homedir is at /home, and the working directory is at /workbench (unless overridden).
    /// `fs_mappings` are bind-mounted on top of those two mounts, so a
    /// read-only mapping inside the home stays read-only.
    Session {
        home: PathBuf,
        working: PathBuf,
        working_name_override: Option<String>,
        fs_mappings: Vec<common::FsMapping>,
    },
}

impl WdSetup {
    pub(crate) fn fs_mappings(&self) -> &[common::FsMapping] {
        match self {
            Self::BoundDir { fs_mappings, .. } | Self::Session { fs_mappings, .. } => fs_mappings,
            Self::Isolated { .. } => &[],
        }
    }

    /// The path of the cwd within the sandbox, always relative.
    ///
    /// # Panics
    ///
    /// Panics if the variant is not `BoundDir`.
    pub(crate) fn bound_dir_sandbox_cwd(&self) -> &Path {
        let p = match self {
            Self::BoundDir { path, .. } => match std::env::var("MINIMAL_INTERNAL_ATTACHMENT_STRIP")
            {
                Err(_) => path,
                Ok(prefix) => match path.strip_prefix(&prefix) {
                    Err(_) => path,
                    Ok(stripped) => stripped,
                },
            },
            _ => panic!("sandbox_cwd called for non bound-dir variant {:?}", self),
        };
        if p.is_absolute() {
            return p.strip_prefix("/").unwrap();
        }
        p
    }
}

/// The cohort subtree of a box whose declaration admits no destination.
///
/// The packet-filter rule that refuses a deny-all box's connections matches this subtree, so a
/// leaf anywhere else is decided by a rule that does not name it.
pub const DENY_DIR: &str = "deny";

/// The cohort subtree of every other box, whose leaf is decided on the `allow` verdict.
pub const ALLOW_DIR: &str = "allow";

/// Which cohort subtree a box's leaf lives in: `deny` or `allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The box's declaration admits no destination. Its leaf is under [`DENY_DIR`].
    Deny,
    /// Every other box. Its leaf is under [`ALLOW_DIR`].
    Allow,
}

impl Verdict {
    /// The cohort subtree directory of this verdict: `<tree>/boxes/<dir_name>/<box-id>`.
    #[must_use]
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Deny => DENY_DIR,
            Self::Allow => ALLOW_DIR,
        }
    }
}

/// The cgroup leaf a box is placed in, which its egress verdict is decided on.
///
/// The path is resolved in the daemon's namespaces. The box's first process joins the leaf in its
/// pre-exec closure before it unshares the cgroup namespace, so the leaf becomes that namespace's
/// root. Inside the box the leaf is reached through the tree bound at the conventional cgroup
/// mountpoint, see [`Self::tree_root`] and [`Self::relative_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifierLeaf {
    /// The leaf's directory in the daemon's classifier tree, `<tree>/boxes/<deny|allow>/<box-id>`.
    /// A leaf directly under the cohort sits outside both subtrees, so the deny rule would miss it.
    dir: PathBuf,
}

impl ClassifierLeaf {
    /// A leaf at `dir`, e.g. `<tree>/boxes/<deny|allow>/<box-id>`.
    #[must_use]
    pub fn new<P: Into<PathBuf>>(dir: P) -> Self {
        Self { dir: dir.into() }
    }

    /// The leaf for `box_id` under `root`'s cohort, in the subtree `verdict` picks:
    /// `<root>/boxes/<deny|allow>/<sanitized box-id>`.
    #[must_use]
    pub fn under(root: &Path, box_id: &str, verdict: Verdict) -> Self {
        Self::new(crate::classifier::box_leaf(root, box_id, verdict))
    }

    /// The leaf's directory in the daemon's classifier tree.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The leaf's `cgroup.procs`: writing a pid here moves that process into the leaf.
    ///
    /// A box's first process writes its own before it unshares the cgroup namespace, and an
    /// injected process before it joins the box's namespaces, where the root's own `cgroup.procs`
    /// is no longer writable.
    #[must_use]
    pub fn procs(&self) -> PathBuf {
        self.dir.join("cgroup.procs")
    }

    /// The tree this leaf belongs to: `dir`'s parent's parent's parent, since every leaf is
    /// `<tree>/<BOXES_DIR>/<deny|allow>/<box-id>`. The sandbox binds it into the box at the
    /// conventional cgroup mountpoint for the join, and covers it once the join has run.
    #[must_use]
    pub fn tree_root(&self) -> PathBuf {
        self.dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map_or_else(|| self.dir.clone(), Path::to_path_buf)
    }

    /// The leaf's path under its [`tree_root`](Self::tree_root),
    /// `<BOXES_DIR>/<deny|allow>/<box-id>`, which is the spelling that resolves inside the box.
    #[must_use]
    pub fn relative_dir(&self) -> PathBuf {
        self.dir
            .strip_prefix(self.tree_root())
            .map(Path::to_path_buf)
            .unwrap_or_else(|_| self.dir.clone())
    }

    /// Whether this leaf sits in the [`DENY_DIR`] subtree, read back off the path the daemon placed
    /// it at ([`Verdict::dir_name`]).
    ///
    /// A path whose parent is neither subtree answers `false`.
    #[must_use]
    pub fn is_deny(&self) -> bool {
        self.dir
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == OsStr::new(DENY_DIR))
    }
}

/// The environment variable that picks the launcher.
pub const BOX_LAUNCHER_ENV: &str = "MINIMALD_BOX_LAUNCHER";

/// Which launcher runs a box's first process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BoxLauncherChoice {
    /// hakoniwa, as every box has launched until now.
    #[default]
    Hakoniwa,
    /// Our own launcher (`boxlaunch`), for the boxes it launches as hakoniwa
    /// does; any other is refused by name.
    Boxlaunch,
}

impl BoxLauncherChoice {
    /// The choice a value of [`BOX_LAUNCHER_ENV`] names.
    ///
    /// # Errors
    ///
    /// A value that names no launcher: a typo must not run every box
    /// through hakoniwa while the person believes otherwise.
    pub fn from_env_value(value: Option<&str>) -> Result<Self, String> {
        match value.map(str::trim) {
            None | Some("" | "hakoniwa") => Ok(Self::Hakoniwa),
            Some("boxlaunch") => Ok(Self::Boxlaunch),
            Some(other) => Err(format!(
                "{BOX_LAUNCHER_ENV}={other:?} names no box launcher: use \"boxlaunch\", or \
                 \"hakoniwa\" (the default)"
            )),
        }
    }

    /// The word for logs.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Hakoniwa => "hakoniwa",
            Self::Boxlaunch => "boxlaunch",
        }
    }
}

/// The process's choice, read once at its start.
static CHOSEN: std::sync::OnceLock<BoxLauncherChoice> = std::sync::OnceLock::new();

/// Reads [`BOX_LAUNCHER_ENV`] once, for the process's life, and returns the
/// choice. A later call returns the first choice.
///
/// # Errors
///
/// A value that names no launcher ([`BoxLauncherChoice::from_env_value`]).
pub fn init_box_launcher_from_env() -> Result<BoxLauncherChoice, String> {
    if let Some(chosen) = CHOSEN.get() {
        return Ok(*chosen);
    }
    let value = match std::env::var(BOX_LAUNCHER_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(value)) => {
            return Err(format!(
                "{BOX_LAUNCHER_ENV}={value:?} names no box launcher: use \"boxlaunch\", or \
                 \"hakoniwa\" (the default)"
            ));
        }
    };
    let choice = BoxLauncherChoice::from_env_value(value.as_deref())?;
    Ok(*CHOSEN.get_or_init(|| choice))
}

/// The process's choice, read from [`BOX_LAUNCHER_ENV`] at the first call
/// where [`init_box_launcher_from_env`] has not read it. Every [`Config`]
/// starts with it. A value that names no launcher reads as hakoniwa here,
/// and [`Config::build`] refuses to build a sandbox under it.
#[must_use]
pub fn chosen_box_launcher() -> BoxLauncherChoice {
    init_box_launcher_from_env().unwrap_or_default()
}

/// Describes the setup of a sandbox.
#[derive(Debug)]
pub struct Config {
    /// A human-readable name for this sandbox, such as the package being built.
    pub name: String,
    /// Whether to delete the sandbox files when dropped.
    pub keep_dirs: bool,

    /// The state directory, if any. An empty one will be created otherwise.
    pub state_dir: Option<PathBuf>,
    /// How the working directory is configured.
    ///
    /// The two main options are:
    ///  * Isolated: cwd is an empty `/build` directory.
    ///  * BoundDir: cwd is a path on the host system. Directories between `/` and the
    ///    given path are created but empty, and the given path is bind-mounted
    ///    into the sandbox.
    pub wd: WdSetup,
    /// The layers mapped into the root filesystem of the sandbox.
    ///
    /// Iteration order is link order: layers are hardlinked first-writer-wins, so the order
    /// decides which layer's file stays where two ship the same path. Named layers are ordered
    /// by [`LayerName`], not by host path (see [`RootfsLayer`]).
    pub rootfs: BTreeSet<RootfsLayer>,

    /// Synthesize the host's resolver into the sandbox, when no provider
    /// decides the network; a provider's plan names its own.
    pub setup_dns_config: bool,
    /// Host paths bound read-only at the same path.
    pub read_only_host_paths: Vec<PathBuf>,
    /// Host files bound read-only at the given sandbox path.
    pub read_only_files: Vec<(PathBuf, String)>,
    /// What this sandbox's network looks like when no provider decides it.
    ///
    /// Used only when [`network`](Self::network) is `None`.
    pub plan: NetPlan,
    /// A custom per-sandbox [`Network`], if injected via
    /// [`with_network`](Self::with_network). When set its plan overrides
    /// [`plan`](Self::plan), and it decides both netns isolation and any
    /// post-spawn wiring (e.g. an own-IP gvproxy switch attach).
    pub network: Option<std::sync::Arc<dyn Network>>,

    /// The hostname to set in the environment, if any.
    pub hostname: Option<String>,
    /// The username to set in the environment, if any. Defaults to `build`.
    pub username: Option<String>,
    /// The home directory to give the sandboxed process — both `$HOME` and
    /// the synthesized passwd entry — under the [`WdSetup::BoundDir`] layout.
    /// The other two layouts own their home outright (`/state/home` for
    /// `Isolated`, `/home` for `Session`) and ignore this.
    ///
    /// `None` falls back to the ambient `$HOME` of the process building the sandbox. That is wrong
    /// under `minimald`, where the daemon is pid 1 in the guest with `HOME=/`.
    pub home: Option<PathBuf>,

    /// Globally/initially-set environment variables.
    pub env_vars: HashMap<String, String>,

    /// CPU shares, for partitioning CPU when the system is contended. Maps roughly to
    /// cgroups v2 cpu.weights.
    pub cpu_weight: Option<u64>,

    /// Suffix marker to identify the process in the names of temp files/directories. Defaults
    /// to the PID when not set.
    pub daemon_id: Option<String>,

    /// The classifier leaf this box is placed in, set by the daemon. See [`ClassifierLeaf`].
    /// `None` on a host that cannot decide per box, where the box runs unenforced rather than being
    /// refused.
    pub classifier_leaf: Option<ClassifierLeaf>,

    /// Whether the box's classifier cover is forced onto its tmpfs fallback, which is otherwise
    /// taken only where the kernel refuses the read-only cgroup2 mount of the namespace root. A
    /// test knob ([`Self::with_forced_cover_fallback`]), never set in production.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) force_cover_fallback: bool,

    /// The daemon's slot for this box, for a box the box launcher gives a
    /// range of ids of its own ([`Self::with_id_slot`]): the range is the
    /// slot's (`boxplan::ids::range_of_slot`). Read only where the planner
    /// refuses to map the box onto the daemon's own ids.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) id_slot: Option<IdSlot>,

    /// Which launcher a run of this sandbox starts its boxes with
    /// ([`Sandbox::run_with_cancel`](crate::Sandbox::run_with_cancel)): the
    /// process's choice, unless [`Self::with_launcher`] set another.
    pub launcher: BoxLauncherChoice,
}

/// A daemon's slot for one box, and what keeps the slot that box's alone:
/// the sandbox holds it, and so does each launch made from it for as long
/// as the launch lives.
#[derive(Clone)]
pub struct IdSlot {
    number: u32,
    held: std::sync::Arc<dyn Send + Sync>,
    lock: Option<std::sync::Arc<fs::File>>,
}

impl IdSlot {
    /// The slot `number`, which is the box's until the last copy of `held`
    /// is dropped.
    #[must_use]
    pub fn new(number: u32, held: std::sync::Arc<dyn Send + Sync>) -> Self {
        Self {
            number,
            held,
            lock: None,
        }
    }

    /// The open of the slot's file whose lock keeps the slot from the
    /// host's other processes, where this process locked one
    /// ([`take_id_slot`]). A launch gives it to the box's supervisor, which
    /// keeps the slot locked for as long as the box can run.
    #[cfg(unix)]
    #[must_use]
    pub fn lock(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        use std::os::fd::AsFd as _;
        self.lock.as_deref().map(fs::File::as_fd)
    }

    /// The slot's number.
    #[must_use]
    pub fn number(&self) -> u32 {
        self.number
    }
}

impl std::fmt::Debug for IdSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let holders = std::sync::Arc::strong_count(&self.held);
        write!(f, "IdSlot({}, held by {holders})", self.number)
    }
}

/// The slots the process's live boxes hold.
#[cfg(target_os = "linux")]
static HELD_SLOTS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// Where the root processes of a host meet over the slots: a file for each
/// slot, locked for as long as the slot is held.
#[cfg(target_os = "linux")]
pub(crate) const SLOT_LOCKS: &str = "/run/minimal-id-slots";

/// A slot, held: dropping it frees the slot among this process's boxes. The
/// file whose lock keeps it from the host's other processes is the
/// [`IdSlot`]'s, and closes with its last copy.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct HeldSlot {
    number: u32,
    among: &'static std::sync::Mutex<Vec<u32>>,
}

#[cfg(target_os = "linux")]
impl Drop for HeldSlot {
    fn drop(&mut self) {
        self.among
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|number| *number != self.number);
    }
}

/// The lowest slot that no live box of this process holds and no other root
/// process of the host has locked, held for a new box
/// (`boxplan::ids::free_slot`). `None` when every slot is held, or when the
/// locks cannot be read, which leaves a box that needs one refused by its
/// plan. Only root gives a box a range, so a process that is not root locks
/// nothing.
#[cfg(target_os = "linux")]
#[must_use]
pub fn take_id_slot() -> Option<IdSlot> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    take_slot_among(&HELD_SLOTS, root.then(|| Path::new(SLOT_LOCKS)))
}

/// As [`take_id_slot`], among the slots `among` names, with the host's
/// locks in `locks`.
#[cfg(target_os = "linux")]
fn take_slot_among(
    among: &'static std::sync::Mutex<Vec<u32>>,
    locks: Option<&Path>,
) -> Option<IdSlot> {
    let mut held = among
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut taken = held.clone();
    loop {
        let number = boxplan::ids::free_slot(&taken)?;
        let lock = match locks.map(|dir| lock_slot(dir, number)) {
            None => None,
            Some(Ok(Some(lock))) => Some(lock),
            Some(Ok(None)) => {
                taken.push(number);
                continue;
            }
            Some(Err(e)) => {
                tracing::warn!(slot = number, error = %e, "locking an id slot failed");
                return None;
            }
        };
        held.push(number);
        return Some(IdSlot {
            number,
            held: std::sync::Arc::new(HeldSlot { number, among }),
            lock: lock.map(std::sync::Arc::new),
        });
    }
}

/// The lock of slot `number` in `dir`, or `None` where another open of the
/// slot's file holds it. The lock belongs to the open file: it is gone when
/// the file is closed, and so with the process that held it.
#[cfg(target_os = "linux")]
pub(crate) fn lock_slot(dir: &Path, number: u32) -> std::io::Result<Option<fs::File>> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(number.to_string()))?;
    // SAFETY: flock on a descriptor this function owns; it touches no memory.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(file));
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(None)
    } else {
        Err(e)
    }
}

/// A command to be run in the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// The program to exec.
    ///
    /// If executable is not an absolute path, it will be
    /// mutated to `/usr/bin/{executable}` if:
    ///  * `{executable}` is not a file in the cwd
    ///  * `/usr/bin/{executable}` exists
    pub executable: String,
    /// Argv given to the invoked program.
    pub args: Vec<String>,
    /// Environment variables set on this invocation only. This
    /// takes precedence over any env vars set on [Config].
    pub envs: HashMap<String, String>,
}

impl Config {
    /// The session tree, home or workbench, that the host path `host` is in,
    /// with the tree's host path, `host` relative to it, and how the box
    /// shows the tree (`~`, `/workbench`) with its name, for a refusal;
    /// `None` outside a session layout or outside both trees.
    #[cfg(target_os = "linux")]
    fn session_tree_of(&self, host: &Path) -> Option<(PathBuf, PathBuf, String, &'static str)> {
        let WdSetup::Session {
            home,
            working,
            working_name_override,
            ..
        } = &self.wd
        else {
            return None;
        };
        // Same trees, lookup and view as the closure's binds (`session_bind`), so create and bind
        // pick the same tree for a host path.
        let wd = working_name_override
            .as_deref()
            .unwrap_or(crate::SESSION_DEFAULT_WD);
        let trees = crate::session_bind::Tree::session(home, working, wd);
        let (tree, rel) = crate::session_bind::in_tree(&trees, host)?;
        let view = crate::session_bind::TreeView::of(&tree.mount, tree.name);
        Some((tree.host.clone(), rel, view.shown.to_string(), tree.name))
    }

    /// The home directory a command in this sandbox sees, as an absolute path inside the sandbox.
    /// It is used for both `$HOME` and the synthesized passwd entry.
    ///
    /// `Isolated` and `Session` own their home. `BoundDir` mirrors host paths, so its home is
    /// [`Config::home`], else the ambient `$HOME`, else `/state/home`.
    #[must_use]
    pub fn sandbox_home(&self) -> String {
        match &self.wd {
            WdSetup::Isolated { .. } => "/state/home".to_string(),
            WdSetup::Session { .. } => format!("/{}", crate::SESSION_HOME),
            WdSetup::BoundDir { .. } => self
                .home
                .as_deref()
                .and_then(Path::to_str)
                .map(String::from)
                .or_else(|| std::env::var("HOME").ok())
                .unwrap_or_else(|| "/state/home".to_string()),
        }
    }

    /// The working directory a command in this sandbox starts in, as an
    /// absolute path inside the sandbox: `/workbench` for a session (unless the name is
    /// overridden), `/build` for a task.
    ///
    /// # Errors
    ///
    /// Fails for a [`WdSetup::BoundDir`] sandbox whose host path is not valid UTF-8.
    pub fn command_cwd(&self) -> Result<String, Error> {
        match &self.wd {
            WdSetup::BoundDir { .. } => {
                let cwd = self.wd.bound_dir_sandbox_cwd();
                let cwd = cwd.to_str().ok_or_else(|| {
                    Error::IO(
                        "sandbox cwd is not valid UTF-8",
                        cwd.to_path_buf(),
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, "non-UTF-8 path"),
                    )
                })?;
                Ok(format!("/{cwd}"))
            }
            WdSetup::Isolated { .. } => Ok("/build".to_string()),
            WdSetup::Session {
                working_name_override,
                ..
            } => Ok(format!(
                "/{}",
                working_name_override
                    .clone()
                    .unwrap_or_else(|| crate::SESSION_DEFAULT_WD.to_string())
            )),
        }
    }

    /// The environment a command in this sandbox is launched with, before any per-invocation
    /// additions.
    ///
    /// The layout defaults come first and the configured [`env_vars`](Self::env_vars) last, so a
    /// composition's variables win on a key collision.
    #[must_use]
    pub fn command_env(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        // A composed `PATH` expands `$PATH` and `${PATH}` against this default.
        let default_path = if let WdSetup::Session { .. } = &self.wd {
            "/usr/bin:/bin:/usr/sbin:/sbin:/home/.local/bin"
        } else {
            "/usr/bin:/bin:/usr/sbin:/sbin"
        };
        let mut set = |k: &str, v: &str| {
            env.insert(k.to_string(), v.to_string());
        };

        if let WdSetup::Session { .. } = &self.wd {
            set("XDG_STATE_HOME", "/home/.local/state");
            set("XDG_CONFIG_HOME", "/home/.config");
            set("XDG_DATA_HOME", "/home/.local/share");
            set("PATH", default_path);
            set("PS1", crate::SESSION_PS1);
            // Login-shell identity, as sshd and pam would set it from `/etc/passwd`.
            if let Some(user) = &self.username {
                set("USER", user);
                set("LOGNAME", user);
            }
            set("SHELL", "/usr/bin/bash");
        } else {
            set("XDG_STATE_HOME", "/state/state");
            set("XDG_CONFIG_HOME", "/state/home");
            set("XDG_DATA_HOME", "/state/data");
            set("PATH", default_path);
        }
        set("XDG_CACHE_HOME", "/state/cache");
        set("XDG_RUNTIME_DIR", "/run");

        set("HOME", &self.sandbox_home());

        if let WdSetup::Isolated { .. } = self.wd {
            set("OUTPUT_DIR", "/build/output");
            set("GIT_TERMINAL_PROMPT", "0");
            set("SOURCE_DATE_EPOCH", "0");
            set("PYTHONHASHSEED", "0");
        }

        // The session rootfs ships `en_US.utf8` and not `C.UTF-8`, which would trigger "cannot set
        // locale" warnings. Sessions set only `LANG`, so composed `env_vars` or a client's
        // forwarded `LANG` and `LC_*` can override it. Build sandboxes also set `LC_ALL`, for
        // output stability. glibc normalizes the `UTF-8` codeset to `utf8`.
        if let WdSetup::Session { .. } = &self.wd {
            set("LANG", "en_US.UTF-8");
        } else {
            set("LANG", "en_US.utf8");
            set("LC_ALL", "en_US.utf8");
        }
        set("IS_SANDBOX", "1");
        if let WdSetup::BoundDir { .. } = self.wd {
            for var in ["TERM", "COLORTERM", "LS_COLORS"] {
                if let Ok(value) = std::env::var(var) {
                    set(var, &value);
                }
            }
        }

        // A composed `PATH` may refer to the layout default as `$PATH` or `${PATH}`. Every other
        // variable stays literal.
        self.env_vars.iter().for_each(|(var, val)| {
            if var == "PATH" {
                set(var, &expand_path_reference(val, default_path));
            } else {
                set(var, val);
            }
        });
        env
    }

    /// Initializes an empty config with the given name.
    pub fn new<S: Into<String>>(name: S) -> Self {
        Self {
            name: name.into(),
            setup_dns_config: true,
            read_only_host_paths: Vec::new(),
            read_only_files: Vec::new(),
            plan: NetPlan::host(),
            network: None,
            env_vars: HashMap::with_capacity(12),
            hostname: None,
            username: None,
            home: None,
            keep_dirs: false,
            rootfs: BTreeSet::new(),
            state_dir: None,
            wd: WdSetup::Isolated {
                working_inputs: Vec::with_capacity(6),
            },
            cpu_weight: None,
            daemon_id: None,
            classifier_leaf: None,
            force_cover_fallback: false,
            id_slot: None,
            launcher: chosen_box_launcher(),
        }
    }

    /// Sets the launcher a run of this sandbox starts its boxes with.
    #[must_use]
    pub fn with_launcher(mut self, launcher: BoxLauncherChoice) -> Self {
        self.launcher = launcher;
        self
    }

    /// Configures the sandbox to use the given directory for `/state`.
    pub fn with_state_dir<P: Into<PathBuf>>(mut self, state_dir: P) -> Self {
        self.state_dir = Some(state_dir.into());
        self
    }
    /// Configures the sandbox to map the given directory as the working directory.
    pub fn with_wd<P: Into<PathBuf>>(
        mut self,
        wd: P,
        read_only: bool,
        fs_mappings: Vec<common::FsMapping>,
    ) -> Self {
        self.wd = WdSetup::BoundDir {
            path: wd.into(),
            read_only,
            fs_mappings,
        };
        self
    }
    /// Configures the sandbox to isolate itself from the host, configuring only
    /// the given files as contents of the isolated working directory.
    pub fn with_isolated_wd<I: Iterator<Item = SandboxMapped>>(mut self, inputs: I) -> Self {
        match &mut self.wd {
            WdSetup::BoundDir { .. } | WdSetup::Session { .. } => {
                self.wd = WdSetup::Isolated {
                    working_inputs: inputs.into_iter().collect(),
                };
            }
            WdSetup::Isolated { working_inputs } => working_inputs.extend(inputs),
        };
        self
    }
    /// Configures the sandbox following the layout for a session.
    pub fn with_session_dirs(self, home: PathBuf, working: PathBuf) -> Self {
        self.with_session_dirs_mapped(home, working, Vec::new())
    }
    /// Configures the sandbox following the layout for a session, with
    /// `fs_mappings` bind-mounted over the session's home and working
    /// directory. Each mapping's [`path_in_sandbox`] is where it lands.
    ///
    /// [`path_in_sandbox`]: common::FsMapping::path_in_sandbox
    pub fn with_session_dirs_mapped(
        mut self,
        home: PathBuf,
        working: PathBuf,
        fs_mappings: Vec<common::FsMapping>,
    ) -> Self {
        self.wd = WdSetup::Session {
            home,
            working,
            working_name_override: None,
            fs_mappings,
        };
        self
    }

    /// Configures the hostname to use in the sandbox.
    pub fn with_hostname<S: Into<String>>(mut self, hostname: S) -> Self {
        self.hostname = Some(hostname.into());
        self
    }
    /// Adds to the set of environment variables all invocations will see.
    pub fn with_env_vars<I: Iterator<Item = (String, String)>>(
        mut self,
        extra_env_vars: I,
    ) -> Self {
        self.env_vars.extend(extra_env_vars);
        self
    }
    /// Sets the given environment variable, all invocations will see it unless overridden.
    pub fn with_env_var<S1: Into<String>, S2: Into<String>>(mut self, key: S1, val: S2) -> Self {
        self.env_vars.insert(key.into(), val.into());
        self
    }

    /// Binds each host path that exists read-only at the same path.
    #[must_use]
    pub fn with_read_only_host_paths<I: IntoIterator<Item = PathBuf>>(mut self, paths: I) -> Self {
        self.read_only_host_paths.extend(paths);
        self
    }

    /// Binds the host file `host` read-only at `sandbox_path`.
    #[must_use]
    pub fn with_read_only_file<P: Into<PathBuf>, S: Into<String>>(
        mut self,
        host: P,
        sandbox_path: S,
    ) -> Self {
        self.read_only_files
            .push((host.into(), sandbox_path.into()));
        self
    }

    /// Adds the set of [SandboxMapped] objects to the root fs as unnamed layers, which link in
    /// host-path order before any named layer.
    pub fn with_rootfs<I: Iterator<Item = SandboxMapped>>(mut self, rootfs: I) -> Self {
        self.rootfs
            .extend(rootfs.map(|mapped| RootfsLayer { name: None, mapped }));
        self
    }
    /// Adds the given [SandboxMapped] object to the root fs as an unnamed layer.
    pub fn with_add_rootfs(mut self, file: SandboxMapped) -> Self {
        self.rootfs.insert(RootfsLayer {
            name: None,
            mapped: file,
        });
        self
    }
    /// Adds named layers to the root fs. They link in [`LayerName`] order, whatever their host
    /// paths, so a package build's box does not depend on where its dependencies sit on the host.
    pub fn with_named_rootfs<I: IntoIterator<Item = (LayerName, SandboxMapped)>>(
        mut self,
        layers: I,
    ) -> Self {
        self.rootfs
            .extend(layers.into_iter().map(|(name, mapped)| RootfsLayer {
                name: Some(name),
                mapped,
            }));
        self
    }
    /// Sets what this sandbox's network looks like when no provider decides it.
    /// Ignored if a custom [`Network`] is set via
    /// [`with_network`](Self::with_network), whose own plan wins.
    #[must_use]
    pub fn with_plan(mut self, plan: NetPlan) -> Self {
        self.plan = plan;
        self
    }
    /// Sets a custom per-sandbox [`Network`], overriding
    /// [`with_plan`](Self::with_plan).
    pub fn with_network(mut self, network: std::sync::Arc<dyn Network>) -> Self {
        self.network = Some(network);
        self
    }
    /// Sets whether the host's resolver is synthesized into the sandbox.
    /// Ignored when a [`Network`] is set: its plan names the resolver.
    pub fn with_dns(mut self, dns: bool) -> Self {
        self.setup_dns_config = dns;
        self
    }
    /// Configures the username to use in the sandbox.
    pub fn with_username<S: Into<String>>(mut self, username: S) -> Self {
        self.username = Some(username.into());
        self
    }
    /// Configures the home directory to give the sandboxed process under the
    /// [`WdSetup::BoundDir`] layout, in place of the ambient `$HOME`. See
    /// [`Config::home`]; `None` restores the ambient fallback.
    pub fn with_home<P: Into<PathBuf>>(mut self, home: Option<P>) -> Self {
        self.home = home.map(Into::into);
        self
    }

    /// Extends the list of environment variables with the set generated from given build args.
    pub fn with_build_args<K: AsRef<str>, V: Into<String>, I: Iterator<Item = (K, V)>>(
        mut self,
        build_args: I,
    ) -> Self {
        self.env_vars.extend(build_args.map(|(k, v)| {
            (
                "MINIMAL_ARG_".to_owned()
                    + &k.as_ref()
                        .trim()
                        .replace("=", "")
                        .replace(":", "")
                        .replace("/", "")
                        .replace("\"", "")
                        .replace("'", "")
                        .to_uppercase(),
                v.into(),
            )
        }));
        self
    }

    /// Sets the CPU weight to the given value.
    pub fn with_cpu_weight(mut self, weight: u64) -> Self {
        self.cpu_weight = Some(weight);
        self
    }

    /// The CPU weight the sandbox asks hakoniwa to apply, if any.
    ///
    /// hakoniwa applies a weight by moving the sandbox's first process into
    /// a systemd scope of its own (`hakoniwa.slice`, under the user manager
    /// for a daemon that is not root) before the pre-exec closure runs. A
    /// box with a classifier leaf must then move that process into its leaf
    /// (NET-079), and the kernel allows the move only to a writer of the
    /// `cgroup.procs` of the closest cgroup the two share, which from such a
    /// scope is the root cgroup: the join fails with `EACCES` and the box's
    /// package build never runs (gominimal/inbox#1219). So a box with a
    /// leaf gets no weight here: the leaf, not a scope, is the cgroup its
    /// processes belong to.
    #[must_use]
    pub fn hakoniwa_cpu_weight(&self) -> Option<u64> {
        if self.classifier_leaf.is_some() {
            None
        } else {
            self.cpu_weight
        }
    }

    /// Sets the identifier for the process/daemon doing the build.
    pub fn with_daemon_id(mut self, id: String) -> Self {
        self.daemon_id = Some(id);
        self
    }

    /// Places this box in `leaf`, its classifier leaf.
    ///
    /// The sandbox layer uses it to keep the host's cgroup mount out of the box's mount namespace
    /// and to name the leaf in the launch log. The daemon, not the sandbox, writes the box's
    /// processes into [`ClassifierLeaf::procs`].
    pub fn with_classifier_leaf(mut self, leaf: ClassifierLeaf) -> Self {
        self.classifier_leaf = Some(leaf);
        self
    }

    /// Forces a leaf-bearing box's cover onto its tmpfs fallback, skipping the read-only cgroup2
    /// mount of the namespace root, so a host whose kernel allows that mount can still exercise
    /// the fallback.
    #[cfg(test)]
    pub(crate) fn with_forced_cover_fallback(mut self) -> Self {
        self.force_cover_fallback = true;
        self
    }

    /// Gives the box the daemon's slot `slot`, which no other live box of the
    /// daemon may have. Under the box launcher, a daemon whose boxes cannot
    /// be mapped onto its own ids gives each the range of ids of its slot,
    /// so no two of its boxes share an id; a slot with no range leaves such
    /// a box refused.
    #[must_use]
    pub fn with_id_slot(mut self, slot: IdSlot) -> Self {
        self.id_slot = Some(slot);
        self
    }

    /// Builds the sandbox using the given configuration, with temporary files and the rootfs
    /// contained within the given directory.
    pub async fn build<P: AsRef<Path>, C: super::Channel>(
        self,
        base_dir: P,
        channel: C,
    ) -> Result<Sandbox<C>, Error> {
        // A value of the variable that names no launcher builds no sandbox.
        init_box_launcher_from_env().map_err(|e| {
            Error::IO(
                "reading the box launcher's choice",
                PathBuf::new(),
                std::io::Error::other(e),
            )
        })?;

        fs::create_dir_all(base_dir.as_ref()).map_err(|e| {
            Error::IO(
                "create sandbox base directory",
                base_dir.as_ref().to_path_buf(),
                e,
            )
        })?;

        // Two packages of the same name can be built at the same time, so the directory is
        // created atomically with an attempt counter.
        use std::time::{SystemTime, UNIX_EPOCH};
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| {
                Error::IO(
                    "get timestamp",
                    Default::default(),
                    std::io::Error::other(e),
                )
            })?
            .as_secs();
        let id = self
            .daemon_id
            .clone()
            .unwrap_or_else(|| std::process::id().to_string());

        // The box's env socket is at <base_dir>/<name>-<timestamp>-<attempt>-<id>/run/minenv_sock.
        // `sockaddr_un::sun_path` holds 107 usable bytes and a longer path fails to bind with
        // EINVAL, so the name is truncated to fit with a short hash of the full name appended.
        const SUN_PATH_MAX: usize = 107;
        // The attempt counter runs 0..=20, so reserve its widest spelling.
        let suffix = format!("-{timestamp}-20-{id}/run/minenv_sock");
        let base_len = base_dir.as_ref().as_os_str().len();
        let overhead = 1 + suffix.len();
        let name_budget = SUN_PATH_MAX.saturating_sub(base_len + overhead);
        let name = fit_box_name(&self.name, name_budget).ok_or_else(|| {
            Error::IO(
                "create sandbox directory",
                base_dir.as_ref().to_path_buf(),
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "base directory path is {base_len} bytes, leaving no \
                         room for a box name under the {SUN_PATH_MAX}-byte \
                         AF_UNIX path limit"
                    ),
                ),
            )
        })?;

        let build_base_dir = {
            let mut attempt = 0u32;
            loop {
                let dir_name = format!("{}-{}-{}-{}", name, timestamp, attempt, id);

                let candidate_dir = base_dir.as_ref().join(dir_name);
                match fs::create_dir(&candidate_dir) {
                    Ok(()) => break candidate_dir,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        attempt += 1;
                        if attempt > 20 {
                            return Err(Error::IO(
                                "create sandbox directory",
                                candidate_dir,
                                std::io::Error::new(
                                    std::io::ErrorKind::AlreadyExists,
                                    "too many directory creation attempts",
                                ),
                            ));
                        }
                        continue;
                    }
                    Err(e) => {
                        return Err(Error::IO("create sandbox directory", candidate_dir, e));
                    }
                }
            }
        };

        // Until the `Sandbox` exists (its `Drop` removes the directory from
        // then on), a failure below would leave the directory behind.
        let cleanup = RemoveUnlessKept((!self.keep_dirs).then(|| build_base_dir.clone()));

        // Validate FS mappings, creating any non-existent files as we go.
        for m in self.wd.fs_mappings() {
            match fs::metadata(&m.host_path) {
                Ok(stat) => {
                    if stat.is_dir() && m.is_file {
                        return Err(Error::IO(
                            "stat fs mapping",
                            m.host_path.clone().into(),
                            std::io::Error::new(
                                std::io::ErrorKind::AlreadyExists,
                                "directory mapped as a file",
                            ),
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if !m.create_if_missing {
                        return Err(Error::IO("fs mapping", m.host_path.clone().into(), e));
                    }

                    let contents = if m.host_path.ends_with(".json") {
                        "{}"
                    } else {
                        ""
                    };
                    // Inside a session's home or workbench the box owns every
                    // name, and a dangling link there would carry `fs::write`
                    // or `create_dir_all` out of the tree. The path is created
                    // beneath the tree, never out of it.
                    #[cfg(target_os = "linux")]
                    if let Some((root, rel, shown, name)) =
                        self.session_tree_of(Path::new(&m.host_path))
                    {
                        let view = crate::session_bind::TreeView {
                            shown: &shown,
                            name,
                        };
                        let bytes = contents.as_bytes();
                        let created = crate::session_bind::create_beneath(
                            &root, view, &rel, m.is_file, bytes,
                        );
                        created.map_err(|e| {
                            Error::IO(
                                "create mapped path in the session's home or workbench",
                                m.host_path.clone().into(),
                                e,
                            )
                        })?;
                        continue;
                    }
                    if m.is_file {
                        fs::write(&m.host_path, contents).map_err(|e| {
                            Error::IO("create mapped file", m.host_path.clone().into(), e)
                        })?;
                    } else {
                        fs::create_dir_all(&m.host_path).map_err(|e| {
                            Error::IO("create mapped dir", m.host_path.clone().into(), e)
                        })?;
                    }
                }
                Err(e) => {
                    return Err(Error::IO("stat fs mapping", m.host_path.clone().into(), e));
                }
            };
        }

        // The resolver is the plan's to say and is written when the container is built.
        let sd = build_base_dir.join("synth");
        fs::create_dir_all(&sd)
            .map_err(|e| Error::IO("create synth config directory", sd.clone(), e))?;
        let home = self.sandbox_home();
        match &self.username {
            Some(n) => common::synth_user_group_config(&sd, n, &home),
            None => common::synth_user_group_config(&sd, "build", &home),
        }
        .map_err(|e| Error::IO("synthesizing user/group configuration", sd, e))?;

        let sandbox = Sandbox::new(build_base_dir, self, channel)?;
        cleanup.keep();
        Ok(sandbox)
    }
}

/// Removes a sandbox directory on drop unless [`Self::keep`] is called: the
/// cleanup for a directory that never became a [`Sandbox`].
struct RemoveUnlessKept(Option<PathBuf>);

impl RemoveUnlessKept {
    fn keep(mut self) {
        self.0 = None;
    }
}

impl Drop for RemoveUnlessKept {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take()
            && let Err(e) = common::remove_dir_all(&dir)
        {
            tracing::warn!(
                "failed to remove sandbox directory {} after a failed build: {e}",
                dir.display()
            );
        }
    }
}

/// Replaces each `${PATH}` and `$PATH` reference in `value` with `default`.
/// A `$PATH` followed by a character that continues a variable name (such as
/// `$PATH_SUFFIX`) is a different variable and stays literal.
fn expand_path_reference(value: &str, default: &str) -> String {
    let expanded = value.replace("${PATH}", default);
    let mut expanded_path = String::with_capacity(expanded.len());
    let mut remaining = expanded.as_str();
    while let Some(index) = remaining.find("$PATH") {
        expanded_path.push_str(&remaining[..index]);
        let after_reference = &remaining[index + "$PATH".len()..];
        let continues_variable = after_reference
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if continues_variable {
            expanded_path.push_str("$PATH");
        } else {
            expanded_path.push_str(default);
        }
        remaining = after_reference;
    }
    expanded_path.push_str(remaining);
    expanded_path
}

/// Fits a box name into `budget` bytes. A name that fits is kept as is; a
/// longer one is cut at a char boundary and suffixed with `-` and the first 8
/// hex digits of the full name's SHA-256, so two long names sharing a prefix
/// still differ and the same name always maps to the same result. `None` when
/// the budget leaves no room for any name.
fn fit_box_name(name: &str, budget: usize) -> Option<String> {
    if budget == 0 {
        return None;
    }
    if name.len() <= budget {
        return Some(name.to_string());
    }
    let hash = hex::encode(Sha256::digest(name.as_bytes()));
    let hash_suffix = &hash[..8];
    // Reserve room for the hash suffix plus a '-' separator.
    let keep = budget
        .checked_sub(1 + hash_suffix.len())
        .filter(|&k| k > 0)?;
    let mut end = keep;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}-{}", &name[..end], hash_suffix))
}

#[cfg(test)]
mod tests {
    /// Each box gets the lowest slot no other holds, and a slot is free
    /// again only when its last holder is dropped.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_slot_is_held_until_its_last_holder_drops_it() {
        static AMONG: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        let first = super::take_slot_among(&AMONG, None).unwrap();
        let second = super::take_slot_among(&AMONG, None).unwrap();
        assert_eq!((first.number(), second.number()), (0, 1));
        let kept_by_a_launch = first.clone();
        drop(first);
        let third = super::take_slot_among(&AMONG, None).unwrap();
        assert_eq!(third.number(), 2);
        drop(kept_by_a_launch);
        assert_eq!(super::take_slot_among(&AMONG, None).unwrap().number(), 0);
        drop(second);
        assert_eq!(super::take_slot_among(&AMONG, None).unwrap().number(), 0);
        assert_eq!(*AMONG.lock().unwrap(), [2]);
    }

    /// Two processes of a host do not hold one slot: what one has locked the
    /// other passes over, until the first lets go. Each list stands for a
    /// process.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_slot_another_process_has_locked_is_passed_over() {
        static HERE: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        static THERE: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        let dir = tempfile::TempDir::new().unwrap();
        let locks = dir.path().join("slots");
        let here = super::take_slot_among(&HERE, Some(&locks)).unwrap();
        let there = super::take_slot_among(&THERE, Some(&locks)).unwrap();
        assert_eq!((here.number(), there.number()), (0, 1));
        let kept_by_a_launch = here.clone();
        drop(here);
        assert_eq!(
            super::take_slot_among(&THERE, Some(&locks))
                .unwrap()
                .number(),
            2
        );
        drop(kept_by_a_launch);
        assert_eq!(
            super::take_slot_among(&THERE, Some(&locks))
                .unwrap()
                .number(),
            0
        );
    }

    /// The variable that makes [`a_process_that_holds_a_slot`] hold one: the
    /// directory of the locks.
    #[cfg(target_os = "linux")]
    const HOLDER_LOCKS: &str = "MINIMAL_TEST_SLOT_LOCKS";

    /// The other process of the test below: takes a slot under the locks it
    /// is given, says which, and holds it until its input ends. Run by
    /// itself it does nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_that_holds_a_slot() {
        static AMONG: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        let Some(locks) = std::env::var_os(HOLDER_LOCKS) else {
            return;
        };
        let held = super::take_slot_among(&AMONG, Some(Path::new(&locks))).unwrap();
        println!("held {}", held.number());
        let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new());
    }

    /// A slot is another process's only while that process lives: this one
    /// passes it over, and takes it once the other is gone, though the
    /// other was killed and let go of nothing itself.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_slot_is_another_processes_only_while_that_process_lives() {
        use std::io::BufRead as _;
        static HERE: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        static AFTER: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        let dir = tempfile::TempDir::new().unwrap();
        let locks = dir.path().join("slots");
        let mut holder = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["config::tests::a_process_that_holds_a_slot", "--exact"])
            .args(["--nocapture", "--test-threads=1"])
            .env(HOLDER_LOCKS, &locks)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let said = std::io::BufReader::new(holder.stdout.take().unwrap());
        let held = said
            .lines()
            .map_while(Result::ok)
            .find(|line| line.contains("held "));
        assert!(
            held.as_deref().is_some_and(|line| line.ends_with("held 0")),
            "{held:?}"
        );
        let here = super::take_slot_among(&HERE, Some(&locks)).unwrap();
        assert_eq!(here.number(), 1);
        holder.kill().unwrap();
        holder.wait().unwrap();
        assert_eq!(
            super::take_slot_among(&AFTER, Some(&locks))
                .unwrap()
                .number(),
            0
        );
    }

    /// Where the locks cannot be read no slot is given.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_slot_is_given_where_the_locks_cannot_be_read() {
        static AMONG: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        let dir = tempfile::TempDir::new().unwrap();
        let locks = dir.path().join("missing").join("slots");
        assert!(super::take_slot_among(&AMONG, Some(&locks)).is_none());
        assert!(AMONG.lock().unwrap().is_empty());
    }

    use super::*;

    /// A layer's place in link order comes from its name, never its host path: the same layers
    /// at other temporary paths, added in another order, link in the same order. A subset's
    /// outputs are one name in any order.
    #[test]
    fn named_layers_link_in_name_order_whatever_their_paths() {
        let gawk_bin = |outputs: [&str; 2]| LayerName::new("gawk", outputs, "h3");
        assert_eq!(gawk_bin(["man", "bin"]), gawk_bin(["bin", "man"]));
        assert_eq!(gawk_bin(["man", "bin"]).to_string(), "gawk[bin,man]");

        let layers = |paths: [&str; 3]| {
            [
                LayerName::new("gawk-bootstrap", std::iter::empty::<String>(), "h1"),
                LayerName::new("gawk", std::iter::empty::<String>(), "h2"),
                gawk_bin(["bin", "man"]),
            ]
            .into_iter()
            .zip(paths.map(|p| SandboxMapped::Dir(PathBuf::from(p))))
        };
        let link_order = |config: &Config| -> Vec<String> {
            config
                .rootfs
                .iter()
                .map(|l| l.name.as_ref().expect("named").to_string())
                .collect()
        };
        let cached = Config::new("a").with_named_rootfs(layers([
            "/cache/0a1b",
            "/cache/ff00",
            "/cache/77aa",
        ]));
        let built_here = Config::new("b").with_named_rootfs(
            layers([
                "/built/temp/.tmpZZZ-1",
                "/built/temp/.tmpAAA-2",
                "/cache/0000",
            ])
            .rev(),
        );
        assert_eq!(
            link_order(&cached),
            ["gawk", "gawk[bin,man]", "gawk-bootstrap"]
        );
        assert_eq!(link_order(&cached), link_order(&built_here));
    }

    #[test]
    fn copies_of_one_file_under_two_names_are_two_entries() {
        use std::collections::HashSet;
        let named = SandboxMapped::FileCopy {
            src: "/pkg/files/a.patch".into(),
            name: "link.patch".into(),
        };
        let own = SandboxMapped::file_copy("/pkg/files/a.patch".into()).unwrap();
        assert_eq!(
            own,
            SandboxMapped::FileCopy {
                src: "/pkg/files/a.patch".into(),
                name: "a.patch".into(),
            }
        );
        assert_ne!(named, own);
        assert_ne!(named.cmp(&own), std::cmp::Ordering::Equal);
        let fresh = || SandboxMapped::file_copy("/pkg/files/a.patch".into()).unwrap();
        let mut set = BTreeSet::new();
        set.insert(named);
        set.insert(own);
        set.insert(fresh());
        assert_eq!(set.len(), 2);
        let hashed: HashSet<_> = set.into_iter().collect();
        assert_eq!(hashed.len(), 2);
        assert!(hashed.contains(&fresh()));
    }

    #[test]
    fn a_path_with_no_file_name_has_no_own_copy() {
        assert_eq!(SandboxMapped::file_copy("/".into()), None);
        assert_eq!(SandboxMapped::file_copy("/pkg/..".into()), None);
    }

    /// Both launchers give a box's `/dev/pts` the same options.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_devpts_remount_has_the_options_the_launch_kernel_plans() {
        // The kernel reads the two modes as octal and `max` by its prefix,
        // so only the modes are compared as numbers.
        let number = |name: &str, text: &str| {
            if name == "max" {
                text.to_owned()
            } else {
                format!(
                    "{:o}",
                    u32::from_str_radix(text, 8).expect("an octal number")
                )
            }
        };
        let mut ours: Vec<(&str, String)> = BOX_DEVPTS_REMOUNT_DATA
            .to_str()
            .expect("ASCII options")
            .split(',')
            .map(|option| option.split_once('=').expect("an option with a value"))
            .map(|(name, value)| (name, number(name, value)))
            .collect();
        let mut planned: Vec<(&str, String)> = boxplan::mounts::DEVICE_PTS_OPTIONS
            .iter()
            .map(|(name, value)| (*name, number(name, value)))
            .collect();
        ours.sort_unstable();
        planned.sort_unstable();
        assert_eq!(ours, planned);
    }

    #[test]
    fn the_devpts_remount_keeps_the_box_ptmx_open_and_caps_at_box_pty_max() {
        let data = BOX_DEVPTS_REMOUNT_DATA.to_str().expect("ASCII options");
        let opts: Vec<&str> = data.split(',').collect();
        assert!(
            opts.contains(&"ptmxmode=0666"),
            "a remount without ptmxmode resets it to 0000 and the box cannot open /dev/ptmx"
        );
        assert!(
            opts.contains(&"mode=620"),
            "the box's slave mode survives the remount"
        );
        assert!(
            opts.contains(&format!("max={BOX_PTY_MAX}").as_str()),
            "the remount caps the instance at BOX_PTY_MAX"
        );
    }

    #[test]
    fn a_box_name_within_budget_is_kept() {
        assert_eq!(fit_box_name("short", 5).as_deref(), Some("short"));
    }

    #[test]
    fn a_long_box_name_is_cut_to_the_budget_with_a_hash_suffix() {
        let name = "a".repeat(200);
        let fitted = fit_box_name(&name, 40).unwrap();
        assert_eq!(fitted.len(), 40);
        assert!(fitted.starts_with(&"a".repeat(31)), "{fitted}");
        assert_eq!(fit_box_name(&name, 40).unwrap(), fitted);
    }

    #[test]
    fn long_box_names_sharing_a_prefix_stay_distinct() {
        let prefix = "a".repeat(100);
        let a = fit_box_name(&format!("{prefix}-alpha"), 40).unwrap();
        let b = fit_box_name(&format!("{prefix}-beta"), 40).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn a_long_box_name_is_cut_on_a_char_boundary() {
        // 'é' is two bytes; a cut landing mid-char backs off to the boundary.
        let fitted = fit_box_name(&"é".repeat(50), 20).unwrap();
        assert!(fitted.len() <= 20, "{fitted}");
        assert!(fitted.starts_with("éééé"), "{fitted}");
    }

    #[test]
    fn a_budget_with_no_room_refuses_the_name() {
        assert_eq!(fit_box_name("anything", 0), None);
        assert_eq!(fit_box_name(&"a".repeat(20), 9), None);
    }

    fn session_config() -> Config {
        let mut config = Config::new("test");
        config.wd = WdSetup::Session {
            home: PathBuf::from("/tmp/home"),
            working: PathBuf::from("/tmp/working"),
            working_name_override: None,
            fs_mappings: Vec::new(),
        };
        config.username = Some("dev".to_string());
        config
    }

    /// Anything injected into a session later must get the same cwd and env as its shell.
    #[test]
    fn a_session_starts_in_workbench_with_its_login_identity() {
        let config = session_config();

        assert_eq!(config.command_cwd().unwrap(), "/workbench");
        let env = config.command_env();
        assert_eq!(env.get("HOME").map(String::as_str), Some("/home"));
        assert_eq!(env.get("USER").map(String::as_str), Some("dev"));
        assert_eq!(env.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
    }

    #[test]
    fn configured_vars_override_the_layout_defaults() {
        let mut config = session_config();
        config
            .env_vars
            .insert("LANG".to_string(), "en_GB.UTF-8".to_string());
        config
            .env_vars
            .insert("EDITOR".to_string(), "hx".to_string());

        let env = config.command_env();

        assert_eq!(env.get("LANG").map(String::as_str), Some("en_GB.UTF-8"));
        assert_eq!(env.get("EDITOR").map(String::as_str), Some("hx"));
    }

    #[test]
    fn a_composed_path_expands_its_self_reference() {
        let mut config = session_config();
        config
            .env_vars
            .insert("PATH".to_string(), "/opt/bin:$PATH".to_string());
        config
            .env_vars
            .insert("EDITOR".to_string(), "hx:$PATH".to_string());

        let env = config.command_env();

        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/opt/bin:/usr/bin:/bin:/usr/sbin:/sbin:/home/.local/bin"),
        );
        assert_eq!(env.get("EDITOR").map(String::as_str), Some("hx:$PATH"));

        let mut braced = session_config();
        braced
            .env_vars
            .insert("PATH".to_string(), "/opt/bin:${PATH}".to_string());
        assert_eq!(
            braced.command_env().get("PATH").map(String::as_str),
            Some("/opt/bin:/usr/bin:/bin:/usr/sbin:/sbin:/home/.local/bin"),
        );

        let mut literal = session_config();
        literal
            .env_vars
            .insert("PATH".to_string(), "/opt/bin".to_string());
        assert_eq!(
            literal.command_env().get("PATH").map(String::as_str),
            Some("/opt/bin"),
        );
    }

    #[test]
    fn a_build_sandbox_expands_a_composed_path_against_its_default() {
        let mut config = Config::new("test");
        config
            .env_vars
            .insert("PATH".to_string(), "/opt/bin:$PATH".to_string());

        assert_eq!(
            config.command_env().get("PATH").map(String::as_str),
            Some("/opt/bin:/usr/bin:/bin:/usr/sbin:/sbin"),
        );
    }

    #[test]
    fn a_composed_path_keeps_longer_variable_references_literal() {
        let mut config = session_config();
        config
            .env_vars
            .insert("PATH".to_string(), "/opt/bin:$PATH_SUFFIX".to_string());

        let env = config.command_env();

        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/opt/bin:$PATH_SUFFIX"),
        );
    }

    #[test]
    fn a_build_sandbox_keeps_its_own_layout() {
        let config = Config::new("test");

        assert_eq!(config.command_cwd().unwrap(), "/build");
        let env = config.command_env();
        assert_eq!(env.get("HOME").map(String::as_str), Some("/state/home"));
        assert_eq!(env.get("SOURCE_DATE_EPOCH").map(String::as_str), Some("0"));
        assert_eq!(env.get("LC_ALL").map(String::as_str), Some("en_US.utf8"));
        assert_eq!(env.get("PS1"), None);
    }

    #[test]
    fn a_bound_dir_sandbox_takes_the_home_it_is_given() {
        let config = Config::new("test")
            .with_wd("/workbench", false, Vec::new())
            .with_home(Some("/var/lib/minimal/sessions/s1/home"));

        assert_eq!(config.sandbox_home(), "/var/lib/minimal/sessions/s1/home");
        assert_eq!(
            config.command_env().get("HOME").map(String::as_str),
            Some("/var/lib/minimal/sessions/s1/home"),
        );
    }

    #[test]
    fn only_the_bound_dir_layout_takes_a_home_override() {
        let session = session_config().with_home(Some("/elsewhere"));
        assert_eq!(session.sandbox_home(), "/home");

        let build = Config::new("test").with_home(Some("/elsewhere"));
        assert_eq!(build.sandbox_home(), "/state/home");
    }

    /// One file of a synthesized `etc`, read back from disk.
    fn synth_file(dir: &tempfile::TempDir, file: &str) -> String {
        std::fs::read_to_string(dir.path().join("etc").join(file))
            .unwrap_or_else(|e| panic!("reading the synthesized {file}: {e}"))
    }

    /// The `name` entry of a synthesized passwd or group `content`.
    fn synth_entry<'a>(content: &'a str, name: &str, file: &str) -> &'a str {
        let not_there = format!("no {name} entry in the synthesized {file}: {content}");
        content
            .lines()
            .find(|line| line.split(':').next() == Some(name))
            .unwrap_or_else(|| panic!("{not_there}"))
    }

    /// The numeric field at `index` of a colon-separated passwd or group `entry`.
    fn synth_number(entry: &str, index: usize, what: &str) -> u32 {
        let missing = format!("{what} is missing from the entry: {entry}");
        let field = entry
            .split(':')
            .nth(index)
            .unwrap_or_else(|| panic!("{missing}"));
        let not_a_number = format!("{what} is not a number in the entry: {entry}");
        field.parse().unwrap_or_else(|_| panic!("{not_a_number}"))
    }

    #[test]
    fn the_synth_passwd_entry_names_the_box_uid_and_gid() {
        let synth = tempfile::tempdir().expect("a temp dir for the synthesized config");
        common::synth_user_group_config(synth.path(), "dev", "/home")
            .expect("synthesizing the box's user and group configuration");

        let passwd = synth_file(&synth, "passwd");
        let group = synth_file(&synth, "group");

        let user = synth_entry(&passwd, "dev", "passwd");
        assert_eq!(
            synth_number(user, 2, "the passwd entry's uid"),
            BOX_UID,
            "the synthesized passwd entry must name the uid every box execs as, \
             or the box reports a name that maps to a uid it does not hold"
        );
        assert_eq!(
            synth_number(user, 3, "the passwd entry's gid"),
            BOX_GID,
            "the synthesized passwd entry must name the gid every box execs as"
        );

        let own_group = synth_entry(&group, "dev", "group");
        assert_eq!(
            synth_number(own_group, 2, "the group entry's gid"),
            BOX_GID,
            "the synthesized group entry must name the gid every box execs as"
        );
    }

    #[test]
    fn a_classifier_leaf_names_its_procs_file_and_is_opt_in() {
        assert!(
            session_config().classifier_leaf.is_none(),
            "a box with no leaf configured must launch as it did before the \
             classifier existed"
        );

        // A leaf is `<tree>/boxes/<deny|allow>/<box-id>`.
        let config = session_config().with_classifier_leaf(ClassifierLeaf::new(
            "/sys/fs/cgroup/minimald.slice/boxes/deny/b1",
        ));
        let leaf = config
            .classifier_leaf
            .as_ref()
            .expect("with_classifier_leaf sets the option");

        assert_eq!(
            leaf.dir(),
            Path::new("/sys/fs/cgroup/minimald.slice/boxes/deny/b1"),
            "the leaf's directory is the placement the daemon created"
        );
        assert_eq!(
            leaf.procs(),
            Path::new("/sys/fs/cgroup/minimald.slice/boxes/deny/b1/cgroup.procs"),
            "the leaf's migration target is its own cgroup.procs, so the \
             daemon and an injected process write the same file"
        );
        assert_eq!(
            leaf.tree_root(),
            Path::new("/sys/fs/cgroup/minimald.slice"),
            "the tree is three levels up from the leaf: cohort, then the \
             verdict's subtree, then the leaf"
        );
        assert_eq!(
            leaf.relative_dir(),
            Path::new("boxes/deny/b1"),
            "the leaf's spelling inside the box names the subtree its verdict \
             picked, so the join the box's own closure makes goes through the \
             one cgroup its verdict is decided on"
        );

        // The box id is sanitized as the placement does, so its separators are dropped.
        let root = Path::new("/sys/fs/cgroup/minimald.slice");
        for (verdict, dir) in [
            (super::Verdict::Deny, "deny"),
            (super::Verdict::Allow, "allow"),
        ] {
            assert_eq!(
                ClassifierLeaf::under(root, "a session", verdict).dir(),
                &Path::new("/sys/fs/cgroup/minimald.slice")
                    .join("boxes")
                    .join(dir)
                    .join("asession"),
                "a {dir} leaf is one level below the cohort, in its verdict's \
                 subtree: the sanitize the placement performs is the \
                 constructor's, so no caller can spell a leaf the cohort owns"
            );
        }
    }

    #[test]
    fn a_box_with_a_classifier_leaf_gets_no_hakoniwa_cpu_weight() {
        let weighted = Config::new("build").with_cpu_weight(160);
        assert_eq!(
            weighted.hakoniwa_cpu_weight(),
            Some(160),
            "a build with no leaf is weighted as before"
        );
        let placed = weighted.with_classifier_leaf(ClassifierLeaf::new(
            "/sys/fs/cgroup/minimald.slice/boxes/allow/b1",
        ));
        assert_eq!(
            placed.hakoniwa_cpu_weight(),
            None,
            "a build in a box's leaf must not be moved into a scope of its \
             own first, or its join of the leaf is refused"
        );
        assert_eq!(
            placed.cpu_weight,
            Some(160),
            "the weight the caller set is kept, only not applied"
        );
        assert_eq!(Config::new("build").hakoniwa_cpu_weight(), None);
    }

    #[test]
    fn a_leaf_is_deny_only_when_its_parent_is_the_deny_subtree() {
        assert!(
            ClassifierLeaf::new("/sys/fs/cgroup/minimald.slice/boxes/deny/b1").is_deny(),
            "a leaf in the deny subtree belongs to a deny-all box"
        );
        assert!(
            !ClassifierLeaf::new("/sys/fs/cgroup/minimald.slice/boxes/allow/b1").is_deny(),
            "a leaf in the allow subtree is every other box"
        );
        assert!(
            !ClassifierLeaf::new("/sys/fs/cgroup/minimald.slice/boxes/b1").is_deny(),
            "a leaf squatted directly under the cohort is in neither subtree, \
             so it is not a deny-all box's leaf however it got there"
        );
    }
}
