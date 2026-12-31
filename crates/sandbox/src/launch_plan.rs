//! A sandbox's box as a launch of our own box launcher (`boxlaunch`, with its
//! planning kernel `boxplan`), in place of the hakoniwa container
//! [`Sandbox::new_container`] builds.
//!
//! [`Sandbox::boxlaunch_spec`] reads the same [`Config`](crate::config::Config)
//! fields `new_container` reads and plans the same box: an argv on pipes, on
//! descriptors the caller gives or on a terminal the caller gives, network
//! `none`, `host_ip`, or `own_ip` with a tap built in the box, in a
//! classifier leaf or not, mapped onto the daemon's own ids where the
//! kernel's planner plans that, and otherwise given the range of ids of its
//! slot ([`Config::with_id_slot`](crate::config::Config::with_id_slot)),
//! every bind idmapped ([`Refusal::Ids`] where neither is planned). A box
//! with a
//! network provider is planned by [`Sandbox::boxlaunch_spec_attaching`]. A
//! gate the daemon holds is the caller's to ask for
//! ([`PlannedBox::with_held_gate`]). Whatever it cannot do as `new_container`
//! does, it refuses by name ([`Refusal`]); it never drops a feature silently.
//!
//! What it returns, a [`PlannedBox`], owns everything the launch needs to
//! outlive the call: the [`LaunchSpec`], the descriptors of every bind's
//! source, the staging directory the launch builds the root on, and the
//! box's standard streams. Hand it to [`boxlaunch::spawn`] (or call
//! [`PlannedBox::spawn`]), drive the launch, and keep the `PlannedBox` until
//! the box has ended.
//!
//! # From `Config` to a launch
//!
//! | `Config` field, or what `new_container` does | hakoniwa path | here |
//! |---|---|---|
//! | `rootfs` (the hardlinked tree) | `rootfs()`: its top-level directories, read-only | each top-level directory a read-only bind ([`Origin::Rootfs`]), each top-level link the same link in the root; one another mount covers exactly is left out, as it is hidden there; anything else at the top level is left out, as `rootfs()` leaves it; a mount below a top-level link is refused |
//! | `/dev` | `devfsmount("/dev")`, then a devpts remount with `max=1024` | [`MountKind::Devices`]: the same six nodes, a devpts of its own with `mode=620,ptmxmode=666,max=1024` |
//! | `/tmp` | `tmpfsmount("/tmp")` | a tmpfs, mode `1777` |
//! | `/proc` | a procfs (hakoniwa's own) | [`MountKind::Proc`] |
//! | `state_dir` | bound at `/state`, read-write, recursive | the same |
//! | `<base>/run` | bound at `/run`, read-write | the same |
//! | `wd`: `Isolated` | `<base>/build` at `/build` | the same |
//! | `wd`: `BoundDir` | the host path at its own path (or stripped by `MINIMAL_INTERNAL_ATTACHMENT_STRIP`), read-only as asked | the same |
//! | `wd`: `Session` | home at `/home`, working at `/workbench` (or its override), read-write | the same |
//! | `fs_mappings` (attachments) of a box that is no session (`BoundDir`) | bound at their paths, on top of what holds them | the work dir is the box's tree, as a session's home is: an attachment whose mount point is in it is opened and placed beneath it (`place_tree_attachments`), one that lands outside it is bound by its host path under the rule of the next row, and one read from the work dir that would land outside it is refused in words of its own |
//! | `fs_mappings` (attachments) of a session, outside its trees | bound at their paths, on top of what holds them | the same where the mount point already exists, reached through no link, in the host directory behind the bind that holds it (the rootfs, a work dir, another attachment), or lies in the root or a tmpfs; a missing one is refused ([`Refusal::MountPointMissing`]): the launcher makes nothing inside a bind (see `check_mount_points`). Of two at one target the later is bound |
//! | `fs_mappings` whose mount point is in a session's home or workbench | sorted out by `session_bind::plan` and bound by the box's pre-exec closure through handles opened beneath the tree (`session_bind::bind_all`) | the same split, and the same resolution beneath the tree, made by the daemon when the box is planned (`place_tree_attachments`): a relative link that stays in its tree is followed, a path that leaves it is refused in the same words ([`Refusal::AttachmentRefused`]), a missing mount point is made in the tree, and of two attachments at one place the later is bound. What cannot be placed so is refused ([`Refusal::AttachmentPath`]) |
//! | `needs_bin_symlink` and friends | links `/bin`, `/lib64`, `/lib` into `/usr` | the same links, exactly when the same functions say so (`BoxRoot::with_links`) |
//! | `hostname` | UTS namespace, host name, `/etc/hostname` written if missing | the same (`LaunchSpec::with_hostname`); a name the kernel would not take is refused |
//! | the plan's resolver and hosts | `/etc/resolv.conf`, `/etc/hosts` written before the spawn | the same functions, called the same way |
//! | files written into the rootfs after the build (minimald's helpers, a box's added CAs under `/etc/ssl/certs`) | seen through `rootfs()` | the same: each top-level directory of the rootfs is bound whole, so what is written under one is in the box |
//! | `command_env()` plus the caller's | the program's whole environment | the same |
//! | `command_cwd()`, or the caller's | `current_dir` | the same (`LaunchSpec::with_working_directory`) |
//! | the program | made `/usr/bin/<name>` by [`Sandbox::command`]'s rule; `argv[0]` is that path | the same rule, shared |
//! | the read-only root | the root itself is read-only | the same: the launcher makes its root read-only once built |
//! | credentials | uid/gid 1000 mapped onto the daemon's, no_new_privs, `BOX_FORBIDDEN_CAPABILITIES` dropped from the bounding set, the other sets cleared | the launcher's self-mapped identity (its default) and its drop plan, with the same capabilities in its [`Confinement`] |
//! | the socket-family seal | `socket_family_filter_for_plan`, installed last | the same filter's program, as the [`Confinement`]'s filter |
//! | IPC and cgroup namespaces | unshared (cgroup only without a leaf) | the launcher always makes both |
//! | network `none` | a network namespace, `lo` brought up best-effort | [`Network::None`]: a namespace, loopback up (a failure fails the launch) |
//! | the daemon's umask | inherited by the fork | read from `/proc/self/status` and given (`with_umask`) |
//! | the daemon's resource limits | inherited by the fork | kept (the launcher's default) |
//! | `classifier_leaf` | the tree bound at `/sys/fs/cgroup`, the leaf joined in the pre-exec closure, the cgroup namespace unshared onto it, the bind covered by a read-only cgroup2 view (or a recorded tmpfs fallback), `MINIMAL_CLASSIFIER_COVER` set | the box born in the leaf (`LaunchSpec::with_cgroup`, the leaf opened here), so its cgroup namespace's root is the leaf; [`MountKind::Cgroup`], the read-only cgroup2 view of it, at `/sys/fs/cgroup`; `MINIMAL_CLASSIFIER_COVER=cgroup2`. The tree is never bound in, and there is no fallback: a kernel that refuses the view fails the launch |
//! | `force_cover_fallback` (a test knob) | the tmpfs fallback, forced | refused ([`Refusal::ForcedCoverFallback`]) |
//! | `cpu_weight` (applied only under systemd, without a leaf) | a systemd scope `hakoniwa-<pid>.scope` with the weight, which the box's first process is moved into; a failure is ignored | the same scope with the same weight ([`PlannedBox::cpu_shares`]): `launch_run::start_box` holds the box at its gate and has its processes moved in before its program starts; a failure is ignored; nothing where `new_container` applies none |
//! | `MINIMAL_INTERNAL_CS_BUILD=1` | the host's `/proc` bound in, `MountFallback` for every bind | refused ([`Refusal::ConfidentialSpaceBuild`]) |
//! | `read_only_host_paths`, `read_only_files` (a build box's fetch) | each host path that exists bound read-only at the same path, its mount point made in the rootfs when it is below a top-level directory; each file at the path given; no `/bin`, `/lib64` or `/lib` link where a host path fills the name | the same ([`Origin::Host`]): a path's final link is followed, and one that is no directory fails the launch |
//! | network `host_ip` | the daemon's network namespace, the confined-families seal | the same: [`Network::Host`], and the same seal |
//! | network `own_ip`, a tap built in the box (`TapSpec`) | a namespace of its own, a tap built there by hakoniwa with the plan's address, netmask, gateway and MTU, its descriptor handed to the provider | [`Network::OwnIp`]: the launch builds the tap in the box's namespace with the same four (named [`OWN_IP_TAP_NAME`]), hands the daemon its descriptor, and waits at its gate until the daemon has attached it; the confined-families seal |
//! | network `own_ip` with no tap (a privileged daemon moves one in) | a namespace of its own, the tap moved in after the spawn | a namespace of its own with loopback ([`Network::None`]) and the confined-families seal, its program held at its gate ([`PlannedBox::tap_is_moved_in`]) while the caller's provider moves the tap in, as it does for hakoniwa; refused ([`Refusal::Network`]) when the caller holds no launch to attach |
//! | a terminal (`set_session_leader`, a pty slave as stdio) | hakoniwa's session and controlling terminal, on the slave of a pty the daemon opened, bound at `/dev/console` | the same, given as [`BoxStreams::GivenTerminal`] ([`Streams::given_terminal`]), bound at `/dev/console` in the box's device directory by the launcher (boxplan's M7) |
//! | a start gate (`Sandbox::hold_start`) | a FIFO in `/run` the closure waits on | the launcher's held gate, asked for with [`PlannedBox::with_held_gate`] and released by the daemon |
//! | `set_session_leader_without_terminal` | `setsid` in the closure (without it the program stays in its parent's session) | the launcher always starts a session of its own |
//! | `network` (a provider) | not read here; its post-spawn wiring is the caller's | the same through [`Sandbox::boxlaunch_spec_attaching`], given the provider's own [`PlannedLaunch`], which the caller attaches after the spawn; refused ([`Refusal::NetworkProvider`]) through [`Sandbox::boxlaunch_spec`] or with another provider's launch |
//! | a daemon whose uid or gid is the kernel's id 0, or whose uid is 0 and which does not hold `CAP_SETFCAP` | launched | given the range of ids of its slot (`Config::with_id_slot`), every bind idmapped; with no slot, or a range the planner refuses, refused ([`Refusal::Ids`], with the planner's `IdError`) |
//! | a daemon that could not read what it may write into a box's id maps | launched | refused ([`Refusal::Unread`], naming the file) |
//!
//! What differs, as the test that launches one box both ways finds it
//! (`a_box_launched_by_the_launcher_sees_what_a_hakoniwa_box_sees`, which
//! fails on any other difference):
//!
//! * **`nodev`, `nosuid`.** Every bind the launcher makes is `nodev`, by its
//!   design, and its root is `nosuid` and `nodev`: the two launchers' mount
//!   flags differ here. A device node inside a bound directory does not
//!   open.
//! * **The session.** The launcher makes the program the leader of a session
//!   of its own; the bare sandbox leaves it in its parent's. minimald's own
//!   launcher asks for a session for every box, so for minimald this is no
//!   change.
//! * **The console.** hakoniwa binds a terminal stdout at `/dev/console`
//!   whatever the streams are; the launcher binds one only for
//!   [`BoxStreams::GivenTerminal`]. Streams given as three descriptors
//!   ([`BoxStreams::Given`]) that happen to be a terminal get no console, and
//!   that terminal has no name in the box.
//!
//! * **Attachments of a session's trees**
//!   (`a_session_with_attachments_looks_the_same_from_both_launchers` finds no
//!   difference in what the box sees). The launcher has no stage: an attachment
//!   read from outside the session is bound from its own descriptor, so the
//!   box's root has no `/.minimal-patch`. A path that leaves its tree is
//!   refused when the box is planned, where hakoniwa's box starts and exits
//!   before its program. A mount point below another attachment is resolved in
//!   that attachment's source alone: a link there that leaves the attachment and
//!   stays in the tree, which the box would follow, is refused by name.
//!
//! Also by the launcher's design, not seen by that test: every bind is
//! recursive, a read-only bind is read-only all the way down, and `/proc`
//! has the launcher's masks. `config.network`, a provider's post-spawn
//! wiring, is not read by `new_container` either: it is the caller's, after
//! the spawn.
//!
//! The init the hakoniwa path puts in front of a named program
//! ([`crate::Container::run_program_under_init`]) is carried by
//! [`PlannedBox::with_program_under_init`]: the launch forks at the end of
//! its drop and stays the box's first process, the program is its child,
//! and the init reports a signal's end in the box's `/run`
//! ([`Sandbox::init_end_report_path`]), as on the hakoniwa path. The init
//! is a copy of the launch after its whole drop: it has the box's ids, no
//! capability and the box's filter, and holds no descriptor but that
//! report. A stop sends every process of the box its signal: the init
//! handles it, and the program takes it as a process that is not first.
//!
//! A program with no init is its box's first process, and the kernel drops
//! a signal that process has no handler for, whoever sent it: a stop,
//! a process of the box, its terminal, its own `abort(3)`.
//!
//! Sources are opened here, once, by descriptor, with `O_PATH`: the
//! rootfs's directories, `/run` and `/build` without following a final link
//! (the sandbox made them; a link there is not the sandbox's), the
//! configured host paths (`state_dir`, the work dir, home, working, an attachment's
//! source) following one, as `mount(2)` does with a path.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::fs;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use boxlaunch::{
    BoxRoot, Confinement, DaemonIds, Instruction, LaunchSpec, Launching, Network, PipeEnds, Stream,
    Streams, Unread,
};
use boxplan::ids::IdError;
use boxplan::mounts::{LinkRequest, MountKind, MountRequest, SourceId};
use boxplan::path::BoxPath;

use crate::PlannedLaunch;
use crate::config::{self, WdSetup};
use crate::network::NetPlan;
use crate::session_bind::{self, SessionBind, Step, Tree, TreeView};
use crate::{Channel, Error, SESSION_DEFAULT_WD, SESSION_HOME, Sandbox, SocketFamilyFilter};

/// The mode of the box's `/tmp`.
const TMP_MODE: u16 = 0o1777;

/// The name of an own-address box's interface, as the box sees it: the
/// name a hakoniwa box's tap has, so a box sees the same interface under
/// either launcher.
pub const OWN_IP_TAP_NAME: &str = "tap0";

/// The most bytes a host name may have: the kernel's limit.
const HOST_NAME_MAX: usize = 64;

/// Something this box asks for that the box launcher cannot do yet, or not as
/// the hakoniwa path does it. Each names the feature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The box's classifier cover is forced onto its tmpfs fallback, a test
    /// knob of the hakoniwa path (`Config::force_cover_fallback`): the box
    /// launcher has no fallback to force.
    #[error(
        "the box launcher cannot launch this box yet: its classifier cover is forced onto the \
         tmpfs fallback, which the launcher does not have"
    )]
    ForcedCoverFallback,
    /// `MINIMAL_INTERNAL_CS_BUILD=1`: the host's `/proc` bound in, and every
    /// bind's flags relaxed.
    #[error(
        "the box launcher cannot launch this box yet: MINIMAL_INTERNAL_CS_BUILD binds the \
         host's /proc and relaxes every bind"
    )]
    ConfidentialSpaceBuild,
    /// The kernel's planner plans no ids for the box, by this rule of its
    /// own (`boxplan::ids::plan_ids`). It refuses to map the box onto the
    /// daemon's own ids where the daemon's uid or gid is the kernel's id 0,
    /// or its uid is 0 and it does not hold `CAP_SETFCAP`: the rule named is
    /// that one for a box with no slot or a slot with no range, and
    /// otherwise the one the range of the box's slot breaks.
    #[error("the box launcher cannot launch this box: {}", boxlaunch::IdsRefused(*.0).reason())]
    Ids(IdError),
    /// The daemon could not read what the kernel lets it write into a box's
    /// id maps ([`boxlaunch::authority`]): it launches nothing.
    #[error("the box launcher launches no box: {0}")]
    Unread(Unread),
    /// The box has a network provider (`Config::network`), which expects to
    /// wire the box after its spawn, and the caller holds no planned launch
    /// of that provider to attach it with: it planned with a bare plan
    /// ([`Sandbox::boxlaunch_spec`]), or with another provider's launch
    /// ([`Sandbox::boxlaunch_spec_attaching`]).
    #[error(
        "the box launcher cannot launch this box yet: it has a network provider, which connects \
         the box after it starts, and this launch was not prepared for one"
    )]
    NetworkProvider,
    /// The box's network is one the launcher does not build: an isolated
    /// namespace with no tap, and no provider's launch held to move one in.
    #[error(
        "the box launcher cannot launch this box yet: its network mode is {0}, which the \
         launcher does not set up"
    )]
    Network(String),
    /// A mount whose mount point lies inside `/dev` or `/proc`, which are
    /// not the launcher's to make points in.
    #[error(
        "the box launcher cannot launch this box yet: {what} at {target} lies inside \
         {inside}, where the launcher would make its mount point"
    )]
    MountInside {
        /// What the mount is (`an attachment`, `the work dir`).
        what: &'static str,
        /// Its target in the box.
        target: String,
        /// The mount it lies in.
        inside: String,
    },
    /// A mount whose mount point is missing from the read-only rootfs.
    #[error(
        "the box launcher cannot launch this box yet: {what} at {target} has no mount \
         point in the read-only rootfs"
    )]
    MountPointMissing {
        /// What the mount is.
        what: &'static str,
        /// Its target in the box.
        target: String,
    },
    /// A mount whose mount point is reached through a link in the rootfs.
    #[error(
        "the box launcher cannot launch this box yet: {what} at {target} is reached through \
         a link in the rootfs"
    )]
    MountThroughLink {
        /// What the mount is.
        what: &'static str,
        /// Its target in the box.
        target: String,
    },
    /// An attachment whose source is not what it says it is: a directory, or for a
    /// file attachment a regular file.
    #[error("the box launcher cannot launch this box yet: the attachment source {host} {why}")]
    AttachmentSource {
        /// The source on the host.
        host: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// An attachment in the session's home or workbench that cannot be read or
    /// placed, as the hakoniwa path's box fails on it and in its words: a
    /// path that leaves its tree through a link or `..`, a source that is
    /// not there.
    #[error("{what} failed: {why}")]
    AttachmentRefused {
        /// What was being done, as the hakoniwa path's box says it.
        what: String,
        /// Why it failed, and what to do.
        why: String,
    },
    /// An attachment in the session's home or workbench that the launcher cannot
    /// place as the hakoniwa path does.
    #[error("the box launcher cannot launch this box yet: the attachment at {target} {why}")]
    AttachmentPath {
        /// Its target in the box.
        target: String,
        /// What about it the launcher does not do.
        why: String,
    },
    /// Two mounts at one target, of which at least one is no attachment.
    #[error("the box launcher cannot launch this box yet: two mounts at {0}")]
    SharedTarget(String),
    /// A top-level entry of the rootfs the launcher does not translate.
    #[error(
        "the box launcher cannot launch this box yet: the rootfs has a {kind} at /{name}, which \
         the launcher does not translate"
    )]
    RootfsEntry {
        /// The entry's name.
        name: String,
        /// What it is.
        kind: &'static str,
    },
    /// A target the kernel's plan does not take as a path.
    #[error("the box launcher cannot launch this box yet: {path} is not a plain path ({why})")]
    Path {
        /// The path.
        path: String,
        /// What the kernel found wrong with it.
        why: String,
    },
    /// A host name the kernel would not set.
    #[error("the box launcher cannot launch this box yet: the host name {0:?} is not one it sets")]
    HostName(String),
}

/// Why [`Sandbox::boxlaunch_spec`] made no launch.
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    /// The box asks for something the launcher cannot do.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The plan failed as `new_container` would, or the launcher refused it.
    #[error(transparent)]
    Sandbox(#[from] Error),
}

/// The standard streams of the box's program.
#[derive(Debug)]
pub enum BoxStreams {
    /// Three new pipes. The daemon's ends are [`PlannedBox::take_pipe_ends`].
    Pipes,
    /// These three descriptors, as the program's 0, 1 and 2, as they are.
    Given {
        /// The program's input.
        input: OwnedFd,
        /// Its output.
        output: OwnedFd,
        /// Its error stream.
        error: OwnedFd,
    },
    /// Three descriptors the daemon made for this box and nothing else, as
    /// the program's 0, 1 and 2. In a box with a range of ids they are given
    /// to the box user, so the program opens them again by name as it does
    /// where the box user is the daemon's own id.
    Made {
        /// The program's input.
        input: OwnedFd,
        /// Its output.
        output: OwnedFd,
        /// Its error stream.
        error: OwnedFd,
    },
    /// The null device, three times.
    Null,
    /// The box end (the slave) of a terminal the daemon made, as hakoniwa's
    /// session boxes get one: the program's three streams, and its
    /// controlling terminal ([`Streams::given_terminal`]). The daemon keeps
    /// the master. The launcher binds it at `/dev/console` in the box's
    /// device directory, as hakoniwa binds a terminal stdout, so the box finds
    /// its terminal by name.
    GivenTerminal {
        /// The terminal's box end.
        end: OwnedFd,
        /// The program's output in place of the terminal, as it is
        /// ([`Streams::beside_its_terminal`]).
        output: Option<OwnedFd>,
        /// Its error stream in place of the terminal, as it is.
        error: Option<OwnedFd>,
    },
}

/// What a mount is for: where its source comes from in the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A top-level directory of the sandbox's rootfs, read-only.
    Rootfs,
    /// The sandbox's state directory, at `/state`.
    State,
    /// The sandbox's `run` directory, at `/run`.
    Run,
    /// An isolated sandbox's `build` directory, at `/build`.
    Build,
    /// A bound-dir sandbox's working directory.
    WorkDir,
    /// A session's home, at `/home`.
    Home,
    /// A session's working directory, at `/workbench` or its override.
    Workbench,
    /// A file mapping (`fs_mappings`).
    Attachment,
    /// A path or file of the host, read-only (`read_only_host_paths`,
    /// `read_only_files`).
    Host,
}

impl Origin {
    /// The mount, as a refusal names it.
    fn what(self) -> &'static str {
        match self {
            Origin::Rootfs => "a rootfs directory",
            Origin::State => "the state directory",
            Origin::Run => "the run directory",
            Origin::Build => "the build directory",
            Origin::WorkDir => "the work dir",
            Origin::Home => "the session home",
            Origin::Workbench => "the session working directory",
            Origin::Attachment => "an attachment",
            Origin::Host => "a host path",
        }
    }

    /// Whether its source is opened following a final link, as `mount(2)`
    /// follows one in the path hakoniwa is given. The directories the
    /// sandbox made itself are opened without.
    fn follows_links(self) -> bool {
        match self {
            Origin::Rootfs | Origin::Run | Origin::Build => false,
            Origin::State
            | Origin::WorkDir
            | Origin::Home
            | Origin::Workbench
            | Origin::Attachment
            | Origin::Host => true,
        }
    }
}

/// What goes at one target of the box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mounted {
    /// A bind of a host directory or file.
    Bind {
        /// The source on the host.
        source: PathBuf,
        /// Whether the box may write through it.
        read_only: bool,
        /// Whether it is a file.
        file: bool,
        /// Where it comes from.
        origin: Origin,
    },
    /// A fresh tmpfs.
    Tmpfs {
        /// The mode of its root.
        mode: u16,
    },
    /// A procfs for the box's pid namespace.
    Proc,
    /// The box's device directory.
    Devices,
    /// The box's own cgroup, read-only: the cgroup2 view of its cgroup
    /// namespace's root, the classifier leaf it was born in.
    Cgroup,
}

/// One mount of the planned box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMount {
    /// Where in the box.
    pub target: String,
    /// What goes there.
    pub what: Mounted,
}

impl PlannedMount {
    fn new(target: impl Into<String>, what: Mounted) -> Self {
        Self {
            target: target.into(),
            what,
        }
    }

    fn bind(target: impl Into<String>, source: PathBuf, read_only: bool, origin: Origin) -> Self {
        Self::new(
            target,
            Mounted::Bind {
                source,
                read_only,
                file: false,
                origin,
            },
        )
    }

    fn origin(&self) -> Option<Origin> {
        match self.what {
            Mounted::Bind { origin, .. } => Some(origin),
            _ => None,
        }
    }
}

/// Who wires a box's network after its spawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wiring {
    /// Nobody this plan knows of: the caller gave a bare plan, so a provider
    /// (`Config::network`) is refused.
    Unheld,
    /// The caller, who holds the plan's [`PlannedLaunch`] and attaches it
    /// after the spawn.
    Caller,
}

fn owned_args<I, A>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = A>,
    A: AsRef<str>,
{
    args.into_iter().map(|a| a.as_ref().to_owned()).collect()
}

fn owned_env<E, K, V>(env: E) -> Vec<(String, String)>
where
    E: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    env.into_iter()
        .map(|(k, v)| (k.as_ref().to_owned(), v.as_ref().to_owned()))
        .collect()
}

/// The facts about the host the plan depends on, read once.
#[derive(Debug, Clone, Copy)]
struct Host {
    /// The daemon's own ids and what the kernel lets it write into a box's
    /// id maps, or the file of them that could not be read.
    ids: Result<&'static DaemonIds, &'static Unread>,
    /// Whether `MINIMAL_INTERNAL_CS_BUILD` is `1`.
    cs_build: bool,
    /// Whether the host was booted with systemd (a CPU weight applies).
    systemd: bool,
    /// Whether the host can make network namespaces.
    netns: bool,
}

impl Host {
    fn this() -> Self {
        Self {
            ids: boxlaunch::daemon_ids(),
            cs_build: std::env::var("MINIMAL_INTERNAL_CS_BUILD").as_deref() == Ok("1"),
            systemd: crate::booted_with_systemd(),
            netns: crate::network_namespaces_available(),
        }
    }
}

/// A box's network as the launcher builds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoxNetwork {
    /// A namespace of the box's own with loopback (`none`).
    None,
    /// The daemon's namespace (`host_ip`).
    Host,
    /// A namespace of the box's own with a tap built in it (`own_ip`).
    OwnIp(crate::network::TapSpec),
    /// A namespace of the box's own with loopback, into which the caller's
    /// provider moves a tap while the box waits at its gate (`own_ip` under
    /// a daemon that builds a box's tap itself).
    MovedIn,
}

/// The box, translated from the config: everything but what is opened.
#[derive(Debug, Clone)]
struct Translation {
    /// The classifier leaf the box is born in, when the host placed it.
    leaf: Option<PathBuf>,
    /// The network.
    network: BoxNetwork,
    /// Every mount but the attachments of a session's trees.
    mounts: Vec<PlannedMount>,
    /// The session's home and workbench, which the box owns; none for a box
    /// that is no session.
    trees: Vec<Tree>,
    /// The attachments whose mount point is in one of `trees`, sorted by mount
    /// point as the hakoniwa path binds them. [`place_tree_attachments`] opens
    /// and places them.
    tree_attachments: Vec<SessionBind>,
    /// The host path of each of those whose source is outside the trees, by
    /// the stage the hakoniwa path would bind it at.
    staged: BTreeMap<String, PathBuf>,
    links: Vec<(String, String)>,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    cwd: String,
    hostname: Option<String>,
    filter: &'static SocketFamilyFilter,
    /// The box's range of ids of its own, `base` then `len`; none for a box
    /// mapped onto the daemon's own ids.
    range: Option<(u32, u32)>,
    /// The CPU weight `new_container` would give the box, as it hands it to
    /// hakoniwa.
    cpu_shares: Option<u64>,
}

/// A box planned for the box launcher: the launch, and everything it needs to
/// outlive the call that planned it. Keep it until the box has ended: the
/// staging directory is removed when it is dropped.
#[derive(Debug)]
pub struct PlannedBox {
    spec: LaunchSpec,
    streams: Option<Streams>,
    ends: Option<PipeEnds>,
    mounts: Vec<PlannedMount>,
    links: Vec<(String, String)>,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    cwd: String,
    /// Each bind's source, open: the launch opens the same path again in its
    /// own namespace and goes on only if it finds the same device and inode,
    /// which these keep from being reused. An attachment read from a session's
    /// tree was opened beneath that tree, so what the launch must find is an
    /// object of the tree whatever the box did to the path since.
    _sources: Vec<OwnedFd>,
    /// The empty directory the launch attaches the box's root to, in its own
    /// mount namespace only.
    staging: tempfile::TempDir,
    /// The box's id slot, when its daemon gave it one: each launch keeps it
    /// held for as long as the launch lives.
    slot: Option<crate::config::IdSlot>,
    /// The box's tap is moved in by the caller's provider.
    tap_moved_in: bool,
    /// The CPU weight the box gets, as the hakoniwa path hands it over.
    cpu_shares: Option<u64>,
}

impl PlannedBox {
    /// The launch.
    #[must_use]
    pub fn spec(&self) -> &LaunchSpec {
        &self.spec
    }

    /// The same box, with its program held at its gate until the daemon
    /// releases it (`LaunchSpec::with_held_gate`): for a daemon that has to
    /// do something once the box exists and before its program runs, as
    /// the hakoniwa path's start gates do.
    #[must_use]
    pub fn with_held_gate(mut self) -> Self {
        self.spec = self.spec.with_held_gate();
        self
    }

    /// The same box, with its program run under an init
    /// (`LaunchSpec::with_init`), as the hakoniwa path's
    /// [`crate::Container::run_program_under_init`] runs it. The init
    /// reports a signal's end where [`Sandbox::init_end_report_path`] says.
    ///
    /// # Errors
    ///
    /// That of `LaunchSpec::with_init`.
    pub fn with_program_under_init(mut self) -> io::Result<Self> {
        let report = Path::new("/run").join(crate::INIT_END_NAME);
        self.spec = self.spec.with_init(Some(report.as_os_str()))?;
        Ok(self)
    }

    /// The same box, with its program started without each variable of
    /// `defaults` that holds its paired value, as the hakoniwa path's
    /// [`crate::Container::withhold_env`] starts a command. A variable of the
    /// same name with any other value stays.
    ///
    /// # Errors
    ///
    /// That of `LaunchSpec::with_environment`.
    pub fn without_default_env(mut self, defaults: &[(&str, &str)]) -> io::Result<Self> {
        self.env = crate::without_defaults(std::mem::take(&mut self.env), defaults);
        let envp: Vec<String> = self
            .env
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        let envp: Vec<&OsStr> = envp.iter().map(OsStr::new).collect();
        self.spec = self.spec.with_environment(&envp)?;
        Ok(self)
    }

    /// Whether the box's tap is moved in by the caller's provider after the
    /// spawn. Such a box is held at its gate: attach the provider while it
    /// stands there, then release it, so its program starts on a box that
    /// has its interface.
    #[must_use]
    pub fn tap_is_moved_in(&self) -> bool {
        self.tap_moved_in
    }

    /// The CPU weight the box gets in a systemd scope of its own, in the
    /// shares the hakoniwa path hands to its cgroup library: set where
    /// `new_container` sets one, on a host booted with systemd for a box with
    /// no classifier leaf.
    #[must_use]
    pub fn cpu_shares(&self) -> Option<u64> {
        self.cpu_shares
    }

    /// The box's standard streams, for [`boxlaunch::spawn`]: once.
    pub fn take_streams(&mut self) -> Option<Streams> {
        self.streams.take()
    }

    /// The daemon's ends of the box's pipes, for [`BoxStreams::Pipes`]: once.
    pub fn take_pipe_ends(&mut self) -> Option<PipeEnds> {
        self.ends.take()
    }

    /// Spawns the box: [`boxlaunch::spawn`] with this launch and its streams.
    /// Drive the result ([`Launching::drive`]) to start the program.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the streams were taken already; otherwise the
    /// error of [`boxlaunch::spawn`].
    pub fn spawn(&mut self) -> io::Result<Launching> {
        let streams = self.streams.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "this box's streams were taken: it was spawned already",
            )
        })?;
        let mut launching = boxlaunch::spawn(&self.spec, streams)?;
        if let Some(slot) = &self.slot {
            launching.keep(Box::new(slot.clone()));
        }
        Ok(launching)
    }

    /// The box's mounts, in the order they were planned (the launcher puts a
    /// mount before every mount below it).
    #[must_use]
    pub fn mounts(&self) -> &[PlannedMount] {
        &self.mounts
    }

    /// The links in the box's root: name, then what it points to.
    #[must_use]
    pub fn links(&self) -> &[(String, String)] {
        &self.links
    }

    /// The program's arguments; the first is the program the box execs.
    #[must_use]
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    /// The program's whole environment.
    #[must_use]
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    /// The program's working directory, inside the box.
    #[must_use]
    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// The staging directory.
    #[must_use]
    pub fn staging_dir(&self) -> &Path {
        self.staging.path()
    }
}

impl<C: Channel> Sandbox<C> {
    /// Plans this sandbox's box as a launch of the box launcher: `program`
    /// with `args`, the config's environment with `env` on top, in `cwd` (the
    /// config's own working directory when `None`), on `streams`, under
    /// `plan`, the network the caller planned ([`Sandbox::plan_launch`]).
    ///
    /// The arguments are those of [`Sandbox::command`] plus what the daemon
    /// sets on the command afterwards: a task run's variables and its start
    /// directory (`launcher.rs`, `LaunchEntrypoint::Argv`), and the streams,
    /// which a launch takes when it is spawned. The start gate and the
    /// session flags of [`Container`](crate::Container) have no equivalent
    /// here.
    ///
    /// Like `new_container`, this writes the rootfs's `/etc/hostname`,
    /// `/etc/resolv.conf` and `/etc/hosts`, but only once nothing is refused.
    ///
    /// # Errors
    ///
    /// [`PlanError::Refused`] for a box this launcher cannot launch as the
    /// hakoniwa path does (see the module's table); [`PlanError::Sandbox`]
    /// for what `new_container` would fail on too, a source that cannot be
    /// opened, or a plan the launcher refuses.
    ///
    /// A sandbox with a network provider (`Config::network`) is refused
    /// ([`Refusal::NetworkProvider`]): nothing here shows that anyone wires
    /// it after the spawn. Its caller plans it with
    /// [`Sandbox::boxlaunch_spec_attaching`].
    pub fn boxlaunch_spec<I, A, E, K, V>(
        &self,
        plan: &NetPlan,
        program: &str,
        args: I,
        env: E,
        cwd: Option<&str>,
        streams: BoxStreams,
    ) -> Result<PlannedBox, PlanError>
    where
        I: IntoIterator<Item = A>,
        A: AsRef<str>,
        E: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        self.plan_box(
            plan,
            Wiring::Unheld,
            program,
            owned_args(args),
            owned_env(env),
            cwd,
            streams,
        )
    }

    /// [`Sandbox::boxlaunch_spec`] for a caller that holds the box's planned
    /// launch, `planned`, and attaches it after the spawn
    /// ([`PlannedLaunch::attach`]), as a caller of `new_container` does. So
    /// the sandbox's provider (`Config::network`) is no refusal here, and an
    /// own-address box whose tap the attach moves in is planned, held at
    /// its gate. The box is planned under `planned`'s plan, with or without
    /// a provider on the sandbox.
    ///
    /// # Errors
    ///
    /// Those of [`Sandbox::boxlaunch_spec`], and [`Refusal::NetworkProvider`]
    /// when `planned` is not a launch of this sandbox's own provider: the
    /// attach the caller holds would wire some other provider's plan.
    pub fn boxlaunch_spec_attaching<I, A, E, K, V>(
        &self,
        planned: &PlannedLaunch,
        program: &str,
        args: I,
        env: E,
        cwd: Option<&str>,
        streams: BoxStreams,
    ) -> Result<PlannedBox, PlanError>
    where
        I: IntoIterator<Item = A>,
        A: AsRef<str>,
        E: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        if let Some(provider) = &self.config.network
            && !std::ptr::addr_eq(
                std::sync::Arc::as_ptr(provider),
                std::sync::Arc::as_ptr(&planned.network),
            )
        {
            return Err(Refusal::NetworkProvider.into());
        }
        self.plan_box(
            planned.plan(),
            Wiring::Caller,
            program,
            owned_args(args),
            owned_env(env),
            cwd,
            streams,
        )
    }

    /// The body of [`Sandbox::boxlaunch_spec`], with who wires the
    /// provider, if there is one.
    #[expect(
        clippy::too_many_arguments,
        reason = "the two public planners' arguments, and who wires the provider"
    )]
    fn plan_box(
        &self,
        plan: &NetPlan,
        wiring: Wiring,
        program: &str,
        args: Vec<String>,
        env: Vec<(String, String)>,
        cwd: Option<&str>,
        streams: BoxStreams,
    ) -> Result<PlannedBox, PlanError> {
        // A box in a leaf sees its own cgroup at the conventional mountpoint,
        // which `new_container` makes in the rootfs too.
        if self.config.classifier_leaf.is_some() {
            let mountpoint = self.rootfs().join(
                Path::new(crate::classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT)
                    .strip_prefix("/")
                    .unwrap_or(Path::new(
                        crate::classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT,
                    )),
            );
            fs::create_dir_all(&mountpoint).map_err(|e| {
                Error::IO(
                    "creating the cgroup mountpoint in the box rootfs",
                    mountpoint,
                    e,
                )
            })?;
        }
        let mut translation =
            self.translate(plan, wiring, program, args, env, cwd, &Host::this())?;
        before_sources_are_opened();
        // Each of the session's trees, opened once. Its attachments are read and
        // placed beneath this descriptor, and the tree's own bind is made
        // from it, so an attachment lies in the directory the box is given there.
        let roots = open_trees(&translation.trees)?;
        // The attachments of the session's trees: each source and each mount
        // point opened once, beneath its tree. Their mounts join the others
        // under the targets they resolved to, with their sources open.
        let placed = place_tree_attachments(
            &translation.trees,
            &roots,
            &translation.tree_attachments,
            &translation.staged,
        )?;
        let mut opened = translation
            .mounts
            .iter()
            .map(|mount| tree_root(mount, &translation.trees, &roots))
            .collect::<Result<Vec<Option<OwnedFd>>, Error>>()?;
        for (mount, source) in placed {
            translation.mounts.push(mount);
            opened.push(Some(source));
        }
        check_mount_points(&translation.mounts)?;

        tracing::info!(
            uid = config::BOX_UID,
            gid = config::BOX_GID,
            no_new_privs = true,
            bounding_set_dropped = %config::forbidden_capability_names(),
            network_plan = %plan,
            socket_seal = %translation.filter.seal,
            refusing = translation.filter.refused_families,
            mounts = translation.mounts.len(),
            "sandbox launch (box launcher): box execs as the box uid with no capability a box \
             may not hold, sealed against the socket families its namespace does not confine"
        );

        let planning =
            |e: io::Error| Error::IO("planning the box launch", self.base_dir.clone(), e);
        let mut sources = Vec::new();
        let mut requests = Vec::new();
        for (mount, opened) in translation.mounts.iter().zip(opened) {
            let kind = match &mount.what {
                Mounted::Bind {
                    source,
                    read_only,
                    file,
                    origin,
                } => {
                    let index = u32::try_from(sources.len()).map_err(|_| {
                        planning(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "too many binds",
                        ))
                    })?;
                    sources.push(match opened {
                        Some(source) => source,
                        None => open_source(source, *file, origin.follows_links())?,
                    });
                    // A box with a range of its own sees what the daemon
                    // owns on disk as the box user's.
                    MountKind::Bind {
                        source: SourceId(index),
                        read_only: *read_only,
                        idmapped: translation.range.is_some(),
                    }
                }
                Mounted::Tmpfs { mode } => MountKind::Tmpfs { mode: *mode },
                Mounted::Proc => MountKind::Proc,
                Mounted::Devices => MountKind::Devices,
                Mounted::Cgroup => MountKind::Cgroup,
            };
            requests.push(MountRequest {
                target: box_path(&mount.target)?,
                kind,
            });
        }
        let links = translation
            .links
            .iter()
            .map(|(place, text)| {
                Ok(LinkRequest {
                    place: box_path(place)?,
                    text: text.as_bytes().to_vec(),
                })
            })
            .collect::<Result<Vec<_>, Refusal>>()?;

        let staging = tempfile::Builder::new()
            .prefix("boxlaunch-root-")
            .tempdir_in(&self.base_dir)
            .map_err(|e| {
                Error::IO(
                    "creating the box's staging directory",
                    self.base_dir.clone(),
                    e,
                )
            })?;
        let borrowed: Vec<BorrowedFd<'_>> = sources.iter().map(|fd| fd.as_fd()).collect();
        // The launch of a box with a range of its own is sent its binds, each
        // cloned by the daemon, which is who may map a mount's ids.
        let root = if translation.range.is_some() {
            BoxRoot::with_sent_binds(staging.path(), requests, &borrowed)
        } else {
            BoxRoot::new(staging.path(), requests, &borrowed)
        }
        .and_then(|root| root.with_links(links))
        .map_err(planning)?;

        let forbidden: Vec<u32> = config::BOX_FORBIDDEN_CAPABILITIES
            .iter()
            .map(|capability| capability.number)
            .collect();
        let filter: Vec<Instruction> = translation
            .filter
            .program()
            .iter()
            .map(|instruction| Instruction {
                code: instruction.code,
                jt: instruction.jt,
                jf: instruction.jf,
                k: instruction.k,
            })
            .collect();
        let confinement = Confinement::new(&forbidden, &filter).map_err(planning)?;

        let argv: Vec<&OsStr> = translation.argv.iter().map(OsStr::new).collect();
        let envp: Vec<String> = translation
            .env
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        let envp: Vec<&OsStr> = envp.iter().map(OsStr::new).collect();
        let program = OsStr::new(&translation.argv[0]);
        let mut spec = LaunchSpec::new(
            program,
            &argv,
            &envp,
            config::BOX_UID,
            config::BOX_GID,
            confinement,
        )
        .map_err(planning)?
        .with_root(root)
        .with_network(match translation.network {
            BoxNetwork::None | BoxNetwork::MovedIn => Network::None,
            BoxNetwork::Host => Network::Host,
            BoxNetwork::OwnIp(tap) => Network::OwnIp(
                boxlaunch::Tap::new(
                    OWN_IP_TAP_NAME,
                    tap.address,
                    tap.netmask,
                    tap.gateway,
                    boxplan::net::Ipv6::On,
                )
                .map_err(planning)?
                .with_mtu(tap.mtu),
            ),
        })
        .with_umask(daemon_umask()?)
        .with_working_directory(OsStr::new(&translation.cwd))
        .map_err(planning)?;
        if let Some(name) = &translation.hostname {
            spec = spec.with_hostname(OsStr::new(name)).map_err(planning)?;
        }
        if let Some((base, len)) = translation.range {
            spec = spec.with_id_range(base, len);
        }
        // The supervisor keeps the lock of the box's slot (boxplan's D8).
        if let Some(lock) = self
            .config
            .id_slot
            .as_ref()
            .and_then(crate::config::IdSlot::lock)
        {
            spec = spec.with_slot_lock(lock).map_err(planning)?;
        }
        // Every process of the box is born in its classifier leaf,
        // the supervisor first, so none of them is ever outside it.
        if let Some(leaf) = &translation.leaf {
            let opened = open_cgroup(leaf)?;
            spec = spec.with_cgroup(opened.as_fd()).map_err(planning)?;
        }

        let tap_moved_in = translation.network == BoxNetwork::MovedIn;
        if tap_moved_in {
            spec = spec.with_held_gate();
        }

        let (streams, ends) = match streams {
            BoxStreams::Pipes => {
                let (streams, ends) = Streams::pipes().map_err(planning)?;
                (streams, Some(ends))
            }
            BoxStreams::Given {
                input,
                output,
                error,
            } => (
                Streams::new(
                    Stream::given(input),
                    Stream::given(output),
                    Stream::given(error),
                ),
                None,
            ),
            BoxStreams::Made {
                input,
                output,
                error,
            } => (
                Streams::new(
                    Stream::made_for_the_box(input),
                    Stream::made_for_the_box(output),
                    Stream::made_for_the_box(error),
                ),
                None,
            ),
            BoxStreams::Null => (Streams::null().map_err(planning)?, None),
            BoxStreams::GivenTerminal { end, output, error } => (
                Streams::given_terminal(end)
                    .and_then(|streams| streams.beside_its_terminal(output, error))
                    .map_err(planning)?,
                None,
            ),
        };

        // The files the box reads from its read-only `/etc`, written as
        // `new_container` writes them, once nothing above can fail: the
        // rootfs's `/etc` is bound whole, so the box sees them. The resolver
        // is written last: named servers replace the file, and a later plan
        // on the host's resolver keeps a file it finds.
        let rootfs = self.rootfs();
        if let Some(name) = &translation.hostname {
            crate::write_etc_hostname(&rootfs, name)?;
        }
        crate::write_hosts(&rootfs, plan.hosts(), crate::ipv6_disabled())?;
        crate::write_resolv_conf(&rootfs, plan.resolver())?;

        Ok(PlannedBox {
            spec,
            streams: Some(streams),
            ends,
            mounts: translation.mounts,
            links: translation.links,
            argv: translation.argv,
            env: translation.env,
            cwd: translation.cwd,
            _sources: sources,
            staging,
            slot: self.config.id_slot.clone(),
            tap_moved_in,
            cpu_shares: translation.cpu_shares,
        })
    }

    /// The box `new_container` and `command` would make, as the launcher's
    /// terms, or what of it the launcher cannot make. Reads the rootfs and
    /// the attachment sources; writes nothing and opens nothing. `wiring` says
    /// whether the caller holds the provider's attach, when there is one.
    #[expect(
        clippy::too_many_arguments,
        reason = "the planner's arguments, who wires the provider, and the host as a test sets it"
    )]
    fn translate(
        &self,
        plan: &NetPlan,
        wiring: Wiring,
        program: &str,
        args: Vec<String>,
        env: Vec<(String, String)>,
        cwd: Option<&str>,
        host: &Host,
    ) -> Result<Translation, PlanError> {
        let config = &self.config;
        let ids = host.ids.map_err(|unread| Refusal::Unread(unread.clone()))?;
        // The box is mapped onto the daemon's own ids where the planner plans
        // that. Where it refuses, the box has the range of its slot, when
        // the daemon gave it one and the planner plans the range.
        let range = match ids.plan(ids.self_mapped(config::BOX_UID, config::BOX_GID)) {
            Ok(_) => None,
            Err(refused) => {
                let slot = config.id_slot.as_ref().map(crate::config::IdSlot::number);
                let Some((base, len)) = slot.and_then(boxplan::ids::range_of_slot) else {
                    return Err(Refusal::Ids(refused.0).into());
                };
                ids.plan(ids.ranged(config::BOX_UID, config::BOX_GID, base, len))
                    .map_err(|refused| Refusal::Ids(refused.0))?;
                Some((base, len))
            }
        };
        if config.classifier_leaf.is_some() && config.force_cover_fallback {
            return Err(Refusal::ForcedCoverFallback.into());
        }
        if host.cs_build {
            return Err(Refusal::ConfidentialSpaceBuild.into());
        }
        // `new_container` gives a weight only under systemd and only to a
        // box without a leaf (`hakoniwa_cpu_weight`), and ignores it, without
        // a word, everywhere else; so does this.
        let cpu_shares = config.hakoniwa_cpu_weight().filter(|_| host.systemd);
        if config.network.is_some() && wiring == Wiring::Unheld {
            return Err(Refusal::NetworkProvider.into());
        }
        // `none`: a namespace of the box's own, sealed to its own families.
        // `host_ip`: the daemon's namespace and no tap, sealed to the families
        // a namespace confines. `own_ip`: a namespace of the box's own with a
        // tap built in it, sealed as `host_ip` is. An isolated plan with no
        // tap is an own-address box whose tap a privileged daemon moves in
        // after the spawn: planned for a caller that holds the launch whose
        // attach moves it, and for no other.
        let network = match (
            plan.blocks_outside_sockets(),
            plan.isolates_netns(),
            plan.tap(),
        ) {
            (true, true, None) => BoxNetwork::None,
            (false, false, None) => BoxNetwork::Host,
            (false, true, Some(tap)) => BoxNetwork::OwnIp(tap),
            (false, true, None) if wiring == Wiring::Caller => BoxNetwork::MovedIn,
            _ => return Err(Refusal::Network(plan.to_string()).into()),
        };
        let isolate = crate::isolation_decision(plan, host.netns)?;
        let filter = crate::socket_family_filter_for_plan(plan, isolate);

        let mut mounts = vec![
            PlannedMount::new("/dev", Mounted::Devices),
            PlannedMount::new("/tmp", Mounted::Tmpfs { mode: TMP_MODE }),
            PlannedMount::new("/proc", Mounted::Proc),
            PlannedMount::bind("/state", self.state_dir.clone(), false, Origin::State),
            PlannedMount::bind("/run", self.base_dir.join("run"), false, Origin::Run),
        ];
        match &config.wd {
            WdSetup::Isolated { .. } => mounts.push(PlannedMount::bind(
                "/build",
                self.base_dir.join("build"),
                false,
                Origin::Build,
            )),
            WdSetup::BoundDir {
                path, read_only, ..
            } => {
                let sandbox_cwd = config.wd.bound_dir_sandbox_cwd();
                let sandbox_cwd = sandbox_cwd.to_str().ok_or_else(|| {
                    Error::IO(
                        "bound-dir cwd is not valid UTF-8",
                        sandbox_cwd.to_path_buf(),
                        io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 path"),
                    )
                })?;
                mounts.push(PlannedMount::bind(
                    format!("/{sandbox_cwd}"),
                    path.clone(),
                    *read_only,
                    Origin::WorkDir,
                ));
            }
            WdSetup::Session {
                home,
                working,
                working_name_override,
                ..
            } => {
                mounts.push(PlannedMount::bind(
                    format!("/{SESSION_HOME}"),
                    home.clone(),
                    false,
                    Origin::Home,
                ));
                let working_name = working_name_override
                    .clone()
                    .unwrap_or_else(|| SESSION_DEFAULT_WD.to_string());
                mounts.push(PlannedMount::bind(
                    format!("/{working_name}"),
                    working.clone(),
                    false,
                    Origin::Workbench,
                ));
            }
        }
        // The attachments. One whose mount point is in a tree of the box's (a
        // session's home or workbench, the work dir of a box bound to one)
        // is not planned by its path here: [`place_tree_attachments`] opens it
        // beneath its tree. The hakoniwa path's own split decides which
        // those are.
        let trees = match &config.wd {
            WdSetup::Session {
                home,
                working,
                working_name_override,
                ..
            } => Tree::session(
                home,
                working,
                working_name_override
                    .as_deref()
                    .unwrap_or(SESSION_DEFAULT_WD),
            ),
            WdSetup::BoundDir { path, .. } => {
                vec![Tree::work_dir(path, config.wd.bound_dir_sandbox_cwd())]
            }
            WdSetup::Isolated { .. } => Vec::new(),
        };
        let lands_outside = match &config.wd {
            WdSetup::BoundDir { .. } => session_bind::LANDS_OUTSIDE_THE_WORK_DIR,
            _ => session_bind::LANDS_OUTSIDE_THE_TREES,
        };
        // The locked flags of a source's mount are the hakoniwa path's to
        // restate at its remount; the launcher sets a clone's attributes
        // another way and reads none.
        let split = session_bind::plan(&trees, config.wd.fs_mappings(), |_| 0).map_err(|path| {
            Error::Execution(crate::ExecutionError::MountError {
                msg: lands_outside,
                path,
            })
        })?;
        let mut staged = BTreeMap::new();
        for (mapping, target) in &split.by_path {
            // A stage is a place `session_bind::plan` chose for a source
            // outside the trees; a mapping of the user's keeps its own target.
            if *target != mapping.path_in_sandbox() {
                staged.insert(target.clone(), PathBuf::from(&mapping.host_path));
                continue;
            }
            if Path::new("/").join(target).starts_with(session_bind::STAGE) {
                return Err(Refusal::AttachmentPath {
                    target: target.clone(),
                    why: format!(
                        "lies in {}, where the session stages its attachments",
                        session_bind::STAGE
                    ),
                }
                .into());
            }
            let target = if target.starts_with('/') {
                target.clone()
            } else {
                format!("/{target}")
            };
            let found = fs::metadata(&mapping.host_path)
                .map_err(|e| Error::IO("stat fs mapping", mapping.host_path.clone().into(), e))?;
            let wrong = if mapping.is_file && !found.is_file() {
                Some("is mapped as a file and is not a regular file")
            } else if !mapping.is_file && !found.is_dir() {
                Some("is mapped as a directory and is not one")
            } else {
                None
            };
            if let Some(why) = wrong {
                return Err(Refusal::AttachmentSource {
                    host: mapping.host_path.clone(),
                    why,
                }
                .into());
            }
            // Of two attachments at one target the later is the one the box
            // sees, as the hakoniwa path's later mount lands on top.
            mounts.retain(|mount| {
                mount.target != target || mount.origin() != Some(Origin::Attachment)
            });
            mounts.push(PlannedMount::new(
                target,
                Mounted::Bind {
                    source: PathBuf::from(&mapping.host_path),
                    read_only: mapping.read_only,
                    file: mapping.is_file,
                    origin: Origin::Attachment,
                },
            ));
        }
        let tree_attachments = split.binds;

        // The rootfs's top-level directories, read-only, and its top-level
        // links, as links; except where another mount covers one exactly:
        // there the rootfs's is hidden anyway.
        let rootfs = self.rootfs();

        // What the box reads of the host, read-only, as `new_container`
        // binds it: each path that exists at its own path, its mount point
        // made in the rootfs when it is below a top-level directory, and
        // each file at the path given.
        for path in &config.read_only_host_paths {
            if !path.exists() {
                continue;
            }
            let Some(target) = path.to_str() else {
                return Err(Refusal::Path {
                    path: path.display().to_string(),
                    why: "not valid UTF-8".to_owned(),
                }
                .into());
            };
            if path.parent().is_some_and(|parent| parent != Path::new("/")) {
                let in_rootfs = rootfs.join(path.strip_prefix("/").unwrap_or(path));
                fs::create_dir_all(&in_rootfs).map_err(|e| {
                    Error::IO("creating a read-only bind's target", in_rootfs.clone(), e)
                })?;
            }
            mounts.push(PlannedMount::bind(target, path.clone(), true, Origin::Host));
        }
        for (host, target) in &config.read_only_files {
            mounts.push(PlannedMount::new(
                target.clone(),
                Mounted::Bind {
                    source: host.clone(),
                    read_only: true,
                    file: true,
                    origin: Origin::Host,
                },
            ));
        }
        let host_fills = |place: &str| {
            config
                .read_only_host_paths
                .iter()
                .any(|bound| bound == Path::new(place) && bound.exists())
        };

        let mut rootfs_links = Vec::new();
        let mut entries = fs::read_dir(&rootfs)
            .map_err(|e| Error::IO("listing the rootfs", rootfs.clone(), e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Error::IO("listing the rootfs", rootfs.clone(), e))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(Refusal::Path {
                    path: format!("/{}", name.to_string_lossy()),
                    why: "not valid UTF-8".to_owned(),
                }
                .into());
            };
            let target = format!("/{name}");
            if mounts.iter().any(|mount| mount.target == target) {
                continue;
            }
            let kind = entry
                .file_type()
                .map_err(|e| Error::IO("looking at a rootfs entry", entry.path(), e))?;
            if kind.is_symlink() {
                let text = fs::read_link(entry.path())
                    .map_err(|e| Error::IO("reading a rootfs link", entry.path(), e))?;
                let Some(text) = text.to_str() else {
                    return Err(Refusal::RootfsEntry {
                        name: name.to_owned(),
                        kind: "link to a path that is not UTF-8",
                    }
                    .into());
                };
                rootfs_links.push((target, text.to_owned()));
                continue;
            }
            // `rootfs()` binds the directories and leaves the rest out.
            if !kind.is_dir() {
                continue;
            }
            mounts.push(PlannedMount::bind(
                target,
                entry.path(),
                true,
                Origin::Rootfs,
            ));
        }

        check_mount_points(&mounts)?;

        // The links `new_container` adds, then the rootfs's own. No mount may
        // be reached through a link: one below a rootfs link is refused, and
        // a link the sandbox adds where the rootfs has a dangling one of its
        // own is two links at one name.
        let mut links: Vec<(String, String)> = Vec::new();
        for (needed, place, text) in [
            (self.needs_bin_symlink()?, "/bin", "/usr/bin"),
            (self.needs_lib64_symlink()?, "/lib64", "/usr/lib"),
            (self.needs_lib_symlink()?, "/lib", "/usr/lib"),
        ] {
            if needed && !host_fills(place) {
                links.push((place.to_owned(), text.to_owned()));
            }
        }
        for (place, text) in rootfs_links {
            if links.iter().any(|(added, _)| *added == place) {
                return Err(Refusal::SharedTarget(place).into());
            }
            let below = format!("{place}/");
            if let Some(mount) = mounts.iter().find(|m| m.target.starts_with(&below)) {
                return Err(Refusal::MountThroughLink {
                    what: mount.origin().map_or("a mount", Origin::what),
                    target: mount.target.clone(),
                }
                .into());
            }
            links.push((place, text));
        }

        let mut argv = vec![self.resolve_program(program)?];
        argv.extend(args);
        let mut environment = config.command_env();
        // The box's own view of its cgroup is the design's cover, which the
        // hakoniwa path marks in the box's environment.
        if config.classifier_leaf.is_some() {
            environment.insert("MINIMAL_CLASSIFIER_COVER".to_owned(), "cgroup2".to_owned());
        }
        environment.extend(env);
        let cwd = match cwd {
            Some(dir) => dir.to_owned(),
            None => config.command_cwd()?,
        };
        let hostname = match &config.hostname {
            Some(name) if name.is_empty() || name.len() > HOST_NAME_MAX || name.contains('\0') => {
                return Err(Refusal::HostName(name.clone()).into());
            }
            other => other.clone(),
        };

        if config.classifier_leaf.is_some() {
            mounts.push(PlannedMount::new(
                crate::classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT,
                Mounted::Cgroup,
            ));
        }

        Ok(Translation {
            leaf: config
                .classifier_leaf
                .as_ref()
                .map(|leaf| leaf.dir().to_path_buf()),
            network,
            mounts,
            trees,
            tree_attachments,
            staged,
            links,
            argv,
            env: environment,
            cwd,
            hostname,
            filter,
            range,
            cpu_shares,
        })
    }
}

/// The kernel's path for `target`, or the refusal that names it.
fn box_path(target: &str) -> Result<BoxPath, Refusal> {
    BoxPath::parse(target.as_bytes()).map_err(|why| Refusal::Path {
        path: target.to_owned(),
        why: format!("{why:?}"),
    })
}

/// Refuses two mounts at one target, and a mount whose mount point the
/// launcher would have to make anywhere but in the box's own root or a
/// tmpfs. Inside a bind (a rootfs directory, a session's home, a work dir,
/// another attachment) the launcher makes nothing: the point must already be in
/// the host directory behind that bind, reached through no link. In `/dev`
/// or `/proc` it is not the launcher's to make.
///
/// The attachments of a session's home and workbench come here already placed
/// ([`place_tree_attachments`]): each at a path that held no link and existed
/// when it was resolved beneath its tree. For them this is a second look by
/// path that can only refuse; the launch itself follows no link on the way
/// to a mount point. For the rest, today's code makes no such point on the
/// daemon's side either: `Sandbox::new` makes mapping targets only in the
/// rootfs, where the bind over them hides them, and any other missing point
/// is left to hakoniwa, which this crate cannot read, so it is refused.
fn check_mount_points(mounts: &[PlannedMount]) -> Result<(), PlanError> {
    let paths = mounts
        .iter()
        .map(|mount| box_path(&mount.target))
        .collect::<Result<Vec<_>, _>>()?;
    for (index, (mount, path)) in mounts.iter().zip(&paths).enumerate() {
        if paths[..index].contains(path) {
            return Err(Refusal::SharedTarget(mount.target.clone()).into());
        }
        let Some(origin) = mount.origin() else {
            continue;
        };
        let holder = mounts
            .iter()
            .zip(&paths)
            .filter(|(_, other)| path.is_strictly_below(other))
            .max_by_key(|(_, other)| other.depth());
        let Some((holder, holder_path)) = holder else {
            continue;
        };
        let file = matches!(mount.what, Mounted::Bind { file: true, .. });
        match &holder.what {
            Mounted::Tmpfs { .. } => {}
            Mounted::Bind { source, .. } => {
                let below = &path.components()[holder_path.components().len()..];
                let mut at = source.clone();
                for (step, component) in below.iter().enumerate() {
                    at.push(OsStr::from_bytes(component));
                    let last = step + 1 == below.len();
                    match fs::symlink_metadata(&at) {
                        Ok(found) if found.file_type().is_symlink() => {
                            return Err(Refusal::MountThroughLink {
                                what: origin.what(),
                                target: mount.target.clone(),
                            }
                            .into());
                        }
                        Ok(found) if found.is_dir() && !(last && file) => {}
                        Ok(found) if last && file && found.is_file() => {}
                        Ok(_) | Err(_) => {
                            return Err(Refusal::MountPointMissing {
                                what: origin.what(),
                                target: mount.target.clone(),
                            }
                            .into());
                        }
                    }
                }
            }
            _ => {
                return Err(Refusal::MountInside {
                    what: origin.what(),
                    target: mount.target.clone(),
                    inside: holder.target.clone(),
                }
                .into());
            }
        }
    }
    Ok(())
}

/// The attachments of a session's trees, opened and placed as the hakoniwa
/// path's box binds them ([`session_bind::bind_all`]), by the daemon and on
/// the host's side of the trees: each as the mount the launcher makes, under
/// the target its mount point resolved to, with its source open.
///
/// The trees are the box's, so no path in one is trusted to be what it was
/// a moment ago. Every source is opened first, once: one in a tree beneath
/// the tree's own directory ([`session_bind::resolve`]), where a relative
/// link that stays in the tree is followed and anything that leaves it is
/// refused; one outside the trees by its host path, which is not the box's.
/// Then, in the order of the mount points, each mount point is resolved the
/// same way, made first when it is missing, and the attachment is planned at the
/// path the kernel gives for what was reached, which holds no link. The
/// launch walks that path without following a link and opens each source's
/// path again only to find the same object, so a link swapped in after
/// this fails the launch and redirects nothing.
///
/// A mount point below another attachment is resolved in that attachment's source,
/// as the box would find it under the mount. Of two attachments that resolve to
/// one place the later stays. What the launcher cannot place as the
/// hakoniwa path does is refused by name ([`Refusal::AttachmentPath`]); what
/// that path's box would fail on is refused in its words
/// ([`Refusal::AttachmentRefused`]).
fn place_tree_attachments(
    trees: &[Tree],
    roots: &[OwnedFd],
    attachments: &[SessionBind],
    staged: &BTreeMap<String, PathBuf>,
) -> Result<Vec<(PlannedMount, OwnedFd)>, PlanError> {
    struct Placed {
        /// The mount point as the attachment names it.
        given: String,
        /// The mount point as it resolved: a path with no link in it.
        placed: String,
        source: OwnedFd,
        /// The source on the host, for a refusal.
        host: PathBuf,
        read_only: bool,
        file: bool,
        /// The earlier attachment this one's mount point lies in, by index.
        inside: Option<usize>,
        /// A later attachment resolved to the same place.
        replaced: bool,
    }
    // A tree, with its directory as [`open_trees`] opened it.
    let tree_of = |mount: &str| {
        trees
            .iter()
            .zip(roots)
            .find(|(tree, _)| tree.mount == mount)
            .map(|(tree, root)| (tree, root.as_fd()))
            .ok_or_else(|| {
                PlanError::Refused(Refusal::AttachmentPath {
                    target: mount.to_owned(),
                    why: "names a tree this session does not have".to_owned(),
                })
            })
    };
    let failed = |attachment: &SessionBind, step: Step, e: io::Error| {
        PlanError::Refused(Refusal::AttachmentRefused {
            what: attachment.failure(step),
            why: session_bind::explain_failure(&attachment.target, e).to_string(),
        })
    };
    let opening = |path: &Path, e: io::Error| {
        PlanError::Sandbox(Error::IO(
            "holding a session tree open for its attachments",
            path.to_path_buf(),
            e,
        ))
    };

    // Every source, before any mount point is made.
    let mut sources = Vec::with_capacity(attachments.len());
    for attachment in attachments {
        let (source, host) = match &attachment.source {
            session_bind::Source::Tree { mount, name, rel } => {
                let (tree, root) = tree_of(mount)?;
                let view = TreeView::of(mount, name);
                let source = session_bind::resolve(root, view, rel)
                    .map_err(|e| failed(attachment, Step::Source, e))?;
                (source, tree.host.join(rel))
            }
            session_bind::Source::Staged { stage } => {
                let host = staged.get(stage).ok_or_else(|| {
                    PlanError::Refused(Refusal::AttachmentPath {
                        target: attachment.target.clone(),
                        why: "has no source".to_owned(),
                    })
                })?;
                (open_source(host, attachment.is_file, true)?, host.clone())
            }
        };
        if !is_kind(source.as_fd(), attachment.is_file)
            .map_err(|e| failed(attachment, Step::Source, e))?
        {
            return Err(Refusal::AttachmentSource {
                host: host.display().to_string(),
                why: if attachment.is_file {
                    "is mapped as a file and is not a regular file"
                } else {
                    "is mapped as a directory and is not one"
                },
            }
            .into());
        }
        sources.push((source, host));
    }

    // Each mount point, in order.
    let mut placed: Vec<Placed> = Vec::with_capacity(attachments.len());
    for (attachment, (source, host)) in attachments.iter().zip(sources) {
        // The attachment this mount point lies in: the deepest placed before it
        // whose own mount point is above this one, and of two at one mount
        // point the later, which is the one the box sees there.
        let inside = placed
            .iter()
            .enumerate()
            .filter(|(_, earlier)| {
                !earlier.replaced && lies_below(&attachment.target, &earlier.given)
            })
            .max_by_key(|(index, earlier)| (earlier.given.len(), *index))
            .map(|(index, _)| index);
        let (tree, root) = tree_of(&attachment.mount)?;
        let view = TreeView::of(&attachment.mount, attachment.name);
        let (anchor, anchored_at, rel, may_make) = match inside {
            None => (
                root.try_clone_to_owned()
                    .map_err(|e| opening(&tree.host, e))?,
                attachment.mount.clone(),
                attachment.rel.clone(),
                true,
            ),
            Some(index) => {
                let holder = &placed[index];
                if holder.file {
                    return Err(failed(
                        attachment,
                        Step::MountPoint,
                        io::Error::from_raw_os_error(libc::ENOTDIR),
                    ));
                }
                let rel = Path::new(&attachment.target)
                    .strip_prefix(&holder.given)
                    .unwrap_or(Path::new(""))
                    .to_path_buf();
                let anchor = holder
                    .source
                    .try_clone()
                    .map_err(|e| failed(attachment, Step::MountPoint, e))?;
                // The box could not make a mount point in an attachment bound
                // read-only before it, and neither does this.
                (anchor, holder.placed.clone(), rel, !holder.read_only)
            }
        };
        let reached = if may_make {
            session_bind::resolve_or_create(anchor.as_fd(), view, &rel, attachment.is_file)
        } else {
            session_bind::resolve(anchor.as_fd(), view, &rel)
        };
        let reached = match reached {
            Ok(reached) => reached,
            // In the box a link in another attachment is read from the tree's
            // mount, where it may stay in the tree and leave that attachment.
            Err(e) if inside.is_some() && session_bind::refusal(&e).is_some() => {
                return Err(Refusal::AttachmentPath {
                    target: attachment.target.clone(),
                    why: "has a mount point that leaves the attachment it lies in through a link \
                          or `..`"
                        .to_owned(),
                }
                .into());
            }
            Err(e) => return Err(failed(attachment, Step::MountPoint, e)),
        };
        let mount_point = |e: io::Error| failed(attachment, Step::MountPoint, e);
        if is_directory(reached.as_fd()).map_err(mount_point)? == attachment.is_file {
            let wrong = if attachment.is_file {
                libc::EISDIR
            } else {
                libc::ENOTDIR
            };
            return Err(mount_point(io::Error::from_raw_os_error(wrong)));
        }
        // Where the kernel says the mount point is, below where the walk
        // began: a path with no link in it.
        let below = path_of(reached.as_fd())
            .and_then(|reached| Ok((reached, path_of(anchor.as_fd())?)))
            .map_err(mount_point)?;
        let Ok(below) = below.0.strip_prefix(&below.1) else {
            return Err(Refusal::AttachmentPath {
                target: attachment.target.clone(),
                why: "has a mount point the kernel does not place below its tree".to_owned(),
            }
            .into());
        };
        let Some(below) = below.to_str() else {
            return Err(Refusal::Path {
                path: attachment.target.clone(),
                why: "its mount point is not valid UTF-8".to_owned(),
            }
            .into());
        };
        let at = if below.is_empty() {
            anchored_at
        } else {
            format!("{anchored_at}/{below}")
        };
        // The attachments this one lies in, the closest first.
        let holders: Vec<usize> =
            std::iter::successors(inside, |&holder| placed[holder].inside).collect();
        for index in 0..placed.len() {
            if placed[index].replaced || holders.contains(&index) && placed[index].placed != at {
                continue;
            }
            let earlier = &placed[index].placed;
            let why = if *earlier == at {
                // The later of two attachments at one place is the one the box
                // sees. An attachment placed inside the earlier one has lost what
                // it was placed in.
                if let Some(orphan) = placed.iter().find(|p| p.inside == Some(index)) {
                    return Err(Refusal::AttachmentPath {
                        target: orphan.given.clone(),
                        why: format!(
                            "lies in the attachment at {}, which a later attachment at the same place \
                             replaces",
                            placed[index].given
                        ),
                    }
                    .into());
                }
                placed[index].replaced = true;
                continue;
            } else if lies_below(&at, earlier) {
                format!(
                    "is reached through a link into the attachment at {}",
                    placed[index].given
                )
            } else if lies_below(earlier, &at) {
                format!(
                    "lands above the attachment at {}, which is placed before it",
                    placed[index].given
                )
            } else {
                continue;
            };
            return Err(Refusal::AttachmentPath {
                target: attachment.target.clone(),
                why,
            }
            .into());
        }
        placed.push(Placed {
            given: attachment.target.clone(),
            placed: at,
            source,
            host,
            read_only: attachment.read_only,
            file: attachment.is_file,
            inside,
            replaced: false,
        });
    }
    Ok(placed
        .into_iter()
        .filter(|attachment| !attachment.replaced)
        .map(|attachment| {
            let mount = PlannedMount::new(
                attachment.placed,
                Mounted::Bind {
                    source: attachment.host,
                    read_only: attachment.read_only,
                    file: attachment.file,
                    origin: Origin::Attachment,
                },
            );
            (mount, attachment.source)
        })
        .collect())
}

/// Each of a session's trees, opened once, in the order of `trees`: as the
/// source of the tree's own bind is opened, a final link followed.
fn open_trees(trees: &[Tree]) -> Result<Vec<OwnedFd>, Error> {
    trees
        .iter()
        .map(|tree| open_source(&tree.host, false, Origin::Home.follows_links()))
        .collect()
}

/// The open directory of the session tree that `mount` binds, when it binds
/// one: the descriptor [`open_trees`] made, which the tree's attachments were
/// placed beneath.
fn tree_root(
    mount: &PlannedMount,
    trees: &[Tree],
    roots: &[OwnedFd],
) -> Result<Option<OwnedFd>, Error> {
    let Mounted::Bind {
        source,
        origin: Origin::Home | Origin::Workbench | Origin::WorkDir,
        ..
    } = &mount.what
    else {
        return Ok(None);
    };
    trees
        .iter()
        .zip(roots)
        .find(|(tree, _)| tree.mount == mount.target && tree.host == *source)
        .map(|(_, root)| {
            root.try_clone()
                .map_err(|e| Error::IO("opening a bind's source", source.clone(), e))
        })
        .transpose()
}

/// Whether the box path `path` lies strictly below the box path `above`.
fn lies_below(path: &str, above: &str) -> bool {
    Path::new(path)
        .strip_prefix(above)
        .is_ok_and(|rest| !rest.as_os_str().is_empty())
}

/// Whether what `fd` names is a directory.
fn is_directory(fd: BorrowedFd<'_>) -> io::Result<bool> {
    Ok(kind_of(fd)? == libc::S_IFDIR)
}

/// Whether `fd` names a regular file when `file` is set and a directory
/// when it is not, as [`open_source`] requires of a host source.
fn is_kind(fd: BorrowedFd<'_>, file: bool) -> io::Result<bool> {
    Ok(kind_of(fd)? == if file { libc::S_IFREG } else { libc::S_IFDIR })
}

/// The file type bits of what `fd` names.
fn kind_of(fd: BorrowedFd<'_>) -> io::Result<libc::mode_t> {
    let mut found = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes one `stat` into memory of that size on this stack.
    if unsafe { libc::fstat(fd.as_raw_fd(), found.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded, so it filled the structure.
    Ok(unsafe { found.assume_init() }.st_mode & libc::S_IFMT)
}

/// The path the kernel gives for what `fd` names: no component of it is a
/// link.
fn path_of(fd: BorrowedFd<'_>) -> io::Result<PathBuf> {
    fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

#[cfg(test)]
thread_local! {
    /// What a test does to the host once a box is translated and before any
    /// of its sources is opened.
    static BEFORE_SOURCES: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A test's change to the host between the translation of a box and the
/// opening of its sources. Nothing outside a test build.
fn before_sources_are_opened() {
    #[cfg(test)]
    if let Some(change) = BEFORE_SOURCES.with(|hook| hook.borrow_mut().take()) {
        change();
    }
}

/// Opens a bind's source, once, with `O_PATH`: what a bind needs of a
/// source is that the daemon can reach it, not that it can read it, so a
/// directory the daemon may search but not list binds here as it does under
/// hakoniwa. Everything the launcher does with the descriptor works on an
/// `O_PATH` one: `fstat`, `dup`, and reading its `/proc/self/fd` link. A
/// directory is opened as a directory; a final link is followed only where
/// `follow` says so (with `O_PATH`, `O_NOFOLLOW` opens the link itself, which
/// the checks below then refuse). Through `libc::open`, never `OpenOptions`:
/// musl's standard library drops `O_PATH` from custom flags.
fn open_source(path: &Path, file: bool, follow: bool) -> Result<OwnedFd, Error> {
    let opening = |e: io::Error| Error::IO("opening a bind's source", path.to_path_buf(), e);
    let name = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| opening(io::Error::new(io::ErrorKind::InvalidInput, e)))?;
    let mut flags = libc::O_PATH | libc::O_CLOEXEC;
    if !file {
        flags |= libc::O_DIRECTORY;
    }
    if !follow {
        flags |= libc::O_NOFOLLOW;
    }
    // SAFETY: open with a NUL-terminated path that outlives the call.
    let fd = unsafe { libc::open(name.as_ptr(), flags) };
    if fd == -1 {
        return Err(opening(io::Error::last_os_error()));
    }
    // SAFETY: open succeeded, so `fd` is an open descriptor nothing else owns.
    let opened = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut found = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes one `stat` into memory of that size on this stack.
    if unsafe { libc::fstat(opened.as_raw_fd(), found.as_mut_ptr()) } == -1 {
        return Err(opening(io::Error::last_os_error()));
    }
    // SAFETY: fstat succeeded, so it filled the structure.
    let kind = unsafe { found.assume_init() }.st_mode & libc::S_IFMT;
    let wanted = if file { libc::S_IFREG } else { libc::S_IFDIR };
    if kind != wanted {
        return Err(opening(io::Error::new(
            io::ErrorKind::InvalidInput,
            if file {
                "a file bind's source is not a regular file"
            } else {
                "a directory bind's source is not a directory"
            },
        )));
    }
    Ok(opened)
}

/// Opens a classifier leaf for the box to be born in: a directory of the
/// unified hierarchy, by `O_PATH`, which `clone3`'s `CLONE_INTO_CGROUP` takes.
fn open_cgroup(leaf: &Path) -> Result<OwnedFd, Error> {
    let opening =
        |e: io::Error| Error::IO("opening the box's classifier leaf", leaf.to_path_buf(), e);
    let name = CString::new(leaf.as_os_str().as_bytes())
        .map_err(|e| opening(io::Error::new(io::ErrorKind::InvalidInput, e)))?;
    // SAFETY: open with a NUL-terminated path that outlives the call.
    let fd = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd == -1 {
        return Err(opening(io::Error::last_os_error()));
    }
    // SAFETY: open succeeded, so `fd` is an open descriptor nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The daemon's file-creation mask, which a box launched by a fork inherits.
fn daemon_umask() -> Result<u32, Error> {
    let status = Path::new("/proc/self/status");
    let reading = |e: io::Error| Error::IO("reading the daemon's umask", status.to_path_buf(), e);
    let text = fs::read_to_string(status).map_err(reading)?;
    text.lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .and_then(|mask| u32::from_str_radix(mask.trim(), 8).ok())
        .ok_or_else(|| reading(io::Error::new(io::ErrorKind::InvalidData, "no Umask line")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClassifierLeaf, Config, SandboxMapped};
    use crate::network::TapSpec;

    /// A daemon with these ids and capabilities, in a user namespace where
    /// `kernel_root` is the uid and the gid that are the kernel's id 0.
    const fn daemon(uid: u32, gid: u32, capabilities: u64, kernel_root: u32) -> DaemonIds {
        DaemonIds {
            uid,
            gid,
            capabilities,
            uid_extents: Vec::new(),
            gid_extents: Vec::new(),
            groups_may_be_cleared: true,
            kernel_root_uid: kernel_root,
            kernel_root_gid: kernel_root,
        }
    }

    /// An ordinary daemon's ids: no capability, and neither id the kernel's.
    static ORDINARY: DaemonIds = daemon(1000, 1000, 0, 0);

    /// An ordinary daemon on an ordinary host.
    const HOST: Host = Host {
        ids: Ok(&ORDINARY),
        cs_build: false,
        systemd: false,
        netns: true,
    };

    /// A sandbox built from `config`, whose rootfs is what `layout` puts in
    /// a tree that starts with `usr/bin`, `usr/lib` and `etc`. Bind it as
    /// `let (_tmp, sandbox)`: the sandbox is then dropped first, while its
    /// listener's socket is still there to wake the listener with.
    fn make_sandbox(config: Config, layout: impl FnOnce(&Path)) -> (tempfile::TempDir, Sandbox) {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path().join("box");
        let synth = base.join("synth");
        fs::create_dir_all(synth.join("usr/bin")).unwrap();
        fs::create_dir_all(synth.join("usr/lib")).unwrap();
        fs::create_dir_all(synth.join("etc")).unwrap();
        layout(&synth);
        (tmp, Sandbox::new(base, config, ()).unwrap())
    }

    fn translate(sandbox: &Sandbox, plan: &NetPlan) -> Result<Translation, PlanError> {
        sandbox.translate(
            plan,
            Wiring::Unheld,
            "probe",
            Vec::new(),
            Vec::new(),
            None,
            &HOST,
        )
    }

    /// The planner's refusal of a box mapped onto this process's own ids,
    /// under this process's own readings, where it refuses one.
    fn ids_refused() -> Option<IdError> {
        let ids = boxlaunch::daemon_ids().unwrap();
        ids.plan(ids.self_mapped(config::BOX_UID, config::BOX_GID))
            .err()
            .map(|refused| refused.0)
    }

    fn refusal(result: Result<Translation, PlanError>) -> Refusal {
        match result {
            Err(PlanError::Refused(refusal)) => refusal,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn mount<'a>(translation: &'a Translation, target: &str) -> Option<&'a Mounted> {
        translation
            .mounts
            .iter()
            .find(|mount| mount.target == target)
            .map(|mount| &mount.what)
    }

    fn links(translation: &Translation) -> Vec<(&str, &str)> {
        translation
            .links
            .iter()
            .map(|(place, text)| (place.as_str(), text.as_str()))
            .collect()
    }

    fn bind(source: PathBuf, read_only: bool, origin: Origin) -> Mounted {
        Mounted::Bind {
            source,
            read_only,
            file: false,
            origin,
        }
    }

    fn mapping(host: &Path, target: &str, is_file: bool) -> common::FsMapping {
        common::FsMapping {
            host_path: host.to_str().unwrap().to_owned(),
            sandbox_path: Some(target.to_owned()),
            read_only: true,
            is_file,
            ..Default::default()
        }
    }

    /// A session's config over a new, empty home and working directory,
    /// with `attachments`. The directories last as long as the first value.
    fn session_config(
        name: &str,
        attachments: Vec<common::FsMapping>,
    ) -> (tempfile::TempDir, Config) {
        let dirs = tempfile::TempDir::new().unwrap();
        let (home, work) = (dirs.path().join("home"), dirs.path().join("work"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&work).unwrap();
        let config = Config::new(name).with_session_dirs_mapped(home, work, attachments);
        (dirs, config)
    }

    /// The attachments of the session's trees as [`place_tree_attachments`] places
    /// them for `sandbox`: each mount, with its source open.
    fn placed(sandbox: &Sandbox) -> Result<Vec<(PlannedMount, OwnedFd)>, PlanError> {
        let t = translate(sandbox, &NetPlan::none())?;
        let roots = open_trees(&t.trees)?;
        place_tree_attachments(&t.trees, &roots, &t.tree_attachments, &t.staged)
    }

    /// The device and inode of what `fd` names.
    fn object(fd: &OwnedFd) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt as _;
        let found = fs::metadata(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
        (found.dev(), found.ino())
    }

    /// The device and inode of what is at `path`, following no last link.
    fn object_at(path: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt as _;
        let found = fs::symlink_metadata(path).unwrap();
        (found.dev(), found.ino())
    }

    /// A session sandbox over a new home and working directory with
    /// `attachments`, which `layout` is given the home to prepare for.
    fn session(
        name: &str,
        layout: impl FnOnce(&Path),
        attachments: impl FnOnce(&Path) -> Vec<common::FsMapping>,
    ) -> (tempfile::TempDir, tempfile::TempDir, Sandbox, PathBuf) {
        let dirs = tempfile::TempDir::new().unwrap();
        let home = dirs.path().join("home");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(dirs.path().join("work")).unwrap();
        layout(&home);
        let config = Config::new(name).with_session_dirs_mapped(
            home.clone(),
            dirs.path().join("work"),
            attachments(&home),
        );
        let (tmp, sandbox) = make_sandbox(config, |_| {});
        (dirs, tmp, sandbox, home)
    }

    fn attachment_refusal(result: Result<Vec<(PlannedMount, OwnedFd)>, PlanError>) -> Refusal {
        match result {
            Err(PlanError::Refused(refusal)) => refusal,
            Err(other) => panic!("expected a refusal, got {other:?}"),
            Ok(placed) => panic!(
                "expected a refusal, got {:?}",
                placed.iter().map(|(mount, _)| mount).collect::<Vec<_>>()
            ),
        }
    }

    #[test]
    fn an_isolated_box_has_the_mounts_new_container_makes() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-isolated"), |synth| {
            fs::write(synth.join("usr/bin/probe"), "").unwrap();
        });
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        let base = sandbox.base_dir.clone();
        let rootfs = sandbox.rootfs();

        assert_eq!(mount(&t, "/dev"), Some(&Mounted::Devices));
        assert_eq!(mount(&t, "/tmp"), Some(&Mounted::Tmpfs { mode: 0o1777 }));
        assert_eq!(mount(&t, "/proc"), Some(&Mounted::Proc));
        assert_eq!(
            mount(&t, "/state"),
            Some(&bind(base.join("state"), false, Origin::State))
        );
        assert_eq!(
            mount(&t, "/run"),
            Some(&bind(base.join("run"), false, Origin::Run))
        );
        assert_eq!(
            mount(&t, "/build"),
            Some(&bind(base.join("build"), false, Origin::Build))
        );
        assert_eq!(
            mount(&t, "/usr"),
            Some(&bind(rootfs.join("usr"), true, Origin::Rootfs))
        );
        assert_eq!(
            mount(&t, "/etc"),
            Some(&bind(rootfs.join("etc"), true, Origin::Rootfs))
        );
        let mut targets: Vec<&str> = t.mounts.iter().map(|m| m.target.as_str()).collect();
        targets.sort_unstable();
        assert_eq!(
            targets,
            [
                "/build", "/dev", "/etc", "/proc", "/run", "/state", "/tmp", "/usr"
            ]
        );
        assert_eq!(
            links(&t),
            [
                ("/bin", "/usr/bin"),
                ("/lib64", "/usr/lib"),
                ("/lib", "/usr/lib")
            ]
        );
        assert_eq!(t.argv, ["/usr/bin/probe"]);
        assert_eq!(t.cwd, "/build");
        assert_eq!(t.env, sandbox.config.command_env());
        assert_eq!(t.hostname, None);
        assert_eq!(t.filter.seal, crate::network::SocketSeal::Full);
    }

    #[test]
    fn links_are_made_exactly_when_the_rootfs_lacks_the_directories() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-links"), |synth| {
            for dir in ["bin", "lib", "lib64"] {
                fs::create_dir_all(synth.join(dir)).unwrap();
            }
        });
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert!(t.links.is_empty(), "{:?}", t.links);
        for dir in ["/bin", "/lib", "/lib64"] {
            assert!(
                matches!(
                    mount(&t, dir),
                    Some(Mounted::Bind {
                        read_only: true,
                        origin: Origin::Rootfs,
                        ..
                    })
                ),
                "{dir}: {:?}",
                mount(&t, dir)
            );
        }
    }

    #[test]
    fn the_callers_environment_and_directory_come_on_top() {
        let config = Config::new("plan-env").with_env_var("FROM_CONFIG", "config");
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let t = sandbox
            .translate(
                &NetPlan::none(),
                Wiring::Unheld,
                "/usr/bin/env",
                vec!["-0".to_owned()],
                vec![
                    ("FROM_CONFIG".to_owned(), "caller".to_owned()),
                    ("TASK".to_owned(), "1".to_owned()),
                ],
                Some("/build/sub"),
                &HOST,
            )
            .unwrap();
        assert_eq!(t.argv, ["/usr/bin/env", "-0"]);
        assert_eq!(t.cwd, "/build/sub");
        assert_eq!(t.env["FROM_CONFIG"], "caller");
        assert_eq!(t.env["TASK"], "1");
        assert_eq!(t.env["IS_SANDBOX"], "1");
    }

    #[test]
    fn a_session_has_its_home_and_workbench_bound_read_write() {
        let dirs = tempfile::TempDir::new().unwrap();
        let (home, working) = (dirs.path().join("home"), dirs.path().join("work"));
        let config = Config::new("plan-session").with_session_dirs(home.clone(), working.clone());
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(mount(&t, "/home"), Some(&bind(home, false, Origin::Home)));
        assert_eq!(
            mount(&t, "/workbench"),
            Some(&bind(working, false, Origin::Workbench))
        );
        assert_eq!(mount(&t, "/build"), None);
        assert_eq!(t.cwd, "/workbench");
    }

    #[test]
    fn a_bound_dir_is_bound_at_its_own_path_inside_the_rootfs_tree() {
        let config = Config::new("plan-bound").with_wd("/work/project", true, Vec::new());
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(
            mount(&t, "/work/project"),
            Some(&bind("/work/project".into(), true, Origin::WorkDir))
        );
        assert_eq!(
            mount(&t, "/work"),
            Some(&bind(sandbox.rootfs().join("work"), true, Origin::Rootfs))
        );
        assert_eq!(t.cwd, "/work/project");
    }

    #[test]
    fn an_attachment_in_the_rootfs_is_bound_over_its_mount_point() {
        let source = tempfile::TempDir::new().unwrap();
        let attachment = mapping(source.path(), "/opt/data", false);
        let (_dirs, config) = session_config("plan-attachment", vec![attachment]);
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(
            mount(&t, "/opt/data"),
            Some(&bind(source.path().to_path_buf(), true, Origin::Attachment))
        );
        assert_eq!(
            mount(&t, "/opt"),
            Some(&bind(sandbox.rootfs().join("opt"), true, Origin::Rootfs))
        );
    }

    /// An attachment source outside the session's trees is read by its host path,
    /// which is not the box's to change: a link there is followed, as
    /// `mount(2)` follows one for the hakoniwa path, and what it names is
    /// what is bound.
    #[test]
    fn a_source_outside_the_trees_is_opened_through_a_link_at_its_path() {
        let dirs = tempfile::TempDir::new().unwrap();
        let (named, other) = (dirs.path().join("named"), dirs.path().join("other"));
        fs::create_dir(&named).unwrap();
        fs::create_dir(&other).unwrap();
        let direct = open_source(&named, false, Origin::Attachment.follows_links()).unwrap();
        assert_eq!(object(&direct), object_at(&named));

        fs::rename(&named, dirs.path().join("named-moved")).unwrap();
        std::os::unix::fs::symlink(&other, &named).unwrap();
        let through = open_source(&named, false, Origin::Attachment.follows_links()).unwrap();
        assert_eq!(object(&through), object_at(&other));
    }

    /// A box bound to a host directory has that directory for its tree. A
    /// attachment that lands outside it is bound by its host path, as a
    /// session's is; one that lands in it is placed beneath it.
    #[test]
    fn a_bound_boxs_attachments_are_split_at_its_work_dir() {
        let dirs = tempfile::TempDir::new().unwrap();
        let (work, source) = (dirs.path().join("work"), dirs.path().join("source"));
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&source).unwrap();
        let inside = format!("{}/data", work.display());
        let config = Config::new("plan-attachment-bound").with_wd(
            work.clone(),
            false,
            vec![
                mapping(&source, "/opt/data", false),
                mapping(&source, &inside, false),
            ],
        );
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(
            mount(&t, "/opt/data"),
            Some(&bind(source.clone(), true, Origin::Attachment))
        );
        assert_eq!(mount(&t, &inside), None);
        let placed = placed(&sandbox).unwrap();
        assert_eq!(placed.len(), 1);
        assert_eq!(placed[0].0.target, inside);
        assert!(work.join("data").is_dir());
    }

    /// An attachment read from the work dir lands in the work dir or is refused,
    /// as one read from a session's tree is.
    #[test]
    fn an_attachment_read_from_the_work_dir_must_land_in_it() {
        let dirs = tempfile::TempDir::new().unwrap();
        let work = dirs.path().join("work");
        fs::create_dir_all(work.join("kept")).unwrap();
        let config = Config::new("plan-attachment-leaves").with_wd(
            work.clone(),
            false,
            vec![mapping(&work.join("kept"), "/opt/kept", false)],
        );
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let refused = format!("{:?}", translate(&sandbox, &NetPlan::none()).err());
        assert!(
            refused.contains(session_bind::LANDS_OUTSIDE_THE_WORK_DIR),
            "{refused}"
        );
    }

    #[test]
    fn a_rootfs_directory_another_mount_covers_is_left_out() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-covered"), |synth| {
            for dir in ["tmp", "run", "state", "dev", "proc"] {
                fs::create_dir_all(synth.join(dir)).unwrap();
            }
        });
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        for (target, what) in [
            ("/tmp", Mounted::Tmpfs { mode: 0o1777 }),
            ("/dev", Mounted::Devices),
            ("/proc", Mounted::Proc),
        ] {
            let at: Vec<_> = t.mounts.iter().filter(|m| m.target == target).collect();
            assert_eq!(at.len(), 1, "{target}: {at:?}");
            assert_eq!(at[0].what, what);
        }
    }

    /// A daemon whose boxes the planner will not map onto its own ids gives
    /// a box the range of ids of its slot, where the planner plans that
    /// range. A box with no slot, a slot with no range or a range the daemon
    /// may not write is refused, and a daemon whose own ids are planned
    /// gives no range.
    #[test]
    fn a_box_with_a_slot_has_the_range_of_ids_of_its_slot() {
        const CAP_SETGID: u64 = 1 << 6;
        const CAP_SETUID: u64 = 1 << 7;
        static ROOT_WITH_NO_MAP: DaemonIds = daemon(0, 0, u64::MAX, 0);
        let every_id = vec![boxplan::ids::Extent {
            first: 0,
            count: u32::MAX,
        }];
        let root: &'static DaemonIds = Box::leak(Box::new(DaemonIds {
            uid_extents: every_id.clone(),
            gid_extents: every_id,
            ..daemon(0, 0, CAP_SETUID | CAP_SETGID, 0)
        }));
        let translate = |slot: Option<u32>, ids: &'static DaemonIds| {
            let config = Config::new("plan-slot");
            let config = match slot {
                Some(slot) => config.with_id_slot(unheld(slot)),
                None => config,
            };
            let (_tmp, sandbox) = make_sandbox(config, |_| {});
            let host = Host {
                ids: Ok(ids),
                ..HOST
            };
            sandbox.translate(
                &NetPlan::none(),
                Wiring::Unheld,
                "probe",
                vec![],
                vec![],
                None,
                &host,
            )
        };
        assert_eq!(
            translate(Some(3), root).unwrap().range,
            boxplan::ids::range_of_slot(3)
        );
        assert_eq!(translate(Some(3), &ORDINARY).unwrap().range, None);
        assert_eq!(
            refusal(translate(None, root)),
            Refusal::Ids(IdError::SelfMappedUidIsRoot)
        );
        assert_eq!(
            refusal(translate(Some(boxplan::ids::RANGE_SLOTS), root)),
            Refusal::Ids(IdError::SelfMappedUidIsRoot)
        );
        assert_eq!(
            refusal(translate(Some(3), &ROOT_WITH_NO_MAP)),
            Refusal::Ids(IdError::RangeOutsideUidMap)
        );
    }

    /// The planner decides which daemon's boxes map onto its own ids, from
    /// the daemon's readings of the kernel: the id that is the kernel's id
    /// 0, whatever its number, and `CAP_SETFCAP` for a line onto uid 0.
    #[test]
    fn a_daemon_whose_ids_the_planner_refuses_is_refused() {
        const CAP_SETFCAP: u64 = 1 << 31;
        static KERNEL_ROOT: DaemonIds = daemon(0, 0, u64::MAX, 0);
        static KERNEL_ROOT_GROUP: DaemonIds = daemon(1000, 0, 0, 0);
        static KERNEL_ROOT_BY_ANOTHER_NUMBER: DaemonIds = daemon(5, 5, 0, 5);
        static OVERFLOW: DaemonIds = daemon(65534, 65534, 0, 65534);
        static NAMESPACE_ROOT: DaemonIds = daemon(0, 0, !CAP_SETFCAP, 65534);
        static NAMESPACE_ROOT_WITH_SETFCAP: DaemonIds = daemon(0, 0, CAP_SETFCAP, 65534);
        static UNREAD: Unread = Unread {
            path: "/proc/self/uid_map",
            why: String::new(),
        };

        let (_tmp, sandbox) = make_sandbox(Config::new("plan-root"), |_| {});
        let translate = |ids| {
            let host = Host { ids, ..HOST };
            sandbox.translate(
                &NetPlan::none(),
                Wiring::Unheld,
                "probe",
                vec![],
                vec![],
                None,
                &host,
            )
        };
        for (ids, refused) in [
            (&KERNEL_ROOT, IdError::SelfMappedUidIsRoot),
            (&KERNEL_ROOT_GROUP, IdError::SelfMappedGidIsRoot),
            (&KERNEL_ROOT_BY_ANOTHER_NUMBER, IdError::SelfMappedUidIsRoot),
            (&OVERFLOW, IdError::SelfMappedUidIsRoot),
            (&NAMESPACE_ROOT, IdError::SelfMappedRootNeedsSetFcap),
        ] {
            assert_eq!(
                refusal(translate(Ok(ids))),
                Refusal::Ids(refused),
                "{ids:?}"
            );
        }
        assert!(translate(Ok(&NAMESPACE_ROOT_WITH_SETFCAP)).is_ok());
        let unread = refusal(translate(Err(&UNREAD)));
        assert_eq!(unread, Refusal::Unread(UNREAD.clone()));
        assert!(
            unread.to_string().contains("/proc/self/uid_map"),
            "{unread}"
        );
    }

    /// A box in a classifier leaf is born in it, sees its own cgroup
    /// read-only where a runtime looks, and is told the cover it has.
    #[test]
    fn a_box_in_a_classifier_leaf_sees_its_own_cgroup() {
        let dir = "/sys/fs/cgroup/minimald.slice/boxes/allow/b1";
        let leaf = ClassifierLeaf::new(dir);
        let (_tmp, sandbox) =
            make_sandbox(Config::new("plan-leaf").with_classifier_leaf(leaf), |_| {});
        let t = translate(&sandbox, &NetPlan::host()).unwrap();
        assert_eq!(t.leaf.as_deref(), Some(Path::new(dir)));
        assert_eq!(mount(&t, "/sys/fs/cgroup"), Some(&Mounted::Cgroup));
        assert_eq!(t.env["MINIMAL_CLASSIFIER_COVER"], "cgroup2");
        let (_tmp_none, plain) = make_sandbox(Config::new("plan-no-leaf"), |_| {});
        let none = translate(&plain, &NetPlan::none()).unwrap();
        assert_eq!(none.leaf, None);
        assert_eq!(mount(&none, "/sys/fs/cgroup"), None);
        assert!(!none.env.contains_key("MINIMAL_CLASSIFIER_COVER"));
    }

    #[test]
    fn a_forced_cover_fallback_is_refused() {
        let leaf = ClassifierLeaf::new("/sys/fs/cgroup/minimald.slice/boxes/allow/b1");
        let config = Config::new("plan-leaf-forced")
            .with_classifier_leaf(leaf)
            .with_forced_cover_fallback();
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        assert_eq!(
            refusal(translate(&sandbox, &NetPlan::host())),
            Refusal::ForcedCoverFallback
        );
    }

    #[test]
    fn a_cpu_weight_is_planned_where_new_container_would_apply_it() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-weight").with_cpu_weight(160), |_| {});
        let systemd = Host {
            systemd: true,
            ..HOST
        };
        let result = sandbox.translate(
            &NetPlan::none(),
            Wiring::Unheld,
            "probe",
            vec![],
            vec![],
            None,
            &systemd,
        );
        assert_eq!(result.expect("planned").cpu_shares, Some(160));
        // Without systemd `new_container` applies no weight, and neither does
        // the launch.
        assert_eq!(
            translate(&sandbox, &NetPlan::none())
                .expect("planned")
                .cpu_shares,
            None
        );
    }

    #[test]
    fn the_confidential_space_bundle_is_refused() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-cs"), |_| {});
        let cs = Host {
            cs_build: true,
            ..HOST
        };
        let result = sandbox.translate(
            &NetPlan::none(),
            Wiring::Unheld,
            "probe",
            vec![],
            vec![],
            None,
            &cs,
        );
        assert_eq!(refusal(result), Refusal::ConfidentialSpaceBuild);
    }

    #[test]
    fn the_hosts_paths_are_bound_read_only_where_new_container_binds_them() {
        let host = tempfile::TempDir::new().unwrap();
        let (deep, program) = (host.path().join("trust"), host.path().join("program"));
        fs::create_dir_all(&deep).unwrap();
        fs::write(&program, "").unwrap();
        let config = Config::new("plan-host-paths")
            .with_read_only_host_paths(["/usr".into(), deep.clone(), host.path().join("absent")])
            .with_read_only_file(&program, "/fetcher");
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        // Over the rootfs's directory of the same name, which is left out.
        assert_eq!(
            mount(&t, "/usr"),
            Some(&bind("/usr".into(), true, Origin::Host))
        );
        assert_eq!(
            mount(&t, deep.to_str().unwrap()),
            Some(&bind(deep.clone(), true, Origin::Host))
        );
        assert!(
            sandbox
                .rootfs()
                .join(deep.strip_prefix("/").unwrap())
                .is_dir()
        );
        assert_eq!(
            mount(&t, "/fetcher"),
            Some(&Mounted::Bind {
                source: program,
                read_only: true,
                file: true,
                origin: Origin::Host,
            })
        );
        assert!(
            !t.mounts
                .iter()
                .any(|mount| mount.target.ends_with("/absent"))
        );
    }

    #[test]
    fn a_host_path_at_a_links_name_takes_the_links_place() {
        let config = |name: &str| Config::new(name).with_read_only_host_paths(["/bin".into()]);
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-host-nolink"), |_| {});
        let linked = translate(&sandbox, &NetPlan::none()).unwrap();
        assert!(linked.links.iter().any(|(place, _)| place == "/bin"));
        let (_tmp, sandbox) = make_sandbox(config("plan-host-link"), |_| {});
        let bound = translate(&sandbox, &NetPlan::none()).unwrap();
        assert!(!bound.links.iter().any(|(place, _)| place == "/bin"));
        assert_eq!(
            mount(&bound, "/bin"),
            Some(&bind("/bin".into(), true, Origin::Host))
        );
    }

    #[test]
    fn an_isolated_network_with_no_tap_is_refused() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-net"), |_| {});
        let tap = TapSpec {
            address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            netmask: std::net::Ipv4Addr::new(255, 255, 0, 0),
            gateway: std::net::Ipv4Addr::new(100, 64, 0, 1),
            mtu: 1500,
        };
        assert_eq!(
            refusal(translate(&sandbox, &NetPlan::isolated())),
            Refusal::Network("isolated".to_owned())
        );
        // A tap the launch builds is the own-address box the launcher makes.
        let t = translate(&sandbox, &NetPlan::isolated_with_tap(tap)).unwrap();
        assert_eq!(t.network, BoxNetwork::OwnIp(tap));
        assert_eq!(t.filter.seal, crate::network::SocketSeal::ConfinedFamilies);
    }

    /// A host-address box shares the daemon's network, sealed as hakoniwa's
    /// is: the confined families, never the `none` seal.
    #[test]
    fn a_host_address_box_shares_the_daemons_network() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-host"), |_| {});
        let t = translate(&sandbox, &NetPlan::host()).unwrap();
        assert_eq!(t.network, BoxNetwork::Host);
        assert_eq!(t.filter.seal, crate::network::SocketSeal::ConfinedFamilies);
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(t.network, BoxNetwork::None);
    }

    /// A plan that fails at the rootfs's `/etc/hosts` leaves the resolver
    /// file as it found it.
    #[test]
    fn a_plan_that_fails_at_its_hosts_file_leaves_the_resolver() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-etc-order"), |_| {});
        let etc = sandbox.rootfs().join("etc");
        fs::create_dir_all(etc.join("hosts")).unwrap();
        fs::write(etc.join("resolv.conf"), "nameserver 192.0.2.1\n").unwrap();
        let plan = NetPlan::none()
            .with_resolver(crate::network::Resolver::Nameservers(vec![
                "198.51.100.7".parse().unwrap(),
            ]))
            .with_hosts_entry("peer", "192.0.2.9".parse().unwrap());
        let result = sandbox.boxlaunch_spec(
            &plan,
            "probe",
            [""; 0],
            [("", ""); 0],
            None,
            BoxStreams::Null,
        );
        if let Some(refused) = ids_refused() {
            assert!(
                matches!(result, Err(PlanError::Refused(Refusal::Ids(error))) if error == refused),
                "a daemon whose ids the planner refuses is refused first"
            );
            return;
        }
        assert!(
            matches!(
                result,
                Err(PlanError::Sandbox(Error::IO("reading /etc/hosts", ..)))
            ),
            "{result:?}"
        );
        assert_eq!(
            fs::read_to_string(etc.join("resolv.conf")).unwrap(),
            "nameserver 192.0.2.1\n"
        );
    }

    /// The box end of a terminal the daemon made is planned as the box's
    /// streams; the master end, the daemon's own, is refused by the launcher.
    #[test]
    fn a_terminal_the_daemon_made_is_planned_by_its_box_end() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-given-tty"), |_| {});
        let plan = |end: OwnedFd| {
            sandbox.boxlaunch_spec(
                &NetPlan::none(),
                "probe",
                [""; 0],
                [("", ""); 0],
                None,
                BoxStreams::GivenTerminal {
                    end,
                    output: None,
                    error: None,
                },
            )
        };
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: both out-pointers are valid; the name, termios and window
        // pointers may be null.
        let opened = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "{}", io::Error::last_os_error());
        // SAFETY: openpty succeeded, so both are open descriptors this test
        // owns and nothing else closes.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        if let Some(refused) = ids_refused() {
            assert!(
                matches!(plan(slave), Err(PlanError::Refused(Refusal::Ids(error))) if error == refused),
                "a daemon whose ids the planner refuses is refused first"
            );
            return;
        }
        let planned = plan(slave).unwrap();
        assert_eq!(planned.argv(), ["probe"]);
        assert!(
            matches!(plan(master), Err(PlanError::Sandbox(_))),
            "a master is not a box end"
        );
    }

    /// A session attachment as mctx makes one: its source lies in the home, and
    /// it is retargeted to the same place under `/home`, so its mount point
    /// is its own source.
    #[test]
    fn an_attachment_in_the_session_home_over_its_own_source_is_bound() {
        let (_dirs, _tmp, sandbox, home) = session(
            "plan-attachment-home",
            |home| fs::create_dir_all(home.join(".config/app")).unwrap(),
            |home| {
                vec![mapping(
                    &home.join(".config/app"),
                    "/home/.config/app",
                    false,
                )]
            },
        );
        let app = home.join(".config/app");
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        // The home is the box's: an attachment in it is no mount of the
        // translation, which opens nothing.
        assert_eq!(mount(&t, "/home/.config/app"), None);
        assert_eq!(mount(&t, "/home"), Some(&bind(home, false, Origin::Home)));
        let placed = placed(&sandbox).unwrap();
        let [(mount, source)] = placed.as_slice() else {
            panic!("{placed:?}");
        };
        assert_eq!(
            *mount,
            PlannedMount::new(
                "/home/.config/app",
                bind(app.clone(), true, Origin::Attachment)
            )
        );
        assert_eq!(object(source), object_at(&app));
    }

    /// A tree is opened once. Its attachments are read beneath what was opened,
    /// and its own bind is made from it: another directory put at the
    /// tree's host path afterwards is read by neither.
    #[test]
    fn a_tree_s_attachments_are_read_beneath_the_directory_opened_for_it() {
        let (dirs, _tmp, sandbox, home) = session(
            "plan-attachment-one-root",
            |home| {
                fs::create_dir_all(home.join("notes-src")).unwrap();
                fs::create_dir_all(home.join("notes")).unwrap();
            },
            |home| vec![mapping(&home.join("notes-src"), "/home/notes", false)],
        );
        let source = object_at(&home.join("notes-src"));
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        let roots = open_trees(&t.trees).unwrap();

        let moved = dirs.path().join("home-moved");
        fs::rename(&home, &moved).unwrap();
        fs::create_dir_all(home.join("notes-src")).unwrap();
        fs::create_dir_all(home.join("notes")).unwrap();

        let placed =
            place_tree_attachments(&t.trees, &roots, &t.tree_attachments, &t.staged).unwrap();
        let [(_, opened)] = placed.as_slice() else {
            panic!("{placed:?}");
        };
        assert_eq!(object(opened), source);
        assert_ne!(object(opened), object_at(&home.join("notes-src")));

        let of = |target: &str| {
            t.mounts
                .iter()
                .find(|mount| mount.target == target)
                .unwrap()
        };
        let bound = tree_root(of("/home"), &t.trees, &roots)
            .unwrap()
            .expect("the home is a tree");
        assert_eq!(object(&bound), object_at(&moved));
        assert!(tree_root(of("/state"), &t.trees, &roots).unwrap().is_none());
    }

    /// The hakoniwa path's box makes a missing mount point beneath its tree;
    /// so does the plan, on the host's side of the tree.
    #[test]
    fn a_missing_mount_point_in_the_session_home_is_made_in_the_home() {
        let outside = tempfile::TempDir::new().unwrap();
        let (_dirs, _tmp, sandbox, home) = session(
            "plan-attachment-home-missing",
            |_| {},
            |_| vec![mapping(outside.path(), "/home/.config/app", false)],
        );
        let placed = placed(&sandbox).unwrap();
        let [(mount, source)] = placed.as_slice() else {
            panic!("{placed:?}");
        };
        assert_eq!(mount.target, "/home/.config/app");
        assert_eq!(object(source), object_at(outside.path()));
        assert!(home.join(".config/app").is_dir());
    }

    /// A mount point reached through a link out of the home is refused as
    /// the hakoniwa path's box refuses it, in its words; nothing is made
    /// where the link points.
    #[test]
    fn a_mount_point_through_a_link_out_of_the_home_is_refused() {
        let elsewhere = tempfile::TempDir::new().unwrap();
        let source = tempfile::TempDir::new().unwrap();
        let (_dirs, _tmp, sandbox, _home) = session(
            "plan-attachment-home-link",
            |home| std::os::unix::fs::symlink(elsewhere.path(), home.join(".config")).unwrap(),
            |_| vec![mapping(source.path(), "/home/.config/app", false)],
        );
        let Refusal::AttachmentRefused { what, why } = attachment_refusal(placed(&sandbox)) else {
            panic!("not refused in the box's words");
        };
        assert_eq!(
            what,
            "placing the attachment from outside the session at `/home/.config/app`"
        );
        assert!(why.contains("~/.config"), "{why}");
        assert!(!elsewhere.path().join("app").exists());
    }

    /// A source that leaves its tree is refused, whichever way it leaves: a
    /// link that climbs out, an absolute link, a `..` in the path.
    #[test]
    fn a_source_that_leaves_the_home_is_refused() {
        let outside = tempfile::TempDir::new().unwrap();
        fs::create_dir(outside.path().join("secret")).unwrap();
        type Way<'a> = Box<dyn Fn(&Path) -> PathBuf + 'a>;
        let ways: [(&str, Way<'_>); 3] = [
            (
                "climbing",
                Box::new(|home: &Path| {
                    std::os::unix::fs::symlink("../../../../../../..", home.join("up")).unwrap();
                    home.join("up")
                }),
            ),
            (
                "absolute",
                Box::new(|home: &Path| {
                    std::os::unix::fs::symlink(outside.path().join("secret"), home.join("abs"))
                        .unwrap();
                    home.join("abs")
                }),
            ),
            ("dotdot", Box::new(|home: &Path| home.join("x/../../work"))),
        ];
        for (way, make) in ways {
            let made = std::cell::RefCell::new(PathBuf::new());
            let (_dirs, _tmp, sandbox, _home) = session(
                &format!("plan-attachment-leaves-{way}"),
                |home| {
                    fs::create_dir_all(home.join("x")).unwrap();
                    fs::create_dir_all(home.join("target")).unwrap();
                    *made.borrow_mut() = make(home);
                },
                |_| vec![mapping(&made.borrow(), "/home/target", false)],
            );
            let Refusal::AttachmentRefused { what, why } = attachment_refusal(placed(&sandbox))
            else {
                panic!("{way}: not refused in the box's words");
            };
            assert_eq!(
                what, "reading the attachment for `/home/target` from the session's home",
                "{way}"
            );
            assert!(why.contains("home"), "{way}: {why}");
        }
    }

    /// A stow link in the home, relative and climbing above its own
    /// directory, is followed: the attachment is read from what it names and
    /// placed at the path that holds no link.
    #[test]
    fn a_stow_link_that_stays_in_the_home_is_followed() {
        let (_dirs, _tmp, sandbox, home) = session(
            "plan-attachment-stow",
            |home| {
                fs::create_dir_all(home.join("dotfiles/nvim/.config/nvim")).unwrap();
                fs::create_dir_all(home.join(".config")).unwrap();
                std::os::unix::fs::symlink(
                    "../dotfiles/nvim/.config/nvim",
                    home.join(".config/nvim"),
                )
                .unwrap();
            },
            |home| {
                vec![mapping(
                    &home.join(".config/nvim"),
                    "/home/.config/nvim",
                    false,
                )]
            },
        );
        let placed = placed(&sandbox).unwrap();
        let [(mount, source)] = placed.as_slice() else {
            panic!("{placed:?}");
        };
        assert_eq!(mount.target, "/home/dotfiles/nvim/.config/nvim");
        assert_eq!(
            object(source),
            object_at(&home.join("dotfiles/nvim/.config/nvim"))
        );
    }

    /// A dangling link that stays in the home gets its target made in the
    /// home, and the attachment is placed there.
    #[test]
    fn a_dangling_link_in_the_home_gets_its_target_made_in_the_home() {
        let outside = tempfile::TempDir::new().unwrap();
        let (_dirs, _tmp, sandbox, home) = session(
            "plan-attachment-dangling",
            |home| std::os::unix::fs::symlink("real/deep", home.join("link")).unwrap(),
            |_| vec![mapping(outside.path(), "/home/link", false)],
        );
        let placed = placed(&sandbox).unwrap();
        assert_eq!(placed[0].0.target, "/home/real/deep");
        assert!(home.join("real/deep").is_dir());
    }

    /// `~/a` and `~/a/b`: both sources are the home's own, opened before
    /// either is placed, and the inner mount point is the outer source's.
    #[test]
    fn an_attachment_nested_in_another_is_read_from_the_home_and_placed_in_the_outer() {
        let (_dirs, _tmp, sandbox, home) = session(
            "plan-attachment-nested-home",
            |home| fs::create_dir_all(home.join("a/b")).unwrap(),
            |home| {
                vec![
                    mapping(&home.join("a/b"), "/home/a/b", false),
                    mapping(&home.join("a"), "/home/a", false),
                ]
            },
        );
        let placed = placed(&sandbox).unwrap();
        let targets: Vec<&str> = placed.iter().map(|(m, _)| m.target.as_str()).collect();
        assert_eq!(targets, ["/home/a", "/home/a/b"]);
        assert_eq!(object(&placed[0].1), object_at(&home.join("a")));
        assert_eq!(object(&placed[1].1), object_at(&home.join("a/b")));
    }

    /// `~/a`, `~/a/b` and `~/a/b/c`: each is placed in the one that holds
    /// it, and the outermost is no conflict for the innermost.
    #[test]
    fn an_attachment_three_attachments_deep_is_placed_in_the_one_that_holds_it() {
        let (_dirs, _tmp, sandbox, home) = session(
            "plan-attachment-nested-thrice",
            |home| fs::create_dir_all(home.join("a/b/c")).unwrap(),
            |home| {
                vec![
                    mapping(&home.join("a"), "/home/a", false),
                    mapping(&home.join("a/b"), "/home/a/b", false),
                    mapping(&home.join("a/b/c"), "/home/a/b/c", false),
                ]
            },
        );
        let placed = placed(&sandbox).unwrap();
        let targets: Vec<&str> = placed.iter().map(|(m, _)| m.target.as_str()).collect();
        assert_eq!(targets, ["/home/a", "/home/a/b", "/home/a/b/c"]);
        assert_eq!(object(&placed[2].1), object_at(&home.join("a/b/c")));
    }

    /// A mount point missing in an attachment bound read-only is not made: the
    /// box could not make it there either.
    #[test]
    fn a_mount_point_missing_in_a_read_only_attachment_is_refused() {
        let outer = tempfile::TempDir::new().unwrap();
        let inner = tempfile::TempDir::new().unwrap();
        let (_dirs, _tmp, sandbox, _home) = session(
            "plan-attachment-nested-ro",
            |home| fs::create_dir_all(home.join("a")).unwrap(),
            |_| {
                vec![
                    mapping(outer.path(), "/home/a", false),
                    mapping(inner.path(), "/home/a/b", false),
                ]
            },
        );
        let Refusal::AttachmentRefused { what, .. } = attachment_refusal(placed(&sandbox)) else {
            panic!("not refused in the box's words");
        };
        assert_eq!(
            what,
            "placing the attachment from outside the session at `/home/a/b`"
        );
        assert!(!outer.path().join("b").exists());
    }

    /// Of two attachments at one place the later is the one the box sees,
    /// whether they name the place the same way or through a link.
    #[test]
    fn of_two_attachments_at_one_place_the_later_stays() {
        let (_dirs, _tmp, sandbox, home) = session(
            "plan-attachment-twice-home",
            |home| {
                for dir in ["one", "two", "three", "dup", "real"] {
                    fs::create_dir_all(home.join(dir)).unwrap();
                }
                std::os::unix::fs::symlink("real", home.join("alias")).unwrap();
            },
            |home| {
                vec![
                    mapping(&home.join("one"), "/home/dup", false),
                    mapping(&home.join("two"), "/home/dup", false),
                    mapping(&home.join("one"), "/home/real", false),
                    mapping(&home.join("three"), "/home/alias", false),
                ]
            },
        );
        let placed = placed(&sandbox).unwrap();
        let seen: Vec<(&str, (u64, u64))> = placed
            .iter()
            .map(|(m, source)| (m.target.as_str(), object(source)))
            .collect();
        // Sorted by the mount point as written, `/home/alias` is before
        // `/home/real`, so `/home/real`'s own attachment is the later of the two.
        assert_eq!(
            seen,
            [
                ("/home/dup", object_at(&home.join("two"))),
                ("/home/real", object_at(&home.join("one"))),
            ]
        );
    }

    /// An attachment read from the home lands in the home or the workbench, or
    /// the box is refused as `new_container` refuses it.
    #[test]
    fn an_attachment_read_from_the_home_that_lands_outside_the_trees_is_refused() {
        let (_dirs, _tmp, sandbox, _home) = session(
            "plan-attachment-out",
            |home| fs::create_dir_all(home.join("x")).unwrap(),
            |home| vec![mapping(&home.join("x"), "/opt/x", false)],
        );
        match translate(&sandbox, &NetPlan::none()) {
            Err(PlanError::Sandbox(e)) => {
                let said = format!("{e:?}");
                assert!(
                    said.contains("must land in the home or workbench"),
                    "{said}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_attachment_inside_another_attachment_is_bound_where_its_point_exists() {
        let outer = tempfile::TempDir::new().unwrap();
        let inner = tempfile::TempDir::new().unwrap();
        let attachments = |outer: &Path, inner: &Path| {
            vec![
                mapping(outer, "/opt/outer", false),
                mapping(inner, "/opt/outer/inner", false),
            ]
        };
        let (_dirs, config) = session_config(
            "plan-attachment-nested",
            attachments(outer.path(), inner.path()),
        );
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        assert_eq!(
            refusal(translate(&sandbox, &NetPlan::none())),
            Refusal::MountPointMissing {
                what: "an attachment",
                target: "/opt/outer/inner".to_owned(),
            }
        );
        fs::create_dir(outer.path().join("inner")).unwrap();
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(
            mount(&t, "/opt/outer/inner"),
            Some(&bind(inner.path().to_path_buf(), true, Origin::Attachment))
        );
    }

    #[test]
    fn an_attachment_inside_proc_is_refused() {
        let source = tempfile::TempDir::new().unwrap();
        let (_dirs, config) = session_config(
            "plan-attachment-proc",
            vec![mapping(source.path(), "/proc/sys/x", false)],
        );
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        assert_eq!(
            refusal(translate(&sandbox, &NetPlan::none())),
            Refusal::MountInside {
                what: "an attachment",
                target: "/proc/sys/x".to_owned(),
                inside: "/proc".to_owned(),
            }
        );
    }

    #[test]
    fn a_network_provider_is_refused() {
        let config = Config::new("plan-provider").with_network(
            std::sync::Arc::new(NetPlan::none()) as std::sync::Arc<dyn crate::Network>,
        );
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        assert_eq!(
            refusal(translate(&sandbox, &NetPlan::none())),
            Refusal::NetworkProvider
        );
        // The bare-plan entry point refuses it too, after a daemon whose ids
        // the planner refuses.
        let result = sandbox.boxlaunch_spec(
            &NetPlan::none(),
            "probe",
            Vec::<String>::new(),
            Vec::<(String, String)>::new(),
            None,
            BoxStreams::Pipes,
        );
        let expected = ids_refused().map_or(Refusal::NetworkProvider, Refusal::Ids);
        assert!(
            matches!(&result, Err(PlanError::Refused(refusal)) if *refusal == expected),
            "{result:?}"
        );
    }

    /// A launch of `provider` under `plan`, `owed: false` so its drop
    /// releases nothing.
    fn launch_of(provider: &std::sync::Arc<dyn crate::Network>, plan: NetPlan) -> PlannedLaunch {
        PlannedLaunch {
            network: std::sync::Arc::clone(provider),
            plan,
            owed: false,
        }
    }

    /// A caller that holds the provider's planned launch wires it after the
    /// spawn, so the provider is no refusal: the box is planned under the
    /// launch's plan, as the bare-plan path plans it.
    #[test]
    fn a_network_provider_whose_launch_the_caller_holds_is_planned() {
        let provider = std::sync::Arc::new(NetPlan::none()) as std::sync::Arc<dyn crate::Network>;
        let config = Config::new("plan-provider-held").with_network(provider.clone());
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let t = sandbox
            .translate(
                &NetPlan::host(),
                Wiring::Caller,
                "probe",
                vec![],
                vec![],
                None,
                &HOST,
            )
            .unwrap();
        assert_eq!(t.network, BoxNetwork::Host);
        let result = sandbox.boxlaunch_spec_attaching(
            &launch_of(&provider, NetPlan::none()),
            "probe",
            ["one"],
            [("TASK", "1")],
            None,
            BoxStreams::Pipes,
        );
        if let Some(refused) = ids_refused() {
            assert!(
                matches!(result, Err(PlanError::Refused(Refusal::Ids(error))) if error == refused),
                "{result:?}"
            );
            return;
        }
        assert_eq!(result.unwrap().argv(), ["probe", "one"]);
    }

    /// An isolated plan with no tap is an own-address box whose tap the
    /// provider moves in after the spawn. A caller that holds the provider's
    /// launch gets the box, held at its gate; without one the plan is
    /// refused, as `an_isolated_network_with_no_tap_is_refused` has it.
    #[test]
    fn a_box_whose_tap_the_provider_moves_in_is_planned_held_at_its_gate() {
        let provider = std::sync::Arc::new(NetPlan::none()) as std::sync::Arc<dyn crate::Network>;
        let config = Config::new("plan-moved-in").with_network(provider.clone());
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let t = sandbox
            .translate(
                &NetPlan::isolated(),
                Wiring::Caller,
                "probe",
                vec![],
                vec![],
                None,
                &HOST,
            )
            .unwrap();
        assert_eq!(t.network, BoxNetwork::MovedIn);
        assert_eq!(t.filter.seal, crate::network::SocketSeal::ConfinedFamilies);
        assert_eq!(
            refusal(translate(&sandbox, &NetPlan::isolated())),
            Refusal::NetworkProvider
        );

        let result = sandbox.boxlaunch_spec_attaching(
            &launch_of(&provider, NetPlan::isolated()),
            "probe",
            Vec::<String>::new(),
            Vec::<(String, String)>::new(),
            None,
            BoxStreams::Pipes,
        );
        if let Some(refused) = ids_refused() {
            assert!(
                matches!(result, Err(PlanError::Refused(Refusal::Ids(error))) if error == refused),
                "{result:?}"
            );
            return;
        }
        assert!(result.unwrap().tap_is_moved_in());
        let on_the_host = sandbox
            .boxlaunch_spec_attaching(
                &launch_of(&provider, NetPlan::host()),
                "probe",
                Vec::<String>::new(),
                Vec::<(String, String)>::new(),
                None,
                BoxStreams::Pipes,
            )
            .unwrap();
        assert!(!on_the_host.tap_is_moved_in());
    }

    /// A caller that holds the launch of a provider the sandbox was not
    /// given, as the daemon holds its own, is planned the same: the attach
    /// it holds is the one that moves the tap in.
    #[test]
    fn a_box_whose_tap_the_callers_own_launch_moves_in_is_planned_held_at_its_gate() {
        let provider = std::sync::Arc::new(NetPlan::none()) as std::sync::Arc<dyn crate::Network>;
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-moved-in-own"), |_| {});
        let result = sandbox.boxlaunch_spec_attaching(
            &launch_of(&provider, NetPlan::isolated()),
            "probe",
            Vec::<String>::new(),
            Vec::<(String, String)>::new(),
            None,
            BoxStreams::Pipes,
        );
        if let Some(refused) = ids_refused() {
            assert!(
                matches!(result, Err(PlanError::Refused(Refusal::Ids(error))) if error == refused),
                "{result:?}"
            );
            return;
        }
        assert!(result.unwrap().tap_is_moved_in());
        let bare = sandbox.boxlaunch_spec(
            &NetPlan::isolated(),
            "probe",
            Vec::<String>::new(),
            Vec::<(String, String)>::new(),
            None,
            BoxStreams::Pipes,
        );
        assert!(
            matches!(bare, Err(PlanError::Refused(Refusal::Network(_)))),
            "{bare:?}"
        );
    }

    /// A launch of some other provider is not the attach this sandbox's
    /// provider needs, and the refusal names the provider.
    #[test]
    fn another_providers_launch_is_refused() {
        let own = std::sync::Arc::new(NetPlan::none()) as std::sync::Arc<dyn crate::Network>;
        let other = std::sync::Arc::new(NetPlan::none()) as std::sync::Arc<dyn crate::Network>;
        let config = Config::new("plan-provider-other").with_network(own);
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let result = sandbox.boxlaunch_spec_attaching(
            &launch_of(&other, NetPlan::none()),
            "probe",
            Vec::<String>::new(),
            Vec::<(String, String)>::new(),
            None,
            BoxStreams::Pipes,
        );
        assert!(
            matches!(result, Err(PlanError::Refused(Refusal::NetworkProvider))),
            "{result:?}"
        );
    }

    #[test]
    fn a_file_attachment_with_no_mount_point_in_the_rootfs_is_refused() {
        let source = tempfile::TempDir::new().unwrap();
        let file = source.path().join("app.conf");
        fs::write(&file, "x").unwrap();
        let (_dirs, config) = session_config(
            "plan-attachment-file",
            vec![mapping(&file, "/etc/app.conf", true)],
        );
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        assert_eq!(
            refusal(translate(&sandbox, &NetPlan::none())),
            Refusal::MountPointMissing {
                what: "an attachment",
                target: "/etc/app.conf".to_owned(),
            }
        );
    }

    #[test]
    fn a_file_attachment_over_a_file_in_the_rootfs_is_bound() {
        let source = tempfile::TempDir::new().unwrap();
        let file = source.path().join("app.conf");
        fs::write(&file, "x").unwrap();
        let (_dirs, config) = session_config(
            "plan-attachment-file-ok",
            vec![mapping(&file, "/etc/app.conf", true)],
        );
        let (_tmp, sandbox) = make_sandbox(config, |synth| {
            fs::write(synth.join("etc/app.conf"), "").unwrap();
        });
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(
            mount(&t, "/etc/app.conf"),
            Some(&Mounted::Bind {
                source: file,
                read_only: true,
                file: true,
                origin: Origin::Attachment,
            })
        );
    }

    #[test]
    fn an_attachment_whose_source_is_not_what_it_says_is_refused() {
        let source = tempfile::TempDir::new().unwrap();
        let (_dirs, config) = session_config(
            "plan-attachment-kind",
            vec![mapping(source.path(), "/opt/data", true)],
        );
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        assert!(matches!(
            refusal(translate(&sandbox, &NetPlan::none())),
            Refusal::AttachmentSource { .. }
        ));
    }

    /// A tree's source mapped as a file is a regular file, as a host
    /// source is: a pipe there is refused.
    #[test]
    fn a_pipe_in_the_home_mapped_as_a_file_is_refused() {
        let (_dirs, _tmp, sandbox, _home) = session(
            "plan-attachment-pipe",
            |home| {
                let pipe = CString::new(home.join("pipe").as_os_str().as_bytes()).unwrap();
                // SAFETY: mkfifo with a NUL-terminated path that outlives the call.
                assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
                fs::write(home.join("app.conf"), "").unwrap();
            },
            |home| vec![mapping(&home.join("pipe"), "/home/app.conf", true)],
        );
        assert!(matches!(
            attachment_refusal(placed(&sandbox)),
            Refusal::AttachmentSource { .. }
        ));
    }

    /// A mapping of the user's into the place the session stages its
    /// attachments is refused, and not taken for a stage.
    #[test]
    fn an_attachment_in_the_stage_is_refused() {
        let source = tempfile::TempDir::new().unwrap();
        let (_dirs, config) = session_config(
            "plan-attachment-stage",
            vec![mapping(source.path(), "/.minimal-patch/0", false)],
        );
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        assert!(matches!(
            refusal(translate(&sandbox, &NetPlan::none())),
            Refusal::AttachmentPath { target, .. } if target == "/.minimal-patch/0"
        ));
    }

    #[test]
    fn of_two_attachments_at_one_target_the_later_is_bound() {
        let first = tempfile::TempDir::new().unwrap();
        let second = tempfile::TempDir::new().unwrap();
        let (_dirs, config) = session_config(
            "plan-attachment-twice",
            vec![
                mapping(first.path(), "/opt/data", false),
                mapping(second.path(), "/opt/data", false),
            ],
        );
        let (_tmp, sandbox) = make_sandbox(config, |_| {});
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(
            t.mounts
                .iter()
                .filter(|mount| mount.target == "/opt/data")
                .map(|mount| &mount.what)
                .collect::<Vec<_>>(),
            [&bind(second.path().to_path_buf(), true, Origin::Attachment)]
        );
    }

    #[test]
    fn a_top_level_link_in_the_rootfs_is_the_same_link_in_the_box() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-rootfs-link"), |synth| {
            std::os::unix::fs::symlink("usr/bin", synth.join("sbin")).unwrap();
        });
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert!(links(&t).contains(&("/sbin", "usr/bin")), "{:?}", t.links);
        assert_eq!(mount(&t, "/sbin"), None);
    }

    #[test]
    fn a_top_level_file_in_the_rootfs_is_left_out() {
        let (_tmp, sandbox) = make_sandbox(Config::new("plan-rootfs-file"), |synth| {
            fs::write(synth.join("README"), "").unwrap();
        });
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(mount(&t, "/README"), None);
        assert!(links(&t).iter().all(|(at, _)| *at != "/README"));
    }

    #[test]
    fn a_host_name_the_kernel_would_not_set_is_refused() {
        let long = "h".repeat(65);
        let (_tmp, sandbox) =
            make_sandbox(Config::new("plan-name").with_hostname(long.clone()), |_| {});
        assert_eq!(
            refusal(translate(&sandbox, &NetPlan::none())),
            Refusal::HostName(long)
        );
        let (_tmp, sandbox) =
            make_sandbox(Config::new("plan-name-ok").with_hostname("planbox"), |_| {});
        let t = translate(&sandbox, &NetPlan::none()).unwrap();
        assert_eq!(t.hostname.as_deref(), Some("planbox"));
    }

    #[test]
    fn the_socket_family_filter_is_one_the_launcher_takes() {
        let filter = crate::socket_family_filter_for_none_box().program();
        assert!(!filter.is_empty());
        let instructions: Vec<Instruction> = filter
            .iter()
            .map(|i| Instruction {
                code: i.code,
                jt: i.jt,
                jf: i.jf,
                k: i.k,
            })
            .collect();
        let numbers: Vec<u32> = config::BOX_FORBIDDEN_CAPABILITIES
            .iter()
            .map(|c| c.number)
            .collect();
        Confinement::new(&numbers, &instructions).unwrap();
    }

    /// A source the daemon may search but not read opens, as it binds under
    /// hakoniwa; a link where none is followed, and a source of the wrong
    /// kind, do not.
    #[test]
    fn a_source_is_opened_for_its_path_not_its_contents() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::TempDir::new().unwrap();
        let searchable = tmp.path().join("searchable");
        fs::create_dir(&searchable).unwrap();
        fs::set_permissions(&searchable, fs::Permissions::from_mode(0o111)).unwrap();
        let opened = open_source(&searchable, false, false);
        fs::set_permissions(&searchable, fs::Permissions::from_mode(0o755)).unwrap();
        opened.unwrap();

        let unreadable = tmp.path().join("unreadable");
        fs::write(&unreadable, "x").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        let opened = open_source(&unreadable, true, false);
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();
        opened.unwrap();

        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&searchable, &link).unwrap();
        assert!(open_source(&link, false, false).is_err());
        assert!(open_source(&link, false, true).is_ok());
        let file_link = tmp.path().join("file-link");
        std::os::unix::fs::symlink(&unreadable, &file_link).unwrap();
        assert!(open_source(&file_link, true, false).is_err());
        assert!(open_source(&searchable, true, true).is_err());
        assert!(open_source(&unreadable, false, true).is_err());
    }

    /// The whole plan, opened and handed to the launcher's planning, without
    /// a launch: the kernel takes the mounts and the links.
    #[test]
    fn an_isolated_box_is_planned_by_the_launcher() {
        let (_tmp, sandbox) =
            make_sandbox(Config::new("plan-whole").with_hostname("planbox"), |_| {});
        let result = sandbox.boxlaunch_spec(
            &NetPlan::none(),
            "probe",
            ["one"],
            [("TASK", "1")],
            None,
            BoxStreams::Pipes,
        );
        if let Some(refused) = ids_refused() {
            assert!(
                matches!(result, Err(PlanError::Refused(Refusal::Ids(error))) if error == refused),
                "{result:?}"
            );
            return;
        }
        let mut planned = result.unwrap();
        assert!(planned.take_pipe_ends().is_some());
        assert!(planned.take_pipe_ends().is_none());
        assert_eq!(planned.argv(), ["probe", "one"]);
        assert_eq!(planned.env()["TASK"], "1");
        assert_eq!(planned.cwd(), "/build");
        // A withheld default goes only while it holds the paired value.
        assert_eq!(planned.env()["IS_SANDBOX"], "1");
        let planned = planned
            .without_default_env(&[("IS_SANDBOX", "1"), ("TASK", "2")])
            .unwrap();
        assert!(!planned.env().contains_key("IS_SANDBOX"));
        assert_eq!(planned.env()["TASK"], "1");
        assert!(planned.staging_dir().is_dir());
        assert_eq!(
            fs::read_to_string(sandbox.rootfs().join("etc/hostname")).unwrap(),
            "planbox\n"
        );
    }

    // -----------------------------------------------------------------
    // One box, launched both ways
    // -----------------------------------------------------------------

    /// Prints what a box sees, one `key value` line at a time, reads its
    /// input, and exits 3.
    const PROBE_C: &str = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
extern char **environ;
static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
static void list(const char *key, const char *dir) {
  char *names[512]; int n = 0; DIR *d = opendir(dir); struct dirent *e;
  if (!d) { printf("%s ! %d\n", key, errno); return; }
  while ((e = readdir(d)) && n < 512) if (e->d_name[0] != '.') names[n++] = strdup(e->d_name);
  closedir(d); qsort(names, n, sizeof *names, cmp);
  printf("%s", key); for (int i = 0; i < n; i++) printf(" %s", names[i]); printf("\n");
}
static void link_of(const char *p) {
  char b[256]; ssize_t n = readlink(p, b, sizeof b - 1);
  if (n < 0) printf("link %s ! %d\n", p, errno); else { b[n] = 0; printf("link %s %s\n", p, b); }
}
static void mode_of(const char *p) {
  struct stat s;
  if (stat(p, &s)) printf("mode %s ! %d\n", p, errno);
  else printf("mode %s %o %d:%d\n", p, s.st_mode & 07777, (int)s.st_uid, (int)s.st_gid);
}
static void flags_of(const char *p) {
  struct statvfs v;
  if (statvfs(p, &v)) { printf("flags %s ! %d\n", p, errno); return; }
  printf("flags %s%s%s%s%s\n", p, v.f_flag & ST_RDONLY ? " ro" : " rw",
         v.f_flag & ST_NOSUID ? " nosuid" : "", v.f_flag & ST_NODEV ? " nodev" : "",
         v.f_flag & ST_NOEXEC ? " noexec" : "");
}
static void status_of(const char *field) {
  char line[256]; size_t len = strlen(field); FILE *f = fopen("/proc/self/status", "r");
  if (!f) { printf("%s ! %d\n", field, errno); return; }
  while (fgets(line, sizeof line, f)) if (!strncmp(line, field, len)) printf("%s", line);
  fclose(f);
}
static void first_line_of(const char *p) {
  char b[256]; FILE *f = fopen(p, "r");
  if (!f) { printf("file %s ! %d\n", p, errno); return; }
  if (!fgets(b, sizeof b, f)) b[0] = 0;
  fclose(f);
  size_t n = strlen(b); if (n && b[n - 1] == '\n') b[n - 1] = 0;
  printf("file %s %s\n", p, b);
}
static void creates(const char *key, const char *p) {
  int fd = open(p, O_WRONLY | O_CREAT, 0644); printf("%s %d\n", key, fd < 0 ? errno : 0);
  if (fd >= 0) close(fd);
}
static void walk(const char *dir, int depth) {
  char *names[512]; int n = 0; DIR *d = opendir(dir); struct dirent *e;
  if (!d) { printf("own %s ! %d\n", dir, errno); return; }
  while ((e = readdir(d)) && n < 512)
    if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) names[n++] = strdup(e->d_name);
  closedir(d); qsort(names, n, sizeof *names, cmp);
  for (int i = 0; i < n; i++) {
    char p[4096]; struct stat s;
    snprintf(p, sizeof p, "%s%s%s", dir, strcmp(dir, "/") ? "/" : "", names[i]);
    if (lstat(p, &s)) { printf("own %s ! %d\n", p, errno); continue; }
    printf("own %s %o %d:%d\n", p, (unsigned)s.st_mode, (int)s.st_uid, (int)s.st_gid);
    if (S_ISDIR(s.st_mode) && depth < 6 && strcmp(p, "/proc") && strcmp(p, "/sys")) walk(p, depth + 1);
  }
}
static void reopen(int fd, int how) {
  char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
  int again = open(p, how); printf("reopen %d %d\n", fd, again < 0 ? errno : 0);
  if (again >= 0) close(again);
}
int main(int argc, char **argv) {
  char b[4096];
  if (argc > 1 && !strcmp(argv[1], "flood")) { static char z[65536]; for (;;) if (write(1, z, sizeof z) < 0) return 0; }
  if (argc > 1 && !strcmp(argv[1], "quiet")) { if (write(1, "x", 1) < 0) return 1; close(1); close(2); for (;;) pause(); }
  printf("argv0 %s\n", argv[0]);
  for (int i = 1; i < argc; i++) printf("arg %s\n", argv[i]);
  printf("ids %d %d %d %d\n", (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid());
  printf("pid %d %d\n", (int)getpid(), (int)getppid());
  printf("cwd %s\n", getcwd(b, sizeof b) ? b : "?");
  if (gethostname(b, sizeof b)) printf("hostname ! %d\n", errno); else printf("hostname %s\n", b);
  mode_t m = umask(0); umask(m); printf("umask %o\n", (unsigned)m);
  printf("nnp %d\n", prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
  printf("sid %d\n", getsid(0) == getpid());
  status_of("CapInh:"); status_of("CapPrm:"); status_of("CapEff:"); status_of("CapBnd:");
  status_of("CapAmb:"); status_of("Seccomp:"); status_of("NoNewPrivs:");
  int s = socket(40, SOCK_STREAM, 0); printf("vsock %d\n", s < 0 ? errno : 0);
  s = socket(AF_INET, SOCK_STREAM, 0); printf("inet %d\n", s < 0 ? errno : 0);
  for (char **e = environ; *e; e++) printf("env %s\n", *e);
  list("root", "/"); list("dev", "/dev");
  link_of("/bin"); link_of("/lib"); link_of("/lib64"); link_of("/sbin");
  mode_of("/"); mode_of("/tmp"); mode_of("/run"); mode_of("/state"); mode_of("/build");
  mode_of("/usr"); mode_of("/dev/null"); mode_of("/dev/pts/ptmx");
  walk("/", 0);
  reopen(0, O_RDONLY); reopen(1, O_WRONLY); reopen(2, O_WRONLY);
  flags_of("/"); flags_of("/usr"); flags_of("/tmp"); flags_of("/build"); flags_of("/state");
  flags_of("/run"); flags_of("/proc"); flags_of("/dev");
  list("certs", "/etc/ssl/certs"); link_of("/etc/ssl/certs/0a1b2c3d.0");
  first_line_of("/etc/ssl/certs/minimal-box-cas.pem");
  first_line_of("/etc/ssl/certs/ca-certificates.crt");
  creates("write-usr", "/usr/probe-write"); creates("write-root", "/probe-write");
  creates("write-tmp", "/tmp/probe-write");
  for (int i = 1; i < argc; i++) if (!strncmp(argv[i], "l:", 2)) list(argv[i], argv[i] + 2);
  for (int i = 1; i < argc; i++) if (!strncmp(argv[i], "r:", 2)) first_line_of(argv[i] + 2);
  for (int i = 1; i < argc; i++) if (!strncmp(argv[i], "w:", 2)) {
    int fd = open(argv[i] + 2, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    printf("w %s %d\n", argv[i] + 2, fd < 0 ? errno : 0);
    if (fd >= 0) { if (!getcwd(b, sizeof b)) b[0] = 0; dprintf(fd, "%s\n", b); close(fd); }
  }
  ssize_t n = read(0, b, sizeof b - 1); if (n < 0) n = 0; b[n] = 0;
  if (n > 0 && b[n - 1] == '\n') b[n - 1] = 0;
  printf("stdin %s\n", b);
  fflush(stdout);
  fprintf(stderr, "to-stderr\n");
  for (int i = 1; i < argc; i++) if (!strcmp(argv[i], "abort")) { fflush(stdout); abort(); }
  for (int i = 1; i < argc; i++) if (!strcmp(argv[i], "ok")) return 0;
  return 3;
}
"#;

    /// Why this host cannot launch a box mapped onto the caller's ids, or
    /// `None` (the idea of boxlaunch's `host_refuses`).
    fn host_refuses() -> Option<String> {
        if let Some(refused) = ids_refused() {
            let ranged = boxplan::ids::range_of_slot(0).is_some_and(|(base, len)| {
                let ids = boxlaunch::daemon_ids().unwrap();
                ids.plan(ids.ranged(config::BOX_UID, config::BOX_GID, base, len))
                    .is_ok()
            });
            if !ranged {
                return Some(format!(
                    "the planner refuses a box mapped onto this process's ids ({refused:?}),                      and one with a range of its own"
                ));
            }
        }
        let read = |path: &str| {
            fs::read_to_string(path)
                .ok()
                .map(|text| text.trim().trim_end_matches('\0').to_owned())
        };
        if read("/proc/sys/user/max_user_namespaces").as_deref() == Some("0") {
            return Some("user.max_user_namespaces is 0".into());
        }
        if read("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
            return Some("kernel.unprivileged_userns_clone is 0".into());
        }
        let restricted =
            read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() == Some("1");
        let unconfined = read("/proc/self/attr/current").is_none_or(|label| label == "unconfined");
        if restricted && unconfined {
            return Some(
                "AppArmor restricts unprivileged user namespaces for unconfined processes".into(),
            );
        }
        None
    }

    fn skip(test: &str, why: &str) {
        let may_skip = std::env::var_os("BOXLAUNCH_NO_SKIP").is_none_or(|value| value.is_empty());
        assert!(may_skip, "{test} would skip where no test may: {why}");
        eprintln!("SKIP: {test}: {why}");
    }

    /// Reads `end` to its end on a thread of its own.
    fn drain(end: impl io::Read + Send + 'static) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut end = end;
            let mut text = String::new();
            io::Read::read_to_string(&mut end, &mut text).unwrap();
            text
        })
    }

    /// A pipe: its read end, then its write end.
    fn pipe() -> (fs::File, fs::File) {
        let mut fds = [0; 2];
        // SAFETY: pipe2 writes two descriptors into the array, which outlives
        // the call.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 succeeded, so both are open descriptors nothing else
        // owns.
        unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) }
    }

    /// The probe's report as sorted lines.
    fn report(text: &str) -> Vec<String> {
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        lines.sort();
        lines
    }

    /// A static probe in a rootfs tree of its own (`usr/bin/probe`, `usr/lib`,
    /// `etc`), in a directory that can host a box.
    struct Probe {
        base_dir: PathBuf,
        build: tempfile::TempDir,
        rootfs: PathBuf,
    }

    /// What the launcher's box and hakoniwa's are known to differ in, as the
    /// lines only the first says and the lines only the second says. The
    /// launcher makes the program the leader of a session of its own; the
    /// bare sandbox leaves it in its parent's (minimald asks for a session
    /// for every box). In a box with a range of ids of its own, what belongs
    /// to the kernel's root is nobody's, as it is in any box of a daemon
    /// that is not root: a device of the host's and the root of `/proc`,
    /// whose owner is outside the box's ids. hakoniwa maps the box user onto
    /// this process's own id, which is that owner here. And the root of the
    /// box's terminals is its namespace's root's, where hakoniwa's box has
    /// no such id and shows nobody.
    fn known_differences() -> (Vec<&'static str>, Vec<&'static str>) {
        if ids_refused().is_none() {
            return (vec!["sid 1"], vec!["sid 0"]);
        }
        (
            vec![
                "mode /dev/null 666 65534:65534",
                "own /dev/full 20666 65534:65534",
                "own /dev/null 20666 65534:65534",
                "own /dev/pts 40755 0:0",
                "own /dev/random 20666 65534:65534",
                "own /dev/tty 20666 65534:65534",
                "own /dev/urandom 20666 65534:65534",
                "own /dev/zero 20666 65534:65534",
                "own /proc 40555 65534:65534",
                "sid 1",
            ],
            vec![
                "mode /dev/null 666 1000:1000",
                "own /dev/full 20666 1000:1000",
                "own /dev/null 20666 1000:1000",
                "own /dev/pts 40755 65534:65534",
                "own /dev/random 20666 1000:1000",
                "own /dev/tty 20666 1000:1000",
                "own /dev/urandom 20666 1000:1000",
                "own /dev/zero 20666 1000:1000",
                "own /proc 40555 1000:1000",
                "sid 0",
            ],
        )
    }

    /// The config `name` of a box this process can launch: with a slot of its
    /// own where the planner refuses to map a box onto this process's ids,
    /// so that the box has that slot's range.
    fn launchable(name: impl Into<String>) -> Config {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let config = Config::new(name);
        if ids_refused().is_none() {
            return config;
        }
        config.with_id_slot(unheld(
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ))
    }

    /// The slot `number`, which nothing holds.
    fn unheld(number: u32) -> crate::config::IdSlot {
        crate::config::IdSlot::new(number, std::sync::Arc::new(()))
    }

    /// The probe, or `None` after saying why this host cannot launch it.
    fn probe(name: &str) -> Option<Probe> {
        if let Some(why) = host_refuses() {
            skip(name, &why);
            return None;
        }
        let base_dir = crate::tests::box_base_dir("plan-e2e");
        let build = tempfile::tempdir_in(&base_dir).unwrap();
        let source = build.path().join("probe.c");
        let probe = build.path().join("probe");
        fs::write(&source, PROBE_C).unwrap();
        let compiled = std::process::Command::new("gcc")
            .args(["-static", "-O1", "-o"])
            .arg(&probe)
            .arg(&source)
            .status();
        match compiled {
            Ok(status) => assert!(status.success(), "gcc failed on the probe: {status:?}"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                skip(name, "no gcc on PATH to build the static probe");
                return None;
            }
            Err(e) => panic!("spawning gcc: {e}"),
        }
        let rootfs = build.path().join("rootfs-src");
        fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        fs::create_dir_all(rootfs.join("usr/lib")).unwrap();
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        fs::copy(&probe, rootfs.join("usr/bin/probe")).unwrap();
        Some(Probe {
            base_dir,
            build,
            rootfs,
        })
    }

    /// Spawns `planned`; `None` after saying why this host refused the
    /// launch. Any other failure of the spawn fails the test.
    fn spawned(name: &str, planned: &mut PlannedBox) -> Option<Launching> {
        match planned.spawn() {
            Ok(launching) => Some(launching),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM | libc::ENOSPC | libc::ENOSYS)
                ) =>
            {
                skip(
                    name,
                    &format!("this host refuses clone3 with a new user namespace: {e}"),
                );
                None
            }
            Err(e) => panic!("spawning the box: {e}"),
        }
    }

    /// Spawns `planned` and drives it to its program; `None` after saying
    /// why this host refused the launch.
    fn launched(name: &str, planned: &mut PlannedBox) -> Option<Launching> {
        let mut launching = spawned(name, planned)?;
        let mut events: Vec<String> = Vec::new();
        let reading = launching.drive(&mut events).expect("driving the launch");
        assert_eq!(reading, boxplan::status::Launch::Started, "{events:?}");
        Some(launching)
    }

    /// A box on the null device, with a bound work dir of the host's: the
    /// program starts in it, and what it writes there is the host's.
    #[tokio::test]
    async fn a_box_on_the_null_device_writes_into_its_bound_work_dir() {
        let name = "a_box_on_the_null_device_writes_into_its_bound_work_dir";
        let Some(Probe {
            base_dir,
            build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let project = build.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let config = launchable("plan-bound")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_wd(project.clone(), false, Vec::new());
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let sandbox = config
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let mut planned = sandbox
            .boxlaunch_spec(
                &NetPlan::none(),
                "probe",
                ["w:made-by-the-box"],
                [("", ""); 0],
                None,
                BoxStreams::Null,
            )
            .expect("the plan");
        assert!(planned.take_pipe_ends().is_none());
        let Some(mut launching) = launched(name, &mut planned) else {
            return;
        };
        let exit = launching.wait().expect("waiting for the box");
        assert_eq!(exit.code(), Some(3), "{exit:?}");
        assert_eq!(
            fs::read_to_string(project.join("made-by-the-box")).unwrap(),
            format!("{}\n", project.display())
        );
    }

    /// A planned box whose program runs under an init. The program is not
    /// the box's first process, its `abort` ends it by SIGABRT, and the init
    /// reports that signal in the box's `/run`, where the sandbox says the
    /// daemon reads it. The same program with no init is the box's first
    /// process, and its `abort` ends it by another signal.
    #[tokio::test]
    async fn a_planned_box_under_an_init_reports_the_signal_that_ended_its_program() {
        let name = "a_planned_box_under_an_init_reports_the_signal_that_ended_its_program";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let config = launchable("plan-init")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false);
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let sandbox = config
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        for under_init in [false, true] {
            let planned = sandbox
                .boxlaunch_spec(
                    &NetPlan::none(),
                    "probe",
                    ["abort"],
                    [("", ""); 0],
                    None,
                    BoxStreams::Pipes,
                )
                .expect("the plan");
            let mut planned = if under_init {
                planned.with_program_under_init().expect("the init")
            } else {
                planned
            };
            let ends = planned.take_pipe_ends().expect("the pipe ends");
            let Some(mut launching) = launched(name, &mut planned) else {
                return;
            };
            drop(ends.input);
            let output = drain(fs::File::from(ends.output));
            let error = drain(fs::File::from(ends.error));
            let exit = launching.wait().expect("waiting for the box");
            let said = report(&output.join().unwrap());
            let _ = error.join().unwrap();
            if under_init {
                assert_eq!(exit.code(), Some(128 + libc::SIGABRT), "{exit:?}");
                assert!(said.iter().any(|line| line == "pid 2 1"), "{said:?}");
                assert_eq!(
                    fs::read_to_string(sandbox.init_end_report_path()).unwrap(),
                    format!("signal {}\n", libc::SIGABRT)
                );
            } else {
                assert_ne!(exit.code(), Some(128 + libc::SIGABRT), "{exit:?}");
                assert!(said.iter().any(|line| line == "pid 1 0"), "{said:?}");
            }
        }
    }

    /// A box on pipes its daemon made for it opens its error stream again by
    /// name, whichever ids the box has.
    #[tokio::test]
    async fn a_box_opens_a_stream_made_for_it_again_by_name() {
        let name = "a_box_opens_a_stream_made_for_it_again_by_name";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let config = launchable("plan-made")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false);
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let sandbox = config
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let (input, input_end) = io::pipe().unwrap();
        let (output_end, output) = io::pipe().unwrap();
        let (error_end, error) = io::pipe().unwrap();
        let mut planned = sandbox
            .boxlaunch_spec(
                &NetPlan::none(),
                "probe",
                ["w:/proc/self/fd/2"],
                [("", ""); 0],
                None,
                BoxStreams::Made {
                    input: input.into(),
                    output: output.into(),
                    error: error.into(),
                },
            )
            .expect("the plan");
        let Some(mut launching) = launched(name, &mut planned) else {
            return;
        };
        drop(input_end);
        let output = drain(fs::File::from(OwnedFd::from(output_end)));
        let error = drain(fs::File::from(OwnedFd::from(error_end)));
        let exit = launching.wait().expect("waiting for the box");
        let said = output.join().unwrap();
        let _ = error.join().unwrap();
        assert_eq!(exit.code(), Some(3), "{exit:?}\n{said}");
        assert!(
            report(&said)
                .iter()
                .any(|line| line == "w /proc/self/fd/2 0"),
            "the box did not open its error stream again:\n{said}"
        );
    }

    /// An own-address box whose tap its provider moves in waits at its gate
    /// with a namespace of its own. A tap is moved into that namespace by
    /// the pid of the box's first process, as the provider moves one, and
    /// the program, released after, finds the interface at its first look.
    ///
    /// Root only: nobody else moves an interface into a box's namespace.
    #[tokio::test]
    async fn a_box_whose_tap_is_moved_in_starts_with_it() {
        let name = "a_box_whose_tap_is_moved_in_starts_with_it";
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            skip(name, "only root moves an interface into a box's namespace");
            return;
        }
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let provider =
            std::sync::Arc::new(NetPlan::isolated()) as std::sync::Arc<dyn crate::Network>;
        let config = launchable("plan-moved")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_network(provider.clone());
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let sandbox = config
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let (input, input_end) = io::pipe().unwrap();
        let (output_end, output) = io::pipe().unwrap();
        let (error_end, error) = io::pipe().unwrap();
        let mut planned = sandbox
            .boxlaunch_spec_attaching(
                &launch_of(&provider, NetPlan::isolated()),
                "probe",
                ["l:/proc/sys/net/ipv4/conf"],
                [("", ""); 0],
                None,
                BoxStreams::Made {
                    input: input.into(),
                    output: output.into(),
                    error: error.into(),
                },
            )
            .expect("the plan");
        assert!(planned.tap_is_moved_in());
        let mut launching = planned.spawn().expect("spawning the box");
        let mut events: Vec<String> = Vec::new();
        let reading = launching.drive(&mut events).expect("driving the launch");
        assert!(launching.held_at_its_gate(), "{reading:?} {events:?}");
        let first = launching.first_pid().expect("the box has a first process");

        let tap = format!("mvd{}", std::process::id() % 100_000);
        let ip = |args: &[&str]| {
            let done = std::process::Command::new("ip")
                .args(args)
                .output()
                .expect("running ip");
            assert!(
                done.status.success(),
                "ip {args:?}: {}",
                String::from_utf8_lossy(&done.stderr)
            );
        };
        ip(&["tuntap", "add", "dev", &tap, "mode", "tap"]);
        ip(&["link", "set", &tap, "netns", &first.to_string()]);

        launching.release(&mut events);
        let reading = launching.drive(&mut events).expect("driving the launch");
        assert_eq!(reading, boxplan::status::Launch::Started, "{events:?}");
        drop(input_end);
        let output = drain(fs::File::from(OwnedFd::from(output_end)));
        let error = drain(fs::File::from(OwnedFd::from(error_end)));
        let exit = launching.wait().expect("waiting for the box");
        let said = output.join().unwrap();
        let _ = error.join().unwrap();
        assert_eq!(exit.code(), Some(3), "{exit:?}\n{said}");
        let interfaces = report(&said)
            .into_iter()
            .find(|line| line.starts_with("l:/proc/sys/net/ipv4/conf "))
            .unwrap_or_else(|| panic!("the box did not list its interfaces:\n{said}"));
        assert!(
            interfaces.split(' ').any(|word| word == tap),
            "the program started without its interface: {interfaces}"
        );
    }

    /// A box on a terminal its daemon made opens that terminal again, by its
    /// name in the box and by each of its three streams, whichever ids the
    /// box has.
    #[tokio::test]
    async fn a_box_opens_the_terminal_made_for_it_again_by_name() {
        use std::io::{Read as _, Write as _};

        let name = "a_box_opens_the_terminal_made_for_it_again_by_name";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let config = launchable("plan-tty")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false);
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let sandbox = config
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: both out-pointers are valid; the name, termios and window
        // pointers may be null.
        let opened = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "{}", io::Error::last_os_error());
        // SAFETY: openpty succeeded, so both are open descriptors this test
        // owns and nothing else closes.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        let mut planned = sandbox
            .boxlaunch_spec(
                &NetPlan::none(),
                "probe",
                ["w:/dev/console"],
                [("", ""); 0],
                None,
                BoxStreams::GivenTerminal {
                    end: slave,
                    output: None,
                    error: None,
                },
            )
            .expect("the plan");
        let Some(mut launching) = launched(name, &mut planned) else {
            return;
        };
        let mut master = fs::File::from(master);
        let mut feed = master.try_clone().unwrap();
        // The master reads an error once the box's end has no holder left.
        let said = std::thread::spawn(move || {
            let mut said = Vec::new();
            let mut some = [0_u8; 4096];
            while let Ok(read @ 1..) = master.read(&mut some) {
                said.extend_from_slice(&some[..read]);
            }
            String::from_utf8_lossy(&said).replace('\r', "")
        });
        writeln!(feed).unwrap();
        let exit = launching.wait().expect("waiting for the box");
        drop(launching);
        drop(feed);
        let said = said.join().unwrap();
        assert_eq!(exit.code(), Some(3), "{exit:?}\n{said}");
        for expected in ["w /dev/console 0", "reopen 0 0", "reopen 1 0", "reopen 2 0"] {
            assert!(
                said.lines().any(|line| line == expected),
                "the box did not say {expected:?}:\n{said}"
            );
        }
    }

    /// A session as minimald makes one, with a read-only attachment whose source
    /// lies in the home and whose mount point is that source: the home is
    /// writable, the attachment over it is not.
    #[tokio::test]
    async fn a_read_only_attachment_in_the_session_home_is_bound_over_it() {
        let name = "a_read_only_attachment_in_the_session_home_is_bound_over_it";
        let Some(Probe {
            base_dir,
            build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let home = build.path().join("home");
        let app = home.join(".config/app");
        fs::create_dir_all(&app).unwrap();
        let working = build.path().join("work");
        fs::create_dir_all(&working).unwrap();
        let config = launchable("plan-session")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_session_dirs_mapped(
                home.clone(),
                working,
                vec![mapping(&app, "/home/.config/app", false)],
            );
        let sandbox_home = tempfile::tempdir_in(&base_dir).unwrap();
        let sandbox = config
            .build(sandbox_home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let mut planned = sandbox
            .boxlaunch_spec(
                &NetPlan::none(),
                "probe",
                ["w:/home/.config/app/x", "w:/home/y"],
                [("", ""); 0],
                None,
                BoxStreams::Pipes,
            )
            .expect("the plan");
        let ends = planned.take_pipe_ends().expect("the pipe ends");
        let Some(mut launching) = launched(name, &mut planned) else {
            return;
        };
        drop(fs::File::from(ends.input));
        let output = drain(fs::File::from(ends.output));
        let error = drain(fs::File::from(ends.error));
        let exit = launching.wait().expect("waiting for the box");
        let said = output.join().unwrap();
        let _ = error.join().unwrap();
        assert_eq!(exit.code(), Some(3), "{exit:?}\n{said}");
        let lines = report(&said);
        for expected in ["cwd /workbench", "w /home/.config/app/x 30", "w /home/y 0"] {
            assert!(
                lines.iter().any(|line| line == expected),
                "the box did not say {expected:?}:\n{said}"
            );
        }
        assert!(!app.join("x").exists());
        assert_eq!(fs::read_to_string(home.join("y")).unwrap(), "/workbench\n");
    }

    /// A session with one read-only directory attachment read from `notes-src` in
    /// its home and placed at `~/notes`, and a directory outside the home
    /// that holds `key`. Returns the sandbox and the two directories.
    async fn session_with_an_attachment_and_a_secret(
        probe: &Probe,
        name: &str,
    ) -> (tempfile::TempDir, Sandbox, PathBuf, PathBuf) {
        let home = probe.build.path().join("home");
        let source = home.join("notes-src");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("mine"), "mine\n").unwrap();
        fs::create_dir_all(home.join("notes")).unwrap();
        let working = probe.build.path().join("work");
        fs::create_dir_all(&working).unwrap();
        let secret = probe.build.path().join("secret");
        fs::create_dir_all(&secret).unwrap();
        fs::write(secret.join("key"), "not-the-boxs\n").unwrap();
        let config = launchable(name)
            .with_rootfs(std::iter::once(SandboxMapped::Dir(probe.rootfs.clone())))
            .with_dns(false)
            .with_session_dirs_mapped(
                home.clone(),
                working,
                vec![mapping(&source, "/home/notes", false)],
            );
        let sandbox_home = tempfile::tempdir_in(&probe.base_dir).unwrap();
        let sandbox = config
            .build(sandbox_home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        (sandbox_home, sandbox, source, secret)
    }

    /// An attachment's source in the session's home is the box's to rename. One
    /// swapped for a link out of the home after the box was translated, and
    /// before its sources are opened, is not followed: the plan is refused,
    /// or the launch fails, and no box lists the directory the link names.
    #[tokio::test]
    async fn a_source_swapped_for_a_link_before_it_is_opened_is_not_followed() {
        let name = "a_source_swapped_for_a_link_before_it_is_opened_is_not_followed";
        let Some(probe) = probe(name) else {
            return;
        };
        let (_sandbox_home, sandbox, source, secret) =
            session_with_an_attachment_and_a_secret(&probe, "plan-swap-early").await;
        let moved = source.with_file_name("notes-moved");
        let (from, to) = (source.clone(), secret.clone());
        BEFORE_SOURCES.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                fs::rename(&from, &moved).unwrap();
                std::os::unix::fs::symlink(&to, &from).unwrap();
            }));
        });
        let planned = sandbox.boxlaunch_spec(
            &NetPlan::none(),
            "probe",
            ["l:/home/notes"],
            [("", ""); 0],
            None,
            BoxStreams::Pipes,
        );
        assert!(
            fs::symlink_metadata(&source)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the swap did not run"
        );
        let mut planned = match planned {
            Err(refused) => {
                let said = refused.to_string();
                assert!(said.contains("notes-src"), "{said}");
                return;
            }
            Ok(planned) => planned,
        };
        let ends = planned.take_pipe_ends().expect("the pipe ends");
        let Some(mut launching) = spawned(name, &mut planned) else {
            return;
        };
        let mut events: Vec<String> = Vec::new();
        let reading = launching.drive(&mut events).expect("driving the launch");
        drop(fs::File::from(ends.input));
        let output = drain(fs::File::from(ends.output));
        let error = drain(fs::File::from(ends.error));
        let _ = launching.wait();
        let (said, _) = (output.join().unwrap(), error.join().unwrap());
        assert!(
            !said.contains("key"),
            "the box was given the directory the swapped-in link names ({reading:?}, \
             {events:?}):\n{said}"
        );
        assert_ne!(
            reading,
            boxplan::status::Launch::Started,
            "a box ran on a source swapped for a link: {events:?}\n{said}"
        );
    }

    /// The same swap once the box is planned: the launch opens the source's
    /// path again, finds another object there, and fails at its mounts with
    /// `ESTALE`. The box's program never runs.
    #[tokio::test]
    async fn a_source_swapped_after_the_plan_fails_the_launch_at_its_mounts() {
        let name = "a_source_swapped_after_the_plan_fails_the_launch_at_its_mounts";
        let Some(probe) = probe(name) else {
            return;
        };
        let (_sandbox_home, sandbox, source, secret) =
            session_with_an_attachment_and_a_secret(&probe, "plan-swap-late").await;
        let mut planned = sandbox
            .boxlaunch_spec(
                &NetPlan::none(),
                "probe",
                ["l:/home/notes"],
                [("", ""); 0],
                None,
                BoxStreams::Pipes,
            )
            .expect("the plan");
        fs::rename(&source, source.with_file_name("notes-moved")).unwrap();
        fs::create_dir(&source).unwrap();
        fs::copy(secret.join("key"), source.join("key")).unwrap();
        let ends = planned.take_pipe_ends().expect("the pipe ends");
        let Some(mut launching) = spawned(name, &mut planned) else {
            return;
        };
        let mut events: Vec<String> = Vec::new();
        let reading = launching.drive(&mut events).expect("driving the launch");
        drop(fs::File::from(ends.input));
        let output = drain(fs::File::from(ends.output));
        let error = drain(fs::File::from(ends.error));
        let _ = launching.wait();
        let (said, _) = (output.join().unwrap(), error.join().unwrap());
        if ids_refused().is_some() {
            // A box with a range of ids of its own is sent each bind, cloned
            // from the descriptor opened when the box was planned: no path
            // is opened again, and the box has the directory planned.
            assert_eq!(reading, boxplan::status::Launch::Started, "{events:?}");
            assert!(
                report(&said)
                    .iter()
                    .any(|line| line == "l:/home/notes mine")
                    && !said.contains("/home/notes/key"),
                "the box was given the directory swapped in:\n{said}"
            );
            return;
        }
        assert_eq!(
            reading,
            boxplan::status::Launch::Failed {
                stage: boxplan::status::Stage::Mounted,
                errno: libc::ESTALE,
            },
            "{events:?}\n{said}"
        );
        assert_eq!(said, "", "the program ran");
    }

    /// A file attachment's mount point in the home, swapped for a link once the
    /// box is planned: the launch does not mount on a link, and fails at its
    /// mounts.
    #[tokio::test]
    async fn a_file_mount_point_swapped_for_a_link_fails_the_launch() {
        let name = "a_file_mount_point_swapped_for_a_link_fails_the_launch";
        let Some(probe) = probe(name) else {
            return;
        };
        let home = probe.build.path().join("home");
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join("from"), "from\n").unwrap();
        fs::write(home.join("at"), "at\n").unwrap();
        let working = probe.build.path().join("work");
        fs::create_dir_all(&working).unwrap();
        let outside = probe.build.path().join("outside-file");
        fs::write(&outside, "not-the-boxs\n").unwrap();
        let config = launchable("plan-swap-point")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(probe.rootfs.clone())))
            .with_dns(false)
            .with_session_dirs_mapped(
                home.clone(),
                working,
                vec![mapping(&home.join("from"), "/home/at", true)],
            );
        let sandbox_home = tempfile::tempdir_in(&probe.base_dir).unwrap();
        let sandbox = config
            .build(sandbox_home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let mut planned = sandbox
            .boxlaunch_spec(
                &NetPlan::none(),
                "probe",
                ["r:/home/at"],
                [("", ""); 0],
                None,
                BoxStreams::Pipes,
            )
            .expect("the plan");
        fs::remove_file(home.join("at")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("at")).unwrap();
        let ends = planned.take_pipe_ends().expect("the pipe ends");
        let Some(mut launching) = spawned(name, &mut planned) else {
            return;
        };
        let mut events: Vec<String> = Vec::new();
        let reading = launching.drive(&mut events).expect("driving the launch");
        drop(fs::File::from(ends.input));
        let output = drain(fs::File::from(ends.output));
        let error = drain(fs::File::from(ends.error));
        let _ = launching.wait();
        let (said, _) = (output.join().unwrap(), error.join().unwrap());
        assert_eq!(
            reading,
            boxplan::status::Launch::Failed {
                stage: boxplan::status::Stage::Mounted,
                errno: libc::ELOOP,
            },
            "{events:?}\n{said}"
        );
        assert_eq!(said, "", "the program ran");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "not-the-boxs\n");
    }

    /// The launcher's report with its known differences from hakoniwa's
    /// taken out: every bind it makes is `nodev`, and its root is `nosuid`
    /// and `nodev`.
    fn without_the_known_flags(launcher: &[String]) -> Vec<String> {
        launcher
            .iter()
            .map(|line| {
                let bind = ["/usr", "/run", "/state"]
                    .iter()
                    .any(|at| line.starts_with(&format!("flags {at} ")));
                if line.starts_with("flags / ") {
                    line.replace(" nosuid", "").replace(" nodev", "")
                } else if bind {
                    line.replace(" nodev", "")
                } else {
                    line.clone()
                }
            })
            .collect()
    }

    /// One session with attachments of every kind, launched by the box launcher
    /// and then by hakoniwa: a file read-only and one read-write that the
    /// build creates, a directory each way, `~/a` and `~/a/b`, a stow link
    /// that stays in the home, two attachments at one place, and a source from
    /// outside the session whose mount point is missing. Each box sees the
    /// same files, may write the same places, and differs from the other in
    /// nothing but what is known.
    #[tokio::test]
    async fn a_session_with_attachments_looks_the_same_from_both_launchers() {
        use std::io::Write as _;

        let name = "a_session_with_attachments_looks_the_same_from_both_launchers";
        let Some(probe) = probe(name) else {
            return;
        };
        let home = probe.build.path().join("home");
        for dir in [
            "dro",
            "drw",
            "a/b",
            "dotfiles/app/.config/app",
            ".config",
            "one",
            "two",
            "dup",
        ] {
            fs::create_dir_all(home.join(dir)).unwrap();
        }
        fs::write(home.join("ro.txt"), "ro-file\n").unwrap();
        fs::write(home.join("dro/in-dro"), "").unwrap();
        fs::write(home.join("a/top"), "").unwrap();
        fs::write(home.join("a/b/inner"), "").unwrap();
        fs::write(home.join("dotfiles/app/.config/app/conf"), "").unwrap();
        fs::write(home.join("one/1"), "").unwrap();
        fs::write(home.join("two/2"), "").unwrap();
        std::os::unix::fs::symlink("../dotfiles/app/.config/app", home.join(".config/app"))
            .unwrap();
        let working = probe.build.path().join("work");
        fs::create_dir_all(&working).unwrap();
        let outside = probe.build.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("ext"), "").unwrap();
        let attachment =
            |from: &Path, at: &str, read_only: bool, is_file: bool| common::FsMapping {
                host_path: from.to_str().unwrap().to_owned(),
                sandbox_path: Some(at.to_owned()),
                read_only,
                is_file,
                create_if_missing: true,
            };
        let attachments = vec![
            attachment(&home.join("ro.txt"), "/home/ro.txt", true, true),
            attachment(&home.join("made.json"), "/home/made.json", false, true),
            attachment(&home.join("dro"), "/home/dro", true, false),
            attachment(&home.join("drw"), "/home/drw", false, false),
            attachment(&home.join("a/b"), "/home/a/b", true, false),
            attachment(&home.join("a"), "/home/a", false, false),
            attachment(&home.join(".config/app"), "/home/.config/app", true, false),
            attachment(&home.join("one"), "/home/dup", true, false),
            attachment(&home.join("two"), "/home/dup", true, false),
            attachment(&outside, "/home/ext/new", true, false),
        ];
        let config = launchable("plan-attached")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(probe.rootfs.clone())))
            .with_dns(false)
            .with_session_dirs_mapped(home.clone(), working, attachments);
        let sandbox_home = tempfile::tempdir_in(&probe.base_dir).unwrap();
        let mut sandbox = config
            .build(sandbox_home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        assert_eq!(fs::read_to_string(home.join("made.json")).unwrap(), "{}");
        let plan = NetPlan::none();
        let args = [
            "l:/home/dro",
            "l:/home/drw",
            "l:/home/a",
            "l:/home/a/b",
            "l:/home/.config/app",
            "l:/home/dup",
            "l:/home/ext/new",
            "r:/home/ro.txt",
            "r:/home/made.json",
            "w:/home/ro.txt",
            "w:/home/made.json",
            "w:/home/dro/x",
            "w:/home/drw/x",
            "w:/home/a/y",
            "w:/home/a/b/y",
            "w:/home/.config/app/x",
            "w:/home/dup/x",
            "w:/home/ext/new/x",
        ];
        let env = [("", ""); 0];

        // The box launcher's path first: the mount point it has to make,
        // `~/ext/new`, is then one hakoniwa finds made.
        let mut planned = sandbox
            .boxlaunch_spec(&plan, "probe", args, env, None, BoxStreams::Pipes)
            .expect("the plan");
        assert!(home.join("ext/new").is_dir());
        let ends = planned.take_pipe_ends().expect("the pipe ends");
        let Some(mut launching) = launched(name, &mut planned) else {
            return;
        };
        drop(fs::File::from(ends.input));
        let output = drain(fs::File::from(ends.output));
        let error = drain(fs::File::from(ends.error));
        let exit = launching.wait().expect("waiting for the box");
        let (launcher_out, launcher_err) = (output.join().unwrap(), error.join().unwrap());
        assert_eq!(
            exit.code(),
            Some(3),
            "{exit:?}\n{launcher_out}\n{launcher_err}"
        );
        drop(launching);
        drop(planned);
        let launcher = report(&launcher_out);
        for expected in [
            "l:/home/dro in-dro",
            "l:/home/drw",
            "l:/home/a b top",
            "l:/home/a/b inner",
            "l:/home/.config/app conf",
            "l:/home/dup 2",
            "l:/home/ext/new ext",
            "file /home/ro.txt ro-file",
            "file /home/made.json {}",
            "w /home/ro.txt 30",
            "w /home/made.json 0",
            "w /home/dro/x 30",
            "w /home/drw/x 0",
            "w /home/a/y 0",
            "w /home/a/b/y 30",
            "w /home/.config/app/x 30",
            "w /home/dup/x 30",
            "w /home/ext/new/x 30",
        ] {
            assert!(
                launcher.iter().any(|line| line == expected),
                "the launcher's box did not say {expected:?}:\n{launcher_out}"
            );
        }
        // What the first box wrote goes, so the second starts from the same
        // home.
        assert_eq!(
            fs::read_to_string(home.join("ro.txt")).unwrap(),
            "ro-file\n"
        );
        fs::remove_file(home.join("drw/x")).unwrap();
        fs::remove_file(home.join("a/y")).unwrap();
        fs::write(home.join("made.json"), "{}").unwrap();
        assert!(!home.join("one/x").exists() && !outside.join("x").exists());

        // The hakoniwa path, as every box runs today.
        let container = sandbox.new_container(&plan).expect("the container");
        let mut command = sandbox
            .command(&container, "probe", args, env)
            .expect("the command");
        let (input, mut feed) = pipe();
        command.stdin(hakoniwa::Stdio::from(input));
        command.stdout(hakoniwa::Stdio::MakePipe);
        command.stderr(hakoniwa::Stdio::MakePipe);
        let mut child = command
            .spawn()
            .expect("spawning the probe through hakoniwa");
        writeln!(feed).unwrap();
        drop(feed);
        let output = drain(child.stdout.take().expect("hakoniwa's stdout"));
        let error = drain(child.stderr.take().expect("hakoniwa's stderr"));
        let status = child.wait().expect("waiting for the hakoniwa box");
        let (hakoniwa_out, hakoniwa_err) = (output.join().unwrap(), error.join().unwrap());
        assert_eq!(
            status.code, 3,
            "the hakoniwa box: {status:?}\n{hakoniwa_out}\n{hakoniwa_err}"
        );

        let launcher = without_the_known_flags(&launcher);
        // hakoniwa's box shows the directory its attachments were staged in;
        // the launcher binds each attachment where it goes and stages none.
        let hakoniwa: Vec<String> = report(&hakoniwa_out)
            .into_iter()
            .filter(|line| !line.starts_with("own /.minimal-patch "))
            .collect();
        let only_launcher: Vec<&str> = launcher
            .iter()
            .filter(|l| !hakoniwa.contains(l))
            .map(String::as_str)
            .collect();
        let only_hakoniwa: Vec<&str> = hakoniwa
            .iter()
            .filter(|l| !launcher.contains(l))
            .map(String::as_str)
            .collect();
        // The session, as for a box with no attachment, and nothing else.
        let (known_launcher, known_hakoniwa) = known_differences();
        assert_eq!(
            (only_launcher.as_slice(), only_hakoniwa.as_slice()),
            (known_launcher.as_slice(), known_hakoniwa.as_slice()),
            "the two boxes differ in what is not known: launcher {only_launcher:?} hakoniwa \
             {only_hakoniwa:?}"
        );
    }

    /// An attachment whose source leaves the home is refused by both launchers in
    /// the same words: by the box launcher when the box is planned, by
    /// hakoniwa's box before its program runs.
    #[tokio::test]
    async fn an_attachment_that_leaves_the_home_is_refused_in_the_same_words_by_both() {
        let name = "an_attachment_that_leaves_the_home_is_refused_in_the_same_words_by_both";
        let Some(probe) = probe(name) else {
            return;
        };
        let outside = probe.build.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        for way in ["climbing", "absolute", "dotdot"] {
            let home = probe.build.path().join(format!("home-{way}"));
            fs::create_dir_all(home.join("x")).unwrap();
            fs::create_dir_all(home.join("target")).unwrap();
            let from = match way {
                "climbing" => {
                    std::os::unix::fs::symlink("../outside", home.join("up")).unwrap();
                    home.join("up")
                }
                "absolute" => {
                    std::os::unix::fs::symlink(&outside, home.join("abs")).unwrap();
                    home.join("abs")
                }
                _ => home.join("x/../../outside"),
            };
            let working = probe.build.path().join(format!("work-{way}"));
            fs::create_dir_all(&working).unwrap();
            let config = launchable(format!("plan-leaves-{way}"))
                .with_rootfs(std::iter::once(SandboxMapped::Dir(probe.rootfs.clone())))
                .with_dns(false)
                .with_session_dirs_mapped(
                    home.clone(),
                    working,
                    vec![mapping(&from, "/home/target", false)],
                );
            let sandbox_home = tempfile::tempdir_in(&probe.base_dir).unwrap();
            let mut sandbox = config
                .build(sandbox_home.path().join("sandbox"), ())
                .await
                .expect("building the sandbox");
            let plan = NetPlan::none();
            let refused = match sandbox.boxlaunch_spec(
                &plan,
                "probe",
                ["l:/home/target"],
                [("", ""); 0],
                None,
                BoxStreams::Pipes,
            ) {
                Err(PlanError::Refused(refused @ Refusal::AttachmentRefused { .. })) => {
                    refused.to_string()
                }
                other => panic!("{way}: the launcher's plan: {other:?}"),
            };

            let container = sandbox.new_container(&plan).expect("the container");
            let mut command = sandbox
                .command(&container, "probe", ["l:/home/target"], [("", ""); 0])
                .expect("the command");
            command.stdin(hakoniwa::Stdio::from(pipe().0));
            command.stdout(hakoniwa::Stdio::MakePipe);
            command.stderr(hakoniwa::Stdio::MakePipe);
            let mut child = command
                .spawn()
                .expect("spawning the probe through hakoniwa");
            let output = drain(child.stdout.take().expect("hakoniwa's stdout"));
            let error = drain(child.stderr.take().expect("hakoniwa's stderr"));
            let status = child.wait().expect("waiting for the hakoniwa box");
            let (hakoniwa_out, hakoniwa_err) = (output.join().unwrap(), error.join().unwrap());
            assert_eq!(hakoniwa_out, "", "{way}: hakoniwa's program ran");
            assert_eq!(
                status.code,
                crate::UNSTARTED_PROGRAM_CODE,
                "{way}: {status:?}\n{hakoniwa_err}"
            );
            assert_eq!(
                hakoniwa_err.trim_end(),
                format!("minimal: sandbox: {refused}"),
                "{way}"
            );
            eprintln!("{way}: both said: {refused}");
        }
    }

    /// The same box, launched by hakoniwa through `new_container` and by the
    /// box launcher through `boxlaunch_spec`, runs the same program and sees
    /// the same things: its arguments, ids, pid, directory, host name, umask,
    /// credentials, seal, environment, root, devices, links, modes, mount
    /// flags, input, output and exit code, and the trust store written into
    /// its rootfs after the build.
    #[tokio::test]
    async fn a_box_launched_by_the_launcher_sees_what_a_hakoniwa_box_sees() {
        use std::io::Write as _;

        let name = "a_box_launched_by_the_launcher_sees_what_a_hakoniwa_box_sees";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        std::os::unix::fs::symlink("usr/bin", rootfs.join("sbin")).unwrap();

        let config = launchable("plan-e2e")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_hostname("planbox")
            .with_env_var("PLAN_PROBE", "from-config");
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = config
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        // What minimald adds to a box's trust store after the build: files
        // and a link by hash under the rootfs's `etc/ssl/certs`, a directory
        // these packages do not ship.
        let certs = sandbox.rootfs().join("etc/ssl/certs");
        fs::create_dir_all(&certs).unwrap();
        fs::write(certs.join("minimal-box-cas.pem"), "added-cas\n").unwrap();
        fs::write(certs.join("ca-certificates.crt"), "bundle\n").unwrap();
        fs::write(certs.join("minimal-box-ca-0011223344556677.pem"), "one\n").unwrap();
        std::os::unix::fs::symlink(
            "minimal-box-ca-0011223344556677.pem",
            certs.join("0a1b2c3d.0"),
        )
        .unwrap();
        let plan = NetPlan::none();
        let args = ["arg1"];
        let env = [("PLAN_EXTRA", "x")];

        // The hakoniwa path, as every box runs today.
        let container = sandbox.new_container(&plan).expect("the container");
        let mut command = sandbox
            .command(&container, "probe", args, env)
            .expect("the command");
        let (input, mut feed) = pipe();
        command.stdin(hakoniwa::Stdio::from(input));
        command.stdout(hakoniwa::Stdio::MakePipe);
        command.stderr(hakoniwa::Stdio::MakePipe);
        let mut child = command
            .spawn()
            .expect("spawning the probe through hakoniwa");
        writeln!(feed, "stdin-line").unwrap();
        drop(feed);
        let output = drain(child.stdout.take().expect("hakoniwa's stdout"));
        let error = drain(child.stderr.take().expect("hakoniwa's stderr"));
        let status = child.wait().expect("waiting for the hakoniwa box");
        let (hakoniwa_out, hakoniwa_err) = (output.join().unwrap(), error.join().unwrap());
        assert_eq!(
            status.code, 3,
            "the hakoniwa box: {status:?}\n{hakoniwa_out}\n{hakoniwa_err}"
        );

        // The box launcher's path.
        let mut planned = sandbox
            .boxlaunch_spec(&plan, "probe", args, env, None, BoxStreams::Pipes)
            .expect("the plan");
        let ends = planned.take_pipe_ends().expect("the pipe ends");
        let mut launching = match planned.spawn() {
            Ok(launching) => launching,
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM | libc::ENOSPC | libc::ENOSYS)
                ) =>
            {
                skip(
                    name,
                    &format!("this host refuses clone3 with a new user namespace: {e}"),
                );
                return;
            }
            Err(e) => panic!("spawning the box: {e}"),
        };
        let mut events: Vec<String> = Vec::new();
        let reading = launching.drive(&mut events).expect("driving the launch");
        assert_eq!(reading, boxplan::status::Launch::Started, "{events:?}");
        let mut feed = fs::File::from(ends.input);
        writeln!(feed, "stdin-line").unwrap();
        drop(feed);
        let output = drain(fs::File::from(ends.output));
        let error = drain(fs::File::from(ends.error));
        let exit = launching.wait().expect("waiting for the box");
        let (launcher_out, launcher_err) = (output.join().unwrap(), error.join().unwrap());
        assert_eq!(
            exit.code(),
            Some(3),
            "the launcher's box: {exit:?} {events:?}\n{launcher_out}\n{launcher_err}"
        );
        assert_eq!(launcher_err, "to-stderr\n");
        assert_eq!(hakoniwa_err, "to-stderr\n");

        let launcher = report(&launcher_out);
        for expected in [
            "argv0 /usr/bin/probe",
            "arg arg1",
            "ids 1000 1000 1000 1000",
            "pid 1 0",
            "cwd /build",
            "hostname planbox",
            "nnp 1",
            "vsock 97",
            "inet 0",
            "env PLAN_PROBE=from-config",
            "env PLAN_EXTRA=x",
            "env IS_SANDBOX=1",
            "link /lib64 /usr/lib",
            "link /sbin usr/bin",
            "certs 0a1b2c3d.0 ca-certificates.crt minimal-box-ca-0011223344556677.pem \
             minimal-box-cas.pem",
            "link /etc/ssl/certs/0a1b2c3d.0 minimal-box-ca-0011223344556677.pem",
            "file /etc/ssl/certs/minimal-box-cas.pem added-cas",
            "file /etc/ssl/certs/ca-certificates.crt bundle",
            "stdin stdin-line",
            "write-root 30",
        ] {
            assert!(
                launcher.iter().any(|line| line == expected),
                "the launcher's box did not say {expected:?}:\n{launcher_out}"
            );
        }
        // Every bind the launcher makes is `nodev`, by its design, and its
        // root is `nosuid` and `nodev`: a known difference in mount flags,
        // so it is taken out before the two are compared.
        let launcher: Vec<String> = launcher
            .iter()
            .map(|line| {
                let bind = ["/", "/usr", "/build", "/run", "/state"]
                    .iter()
                    .any(|at| line.starts_with(&format!("flags {at} ")));
                if line.starts_with("flags / ") {
                    line.replace(" nosuid", "").replace(" nodev", "")
                } else if bind {
                    line.replace(" nodev", "")
                } else {
                    line.clone()
                }
            })
            .collect();
        let hakoniwa = report(&hakoniwa_out);
        let only_launcher: Vec<&str> = launcher
            .iter()
            .filter(|l| !hakoniwa.contains(l))
            .map(String::as_str)
            .collect();
        let only_hakoniwa: Vec<&str> = hakoniwa
            .iter()
            .filter(|l| !launcher.contains(l))
            .map(String::as_str)
            .collect();
        // The known difference, and no other: the launcher makes the program
        // the leader of a session of its own; the bare sandbox leaves it in
        // its parent's (minimald asks for a session for every box).
        let (known_launcher, known_hakoniwa) = known_differences();
        assert_eq!(
            (only_launcher.as_slice(), only_hakoniwa.as_slice()),
            (known_launcher.as_slice(), known_hakoniwa.as_slice()),
            "the two boxes differ in what is not known: launcher {only_launcher:?} hakoniwa \
             {only_hakoniwa:?}"
        );
        drop(launching);
        drop(planned);
    }

    /// What one run left: its result, what its writers got, its output
    /// files, and the pids its spawn hook was told.
    struct Ran {
        result: Result<(), Error>,
        out: String,
        err: String,
        file_out: String,
        file_err: String,
        hooked: usize,
    }

    /// Which run a test asks of its sandbox.
    #[derive(Clone, Copy, PartialEq)]
    enum Through {
        /// [`Sandbox::run_with_cancel`], of a sandbox that names no launcher.
        Hakoniwa,
        /// [`Sandbox::run_launched`].
        Launcher,
        /// [`Sandbox::run_with_cancel`], of a sandbox whose config names the
        /// box launcher.
        Chosen,
    }

    /// Runs the probe twice in a sandbox of its own, through the box
    /// launcher's run or hakoniwa's: once to pass, with a line on its stdin,
    /// then once to exit 3.
    async fn run_twice(base_dir: &Path, rootfs: &Path, through: Through) -> Ran {
        use std::io::Write as _;

        let home = tempfile::tempdir_in(base_dir).unwrap();
        let config = match through {
            Through::Chosen => {
                launchable("run-e2e").with_launcher(crate::config::BoxLauncherChoice::Boxlaunch)
            }
            Through::Hakoniwa | Through::Launcher => {
                launchable("run-e2e").with_launcher(crate::config::BoxLauncherChoice::Hakoniwa)
            }
        };
        let mut sandbox = config
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs.to_path_buf())))
            .with_dns(false)
            .with_hostname("runbox")
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let hooked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let told = hooked.clone();
        let options = crate::RunOptions {
            stdin: Some(Box::new(|mut pipe: fs::File| writeln!(pipe, "stdin-line"))),
            on_spawn: Some(Box::new(move |_pid| {
                told.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(Box::new(()))
            })),
            ..crate::RunOptions::default()
        };
        let invocation = |args: &[&str]| crate::config::Invocation {
            executable: "probe".to_owned(),
            args: args.iter().map(|&arg| arg.to_owned()).collect(),
            envs: std::collections::HashMap::default(),
        };
        let invocations = vec![invocation(&["ok", "arg1"]), invocation(&[])];
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = if through == Through::Launcher {
            sandbox
                .run_launched(invocations, Some(&mut out), Some(&mut err), options)
                .await
        } else {
            sandbox
                .run_with_cancel(invocations, Some(&mut out), Some(&mut err), options)
                .await
        };
        let file = |name: &str| fs::read_to_string(sandbox.base_dir.join(name)).unwrap();
        Ran {
            result,
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
            file_out: file("stdout"),
            file_err: file("stderr"),
            hooked: hooked.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// A run of two invocations through the box launcher
    /// ([`Sandbox::run_launched`]) reads as the same run through hakoniwa:
    /// the invocation that failed with its index, code and the end of its
    /// stderr, what the writers and the output files got, the stdin
    /// of the first invocation only, and one call of the spawn hook each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_reads_the_same_from_both_launchers() {
        let name = "a_run_reads_the_same_from_both_launchers";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let hakoniwa = run_twice(&base_dir, &rootfs, Through::Hakoniwa).await;
        let launcher = run_twice(&base_dir, &rootfs, Through::Launcher).await;

        let failed = |ran: &Ran| match &ran.result {
            Err(Error::Execution(crate::error::ExecutionError::InvocationFailed {
                idx,
                code,
                reason,
                stderr,
                stdout: _,
            })) => (*idx, *code, reason.clone(), stderr.clone()),
            other => panic!(
                "the run did not fail at an invocation: {other:?}\n{}",
                ran.out
            ),
        };
        // A known difference: hakoniwa's reason names the closure its run
        // execs the program from, and the launcher's names the program.
        let failed_with = |reason: &str| (1, 3, reason.to_owned(), "to-stderr\n".to_owned());
        assert_eq!(
            failed(&hakoniwa),
            failed_with("process(<closure>) exited with code 3")
        );
        assert_eq!(
            failed(&launcher),
            failed_with("process(/usr/bin/probe) exited with code 3")
        );
        for ran in [&hakoniwa, &launcher] {
            assert_eq!(ran.hooked, 2);
            assert_eq!(ran.err, "to-stderr\nto-stderr\n");
            assert_eq!(ran.file_err, ran.err);
            assert_eq!(ran.file_out, ran.out);
            let lines = report(&ran.out);
            for expected in ["arg ok", "arg arg1", "stdin stdin-line", "stdin "] {
                assert_eq!(
                    lines.iter().filter(|line| *line == expected).count(),
                    1,
                    "{expected:?} in:\n{}",
                    ran.out
                );
            }
        }

        let distinct = |text: &str, flags: bool| {
            let mut lines = report(text);
            if flags {
                lines = without_the_known_flags(&lines)
                    .iter()
                    .map(|line| match line.strip_prefix("flags /build ") {
                        Some(_) => line.replace(" nodev", ""),
                        None => line.clone(),
                    })
                    .collect();
            }
            lines.dedup();
            lines
        };
        let (of_launcher, of_hakoniwa) = (
            distinct(&launcher.out, true),
            distinct(&hakoniwa.out, false),
        );
        let only_launcher: Vec<&str> = of_launcher
            .iter()
            .filter(|l| !of_hakoniwa.contains(l))
            .map(String::as_str)
            .collect();
        let only_hakoniwa: Vec<&str> = of_hakoniwa
            .iter()
            .filter(|l| !of_launcher.contains(l))
            .map(String::as_str)
            .collect();
        let (known_launcher, known_hakoniwa) = known_differences();
        assert_eq!(
            (only_launcher.as_slice(), only_hakoniwa.as_slice()),
            (known_launcher.as_slice(), known_hakoniwa.as_slice()),
        );
    }

    /// A sandbox whose config names the box launcher runs through it: the
    /// one run path gives what [`Sandbox::run_launched`] gives, the reason
    /// that names the program included.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sandbox_that_names_the_box_launcher_runs_through_it() {
        let name = "a_sandbox_that_names_the_box_launcher_runs_through_it";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let chosen = run_twice(&base_dir, &rootfs, Through::Chosen).await;
        let launcher = run_twice(&base_dir, &rootfs, Through::Launcher).await;
        match (&chosen.result, &launcher.result) {
            (
                Err(Error::Execution(crate::error::ExecutionError::InvocationFailed {
                    idx: 1,
                    code: 3,
                    reason,
                    ..
                })),
                Err(Error::Execution(crate::error::ExecutionError::InvocationFailed {
                    reason: of_launcher,
                    ..
                })),
            ) => {
                assert_eq!(reason, "process(/usr/bin/probe) exited with code 3");
                assert_eq!(reason, of_launcher);
            }
            other => panic!("the runs did not fail at an invocation: {other:?}"),
        }
        assert_eq!(chosen.hooked, launcher.hooked);
        assert_eq!(chosen.err, launcher.err);
        assert_eq!(
            without_the_known_flags(&report(&chosen.out)),
            without_the_known_flags(&report(&launcher.out))
        );
    }

    /// A box that reads the host as a build box's fetch does, its program a
    /// file of the host at a path of its own, runs the same through both
    /// launchers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_box_of_host_paths_runs_the_same_from_both_launchers() {
        const SCRIPT: &str = "for p in /usr/bin /lib /lib64 /bin /etc/ssl /fetcher /build; do \
            if [ -e $p ]; then echo $p yes; else echo $p no; fi; done; \
            if : 2>/dev/null >/usr/written; then echo wrote; else echo read-only; fi; pwd";
        let name = "a_box_of_host_paths_runs_the_same_from_both_launchers";
        if let Some(why) = host_refuses() {
            skip(name, &why);
            return;
        }
        let Ok(shell) = fs::canonicalize("/bin/sh") else {
            skip(name, "the host has no /bin/sh");
            return;
        };
        let base_dir = crate::tests::box_base_dir("plan-e2e");
        let mut ran = Vec::new();
        for launcher in [
            crate::config::BoxLauncherChoice::Hakoniwa,
            crate::config::BoxLauncherChoice::Boxlaunch,
        ] {
            let home = tempfile::tempdir_in(&base_dir).unwrap();
            let mut sandbox = launchable("host-paths")
                .with_launcher(launcher)
                .with_isolated_wd(std::iter::empty())
                .with_read_only_host_paths(
                    ["/usr", "/lib", "/lib64", "/etc/ssl"].map(PathBuf::from),
                )
                .with_read_only_file(&shell, "/fetcher")
                .with_plan(NetPlan::none())
                .build(home.path().join("sandbox"), ())
                .await
                .expect("building the sandbox");
            let invocation = crate::config::Invocation {
                executable: "/fetcher".to_owned(),
                args: vec!["-c".to_owned(), SCRIPT.to_owned()],
                envs: std::collections::HashMap::default(),
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let result = sandbox
                .run_with_cancel(
                    vec![invocation],
                    Some(&mut out),
                    Some(&mut err),
                    crate::RunOptions::default(),
                )
                .await;
            ran.push((
                result.map_err(|e| e.to_string()),
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            ));
        }
        assert_eq!(ran[0].0, Ok(()), "{:?}", ran[0]);
        assert!(ran[0].1.contains("/fetcher yes\n"), "{:?}", ran[0]);
        assert!(ran[0].1.contains("read-only\n"), "{:?}", ran[0]);
        assert_eq!(ran[0], ran[1]);
    }

    /// A box bound to a host directory, with one attachment that lands in that
    /// directory and one that lands outside it, runs the same through both
    /// launchers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bound_box_with_attachments_runs_the_same_from_both_launchers() {
        const SCRIPT: &str = "cat data/f /opt/data/f; \
            if : 2>/dev/null >data/written; then echo wrote; else echo read-only; fi; \
            if : 2>/dev/null >made; then echo made; else echo refused; fi; pwd";
        let name = "a_bound_box_with_attachments_runs_the_same_from_both_launchers";
        if let Some(why) = host_refuses() {
            skip(name, &why);
            return;
        }
        let Ok(shell) = fs::canonicalize("/bin/sh") else {
            skip(name, "the host has no /bin/sh");
            return;
        };
        let base_dir = crate::tests::box_base_dir("plan-e2e");
        let dirs = tempfile::tempdir_in(&base_dir).unwrap();
        let (work, source) = (dirs.path().join("work"), dirs.path().join("source"));
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("f"), "attached\n").unwrap();
        let inside = format!("{}/data", work.display());
        let mut ran = Vec::new();
        for launcher in [
            crate::config::BoxLauncherChoice::Hakoniwa,
            crate::config::BoxLauncherChoice::Boxlaunch,
        ] {
            let home = tempfile::tempdir_in(&base_dir).unwrap();
            let mut sandbox = launchable("bound-attachments")
                .with_launcher(launcher)
                .with_wd(
                    work.clone(),
                    false,
                    vec![
                        mapping(&source, &inside, false),
                        mapping(&source, "/opt/data", false),
                    ],
                )
                .with_read_only_host_paths(
                    ["/usr", "/lib", "/lib64", "/etc/ssl"].map(PathBuf::from),
                )
                .with_read_only_file(&shell, "/fetcher")
                .with_plan(NetPlan::none())
                .build(home.path().join("sandbox"), ())
                .await
                .expect("building the sandbox");
            let invocation = crate::config::Invocation {
                executable: "/fetcher".to_owned(),
                args: vec!["-c".to_owned(), SCRIPT.to_owned()],
                envs: std::collections::HashMap::default(),
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let result = sandbox
                .run_with_cancel(
                    vec![invocation],
                    Some(&mut out),
                    Some(&mut err),
                    crate::RunOptions::default(),
                )
                .await;
            let _ = fs::remove_file(work.join("made"));
            ran.push((
                result.map_err(|e| e.to_string()),
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            ));
        }
        assert_eq!(ran[0].0, Ok(()), "{:?}", ran[0]);
        assert!(
            ran[0]
                .1
                .starts_with("attached\nattached\nread-only\nmade\n"),
            "{:?}",
            ran[0]
        );
        assert_eq!(ran[0], ran[1]);
    }

    /// A file at the top of a box's rootfs is in neither launcher's box, and
    /// the directories beside it are in both.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_top_level_file_of_the_rootfs_is_in_neither_launchers_box() {
        const SCRIPT: &str = "if [ -e /README ]; then echo a-file; else echo no-file; fi; \
            cat /opt/beside";
        let name = "a_top_level_file_of_the_rootfs_is_in_neither_launchers_box";
        if let Some(why) = host_refuses() {
            skip(name, &why);
            return;
        }
        let Ok(shell) = fs::canonicalize("/bin/sh") else {
            skip(name, "the host has no /bin/sh");
            return;
        };
        let base_dir = crate::tests::box_base_dir("plan-e2e");
        let dirs = tempfile::tempdir_in(&base_dir).unwrap();
        let layer = dirs.path().join("layer");
        fs::create_dir_all(layer.join("opt")).unwrap();
        fs::write(layer.join("README"), "at the top\n").unwrap();
        fs::write(layer.join("opt/beside"), "beside\n").unwrap();
        let mut ran = Vec::new();
        for launcher in [
            crate::config::BoxLauncherChoice::Hakoniwa,
            crate::config::BoxLauncherChoice::Boxlaunch,
        ] {
            let home = tempfile::tempdir_in(&base_dir).unwrap();
            let mut sandbox = launchable("rootfs-file")
                .with_launcher(launcher)
                .with_rootfs(std::iter::once(SandboxMapped::Dir(layer.clone())))
                .with_read_only_host_paths(["/usr", "/lib", "/lib64"].map(PathBuf::from))
                .with_read_only_file(&shell, "/fetcher")
                .with_plan(NetPlan::none())
                .build(home.path().join("sandbox"), ())
                .await
                .expect("building the sandbox");
            let invocation = crate::config::Invocation {
                executable: "/fetcher".to_owned(),
                args: vec!["-c".to_owned(), SCRIPT.to_owned()],
                envs: std::collections::HashMap::default(),
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let result = sandbox
                .run_with_cancel(
                    vec![invocation],
                    Some(&mut out),
                    Some(&mut err),
                    crate::RunOptions::default(),
                )
                .await;
            ran.push((
                result.map_err(|e| e.to_string()),
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            ));
        }
        assert_eq!(ran[0].0, Ok(()), "{:?}", ran[0]);
        assert_eq!(ran[0].1, "no-file\nbeside\n", "{:?}", ran[0]);
        assert_eq!(ran[0], ran[1]);
    }

    /// An invocation run on this process's own streams
    /// ([`Sandbox::run_launched_inheriting`]) ends as the launcher accounts
    /// for it: the program's own code, and the reason that names it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_on_the_callers_streams_gives_the_programs_end() {
        let name = "a_run_on_the_callers_streams_gives_the_programs_end";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("run-inheriting")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs.clone())))
            .with_dns(false)
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let invocation = |args: &[&str]| crate::config::Invocation {
            executable: "probe".to_owned(),
            args: args.iter().map(|&arg| arg.to_owned()).collect(),
            envs: std::collections::HashMap::default(),
        };
        let passed = sandbox
            .run_launched_inheriting(&invocation(&["ok"]))
            .await
            .unwrap();
        assert_eq!((passed.code, passed.exit_code), (0, Some(0)));
        let failed = sandbox
            .run_launched_inheriting(&invocation(&[]))
            .await
            .unwrap();
        assert_eq!((failed.code, failed.exit_code), (3, Some(3)));
        assert_eq!(failed.reason, "process(/usr/bin/probe) exited with code 3");
    }

    /// Runs `script` in a box on a terminal a caller holds, of 33 rows and 77
    /// columns. The caller types `typed` once the terminal has shown
    /// `cue`. Gives the run's end, what the terminal showed, and whether
    /// the caller's terminal has the modes it had; `None` after saying why
    /// this host cannot run it.
    async fn run_on_a_terminal(
        name: &str,
        script: &str,
        cue: &'static str,
        typed: &'static [u8],
    ) -> Option<(crate::launch_run::LaunchEnd, String, bool)> {
        if let Some(why) = host_refuses() {
            skip(name, &why);
            return None;
        }
        let Ok(shell) = fs::canonicalize("/bin/sh") else {
            skip(name, "the host has no /bin/sh");
            return None;
        };
        let base_dir = crate::tests::box_base_dir("plan-e2e");
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("run-terminal")
            .with_isolated_wd(std::iter::empty())
            .with_read_only_host_paths(["/usr", "/lib", "/lib64"].map(PathBuf::from))
            .with_read_only_file(&shell, "/fetcher")
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let size = libc::winsize {
            ws_row: 33,
            ws_col: 77,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: both out-pointers are valid, the size outlives the call,
        // and the name and termios pointers may be null.
        let opened = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &raw const size,
            )
        };
        assert_eq!(opened, 0, "{}", io::Error::last_os_error());
        // SAFETY: openpty succeeded, so both are open descriptors this test
        // owns and nothing else closes.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        let local_modes = |terminal: &OwnedFd| {
            let mut modes = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: tcgetattr writes one termios into memory of that size
            // on this stack, and filled it when it returns 0.
            unsafe {
                assert_eq!(libc::tcgetattr(terminal.as_raw_fd(), modes.as_mut_ptr()), 0);
                modes.assume_init().c_lflag
            }
        };
        let before = local_modes(&slave);
        let mut caller = fs::File::from(master);
        let shown = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let (mut shown, mut cued, mut chunk) = (Vec::new(), false, [0_u8; 4096]);
            while let Ok(count) = caller.read(&mut chunk)
                && count > 0
            {
                shown.extend_from_slice(&chunk[..count]);
                if !cued && String::from_utf8_lossy(&shown).contains(cue) {
                    caller.write_all(typed).unwrap();
                    cued = true;
                }
            }
            String::from_utf8_lossy(&shown).into_owned()
        });
        let invocation = crate::config::Invocation {
            executable: "/fetcher".to_owned(),
            args: vec!["-c".to_owned(), script.to_owned()],
            envs: std::collections::HashMap::default(),
        };
        let end = sandbox
            .run_launched_on(
                &invocation,
                slave.try_clone().unwrap(),
                slave.try_clone().unwrap(),
                slave.try_clone().unwrap(),
            )
            .await
            .unwrap();
        let restored = local_modes(&slave) == before;
        drop(slave);
        Some((end, shown.join().unwrap(), restored))
    }

    /// A run on a caller's terminal gives the box a terminal of its own, of
    /// the caller's size: the program finds it by name, reads from it what
    /// the caller types, and the caller's terminal has its modes back when
    /// the run ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_on_a_terminal_gives_the_box_a_terminal_of_its_own() {
        const SCRIPT: &str = "tty; stty size; \
            if [ -t 0 ] && [ -t 1 ] && [ -t 2 ]; then echo all-terminals; fi; \
            read line; echo got=$line";
        let name = "a_run_on_a_terminal_gives_the_box_a_terminal_of_its_own";
        let Some((end, shown, restored)) =
            run_on_a_terminal(name, SCRIPT, "all-terminals", b"typed\n").await
        else {
            return;
        };
        assert_eq!((end.code, end.exit_code), (0, Some(0)), "{shown}");
        for expected in ["/dev/console", "33 77", "all-terminals", "got=typed"] {
            assert!(shown.contains(expected), "{expected}: {shown}");
        }
        assert!(restored);
    }

    /// The interrupt key typed at the caller's terminal interrupts the
    /// program in the box: the key is a byte to the relay, and the box's
    /// own terminal makes the signal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_interrupt_key_on_the_callers_terminal_interrupts_the_program() {
        let name = "the_interrupt_key_on_the_callers_terminal_interrupts_the_program";
        let Some((end, shown, restored)) =
            run_on_a_terminal(name, "echo waiting; exec sleep 30", "waiting", b"\x03").await
        else {
            return;
        };
        assert_eq!(end.code, 128 + libc::SIGINT, "{end:?} {shown}");
        assert!(restored);
    }

    /// The variable that makes [`a_process_that_runs_on_its_own_terminal`]
    /// run: the script of its box.
    const OWN_RUN_SCRIPT: &str = "MINIMAL_TEST_OWN_TERMINAL_RUN";

    /// The process of the three tests below: says which id slot it took, runs
    /// the script it is given in a box on its own standard streams, and
    /// exits with the run's code. Run by
    /// itself it does nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_process_that_runs_on_its_own_terminal() {
        let Ok(script) = std::env::var(OWN_RUN_SCRIPT) else {
            return;
        };
        let shell = fs::canonicalize("/bin/sh").unwrap();
        let base_dir = crate::tests::box_base_dir("plan-e2e");
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("run-own-terminal")
            .with_isolated_wd(std::iter::empty())
            .with_read_only_host_paths(["/usr", "/lib", "/lib64"].map(PathBuf::from))
            .with_read_only_file(&shell, "/fetcher")
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let invocation = crate::config::Invocation {
            executable: "/fetcher".to_owned(),
            args: vec!["-c".to_owned(), script],
            envs: std::collections::HashMap::default(),
        };
        sandbox.config.id_slot = crate::config::take_id_slot();
        if let Some(slot) = &sandbox.config.id_slot {
            println!("slot {}", slot.number());
        }
        let end = sandbox.run_launched_inheriting(&invocation).await.unwrap();
        std::process::exit(end.code);
    }

    /// Runs `script` in a box from a process of its own, whose standard
    /// streams are a terminal this test holds, and does `then` to the
    /// terminal and the process once the terminal has shown `cue`, with what
    /// it has shown so far. Gives how
    /// the process ended, what the terminal showed, and whether the terminal
    /// has the modes it had; `None` after saying why this host cannot run
    /// it.
    fn run_from_a_process_on_a_terminal(
        name: &str,
        script: &str,
        cue: &str,
        then: impl FnOnce(&mut fs::File, &std::process::Child, &str),
    ) -> Option<(std::process::ExitStatus, String, bool)> {
        run_from_a_process_whose_input_is_a_terminal(name, script, cue, [None, None], then)
    }

    /// The process of the tests here that run a box from a process of its
    /// own ([`a_process_that_runs_on_its_own_terminal`]).
    fn own_run() -> std::process::Command {
        let mut process = std::process::Command::new(std::env::current_exe().unwrap());
        process
            .arg("launch_plan::tests::a_process_that_runs_on_its_own_terminal")
            .args(["--exact", "--nocapture", "--test-threads=1"]);
        process
    }

    /// [`own_run`] as a background job of a shell whose controlling terminal
    /// is its standard input. The shell exits with the job's status.
    fn own_run_in_the_background() -> std::process::Command {
        use std::os::unix::process::CommandExt as _;
        let run = own_run();
        let mut shell = std::process::Command::new("/bin/sh");
        shell
            .args(["-c", "set -m; \"$0\" \"$@\" & wait $!; exit $?"])
            .arg(run.get_program())
            .args(run.get_args());
        // SAFETY: setsid and ioctl are async-signal-safe, and TIOCSCTTY
        // takes a number.
        unsafe {
            shell.pre_exec(|| {
                if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        shell
    }

    /// As [`run_from_a_process_on_a_terminal`], with the process's output
    /// and error stream each the terminal or, where `files` names one, that
    /// file.
    fn run_from_a_process_whose_input_is_a_terminal(
        name: &str,
        script: &str,
        cue: &str,
        files: [Option<&Path>; 2],
        then: impl FnOnce(&mut fs::File, &std::process::Child, &str),
    ) -> Option<(std::process::ExitStatus, String, bool)> {
        run_from(own_run(), name, script, cue, files, then)
    }

    /// As [`run_from_a_process_whose_input_is_a_terminal`], from `process`.
    fn run_from(
        mut process: std::process::Command,
        name: &str,
        script: &str,
        cue: &str,
        files: [Option<&Path>; 2],
        then: impl FnOnce(&mut fs::File, &std::process::Child, &str),
    ) -> Option<(std::process::ExitStatus, String, bool)> {
        use std::io::Read as _;
        use std::process::Stdio;
        use std::time::Duration;
        if let Some(why) = host_refuses() {
            skip(name, &why);
            return None;
        }
        if fs::canonicalize("/bin/sh").is_err() {
            skip(name, "the host has no /bin/sh");
            return None;
        }
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: both out-pointers are valid, and the name, termios and
        // size pointers may be null.
        let opened = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "{}", io::Error::last_os_error());
        // SAFETY: openpty succeeded, so both are open descriptors this test
        // owns and nothing else closes.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        let local_modes = |terminal: &OwnedFd| {
            let mut modes = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: tcgetattr writes one termios into memory of that size
            // on this stack, and filled it when it returns 0.
            unsafe {
                assert_eq!(libc::tcgetattr(terminal.as_raw_fd(), modes.as_mut_ptr()), 0);
                modes.assume_init().c_lflag
            }
        };
        let before = local_modes(&slave);
        let stream = || Stdio::from(slave.try_clone().unwrap());
        let to = |file: Option<&Path>| {
            file.map_or_else(stream, |path| Stdio::from(fs::File::create(path).unwrap()))
        };
        let mut process = process
            .env(OWN_RUN_SCRIPT, script)
            .stdin(stream())
            .stdout(to(files[0]))
            .stderr(to(files[1]))
            .spawn()
            .unwrap();
        let mut terminal = fs::File::from(master);
        let mut reader = terminal.try_clone().unwrap();
        let (said, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut chunk = [0_u8; 4096];
            while let Ok(count) = reader.read(&mut chunk)
                && count > 0
                && said.send(chunk[..count].to_vec()).is_ok()
            {}
        });
        let mut shown = Vec::new();
        while !String::from_utf8_lossy(&shown).contains(cue) {
            match heard.recv_timeout(Duration::from_secs(60)) {
                Ok(chunk) => shown.extend_from_slice(&chunk),
                Err(_) => {
                    let _ = process.kill();
                    panic!("no {cue}: {}", String::from_utf8_lossy(&shown));
                }
            }
        }
        then(&mut terminal, &process, &String::from_utf8_lossy(&shown));
        let status = process.wait().unwrap();
        while let Ok(chunk) = heard.recv_timeout(Duration::from_millis(200)) {
            shown.extend_from_slice(&chunk);
        }
        let restored = local_modes(&slave) == before;
        Some((
            status,
            String::from_utf8_lossy(&shown).into_owned(),
            restored,
        ))
    }

    /// The interrupt key that ends the program of a process's own run ends
    /// the process by the same signal, and its terminal has its modes back.
    #[test]
    fn the_interrupt_key_ends_a_process_whose_run_it_ended() {
        use std::io::Write as _;
        use std::os::unix::process::ExitStatusExt as _;
        let name = "the_interrupt_key_ends_a_process_whose_run_it_ended";
        let Some((status, shown, restored)) = run_from_a_process_on_a_terminal(
            name,
            "echo waiting; exec sleep 30",
            "waiting",
            |terminal, _, _| terminal.write_all(b"\x03").unwrap(),
        ) else {
            return;
        };
        assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?} {shown}");
        assert!(restored);
    }

    /// A run whose input is a terminal has a terminal of its own whatever
    /// its other streams are: one that is a file gets what the program
    /// writes to it and is no terminal to the program, the others are the
    /// box's terminal, and the interrupt key ends the run all the same.
    #[test]
    fn a_run_on_a_terminal_input_keeps_a_stream_sent_to_a_file() {
        use std::io::Write as _;
        use std::os::unix::process::ExitStatusExt as _;
        let name = "a_run_on_a_terminal_input_keeps_a_stream_sent_to_a_file";
        let script = "t() { if [ -t $1 ]; then echo \"$1 terminal\" >&0; else echo \"$1 other\" >&0; fi; }; \
                      t 0; t 1; t 2; echo to-out; echo to-err >&2; echo cue >&0; exec sleep 30";
        let dir = tempfile::tempdir().unwrap();
        for (output, error) in [(false, true), (true, false), (true, true)] {
            let out = dir.path().join("out");
            let err = dir.path().join("err");
            let files = [
                output.then_some(out.as_path()),
                error.then_some(err.as_path()),
            ];
            let Some((status, shown, restored)) = run_from_a_process_whose_input_is_a_terminal(
                name,
                script,
                "cue",
                files,
                |terminal, _, _| terminal.write_all(b"\x03").unwrap(),
            ) else {
                return;
            };
            assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?} {shown}");
            assert!(restored);
            assert!(shown.contains("0 terminal"), "{shown}");
            for (number, word, file, sent) in
                [(1, "to-out", &out, output), (2, "to-err", &err, error)]
            {
                let kind = if sent { "other" } else { "terminal" };
                assert!(shown.contains(&format!("{number} {kind}")), "{shown}");
                assert_eq!(shown.contains(word), !sent, "{shown}");
                if sent {
                    let written = fs::read_to_string(file).unwrap();
                    assert!(written.contains(word), "{written}");
                    fs::remove_file(file).unwrap();
                }
            }
        }
    }

    /// A run from a background job of a shell on the terminal runs to its
    /// end: the kernel does not stop it, its program reads an empty input
    /// and not what is typed to the shell, what it writes is shown, and the
    /// terminal keeps its modes.
    #[test]
    fn a_run_in_a_background_job_ends_and_reads_nothing_typed() {
        let name = "a_run_in_a_background_job_ends_and_reads_nothing_typed";
        let script = "if [ -t 0 ]; then echo in-terminal; fi; \
                      if [ -t 1 ]; then echo out-terminal; fi; \
                      if read line; then echo got=$line; else echo no-input; fi; echo cue";
        let Some((status, shown, restored)) = run_from(
            own_run_in_the_background(),
            name,
            script,
            "cue",
            [None, None],
            |_, _, _| {},
        ) else {
            return;
        };
        assert!(status.success(), "{status:?} {shown}");
        for expected in ["out-terminal", "no-input"] {
            assert!(shown.contains(expected), "{expected}: {shown}");
        }
        assert!(!shown.contains("in-terminal"), "{shown}");
        assert!(restored);
    }

    /// A process a signal ends during its run on a terminal leaves the
    /// terminal with the modes it had, and its box ends with it.
    #[test]
    fn a_process_ended_during_its_run_on_a_terminal_leaves_it_as_it_was() {
        use std::os::unix::process::ExitStatusExt as _;
        use std::time::Duration;
        let name = "a_process_ended_during_its_run_on_a_terminal_leaves_it_as_it_was";
        let Some((status, shown, restored)) = run_from_a_process_on_a_terminal(
            name,
            "echo waiting; exec sleep 31337",
            "waiting",
            |_, process, _| {
                // The program has to be the sleep before the process ends.
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while !a_process_sleeps("31337") && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
                let pid = libc::pid_t::try_from(process.id()).unwrap();
                // SAFETY: kill takes no pointers; the pid is a child this
                // test has not waited for.
                assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
            },
        ) else {
            return;
        };
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?} {shown}");
        assert!(restored);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while a_process_sleeps("31337") && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!a_process_sleeps("31337"));
    }

    /// A root process killed during its run leaves its box's id slot locked
    /// until the box is gone: the box's supervisor holds the lock too.
    #[test]
    fn a_killed_root_processes_slot_stays_locked_while_its_box_runs() {
        use std::time::Duration;
        let name = "a_killed_root_processes_slot_stays_locked_while_its_box_runs";
        // Only root locks its slots.
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let ran = run_from_a_process_on_a_terminal(
            name,
            "echo waiting; exec sleep 31339",
            "waiting",
            |_, process, shown| {
                let slot: u32 = shown
                    .lines()
                    .find_map(|line| line.trim().rsplit_once("slot ")?.1.parse().ok())
                    .unwrap_or_else(|| panic!("no slot named: {shown}"));
                let locks = Path::new(crate::config::SLOT_LOCKS);
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                let program = loop {
                    if let Some(program) = the_process_that_sleeps("31339") {
                        break program;
                    }
                    assert!(std::time::Instant::now() < deadline, "no program");
                    std::thread::sleep(Duration::from_millis(50));
                };
                assert!(crate::config::lock_slot(locks, slot).unwrap().is_none());
                let pid = libc::pid_t::try_from(process.id()).unwrap();
                // SAFETY: kill takes no pointers; the pid is a child this
                // test has not waited for.
                assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
                // The lock is had first and the program looked for after: a
                // program still there then was there while its slot was
                // free.
                while crate::config::lock_slot(locks, slot).unwrap().is_none() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "slot {slot} stayed locked"
                    );
                    std::hint::spin_loop();
                }
                // SAFETY: kill with signal 0 sends nothing and takes no
                // pointers.
                let there = unsafe { libc::kill(program, 0) } == 0;
                assert!(!there, "the slot was free under its box");
            },
        );
        assert!(ran.is_some() || host_refuses().is_some());
    }

    /// Whether some process of the host is `sleep` with this argument.
    fn a_process_sleeps(argument: &str) -> bool {
        the_process_that_sleeps(argument).is_some()
    }

    /// A process of the host that is `sleep` with this argument.
    fn the_process_that_sleeps(argument: &str) -> Option<libc::pid_t> {
        let sleep = format!("sleep\0{argument}\0");
        fs::read_dir("/proc").unwrap().flatten().find_map(|entry| {
            let line = fs::read(entry.path().join("cmdline")).ok()?;
            (line == sleep.as_bytes())
                .then(|| entry.file_name().to_str()?.parse().ok())
                .flatten()
        })
    }

    /// A box whose spawn hook refuses it never runs its program: the run
    /// fails with the hook's error and nothing was written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_box_its_spawn_hook_refuses_never_runs_its_program() {
        let name = "a_box_its_spawn_hook_refuses_never_runs_its_program";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("run-refused")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let options = crate::RunOptions {
            on_spawn: Some(Box::new(|_pid| Err(io::Error::other("not this one")))),
            ..crate::RunOptions::default()
        };
        let invocation = crate::config::Invocation {
            executable: "probe".to_owned(),
            args: Vec::new(),
            envs: std::collections::HashMap::default(),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = sandbox
            .run_launched(vec![invocation], Some(&mut out), Some(&mut err), options)
            .await;
        assert!(
            matches!(
                &result,
                Err(Error::Execution(crate::error::ExecutionError::SpawnRefused(e)))
                    if e.to_string() == "not this one"
            ),
            "{result:?}"
        );
        assert_eq!((out.as_slice(), err.as_slice()), (&b""[..], &b""[..]));
        assert_eq!(
            fs::read_to_string(sandbox.base_dir.join("stdout")).unwrap(),
            ""
        );
    }

    /// A run cancelled while its box writes more than its caller reads
    /// ends: no reader is left waiting on a full channel.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_run_ends_though_its_output_was_not_read() {
        cancelled_with_its_output_unread(
            "a_cancelled_run_ends_though_its_output_was_not_read",
            Through::Launcher,
        )
        .await;
    }

    /// The same of hakoniwa's run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_hakoniwa_run_ends_though_its_output_was_not_read() {
        cancelled_with_its_output_unread(
            "a_cancelled_hakoniwa_run_ends_though_its_output_was_not_read",
            Through::Hakoniwa,
        )
        .await;
    }

    /// A run whose caller's stdout fails ends with that error at once: it
    /// does not wait for the program to close its stderr too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_output_write_ends_the_run() {
        failed_output_write("a_failed_output_write_ends_the_run", Through::Launcher).await;
    }

    /// The same of hakoniwa's run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_output_write_ends_a_hakoniwa_run() {
        failed_output_write(
            "a_failed_output_write_ends_a_hakoniwa_run",
            Through::Hakoniwa,
        )
        .await;
    }

    /// Runs a program that writes without end to a stdout nobody can read,
    /// and expects the write's error.
    async fn failed_output_write(name: &str, through: Through) {
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("run-output-failed")
            .with_launcher(crate::config::BoxLauncherChoice::Hakoniwa)
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let invocations = vec![crate::config::Invocation {
            executable: "probe".to_owned(),
            args: vec!["flood".to_owned()],
            envs: std::collections::HashMap::default(),
        }];
        let (mut closed, reader) = tokio::io::duplex(1);
        drop(reader);
        // Cancelled when the run is late, so that a failure leaves no program behind.
        let cancel = tokio_util::sync::CancellationToken::new();
        let late = cancel.clone();
        let watchdog = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            late.cancel();
        });
        let (out, err) = (Some(&mut closed), None::<&mut Vec<u8>>);
        let result = match through {
            Through::Hakoniwa => sandbox.run_with_cancel(invocations, out, err, cancel).await,
            Through::Launcher | Through::Chosen => {
                sandbox.run_launched(invocations, out, err, cancel).await
            }
        };
        watchdog.abort();
        assert!(
            matches!(&result, Err(Error::Run("writing to stdout writer", _))),
            "{result:?}"
        );
    }

    /// Cancels a run whose box floods a writer that takes one byte, and
    /// expects the run to end as cancelled.
    async fn cancelled_with_its_output_unread(name: &str, through: Through) {
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("run-cancelled")
            .with_launcher(crate::config::BoxLauncherChoice::Hakoniwa)
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let invocation = crate::config::Invocation {
            executable: "probe".to_owned(),
            args: vec!["flood".to_owned()],
            envs: std::collections::HashMap::default(),
        };
        // A writer that takes one byte and no more.
        let (mut stalled, _unread) = tokio::io::duplex(1);
        let cancel = tokio_util::sync::CancellationToken::new();
        let fire = cancel.clone();
        let firing = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            fire.cancel();
        });
        let result = match through {
            Through::Hakoniwa => {
                sandbox
                    .run_with_cancel(
                        vec![invocation],
                        Some(&mut stalled),
                        None::<&mut Vec<u8>>,
                        cancel,
                    )
                    .await
            }
            Through::Launcher | Through::Chosen => {
                sandbox
                    .run_launched(
                        vec![invocation],
                        Some(&mut stalled),
                        None::<&mut Vec<u8>>,
                        cancel,
                    )
                    .await
            }
        };
        firing.await.unwrap();
        assert!(
            matches!(
                &result,
                Err(Error::Execution(crate::error::ExecutionError::Cancelled))
            ),
            "{result:?}"
        );
    }

    /// A run cancelled after its program closed its output, while that
    /// program runs on, ends as cancelled: the wait for the box's end still
    /// hears the cancel.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_run_ends_though_its_program_closed_its_output() {
        cancelled_with_its_output_closed(
            "a_cancelled_run_ends_though_its_program_closed_its_output",
            Through::Launcher,
        )
        .await;
    }

    /// The same of hakoniwa's run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_hakoniwa_run_ends_though_its_program_closed_its_output() {
        cancelled_with_its_output_closed(
            "a_cancelled_hakoniwa_run_ends_though_its_program_closed_its_output",
            Through::Hakoniwa,
        )
        .await;
    }

    /// Cancels a run whose program closed its output and runs on, and expects
    /// the run to end as cancelled.
    async fn cancelled_with_its_output_closed(name: &str, through: Through) {
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("run-quiet-cancelled")
            .with_launcher(crate::config::BoxLauncherChoice::Hakoniwa)
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        let invocation = crate::config::Invocation {
            executable: "probe".to_owned(),
            args: vec!["quiet".to_owned()],
            envs: std::collections::HashMap::default(),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let cancel = tokio_util::sync::CancellationToken::new();
        let fire = cancel.clone();
        let firing = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            fire.cancel();
        });
        let (out, err) = (Some(&mut out), Some(&mut err));
        let result = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            match through {
                Through::Hakoniwa => {
                    sandbox
                        .run_with_cancel(vec![invocation], out, err, cancel)
                        .await
                }
                Through::Launcher | Through::Chosen => {
                    sandbox
                        .run_launched(vec![invocation], out, err, cancel)
                        .await
                }
            }
        })
        .await
        .expect("the cancel ends the run");
        firing.await.unwrap();
        assert!(
            matches!(
                &result,
                Err(Error::Execution(crate::error::ExecutionError::Cancelled))
            ),
            "{result:?}"
        );
    }

    /// A run whose output file cannot be written ends with that error though
    /// its program closed its output and runs on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_output_file_ends_the_run() {
        failed_output_file("a_failed_output_file_ends_the_run", Through::Launcher).await;
    }

    /// The same of hakoniwa's run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_output_file_ends_a_hakoniwa_run() {
        failed_output_file(
            "a_failed_output_file_ends_a_hakoniwa_run",
            Through::Hakoniwa,
        )
        .await;
    }

    /// Runs a program that writes, closes its output and runs on, with a
    /// stdout file that takes nothing, and expects the write's error.
    async fn failed_output_file(name: &str, through: Through) {
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("run-file-failed")
            .with_launcher(crate::config::BoxLauncherChoice::Hakoniwa)
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        sandbox.stdout = Some(fs::File::options().write(true).open("/dev/full").unwrap());
        let invocations = vec![crate::config::Invocation {
            executable: "probe".to_owned(),
            args: vec!["quiet".to_owned()],
            envs: std::collections::HashMap::default(),
        }];
        // Cancelled when the run is late, so that a failure leaves no program behind.
        let cancel = tokio_util::sync::CancellationToken::new();
        let late = cancel.clone();
        let watchdog = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            late.cancel();
        });
        let (out, err) = (None::<&mut Vec<u8>>, None::<&mut Vec<u8>>);
        let result = match through {
            Through::Hakoniwa => sandbox.run_with_cancel(invocations, out, err, cancel).await,
            Through::Launcher | Through::Chosen => {
                sandbox.run_launched(invocations, out, err, cancel).await
            }
        };
        watchdog.abort();
        assert!(
            matches!(&result, Err(Error::Run("writing stdout", e)) if e.raw_os_error() == Some(libc::ENOSPC)),
            "{result:?}"
        );
    }

    /// A launch given up while its box waits at its gate does not start the
    /// box's program: the box is ended where it waits, and what the launch
    /// was given to keep is dropped only once the box is reaped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_launch_given_up_at_its_gate_does_not_start_its_program() {
        use std::io::Read as _;
        use std::sync::atomic::{AtomicI32, Ordering};
        use std::sync::{Arc, Mutex};
        /// Notes, when dropped, whether the box's supervisor is still there.
        struct Kept {
            supervisor: Arc<AtomicI32>,
            outlived: Arc<Mutex<Option<bool>>>,
        }
        impl Drop for Kept {
            fn drop(&mut self) {
                let supervisor = self.supervisor.load(Ordering::SeqCst);
                *self.outlived.lock().unwrap() =
                    Some(Path::new(&format!("/proc/{supervisor}")).exists());
            }
        }
        let name = "a_launch_given_up_at_its_gate_does_not_start_its_program";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("launch-given-up")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        if sandbox.config.id_slot.is_none() {
            sandbox.config.id_slot = crate::config::take_id_slot();
        }
        let planned = sandbox.plan_launch().await.expect("planning the launch");
        let mut planned_box = sandbox
            .boxlaunch_spec_attaching(
                &planned,
                "probe",
                ["flood"],
                std::collections::HashMap::<String, String>::new(),
                None,
                BoxStreams::Pipes,
            )
            .expect("planning the box");
        let boxlaunch::PipeEnds {
            input: _input,
            output,
            error: _error,
        } = planned_box.take_pipe_ends().expect("a box with pipes");
        let (at_gate, reached) = tokio::sync::oneshot::channel();
        let (go, waits) = std::sync::mpsc::channel::<()>();
        let supervisor = Arc::new(AtomicI32::new(0));
        let outlived = Arc::new(Mutex::new(None));
        let kept = Kept {
            supervisor: supervisor.clone(),
            outlived: outlived.clone(),
        };
        let launch = tokio::spawn(crate::launch_run::start_box(
            planned_box.with_held_gate(),
            planned,
            move |launching: &boxlaunch::Launching| {
                supervisor.store(launching.pid(), Ordering::SeqCst);
                let _unheard = at_gate.send(());
                let _hung_up = waits.recv();
                Ok(())
            },
            kept,
            crate::launch_run::Program::Started,
        ));
        reached.await.expect("the box reaches its gate");
        launch.abort();
        assert!(launch.await.is_err_and(|e| e.is_cancelled()));
        drop(go);
        // The box's output closes with nothing written: its program never ran.
        let said = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            tokio::task::spawn_blocking(move || {
                let mut said = Vec::new();
                std::fs::File::from(output)
                    .read_to_end(&mut said)
                    .map(|_| said.len())
            }),
        )
        .await
        .expect("the box ends")
        .unwrap()
        .unwrap();
        assert_eq!(said, 0, "the program wrote");
        let kept_until = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let outlived = loop {
            if let Some(outlived) = *outlived.lock().unwrap() {
                break outlived;
            }
            assert!(
                std::time::Instant::now() < kept_until,
                "what the launch kept was never dropped"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        assert!(
            !outlived,
            "what the launch kept went before its box was reaped"
        );
    }
    /// A box with a CPU weight is held at its gate and moved into a systemd
    /// scope with that weight before its program starts. Where systemd gives
    /// no scope the box runs without a weight, as on the hakoniwa path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_box_with_a_cpu_weight_starts_in_its_scope_or_without_a_weight() {
        use std::io::Read as _;
        let name = "a_box_with_a_cpu_weight_starts_in_its_scope_or_without_a_weight";
        let Some(Probe {
            base_dir,
            build: _build,
            rootfs,
        }) = probe(name)
        else {
            return;
        };
        let home = tempfile::tempdir_in(&base_dir).unwrap();
        let mut sandbox = launchable("launch-weighed")
            .with_rootfs(std::iter::once(SandboxMapped::Dir(rootfs)))
            .with_dns(false)
            .with_plan(NetPlan::none())
            .build(home.path().join("sandbox"), ())
            .await
            .expect("building the sandbox");
        if sandbox.config.id_slot.is_none() {
            sandbox.config.id_slot = crate::config::take_id_slot();
        }
        let planned = sandbox.plan_launch().await.expect("planning the launch");
        let mut planned_box = sandbox
            .boxlaunch_spec_attaching(
                &planned,
                "probe",
                ["weighed", "ok"],
                std::collections::HashMap::<String, String>::new(),
                None,
                BoxStreams::Pipes,
            )
            .expect("planning the box");
        // What a host booted with systemd plans for a build with no leaf.
        planned_box.cpu_shares = Some(160);
        let boxlaunch::PipeEnds {
            input,
            output,
            error: _error,
        } = planned_box.take_pipe_ends().expect("a box with pipes");
        // The probe reads its input to the end.
        drop(input);
        let cgroup_of = |pid: libc::pid_t| {
            let listed = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
            listed
                .lines()
                .find_map(|line| line.strip_prefix("0::"))
                .map(PathBuf::from)
        };
        let crate::launch_run::Started {
            mut launching,
            planned_box: _planned_box,
            reading,
            at_gate,
            ..
        } = crate::launch_run::start_box(
            planned_box,
            planned,
            move |launching: &boxlaunch::Launching| {
                let supervisor = launching.pid();
                let first = launching.first_pid().expect("a first process at the gate");
                let place = cgroup_of(supervisor);
                let weight = place.as_ref().and_then(|place| {
                    let relative = place.strip_prefix("/").ok()?;
                    fs::read_to_string(
                        Path::new("/sys/fs/cgroup")
                            .join(relative)
                            .join("cpu.weight"),
                    )
                    .ok()
                });
                Ok((supervisor, place, cgroup_of(first), weight))
            },
            (),
            crate::launch_run::Program::Started,
        )
        .await
        .expect("starting the box");
        assert_eq!(reading, boxplan::status::Launch::Started);
        let (supervisor, place, first_place, weight) =
            at_gate.expect("a box with a weight is held at its gate");
        let scope = format!("hakoniwa-{supervisor}.scope");
        let in_scope = place
            .as_ref()
            .and_then(|place| place.file_name())
            .is_some_and(|unit| unit == scope.as_str());
        if in_scope {
            assert_eq!(first_place, place, "the first process is in the scope too");
            assert_eq!(weight.as_deref().map(str::trim), Some("24"));
        } else {
            skip(name, "systemd gave no scope: the box ran without a weight");
        }
        let said = tokio::task::spawn_blocking(move || {
            let mut said = String::new();
            std::fs::File::from(output)
                .read_to_string(&mut said)
                .map(|_| said)
        })
        .await
        .unwrap()
        .unwrap();
        assert!(said.contains("arg weighed"), "{said}");
        let status = tokio::task::spawn_blocking(move || launching.wait())
            .await
            .unwrap()
            .expect("waiting for the box");
        assert!(status.success(), "{status:?}");
    }
}
