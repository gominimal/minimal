//! The daemon's side of a launch: the pipes, the one `clone3`, and the
//! blocking driver that reads the status pipe, feeds each event to the
//! kernel's bookkeeping ([`boxplan::duty::advance`]), and does what it says
//! is owed.

use std::ffi::{CStr, CString, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::Duration;

use boxplan::creds::{StartsAs, drop_plan, starts_as};
use boxplan::duty::{Daemon, DaemonStep, Handover, Hold, Owed, Terminal, advance};
use boxplan::fds::{self, FdState, FdStep, Held};
use boxplan::ids::{IdPlan, Identity};
use boxplan::status::{Event, Launch, RECORD_LEN, Stage};

use crate::EventSink;
use crate::binds::{Source, send_binds};
use crate::child::{ChildPlan, Faults, Init};
use crate::inherit::{Limit, Shed};
use crate::join::{RawJoin, namespaces_of_the_box, ptrace_is_scoped};
use crate::net::{Network, receive_tap};
use crate::protocol::{
    EXIT_RECORD_LEN, FirstExit, GATE_OPEN, MAPS_WRITTEN, Note, STOP, event_from_read,
    map_file_line, stray_ranges,
};
use crate::root::{BoxRoot, Console};
use crate::streams::Streams;
use crate::terminal::receive_terminal;

/// How long dropping a [`Launching`] waits for the box to end on its own
/// once its pipes are closed, before it kills it.
const DROP_GRACE: Duration = Duration::from_secs(5);

/// The first descriptor number that is not a standard stream's.
const FIRST_STRAY: libc::c_int = 3;

/// `CLONE_AUTOREAP`: the kernel reaps the process itself. Newer than the
/// `libc` crate's constants.
const CLONE_AUTOREAP: u64 = 1 << 34;

/// `CLONE_INTO_CGROUP`: the child is born in the cgroup whose descriptor
/// the call's arguments name. Wider than the `libc` crate's flag type.
const CLONE_INTO_CGROUP: u64 = 1 << 33;

/// How many words `struct clone_args` has up to and including its cgroup
/// field, and how many without its last three, the structure's first form.
const CLONE_ARGS_WITH_CGROUP: usize = 11;
const CLONE_ARGS_FIRST_FORM: usize = 8;

/// `CLONE_PIDFD_AUTOKILL`: the kernel ends the process when the descriptor
/// its creator holds for it closes. Newer than the `libc` crate's constants.
const CLONE_PIDFD_AUTOKILL: u64 = 1 << 36;

/// A test hook: a launch that goes wrong on purpose. Only this crate's
/// tests build with the `test-faults` feature; a daemon never does.
#[cfg(feature = "test-faults")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The stage reports failure with `EIO`, and the process that reports it
    /// exits.
    FailStage(Stage),
    /// The launch sends itself `SIGKILL` between its last record and its
    /// exec, as the prototype's recorded run does. The first process of a
    /// pid namespace cannot be killed from inside it, so the launch goes on.
    KillBeforeExec,
    /// The launch waits 600 ms between its last record and its exec, so
    /// that a test can end it there from outside.
    HoldBeforeExec,
    /// The launch clears its parent-death signal after the gate, as an id
    /// switch would, and waits 600 ms before it arms the signal again, so
    /// that a test can kill its supervisor in that window.
    Window,
    /// The launch disarms its parent-death signal just before its exec, as
    /// a program may at its first instruction.
    Disarm,
    /// The daemon names a given terminal's console by the path of this
    /// descriptor, another terminal, while it keeps the given terminal's
    /// identity: the launch must find the two differ and fail its mounts.
    ConsoleNamedBy(libc::c_int),
    /// The launch reports its network without handing over its tap, so the
    /// daemon's take of it fails.
    KeepTap,
    /// The launch reports its pivot without handing over the master of its
    /// terminal, so the daemon's take of it fails.
    KeepTerminal,
}

/// The most bytes a host name may have: the kernel's limit.
const HOST_NAME_MAX: usize = 64;

/// The most instructions a system-call filter may have: the kernel's limit.
const FILTER_MAX: usize = 4096;

/// One instruction of a system-call filter: a classic BPF instruction, laid
/// out as the kernel's `sock_filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Instruction {
    /// The operation.
    pub code: u16,
    /// How many instructions to skip when a jump's condition holds.
    pub jt: u8,
    /// How many to skip when it does not.
    pub jf: u8,
    /// The operand.
    pub k: u32,
}

// The launch hands the kernel a pointer to these as `sock_filter`s.
const _: () = assert!(
    size_of::<Instruction>() == size_of::<libc::sock_filter>()
        && align_of::<Instruction>() == align_of::<libc::sock_filter>()
);

/// What a box's program is confined by from its first instruction: the
/// capabilities dropped from its bounding set, and its system-call filter.
/// Both are the daemon's to choose; a box is never launched without them.
#[derive(Debug, Clone)]
pub struct Confinement {
    forbidden: Vec<u32>,
    filter: Vec<Instruction>,
    filter_len: u16,
}

impl Confinement {
    /// A box confined by `filter`, with the capabilities numbered in
    /// `forbidden_capabilities` dropped from its bounding set.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the filter is empty or longer than the kernel
    /// allows.
    pub fn new(forbidden_capabilities: &[u32], filter: &[Instruction]) -> io::Result<Self> {
        let filter_len = u16::try_from(filter.len())
            .ok()
            .filter(|len| (1..=FILTER_MAX).contains(&usize::from(*len)))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "a system-call filter has 1 to {FILTER_MAX} instructions, not {}",
                        filter.len()
                    ),
                )
            })?;
        Ok(Self {
            forbidden: forbidden_capabilities.to_vec(),
            filter: filter.to_vec(),
            filter_len,
        })
    }
}

/// What to launch: the program, its arguments and environment, the box user
/// and group it runs as inside the box, and what confines it.
#[derive(Debug, Clone)]
pub struct LaunchSpec {
    program: CString,
    argv: Vec<CString>,
    envp: Vec<CString>,
    box_uid: u32,
    box_gid: u32,
    confinement: Confinement,
    root: Option<BoxRoot>,
    network: Network,
    shed: Shed,
    id_range: Option<(u32, u32)>,
    autokill: bool,
    held: bool,
    cgroup: Option<Arc<OwnedFd>>,
    slot_lock: Option<Arc<OwnedFd>>,
    hostname: Option<CString>,
    under_init: bool,
    init_report: Option<CString>,
    #[cfg(feature = "test-faults")]
    fault: Option<Fault>,
}

impl LaunchSpec {
    /// A launch of `program` with `argv` (its first element is the
    /// program's name for itself) and `envp` (`NAME=value` strings: the
    /// program's whole environment), as the ids `user` and `group` inside the
    /// box, confined by `confinement`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when a string holds a NUL byte.
    pub fn new(
        program: &OsStr,
        argv: &[&OsStr],
        envp: &[&OsStr],
        user: u32,
        group: u32,
        confinement: Confinement,
    ) -> io::Result<Self> {
        Ok(Self {
            program: c_string(program)?,
            argv: argv
                .iter()
                .copied()
                .map(c_string)
                .collect::<io::Result<_>>()?,
            envp: envp
                .iter()
                .copied()
                .map(c_string)
                .collect::<io::Result<_>>()?,
            box_uid: user,
            box_gid: group,
            confinement,
            root: None,
            network: Network::Host,
            shed: Shed::default(),
            id_range: None,
            autokill: false,
            held: false,
            cgroup: None,
            slot_lock: None,
            hostname: None,
            under_init: false,
            init_report: None,
            #[cfg(feature = "test-faults")]
            fault: None,
        })
    }

    /// The same launch, with `envp` (`NAME=value` strings) as the program's
    /// whole environment.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when a string holds a NUL byte.
    pub fn with_environment(mut self, envp: &[&OsStr]) -> io::Result<Self> {
        self.envp = envp
            .iter()
            .copied()
            .map(c_string)
            .collect::<io::Result<_>>()?;
        Ok(self)
    }

    /// The same launch, in a root filesystem of its own: the launch builds
    /// `root` and pivots into it before anything else, and the program's
    /// path is then a path inside it. Without one the program sees the
    /// daemon's root, which only tests want.
    #[must_use]
    pub fn with_root(mut self, root: BoxRoot) -> Self {
        self.root = Some(root);
        self
    }

    /// The same launch, with a range of kernel ids of its own: inside ids
    /// `0..len` map onto `base..base + len`, as the daemon counts ids. A
    /// daemon may give one where it holds `CAP_SETUID` and `CAP_SETGID`, the
    /// range lies inside one extent of each of its own id maps, and
    /// `setgroups` is allowed in its user namespace; and it is the only
    /// thing a daemon whose own uid or gid is the kernel's id 0 may give a
    /// box. The box then has a root of its own, which is not the daemon's:
    /// the supervisor becomes it, the launch is born as it, and the launch
    /// switches to the box user on its way to the exec. No id of the box is the daemon's own id 0 (`base` 0 is
    /// refused when the launch is spawned), and none is the id that is the
    /// kernel's id 0.
    ///
    /// Without this the box is mapped onto the daemon's own ids, the one
    /// map a daemon without those capabilities may write.
    #[must_use]
    pub fn with_id_range(mut self, base: u32, len: u32) -> Self {
        self.id_range = Some((base, len));
        self
    }

    /// The same launch, with these resource limits. Each is at or below the
    /// daemon's own, or the launch fails at its drop stage with `EPERM`: a
    /// limit is lowered without a privilege and not raised. A resource not
    /// named keeps the daemon's limit.
    #[must_use]
    pub fn with_limits(mut self, limits: &[Limit]) -> Self {
        self.shed.limits = limits.iter().map(|limit| limit.raw()).collect();
        self
    }

    /// The same launch, with this file-creation mask (its permission bits)
    /// instead of `022`.
    #[must_use]
    pub fn with_umask(mut self, mask: u32) -> Self {
        self.shed.umask = mask & 0o777;
        self
    }

    /// The same launch, with `directory` as the program's working directory
    /// instead of the root. It is a path inside the box's root, and is
    /// resolved with that root as its root, so no link in it leads out; a
    /// launch whose directory does not exist fails at its drop stage.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the path holds a NUL byte.
    pub fn with_working_directory(mut self, directory: &OsStr) -> io::Result<Self> {
        self.shed.working_directory = c_string(directory)?;
        Ok(self)
    }

    /// The same launch, connected as `network` says. Without this the box
    /// is on the daemon's own network ([`Network::Host`]), which only
    /// tests want.
    ///
    /// A launch with a tap ([`Network::OwnIp`]) hands the tap's descriptor
    /// to the daemon and does not pass its gate until the daemon says it has
    /// attached to it: drive such a launch with [`Launching::drive_with`],
    /// or step by step with [`Launching::take_tap`] and
    /// [`Launching::attached`].
    #[must_use]
    pub fn with_network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// The same launch, with the kernel asked to end the box's first process
    /// when its supervisor's descriptor for it closes. Then a box whose
    /// supervisor is killed ends with it, whatever its program did to its own
    /// parent-death signal. On a kernel without the flag the launch fails at
    /// the map stage with `EINVAL`: a daemon finds out once and decides.
    #[must_use]
    pub fn with_autokill(mut self) -> Self {
        self.autokill = true;
        self
    }

    /// The same launch, with its gate held by the daemon. The launch builds
    /// everything a box is, its namespaces, its network, its root, and then
    /// stands at its gate with its program not started until the daemon
    /// says so ([`Launching::release`]). [`Launching::drive`] returns when
    /// it stands there. Commands that join the box meanwhile
    /// ([`Launching::join`]) find the box the program will find: this is
    /// how a hook runs before a box's program, and how a daemon finishes
    /// from outside what the launch could not do itself.
    #[must_use]
    pub fn with_held_gate(mut self) -> Self {
        self.held = true;
        self
    }

    /// The same launch, with `name` as the box's host name: the box gets a
    /// UTS namespace of its own and the launch names it there, so the name
    /// is the box's and changing it inside changes nothing outside. Without
    /// this a box shares the daemon's host name and cannot change it.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the name is empty, longer than the kernel's 64
    /// bytes, or holds a NUL byte.
    pub fn with_hostname(mut self, name: &OsStr) -> io::Result<Self> {
        if name.is_empty() || name.len() > HOST_NAME_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("a host name has 1 to {HOST_NAME_MAX} bytes"),
            ));
        }
        self.hostname = Some(c_string(name)?);
        Ok(self)
    }

    /// The same launch, with its program run under an init: the launch
    /// forks at the end of its drop and stays the box's first process, and
    /// the program is its child, so a signal does to the program what it
    /// does to any process. The init holds what the program is born with
    /// and no more (the box's ids, no capability, the box's filter); it
    /// passes on signals sent to it from inside the box, reaps, and exits
    /// with the program's status, `128 + n` for a program signal `n`
    /// ended. With `report`, a path inside the box's root, it writes
    /// `signal <n>` there for such an end, which the exit code alone does
    /// not tell from the program's own exit; the file is opened before the
    /// drop and is the box's to replace, so its reader trusts none of it. A
    /// command that joins the box runs under no init.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the path holds a NUL byte.
    pub fn with_init(mut self, report: Option<&OsStr>) -> io::Result<Self> {
        self.init_report = report.map(c_string).transpose()?;
        self.under_init = true;
        Ok(self)
    }

    /// The same launch, whose supervisor keeps `lock`: the open of the file
    /// whose lock holds the box's id slot (boxplan's D8). The lock is the
    /// open's, so the slot stays locked until the daemon's copy and the
    /// supervisor's are both closed: for as long as a process of the box
    /// can run, the daemon gone or not. The launch closes its copy and the
    /// program has none.
    ///
    /// # Errors
    ///
    /// The error of duplicating `lock`.
    pub fn with_slot_lock(mut self, lock: BorrowedFd<'_>) -> io::Result<Self> {
        self.slot_lock = Some(Arc::new(lock.try_clone_to_owned()?));
        Ok(self)
    }

    /// The same launch, with every process of the box born in the cgroup
    /// `leaf`, an open directory of the unified hierarchy: the supervisor is
    /// cloned into it, and the launch and the program are its children. No
    /// process of the box is ever outside it, so the limits the daemon set
    /// on the leaf hold from the first instruction, and ending the leaf
    /// ([`Launching::end`]) ends the box whatever its program did to its
    /// signals. The daemon makes the leaf and sets its limits; it must be
    /// allowed to move a process into it, as it is inside a cgroup delegated
    /// to it. A launch whose leaf it may not use fails when it is spawned.
    ///
    /// # Errors
    ///
    /// The error of duplicating `leaf`.
    pub fn with_cgroup(mut self, leaf: BorrowedFd<'_>) -> io::Result<Self> {
        self.cgroup = Some(Arc::new(leaf.try_clone_to_owned()?));
        Ok(self)
    }

    /// The same launch, made to go wrong as `fault` says.
    #[cfg(feature = "test-faults")]
    #[must_use]
    pub fn with_fault(mut self, fault: Fault) -> Self {
        self.fault = Some(fault);
        self
    }
}

/// The test fault as the child reads it.
#[cfg(feature = "test-faults")]
fn faults(spec: &LaunchSpec) -> Faults {
    let none = Faults::default();
    match spec.fault {
        Some(Fault::FailStage(stage)) => Faults {
            fail_at: Some(stage),
            ..none
        },
        Some(Fault::KillBeforeExec) => Faults {
            kill_before_exec: true,
            ..none
        },
        Some(Fault::HoldBeforeExec) => Faults {
            hold_before_exec: true,
            ..none
        },
        Some(Fault::Window) => Faults {
            window: true,
            ..none
        },
        Some(Fault::Disarm) => Faults {
            disarm: true,
            ..none
        },
        Some(Fault::KeepTap) => Faults {
            keep_tap: true,
            ..none
        },
        Some(Fault::KeepTerminal) => Faults {
            keep_terminal: true,
            ..none
        },
        Some(Fault::ConsoleNamedBy(_)) | None => none,
    }
}

/// Without the `test-faults` feature a launch has no fault.
#[cfg(not(feature = "test-faults"))]
fn faults(_spec: &LaunchSpec) -> Faults {
    Faults::default()
}

/// The descriptor a test names a console by instead of the given terminal
/// ([`Fault::ConsoleNamedBy`]).
#[cfg(feature = "test-faults")]
fn console_named_by(spec: &LaunchSpec) -> Option<BorrowedFd<'_>> {
    match spec.fault {
        Some(Fault::ConsoleNamedBy(fd)) => {
            // SAFETY: the test that asks for this fault keeps the descriptor
            // open until the launch has been made.
            let named = unsafe { BorrowedFd::borrow_raw(fd) };
            Some(named)
        }
        _ => None,
    }
}

/// Without the `test-faults` feature the console is named by its own
/// terminal.
#[cfg(not(feature = "test-faults"))]
fn console_named_by(_spec: &LaunchSpec) -> Option<BorrowedFd<'_>> {
    None
}

fn c_string(text: &OsStr) -> io::Result<CString> {
    CString::new(text.as_bytes()).map_err(|nul| io::Error::new(io::ErrorKind::InvalidInput, nul))
}

/// What the daemon knows of the box's first process.
#[derive(Debug)]
enum First {
    /// The supervisor has not said yet, or made none.
    Unknown,
    /// The process, and a descriptor that names it and nothing else.
    Known { pid: libc::pid_t, pidfd: OwnedFd },
    /// The process had ended, and been reaped, before the daemon looked.
    Ended { pid: libc::pid_t },
    /// The supervisor named a pid that does not name a process it is the
    /// parent of: the daemon cannot say what it names.
    Lost { pid: libc::pid_t },
}

/// A box being launched, or launched: the daemon's ends of its pipes, its
/// supervisor's pidfd and, once the supervisor has made it, the box's first
/// process.
///
/// Dropping it ends the box: the lifeline and the control pipe close, the
/// supervisor sees end-of-file on its lifeline and kills the box's first
/// process, and the kernel ends the rest of the box's pid namespace. A launch
/// still waiting on the control pipe sees its end-of-file and exits. The drop
/// then reaps the supervisor, and kills whatever has not ended within a
/// grace period.
///
/// The daemon writes to the control pipe, which the box may have closed by
/// dying. The process must ignore `SIGPIPE`, as every Rust binary does
/// unless it opts out, or such a write kills it.
#[derive(Debug)]
pub struct Launching {
    pid: libc::pid_t,
    pidfd: OwnedFd,
    status: File,
    control: Option<File>,
    lifeline: Option<OwnedFd>,
    info: Option<File>,
    first: First,
    ids: IdPlan,
    /// The identity the launch was planned for.
    identity: Identity,
    /// Whether this is a command that joined a running box, not a box.
    joined: bool,
    /// Whether its streams are a terminal of the box's own. A command on
    /// one leads the session that every job of its shell is in.
    on_a_terminal: bool,
    /// What the daemon knows of the launch and has done for it: the
    /// kernel's bookkeeping, which decides what is owed and when.
    daemon: Daemon,
    /// The tap's descriptor, from the moment the launch handed it over
    /// until the caller takes it.
    tap: Option<OwnedFd>,
    /// The sources of the binds the daemon clones and sends, until it has.
    binds: Option<Arc<[Source]>>,
    /// The master of the box's terminal, from the moment the launch handed
    /// it over until the caller takes it.
    terminal: Option<OwnedFd>,
    /// The box's cgroup, when it was born in one.
    cgroup: Option<Arc<OwnedFd>>,
    course: Course,
    exit: Option<ExitStatus>,
    /// How the first process ended, as the supervisor recorded it: read
    /// when the supervisor is reaped.
    first_exit: Option<FirstExit>,
    /// What the daemon holds on the box's behalf ([`Self::keep`]): dropped
    /// after the drop below has ended the box.
    kept: Vec<Box<dyn std::fmt::Debug + Send + Sync>>,
}

/// How far the daemon has come with a launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Course {
    /// The status pipe may have more to say.
    Open,
    /// The pipe closed, or a record was malformed: there is no more to read.
    Over,
    /// Something the launch was owed could not be done. The bookkeeping
    /// counts it done all the same, so the handle does nothing more for the
    /// launch on its word.
    Failed,
}

/// Creates a box for `spec` with one `clone3`: a new user namespace and a
/// pidfd, fork-style. The child is the supervisor. It shares the box's user
/// namespace and no other, and creates the box's first process, in new pid
/// and mount namespaces, once the id maps are written. The launch then waits
/// for the daemon: drive it with [`Launching::drive`] or [`Launching::step`].
///
/// The id maps are the kernel's plan for the launch's identity
/// ([`boxplan::ids::plan_ids`]) under the daemon's readings of what it may
/// write ([`crate::authority`]). By default the box is self-mapped: its user
/// and group map onto the daemon's own effective ids, the one map a process
/// without `CAP_SETUID` and `CAP_SETGID` may write. A launch given a range
/// of ids ([`LaunchSpec::with_id_range`]) maps the whole range, and its
/// supervisor becomes the range's root before it makes the box's first
/// process.
///
/// The program's standard streams are `streams` and never the daemon's own.
/// Those made for the box are given to the box user first, and the daemon's
/// copies of all three are closed when this returns, whether or not the box
/// was made.
///
/// # Errors
///
/// `InvalidInput` carrying the planner's refusal
/// ([`IdsRefused`](crate::authority::IdsRefused)) when the ids cannot be
/// planned: a box is not mapped onto a daemon id that is the kernel's uid 0
/// or gid 0, nor onto the daemon's uid 0 where it does not hold
/// `CAP_SETFCAP`. An error naming the file when a reading of what the daemon
/// may write could not be taken ([`Unread`](crate::authority::Unread)). The
/// error of `fchown` when a stream made for the
/// box cannot be given to the box user; otherwise the error of `pipe2` or
/// `clone3`, as `EPERM` where user namespaces are refused and `ENOSYS` where
/// `clone3` is missing.
pub fn spawn(spec: &LaunchSpec, streams: Streams) -> io::Result<Launching> {
    start(
        spec,
        streams,
        identity_of(spec)?,
        None,
        spec.cgroup.as_ref(),
    )
}

/// Starts a launch of `spec` as `identity`: a box of its own, or, with
/// `join`, a command inside the running box it names. Either is born in
/// `cgroup` when there is one.
#[allow(clippy::too_many_lines)]
fn start(
    spec: &LaunchSpec,
    streams: Streams,
    identity: Identity,
    join: Option<RawJoin>,
    cgroup: Option<&Arc<OwnedFd>>,
) -> io::Result<Launching> {
    // A command that joins a box is given the box's root and sends no bind.
    let binds = match join {
        Some(_) => None,
        None => sent_binds(spec)?,
    };
    let begins = starts_as(identity);
    let ids = planned_ids(identity)?;
    let on_a_terminal = streams.is_terminal();
    streams.give_to(ids.box_kernel_uid, ids.box_kernel_gid)?;

    let (status_read, status_write) = pipe()?;
    // The control channel is a socket: the daemon's bytes go one way, and a
    // tap's descriptor comes back the other, which a pipe cannot carry.
    let (control_read, control_write) = socket_pair()?;
    // The lifeline is a socket too: its close is the daemon's word to the
    // supervisor, and the supervisor's record of how the box's first process
    // ended comes back the other way ([`FirstExit`]).
    let (lifeline_read, lifeline_write) = socket_pair()?;
    let (info_read, info_write) = pipe()?;

    let argv = pointers(&spec.argv);
    let envp = pointers(&spec.envp);
    let (launch_clone_flags, launch_exit_signal) = launch_clone(spec, join.is_none());
    let hostname = spec.hostname.as_deref().map_or(&[][..], CStr::to_bytes);
    let mut root_arrays = Vec::new();
    let root = spec.root.as_ref();
    let root_steps = root.map_or_else(Vec::new, |root| root.raw(&mut root_arrays));
    let root_links = root.map_or_else(Vec::new, BoxRoot::raw_links);
    let root_inodes = root.map(BoxRoot::raw_inode_room);
    // A box given a terminal the daemon made, in a root of its own, has it
    // as its console (M7). A command that joins a box has the box's root,
    // console and all; a box in the daemon's root sees the daemon's
    // terminals already.
    let console = match (join, root, streams.given_end()) {
        (None, Some(root), Some(end)) => {
            Some(root.console_for(end, console_named_by(spec).unwrap_or(end))?)
        }
        _ => None,
    };
    let plan = ChildPlan {
        status_w: status_write.as_raw_fd(),
        control_r: control_read.as_raw_fd(),
        lifeline_r: lifeline_read.as_raw_fd(),
        info_w: info_write.as_raw_fd(),
        slot_lock: spec.slot_lock.as_ref().map(std::os::fd::AsRawFd::as_raw_fd),
        daemon_ends: [
            status_read.as_raw_fd(),
            control_write.as_raw_fd(),
            lifeline_write.as_raw_fd(),
            info_read.as_raw_fd(),
        ],
        streams: streams.numbers(),
        terminal: streams.window(),
        on_a_terminal,
        join,
        strays: stray_ranges(supervisor_keeps(
            &status_write,
            &control_read,
            &lifeline_read,
            &info_write,
            spec.slot_lock.as_deref(),
        )?),
        path: spec.program.as_ptr(),
        argv: argv.as_ptr(),
        envp: envp.as_ptr(),
        // Which state an identity's launch starts in is the kernel's to
        // say: the box user for a self-mapped box, the namespace's root for
        // a box with a range, whose supervisor becomes that root first.
        drop_steps: drop_plan(begins),
        init: if spec.under_init && join.is_none() {
            Some(Init {
                report: spec
                    .init_report
                    .as_ref()
                    .map_or(std::ptr::null(), |report| report.as_ptr()),
                image: boxinit::image().map_err(io::Error::other)?,
            })
        } else {
            None
        },
        becomes_root: matches!(begins, StartsAs::NamespaceRoot),
        forbidden: spec.confinement.forbidden.as_ptr(),
        forbidden_len: spec.confinement.forbidden.len(),
        filter: spec.confinement.filter.as_ptr().cast(),
        filter_len: spec.confinement.filter_len,
        box_gid: spec.box_gid,
        box_uid: spec.box_uid,
        root_staging: root.map(BoxRoot::staging),
        root_steps: root_steps.as_ptr(),
        root_steps_len: root_steps.len(),
        root_links: root_links.as_ptr(),
        root_links_len: root_links.len(),
        root_inodes: pointer_or_null(root_inodes.as_ref()),
        root_console: console.as_ref().map(Console::raw),
        net: spec.network.raw(),
        limits: spec.shed.limits.as_ptr(),
        limits_len: spec.shed.limits.len(),
        umask: spec.shed.umask,
        working_directory: spec.shed.working_directory.as_ptr(),
        launch_clone_flags,
        launch_exit_signal,
        exempt: is_exempt_from_the_oom_killer(),
        hostname: hostname.as_ptr().cast(),
        hostname_len: hostname.len(),
        faults: faults(spec),
    };

    let owes = (
        spec.network.hands_over_a_tap(),
        binds.is_some(),
        plan.terminal.is_some(),
    );
    let (pid, pidfd) = clone_supervisor(&plan, cgroup.map(|leaf| leaf.as_fd()))?;
    // The child's ends, and the box's streams: the daemon keeps none of
    // them.
    drop((status_write, control_read, lifeline_read, info_write));
    drop(streams);
    Ok(Launching {
        pid,
        pidfd,
        status: File::from(status_read),
        control: Some(File::from(control_write)),
        lifeline: Some(lifeline_write),
        info: Some(File::from(info_read)),
        first: First::Unknown,
        ids,
        identity,
        joined: join.is_some(),
        on_a_terminal,
        daemon: daemon_for(owes, spec.held),
        tap: None,
        terminal: None,
        // A command that joined a box is not the box: ending it must never
        // end the leaf it shares.
        cgroup: cgroup.filter(|_| join.is_none()).cloned(),
        binds,
        course: Course::Open,
        exit: None,
        first_exit: None,
        kept: Vec::new(),
    })
}

/// The kernel's bookkeeping at the start of a launch that owes the daemon
/// these (a tap, binds to send, a terminal), held at its gate or not.
fn daemon_for(owes: (bool, bool, bool), held: bool) -> Daemon {
    let daemon = Daemon::start(owes.0, owes.1, owes.2);
    if held {
        daemon.holding_the_gate()
    } else {
        daemon
    }
}

/// Whether this process's out-of-memory score is adjusted downwards: it is
/// spared, wholly or in part, and a copy of it would be too. A score that
/// cannot be read is taken as an exemption: giving one up costs nothing.
fn is_exempt_from_the_oom_killer() -> bool {
    std::fs::read_to_string("/proc/self/oom_score_adj")
        .ok()
        .and_then(|score| score.trim().parse::<i32>().ok())
        .is_none_or(|score| score < 0)
}

/// The daemon's readings of what it may write into a box's id maps, or the
/// file of them that could not be read.
fn daemon_ids() -> io::Result<&'static crate::authority::DaemonIds> {
    crate::authority::daemon_ids().map_err(|unread| io::Error::other(unread.clone()))
}

/// The kernel's plan of ids for `identity` under the daemon's readings, or
/// `InvalidInput` carrying the planner's refusal
/// ([`IdsRefused`](crate::authority::IdsRefused)).
fn planned_ids(identity: Identity) -> io::Result<IdPlan> {
    daemon_ids()?
        .plan(identity)
        .map_err(|refused| io::Error::new(io::ErrorKind::InvalidInput, refused))
}

/// The identity `spec` asks for: a range of ids of the box's own, or the
/// daemon's own ids. A range that was asked for is never exchanged for the
/// daemon's ids.
fn identity_of(spec: &LaunchSpec) -> io::Result<Identity> {
    Ok(match spec.id_range {
        Some((base, len)) => daemon_ids()?.ranged(spec.box_uid, spec.box_gid, base, len),
        None => daemon_ids()?.self_mapped(spec.box_uid, spec.box_gid),
    })
}

/// The sources of the binds the daemon is to clone and send, when the
/// box's root is one whose binds are sent.
///
/// A box with a range of ids is sent its binds, and a box mapped onto the
/// daemon's own ids clones them itself. A root planned for the other is
/// refused: its launch would wait for clones nobody sends, or open paths it
/// has no right to.
fn sent_binds(spec: &LaunchSpec) -> io::Result<Option<Arc<[Source]>>> {
    let Some(root) = &spec.root else {
        return Ok(None);
    };
    if root.sends_binds() != spec.id_range.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the root was planned for the other kind of identity: a box with a range of ids \
             is sent its binds (BoxRoot::with_sent_binds), any other clones its own (BoxRoot::new)",
        ));
    }
    if root.shows_its_cgroup() && spec.cgroup.is_none() {
        // Without a cgroup of its own the box's cgroup namespace is rooted
        // at the daemon's cgroup, and the mount would show the box that.
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the root shows the box its own cgroup, and the box is given none \
             (LaunchSpec::with_cgroup)",
        ));
    }
    Ok(root.sent())
}

/// The daemon's one `clone3`: a new user namespace and a pidfd. Returns the
/// supervisor's pid and pidfd in the daemon; never returns in the child,
/// which runs the supervisor.
fn clone_supervisor(
    plan: &ChildPlan,
    cgroup: Option<BorrowedFd<'_>>,
) -> io::Result<(libc::pid_t, OwnedFd)> {
    // Fork-style: no CLONE_VM, so the child is a copy of this process, and
    // no supervisor binary is started. The pid, mount and other namespaces
    // of the box are not made here: the supervisor stays outside them.
    //
    // The supervisor of a command that joins a box gets no user namespace
    // of its own: it is the daemon's rights over the box's that let it
    // enter, and a namespace beside the box's would have none.
    let own_namespace = if plan.join.is_some() {
        0
    } else {
        libc::CLONE_NEWUSER
    };
    let flags = own_namespace | libc::CLONE_PIDFD;
    let mut pidfd: libc::c_int = -1;
    let mut clone_args: [u64; CLONE_ARGS_WITH_CGROUP] = [
        u64::from(flags.cast_unsigned()),
        (&raw mut pidfd).expose_provenance() as u64,
        0,
        0,
        u64::from(libc::SIGCHLD.cast_unsigned()),
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    // A box with a cgroup is born in it: the supervisor here, and through
    // it the launch and the program. Without one the call is the
    // structure's first form, as before.
    let mut words = CLONE_ARGS_FIRST_FORM;
    if let Some(leaf) = cgroup {
        clone_args[0] |= CLONE_INTO_CGROUP;
        clone_args[CLONE_ARGS_WITH_CGROUP - 1] = u64::from(leaf.as_raw_fd().cast_unsigned());
        words = CLONE_ARGS_WITH_CGROUP;
    }
    // SAFETY: clone3 reads the first `words` words of `clone_args`, which
    // outlives the call, and writes the pidfd through the address it holds,
    // a local that outlives the call. Without CLONE_VM it is a fork: the
    // child gets a copy of this memory and runs only
    // `ChildPlan::supervisor`, which never returns.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            clone_args.as_ptr(),
            words * size_of::<u64>(),
        )
    };
    if pid == 0 {
        // SAFETY: this is the child of the clone, and the supervisor is its
        // first act; the plan's descriptors and pointers are valid in this
        // copy of the daemon's memory.
        unsafe { plan.supervisor() }
    }
    if pid == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: clone3 succeeded with CLONE_PIDFD, so `pidfd` is an open
    // descriptor that this process owns and nothing else does.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    let pid = libc::pid_t::try_from(pid)
        .map_err(|wide| io::Error::new(io::ErrorKind::InvalidData, wide))?;
    Ok((pid, pidfd))
}

/// The numbers of the descriptors the supervisor keeps of the copy of the
/// daemon's table it is born with, from the kernel's table
/// ([`boxplan::fds`]): its own ends of the four pipes, and the lock of the
/// box's id slot where the daemon holds one; without one the first of the
/// four is named twice. Everything else it
/// closes, but the box's standard streams, which it has put under the
/// numbers 0 to 2 by then. A table that names anything else is one this shell does not know
/// how to follow, and the launch is refused.
fn supervisor_keeps(
    status_write: &OwnedFd,
    control_read: &OwnedFd,
    lifeline_read: &OwnedFd,
    info_write: &OwnedFd,
    slot_lock: Option<&OwnedFd>,
) -> io::Result<[u32; 5]> {
    let unknown = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
    let born = fds::run(
        FdState::initial(true, slot_lock.is_some()),
        &[FdStep::OpenPipes, FdStep::CloneSupervisor],
    )
    .map_err(|violation| unknown(format!("the kernel refuses the plan: {violation:?}")))?;
    let kept = born.supervisor.without_strays();
    let mut known = Held::nothing();
    known.status_write = true;
    known.control_read = true;
    known.lifeline_read = true;
    known.info_write = true;
    known.slot_lock = slot_lock.is_some();
    // The box's standard streams, which it puts where the daemon's own
    // were: they are kept by taking the three numbers no range closes.
    known.box_streams = true;
    if kept != known {
        return Err(unknown(format!(
            "the kernel plans for the supervisor to keep {kept:?}"
        )));
    }
    Ok([
        fd_number(status_write)?,
        fd_number(control_read)?,
        fd_number(lifeline_read)?,
        fd_number(info_write)?,
        fd_number(slot_lock.unwrap_or(status_write))?,
    ])
}

/// The strings as a null-terminated array of pointers, for `execve`. The
/// pointers are into `strings`, which must outlive their use.
fn pointers(strings: &[CString]) -> Vec<*const libc::c_char> {
    strings
        .iter()
        .map(|string| string.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect()
}

/// The `clone3` flags and exit signal for the box's first process: new pid
/// and mount namespaces, a network namespace of its own unless the box is on
/// the host's, and a pidfd. With the kernel's auto-kill the kernel also reaps
/// the process, so it sends no signal when it ends.
fn launch_clone(spec: &LaunchSpec, own_box: bool) -> (u64, u64) {
    let autokill = spec.autokill;
    let network = if spec.network.own_namespace() {
        libc::CLONE_NEWNET
    } else {
        0
    };
    let name = if spec.hostname.is_some() {
        libc::CLONE_NEWUTS
    } else {
        0
    };
    // A box's processes, mounts, IPC objects and view of the cgroup tree
    // are always its own; its network and its host name where it was given
    // them. A command that joins a box makes no namespace: its supervisor
    // has entered the box's, and the command is born in them.
    let namespaces = if own_box {
        libc::CLONE_NEWPID
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWCGROUP
            | network
            | name
    } else {
        0
    };
    let flags = u64::from((namespaces | libc::CLONE_PIDFD).cast_unsigned());
    if autokill {
        (flags | CLONE_PIDFD_AUTOKILL | CLONE_AUTOREAP, 0)
    } else {
        (flags, u64::from(libc::SIGCHLD.cast_unsigned()))
    }
}

/// A close-on-exec pipe: (read end, write end).
pub(crate) fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds: [libc::c_int; 2] = [-1, -1];
    // SAFETY: pipe2 writes two descriptors into the array, which outlives the
    // call.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let [read, write] = fds;
    // SAFETY: pipe2 succeeded, so `read` is an open descriptor nothing else
    // owns.
    let read = unsafe { OwnedFd::from_raw_fd(read) };
    // SAFETY: as above, for `write`.
    let write = unsafe { OwnedFd::from_raw_fd(write) };
    Ok((above_the_streams(read)?, above_the_streams(write)?))
}

/// `fd`, or a copy of it numbered above the standard streams. A daemon that
/// runs with one of its own streams closed is handed that number by its
/// next open, and the supervisor puts the box's streams under those three
/// numbers: an end of a launch's pipe there would be lost.
fn above_the_streams(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() >= FIRST_STRAY {
        return Ok(fd);
    }
    // SAFETY: fcntl duplicating a descriptor this function owns to a free
    // number at or above the one given; it takes no pointer.
    let copy = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, FIRST_STRAY) };
    if copy == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl succeeded, so `copy` is an open descriptor nothing else
    // owns.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

/// A close-on-exec pair of connected stream sockets: (the launch's end, the
/// daemon's end).
fn socket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds: [libc::c_int; 2] = [-1, -1];
    // SAFETY: socketpair writes two descriptors into the array, which
    // outlives the call.
    let made = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if made == -1 {
        return Err(io::Error::last_os_error());
    }
    let [launch, daemon] = fds;
    // SAFETY: socketpair succeeded, so `launch` is an open descriptor
    // nothing else owns.
    let launch = unsafe { OwnedFd::from_raw_fd(launch) };
    // SAFETY: as above, for `daemon`.
    let daemon = unsafe { OwnedFd::from_raw_fd(daemon) };
    Ok((above_the_streams(launch)?, above_the_streams(daemon)?))
}

fn fd_number(fd: &OwnedFd) -> io::Result<u32> {
    u32::try_from(fd.as_raw_fd())
        .map_err(|negative| io::Error::new(io::ErrorKind::InvalidData, negative))
}

/// Whether `fd` becomes readable within `timeout`. A pidfd is readable once
/// its process has ended.
fn readable_within(fd: BorrowedFd<'_>, timeout: Duration) -> io::Result<bool> {
    let millis = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    let mut watched = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: poll reads and writes one pollfd on the stack, which
        // outlives the call.
        let ready = unsafe { libc::poll(&raw mut watched, 1, millis) };
        if ready >= 0 {
            return Ok(ready > 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Ends every process in the cgroup `leaf` and below it: one write to its
/// `cgroup.kill`.
fn kill_cgroup(leaf: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: openat with a descriptor that is open for the call and a
    // static NUL-terminated name.
    let file = unsafe {
        libc::openat(
            leaf.as_raw_fd(),
            c"cgroup.kill".as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
        )
    };
    if file == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat succeeded, so `file` is an open descriptor nothing
    // else owns.
    let mut file = File::from(unsafe { OwnedFd::from_raw_fd(file) });
    file.write_all(b"1")
}

/// Sends `SIGKILL` to the process `pidfd` names.
fn kill(pidfd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: pidfd_send_signal on a pidfd this process owns, with no
    // siginfo and no flags; it touches no memory.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0_u32,
        )
    };
    if sent == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A descriptor for the process `pid` names now.
fn pidfd_open(pid: libc::pid_t) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open with a pid and no flags; it touches no memory.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    let fd = libc::c_int::try_from(fd)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(io::Error::last_os_error)?;
    // SAFETY: pidfd_open succeeded, so `fd` is an open descriptor that this
    // process owns and nothing else does.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Whether `pid` names the process `supervisor` made for a box
/// ([`says_the_supervisors`]).
fn is_the_supervisors(pid: libc::pid_t, supervisor: libc::pid_t, first: bool) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .is_ok_and(|status| says_the_supervisors(&status, supervisor, first))
}

/// Whether `status`, the text of a `/proc/<pid>/status`, is of a child of
/// `supervisor` in a pid namespace below this one, its `NSpid` line having
/// more than one entry, that is the namespace's first (`first`: the line
/// ends in 1) or is not, as a command that joined a box is not.
fn says_the_supervisors(status: &str, supervisor: libc::pid_t, first: bool) -> bool {
    let line = |name: &str| status.lines().find_map(|line| line.strip_prefix(name));
    line("PPid:").and_then(|parent| parent.trim().parse().ok()) == Some(supervisor)
        && line("NSpid:").is_some_and(|ids| {
            let ids: Vec<&str> = ids.split_whitespace().collect();
            ids.len() > 1 && (ids.last() == Some(&"1")) == first
        })
}

/// Whether the process `pidfd` names has not been reaped: it runs, or has
/// ended and its parent has yet to collect it. Until it is reaped its
/// number is given to nothing else, as a process, a group or a session.
fn is_unreaped(pidfd: BorrowedFd<'_>) -> bool {
    // SAFETY: pidfd_send_signal on a pidfd this process owns, with the null
    // signal, no siginfo and no flags; it touches no memory.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0_u32,
        )
    };
    sent == 0
}

/// What one line of `/proc/<pid>/stat` says of a process: whether it has
/// ended, its process group and its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Standing {
    ended: bool,
    group: libc::pid_t,
    session: libc::pid_t,
}

impl Standing {
    /// Reads a `stat` line. The program's name is in parentheses and may
    /// hold anything, a parenthesis and a space included, so the fields are
    /// counted from the last one that closes: state, parent, group, session.
    fn of_stat(line: &str) -> Option<Self> {
        let (_pid_and_name, rest) = line.rsplit_once(')')?;
        let mut fields = rest.split_ascii_whitespace();
        let state = fields.next()?;
        let _parent = fields.next()?;
        let group = fields.next()?.parse().ok()?;
        let session = fields.next()?.parse().ok()?;
        Some(Self {
            ended: matches!(state, "Z" | "X"),
            group,
            session,
        })
    }
}

/// The processes that are of the command `leader`: in the process group it
/// leads and, with `session`, in the session it leads. Each comes with a
/// descriptor that was opened before its line was read: a line read without
/// one only picks the few processes worth opening.
///
/// Nothing is listed unless `leader` is still unreaped once every line has
/// been read: its number named its own group and session for all that time,
/// so no line that names it is about some later process's. A member that is
/// gone when it is signalled through its descriptor takes no signal, and
/// one that is still there held its number while its line was read, so the
/// line was its own.
///
/// # Errors
///
/// The error of a drive that reads no further.
fn tap_waits() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "this launch handed over a tap and waits for the daemon to attach to it",
    )
}

/// The error of reading `/proc`; `Unsupported` when the `/proc` mounted here
/// is another pid namespace's, whose numbers are not this process's.
fn members_of(
    leader: libc::pid_t,
    leader_pidfd: BorrowedFd<'_>,
    session: bool,
) -> io::Result<Vec<(OwnedFd, Standing)>> {
    let own = std::fs::read_link("/proc/self")?;
    if own.to_str() != Some(std::process::id().to_string().as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "/proc is not of this process's pid namespace",
        ));
    }
    let mut members = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        // Each step may fail for a process that has just gone. The name in
        // the line may hold any bytes.
        let read = || {
            std::fs::read(format!("/proc/{pid}/stat"))
                .ok()
                .map(|line| String::from_utf8_lossy(&line).into_owned())
                .as_deref()
                .and_then(Standing::of_stat)
                .filter(|standing| {
                    standing.group == leader || (session && standing.session == leader)
                })
        };
        if read().is_none() {
            continue;
        }
        let Ok(pidfd) = pidfd_open(pid) else {
            continue;
        };
        if let Some(standing) = read() {
            members.push((pidfd, standing));
        }
    }
    if !is_unreaped(leader_pidfd) {
        members.clear();
    }
    Ok(members)
}

impl Launching {
    /// The supervisor's pid, in the daemon's pid namespace.
    #[must_use]
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// The supervisor's pidfd.
    #[must_use]
    pub fn pidfd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    /// Keeps `kept` for as long as this handle lives: for what a daemon
    /// holds on the box's behalf while any of its processes may live. It is
    /// dropped after the handle's drop has ended the box and has seen its
    /// first process gone, or waited out the grace for that.
    pub fn keep(&mut self, kept: Box<dyn std::fmt::Debug + Send + Sync>) {
        self.kept.push(kept);
    }

    /// The box's first process, as the daemon's pid namespace names it, once
    /// the supervisor has made it and said so.
    #[must_use]
    pub fn first_pid(&self) -> Option<libc::pid_t> {
        match self.first {
            First::Unknown => None,
            First::Known { pid, .. } | First::Ended { pid } | First::Lost { pid } => Some(pid),
        }
    }

    /// The reading so far.
    #[must_use]
    pub fn reading(&self) -> Launch {
        self.daemon.reading
    }

    /// Reads one event from the status pipe, reports it to `sink`, feeds it
    /// to [`advance`], and does what that says is owed: writes the id maps
    /// and announces them, takes the tap's descriptor the launch handed
    /// over, opens the gate. When each is owed is the kernel's to decide
    /// (`boxplan::duty`, theorems G1 to G3); for a box with a tap the gate
    /// is owed only once the daemon is attached ([`Launching::attached`]).
    /// Returns whether there is more to read: `false` once the pipe closed,
    /// or a record was malformed.
    ///
    /// Emitted, in this order: `read <stage> <errno>` for a record, then
    /// `maps` after the three map files are written and before the control
    /// byte is sent, or `gate` before the control byte is sent; `closed` for
    /// the close.
    ///
    /// # Errors
    ///
    /// The error of reading the status pipe, of writing a map file, of
    /// taking the tap's descriptor or the terminal's master (`InvalidData`
    /// or `WouldBlock` for a launch that reported the stage without handing
    /// one over), or of cloning a bind for the box (`EINVAL` where a
    /// source's filesystem cannot be idmapped, `EPERM` for a daemon without
    /// the privilege to clone a mount).
    ///
    /// Every one but the first leaves something owed undone, and the launch
    /// has then failed: this handle opens no gate and gives no tap, the
    /// launch is not held at its gate, and each later step is an error.
    /// The launch waits for what was not sent until the handle is dropped.
    pub fn step(&mut self, sink: &mut dyn EventSink) -> io::Result<bool> {
        match self.course {
            Course::Open => {}
            Course::Over => return Ok(false),
            Course::Failed => {
                return Err(io::Error::other(
                    "something this launch was owed could not be done: the launch has failed",
                ));
            }
        }
        let mut buf = [0_u8; RECORD_LEN];
        let count = loop {
            match self.status.read(&mut buf) {
                Ok(count) => break count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        };
        let event = event_from_read(buf.get(..count).unwrap_or(&[]));
        // The kernel's bookkeeping says what is owed now; the rest of this
        // function does it.
        let (daemon, owed) = advance(self.daemon, DaemonStep::Read(event));
        self.daemon = daemon;
        match event {
            Event::Record(record) => {
                if record.stage != Stage::Cloned {
                    // Every record after the first comes from the box's
                    // first process, or says none could be made.
                    self.learn_first();
                }
                sink.note(Note::Read(record));
            }
            Event::Malformed => {
                sink.note(Note::Malformed);
                self.course = Course::Over;
            }
            Event::Closed => {
                sink.note(Note::Closed);
                self.course = Course::Over;
            }
        }
        // The bookkeeping already counts what is owed as done.
        let done = self.discharge(owed, sink);
        if done.is_err() {
            self.course = Course::Failed;
        }
        done?;
        Ok(self.course == Course::Open)
    }

    /// Does what `owed` names, in the order the launch waits for it. An
    /// error leaves the rest undone.
    fn discharge(&mut self, owed: Owed, sink: &mut dyn EventSink) -> io::Result<()> {
        if owed.maps {
            // A command that joined a box has the box's maps already: the
            // byte alone lets it go on.
            if !self.joined {
                self.write_maps()?;
            }
            sink.note(Note::Maps);
            if !self.send(MAPS_WRITTEN) {
                sink.note(Note::GoneBeforeMaps);
            }
        }
        if owed.tap {
            // The launch sent the descriptor before the record just read.
            let control = self.control.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "the control socket is closed")
            })?;
            self.tap = Some(receive_tap(control.as_fd())?);
            sink.note(Note::Tap);
        }
        if owed.binds {
            // The launch waits for them: its mounts are its next stage.
            let control = self.control.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "the control socket is closed")
            })?;
            let sources = self.binds.take().unwrap_or_else(|| Arc::from([]));
            let maps = self.ids.mount_uid_map.zip(self.ids.mount_gid_map);
            match send_binds(&sources, control.as_fd(), maps) {
                Ok(()) => sink.note(Note::Binds),
                Err(gone)
                    if matches!(
                        gone.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    sink.note(Note::GoneBeforeBinds);
                }
                Err(error) => return Err(error),
            }
        }
        if owed.terminal {
            // The launch sent the master before the record just read.
            let control = self.control.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "the control socket is closed")
            })?;
            self.terminal = Some(receive_terminal(control.as_fd())?);
            sink.note(Note::Terminal);
        }
        if owed.gate {
            self.open_gate(sink);
        }
        Ok(())
    }

    /// Steps until the status pipe closes, and returns the reading then:
    /// [`Launch::Started`] when the program was exec'd (or the launch ended
    /// between its last record and the exec, which only the supervisor's
    /// exit tells apart).
    ///
    /// A launch whose gate the daemon holds ([`LaunchSpec::with_held_gate`])
    /// is stepped only until it stands at its gate: the reading returned is
    /// then `Launch::Expecting(Stage::GateOpen)` and
    /// [`Launching::held_at_its_gate`] is true. After
    /// [`Launching::release`], drive again.
    ///
    /// # Errors
    ///
    /// As [`Launching::step`].
    ///
    /// `InvalidInput` for a launch that hands over a tap, once it has: such
    /// a launch waits for the daemon to attach, and is driven with
    /// [`Launching::drive_with`].
    pub fn drive(&mut self, sink: &mut dyn EventSink) -> io::Result<Launch> {
        while !self.held_at_its_gate() {
            // Checked before each read: a launch whose tap waits says
            // nothing more until the daemon attached.
            if self.tap_ready() {
                return Err(tap_waits());
            }
            if !self.step(sink)? {
                break;
            }
        }
        Ok(self.daemon.reading)
    }

    /// As [`Launching::drive`], without waiting longer than `within` for
    /// the status pipe: steps while the pipe has something to read, and
    /// returns the reading so far once it has had nothing for `within`.
    /// With no time at all it reads what is already there. For a caller
    /// that must not block on a launch past its gate: what the launch
    /// reports there asks nothing of the daemon.
    ///
    /// # Errors
    ///
    /// As [`Launching::drive`], and the error of `poll`.
    pub fn drive_within(
        &mut self,
        sink: &mut dyn EventSink,
        within: Duration,
    ) -> io::Result<Launch> {
        if self.failed() {
            self.step(sink)?;
        }
        while self.course == Course::Open && !self.held_at_its_gate() {
            if self.tap_ready() {
                return Err(tap_waits());
            }
            if !(readable_within(self.status.as_fd(), within)? && self.step(sink)?) {
                break;
            }
        }
        Ok(self.daemon.reading)
    }

    /// As [`Launching::drive`], for a launch that hands over a tap: once the
    /// launch has reported its network, `attach` is given the tap's
    /// descriptor, and the launch passes its gate only after `attach`
    /// returned. For a launch without a tap `attach` is never called.
    ///
    /// A held gate stops it as it stops [`Launching::drive`].
    ///
    /// # Errors
    ///
    /// As [`Launching::step`], and whatever `attach` returns: the launch is
    /// then still at its gate, and dropping it ends the box.
    pub fn drive_with(
        &mut self,
        sink: &mut dyn EventSink,
        mut attach: impl FnMut(OwnedFd) -> io::Result<()>,
    ) -> io::Result<Launch> {
        while !self.held_at_its_gate() {
            if let Some(tap) = self.take_tap() {
                attach(tap)?;
                self.attached(sink);
                // A launch whose caller had read on past its network may now
                // stand at a held gate, where it reports nothing more.
                continue;
            }
            if !self.step(sink)? {
                break;
            }
        }
        Ok(self.daemon.reading)
    }

    /// Whether something the launch was owed could not be done.
    fn failed(&self) -> bool {
        self.course == Course::Failed
    }

    /// Whether the launch has handed over a tap that nobody has taken yet.
    /// Never for a launch that failed.
    #[must_use]
    pub fn tap_ready(&self) -> bool {
        !self.failed() && matches!(self.daemon.handover, Handover::Held)
    }

    /// The tap's descriptor, once: `Some` after the launch reported its
    /// network stage, for a box with an address of its own. The daemon then
    /// holds the only descriptor for the box's interface. Attach to it and
    /// say so with [`Launching::attached`]; until then the launch does not
    /// pass its gate. `None` for a launch that failed.
    pub fn take_tap(&mut self) -> Option<OwnedFd> {
        if self.failed() {
            return None;
        }
        let (daemon, _nothing_is_owed_for_a_take) = advance(self.daemon, DaemonStep::TakeTap);
        self.daemon = daemon;
        self.tap.take()
    }

    /// The daemon is attached to the tap it took: the gate may open, and
    /// opens here when the launch is already waiting at it. Does nothing for
    /// a launch whose tap was not taken, or that failed.
    pub fn attached(&mut self, sink: &mut dyn EventSink) {
        if self.failed() {
            return;
        }
        let (daemon, owed) = advance(self.daemon, DaemonStep::Attach);
        self.daemon = daemon;
        if owed.gate {
            self.open_gate(sink);
        }
    }

    /// Whether the launch stands at its gate with nothing in its way but
    /// the daemon's own word: its gate is held
    /// ([`LaunchSpec::with_held_gate`]) and not yet released, it has
    /// reported every stage before the gate, and what a gate waits for
    /// besides, the tap attached and the terminal's master held, is done.
    /// The box is complete and its program has not started. Never for a
    /// launch that failed.
    #[must_use]
    pub fn held_at_its_gate(&self) -> bool {
        !self.failed()
            && matches!(self.daemon.hold, Hold::Held)
            && self.daemon.reading == Launch::Expecting(Stage::GateOpen)
            && matches!(
                self.daemon.handover,
                Handover::Unneeded | Handover::Attached
            )
            && matches!(self.daemon.terminal, Terminal::Unneeded | Terminal::Held)
    }

    /// The daemon's word on a gate it holds: the gate may open, and opens
    /// here when the launch is already waiting at it. Said before the
    /// launch is there, it lets the gate open when the launch arrives. Does
    /// nothing for a launch whose gate is not held or that failed, and
    /// nothing the second time. When the gate opens is the kernel's to
    /// decide (`boxplan::duty`, theorem G4).
    pub fn release(&mut self, sink: &mut dyn EventSink) {
        if self.failed() {
            return;
        }
        let (daemon, owed) = advance(self.daemon, DaemonStep::Release);
        self.daemon = daemon;
        if owed.gate {
            self.open_gate(sink);
        }
    }

    /// The master of the box's terminal, once: `Some` after the launch
    /// reported its pivot, for a box whose streams are a terminal of its own
    /// ([`Streams::terminal`]). The daemon then holds the terminal's only
    /// master: what it writes there the box reads as typed, what the box
    /// writes is read there, and closing it hangs the terminal up. The gate
    /// does not wait for this to be taken, only for the daemon to hold it.
    /// Always `None` for a terminal the daemon gave
    /// ([`Streams::given_terminal`]): its master never left the daemon.
    pub fn take_terminal(&mut self) -> Option<OwnedFd> {
        self.terminal.take()
    }

    /// Opens the gate: says so, then sends the byte.
    fn open_gate(&mut self, sink: &mut dyn EventSink) {
        sink.note(Note::Gate);
        if !self.send(GATE_OPEN) {
            sink.note(Note::GoneBeforeGate);
        }
    }

    /// Starts `spec`'s program inside this running box, as `min box exec`
    /// and a lifecycle hook do: a process in the box's own user, pid, mount
    /// and network namespaces, and in its cgroup, with `streams` as its
    /// standard streams. It is driven and waited for like a box
    /// ([`Launching::drive`], [`Launching::wait`]) and reports the same
    /// stages.
    ///
    /// The command gets a supervisor of its own, cloned into the box's
    /// cgroup before it enters any of the box's namespaces. The supervisor
    /// stays outside the box's pid namespace, makes the command inside it,
    /// and exits with the command's status. The command drops to the spec's
    /// user by the kernel's plan, as a box's first process does, under the
    /// spec's own limits and filter. With [`Streams::terminal`] it makes a
    /// terminal of the box's own.
    ///
    /// Dropping the handle, or the daemon's end, ends the command's process
    /// group and nothing else of the box; [`Launching::signal_group`] sends
    /// that group a signal, and [`Launching::stop`] begins a stop, which for
    /// a command on a terminal reaches every job of its session. The handle's
    /// drop ends those jobs too.
    ///
    /// The spec names no root, range of ids, cgroup or network: those are
    /// the box's. In a box mapped onto the daemon's own ids the command runs
    /// as the box's one user.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the box has no running first process, when this
    /// handle is itself a joined command, or when the spec names what is
    /// the box's or asks for the kernel's auto-kill; `Unsupported`, naming
    /// `/proc/sys/kernel/yama/ptrace_scope`, on a machine where that file is
    /// absent or reads 0; otherwise as [`spawn`].
    pub fn join(&self, spec: &LaunchSpec, streams: Streams) -> io::Result<Launching> {
        let refused = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, why.to_owned());
        let First::Known { pid, pidfd } = &self.first else {
            return Err(refused("the box has no running first process to join"));
        };
        if self.joined {
            return Err(refused("a command that joined a box is not a box"));
        }
        let names_the_boxes_own = spec.root.is_some()
            || spec.id_range.is_some()
            || spec.cgroup.is_some()
            || spec.hostname.is_some()
            || spec.network != Network::Host;
        if names_the_boxes_own || spec.autokill {
            return Err(refused(
                "a command that joins a box takes the box's root, ids, cgroup, host name and \
                 network, and is reaped by its supervisor: its spec names none of them and \
                 no auto-kill",
            ));
        }
        let identity = match self.identity {
            Identity::SelfMapped {
                box_uid, box_gid, ..
            } if (spec.box_uid, spec.box_gid) != (box_uid, box_gid) => {
                return Err(refused(
                    "a box mapped onto the daemon's own ids has one user and one group",
                ));
            }
            mapped @ Identity::SelfMapped { .. } => mapped,
            Identity::Range {
                base,
                len,
                daemon_uid,
                daemon_gid,
                ..
            } => Identity::Range {
                box_uid: spec.box_uid,
                box_gid: spec.box_gid,
                base,
                len,
                daemon_uid,
                daemon_gid,
            },
        };
        ptrace_is_scoped()?;
        let namespaces = namespaces_of_the_box(*pid)?;
        // The pid named the box's first process while `/proc` was read if
        // the process it names has not ended since.
        if readable_within(pidfd.as_fd(), Duration::ZERO)? {
            return Err(refused("the box's first process has ended"));
        }
        let join = RawJoin {
            first: pidfd.as_raw_fd(),
            namespaces,
        };
        start(spec, streams, identity, Some(join), self.cgroup.as_ref())
    }

    /// Sends `signal` to the process group of a command that joined a box:
    /// the command and the children it did not move to a session of their
    /// own. The command's supervisor sends it, before it reaps the command,
    /// so the group it names is the command's and no other. The box's first
    /// process and its other commands are not touched.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a box (end a box with [`Launching::end`]) or a
    /// number that is no signal; `BrokenPipe` when the supervisor is gone.
    pub fn signal_group(&mut self, signal: libc::c_int) -> io::Result<()> {
        let byte = self.signal_byte(signal)?;
        self.tell_the_supervisor(byte)
    }

    /// Stops a command that joined a box: sends `signal` to all of it that
    /// ending it ends, and has its supervisor keep the command, once it has
    /// ended, until [`Launching::end`] or the handle's drop.
    ///
    /// All of it is the command's process group and, for a command on a
    /// terminal, every other process of the session it leads. A shell with
    /// job control puts each job in a process group of its own, which a
    /// signal for the shell's group does not reach. A process that left the
    /// session (`setsid`) is the box's from then on and takes no signal.
    ///
    /// The supervisor signals the group. The daemon signals the rest of the
    /// session, each process through a descriptor of its own, and none
    /// unless the command is still unreaped: the session's number is then
    /// the command's and no later process's.
    ///
    /// Kept unreaped, the ended command goes on naming its group and its
    /// session, so [`Launching::still_runs`] and [`Launching::end`] find
    /// what the signal did not end. After a stop, [`Launching::wait`]
    /// returns only once [`Launching::end`] has been called.
    ///
    /// # Errors
    ///
    /// As [`Launching::signal_group`]; then the error of reading `/proc`,
    /// with the group already signalled.
    pub fn stop(&mut self, signal: libc::c_int) -> io::Result<()> {
        let byte = self.signal_byte(signal)?;
        if signal == libc::SIGKILL {
            // This signal also ends the stop: the supervisor reaps the
            // command, whose number then names the session no more.
            let session = if self.on_a_terminal {
                self.signal_the_session(signal)
            } else {
                Ok(())
            };
            self.tell_the_supervisor(byte | STOP)?;
            return session;
        }
        self.tell_the_supervisor(byte | STOP)?;
        if self.on_a_terminal {
            self.signal_the_session(signal)?;
        }
        Ok(())
    }

    /// Whether anything that ending this command ends still runs: a process
    /// of its group or, for a command on a terminal, of its session. `false`
    /// once the supervisor has reaped the command, which without a stop it
    /// does as soon as the command ends.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a box; the error of reading `/proc`.
    pub fn still_runs(&self) -> io::Result<bool> {
        if !self.joined {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a command that joined a box",
            ));
        }
        let First::Known { pid, pidfd } = &self.first else {
            return Ok(false);
        };
        let members = members_of(*pid, pidfd.as_fd(), self.on_a_terminal)?;
        Ok(members.iter().any(|(_, standing)| !standing.ended))
    }

    /// Sends `signal` to the processes of the session this command leads
    /// that are outside the command's own group: the group is the
    /// supervisor's to signal, in every case. Nothing is sent for a command
    /// that is not known yet, or has been reaped.
    fn signal_the_session(&self, signal: libc::c_int) -> io::Result<()> {
        let First::Known { pid, pidfd } = &self.first else {
            return Ok(());
        };
        for (member, standing) in members_of(*pid, pidfd.as_fd(), true)? {
            if standing.ended || standing.session != *pid || standing.group == *pid {
                continue;
            }
            // SAFETY: pidfd_send_signal on a pidfd this function owns, with
            // no siginfo and no flags; it touches no memory. A member that
            // has gone since takes no signal, which is no error.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    member.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0_u32,
                )
            };
        }
        Ok(())
    }

    /// The byte that says `signal` on a command's lifeline.
    fn signal_byte(&self, signal: libc::c_int) -> io::Result<u8> {
        u8::try_from(signal)
            .ok()
            .filter(|number| self.joined && (1..=64).contains(number))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a signal from 1 to 64, to a command that joined a box",
                )
            })
    }

    /// Writes one byte to the supervisor's lifeline.
    fn tell_the_supervisor(&self, byte: u8) -> io::Result<()> {
        let lifeline = self
            .lifeline
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "the lifeline is closed"))?;
        // SAFETY: write reads one byte on this stack, which outlives the
        // call, to a descriptor that is open for it.
        let written = unsafe { libc::write(lifeline.as_raw_fd(), (&raw const byte).cast(), 1) };
        if written == 1 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Ends the box. One born in a cgroup ([`LaunchSpec::with_cgroup`]) is
    /// ended through it first: every process in the leaf at once, the
    /// supervisor among them. Then, and for a box without a cgroup, `SIGKILL`
    /// to the supervisor and to the box's first process, which ends its pid
    /// namespace; the supervisor goes first, so that it ends by this signal
    /// and not by seeing the box end. Emits `end` once the signals are sent.
    ///
    /// A command that joined a box is ended as a command: `SIGKILL` to its
    /// process group, through its supervisor, which then exits with the
    /// command's status; and for a command on a terminal, to every other
    /// process of the session it leads. This is also what ends a stop
    /// ([`Launching::stop`]): the supervisor then reaps the command it kept.
    ///
    /// # Errors
    ///
    /// The error of `pidfd_send_signal` for the supervisor: `ESRCH` once it
    /// has been reaped. For a box in a cgroup, then the error of writing its
    /// `cgroup.kill`, unless the kernel has none: the signals were sent and
    /// `end` emitted all the same, and the box is ended by them, but the
    /// leaf was not emptied at once.
    pub fn end(&mut self, sink: &mut dyn EventSink) -> io::Result<()> {
        if self.joined {
            // The rest of a terminal's session first, while the command,
            // running or kept, still names it: the supervisor reaps a kept
            // command as soon as it has signalled the group.
            let session = if self.on_a_terminal {
                self.signal_the_session(libc::SIGKILL)
            } else {
                Ok(())
            };
            self.signal_group(libc::SIGKILL)?;
            sink.note(Note::End);
            return session;
        }
        let leaf = match &self.cgroup {
            // Every process of the box at once, whatever it did to its
            // signals. The signals below still go out: a kernel without
            // `cgroup.kill` has only them, and that is no error.
            Some(leaf) => match kill_cgroup(leaf.as_fd()) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            },
            None => Ok(()),
        };
        let supervisor = kill(self.pidfd.as_fd());
        if let First::Known { pidfd, .. } = &self.first {
            // It may be gone already, which is what is wanted.
            let _gone_already = kill(pidfd.as_fd());
        }
        supervisor?;
        sink.note(Note::End);
        leaf
    }

    /// What the daemon does once its supervisor is gone without having ended
    /// the box: it waits `grace` for the box's first process to end, which
    /// its own parent-death signal or the kernel's auto-kill brings about,
    /// and emits `gone`; a box that is still there after that is ended, and
    /// `end` emitted. This is the case the design names: a box outlives its
    /// supervisor only if its program disarmed its own signal, and then the
    /// daemon ends it.
    ///
    /// # Errors
    ///
    /// The error of `poll` or of `pidfd_send_signal`; `NotFound` when the
    /// pid the supervisor named is not the first process of a box.
    pub fn after_supervisor(
        &mut self,
        sink: &mut dyn EventSink,
        grace: Duration,
    ) -> io::Result<()> {
        match &self.first {
            First::Unknown | First::Ended { .. } => sink.note(Note::Gone),
            First::Known { pidfd, .. } => {
                if readable_within(pidfd.as_fd(), grace)? {
                    sink.note(Note::Gone);
                } else {
                    kill(pidfd.as_fd())?;
                    sink.note(Note::End);
                }
            }
            First::Lost { pid } => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("pid {pid} is not the first process of a box"),
                ));
            }
        }
        Ok(())
    }

    /// Closes the daemon's end of the lifeline. The supervisor sees
    /// end-of-file and ends the box: what happens to every box when its
    /// daemon dies.
    pub fn cut_lifeline(&mut self) {
        self.lifeline = None;
    }

    /// Whether the supervisor exits within `timeout`: its pidfd becomes
    /// readable.
    ///
    /// # Errors
    ///
    /// The error of `poll`.
    pub fn exited_within(&self, timeout: Duration) -> io::Result<bool> {
        readable_within(self.pidfd.as_fd(), timeout)
    }

    /// Waits for the supervisor to exit and reaps it. Its status is that of
    /// the box's first process (the program's code, or 128 plus the signal),
    /// or one of the `EXIT_` codes of [`crate::protocol`] when the box ended
    /// before or around the program. That one number cannot tell a code from
    /// a signal, nor a program's code from the supervisor's own:
    /// [`Self::first_exit`] can, once this has returned.
    ///
    /// # Errors
    ///
    /// The error of `waitpid`.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(exit) = self.exit {
            return Ok(exit);
        }
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: waitpid on this process's own child, writing into a
            // local that outlives the call.
            let reaped = unsafe { libc::waitpid(self.pid, &raw mut status, 0) };
            if reaped == self.pid {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        let exit = ExitStatus::from_raw(status);
        self.exit = Some(exit);
        self.first_exit = self.read_first_exit();
        Ok(exit)
    }

    /// How the box's first process ended (for a command that joined a box,
    /// the command), as the supervisor that reaped it recorded it: the code
    /// it exited with, or the signal that ended it. Known once
    /// [`Self::wait`] has reaped the supervisor, and `None` before.
    ///
    /// `None` after that when the supervisor recorded nothing: it never made
    /// the process, it ended the box itself or was killed (the daemon's
    /// [`Self::end`], a closed lifeline), or the kernel reaped the process
    /// (the auto-kill). The supervisor's own status is then all there is.
    ///
    /// Before its exec the first process is the launch, and what is recorded
    /// is the launch's own exit ([`crate::protocol`]'s `EXIT_` codes); the
    /// reading says which it was ([`Launch::Started`] for a program).
    #[must_use]
    pub fn first_exit(&self) -> Option<FirstExit> {
        self.first_exit
    }

    /// Reads the supervisor's record from the lifeline, without waiting:
    /// the supervisor has exited, so the record is there or never will be.
    fn read_first_exit(&self) -> Option<FirstExit> {
        let lifeline = self.lifeline.as_ref()?;
        let mut record = [0_u8; EXIT_RECORD_LEN];
        // SAFETY: recv writes at most the array's length into a local that
        // outlives the call, and does not block.
        let read = unsafe {
            libc::recv(
                lifeline.as_raw_fd(),
                record.as_mut_ptr().cast(),
                record.len(),
                libc::MSG_DONTWAIT,
            )
        };
        let read = usize::try_from(read).ok()?;
        FirstExit::from_record(record.get(..read)?)
    }

    /// Reads which process is the box's first from the supervisor, once, and
    /// opens a descriptor for it. End-of-file means the supervisor made none.
    ///
    /// The supervisor is the process's parent and reaps it only as its own
    /// last act, so the pid it names is that process until then. Where the
    /// supervisor is already gone the pid may have been given to something
    /// else. The process is therefore taken only while its parent is the
    /// supervisor, whose own pid is given to nothing else until this handle
    /// reaps it. The parent is read after the descriptor is opened, so a pid
    /// given away between the two is refused as well.
    fn learn_first(&mut self) {
        let Some(mut info) = self.info.take() else {
            return;
        };
        let mut bytes = [0_u8; size_of::<libc::pid_t>()];
        if info.read_exact(&mut bytes).is_err() {
            return;
        }
        let pid = libc::pid_t::from_ne_bytes(bytes);
        self.first = match pidfd_open(pid) {
            Ok(pidfd) if is_the_supervisors(pid, self.pid, !self.joined) => {
                First::Known { pid, pidfd }
            }
            Ok(_) => First::Lost { pid },
            Err(_) => First::Ended { pid },
        };
    }

    /// Writes the supervisor's `setgroups`, `uid_map` and `gid_map`, from
    /// the kernel's plan. They are the maps of the box's user namespace.
    fn write_maps(&self) -> io::Result<()> {
        // A self-mapped box: denied for good, and a daemon without
        // `CAP_SETGID` may not write the gid map otherwise. A box with a range keeps it:
        // its launch clears the groups it was born with.
        if self.identity.denies_setgroups() {
            write_proc(self.pid, "setgroups", b"deny")?;
        }
        write_proc(
            self.pid,
            "uid_map",
            map_file_line(self.ids.uid_map).as_bytes(),
        )?;
        write_proc(
            self.pid,
            "gid_map",
            map_file_line(self.ids.gid_map).as_bytes(),
        )
    }

    /// Sends one control byte; `false` when the box has closed its end.
    fn send(&mut self, byte: u8) -> bool {
        self.control
            .as_mut()
            .is_some_and(|control| control.write_all(&[byte]).is_ok())
    }
}

/// A pointer to the string's bytes, or null where there is none. The string
/// must outlive the pointer's use.
fn pointer_or_null(text: Option<&CString>) -> *const libc::c_char {
    text.map_or(std::ptr::null(), |text| text.as_ptr())
}

/// Writes `text` to `/proc/<pid>/<name>` in one open and one write.
pub(crate) fn write_proc(pid: libc::pid_t, name: &str, text: &[u8]) -> io::Result<()> {
    let path = format!("/proc/{pid}/{name}");
    let in_context = |error: io::Error| io::Error::new(error.kind(), format!("{path}: {error}"));
    let mut file = OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(in_context)?;
    file.write_all(text).map_err(in_context)
}

impl Drop for Launching {
    fn drop(&mut self) {
        // A command on a terminal: the jobs of its session end with it, and
        // only now does its number surely name that session.
        if self.joined && self.on_a_terminal && self.exit.is_none() {
            let _unreadable = self.signal_the_session(libc::SIGKILL);
        }
        // The lifeline and the control pipe close first: that alone ends the
        // box, before its gate or after.
        self.lifeline = None;
        self.control = None;
        if self.exit.is_none() {
            if !self.exited_within(DROP_GRACE).unwrap_or(false) {
                // The supervisor did not end on its own; this is a bug, and
                // the box must not outlive its handle either way. The kill
                // can only fail if the supervisor is already gone.
                let _killed = kill(self.pidfd.as_fd());
            }
            // An error means the supervisor was reaped elsewhere; it is gone
            // either way.
            let _reaped = self.wait();
        }
        // A supervisor that ended for its lifeline killed the box's first
        // process as its last act. One that was killed did not, and a box
        // whose program disarmed its signal is then still there.
        if let First::Known { pidfd, .. } = &self.first
            && !readable_within(pidfd.as_fd(), Duration::from_secs(1)).unwrap_or(false)
        {
            let _gone_already = kill(pidfd.as_fd());
            // The kernel ends every process of the box's pid namespace
            // before it says the first is gone.
            let _gone = readable_within(pidfd.as_fd(), DROP_GRACE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This process is in no pid namespace below its own, so it is neither
    /// the first process of one nor another process in one: whichever is
    /// asked, the answer is no. A pid that names nothing is no answer
    /// either.
    #[test]
    fn a_process_of_this_namespace_is_in_none_below_it() {
        let ours = libc::pid_t::try_from(std::process::id()).unwrap();
        // SAFETY: getppid has no preconditions and cannot fail.
        let parent = unsafe { libc::getppid() };
        for first in [true, false] {
            assert!(!is_the_supervisors(ours, parent, first));
            assert!(!is_the_supervisors(libc::pid_t::MAX, parent, first));
        }
    }

    /// The first process of another box, which a pid given away may name,
    /// has another parent.
    #[test]
    fn only_a_child_of_the_supervisor_is_its_boxs_process() {
        let status = |parent: &str, ids: &str| {
            format!("Name:\tsh\nPid:\t41\nPPid:\t{parent}\nNSpid:\t{ids}\n")
        };
        assert!(says_the_supervisors(&status("40", "41\t1"), 40, true));
        assert!(!says_the_supervisors(&status("39", "41\t1"), 40, true));
        assert!(!says_the_supervisors(&status("1", "41\t1"), 40, true));
        assert!(!says_the_supervisors(&status("40", "41\t1"), 40, false));
        assert!(says_the_supervisors(&status("40", "41\t7"), 40, false));
        assert!(!says_the_supervisors(&status("39", "41\t7"), 40, false));
        assert!(!says_the_supervisors(&status("40", "41"), 40, true));
        assert!(!says_the_supervisors("NSpid:\t41\t1\n", 40, true));
    }

    /// A `stat` line gives the group and the session whatever the program
    /// is called: the name can hold a parenthesis, spaces and numbers that
    /// look like the fields after it.
    #[test]
    fn a_stat_line_reads_its_group_and_session_whatever_the_name() {
        let plain = Standing::of_stat("41 (sleep) S 7 40 39 34816 40 4194304").unwrap();
        assert_eq!(
            plain,
            Standing {
                ended: false,
                group: 40,
                session: 39
            }
        );
        let odd = Standing::of_stat("41 (a) R 1 2 3 (b) Z 7 40 39 0 -1").unwrap();
        assert_eq!(
            odd,
            Standing {
                ended: true,
                group: 40,
                session: 39
            }
        );
        assert_eq!(Standing::of_stat("41 (sleep"), None);
        assert_eq!(Standing::of_stat("41 (sleep) S 7"), None);
        assert_eq!(Standing::of_stat("41 (sleep) S 7 x 39"), None);
    }

    /// This process is unreaped, and so is every member of its own group
    /// that a scan lists; a process that has been reaped is not, and a scan
    /// for it lists nothing, whatever now bears its number.
    #[test]
    fn nothing_is_listed_for_a_leader_that_was_reaped() {
        let ours = libc::pid_t::try_from(std::process::id()).unwrap();
        let own = pidfd_open(ours).unwrap();
        assert!(is_unreaped(own.as_fd()));
        // SAFETY: getpgid of this process has no preconditions.
        let group = unsafe { libc::getpgid(0) };
        // A test runner makes each test lead a group; a plain run may be in
        // the group of a shell that is gone.
        if let Ok(leader) = pidfd_open(group) {
            let listed = members_of(group, leader.as_fd(), false).unwrap();
            assert!(!listed.is_empty());
            assert!(
                listed.iter().all(|(_, standing)| standing.group == group),
                "{listed:?}"
            );
        }

        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        let gone = pidfd_open(pid).unwrap();
        child.wait().unwrap();
        assert!(!is_unreaped(gone.as_fd()));
        // Its group is this process's, which has members: none is listed.
        assert!(members_of(group, gone.as_fd(), true).unwrap().is_empty());
    }
}
