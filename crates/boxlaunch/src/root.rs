//! The box's root filesystem: a fresh tmpfs that the launch builds from the
//! kernel's mount plan ([`boxplan::mounts`]) and then pivots into.
//!
//! The daemon's half, [`BoxRoot`], runs before the clone and may allocate:
//! it plans the mounts and writes down, for each step, everything the launch
//! will need as plain bytes. The launch's half runs between the clone and
//! the exec and is async-signal-safe: raw system calls on that data, no
//! allocation.
//!
//! **How a bind reaches the box.** The daemon opens each source once, under
//! whatever policy it has. A process can clone a mount only if the mount
//! belongs to its own mount namespace, so the launch cannot clone from the
//! daemon's descriptor (the kernel refuses: `EINVAL`). Instead the daemon
//! passes the descriptor's canonical path with the device and inode of what
//! it opened; the launch opens that path again inside its own namespace,
//! refusing every symbolic link, and goes on only if it holds the same
//! device and inode. A path that was swapped in between stops the launch; it
//! never redirects a mount.
//!
//! A box with a range of ids of its own is launched by a process that has
//! not the daemon's authority over the host's files, so its path cannot be
//! opened again there. For such a box the daemon clones each source itself
//! and sends the clone ([`crate::binds`]); the launch attaches what it is
//! sent, and goes on only if that is the device and inode planned for the
//! target ([`BoxRoot::with_sent_binds`]).
//!
//! **How a target is reached.** One component at a time, each a plain name
//! (the kernel's `BoxPath` admits no other), opened relative to the
//! descriptor of the one before, never following a link. No path of more
//! than one component is resolved inside the new root, so nothing a bind
//! brings in can lead a later mount elsewhere.
//!
//! **What the launch creates.** A missing component is made only in a
//! filesystem the launch made itself: the root, a tmpfs, the device
//! directory. Inside a bind nothing is ever created. A bind shows a
//! directory of the host's, and a mount point made there would be a
//! directory or a file added to the host. So a target that lies inside a
//! bind must already be there, and a launch whose target is missing fails at
//! its mounts.
//!
//! **The root is read-only once it is built.** After the last mount and the
//! last link the root filesystem itself is made read-only, for the launch
//! and for everything in the box after it. What a box may write is a mount
//! that says so: a writable bind, a tmpfs. The mounts in the root keep
//! their own settings.
//!
//! **Order.** The kernel's plan puts a mount before every mount below it.
//! The root is attached to a directory of the daemon's first, because older
//! kernels refuse to attach a mount inside a tree that is attached nowhere;
//! that mount exists only in the launch's own mount namespace.
//!
//! **The console.** A box given a terminal the daemon made
//! ([`crate::Streams::given_terminal`]) holds a terminal of the daemon's
//! terminal filesystem, which the box's own at `/dev/pts` does not show:
//! without more it has no name in the box. Where the kernel places it (M7),
//! in the device directory at `/dev`, the launch binds that terminal at
//! `console`, the same way as the directory's other files: by its path,
//! checked against the device and inode of the daemon's descriptor.
//!
//! **Links.** A root may have links in it, as `/bin` to `/usr/bin`
//! ([`BoxRoot::with_links`]). The kernel admits a link only as a name
//! directly in the root with no mount at it or below it, and the launch
//! makes the links after the last mount is attached. So no target is ever
//! reached through one, and what a link points to is read by nobody but the
//! box's own programs, inside the box.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::Arc;

use boxplan::mounts::{
    DEVICE_CONSOLE, DEVICE_LINKS, DEVICE_NODES, DEVICE_PTS_OPTIONS, LinkRequest, MountKind,
    MountPlan, MountRequest, components_that_must_exist, plan_console, plan_links, plan_mounts,
};
use boxplan::status::Stage;

use crate::binds::Source;
use crate::child::{ChildPlan, close, errno};

/// `OPEN_TREE_CLONE`: make a detached copy of the mount.
pub(crate) const OPEN_TREE_CLONE: libc::c_ulong = 1;
/// `OPEN_TREE_CLOEXEC`, which is `O_CLOEXEC`.
pub(crate) const OPEN_TREE_CLOEXEC: libc::c_ulong = 0o2_000_000;
/// `AT_EMPTY_PATH`: the descriptor itself, not a path below it.
pub(crate) const AT_EMPTY_PATH: libc::c_ulong = 0x1000;
/// `AT_RECURSIVE`: the mount and every mount below it.
pub(crate) const AT_RECURSIVE: libc::c_ulong = 0x8000;
/// `MOVE_MOUNT_F_EMPTY_PATH`: the source is the descriptor itself.
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_ulong = 0x4;
/// `MOVE_MOUNT_T_EMPTY_PATH`: the target is the descriptor itself.
const MOVE_MOUNT_T_EMPTY_PATH: libc::c_ulong = 0x40;
/// `FSOPEN_CLOEXEC`.
const FSOPEN_CLOEXEC: libc::c_ulong = 1;
/// `FSMOUNT_CLOEXEC`.
const FSMOUNT_CLOEXEC: libc::c_ulong = 1;
/// `FSCONFIG_SET_STRING`: set one option of a filesystem being made.
const FSCONFIG_SET_STRING: libc::c_ulong = 1;
/// `FSCONFIG_CMD_CREATE`: make the filesystem.
const FSCONFIG_CMD_CREATE: libc::c_ulong = 6;
/// `MOUNT_ATTR_RDONLY`.
pub(crate) const MOUNT_ATTR_RDONLY: u64 = 0x1;
/// `MOUNT_ATTR_NOSUID`.
pub(crate) const MOUNT_ATTR_NOSUID: u64 = 0x2;
/// `MOUNT_ATTR_NODEV`.
pub(crate) const MOUNT_ATTR_NODEV: u64 = 0x4;
/// `MOUNT_ATTR_NOEXEC`.
const MOUNT_ATTR_NOEXEC: u64 = 0x8;
/// The size of the kernel's `struct mount_attr`, first version: four words.
pub(crate) const MOUNT_ATTR_SIZE: libc::c_ulong = 32;
/// The size of the kernel's `struct open_how`, first version: three words.
const OPEN_HOW_SIZE: libc::c_ulong = 24;
/// No argument, for the calls that take fewer than their full list.
const UNUSED: libc::c_ulong = 0;

/// What goes at one target, with everything the launch needs to put it
/// there.
#[derive(Debug, Clone)]
enum Kind {
    /// A bind of what the daemon opened.
    Bind {
        /// The canonical path of the daemon's descriptor.
        path: CString,
        /// The device of what it opened.
        device: u64,
        /// Its inode.
        inode: u64,
        /// Whether it is a directory; else the target is made as a file.
        directory: bool,
        /// Whether the box may write through it.
        read_only: bool,
    },
    /// A bind the daemon clones and sends: the launch attaches the clone.
    Sent {
        /// The device of what the daemon opened.
        device: u64,
        /// Its inode.
        inode: u64,
        /// Whether it is a directory; else the target is made as a file.
        directory: bool,
    },
    /// A fresh tmpfs, with its root directory's mode as octal text.
    Tmpfs { mode: CString },
    /// A fresh procfs for the box's pid namespace.
    Proc,
    /// The box's device directory.
    Devices(Devices),
    /// The box's own cgroup, read-only.
    Cgroup,
}

/// One device file of the device directory: the host's own, bound in.
#[derive(Debug, Clone)]
struct Node {
    /// Its name in the directory.
    name: CString,
    /// The host's path for it.
    path: CString,
    /// The device of what the daemon found there.
    device: u64,
    /// Its inode.
    inode: u64,
}

/// The device directory, with everything the launch needs to fill it: the
/// kernel's recipe ([`boxplan::mounts::DEVICE_NODES`] and its neighbours) as
/// plain bytes.
#[derive(Debug, Clone)]
pub(crate) struct Devices {
    /// The device files.
    nodes: Vec<Node>,
    /// The links: name, then target.
    links: Vec<(CString, CString)>,
    /// The options of the box's own terminal filesystem: option, then value.
    terminals: Vec<(CString, CString)>,
}

impl Devices {
    /// The kernel's recipe, with each device file looked up on this host.
    fn resolve() -> io::Result<Self> {
        let text = |text: &str| {
            CString::new(text).map_err(|nul| io::Error::new(io::ErrorKind::InvalidInput, nul))
        };
        let pair = |(first, second): &(&str, &str)| -> io::Result<(CString, CString)> {
            Ok((text(first)?, text(second)?))
        };
        let mut nodes = Vec::new();
        for name in DEVICE_NODES {
            let path = format!("/dev/{name}");
            // Looked at, never opened: opening a terminal device needs one.
            let found = look_at(&text(&path)?)?;
            let (device, inode, _) = identity(found.as_fd())?;
            nodes.push(Node {
                name: text(name)?,
                path: text(&path)?,
                device,
                inode,
            });
        }
        Ok(Self {
            nodes,
            links: DEVICE_LINKS.iter().map(pair).collect::<io::Result<_>>()?,
            terminals: DEVICE_PTS_OPTIONS
                .iter()
                .map(pair)
                .collect::<io::Result<_>>()?,
        })
    }
}

/// The room the root's own filesystem has for inodes beyond twice what its
/// plan puts there ([`BoxRoot::inode_room`]).
const ROOT_INODE_SLACK: u64 = 64;

/// One mount of the plan.
#[derive(Debug, Clone)]
struct Step {
    /// The target's components, outermost first.
    components: Vec<CString>,
    /// How many of the leading components must be there already and are
    /// never created: the path to the mount this target lies inside, and,
    /// when that mount is one the launch only attached, the rest of the
    /// target too. A component after these lies in a filesystem the launch
    /// made, and is created when missing.
    present: usize,
    /// What goes there.
    kind: Kind,
}

/// A box's root filesystem, planned: the kernel's mount plan with every
/// source resolved, ready for a launch to build.
#[derive(Debug, Clone)]
pub struct BoxRoot {
    /// The staging directory, open: the launch reaches it by this
    /// descriptor and by no path.
    staging: Arc<OwnedFd>,
    /// The kernel's plan of the mounts, which the links are checked against.
    mounts: MountPlan,
    steps: Vec<Step>,
    /// The links of the root: name, then what it points to.
    links: Vec<(CString, CString)>,
    /// The sources of the binds the daemon clones and sends, in the order
    /// of the plan; `None` for a root whose launch clones its binds itself.
    sent: Option<Arc<[Source]>>,
}

impl BoxRoot {
    /// Plans a root that holds `requests`, built on `staging`, for a box
    /// mapped onto the daemon's own ids: its launch has the daemon's
    /// authority over the host's files and clones each bind itself.
    ///
    /// `staging` is an existing, empty directory of the daemon's. The launch
    /// mounts the new root over it in its own mount namespace only: nothing
    /// appears there for anyone else, and the daemon removes it when the box
    /// is gone. It is opened here, once, and reached by that descriptor: no
    /// process of the box walks its path, so it may lie where only the
    /// daemon can go, and what is at the path later does not matter.
    /// `sources` are the descriptors the binds name by index
    /// ([`boxplan::mounts::SourceId`]), each opened by the daemon under its
    /// own policy.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the kernel refuses the requests (a duplicate
    /// target, the root as a target, too many, or an idmapped bind, which
    /// only a daemon that sends its binds makes), when a bind names a
    /// source that is not in `sources`, or when a path holds a NUL byte;
    /// otherwise the error of looking at a source or at a device file.
    pub fn new(
        staging: &Path,
        requests: Vec<MountRequest>,
        sources: &[BorrowedFd<'_>],
    ) -> io::Result<Self> {
        Self::plan(staging, requests, sources, false)
    }

    /// Plans a root that holds `requests`, built on `staging`, for a box
    /// with a range of ids of its own ([`crate::LaunchSpec::with_id_range`]).
    /// The daemon clones each bind itself, when the launch waits for it, and
    /// sends the clone; a bind may be idmapped, and then shows the daemon's
    /// own files as the box user's. Each source is kept open, as a copy of
    /// the descriptor given, for as long as this value lives.
    ///
    /// Cloning a mount takes `CAP_SYS_ADMIN` in the user namespace of the
    /// daemon's mount namespace. A daemon without it is refused when it
    /// comes to send (`EPERM`), and the launch then fails.
    ///
    /// # Errors
    ///
    /// As [`BoxRoot::new`], but an idmapped bind is planned; and the error
    /// of copying a source's descriptor.
    pub fn with_sent_binds(
        staging: &Path,
        requests: Vec<MountRequest>,
        sources: &[BorrowedFd<'_>],
    ) -> io::Result<Self> {
        Self::plan(staging, requests, sources, true)
    }

    /// The same root with `links` in it: each a name directly in the root
    /// and the bytes it points to, as `/lib64` to `/usr/lib`. They replace
    /// any links given before. The launch makes them once every mount is
    /// attached; what a link points to is not looked at here or there, and
    /// is followed only by the box's own programs.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the kernel refuses the links: one that is not a
    /// name directly in the root, one with a mount at it or below it, two at
    /// one name, one that points to nothing or to bytes that hold a NUL, or
    /// too many.
    pub fn with_links(mut self, links: Vec<LinkRequest>) -> io::Result<Self> {
        let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
        let plan = plan_links(links, &self.mounts)
            .map_err(|refused| invalid(format!("the links cannot be planned: {refused:?}")))?;
        self.links = plan
            .links()
            .iter()
            .map(|link| {
                let name = link
                    .place
                    .components()
                    .first()
                    .map_or(&[][..], Vec::as_slice);
                Ok((CString::new(name)?, CString::new(link.text.as_slice())?))
            })
            .collect::<Result<_, std::ffi::NulError>>()
            .map_err(|nul| invalid(format!("a link holds a NUL byte: {nul}")))?;
        Ok(self)
    }

    /// Whether this root shows the box its own cgroup
    /// ([`MountKind::Cgroup`]).
    pub(crate) fn shows_its_cgroup(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step.kind, Kind::Cgroup))
    }

    /// Whether the daemon clones this root's binds and sends them.
    pub(crate) fn sends_binds(&self) -> bool {
        self.sent.is_some()
    }

    /// The sources of the binds the daemon sends, in the order the launch
    /// attaches them.
    pub(crate) fn sent(&self) -> Option<Arc<[Source]>> {
        self.sent.clone()
    }

    /// Plans the root either way: `sent` says whether the daemon clones the
    /// binds and sends them, which is also what gives a box a mount id map.
    fn plan(
        staging: &Path,
        requests: Vec<MountRequest>,
        sources: &[BorrowedFd<'_>],
        sent: bool,
    ) -> io::Result<Self> {
        let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
        let plan = plan_mounts(requests, sent)
            .map_err(|refused| invalid(format!("the mounts cannot be planned: {refused:?}")))?;
        let mut steps = Vec::new();
        let mut kept = Vec::new();
        for (at, request) in plan.steps().iter().enumerate() {
            let components = request
                .target
                .components()
                .iter()
                .map(|component| CString::new(component.as_slice()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|nul| invalid(format!("a target holds a NUL byte: {nul}")))?;
            let kind = match request.kind {
                MountKind::Bind {
                    source,
                    read_only,
                    idmapped,
                } => {
                    let fd = usize::try_from(source.0)
                        .ok()
                        .and_then(|index| sources.get(index))
                        .ok_or_else(|| invalid(format!("no source numbered {}", source.0)))?;
                    let (device, inode, directory) = identity(*fd)?;
                    if sent {
                        kept.push(Source {
                            fd: fd.try_clone_to_owned()?,
                            read_only,
                            idmapped,
                        });
                        Kind::Sent {
                            device,
                            inode,
                            directory,
                        }
                    } else {
                        let path = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
                        let path = CString::new(path.as_os_str().as_bytes()).map_err(|nul| {
                            invalid(format!("a source's path holds a NUL byte: {nul}"))
                        })?;
                        Kind::Bind {
                            path,
                            device,
                            inode,
                            directory,
                            read_only,
                        }
                    }
                }
                MountKind::Tmpfs { mode } => Kind::Tmpfs {
                    mode: CString::new(format!("{mode:o}"))
                        .map_err(|nul| invalid(format!("a mode holds a NUL byte: {nul}")))?,
                },
                MountKind::Proc => Kind::Proc,
                MountKind::Devices => Kind::Devices(Devices::resolve()?),
                MountKind::Cgroup => Kind::Cgroup,
            };
            // The kernel says how much of the target must be there (M8):
            // all of it when it lies in a mount the launch did not make.
            let present = components_that_must_exist(&plan, at)
                .ok_or_else(|| invalid(format!("the plan has no step numbered {at}")))?;
            steps.push(Step {
                components,
                present,
                kind,
            });
        }
        let staging = CString::new(staging.as_os_str().as_bytes())
            .map_err(|nul| invalid(format!("the staging path holds a NUL byte: {nul}")))?;
        // SAFETY: open with a NUL-terminated path that outlives the call.
        let staging = unsafe {
            libc::open(
                staging.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if staging == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: open succeeded, so `staging` is an open descriptor nothing
        // else owns.
        let staging = Arc::new(unsafe { OwnedFd::from_raw_fd(staging) });
        Ok(Self {
            staging,
            mounts: plan,
            steps,
            links: Vec::new(),
            sent: sent.then(|| kept.into()),
        })
    }

    /// The root as the launch reads it: plain pointers into this value, which
    /// must outlive their use. `arrays` receives the null-terminated pointer
    /// array of each step's components and must outlive the result too.
    pub(crate) fn raw(&self, arrays: &mut Vec<Vec<*const libc::c_char>>) -> Vec<RawStep> {
        *arrays = self
            .steps
            .iter()
            .map(|step| {
                step.components
                    .iter()
                    .map(|component| component.as_ptr())
                    .chain(std::iter::once(std::ptr::null()))
                    .collect()
            })
            .collect();
        self.steps
            .iter()
            .zip(arrays.iter())
            .map(|(step, array)| RawStep {
                components: array.as_ptr(),
                present: step.present,
                kind: match &step.kind {
                    Kind::Bind {
                        path,
                        device,
                        inode,
                        directory,
                        read_only,
                    } => RawKind::Bind {
                        path: path.as_ptr(),
                        device: *device,
                        inode: *inode,
                        directory: *directory,
                        read_only: *read_only,
                    },
                    Kind::Sent {
                        device,
                        inode,
                        directory,
                    } => RawKind::Sent {
                        device: *device,
                        inode: *inode,
                        directory: *directory,
                    },
                    Kind::Tmpfs { mode } => RawKind::Tmpfs {
                        mode: mode.as_ptr(),
                    },
                    Kind::Proc => RawKind::Proc,
                    Kind::Devices(devices) => RawKind::Devices {
                        devices: std::ptr::from_ref(devices),
                    },
                    Kind::Cgroup => RawKind::Cgroup,
                },
            })
            .collect()
    }

    /// How many inodes the root's own filesystem is made with room for:
    /// twice what the launch can put in it, and [`ROOT_INODE_SLACK`] more.
    /// What it can put there is the root directory, one directory or file
    /// for each name it may make on the way to a mount, and the links. The
    /// room is doubled because a kernel that labels files charges each
    /// label against the same room.
    ///
    /// The kernel gives a tmpfs room for half the machine's memory in
    /// inodes unless told otherwise, and those are kernel memory no limit
    /// of the box accounts for. With this bound a launch that went wrong
    /// while building the root fails at its mounts with `ENOSPC`.
    #[must_use]
    pub fn inode_room(&self) -> u64 {
        let made: usize = self
            .steps
            .iter()
            .map(|step| step.components.len().saturating_sub(step.present))
            .sum();
        let planned = made.saturating_add(self.links.len()).saturating_add(1);
        u64::try_from(planned)
            .unwrap_or(u64::MAX)
            .saturating_mul(2)
            .saturating_add(ROOT_INODE_SLACK)
    }

    /// [`Self::inode_room`] as the option's text, for the launch.
    pub(crate) fn raw_inode_room(&self) -> CString {
        CString::new(self.inode_room().to_string()).unwrap_or_default()
    }

    /// The root's links as the launch reads them: plain pointers into this
    /// value, which must outlive their use.
    pub(crate) fn raw_links(&self) -> Vec<RawLink> {
        self.links
            .iter()
            .map(|(name, text)| RawLink {
                name: name.as_ptr(),
                text: text.as_ptr(),
            })
            .collect()
    }

    /// The staging directory's descriptor, by its number in the daemon.
    pub(crate) fn staging(&self) -> libc::c_int {
        self.staging.as_raw_fd()
    }

    /// The console of a box built on this root whose streams are the
    /// terminal `end` the daemon made for it ([`crate::Streams::given_terminal`]),
    /// where the kernel places it ([`plan_console`], theorem M7): the
    /// terminal itself, bound at `console` in the device directory at
    /// `/dev`.
    ///
    /// The bind's source is `end`. A launch cannot clone a bind from a
    /// descriptor of the daemon's mount namespace (axiom A24), so, as for
    /// the device directory's other files, the launch opens the terminal's
    /// path again in its own namespace, following no link, looks at what it
    /// opened, and binds it, from that descriptor and not from the path
    /// again, only if it is the device, inode and device number of `end`.
    /// What is at the path is never trusted: a path that names anything else
    /// stops the launch (`ESTALE`).
    ///
    /// The identity cannot be taken by another terminal in between. A
    /// terminal's number stays allocated while any descriptor for either of
    /// its sides is open, and the daemon holds the master for the life of
    /// the box, while the launch holds the box's end as its streams from
    /// before the clone until its exec. So no other terminal can be made
    /// under that name and inode while the launch builds the root.
    ///
    /// `named_by` is the descriptor whose path is opened again: `end`
    /// itself, except in the crate's tests, which name another terminal on
    /// purpose to see the launch refuse it.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the kernel refuses: the root has no device
    /// directory at `/dev`, or a mount at `/dev/console` or below it; or
    /// when `end` is not a character device; otherwise the error of
    /// looking at `end` or reading its path.
    pub(crate) fn console_for(
        &self,
        end: BorrowedFd<'_>,
        named_by: BorrowedFd<'_>,
    ) -> io::Result<Console> {
        let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
        let step = plan_console(&self.mounts, true)
            .map_err(|refused| {
                invalid(format!("the box's console cannot be planned: {refused:?}"))
            })?
            .ok_or_else(|| {
                invalid("the kernel placed no console for a given terminal".to_owned())
            })?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat writes one `stat` through the pointer, which is to
        // memory of that size owned by this frame.
        if unsafe { libc::fstat(end.as_raw_fd(), stat.as_mut_ptr()) } == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstat succeeded, so it filled the structure.
        let stat = unsafe { stat.assume_init() };
        if stat.st_mode & libc::S_IFMT != libc::S_IFCHR {
            return Err(invalid(
                "a box's console is a terminal: a character device".to_owned(),
            ));
        }
        let path = std::fs::read_link(format!("/proc/self/fd/{}", named_by.as_raw_fd()))?;
        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|nul| invalid(format!("the terminal's path holds a NUL byte: {nul}")))?;
        let name = CString::new(DEVICE_CONSOLE)
            .map_err(|nul| invalid(format!("the console's name holds a NUL byte: {nul}")))?;
        Ok(Console {
            step,
            name,
            path,
            device: stat.st_dev,
            inode: stat.st_ino,
            number: stat.st_rdev,
        })
    }
}

/// A box's console, planned: the terminal the daemon gave the box, to be
/// bound in the device directory made by the root's step `step`.
#[derive(Debug)]
pub(crate) struct Console {
    /// The step of the root's plan that makes the device directory.
    step: usize,
    /// The console's name there.
    name: CString,
    /// The canonical path of the daemon's descriptor for the terminal.
    path: CString,
    /// Its device.
    device: u64,
    /// Its inode.
    inode: u64,
    /// Its device number: which terminal it is.
    number: u64,
}

impl Console {
    /// The console as the launch reads it: plain pointers into this value,
    /// which must outlive their use.
    pub(crate) fn raw(&self) -> RawConsole {
        RawConsole {
            step: self.step,
            name: self.name.as_ptr(),
            path: self.path.as_ptr(),
            device: self.device,
            inode: self.inode,
            number: self.number,
        }
    }
}

/// A box's console, as the launch reads it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawConsole {
    /// The step of the root's plan that makes the device directory.
    step: usize,
    /// The console's name in the device directory.
    name: *const libc::c_char,
    /// The terminal's path, to open again.
    path: *const libc::c_char,
    /// The device of what the daemon was given.
    device: u64,
    /// Its inode.
    inode: u64,
    /// Its device number.
    number: u64,
}

/// A descriptor that names what is at `path` without opening it, following
/// no symbolic link at its end (`O_PATH | O_NOFOLLOW`).
///
/// The C library is called directly. The standard library's
/// `OpenOptions::custom_flags` clears the access-mode bits of what it is
/// given, and on a musl target those include `O_PATH` (musl counts its
/// `O_SEARCH`, the same bit, as an access mode). There the flag is dropped
/// without a word and the object is opened for reading: a terminal device
/// then fails with `ENXIO` in a daemon that has no terminal, and any other
/// device is opened for real.
fn look_at(path: &std::ffi::CStr) -> io::Result<OwnedFd> {
    // SAFETY: open with a NUL-terminated path that outlives the call.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: open succeeded, so `fd` is an open descriptor nothing else
    // owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The device and inode of what `fd` names, and whether it is a directory.
fn identity(fd: BorrowedFd<'_>) -> io::Result<(u64, u64, bool)> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes one `stat` through the pointer, which is to
    // memory of that size owned by this frame.
    if unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded, so it filled the structure.
    let stat = unsafe { stat.assume_init() };
    Ok((
        stat.st_dev,
        stat.st_ino,
        stat.st_mode & libc::S_IFMT == libc::S_IFDIR,
    ))
}

/// What goes at one target, as the launch reads it.
#[derive(Clone, Copy)]
pub(crate) enum RawKind {
    /// A bind: the path to open again, and what must be found there.
    Bind {
        path: *const libc::c_char,
        device: u64,
        inode: u64,
        directory: bool,
        read_only: bool,
    },
    /// A bind the daemon sends: what the clone received must be.
    Sent {
        device: u64,
        inode: u64,
        directory: bool,
    },
    /// A fresh tmpfs with this mode.
    Tmpfs { mode: *const libc::c_char },
    /// A fresh procfs.
    Proc,
    /// The device directory, filled as `devices` says.
    Devices { devices: *const Devices },
    /// The box's own cgroup, read-only.
    Cgroup,
}

/// One mount of the plan, as the launch reads it.
#[derive(Clone, Copy)]
pub(crate) struct RawStep {
    /// The target's components: a null-terminated array of names.
    components: *const *const libc::c_char,
    /// How many of the leading components must be there already.
    present: usize,
    /// What goes there.
    kind: RawKind,
}

/// One link of the root, as the launch reads it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawLink {
    /// Its name, directly in the root.
    name: *const libc::c_char,
    /// What it points to.
    text: *const libc::c_char,
}

impl ChildPlan {
    /// Builds the box's root on the staging directory, one mount of the
    /// kernel's plan at a time, then its links, and returns a descriptor
    /// for it. A failure is reported under the mount stage.
    ///
    /// Calls: `fsopen`, `fsconfig`, `fsmount`, `move_mount`, `open`,
    /// `mkdirat`, `openat`, `openat2`, `fstat`, `open_tree`,
    /// `mount_setattr`, `symlinkat`, `close`.
    pub(crate) fn build_root(&self) -> libc::c_int {
        let root = self.root_filesystem();
        // SAFETY: `root_steps` points at `root_steps_len` steps built before
        // the clone, and this process holds a copy of that memory.
        let steps = unsafe { std::slice::from_raw_parts(self.root_steps, self.root_steps_len) };
        for (index, step) in steps.iter().enumerate() {
            let file = matches!(
                step.kind,
                RawKind::Bind {
                    directory: false,
                    ..
                } | RawKind::Sent {
                    directory: false,
                    ..
                }
            );
            let target = self.reach(root, step.components, step.present, file);
            let mount = match step.kind {
                RawKind::Bind {
                    path,
                    device,
                    inode,
                    read_only,
                    ..
                } => self.clone_of(path, device, inode, None, read_only, false),
                // The daemon sends the clones in the plan's order, which is
                // this loop's.
                RawKind::Sent { device, inode, .. } => self.receive_bind(device, inode),
                RawKind::Tmpfs { mode } => self.new_filesystem(
                    c"tmpfs",
                    mode,
                    std::ptr::null(),
                    MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
                ),
                RawKind::Proc => self.new_filesystem(
                    c"proc",
                    std::ptr::null(),
                    std::ptr::null(),
                    MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
                ),
                // The one mount of a box that device files work through.
                RawKind::Devices { .. } => self.new_filesystem(
                    c"tmpfs",
                    c"755".as_ptr(),
                    std::ptr::null(),
                    MOUNT_ATTR_NOSUID,
                ),
                // The cgroup filesystem as this process's cgroup namespace
                // shows it: its root is the cgroup the box was born in,
                // which is the namespace's root, and nothing above or beside
                // that cgroup has a path here.
                RawKind::Cgroup => self.new_filesystem(
                    c"cgroup2",
                    std::ptr::null(),
                    std::ptr::null(),
                    MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
                ),
            };
            self.attach(mount, target);
            if let RawKind::Devices { devices } = step.kind {
                // SAFETY: `devices` points into the root the daemon planned
                // before the clone, and this process holds a copy of it.
                self.fill_devices(unsafe { &*devices }, mount);
            }
            // The kernel placed the console in this step's device directory
            // (M7): no mount of the plan is at it, below it or above it but
            // this one, so nothing made later hides it.
            if let Some(console) = self.root_console.filter(|console| console.step == index) {
                self.bind_console(console, mount);
            }
            close(mount);
            close(target);
        }
        // The links come last: every mount is attached, so none was reached
        // through one. Each is a plain name directly in the root (M6), made
        // relative to the root's descriptor.
        // SAFETY: `root_links` points at `root_links_len` links built before
        // the clone, and this process holds a copy of that memory.
        let links = unsafe { std::slice::from_raw_parts(self.root_links, self.root_links_len) };
        for link in links {
            // SAFETY: symlinkat with two NUL-terminated strings built before
            // the clone and a descriptor this process owns.
            if unsafe { libc::symlinkat(link.text, root, link.name) } == -1 {
                self.fail(Stage::Mounted, errno());
            }
        }
        // Nothing more is made in the root: it is read-only from here on.
        // The setting is the root mount's own and not recursive, so every
        // mount attached in it keeps what its plan gave it.
        // A `mount_attr`: the attributes to set, those to clear, the
        // propagation, and the descriptor of a user namespace.
        let read_only: [u64; 4] = [MOUNT_ATTR_RDONLY, 0, 0, 0];
        // SAFETY: mount_setattr on a descriptor this process owns, with an
        // empty path, and four words on this stack that outlive the call,
        // with their size.
        let sealed = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                root,
                c"".as_ptr(),
                AT_EMPTY_PATH,
                read_only.as_ptr(),
                MOUNT_ATTR_SIZE,
            )
        };
        if sealed == -1 {
            self.fail(Stage::Mounted, errno());
        }
        root
    }

    /// Attaches the detached mount `mount` at the directory or file `target`,
    /// both by descriptor.
    fn attach(&self, mount: libc::c_int, target: libc::c_int) {
        // SAFETY: move_mount between two descriptors this process owns, with
        // empty paths: static NUL-terminated strings.
        let moved = unsafe {
            libc::syscall(
                libc::SYS_move_mount,
                mount,
                c"".as_ptr(),
                target,
                c"".as_ptr(),
                MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
            )
        };
        if moved == -1 {
            self.fail(Stage::Mounted, errno());
        }
    }

    /// Fills the device directory, already attached, through the descriptor
    /// `directory` for its root: the host's device files bound in one by
    /// one, the links, the box's own terminal filesystem at `pts`, and an
    /// empty `shm`. It is filled after it is attached because older kernels
    /// refuse to attach a mount inside a tree that is attached nowhere.
    ///
    /// Calls: `openat`, `openat2`, `fstat`, `open_tree`, `mount_setattr`,
    /// `move_mount`, `symlinkat`, `mkdirat`, `fsopen`, `fsconfig`, `fsmount`,
    /// `close`.
    fn fill_devices(&self, devices: &Devices, directory: libc::c_int) {
        for node in &devices.nodes {
            let target = self.file_at(directory, node.name.as_ptr(), true);
            let copy = self.clone_of(
                node.path.as_ptr(),
                node.device,
                node.inode,
                None,
                false,
                true,
            );
            self.attach(copy, target);
            close(copy);
            close(target);
        }
        for (name, target) in &devices.links {
            // SAFETY: symlinkat with two NUL-terminated strings built before
            // the clone and a descriptor this process owns.
            if unsafe { libc::symlinkat(target.as_ptr(), directory, name.as_ptr()) } == -1 {
                self.fail(Stage::Mounted, errno());
            }
        }
        let terminals = self.filesystem_context(c"devpts");
        for (option, value) in &devices.terminals {
            self.filesystem_option(terminals, option.as_ptr(), value.as_ptr());
        }
        let terminals = self.filesystem_mount(terminals, MOUNT_ATTR_NOSUID | MOUNT_ATTR_NOEXEC);
        let target = self.directory_at(directory, c"pts".as_ptr(), true);
        self.attach(terminals, target);
        close(terminals);
        close(target);
        close(self.directory_at(directory, c"shm".as_ptr(), true));
    }

    /// Binds the box's console into the device directory, already attached
    /// and filled, through the descriptor `directory` for its root: a file
    /// made for it, and on that file the terminal the daemon gave the box,
    /// opened again by its path and refused unless it is the device and
    /// inode the daemon was given (A24, A37). It is writable and opens as a
    /// device, as the directory's other files do.
    ///
    /// Calls: `openat`, `openat2`, `fstat`, `open_tree`, `mount_setattr`,
    /// `move_mount`, `close`.
    fn bind_console(&self, console: RawConsole, directory: libc::c_int) {
        let target = self.file_at(directory, console.name, true);
        let copy = self.clone_of(
            console.path,
            console.device,
            console.inode,
            Some(console.number),
            false,
            true,
        );
        self.attach(copy, target);
        close(copy);
        close(target);
    }

    /// Makes the box's root the root of this process: `pivot_root` onto
    /// itself, which stacks the old root on top; then the old root is made a
    /// slave, so that nothing done to it travels back, and detached. A
    /// failure is reported under the pivot stage.
    ///
    /// Calls: `open`, `fchdir`, `pivot_root`, `mount`, `umount2`, `chdir`,
    /// `close`.
    pub(crate) fn pivot(&self, root: libc::c_int) {
        // SAFETY: open with a static NUL-terminated path.
        let old = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if old == -1 {
            self.fail(Stage::Pivoted, errno());
        }
        // SAFETY: fchdir on a descriptor this process owns.
        if unsafe { libc::fchdir(root) } == -1 {
            self.fail(Stage::Pivoted, errno());
        }
        // SAFETY: pivot_root with two static NUL-terminated paths.
        if unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) } == -1 {
            self.fail(Stage::Pivoted, errno());
        }
        // The kernel does not say where the working directory is after a
        // pivot onto itself, so go to the old root by its descriptor.
        // SAFETY: fchdir on a descriptor this process owns.
        if unsafe { libc::fchdir(old) } == -1 {
            self.fail(Stage::Pivoted, errno());
        }
        // SAFETY: mount with static NUL-terminated strings and null fstype
        // and data, which a propagation change ignores.
        let slaved = unsafe {
            libc::mount(
                c"none".as_ptr(),
                c".".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_SLAVE,
                std::ptr::null(),
            )
        };
        if slaved == -1 {
            self.fail(Stage::Pivoted, errno());
        }
        // SAFETY: umount2 with a static NUL-terminated path.
        if unsafe { libc::umount2(c".".as_ptr(), libc::MNT_DETACH) } == -1 {
            self.fail(Stage::Pivoted, errno());
        }
        // SAFETY: chdir with a static NUL-terminated path.
        if unsafe { libc::chdir(c"/".as_ptr()) } == -1 {
            self.fail(Stage::Pivoted, errno());
        }
        close(old);
        close(root);
    }

    /// A descriptor for the target of a mount: the directory, or the file
    /// when `file`, that `components` name below `root`. Each component is a
    /// plain name, opened relative to the descriptor of the one before,
    /// without following a link. The first `present` of them must be there;
    /// one after those is made if it is missing.
    fn reach(
        &self,
        root: libc::c_int,
        components: *const *const libc::c_char,
        present: usize,
        file: bool,
    ) -> libc::c_int {
        let mut at = root;
        let mut index = 0;
        loop {
            // SAFETY: `components` is a null-terminated array built before
            // the clone, and `index` has not passed its null.
            let name = unsafe { *components.add(index) };
            if name.is_null() {
                break;
            }
            // SAFETY: as above; the entry after a non-null one exists.
            let last = unsafe { *components.add(index + 1) }.is_null();
            let create = index >= present;
            let next = if file && last {
                self.file_at(at, name, create)
            } else {
                self.directory_at(at, name, create)
            };
            if at != root {
                close(at);
            }
            at = next;
            index += 1;
        }
        if at == root {
            // A plan never targets the root itself.
            self.fail(Stage::Mounted, libc::EINVAL);
        }
        at
    }

    /// The directory `name` in the directory `at`, made if missing when
    /// `create`: only in a filesystem the launch made.
    fn directory_at(
        &self,
        at: libc::c_int,
        name: *const libc::c_char,
        create: bool,
    ) -> libc::c_int {
        if create {
            // SAFETY: mkdirat with a descriptor this process owns and a
            // NUL-terminated name built before the clone.
            if unsafe { libc::mkdirat(at, name, 0o755) } == -1 && errno() != libc::EEXIST {
                self.fail(Stage::Mounted, errno());
            }
        }
        // SAFETY: openat with the same descriptor and name.
        let fd = unsafe {
            libc::openat(
                at,
                name,
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd == -1 {
            self.fail(Stage::Mounted, errno());
        }
        fd
    }

    /// The file `name` in the directory `at`, made empty if missing when
    /// `create`: only in a filesystem the launch made.
    fn file_at(&self, at: libc::c_int, name: *const libc::c_char, create: bool) -> libc::c_int {
        if create {
            let mode: libc::c_uint = 0o644;
            // SAFETY: openat with a descriptor this process owns and a
            // NUL-terminated name built before the clone.
            let created = unsafe {
                libc::openat(
                    at,
                    name,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    mode,
                )
            };
            if created == -1 {
                self.fail(Stage::Mounted, errno());
            }
            close(created);
        }
        // SAFETY: openat with the same descriptor and name.
        let fd =
            unsafe { libc::openat(at, name, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd == -1 {
            self.fail(Stage::Mounted, errno());
        }
        // A file is mounted on a regular file and on nothing else: with
        // `O_PATH | O_NOFOLLOW` a link at the name is opened as the link.
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat writes one `stat` through the pointer, which is to
        // memory of that size on this stack.
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == -1 {
            self.fail(Stage::Mounted, errno());
        }
        // SAFETY: fstat succeeded, so it filled the structure.
        match unsafe { stat.assume_init() }.st_mode & libc::S_IFMT {
            libc::S_IFREG => {}
            libc::S_IFLNK => self.fail(Stage::Mounted, libc::ELOOP),
            libc::S_IFDIR => self.fail(Stage::Mounted, libc::EISDIR),
            _ => self.fail(Stage::Mounted, libc::EINVAL),
        }
        fd
    }

    /// A detached copy of the mount at `path`, which must be the object the
    /// daemon opened: the same device and inode, and the same device number
    /// when one is given. The copy is made from the descriptor that was
    /// looked at, never from the path again. No symbolic link is followed on
    /// the way. The copy takes what is mounted below it, cannot
    /// run set-id programs, opens devices only when it is one of the device
    /// directory's own (`opens_devices`), and is read-only when asked.
    fn clone_of(
        &self,
        path: *const libc::c_char,
        device: u64,
        inode: u64,
        number: Option<u64>,
        read_only: bool,
        opens_devices: bool,
    ) -> libc::c_int {
        // The kernel's `struct open_how`: the open flags, the mode of a file
        // it would create, and how the path is to be resolved.
        let flags = u64::from((libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW).cast_unsigned());
        let how: [u64; 3] = [
            flags,
            0,
            libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
        ];
        // SAFETY: openat2 with a NUL-terminated path built before the clone
        // and three words on this stack that outlive the call, with their
        // size.
        let source = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                libc::AT_FDCWD,
                path,
                how.as_ptr(),
                OPEN_HOW_SIZE,
            )
        };
        let Ok(source) = libc::c_int::try_from(source) else {
            self.fail(Stage::Mounted, libc::EOVERFLOW);
        };
        if source == -1 {
            self.fail(Stage::Mounted, errno());
        }
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat writes one `stat` through the pointer, which is to
        // memory of that size on this stack.
        if unsafe { libc::fstat(source, stat.as_mut_ptr()) } == -1 {
            self.fail(Stage::Mounted, errno());
        }
        // SAFETY: fstat succeeded, so it filled the structure.
        let stat = unsafe { stat.assume_init() };
        if stat.st_dev != device
            || stat.st_ino != inode
            || number.is_some_and(|number| stat.st_rdev != number)
        {
            // Not what the daemon opened: the path was changed in between.
            self.fail(Stage::Mounted, libc::ESTALE);
        }
        // SAFETY: open_tree with a descriptor this process owns and an empty
        // path, a static NUL-terminated string.
        let copy = unsafe {
            libc::syscall(
                libc::SYS_open_tree,
                source,
                c"".as_ptr(),
                OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH | AT_RECURSIVE,
            )
        };
        let Ok(copy) = libc::c_int::try_from(copy) else {
            self.fail(Stage::Mounted, libc::EOVERFLOW);
        };
        if copy == -1 {
            self.fail(Stage::Mounted, errno());
        }
        close(source);
        let set = MOUNT_ATTR_NOSUID
            | if opens_devices { 0 } else { MOUNT_ATTR_NODEV }
            | if read_only { MOUNT_ATTR_RDONLY } else { 0 };
        // The kernel's `struct mount_attr`: what to set, what to clear, the
        // propagation, and a user namespace descriptor.
        let attributes: [u64; 4] = [set, 0, 0, 0];
        // SAFETY: mount_setattr with a descriptor this process owns, an empty
        // path, and four words on this stack that outlive the call, with
        // their size.
        let applied = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                copy,
                c"".as_ptr(),
                AT_EMPTY_PATH | AT_RECURSIVE,
                attributes.as_ptr(),
                MOUNT_ATTR_SIZE,
            )
        };
        if applied == -1 {
            self.fail(Stage::Mounted, errno());
        }
        copy
    }

    /// The root's own filesystem, attached to the staging directory: a
    /// tmpfs with room for what the plan puts there and little more
    /// ([`BoxRoot::inode_room`]). The descriptor names its root directory.
    fn root_filesystem(&self) -> libc::c_int {
        let detached = self.new_filesystem(
            c"tmpfs",
            c"755".as_ptr(),
            self.root_inodes,
            MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        );
        // The staging directory is this process's working directory: its
        // supervisor went there by descriptor, and this process was born
        // there. So the root is attached to it with no path at all.
        // SAFETY: move_mount with a descriptor this process owns as its
        // source and its working directory as its target, each by an empty
        // path; the strings are static.
        let attached = unsafe {
            libc::syscall(
                libc::SYS_move_mount,
                detached,
                c"".as_ptr(),
                libc::AT_FDCWD,
                c"".as_ptr(),
                MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
            )
        };
        if attached == -1 {
            self.fail(Stage::Mounted, errno());
        }
        // The descriptor of the new filesystem names its root, attached or
        // not.
        detached
    }

    /// A detached mount of a new filesystem of the type `kind`, with its
    /// root's `mode` when one is given, room for `inodes` inodes when a
    /// number is given, and the mount attributes `attributes`.
    fn new_filesystem(
        &self,
        kind: &std::ffi::CStr,
        mode: *const libc::c_char,
        inodes: *const libc::c_char,
        attributes: u64,
    ) -> libc::c_int {
        let context = self.filesystem_context(kind);
        if !mode.is_null() {
            self.filesystem_option(context, c"mode".as_ptr(), mode);
        }
        if !inodes.is_null() {
            self.filesystem_option(context, c"nr_inodes".as_ptr(), inodes);
        }
        self.filesystem_mount(context, attributes)
    }

    /// A context in which a filesystem of the type `kind` is being made.
    fn filesystem_context(&self, kind: &std::ffi::CStr) -> libc::c_int {
        // SAFETY: fsopen with a static NUL-terminated name.
        let context = unsafe { libc::syscall(libc::SYS_fsopen, kind.as_ptr(), FSOPEN_CLOEXEC) };
        let Ok(context) = libc::c_int::try_from(context) else {
            self.fail(Stage::Mounted, libc::EOVERFLOW);
        };
        if context == -1 {
            self.fail(Stage::Mounted, errno());
        }
        context
    }

    /// Sets one option of the filesystem being made in `context`.
    fn filesystem_option(
        &self,
        context: libc::c_int,
        option: *const libc::c_char,
        value: *const libc::c_char,
    ) {
        // SAFETY: fsconfig with a descriptor this process owns and two
        // NUL-terminated strings, static or built before the clone.
        let set = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                context,
                FSCONFIG_SET_STRING,
                option,
                value,
                UNUSED,
            )
        };
        if set == -1 {
            self.fail(Stage::Mounted, errno());
        }
    }

    /// Makes the filesystem of `context` and returns a detached mount of it
    /// with the mount attributes `attributes`. The context is closed.
    fn filesystem_mount(&self, context: libc::c_int, attributes: u64) -> libc::c_int {
        // SAFETY: fsconfig with a descriptor this process owns and no key or
        // value, which the create command takes none of.
        let created = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                context,
                FSCONFIG_CMD_CREATE,
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<libc::c_char>(),
                UNUSED,
            )
        };
        if created == -1 {
            self.fail(Stage::Mounted, errno());
        }
        // SAFETY: fsmount with a descriptor this process owns; it touches no
        // memory.
        let mount =
            unsafe { libc::syscall(libc::SYS_fsmount, context, FSMOUNT_CLOEXEC, attributes) };
        let Ok(mount) = libc::c_int::try_from(mount) else {
            self.fail(Stage::Mounted, libc::EOVERFLOW);
        };
        if mount == -1 {
            self.fail(Stage::Mounted, errno());
        }
        close(context);
        mount
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;

    use super::look_at;

    /// A device file is named and never opened, whichever C library the
    /// build links. A build for musl is the one that failed: the standard
    /// library dropped `O_PATH` there, the terminal device was opened for
    /// real, and a daemon without a terminal got `ENXIO`.
    #[test]
    fn a_device_file_is_named_and_never_opened() {
        for path in [c"/dev/tty", c"/dev/null"] {
            let found = look_at(path).unwrap();
            // SAFETY: fcntl on a descriptor this test owns; it touches no
            // memory.
            let flags = unsafe { libc::fcntl(found.as_raw_fd(), libc::F_GETFL) };
            assert_ne!(flags & libc::O_PATH, 0, "{path:?} was opened: {flags:o}");
            // SAFETY: as above.
            let descriptor = unsafe { libc::fcntl(found.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(
                descriptor & libc::FD_CLOEXEC,
                0,
                "{path:?} is not close-on-exec"
            );
        }
    }

    /// What is looked at is the object at the path itself: a link there is
    /// named and not followed, and a path that names nothing is the error
    /// that says so.
    #[test]
    fn a_link_is_named_and_a_missing_path_is_not_found() {
        use std::os::unix::ffi::OsStrExt as _;

        let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-look", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let link = scratch.join("link");
        std::os::unix::fs::symlink(&scratch, &link).unwrap();
        let path =
            |path: &std::path::Path| std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let found = look_at(&path(&link)).unwrap();
        let (_, _, directory) = super::identity(std::os::fd::AsFd::as_fd(&found)).unwrap();
        assert!(
            !directory,
            "the link was followed to the directory it names"
        );
        // SAFETY: an all-zero `stat` is valid to overwrite.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat writes one `stat`, which outlives the call.
        assert_eq!(unsafe { libc::fstat(found.as_raw_fd(), &raw mut stat) }, 0);
        assert_eq!(stat.st_mode & libc::S_IFMT, libc::S_IFLNK);
        let missing = look_at(&path(&scratch.join("missing"))).unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound, "{missing}");
        std::fs::remove_dir_all(&scratch).unwrap();
    }
}
