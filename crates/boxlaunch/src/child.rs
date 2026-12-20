//! What runs between the daemon's `clone3` and the program's `exec`: the
//! supervisor, which stays outside the box's pid namespace, and the launch,
//! which is the box's first process and becomes the program.
//!
//! The daemon that clones may have many threads, so everything here is
//! async-signal-safe: raw `libc` calls on data built before the clone, no
//! allocation, no formatting, no locks, no path that can panic. Every
//! function ends the process with `_exit` or returns to one that does. The
//! records are made with [`StatusRecord::encode`] on this stack: it is a
//! total function over eight bytes and allocates nothing.
//!
//! Both processes are fork-style copies of the daemon (no `CLONE_VM`), so the
//! pointers in a [`ChildPlan`] stay valid here whatever the daemon does with
//! its own copies after the clone. Neither is a separate binary started with
//! an exec.

use boxplan::creds::{DropStep, under_init};
use boxplan::status::{Stage, StatusRecord};

use crate::inherit::RawLimit;
use crate::join::RawJoin;
use crate::net::RawNet;
use crate::protocol::{
    EXIT_CONTROL_CLOSED, EXIT_EXEC_FAILED, EXIT_LIFELINE_CLOSED, EXIT_NOBODY_ASKS,
    EXIT_NOBODY_READS, EXIT_NOT_FIRST, EXIT_STAGE_FAILED, EXIT_SUPERVISOR_GONE, EXIT_WATCH_FAILED,
    FirstExit, GATE_OPEN, MAPS_WRITTEN, STOP,
};
use crate::root::{RawConsole, RawLink, RawStep};
use crate::terminal::WindowSize;

/// How long a launch made to wait by a test fault waits, in milliseconds:
/// long enough for the test to act in the meantime.
const FAULT_PAUSE_MS: libc::c_int = 600;

/// No argument, for the `prctl` calls that take fewer than four.
const UNUSED: libc::c_ulong = 0;

/// How many standard streams a process has: descriptors 0 to 2.
const STREAMS: libc::c_int = 3;

/// Ways a launch goes wrong on purpose, for the crate's tests. All off in a
/// daemon.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches, each read in one place"
)]
pub(crate) struct Faults {
    /// The stage to report as failed with `EIO`.
    pub(crate) fail_at: Option<Stage>,
    /// The launch sends itself `SIGKILL` between its last record and its
    /// exec. Inside its own pid namespace the first process cannot be killed
    /// that way, so this does nothing; it is here because the prototype's
    /// recorded run does it.
    pub(crate) kill_before_exec: bool,
    /// The launch waits between its last record and its exec.
    pub(crate) hold_before_exec: bool,
    /// The launch clears its parent-death signal after the gate, as an id
    /// switch would, and waits before it arms the signal again.
    pub(crate) window: bool,
    /// The launch disarms its parent-death signal just before the exec, as
    /// a program may at its first instruction.
    pub(crate) disarm: bool,
    /// The launch reports its network without handing over its tap.
    pub(crate) keep_tap: bool,
    /// The launch reports its pivot without handing over the master of its
    /// terminal.
    pub(crate) keep_terminal: bool,
}

/// What a launch that becomes its program's init is given.
#[derive(Clone, Copy)]
pub(crate) struct Init {
    /// Where the init reports the signal that ended its program, a path
    /// inside the box's root, or null for an init with no report.
    pub(crate) report: *const libc::c_char,
    /// The init's program, which this machine was seen to run.
    pub(crate) image: &'static boxinit::Image,
}

/// Everything the two processes need, built by the daemon before the clone.
pub(crate) struct ChildPlan {
    /// The status pipe's write end.
    pub(crate) status_w: libc::c_int,
    /// The launch's end of the control socket: it reads the daemon's two
    /// bytes from it, and sends a tap's descriptor over it.
    pub(crate) control_r: libc::c_int,
    /// The lifeline's read end.
    pub(crate) lifeline_r: libc::c_int,
    /// The write end of the pipe on which the supervisor tells the daemon
    /// which process is the box's first.
    pub(crate) info_w: libc::c_int,
    /// The lock of the box's id slot, where the daemon holds one: the
    /// supervisor keeps it and the launch closes it (boxplan's D8).
    pub(crate) slot_lock: Option<libc::c_int>,
    /// The daemon's ends of the four pipes, closed first by number.
    pub(crate) daemon_ends: [libc::c_int; 4],
    /// The box's standard streams, by their numbers in the daemon, in the
    /// order the program is to have them. The supervisor puts them in place
    /// of the daemon's own.
    pub(crate) streams: [libc::c_int; 3],
    /// The window of the terminal the launch makes and takes as its
    /// standard streams, for a box that is to have one.
    pub(crate) terminal: Option<WindowSize>,
    /// Whether the box's streams are a terminal, its own or one the daemon
    /// gave: the launch takes it as its controlling terminal.
    pub(crate) on_a_terminal: bool,
    /// For a command that joins a running box: the descriptor of that
    /// box's first process and the namespaces that are the box's own. The
    /// supervisor enters them through it and makes the command there.
    pub(crate) join: Option<RawJoin>,
    /// The descriptor ranges to close next ([`crate::protocol::stray_ranges`]).
    pub(crate) strays: [Option<(u32, u32)>; 6],
    /// The program's path.
    pub(crate) path: *const libc::c_char,
    /// The program's argument vector, null-terminated.
    pub(crate) argv: *const *const libc::c_char,
    /// The program's environment, null-terminated.
    pub(crate) envp: *const *const libc::c_char,
    /// The steps of the credential drop, in the kernel's order
    /// ([`boxplan::creds::drop_plan`]). The last is the exec.
    pub(crate) drop_steps: &'static [DropStep],
    /// For a launch that becomes its program's init. Each step of such a
    /// launch is what [`boxplan::creds::under_init`] gives for it.
    pub(crate) init: Option<Init>,
    /// The capabilities no box may hold, dropped from the bounding set.
    pub(crate) forbidden: *const u32,
    /// How many of them there are.
    pub(crate) forbidden_len: usize,
    /// The box's system-call filter, a classic BPF program.
    pub(crate) filter: *const libc::sock_filter,
    /// How many instructions it has.
    pub(crate) filter_len: libc::c_ushort,
    /// Whether the supervisor becomes the root of the box's user namespace
    /// once the maps are written: a box with a range of ids.
    pub(crate) becomes_root: bool,
    /// The box's group id, inside the box.
    pub(crate) box_gid: libc::gid_t,
    /// The box's user id, inside the box.
    pub(crate) box_uid: libc::uid_t,
    /// The directory the box's root is built on, by the number of the
    /// descriptor the daemon opened for it, or none for a launch that keeps
    /// the daemon's root (some tests).
    pub(crate) root_staging: Option<libc::c_int>,
    /// The mounts of the box's root, in the kernel's order.
    pub(crate) root_steps: *const RawStep,
    /// How many of them there are.
    pub(crate) root_steps_len: usize,
    /// The links of the box's root, made after its mounts.
    pub(crate) root_links: *const RawLink,
    /// How many of them there are.
    pub(crate) root_links_len: usize,
    /// How many inodes the root's own filesystem has room for, as the
    /// option's text; null for a launch that builds no root.
    pub(crate) root_inodes: *const libc::c_char,
    /// The box's console, made in the device directory of its root: for a
    /// box whose streams are a terminal the daemon gave it, and no other.
    pub(crate) root_console: Option<RawConsole>,
    /// The box's network, as the launch builds it.
    pub(crate) net: RawNet,
    /// The box's resource limits.
    pub(crate) limits: *const RawLimit,
    /// How many of them there are.
    pub(crate) limits_len: usize,
    /// The box's file-creation mask.
    pub(crate) umask: libc::mode_t,
    /// The box's working directory, a path inside its root.
    pub(crate) working_directory: *const libc::c_char,
    /// `clone_args.flags` for the launch: new pid, mount, IPC and cgroup
    /// namespaces, a UTS namespace for a box with a name of its own, a
    /// network namespace unless the box is on the host's, and a pidfd; and
    /// the kernel's auto-kill where the daemon asked for it.
    pub(crate) launch_clone_flags: u64,
    /// `clone_args.exit_signal` for the launch: `SIGCHLD`, or none with the
    /// kernel's auto-kill, which reaps the launch itself.
    pub(crate) launch_exit_signal: u64,
    /// Whether the daemon is exempt from the out-of-memory killer, wholly or
    /// in part, so that its copy must give the exemption up.
    pub(crate) exempt: bool,
    /// The box's host name, not NUL-terminated, and its length: zero for a
    /// box that shares the daemon's.
    pub(crate) hostname: *const libc::c_char,
    /// The length of [`Self::hostname`].
    pub(crate) hostname_len: usize,
    /// The test faults.
    pub(crate) faults: Faults,
}

/// The `clone_args` the supervisor passes are the structure's first version:
/// eight `u64` fields.
const CLONE_ARGS_VER0: usize = 8;

impl ChildPlan {
    /// The supervisor. It shares the box's user namespace and no other: it
    /// is outside the box's pid namespace, so the box cannot see it or signal
    /// it. Once the daemon has written the id maps it creates the launch, the
    /// box's first process, tells the daemon which process that is, and then
    /// waits: when the daemon goes away it ends the box, and when the box
    /// ends it exits with the box's status. It never runs the program's code,
    /// nor the daemon's: its first act is to take no signal the daemon
    /// handles ([`Self::stand_apart_from_signals`]).
    ///
    /// Calls: `rt_sigaction`, `sigprocmask`, `fcntl`, `dup2`, `close`,
    /// `close_range`, `write`, `read`, `pipe2`, `clone3`, `poll`,
    /// `pidfd_send_signal`, `waitpid`, `_exit`; and in the launch, those of
    /// [`Self::launch`].
    ///
    /// # Safety
    ///
    /// Only in the child of the daemon's `clone3`, as its first act: it
    /// replaces the standard streams, closes every other descriptor but the
    /// plan's four, and ends the process.
    pub(crate) unsafe fn supervisor(&self) -> ! {
        self.stand_apart_from_signals();
        self.give_up_the_exemption();
        self.place_streams();
        // A command's supervisor enters the box while it still holds the
        // descriptor that names it, which goes with the strays. A box's
        // supervisor goes to where the box's root will be built, for the
        // same reason.
        self.enter_the_box();
        self.stand_on_the_staging();
        self.close_strays();
        self.stage(Stage::Cloned);
        self.wait_for(MAPS_WRITTEN);
        if self.becomes_root {
            self.become_namespace_root();
        }
        let (alive_read, alive_write) = self.alive_pipe();
        let (launch, launch_pidfd) = self.create_launch(alive_read, alive_write);
        // The supervisor keeps the write end open for as long as it lives
        // and never writes to it: the launch looks at the other end to learn
        // whether its supervisor is still there.
        close(alive_read);
        self.tell(launch);
        close(self.info_w);
        // Only the launch holds the status pipe now, so the daemon sees its
        // close exactly at the program's exec.
        close(self.status_w);
        close(self.control_r);
        // And only the box holds its streams: a pipe among them reads as
        // closed when the box's last process is gone, not when this one is.
        // The supervisor opens nothing from here on.
        for stream in 0..STREAMS {
            close(stream);
        }
        watch(self.lifeline_r, launch, launch_pidfd, self.join.is_some())
    }

    /// The launch: the first process of the box's pid namespace. It ties
    /// itself to its supervisor, reports the stages, waits for the gate, and
    /// becomes the program.
    ///
    /// Calls: `getpid`, `getppid`, `rt_sigaction`, `sigprocmask`, `prctl`,
    /// `poll`, `write`, `read`, `mount`,
    /// and those of [`Self::build_network`], [`Self::make_as_the_box_user`], [`Self::build_root`],
    /// [`Self::pivot`], [`Self::make_terminal`] and [`Self::drop_and_exec`].
    fn launch(&self, alive: libc::c_int) -> ! {
        // SAFETY: getpid has no preconditions and cannot fail.
        let me = unsafe { libc::getpid() };
        // SAFETY: getppid has no preconditions and cannot fail.
        let parent = unsafe { libc::getppid() };
        // Its supervisor is outside its pid namespace either way. A box's
        // launch is that namespace's first process; a command that joined a
        // box is in the box's namespace, whose first process is the box's.
        // Always so as the clone is made: kept for a clone that is not.
        if parent != 0 || (me == 1) == self.join.is_some() {
            leave(EXIT_NOT_FIRST);
        }
        self.start_with_default_signals();
        self.arm_and_look(alive, Stage::Mapped);
        name_the_launch();
        self.name_the_box();
        self.stage(Stage::Mapped);
        if self.join.is_some() {
            // The box's network and root are built, and this process was
            // born in them: the two stages have nothing left to do.
            self.stage(Stage::NetworkReady);
            self.stage(Stage::Mounted);
            if self.becomes_root {
                self.make_as_the_box_user(Stage::Pivoted);
            }
        } else {
            // The network comes before the mounts: the launch still sees
            // the daemon's `/dev` and `/proc`, so the device a tap is made
            // from and a writable network setting never have to exist
            // inside the box.
            self.build_network();
            self.stage(Stage::NetworkReady);
            if self.becomes_root {
                self.make_as_the_box_user(Stage::Mounted);
            }
            self.make_root_private();
            if self.root_staging.is_none() {
                self.stage(Stage::Mounted);
            } else {
                let root = self.build_root();
                self.stage(Stage::Mounted);
                self.pivot(root);
            }
        }
        // A terminal is made where the box's root is its own, and its
        // master is sent before the record that says so.
        self.make_terminal();
        self.stage(Stage::Pivoted);
        self.wait_for(GATE_OPEN);
        self.stage(Stage::GateOpen);
        self.drop_and_exec(alive)
    }

    /// Gives the box its host name, in the UTS namespace the launch was
    /// born in for it. Does nothing for a box that shares the daemon's name.
    /// A failure is reported under the map stage.
    ///
    /// Calls: `sethostname`.
    fn name_the_box(&self) {
        if self.hostname_len == 0 {
            return;
        }
        // SAFETY: sethostname reads `hostname_len` bytes built before the
        // clone, of which this process holds a copy; async-signal-safe.
        if unsafe { libc::sethostname(self.hostname, self.hostname_len) } == -1 {
            self.fail(Stage::Mapped, errno());
        }
    }

    /// The credential drop, one step of the kernel's plan at a time, ending
    /// in the exec. The order is the kernel's, proved there: nothing here
    /// chooses it. A step that fails is reported under the drop stage.
    ///
    /// Calls: `prctl`, `capset`, `setgroups`, `setgid`, `setuid`, `poll`,
    /// `seccomp`, and those of [`Self::open_init_report`], [`Self::exec`]
    /// and [`Self::exec_under_init`].
    fn drop_and_exec(&self, alive: libc::c_int) -> ! {
        let report = self.open_init_report();
        for step in self.drop_steps {
            let step = if self.init.is_some() {
                under_init(*step)
            } else {
                *step
            };
            match step {
                DropStep::NoNewPrivs => self.no_new_privs(),
                DropStep::DropBoundingSet => self.drop_bounding_set(),
                DropStep::ClearGroups => self.clear_groups(),
                DropStep::SetGid => self.set_gid(),
                DropStep::SetUid => self.set_uid(),
                DropStep::ClearDumpable => self.clear_dumpable(),
                DropStep::ClearCapabilitySets => self.clear_capability_sets(),
                DropStep::ArmParentDeathSignal => {
                    if self.faults.window {
                        // An id switch clears the signal. A self-mapped box
                        // has one id to be, so the test fault clears it
                        // where the kernel would, and waits while the test
                        // kills the supervisor.
                        disarm();
                        pause();
                    }
                    // Armed again after the id switch, and looked at again:
                    // a supervisor that died while the signal was cleared is
                    // seen here.
                    self.arm_and_look(alive, Stage::Dropped);
                }
                DropStep::SetLimits => self.set_limits(),
                DropStep::SetUmask => self.set_umask(),
                DropStep::ResetSignals => self.reset_signals(),
                DropStep::NewSession => self.new_session(),
                DropStep::NewKeyring => self.new_keyring(),
                DropStep::EnterWorkingDirectory => self.enter_working_directory(),
                DropStep::MarkDescriptors => self.mark_descriptors(),
                DropStep::InstallSeccomp => self.install_seccomp(),
                DropStep::Exec => self.exec(),
                DropStep::ExecUnderInit => self.exec_under_init(report),
            }
        }
        // A plan that does not end in the exec is not one of the kernel's.
        self.fail(Stage::Dropped, libc::ENOEXEC)
    }

    /// `no_new_privs`: nothing the box execs later can gain a privilege.
    fn no_new_privs(&self) {
        // SAFETY: prctl with valid arguments; async-signal-safe.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == -1 {
            self.fail(Stage::Dropped, errno());
        }
    }

    /// Drops the capabilities no box may hold from the bounding set, the one
    /// set an exec does not clear.
    fn drop_bounding_set(&self) {
        // SAFETY: `forbidden` points at `forbidden_len` numbers built before
        // the clone, and this process holds a copy of that memory.
        let forbidden = unsafe { std::slice::from_raw_parts(self.forbidden, self.forbidden_len) };
        for &capability in forbidden {
            let capability = libc::c_ulong::from(capability);
            // SAFETY: prctl with valid arguments; async-signal-safe.
            let dropped =
                unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, UNUSED, UNUSED, UNUSED) };
            if dropped == -1 {
                self.fail(Stage::Dropped, errno());
            }
        }
    }

    /// Clears the supplementary groups.
    fn clear_groups(&self) {
        // The raw calls, here and for the ids below: the C library's own
        // wrappers tell every thread of the process, through a lock a thread
        // of the daemon may have held at the clone.
        // SAFETY: setgroups with no groups reads no memory; a raw system
        // call, async-signal-safe.
        let cleared = unsafe {
            libc::syscall(
                libc::SYS_setgroups,
                0_usize,
                std::ptr::null::<libc::gid_t>(),
            )
        };
        if cleared == -1 {
            self.fail(Stage::Dropped, errno());
        }
    }

    /// Makes this process the root of the box's user namespace, group first:
    /// until now it is the id it was cloned with, which the box's map does
    /// not hold. The box's first process is then born as that root, and
    /// drops from it. Only for a box with a range of ids; a failure is the
    /// map stage's.
    ///
    /// Calls: `setresgid`, `setresuid`.
    fn become_namespace_root(&self) {
        // SAFETY: both take three ids and no pointer; raw system calls,
        // async-signal-safe.
        let became = unsafe {
            libc::syscall(libc::SYS_setresgid, 0_u32, 0_u32, 0_u32) != -1
                && libc::syscall(libc::SYS_setresuid, 0_u32, 0_u32, 0_u32) != -1
        };
        if !became {
            self.fail(Stage::Mapped, errno());
        }
    }

    /// Makes what this process creates the box user's, group first: the
    /// root's filesystems, the directories and links made in them, and the
    /// box's terminals, as they are in a box whose one id is the box user.
    /// The kernel takes the file capabilities out of the effective set with
    /// the change, and they are put back. Only for a box with a range of
    /// ids; a failure is reported under `stage`.
    ///
    /// Calls: `setfsgid`, `setfsuid`, `capget`, `capset`.
    fn make_as_the_box_user(&self, stage: Stage) {
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
        let (uid, gid) = (self.box_uid, self.box_gid);
        // Neither call reports a failure: each returns the id before it, so
        // the second of two says whether the first took.
        // SAFETY: each takes one id and no pointer; raw system calls,
        // async-signal-safe.
        let made = unsafe {
            libc::syscall(libc::SYS_setfsgid, gid);
            libc::syscall(libc::SYS_setfsuid, uid);
            libc::syscall(libc::SYS_setfsgid, gid) == libc::c_long::from(gid)
                && libc::syscall(libc::SYS_setfsuid, uid) == libc::c_long::from(uid)
        };
        if !made {
            self.fail(stage, libc::EPERM);
        }
        let header = [LINUX_CAPABILITY_VERSION_3, 0];
        // Two structs of (effective, permitted, inheritable).
        let mut data = [0_u32; 6];
        // SAFETY: capget reads the header and writes the six data words,
        // both on this stack and outliving the call; async-signal-safe.
        if unsafe { libc::syscall(libc::SYS_capget, header.as_ptr(), data.as_mut_ptr()) } == -1 {
            self.fail(stage, errno());
        }
        data[0] = data[1];
        data[3] = data[4];
        // SAFETY: capset reads the header and the data words, as above.
        if unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) } == -1 {
            self.fail(stage, errno());
        }
    }

    /// Switches to the box's group id.
    fn set_gid(&self) {
        let gid = self.box_gid;
        // SAFETY: setresgid with three ids; a raw system call,
        // async-signal-safe.
        if unsafe { libc::syscall(libc::SYS_setresgid, gid, gid, gid) } == -1 {
            self.fail(Stage::Dropped, errno());
        }
    }

    /// Switches to the box's user id. The kernel clears the parent-death
    /// signal here, which is why the plan arms it afterwards.
    fn set_uid(&self) {
        let uid = self.box_uid;
        // SAFETY: setresuid with three ids; a raw system call,
        // async-signal-safe.
        if unsafe { libc::syscall(libc::SYS_setresuid, uid, uid, uid) } == -1 {
            self.fail(Stage::Dropped, errno());
        }
    }

    /// Clears the dumpable flag: until the exec, no process of the box with
    /// this one's id opens its `/proc` files, its descriptors among them.
    fn clear_dumpable(&self) {
        // SAFETY: prctl with valid arguments; async-signal-safe.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == -1 {
            self.fail(Stage::Dropped, errno());
        }
    }

    /// Clears the inheritable, permitted and effective capability sets with
    /// one `capset`, and the ambient set. The payload is plain `u32` words:
    /// a header (version, pid) and two structs of (effective, permitted,
    /// inheritable), the second for capabilities 32 to 63.
    fn clear_capability_sets(&self) {
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
        let header = [LINUX_CAPABILITY_VERSION_3, 0];
        let data = [0_u32; 6];
        // SAFETY: capset reads the header and the zeroed data words, both on
        // this stack and outliving the call; async-signal-safe.
        if unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) } == -1 {
            self.fail(Stage::Dropped, errno());
        }
        // SAFETY: prctl with valid arguments; async-signal-safe.
        let cleared = unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        };
        if cleared == -1 {
            self.fail(Stage::Dropped, errno());
        }
    }

    /// Installs the box's system-call filter. `no_new_privs` is set by then,
    /// which is what lets a process without privilege install one.
    fn install_seccomp(&self) {
        let program = libc::sock_fprog {
            len: self.filter_len,
            filter: self.filter.cast_mut(),
        };
        let mode = libc::c_ulong::from(libc::SECCOMP_SET_MODE_FILTER);
        // SAFETY: seccomp reads `program`, which is on this stack and
        // outlives the call, and the instructions it points at, built before
        // the clone and copied into this process; async-signal-safe.
        let installed =
            unsafe { libc::syscall(libc::SYS_seccomp, mode, UNUSED, &raw const program) };
        if installed == -1 {
            self.fail(Stage::Dropped, errno());
        }
    }

    /// The last step of the drop: the `Dropped` record, then the exec. The
    /// launch's copies of the pipes are close-on-exec. A failed exec writes
    /// an `Exec` record with the error number.
    ///
    /// Calls: `write`, `prctl`, `getpid`, `kill` and `poll` (test faults
    /// only), `execve`, `_exit`.
    pub(crate) fn exec(&self) -> ! {
        self.stage(Stage::Dropped);
        if self.faults.disarm {
            disarm();
        }
        if self.faults.kill_before_exec {
            // SAFETY: getpid has no preconditions and cannot fail.
            let me = unsafe { libc::getpid() };
            // SAFETY: kill with this process's own pid; async-signal-safe.
            unsafe { libc::kill(me, libc::SIGKILL) };
        }
        if self.faults.hold_before_exec {
            pause();
        }
        // The last of what the launch was born with: its supervisor ignores
        // SIGPIPE, and the program must not. Kept until here because the
        // record above goes to a pipe whose reader may be gone.
        Self::sigpipe(libc::SIG_DFL);
        // SAFETY: the path, argv and envp were built before the clone as
        // NUL-terminated strings in null-terminated arrays, and this process
        // holds a copy of that memory.
        unsafe { libc::execve(self.path, self.argv, self.envp) };
        let failed = errno();
        // One more record, to a reader who may be gone.
        Self::sigpipe(libc::SIG_IGN);
        self.report(Stage::Exec, failed);
        leave(EXIT_EXEC_FAILED)
    }

    /// Gives up the daemon's exemption from the out-of-memory killer, when
    /// it has one: a daemon is often started with a score that spares it,
    /// and a copy of it inherits the score. Every process of a box is to
    /// stay killable, the supervisor in the box's cgroup among them, so the
    /// score goes back to the kernel's default here, and the launch and the
    /// program are born with that. Raising a score needs no privilege.
    ///
    /// Calls: `open`, `write`, `close`.
    fn give_up_the_exemption(&self) {
        if !self.exempt {
            return;
        }
        // SAFETY: open with a static NUL-terminated path; async-signal-safe.
        let score = unsafe {
            libc::open(
                c"/proc/self/oom_score_adj".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            )
        };
        if score == -1 {
            self.fail(Stage::Cloned, errno());
        }
        // SAFETY: write reads one byte of a static string; async-signal-safe.
        if unsafe { libc::write(score, c"0".as_ptr().cast(), 1) } != 1 {
            self.fail(Stage::Cloned, errno());
        }
        close(score);
    }

    /// Makes the directory the box's root is to be built on this process's
    /// working directory, by the descriptor the daemon opened for it. The
    /// launch is born there and attaches the root to its working directory,
    /// so no process of the box walks a path of the daemon's: the directory
    /// may lie where the box's ids cannot go. Does nothing for a box with
    /// no root of its own.
    ///
    /// Calls: `fchdir`.
    fn stand_on_the_staging(&self) {
        let Some(staging) = self.root_staging else {
            return;
        };
        // SAFETY: fchdir with a descriptor this process holds; it takes no
        // pointer. Async-signal-safe.
        if unsafe { libc::fchdir(staging) } == -1 {
            self.fail(Stage::Cloned, errno());
        }
    }

    /// Puts the box's standard streams in place of the daemon's own, which
    /// this process was born with: from here on neither it nor any process
    /// it makes holds the daemon's. Each stream is copied to a free number
    /// first, so that a stream the daemon holds under one of the three
    /// numbers, or the same stream given twice, lands where it was asked
    /// for. The copies are closed with the strays.
    ///
    /// Calls: `fcntl`, `dup2`.
    fn place_streams(&self) {
        let mut copies: [libc::c_int; 3] = [-1; 3];
        for (copy, given) in copies.iter_mut().zip(self.streams) {
            // SAFETY: fcntl duplicating a descriptor to a number past the
            // standard streams; it takes no pointer. Async-signal-safe.
            *copy = unsafe { libc::fcntl(given, libc::F_DUPFD_CLOEXEC, STREAMS) };
            if *copy == -1 {
                self.fail(Stage::Cloned, errno());
            }
        }
        for (number, copy) in (0..STREAMS).zip(copies) {
            // SAFETY: dup2 onto a standard stream's number; it takes no
            // pointer, and the copy it makes is not close-on-exec.
            // Async-signal-safe.
            if unsafe { libc::dup2(copy, number) } == -1 {
                self.fail(Stage::Cloned, errno());
            }
        }
    }

    /// Closes every descriptor but the standard streams and the plan's four.
    fn close_strays(&self) {
        for fd in self.daemon_ends {
            close(fd);
        }
        for &(first, last) in self.strays.iter().flatten() {
            // SAFETY: close_range on a range of descriptors; it touches no
            // memory, and the descriptors it closes are copies this process
            // received in the clone and never uses.
            if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0_u32) } == -1 {
                self.fail(Stage::Cloned, errno());
            }
        }
    }

    /// The pipe the launch looks at: (read end, write end), close-on-exec.
    /// The supervisor alone holds the write end.
    fn alive_pipe(&self) -> (libc::c_int, libc::c_int) {
        let mut fds: [libc::c_int; 2] = [-1, -1];
        // SAFETY: pipe2 writes two descriptors into a stack array that
        // outlives the call; async-signal-safe.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } == -1 {
            self.fail(Stage::Mapped, errno());
        }
        let [read, write] = fds;
        (read, write)
    }

    /// Creates the launch with one `clone3`: the box's new namespaces and
    /// a pidfd. Returns its pid and pidfd in the supervisor; never returns in
    /// the launch. A failed creation is reported under the map stage.
    fn create_launch(
        &self,
        alive_read: libc::c_int,
        alive_write: libc::c_int,
    ) -> (libc::pid_t, libc::c_int) {
        let mut pidfd: libc::c_int = -1;
        let args: [u64; CLONE_ARGS_VER0] = [
            self.launch_clone_flags,
            (&raw mut pidfd).expose_provenance() as u64,
            0,
            0,
            self.launch_exit_signal,
            0,
            0,
            0,
        ];
        // SAFETY: clone3 reads `args`, which outlives the call, and writes
        // the pidfd through the address it holds, a stack variable that
        // outlives the call too. Without CLONE_VM it is a fork; it runs no
        // atfork handler and takes no lock of the C library.
        let pid = unsafe { libc::syscall(libc::SYS_clone3, args.as_ptr(), size_of_val(&args)) };
        if pid == 0 {
            // The launch holds neither the write end of the pipe it looks
            // at, nor the lifeline, nor the pipe to the daemon about itself,
            // nor the lock of the box's slot.
            close(alive_write);
            close(self.lifeline_r);
            close(self.info_w);
            if let Some(lock) = self.slot_lock {
                close(lock);
            }
            self.launch(alive_read);
        }
        if pid == -1 {
            self.fail(Stage::Mapped, errno());
        }
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            self.fail(Stage::Mapped, libc::EOVERFLOW);
        };
        (pid, pidfd)
    }

    /// Tells the daemon which process is the box's first: its pid, as the
    /// supervisor's pid namespace names it, which is the daemon's.
    fn tell(&self, launch: libc::pid_t) {
        let bytes = launch.to_ne_bytes();
        loop {
            // SAFETY: write reads the bytes of a stack array that outlives
            // the call; async-signal-safe.
            let written = unsafe { libc::write(self.info_w, bytes.as_ptr().cast(), bytes.len()) };
            if usize::try_from(written).ok() == Some(bytes.len()) {
                return;
            }
            if written == -1 && errno() == libc::EINTR {
                continue;
            }
            leave(EXIT_NOBODY_ASKS);
        }
    }

    /// Arms the signal that ends this process when its supervisor dies, then
    /// looks whether the supervisor is still there: a signal armed after the
    /// parent died never fires, and inside the namespace the parent's pid
    /// reads 0 either way. The other end of `alive` is held by the
    /// supervisor alone, so it reads as hung up exactly when the supervisor
    /// is gone. A failure to arm or to look is reported under `stage`.
    fn arm_and_look(&self, alive: libc::c_int, stage: Stage) {
        let kill = libc::c_ulong::from(libc::SIGKILL.cast_unsigned());
        // SAFETY: prctl with valid arguments; async-signal-safe.
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, kill, UNUSED, UNUSED, UNUSED) } == -1 {
            self.fail(stage, errno());
        }
        let mut looked = libc::pollfd {
            fd: alive,
            events: 0,
            revents: 0,
        };
        // SAFETY: poll reads and writes one pollfd on the stack, which
        // outlives the call; with no timeout it does not block.
        let ready = unsafe { libc::poll(&raw mut looked, 1, 0) };
        if ready == -1 {
            self.fail(stage, errno());
        }
        if looked.revents & libc::POLLHUP != 0 {
            leave(EXIT_SUPERVISOR_GONE);
        }
    }

    /// Reports `stage` done, or failed with `EIO` when the test fault names
    /// it, in which case the process ends.
    fn stage(&self, stage: Stage) {
        if self.faults.fail_at == Some(stage) {
            self.fail(stage, libc::EIO);
        }
        self.report(stage, 0);
    }

    /// Reports `stage` failed with the error number `code` and ends the process.
    pub(crate) fn fail(&self, stage: Stage, code: i32) -> ! {
        self.report(stage, code);
        leave(EXIT_STAGE_FAILED)
    }

    /// Writes one record. A pipe write of eight bytes is atomic; when it
    /// fails nobody reads, and the process ends.
    fn report(&self, stage: Stage, code: i32) {
        let bytes = StatusRecord { stage, errno: code }.encode();
        loop {
            // SAFETY: write reads the eight bytes of a stack array that
            // outlives the call; async-signal-safe.
            let written = unsafe { libc::write(self.status_w, bytes.as_ptr().cast(), bytes.len()) };
            if usize::try_from(written).ok() == Some(bytes.len()) {
                return;
            }
            if written == -1 && errno() == libc::EINTR {
                continue;
            }
            leave(EXIT_NOBODY_READS);
        }
    }

    /// Waits for the daemon's control byte `want`. End-of-file, an error or
    /// another byte ends the process.
    fn wait_for(&self, want: u8) {
        let mut got: u8 = 0;
        loop {
            // SAFETY: read writes at most one byte into a stack variable that
            // outlives the call; async-signal-safe.
            let count = unsafe { libc::read(self.control_r, (&raw mut got).cast(), 1) };
            if count == 1 {
                break;
            }
            if count == -1 && errno() == libc::EINTR {
                continue;
            }
            leave(EXIT_CONTROL_CLOSED);
        }
        if got != want {
            leave(EXIT_CONTROL_CLOSED);
        }
    }

    /// Makes every mount in the new mount namespace private, as the
    /// prototype does.
    fn make_root_private(&self) {
        // SAFETY: mount with static NUL-terminated strings and null fstype
        // and data, which a propagation change ignores; async-signal-safe.
        let made = unsafe {
            libc::mount(
                c"none".as_ptr(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        };
        if made == -1 {
            self.fail(Stage::Mounted, errno());
        }
    }
}

/// The supervisor's wait: for the box to end or the lifeline to close,
/// whichever is first. When the box has ended the supervisor exits with its
/// first process's status. When the lifeline closes the daemon is gone: the
/// supervisor kills the box's first process, the kernel ends the rest of the
/// namespace, and the supervisor exits with [`EXIT_LIFELINE_CLOSED`].
///
/// The supervisor of a command that joined a box (`command`) ends a
/// process group, not a namespace: the command and the children it kept in
/// its session. A byte on its lifeline is a signal for that group, and the
/// lifeline's close is `SIGKILL` for it; the supervisor then reaps the
/// command, so that nothing of it is left to another process to reap.
///
/// A byte with the [`STOP`] bit is a signal that begins a stop. A command
/// that ends after one is not reaped at once: unreaped, its number still
/// names its group and the session it leads, so the daemon can find what
/// the signal did not end, and a later `SIGKILL` for the group still has a
/// group to reach. That `SIGKILL`, or the lifeline's close, ends the wait:
/// a command the `SIGKILL` finds still running is reaped when it ends.
///
/// A signal already on the lifeline is read before the command's end is
/// acted on, so a stop sent as the command ended still keeps it.
fn watch(
    lifeline_r: libc::c_int,
    launch: libc::pid_t,
    launch_pidfd: libc::c_int,
    command: bool,
) -> ! {
    let mut watched = [
        libc::pollfd {
            fd: lifeline_r,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: launch_pidfd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // Whether the daemon has begun a stop, and whether the command has
    // ended since and is kept unreaped.
    let mut stopping = false;
    let mut kept = false;
    loop {
        // SAFETY: poll reads and writes the two pollfd entries of a stack
        // array that outlives the call; async-signal-safe.
        let ready = unsafe { libc::poll(watched.as_mut_ptr(), 2, -1) };
        if ready == -1 {
            if errno() == libc::EINTR {
                continue;
            }
            leave(EXIT_WATCH_FAILED);
        }
        let [lifeline, ended] = &mut watched;
        if lifeline.revents != 0 && command {
            let mut byte = 0_u8;
            // SAFETY: read writes at most one byte into a stack variable
            // that outlives the call; async-signal-safe.
            let read = unsafe { libc::read(lifeline_r, (&raw mut byte).cast(), 1) };
            if read == 1 {
                stopping |= (byte & STOP) != 0;
                let signal = libc::c_int::from(byte & !STOP);
                signal_command(launch, launch_pidfd, signal);
                if signal == libc::SIGKILL {
                    // The stop is over: what was left of the group has
                    // been ended while the command still named it.
                    if kept {
                        reap(launch, lifeline_r);
                    }
                    // A command still running is reaped when it ends.
                    stopping = false;
                }
                continue;
            }
            if read == -1 && errno() == libc::EINTR {
                continue;
            }
            // End-of-file: the daemon is gone, or done with the command.
            // The group is ended first: a command that has ended names it
            // only until it is reaped.
            signal_command(launch, launch_pidfd, libc::SIGKILL);
            if ended.revents != 0 && !stopping {
                reap(launch, lifeline_r);
            }
            let mut status: libc::c_int = 0;
            // SAFETY: waitpid on this process's own child, writing into a
            // stack variable that outlives the call; async-signal-safe.
            unsafe { libc::waitpid(launch, &raw mut status, 0) };
            leave(EXIT_LIFELINE_CLOSED);
        }
        if ended.revents != 0 {
            if !(command && stopping) {
                reap(launch, lifeline_r);
            }
            // Kept: poll passes over an entry whose descriptor is
            // negative, so only the lifeline is watched from here on.
            kept = true;
            ended.fd = -1;
        }
        if lifeline.revents != 0 {
            // End-of-file: the daemon is gone.
            // SAFETY: pidfd_send_signal on a pidfd this process owns, with
            // no siginfo and no flags; it touches no memory.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    launch_pidfd,
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0_u32,
                )
            };
            // What this process holds for the box stays held until the
            // box's processes are gone.
            let mut ended = libc::pollfd {
                fd: launch_pidfd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll reads and writes one pollfd on the stack, which
            // outlives the call; async-signal-safe.
            while unsafe { libc::poll(&raw mut ended, 1, -1) } == -1 && errno() == libc::EINTR {}
            leave(EXIT_LIFELINE_CLOSED);
        }
    }
}

/// Sends `signal` to the process group of the command `launch`, which
/// leads it from its session step on. Before that step it is in no group of
/// its own, and the signal goes to the command alone. Its supervisor has not
/// reaped it, so the number still names it: a command that has ended and is
/// kept takes no signal, and the rest of its group does.
fn signal_command(launch: libc::pid_t, launch_pidfd: libc::c_int, signal: libc::c_int) {
    // SAFETY: kill with a process group's number and a signal; it touches no
    // memory. Async-signal-safe.
    if unsafe { libc::kill(-launch, signal) } == 0 {
        return;
    }
    // SAFETY: pidfd_send_signal on a pidfd this process owns, with no
    // siginfo and no flags; it touches no memory.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            launch_pidfd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0_u32,
        )
    };
}

/// Ends the supervisor with the status of the box's first process: the exit
/// code, or 128 plus the signal that killed it. That one number cannot tell
/// the two apart, so the supervisor first tells the daemon which it was
/// ([`tell_exit`]). Where the kernel reaps that process itself (the
/// auto-kill), there is no status to read: the supervisor tells nothing and
/// exits with 0.
fn reap(launch: libc::pid_t, lifeline: libc::c_int) -> ! {
    let mut status: libc::c_int = 0;
    // A wait that does not wait is never interrupted: no retry for EINTR.
    // SAFETY: waitpid on this process's own child, writing into a stack
    // variable that outlives the call; async-signal-safe.
    let reaped = unsafe { libc::waitpid(launch, &raw mut status, libc::WNOHANG) };
    if reaped != launch {
        leave(0);
    }
    if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        tell_exit(lifeline, FirstExit::Code(code));
        leave(code);
    }
    let signal = libc::WTERMSIG(status);
    tell_exit(lifeline, FirstExit::Signal(signal));
    leave(128_i32.saturating_add(signal))
}

/// Writes how the first process ended to the daemon's end of the lifeline,
/// which is a socket: the daemon reads it once it has reaped the
/// supervisor. Nothing waits on it. A daemon that is gone, or a socket that
/// takes no more, loses the record and nothing else: the supervisor's exit
/// status says what it always said.
fn tell_exit(lifeline: libc::c_int, exit: FirstExit) {
    let record = exit.record();
    // SAFETY: send reads the bytes of a stack array that outlives the call;
    // it raises no signal and does not block; async-signal-safe.
    unsafe {
        libc::send(
            lifeline,
            record.as_ptr().cast(),
            record.len(),
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        )
    };
}

/// Names this process `box-fork`, the name the hakoniwa path's fork thread
/// gives a box's first process: what a process of the box reads for it in
/// `/proc` until the exec, and for an init after it. Without it the name
/// is that of the daemon thread that made the launch. A failure is left.
fn name_the_launch() {
    // SAFETY: prctl reads the name up to its NUL; async-signal-safe.
    unsafe {
        libc::prctl(
            libc::PR_SET_NAME,
            c"box-fork".as_ptr(),
            UNUSED,
            UNUSED,
            UNUSED,
        )
    };
}

/// Clears this process's parent-death signal.
fn disarm() {
    // SAFETY: prctl with valid arguments; async-signal-safe.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, UNUSED, UNUSED, UNUSED, UNUSED) };
}

/// Waits [`FAULT_PAUSE_MS`]: a poll on no descriptor.
fn pause() {
    // SAFETY: poll on an empty set reads no memory; async-signal-safe.
    unsafe { libc::poll(std::ptr::null_mut(), 0, FAULT_PAUSE_MS) };
}

/// Closes a descriptor this process no longer needs. A failure leaves it
/// open, which costs nothing here.
pub(crate) fn close(fd: libc::c_int) {
    // SAFETY: close on a descriptor this process owns and does not use again;
    // async-signal-safe.
    unsafe { libc::close(fd) };
}

/// The calling thread's error number, read without allocating.
pub(crate) fn errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// Ends the process now: no destructors, no atexit handlers, no flush.
pub(crate) fn leave(code: libc::c_int) -> ! {
    // SAFETY: _exit ends the process; it is async-signal-safe and touches no
    // memory of this process.
    unsafe { libc::_exit(code) }
}
