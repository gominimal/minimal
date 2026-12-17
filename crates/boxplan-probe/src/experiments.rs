//! Design experiments for the box launcher, run as an ordinary user.
//!
//! Each answers one question the design turns on, in a child process of its
//! own, and prints
//!
//! ```text
//! EXPT <name> <answer>
//!     <detail lines>
//! ```
//!
//! No root, and no system setting changed. `cgroup` needs a delegated
//! cgroup, as `systemd-run --user --scope -p Delegate=yes` gives one.

use crate::mounts_sys::{
    self, MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY, RESOLVE_BENEATH, RESOLVE_IN_ROOT,
    RESOLVE_NO_SYMLINKS,
};
use crate::shared::{errno_name, write_file};
use crate::sys::{
    self, AT_EMPTY_PATH, AT_RECURSIVE, Answer, Errno, FS_CLOEXEC, MOVE_MOUNT_F_EMPTY_PATH,
    MOVE_MOUNT_T_EMPTY_PATH, OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, truth,
};
use crate::{exec_sys, experiments_sys, groups_sys, network_sys};
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

/// What an experiment found: its answer and its lines of detail.
type Found = Answer<(String, Vec<String>)>;

/// An experiment, by its name.
type Experiment = (&'static str, fn() -> Found);

/// Every experiment, in the order they are run.
const EXPERIMENTS: &[Experiment] = &[
    ("supervisor", supervisor_protection),
    ("lifeline", lifeline_and_thread_affinity),
    ("cgroup", clone_into_cgroup),
    ("fdroot", fd_built_root),
    ("openat2", openat2_containment),
];

/// The one that is run only when named: it needs a delegated cgroup.
const ONLY_WHEN_NAMED: &str = "cgroup";

const SEE_DETAIL: &str = "see detail";

fn see_detail(lines: Vec<String>) -> Found {
    Ok((SEE_DETAIL.to_owned(), lines))
}

/// `ok`, or the name of the error a call failed with.
fn word<T>(answer: Answer<T>) -> String {
    match answer {
        Ok(_) => "ok".to_owned(),
        Err(Errno(code)) => errno_name(code),
    }
}

fn io<T>(result: std::io::Result<T>) -> Answer<T> {
    result.map_err(|error| sys::number(&error))
}

/// Puts this process in a new user namespace that maps `inside` onto this
/// user: the only map an unprivileged process may write. It holds every
/// capability there.
fn become_namespace_user(inside: u32) -> Answer<()> {
    let (uid, gid) = (sys::euid(), sys::egid());
    sys::unshare(libc::CLONE_NEWUSER)?;
    write_file("/proc/self/setgroups", "deny")?;
    write_file("/proc/self/uid_map", &format!("{inside} {uid} 1"))?;
    write_file("/proc/self/gid_map", &format!("{inside} {gid} 1"))
}

/// Gives up every capability, for good.
fn clear_capabilities() -> Answer<()> {
    let _ = sys::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0);
    for capability in 0..64 {
        let _ = sys::prctl(libc::PR_CAPBSET_DROP, capability, 0);
    }
    sys::clear_capability_sets()
}

/// Says why a child could not go on, and ends it.
fn give_up(report: RawFd, what: &str, Errno(code): Errno) -> ! {
    sys::write(report, format!("{what}: {}", errno_name(code)).as_bytes());
    sys::exit_now(0)
}

/// What box code can do to pid 1, as the names of the calls and how each
/// was answered.
fn reach_for_the_supervisor() -> Answer<String> {
    clear_capabilities()?;
    let effective = sys::status_field("CapEff");
    let found = [
        (
            "CapEff",
            if effective.is_empty() {
                "?".to_owned()
            } else {
                effective
            },
        ),
        ("kill(1,KILL)", word(sys::kill_answer(1, libc::SIGKILL))),
        ("kill(1,STOP)", word(sys::kill_answer(1, libc::SIGSTOP))),
        ("kill(1,TERM)", word(sys::kill_answer(1, libc::SIGTERM))),
        (
            "ptrace attach",
            word(experiments_sys::ptrace(experiments_sys::PTRACE_ATTACH, 1)),
        ),
        (
            "ptrace seize",
            word(experiments_sys::ptrace(experiments_sys::PTRACE_SEIZE, 1)),
        ),
        (
            "open /proc/1/mem",
            word(sys::open_and_close("/proc/1/mem", libc::O_RDONLY)),
        ),
        (
            "readlink /proc/1/exe",
            word(io(std::fs::read_link("/proc/1/exe"))),
        ),
        (
            "open /proc/1/environ",
            word(sys::open_and_close("/proc/1/environ", libc::O_RDONLY)),
        ),
        ("open /proc/1/fd", word(io(std::fs::read_dir("/proc/1/fd")))),
    ];
    let shown: Vec<String> = found
        .iter()
        .map(|(call, answer)| format!("'{call}': '{answer}'"))
        .collect();
    Ok(format!("{{{}}}", shown.join(", ")))
}

/// A box of one supervisor and one program, both this user inside a new
/// user namespace. The supervisor is pid 1 of a new pid namespace; the
/// program reports what it could do to it.
fn box_with_a_supervisor(report: RawFd, dumpable: libc::c_ulong) -> ! {
    if let Err(why) = become_namespace_user(1000) {
        give_up(report, "user namespace", why);
    }
    let _ = sys::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID);
    let supervisor = match sys::fork() {
        Ok(supervisor) => supervisor,
        Err(why) => give_up(report, "fork", why),
    };
    if supervisor != 0 {
        sys::wait(supervisor);
        sys::exit_now(0);
    }
    let own_proc =
        sys::make_every_mount_private().and_then(|()| sys::mount("proc", "/proc", Some("proc"), 0));
    if let Err(why) = own_proc {
        give_up(report, "mount", why);
    }
    let _ = sys::prctl(libc::PR_SET_DUMPABLE, dumpable, 0);
    match sys::fork() {
        Ok(0) => {
            match reach_for_the_supervisor() {
                Ok(found) => sys::write(report, found.as_bytes()),
                Err(why) => give_up(report, "capset", why),
            }
            sys::exit_now(0);
        }
        Ok(program) => {
            sys::wait(program);
        }
        Err(why) => give_up(report, "fork", why),
    }
    // Any signal the program sent has landed by now.
    sys::sleep(Duration::from_millis(300));
    sys::write(report, b"\nsupervisor still alive and running");
    sys::exit_now(0)
}

/// Can box code, with the same kernel uid as its supervisor, kill, stop,
/// trace or read it? Run twice: the supervisor dumpable, then not.
fn supervisor_protection() -> Found {
    let mut lines = Vec::new();
    for dumpable in [1, 0] {
        let (report_read, report_write) = sys::pipe()?;
        let outer = sys::fork()?;
        if outer == 0 {
            sys::close(report_read);
            box_with_a_supervisor(report_write, dumpable);
        }
        sys::close(report_write);
        sys::wait(outer);
        let said = String::from_utf8_lossy(&sys::read(report_read, 65536)).into_owned();
        sys::close(report_read);
        lines.push(format!("supervisor dumpable={dumpable}: {said}"));
    }
    // A kernel without the module has no such file, and that is its answer.
    let scope = match std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        Ok(scope) => scope.trim().to_owned(),
        Err(error) => errno_name(sys::number(&error).0),
    };
    lines.push(format!("yama ptrace_scope={scope}"));
    see_detail(lines)
}

/// How a child is tied to the daemon.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tie {
    /// The parent-death signal.
    Signal,
    /// A pipe whose write end only the daemon holds.
    Lifeline,
}

impl Tie {
    fn name(self) -> &'static str {
        match self {
            Tie::Signal => "pdeathsig",
            Tie::Lifeline => "lifeline",
        }
    }
}

/// The two pipes of one run: (read end, write end) of each.
#[derive(Clone, Copy)]
struct Pipes {
    beat: (RawFd, RawFd),
    line: (RawFd, RawFd),
}

/// The child: a heartbeat every 50 ms for two seconds, or until its tie
/// ends it.
fn beat(tie: Tie, pipes: Pipes) -> ! {
    sys::close(pipes.beat.0);
    sys::close(pipes.line.1);
    if tie == Tie::Signal {
        let _ = sys::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0);
    }
    for _ in 0..40 {
        // Every write end closed: the daemon is gone.
        if tie == Tie::Lifeline && sys::readable(pipes.line.0, Duration::ZERO) {
            sys::exit_now(0);
        }
        if sys::write_answer(pipes.beat.1, b".").is_err() {
            sys::exit_now(0);
        }
        sys::sleep(Duration::from_millis(50));
    }
    sys::exit_now(0)
}

/// Forks on a thread of its own, which then exits while the process lives
/// on: the child's pid.
fn fork_on_a_thread_that_exits(tie: Tie, pipes: Pipes) -> Answer<libc::pid_t> {
    let forking = std::thread::spawn(move || {
        let child = sys::fork();
        if matches!(child, Ok(0)) {
            beat(tie, pipes);
        }
        // The child's first heartbeat follows its arming. A thread that
        // exits before that leaves a signal armed after its parent thread
        // was gone, which never fires.
        sys::readable(pipes.beat.0, Duration::from_secs(2));
        child
    });
    forking.join().map_err(|_| Errno(libc::ECHILD))?
}

/// A child tied to its parent by the parent-death signal dies when the
/// thread that forked it exits. A child tied by a lifeline pipe does not.
fn lifeline_and_thread_affinity() -> Found {
    let mut lines = Vec::new();
    for tie in [Tie::Signal, Tie::Lifeline] {
        let pipes = Pipes {
            beat: sys::pipe()?,
            line: sys::pipe()?,
        };
        let child = fork_on_a_thread_that_exits(tie, pipes)?;
        sys::close(pipes.beat.1);
        sys::sleep(Duration::from_millis(500));
        let beats = if sys::readable(pipes.beat.0, Duration::ZERO) {
            sys::read(pipes.beat.0, 4096).len()
        } else {
            0
        };
        let (_, status) = groups_sys::wait_with(child, libc::WNOHANG)?;
        let killed = libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL;
        // Now the daemon lets go.
        sys::close(pipes.line.1);
        sys::sleep(Duration::from_millis(300));
        let gone = killed || groups_sys::wait_with(child, libc::WNOHANG)?.0 != 0;
        lines.push(format!(
            "{}: after the forking thread exited: {} ({beats} heartbeats); after the daemon let go: {}",
            tie.name(),
            if killed { "KILLED" } else { "alive" },
            if gone { "gone" } else { "still alive" }
        ));
        if !gone {
            sys::kill(child, libc::SIGKILL);
            sys::wait(child);
        }
        sys::close(pipes.beat.0);
        sys::close(pipes.line.0);
    }
    see_detail(lines)
}

/// The cgroup a process says it is in: what follows `::` in the text of its
/// `/proc/<pid>/cgroup`.
fn cgroup_in(text: &str) -> &str {
    text.trim().split_once("::").map_or("", |(_, path)| path)
}

/// Can an unprivileged daemon place a new process in a cgroup at creation,
/// with a pidfd, and end it with `cgroup.kill`? Needs a delegated cgroup.
fn clone_into_cgroup() -> Found {
    let text = io(std::fs::read_to_string("/proc/self/cgroup"))?;
    let own = cgroup_in(&text);
    let base = format!("/sys/fs/cgroup{own}");
    let writable = experiments_sys::may_write(&base);
    let mut lines = vec![
        format!("this process is in {own}"),
        format!("writable: {}", truth(writable)),
    ];
    if !writable {
        return Ok(("SKIP: not in a delegated cgroup".to_owned(), lines));
    }
    // A cgroup with processes cannot have child cgroups with controllers,
    // but plain children are fine. The daemon moves itself to a leaf first.
    for name in ["daemon", "box-1"] {
        io(std::fs::create_dir_all(format!("{base}/{name}")))?;
    }
    let moved = write_file(
        &format!("{base}/daemon/cgroup.procs"),
        &sys::pid().to_string(),
    );
    lines.push(format!("move self to daemon leaf: {}", word(moved)));
    let group = format!("{base}/box-1");
    let cgroup = sys::open(&group, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let namespaces = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID;
    let ways = [
        (0, "clone3(PIDFD|INTO_CGROUP)"),
        (
            u64::from(namespaces.unsigned_abs()),
            "clone3(PIDFD|INTO_CGROUP|NEWUSER|NEWNS|NEWPID)",
        ),
    ];
    for (flags, label) in ways {
        let (report_read, report_write) = sys::pipe()?;
        let (pid, pidfd) = match exec_sys::clone_with_pidfd(flags, cgroup) {
            Ok(born) => born,
            Err(Errno(code)) => {
                sys::close(report_read);
                sys::close(report_write);
                lines.push(format!("{label}: {}", errno_name(code)));
                continue;
            }
        };
        if pid == 0 {
            let here = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
            sys::write(report_write, here.trim().as_bytes());
            sys::ignore(libc::SIGTERM);
            sys::sleep(Duration::from_secs(30));
            sys::exit_now(0);
        }
        sys::close(report_write);
        let said = String::from_utf8_lossy(&sys::read(report_read, 4096)).into_owned();
        sys::close(report_read);
        let below = cgroup_in(&said)
            .get(own.len()..)
            .filter(|below| !below.is_empty())
            .unwrap_or("/");
        lines.push(format!(
            "{label}: pid {pid}, pidfd {pidfd}, born in {below}"
        ));
        write_file(&format!("{group}/cgroup.kill"), "1")?;
        // A pidfd is readable when the process has exited.
        let ended = sys::readable(pidfd, Duration::from_secs(5));
        sys::wait(pid);
        lines.push(format!(
            "  cgroup.kill: {}",
            if ended {
                "process gone, pidfd readable"
            } else {
                "STILL ALIVE"
            }
        ));
        sys::close(pidfd);
    }
    sys::close(cgroup);
    see_detail(lines)
}

/// Can an unprivileged process build a box root from file descriptors
/// alone: a detached tmpfs, binds cloned from open directories, targets
/// resolved inside the new root, then a pivot? And are a clone's flags
/// locked?
fn fd_built_root() -> Found {
    let directory = libc::O_PATH | libc::O_DIRECTORY;
    let both_empty = MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH;
    let mut lines = Vec::new();
    become_namespace_user(0)?;
    let _ = sys::unshare(libc::CLONE_NEWNS);
    sys::make_every_mount_private()?;
    lines.push("unshare + private /: ok".to_owned());

    let context = sys::fsopen("tmpfs", FS_CLOEXEC)?;
    sys::fsconfig_string(context, "mode", "0755")?;
    sys::fsconfig_create(context)?;
    let root = sys::fsmount(context, FS_CLOEXEC, 0)?;
    lines.push(format!("fsopen/fsmount tmpfs: detached root fd {root}"));
    for name in ["usr", "proc", "etc", "old"] {
        mounts_sys::make_directory_at(root, name, 0o755)?;
    }
    lines.push("mkdirat inside the detached root: ok".to_owned());

    let source = sys::open("/usr", directory)?;
    let clone = sys::open_tree(
        source,
        "",
        OPEN_TREE_CLONE | AT_EMPTY_PATH | AT_RECURSIVE | OPEN_TREE_CLOEXEC,
    )?;
    lines.push(format!(
        "open_tree(fd of /usr, AT_EMPTY_PATH|CLONE): fd {clone} (bind from an open directory, no path)"
    ));
    let read_only = mounts_sys::set_mount_attributes(
        clone,
        AT_EMPTY_PATH | AT_RECURSIVE,
        MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID,
        0,
    );
    lines.push(format!(
        "mount_setattr(clone, RDONLY|NOSUID) before attaching: {}",
        word(read_only)
    ));

    let usr_target = mounts_sys::open_at(root, "usr", directory)?;
    let onto_detached = word(sys::move_mount(clone, "", usr_target, "", both_empty));
    lines.push(format!(
        "move_mount(clone -> fd of <detached root>/usr): {onto_detached}"
    ));

    let staging = network_sys::mkdtemp("/tmp/tmpXXXXXX")?;
    let staged = sys::move_mount(root, "", libc::AT_FDCWD, &staging, MOVE_MOUNT_F_EMPTY_PATH);
    lines.push(format!(
        "move_mount(detached root -> staging dir): {}",
        word(staged)
    ));
    let usr = format!("{staging}/usr");
    if onto_detached != "ok" {
        let attached_usr = sys::open(&usr, directory)?;
        let attached = sys::move_mount(clone, "", attached_usr, "", both_empty);
        lines.push(format!(
            "  then move_mount(clone -> fd of <attached root>/usr): {}",
            word(attached)
        ));
    }
    let written = sys::open_with_mode(&format!("{usr}/x"), libc::O_CREAT | libc::O_WRONLY, 0o777)
        .map(sys::close);
    lines.push(format!("the bind is read-only: write -> {}", word(written)));
    let usr_mount = sys::open(&usr, directory)?;
    let cleared = mounts_sys::set_mount_attributes(usr_mount, AT_EMPTY_PATH, 0, MOUNT_ATTR_RDONLY);
    lines.push(format!(
        "clearing RDONLY on our own bind afterwards (we set it, so not locked): {}",
        word(cleared)
    ));

    io(std::env::set_current_dir(&staging))?;
    lines.push(format!(
        "pivot_root(., old): {}",
        word(experiments_sys::pivot_root(".", "old"))
    ));
    io(std::env::set_current_dir("/"))?;
    lines.push(format!(
        "umount old root (detach): {}",
        word(mounts_sys::unmount_lazily("/old"))
    ));
    let mut names: Vec<String> = io(std::fs::read_dir("/"))?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .map(|name| format!("'{name}'"))
        .collect();
    names.sort();
    lines.push(format!(
        "inside the new root: / holds [{}]; /usr/bin exists: {}",
        names.join(", "),
        truth(std::path::Path::new("/usr/bin").is_dir())
    ));
    see_detail(lines)
}

/// Does openat2 keep a target inside a root when the box planted links?
fn openat2_containment() -> Found {
    let directory = groups_sys::temporary_directory_named("tmp")?;
    let found = contained_under(&directory);
    let _ = std::fs::remove_dir_all(&directory);
    found
}

fn contained_under(directory: &std::path::Path) -> Found {
    let root_path = directory.join("root");
    let user = root_path.join("home/user");
    io(std::fs::create_dir_all(&user))?;
    io(std::fs::create_dir_all(root_path.join("etc")))?;
    io(std::fs::write(root_path.join("etc/inside"), "in"))?;
    io(std::fs::write(directory.join("outside"), "out"))?;
    io(std::os::unix::fs::symlink("/etc", user.join("abs-link")))?;
    io(std::os::unix::fs::symlink(
        "../../../outside",
        user.join("up-link"),
    ))?;
    let root_text = root_path.to_str().ok_or(Errno(libc::EINVAL))?;
    let above = directory.to_str().ok_or(Errno(libc::EINVAL))?;
    let root = sys::open(root_text, libc::O_PATH | libc::O_DIRECTORY)?;
    let links_refused = RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS;
    let cases = [
        ("home/user", links_refused, "plain path, no links"),
        (
            "home/user/abs-link/inside",
            links_refused,
            "absolute link, links refused",
        ),
        (
            "home/user/abs-link/inside",
            RESOLVE_IN_ROOT,
            "absolute link, resolved inside the root",
        ),
        (
            "home/user/up-link",
            RESOLVE_IN_ROOT,
            "link climbing out with .., resolved inside the root",
        ),
        (
            "home/user/up-link",
            RESOLVE_BENEATH,
            "link climbing out with .., BENEATH",
        ),
        (
            "../outside",
            RESOLVE_BENEATH,
            "plain .. out of the root, BENEATH",
        ),
        (
            "../outside",
            RESOLVE_IN_ROOT,
            "plain .. out of the root, IN_ROOT (clamped at the root)",
        ),
    ];
    let mut lines = Vec::new();
    for (path, resolve, what) in cases {
        let opened =
            mounts_sys::openat2(root, path, u64::from(libc::O_PATH.unsigned_abs()), resolve)
                .and_then(|fd| {
                    let place = io(std::fs::read_link(format!("/proc/self/fd/{fd}")));
                    sys::close(fd);
                    place
                });
        lines.push(match opened {
            Ok(place) => {
                let place = place.to_string_lossy();
                format!(
                    "{what}: opened {} ({})",
                    place.get(above.len()..).unwrap_or(""),
                    if place.starts_with(root_text) {
                        "inside"
                    } else {
                        "OUTSIDE"
                    }
                )
            }
            Err(Errno(code)) => format!("{what}: {}", errno_name(code)),
        });
    }
    sys::close(root);
    see_detail(lines)
}

/// Runs one experiment in a child, so what it does to itself ends with it:
/// what the child wrote, nothing if it wrote nothing in 90 s.
fn run_isolated(experiment: fn() -> Found) -> String {
    let Ok((read_end, write_end)) = sys::pipe() else {
        return "ERROR the experiment could not be started".to_owned();
    };
    let child = match sys::fork() {
        Ok(child) => child,
        Err(why) => return format!("ERROR fork: {why}"),
    };
    if child == 0 {
        sys::close(read_end);
        let said = match experiment() {
            Ok((answer, lines)) => format!("{answer}\n{}", lines.join("\n")),
            Err(why) => format!("ERROR {why}"),
        };
        sys::write(write_end, said.as_bytes());
        sys::exit_now(0);
    }
    sys::close(write_end);
    // One write carries the whole result. A process the experiment left
    // behind may still hold the pipe, so its close is not waited for.
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut data = Vec::new();
    loop {
        if sys::readable(read_end, Duration::from_secs(1)) {
            data = sys::read(read_end, 1 << 20);
            break;
        }
        if Instant::now() >= deadline {
            sys::kill(child, libc::SIGKILL);
            break;
        }
    }
    sys::close(read_end);
    sys::wait(child);
    String::from_utf8_lossy(&data).into_owned()
}

/// Runs the experiments named, or all but the one that needs a delegated
/// cgroup. `None` if a name is not an experiment's.
pub fn run(names: &[String]) -> Option<std::process::ExitCode> {
    use std::io::Write as _;
    let chosen: Vec<Experiment> = if names.is_empty() {
        EXPERIMENTS
            .iter()
            .filter(|(name, _)| *name != ONLY_WHEN_NAMED)
            .copied()
            .collect()
    } else {
        names
            .iter()
            .map(|wanted| EXPERIMENTS.iter().find(|(name, _)| name == wanted).copied())
            .collect::<Option<_>>()?
    };
    let mut out = std::io::stdout();
    let (release, _) = sys::kernel();
    let _ = writeln!(out, "KERNEL {release} uid={}", sys::euid());
    for (name, experiment) in chosen {
        let said = run_isolated(experiment);
        let (answer, detail) = said.split_once('\n').unwrap_or((&said, ""));
        let _ = writeln!(out, "EXPT {name} {answer}");
        for line in detail.lines() {
            let _ = writeln!(out, "    {line}");
        }
        let _ = out.flush();
    }
    Some(std::process::ExitCode::SUCCESS)
}
