//! Proof that a process injected into a session's sandbox lands in all of the sandbox's
//! namespaces, the PID namespace included.
//!
//! hakoniwa's `Child::id()` is the container supervisor, which never entered the PID namespace it
//! created. Joining namespaces off that PID leaves a process in the host's PID namespace.
//!
//! The container is built as `sandbox::new_container` builds one, with network isolation only
//! when a test asks for it.
//!
//! The proofs are `#[ignore]` and return early unless `MINIMALD_NSENTER_TEST` is set. They need
//! unprivileged user namespaces, `CONFIG_PROC_CHILDREN`, `setns` pidfd support (Linux 5.8+), and
//! util-linux's `ipcmk` and `ipcs` on the host:
//! `MINIMALD_NSENTER_TEST=1 cargo test -p minimald --test nsenter_integration -- --include-ignored`
//!
//! The CI lane ci-linux-native runs them through `scripts/native-root-integration.sh`, the two
//! that need root under sudo.
//!
//! The leaf-join proofs at the end run ungated: the shim refuses before it joins any namespace.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::path::PathBuf;

use minimald::nsenter::{Injection, session_leader_pid};

fn gated() -> bool {
    if std::env::var_os("MINIMALD_NSENTER_TEST").is_some() {
        return true;
    }
    eprintln!("skipping nsenter proof: MINIMALD_NSENTER_TEST not set");
    false
}

fn shim() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_minimald"))
}

fn sandbox(isolate_network: bool) -> hakoniwa::Child {
    let mut container = hakoniwa::Container::new();
    container
        .rootfs("/")
        .expect("bind-mounting the host rootfs")
        // The box uid and gid, mapped as `new_container` maps them: the shim
        // takes them on before it execs, which fails with EINVAL in a user
        // namespace that does not map them.
        .uidmap(sandbox::config::BOX_UID)
        .gidmap(sandbox::config::BOX_GID)
        .devfsmount("/dev")
        .tmpfsmount("/tmp")
        .unshare(hakoniwa::Namespace::Cgroup)
        .unshare(hakoniwa::Namespace::Ipc)
        .unshare(hakoniwa::Namespace::Uts);
    if isolate_network {
        container.unshare(hakoniwa::Namespace::Network);
    }
    // No `Runctl::NewSession`: a real session claims the PTY as its controlling
    // terminal, and there is no TTY on this pipe to claim.

    let mut command = container.command("/bin/sleep");
    command
        .args(["60"])
        .stdout(hakoniwa::Stdio::piped())
        .stderr(hakoniwa::Stdio::piped());
    command.spawn().expect("spawning the sandboxed program")
}

fn ns_of(pid: u32, kind: &str) -> String {
    std::fs::read_link(format!("/proc/{pid}/ns/{kind}"))
        .unwrap_or_else(|e| panic!("reading /proc/{pid}/ns/{kind}: {e}"))
        .to_string_lossy()
        .into_owned()
}

#[test]
#[ignore = "unshares namespaces; gated on MINIMALD_NSENTER_TEST"]
fn injected_process_joins_every_namespace() {
    if !gated() {
        return;
    }

    let mut sandboxed = sandbox(false);
    let supervisor = sandboxed.id();
    let leader = session_leader_pid(supervisor).expect("resolving the session program's pid");

    // `/tmp` stands in for a session's `/workbench`: hakoniwa's tmpfs there exists only inside the
    // sandbox's mount namespace.
    let output = Injection::new(
        leader,
        "/bin/sh",
        [
            "-c",
            "readlink /proc/self/ns/pid; readlink /proc/self/ns/mnt; echo $$; pwd; echo \"$SESSION_MARKER\"",
        ],
    )
    .with_shim(shim())
    .with_cwd("/tmp")
    .with_env(BTreeMap::from([(
        "SESSION_MARKER".to_string(),
        "from-the-session".to_string(),
    )]))
    .command()
    .expect("building the injected command")
    .output()
    .expect("running the injected command");

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let reported: Vec<&str> = stdout.lines().collect();

    let leader_pid_ns = ns_of(leader, "pid");
    let leader_mnt_ns = ns_of(leader, "mnt");
    let supervisor_pid_ns = ns_of(supervisor, "pid");
    let own_pid_ns = ns_of(std::process::id(), "pid");

    let _ = sandboxed.kill();
    let _ = sandboxed.wait();

    assert!(
        output.status.success(),
        "injected command failed: {:?}\nstdout: {stdout}\nstderr: {stderr}",
        output.status
    );
    let [pid_ns, mnt_ns, inner_pid, cwd, marker] = reported.as_slice() else {
        panic!("expected five lines from the injected process, got {reported:?} (stderr: {stderr})")
    };

    assert_eq!(
        *pid_ns, leader_pid_ns,
        "injected process is not in the session's PID namespace"
    );
    assert_eq!(
        *mnt_ns, leader_mnt_ns,
        "injected process is not in the session's mount namespace"
    );

    // The claim this whole module exists for: joining off the supervisor's PID
    // would have left the process in the host's PID namespace.
    assert_eq!(
        supervisor_pid_ns, own_pid_ns,
        "the container supervisor was expected to share our PID namespace"
    );
    assert_ne!(
        *pid_ns, supervisor_pid_ns,
        "the session's PID namespace must differ from the supervisor's"
    );

    assert_eq!(*cwd, "/tmp", "injected process did not start in `with_cwd`");
    assert_eq!(
        *marker, "from-the-session",
        "injected process did not get `with_env`"
    );

    let inner: u32 = inner_pid.parse().expect("the shell reported its pid");
    assert!(
        inner < 1024,
        "expected a namespace-local pid, got {inner} (looks like a host pid)"
    );
}

/// A network-isolated session needs the joined set widened to the network namespace. The `HostNet`
/// case, where joining it would fail with EPERM, is covered by
/// `injected_process_joins_every_namespace`.
#[test]
#[ignore = "unshares namespaces; gated on MINIMALD_NSENTER_TEST"]
fn injected_process_joins_an_isolated_network_namespace() {
    if !gated() {
        return;
    }

    let mut sandboxed = sandbox(true);
    let leader = session_leader_pid(sandboxed.id()).expect("resolving the session program's pid");

    let output = Injection::new(leader, "/bin/sh", ["-c", "readlink /proc/self/ns/net"])
        .with_shim(shim())
        .command()
        .expect("building the injected command")
        .output()
        .expect("running the injected command");

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let leader_net_ns = ns_of(leader, "net");
    let own_net_ns = ns_of(std::process::id(), "net");

    let _ = sandboxed.kill();
    let _ = sandboxed.wait();

    assert!(
        output.status.success(),
        "injected command failed: {:?}\nstderr: {stderr}",
        output.status
    );
    assert_eq!(
        stdout, leader_net_ns,
        "injected process is not in the session's network namespace"
    );
    assert_ne!(
        leader_net_ns, own_net_ns,
        "this sandbox was supposed to have its own network namespace"
    );
}

/// `[` is a builtin, so each probe reads the shell's own table and the walk
/// opens nothing itself.
const HELD_FDS: &str =
    "n=0; while [ $n -lt 1024 ]; do [ -e /proc/self/fd/$n ] && echo $n; n=$((n+1)); done";

#[test]
#[ignore = "unshares namespaces; gated on MINIMALD_NSENTER_TEST"]
fn injected_process_holds_only_its_standard_streams() {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    if !gated() {
        return;
    }

    let mut sandboxed = sandbox(false);
    let leader = session_leader_pid(sandboxed.id()).expect("resolving the session program's pid");

    let null = std::fs::File::open("/dev/null").expect("opening /dev/null");
    // SAFETY: `F_DUPFD` copies a descriptor this test owns; the copy does not
    // carry close-on-exec.
    let raw = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD, 64) };
    assert!(raw >= 64, "F_DUPFD: {}", std::io::Error::last_os_error());
    // SAFETY: `raw` is the new descriptor `fcntl` just returned.
    let held = unsafe { OwnedFd::from_raw_fd(raw) };

    let report = |output: std::process::Output| {
        assert!(
            output.status.success(),
            "the walk failed: {:?}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| line.parse::<i32>().expect("a descriptor number"))
            .collect::<Vec<_>>()
    };
    // The control: a child this process starts directly holds the descriptor,
    // so the walk can see one.
    let direct = report(
        std::process::Command::new("/bin/sh")
            .args(["-c", HELD_FDS])
            .output()
            .expect("running the walk directly"),
    );
    let injected = report(
        Injection::new(leader, "/bin/sh", ["-c", HELD_FDS])
            .with_shim(shim())
            .command()
            .expect("building the injected command")
            .output()
            .expect("running the injected command"),
    );

    let _ = sandboxed.kill();
    let _ = sandboxed.wait();
    drop(held);

    assert!(
        direct.contains(&raw),
        "the control child must hold fd {raw}, got {direct:?}"
    );
    assert_eq!(
        injected,
        [0, 1, 2],
        "an injected process must hold its standard streams and nothing else"
    );
}

#[test]
#[ignore = "unshares namespaces; gated on MINIMALD_NSENTER_TEST"]
fn injected_process_joins_the_sessions_ipc_namespace() {
    if !gated() {
        return;
    }

    let mut sandboxed = sandbox(false);
    let leader = session_leader_pid(sandboxed.id()).expect("resolving the session program's pid");

    let run = |script: &str| {
        let output = Injection::new(leader, "/bin/sh", ["-c", script])
            .with_shim(shim())
            .command()
            .expect("building the injected command")
            .output()
            .expect("running the injected command");
        assert!(
            output.status.success(),
            "injected `{script}` failed: {:?}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    };
    let injected_ipc_ns = run("readlink /proc/self/ns/ipc");
    // The session's IPC namespace starts empty, so the one queue the first
    // injection makes is the only one the second can list.
    run("ipcmk -Q");
    let queues = run("ipcs -q");
    let leader_ipc_ns = ns_of(leader, "ipc");
    let own_ipc_ns = ns_of(std::process::id(), "ipc");

    let _ = sandboxed.kill();
    let _ = sandboxed.wait();

    assert_eq!(
        injected_ipc_ns, leader_ipc_ns,
        "injected process is not in the session's IPC namespace"
    );
    assert_ne!(
        leader_ipc_ns, own_ipc_ns,
        "the session was supposed to have its own IPC namespace"
    );
    assert_eq!(
        queues.lines().filter(|line| line.starts_with("0x")).count(),
        1,
        "an injected process must see the queue an earlier injection made in \
         the session, and nothing else: {queues}"
    );
}

#[test]
#[ignore = "unshares namespaces; gated on MINIMALD_NSENTER_TEST"]
fn injected_exit_status_reaches_the_caller() {
    if !gated() {
        return;
    }

    let mut sandboxed = sandbox(false);
    let leader = session_leader_pid(sandboxed.id()).expect("resolving the session program's pid");

    let status = Injection::new(leader, "/bin/sh", ["-c", "exit 42"])
        .with_shim(shim())
        .command()
        .expect("building the injected command")
        .status()
        .expect("running the injected command");

    let _ = sandboxed.kill();
    let _ = sandboxed.wait();

    assert_eq!(
        status.code(),
        Some(42),
        "the shim must report the injected program's exit code, not its own"
    );
}

fn still_running(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    // `state` is the field after the parenthesised comm, which can itself
    // contain spaces — split on the last ')' rather than by whitespace.
    let after_comm = stat.rsplit_once(')').map(|(_, rest)| rest).unwrap_or("");
    !after_comm
        .split_whitespace()
        .next()
        .is_some_and(|s| s == "Z")
}

/// The shim is the injected process's parent but sits outside the session's PID namespace, so the
/// namespaces do not make the two die together. If killing the shim left it running, a command
/// whose client dropped its exec channel would keep running in the session.
#[test]
#[ignore = "unshares namespaces; gated on MINIMALD_NSENTER_TEST"]
fn killing_the_shim_kills_the_injected_process() {
    if !gated() {
        return;
    }

    let mut sandboxed = sandbox(false);
    let leader = session_leader_pid(sandboxed.id()).expect("resolving the session program's pid");

    let mut shim = Injection::new(leader, "/bin/sleep", ["120"])
        .with_shim(shim())
        .command()
        .expect("building the injected command")
        .spawn()
        .expect("spawning the injected command");

    // The shim's sole child is the injected process, the same way the container
    // supervisor's sole child is the session program.
    let injected = {
        let mut found = None;
        for _ in 0..100 {
            if let Ok(pid) = session_leader_pid(shim.id()) {
                found = Some(pid);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        found.expect("the shim should have spawned the injected process")
    };
    assert!(still_running(injected), "the injected process should be up");

    shim.kill().expect("killing the shim");
    shim.wait().expect("reaping the shim");

    // The kill is asynchronous on the injected side: the kernel delivers its
    // death signal once the shim is actually gone.
    let mut alive = true;
    for _ in 0..100 {
        if !still_running(injected) {
            alive = false;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let _ = sandboxed.kill();
    let _ = sandboxed.wait();
    assert!(
        !alive,
        "the injected process outlived the shim that was killed"
    );
}

/// A field of `/proc/<pid>/status`.
fn status_field(pid: u32, field: &str) -> String {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_else(|e| panic!("reading the status of {pid}: {e}"));
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .unwrap_or_else(|| panic!("no {field} in the status of {pid}"))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The launch of `argv`, its program by path first, in a box with the
/// first slot's range of ids, as the box launcher makes one under a daemon
/// that runs as root; and the range's base.
fn ranged_launch(argv: &[&str]) -> (u32, boxlaunch::LaunchSpec) {
    use std::ffi::OsStr;

    let (base, len) = boxplan::ids::range_of_slot(0).expect("the first slot has a range");
    let forbidden: Vec<u32> = sandbox::config::BOX_FORBIDDEN_CAPABILITIES
        .iter()
        .map(|capability| capability.number)
        .collect();
    // One instruction: every system call is allowed (`BPF_RET`,
    // `SECCOMP_RET_ALLOW`).
    let allow_all = [boxlaunch::Instruction {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x7fff_0000,
    }];
    let argv: Vec<&OsStr> = argv.iter().map(OsStr::new).collect();
    let spec = boxlaunch::LaunchSpec::new(
        argv[0],
        &argv,
        &[],
        sandbox::config::BOX_UID,
        sandbox::config::BOX_GID,
        boxlaunch::Confinement::new(&forbidden, &allow_all).expect("the confinement"),
    )
    .expect("the launch spec")
    .with_id_range(base, len);
    (base, spec)
}

/// A box with a range of ids, as the box launcher makes one under a daemon
/// that runs as root, does not map the daemon's own id. A process injected
/// into it execs with what the box's own program holds: the box user's ids
/// as the range maps them, no supplementary group, no capability, the
/// box's bounding set and `no_new_privs`. It still dies with its shim,
/// though the id switch cleared the parent-death signal once.
///
/// Root only: no other user has a range of ids to give.
#[test]
#[ignore = "unshares namespaces; gated on MINIMALD_NSENTER_TEST"]
fn an_injection_into_a_box_with_an_id_range_holds_what_the_boxs_program_holds() {
    if !gated() {
        return;
    }
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: only root has a range of ids to give a box");
        return;
    }

    let (base, spec) = ranged_launch(&["/bin/sleep", "60"]);
    let mut launching = boxlaunch::spawn(&spec, boxlaunch::Streams::null().expect("the streams"))
        .expect("spawning the box");
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).expect("driving the launch"),
        boxplan::status::Launch::Started,
        "{events:?}"
    );
    let first = u32::try_from(launching.first_pid().expect("the box has a first process"))
        .expect("a pid is positive");

    let mut shim = Injection::new(first, "/bin/sleep", ["120"])
        .with_shim(shim())
        .command()
        .expect("building the injected command")
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawning the injected command");

    // The shim's child is the injected process once it has exec'd: until
    // then it is a copy of the shim, part way through its credentials.
    let mut injected = None;
    for _ in 0..250 {
        if let Some(pid) = children_of(shim.id()).first().copied()
            && std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|comm| comm.trim() == "sleep")
        {
            injected = Some(pid);
            break;
        }
        if shim.try_wait().expect("polling the shim").is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let Some(injected) = injected else {
        let _ = shim.kill();
        let output = shim.wait_with_output().expect("reaping the shim");
        panic!(
            "the injected program never ran: {:?}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    };

    let box_user = format!("{id} {id} {id} {id}", id = base + sandbox::config::BOX_UID);
    assert_eq!(status_field(injected, "Uid"), box_user);
    assert_eq!(status_field(injected, "Groups"), "");
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(
            u64::from_str_radix(&status_field(injected, set), 16).expect("a capability set"),
            0,
            "{set}"
        );
    }
    for field in [
        "Uid",
        "Gid",
        "Groups",
        "NoNewPrivs",
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapBnd",
        "CapAmb",
    ] {
        assert_eq!(
            status_field(injected, field),
            status_field(first, field),
            "{field}: the injected process and the box's own program"
        );
    }
    assert_eq!(status_field(injected, "Seccomp"), "2");
    assert_eq!(ns_of(injected, "pid"), ns_of(first, "pid"));
    assert_eq!(ns_of(injected, "user"), ns_of(first, "user"));

    shim.kill().expect("killing the shim");
    shim.wait().expect("reaping the shim");
    let mut alive = true;
    for _ in 0..100 {
        if !still_running(injected) {
            alive = false;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    drop(launching);
    assert!(
        !alive,
        "the injected process outlived the shim that was killed"
    );
}

/// The tap of an own-address box under a daemon that builds it itself: made
/// in the daemon's namespace and moved into the box's by the pid of the
/// box's first process, with the commands the daemon runs
/// ([`tap_netns_commands`]). Here the box is the box launcher's, with a
/// range of ids, held at its gate while the tap is moved in. Its program,
/// released after, finds the interface wearing the lease's MAC and address,
/// up, with the default route through the gateway.
///
/// Root only: the commands move an interface between namespaces.
#[test]
#[ignore = "unshares namespaces; gated on MINIMALD_NSENTER_TEST"]
fn the_daemons_tap_is_moved_into_a_held_box_with_an_id_range() {
    use std::io::Read as _;

    use minimald::net::switch::{open_tap, tap_netns_commands};
    use minimald::net::{MacAddr, PtaskLease, SwitchSubnet};

    if !gated() {
        return;
    }
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: only root moves an interface into a box's namespace");
        return;
    }

    let subnet = SwitchSubnet::default();
    let gateway = subnet.gateway().octets();
    let ip = std::net::Ipv4Addr::new(gateway[0], gateway[1], gateway[2], 77);
    let lease = PtaskLease {
        ip,
        mac: MacAddr::for_switch_ip(ip),
        epoch: 0,
    };
    let octets = ip.octets();
    let tap = format!("mtap{}_{}_{}", octets[1], octets[2], octets[3]);

    let script = format!(
        "ip -o link show dev {tap}; ip -4 -o addr show dev {tap}; ip -4 route show default"
    );
    let (_, spec) = ranged_launch(&["/bin/sh", "-c", &script]);
    let spec = spec.with_network(boxlaunch::Network::None).with_held_gate();
    let (streams, ends) = boxlaunch::Streams::pipes().expect("the streams");
    let mut launching = boxlaunch::spawn(&spec, streams).expect("spawning the box");
    let mut events: Vec<String> = Vec::new();
    let reading = launching.drive(&mut events).expect("driving the launch");
    assert!(launching.held_at_its_gate(), "{reading:?} {events:?}");
    let first = u32::try_from(launching.first_pid().expect("the box has a first process"))
        .expect("a pid is positive");

    let _tap_fd = open_tap(&tap).expect("making the tap in this namespace");
    for argv in tap_netns_commands(&tap, first, lease, subnet) {
        let done = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("running the command");
        assert!(
            done.status.success(),
            "{argv:?}: {}",
            String::from_utf8_lossy(&done.stderr)
        );
    }

    launching.release(&mut events);
    let reading = launching.drive(&mut events).expect("driving the launch");
    assert_eq!(reading, boxplan::status::Launch::Started, "{events:?}");
    drop(ends.input);
    let mut said = String::new();
    std::fs::File::from(ends.output)
        .read_to_string(&mut said)
        .expect("reading what the box said");
    drop(launching);

    let mut lines = said.lines();
    let link = lines.next().unwrap_or_default();
    assert!(
        link.contains(&format!("link/ether {}", lease.mac)),
        "the tap does not wear the lease's MAC: {said}"
    );
    assert!(link.contains("UP"), "the tap is not up: {said}");
    let address = lines.next().unwrap_or_default();
    assert!(
        address.contains(&format!("inet {}/{}", lease.ip, subnet.prefix())),
        "the tap does not have the lease's address: {said}"
    );
    let route = lines.next().unwrap_or_default();
    assert!(
        route.contains(&format!("default via {} dev {tap}", subnet.gateway())),
        "the default route is not through the gateway: {said}"
    );
}

/// The fields of `/proc/<pid>/stat` after the parenthesised comm: state,
/// ppid, pgrp, session, tty_nr, tpgid, and the rest. `None` once `pid` is
/// gone.
fn stat_fields(pid: u32) -> Option<Vec<String>> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    Some(rest.split_whitespace().map(str::to_string).collect())
}

fn children_of(pid: u32) -> Vec<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|word| word.parse().ok())
        .collect()
}

/// The injected process leads a new session and takes its stdin PTY as its controlling terminal,
/// so the shim's spawn must not fail on `TIOCSCTTY`. A job-control shell puts a background job in
/// its own process group, and the shim's stop still ends it through the session.
#[test]
#[ignore = "unshares namespaces; gated on MINIMALD_NSENTER_TEST"]
fn tty_exec_pty_is_controlling_terminal_and_a_stop_ends_its_jobs() {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    use std::os::unix::fs::MetadataExt as _;

    if !gated() {
        return;
    }

    let mut sandboxed = sandbox(false);
    let leader = session_leader_pid(sandboxed.id()).expect("resolving the session program's pid");

    let mut master_fd: libc::c_int = -1;
    let mut slave_fd: libc::c_int = -1;
    // SAFETY: `openpty` writes two descriptors into the two out-params. The
    // name, termios and winsize pointers may be null.
    let rc = unsafe {
        libc::openpty(
            &raw mut master_fd,
            &raw mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: `openpty` succeeded, so both descriptors are open and owned
    // by nothing else.
    let (master, slave) = unsafe {
        (
            OwnedFd::from_raw_fd(master_fd),
            OwnedFd::from_raw_fd(slave_fd),
        )
    };
    let slave_rdev = std::fs::File::from(slave.try_clone().unwrap())
        .metadata()
        .unwrap()
        .rdev();

    // The job ignores SIGTERM and SIGHUP, so only the shim's session kill
    // ends it. The master stays open to the end, so no hangup does.
    let mut shim = Injection::new(
        leader,
        "/bin/sh",
        ["-c", "set -m; trap '' TERM HUP; sleep 600 & wait"],
    )
    .with_shim(shim())
    .command()
    .expect("building the injected command")
    .stdin(std::process::Stdio::from(slave.try_clone().unwrap()))
    .stdout(std::process::Stdio::from(slave.try_clone().unwrap()))
    .stderr(std::process::Stdio::from(slave))
    .spawn()
    .expect("spawning the injected command on a tty");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let (shell, job) = loop {
        if let Ok(shell) = session_leader_pid(shim.id())
            && let Some(&job) = children_of(shell).first()
        {
            break (shell, job);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the shim never started the shell and its job"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };

    let shell_stat = stat_fields(shell).expect("the shell runs");
    let job_stat = stat_fields(job).expect("the job runs");
    assert_eq!(
        shell_stat[3],
        shell.to_string(),
        "the shell leads its own session"
    );
    assert_eq!(
        shell_stat[4],
        slave_rdev.to_string(),
        "the PTY is the session's controlling terminal"
    );
    assert_eq!(
        job_stat[3], shell_stat[3],
        "the job is in the shell's session"
    );
    assert_ne!(
        job_stat[2], shell_stat[2],
        "job control put the job in a process group of its own"
    );

    // SAFETY: `kill(2)` has no Rust-side invariants. The shim is unreaped.
    let shim_pid = libc::pid_t::try_from(shim.id()).unwrap();
    assert_eq!(unsafe { libc::kill(shim_pid, libc::SIGTERM) }, 0);
    shim.wait().expect("reaping the shim");

    let deadline = std::time::Instant::now()
        + minimald::nsenter::SHIM_ESCALATION
        + std::time::Duration::from_secs(10);
    let mut alive = true;
    while std::time::Instant::now() < deadline {
        if !still_running(job) {
            alive = false;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    drop(master);
    let _ = sandboxed.kill();
    let _ = sandboxed.wait();
    assert!(
        !alive,
        "the background job outlived the stop of its tty exec"
    );
}

/// Runs `/bin/sh -c 'echo ran'` through the real shim, told to join the classifier leaf `leaf`
/// first. This test process stands as the box: it shares every namespace, so the shim has nothing
/// to unshare and no gate is needed.
fn inject_with_leaf(leaf: &std::path::Path) -> (Option<i32>, String, String) {
    let output = Injection::new(std::process::id(), "/bin/sh", ["-c", "echo ran"])
        .with_shim(shim())
        .with_classifier_leaf(sandbox::config::ClassifierLeaf::new(leaf))
        .command()
        .expect("building the injected command")
        .output()
        .expect("running the injected command");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// A `cgroup.procs` that is a directory stands in for one the kernel refuses. Both a deny-all and
/// an allow-all leaf stop the shim before the program starts, with one line and exit 5, not the 1
/// a failed command leaves with.
#[test]
fn an_injection_that_cannot_join_its_box_leaf_is_refused_for_every_verdict() {
    let tree = tempfile::tempdir().expect("a stand-in classifier tree");
    for verdict in ["deny", "allow"] {
        let dir = tree.path().join("boxes").join(verdict).join("b");
        std::fs::create_dir_all(dir.join("cgroup.procs")).expect("the stand-in leaf");

        let (code, stdout, stderr) = inject_with_leaf(&dir);

        assert_eq!(code, Some(5), "a {verdict} leaf: {stderr}");
        assert_eq!(stdout, "", "the program never ran in a {verdict} box");
        assert!(
            stderr.starts_with(minimald_rpc::exec::INJECTION_UNPLACED_TEXT),
            "a {verdict} leaf: {stderr}"
        );
        assert_eq!(stderr.lines().count(), 1, "one line: {stderr}");
    }
}

#[test]
fn an_injection_whose_box_leaf_is_gone_says_the_box_stopped() {
    let tree = tempfile::tempdir().expect("a stand-in classifier tree");
    let gone = tree.path().join("boxes").join("allow").join("b");

    let (code, stdout, stderr) = inject_with_leaf(&gone);

    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(stdout, "", "the program never ran");
    assert_eq!(stderr, "The box stopped before the command started.\n");
}
