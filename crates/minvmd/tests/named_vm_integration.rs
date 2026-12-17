//! Named VMs: each VM named with `--vm` has its own state directory, socket and daemon under a
//! per-name subdirectory, the default VM's paths are unchanged, and stopping one VM leaves the
//! other running.
//!
//! The tests run on hosts with or without libkrun. They drive the real binary and a real child
//! process that holds the VM's alive lock and is named as `vmm_pid`. The VM lanes replay this
//! harness from a nextest archive on a machine that did not build it, so no path baked at build
//! time exists there and the binary comes from [`minvmd_bin`]'s `MINVMD_BIN`.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use minvmd::lifecycle::Lifecycle;
use minvmd::state::{State, StateDir};
use paths::{DaemonAbsPath, HostKind, SSH_SOCK_FILE};

/// `MINVMD_BIN` when set, because the absolute path baked by `CARGO_BIN_EXE_minvmd` does not exist
/// on the VM lanes' split build/test runners.
fn minvmd_bin() -> std::ffi::OsString {
    std::env::var_os("MINVMD_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_minvmd").into())
}

/// `RUST_LOG` is dropped so the default `info` filter applies and the tests see the info lines
/// every install gets.
fn run_minvmd(base: &Path, args: &[&str]) -> BinRun {
    let out = Command::new(minvmd_bin())
        .arg("--minimal-state-dir")
        .arg(base)
        .args(args)
        .env_remove("RUST_LOG")
        .output()
        .expect("spawning minvmd");
    BinRun {
        status: out.status,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// In the foreground tracing writes to stdout and errors to stderr, so `output` joins them.
struct BinRun {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

impl BinRun {
    fn output(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

fn host_dir(base: &Path, vm: &str) -> PathBuf {
    let base = DaemonAbsPath::try_new(base.to_str().expect("tempdir path is UTF-8"))
        .expect("tempdir path is absolute");
    minvmd::state::host_dir_for(&base, vm)
}

fn base_host_dir(base: &Path) -> PathBuf {
    let base = DaemonAbsPath::try_new(base.to_str().expect("tempdir path is UTF-8"))
        .expect("tempdir path is absolute");
    paths::host_dir(&base, HostKind::Minvmd, 0)
        .as_utf8_path()
        .as_std_path()
        .to_path_buf()
}

/// A `Running` state file whose `vmm_pid` is a real process holding the VM's alive lock alone.
/// Dropping it kills the holder, unless the holder was already reaped and its pid may have been
/// recycled.
struct LiveVm {
    state_dir: StateDir,
    pid: libc::pid_t,
    reaped: Arc<AtomicBool>,
}

fn live_vm(base: &Path, vm: &str) -> LiveVm {
    let state_dir = StateDir::new(host_dir(base, vm)).expect("opening the VM's state dir");
    let lock = state_dir
        .try_acquire_alive_lock()
        .expect("probing the alive lock")
        .expect("a fresh VM's alive lock is free");

    let mut cmd = Command::new("sleep");
    cmd.arg("300");
    lock.inherit_into(&mut cmd);
    let mut child = cmd.spawn().expect("spawning the lock-holding child");
    // Only the child holds the lock, so when `stop` kills it the alive lock reads released.
    drop(lock);

    state_dir
        .write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(child.id()),
            started_at: Some(0),
            ..State::stopped()
        })
        .expect("writing Running state");

    // Reap the holder from a side thread: `stop` polls with kill(pid, 0), which a zombie still
    // answers, so an unreaped holder would ride out stop's whole 5 s SIGTERM window.
    let pid = libc::pid_t::try_from(child.id()).expect("pid fits pid_t");
    let reaped = Arc::new(AtomicBool::new(false));
    {
        let reaped = Arc::clone(&reaped);
        std::thread::spawn(move || {
            let _ = child.wait();
            reaped.store(true, Ordering::Release);
        });
    }

    LiveVm {
        state_dir,
        pid,
        reaped,
    }
}

impl LiveVm {
    fn dir(&self) -> &Path {
        self.state_dir.dir()
    }
}

impl Drop for LiveVm {
    fn drop(&mut self) {
        if self.reaped.load(Ordering::Acquire) {
            return; // already dead and reaped; the pid may have been recycled
        }
        // SAFETY: kill(2) to this process's own child, which is still the pid
        // the state file names.
        unsafe { libc::kill(self.pid, libc::SIGKILL) };
    }
}

#[test]
fn named_vm_has_own_state_socket_daemon() {
    let base = tempfile::tempdir().unwrap();
    let alpha = host_dir(base.path(), "alpha");
    let default = host_dir(base.path(), paths::DEFAULT_VM_NAME);

    let status = run_minvmd(base.path(), &["--vm", "alpha", "status"]);
    assert_eq!(
        status.status.code(),
        Some(1),
        "a never-booted VM is not running: {}",
        status.output()
    );
    assert!(
        alpha.is_dir(),
        "the named VM must own its own state directory"
    );
    assert!(
        !default.join("minvmd.toml").exists(),
        "acting on a named VM must not write the default VM's state"
    );

    assert_ne!(
        alpha.join(SSH_SOCK_FILE),
        default.join(SSH_SOCK_FILE),
        "a named VM's socket must not collide with the default VM's"
    );

    let _alpha_vm = live_vm(base.path(), "alpha");
    let _default_vm = live_vm(base.path(), paths::DEFAULT_VM_NAME);
    assert!(
        _alpha_vm.state_dir.daemon_alive().unwrap(),
        "alpha's daemon must be alive"
    );
    assert!(
        _default_vm.state_dir.daemon_alive().unwrap(),
        "the default VM's daemon must be alive at the same time"
    );
    assert!(
        _alpha_vm
            .state_dir
            .try_acquire_alive_lock()
            .unwrap()
            .is_none(),
        "a second daemon for one VM must still be excluded"
    );

    // The line is logged before the hypervisor is reached, so it appears on a libkrun-less host.
    let start = run_minvmd(base.path(), &["--vm", "alpha", "run"]);
    assert!(
        start.output().contains("starting VM"),
        "a VM start must be logged: {}",
        start.output()
    );
    assert!(
        start.output().contains("vm=alpha")
            && start.output().contains(&alpha.display().to_string()),
        "the start line must name the VM and its state directory: {}",
        start.output()
    );
}

#[test]
fn default_vm_paths_unchanged() {
    let base = tempfile::tempdir().unwrap();
    let state =
        DaemonAbsPath::try_new(base.path().to_str().unwrap()).expect("tempdir path is absolute");
    let default = minvmd::state::host_dir_for(&state, paths::DEFAULT_VM_NAME);

    assert_eq!(
        default,
        paths::host_dir(&state, HostKind::Minvmd, 0)
            .as_utf8_path()
            .as_std_path()
    );
    assert_eq!(minvmd::state::host_dir_for(&state, "default"), default);

    let sd = StateDir::open_existing(default.clone());
    let files = [
        sd.state_path(),
        sd.lock_path(),
        sd.alive_lock_path(),
        sd.dir().join(paths::MINIMALD_LOCK_FILE),
        sd.dir().join(SSH_SOCK_FILE),
        sd.dir().join(paths::KNOWN_HOSTS_FILE),
        sd.dir().join("config.toml"),
        sd.dir().join("data-vol.raw"),
        sd.dir().join("boot.log"),
        sd.dir().join("run.log"),
    ];
    for file in &files {
        assert_eq!(
            file.parent().unwrap(),
            default,
            "the default VM's {} must stay in the provider dir",
            file.display()
        );
    }

    run_minvmd(base.path(), &["status"]);
    assert!(default.is_dir());
    assert!(
        !default.join("default").exists(),
        "`--vm default` must not create a per-name subdirectory"
    );
    run_minvmd(base.path(), &["--vm", "default", "status"]);
    assert!(
        !default.join("default").exists(),
        "the default VM's layout must not change when it is named"
    );
}

#[test]
fn named_vm_under_per_name_subdirectory() {
    let base = tempfile::tempdir().unwrap();

    assert_eq!(
        host_dir(base.path(), "alpha"),
        base_host_dir(base.path()).join("alpha")
    );

    run_minvmd(base.path(), &["--vm", "alpha", "status"]);
    let alpha = base_host_dir(base.path()).join("alpha");
    assert!(
        alpha.is_dir(),
        "the named VM's state must live in {alpha:?}"
    );
    assert!(
        !base_host_dir(base.path()).join("minvmd.toml").exists(),
        "the named VM must not act on the provider dir itself"
    );

    // Each of these would reach outside the host dir or shadow its own entries (`guest`).
    let fresh = tempfile::tempdir().unwrap();
    let over_long = "a".repeat(25);
    for bad in [
        "a/b",
        "..",
        ".",
        "a b",
        "Alpha",
        "guest",
        over_long.as_str(),
    ] {
        let rejected = run_minvmd(fresh.path(), &["--vm", bad, "status"]);
        assert_ne!(
            rejected.status.code(),
            Some(0),
            "`--vm {bad}` must be rejected"
        );
        assert!(
            rejected.stderr.contains("invalid VM name"),
            "the rejection must name the problem: {}",
            rejected.output()
        );
    }
    // Clap reads a separate `--vm <name>` token starting with `-` as flags, so the `=` form is the
    // one that reaches the validator.
    let rejected = run_minvmd(fresh.path(), &["--vm=-alpha", "status"]);
    assert_ne!(
        rejected.status.code(),
        Some(0),
        "`--vm -alpha` must be rejected"
    );
    assert!(
        rejected.stderr.contains("invalid VM name"),
        "the rejection must name the problem: {}",
        rejected.output()
    );
    assert!(
        !fresh.path().join("providers").exists(),
        "a rejected name must not create any directory"
    );
}

#[test]
fn stop_one_vm_leaves_other_running() {
    let base = tempfile::tempdir().unwrap();
    let _alpha = live_vm(base.path(), "alpha");
    let _default = live_vm(base.path(), paths::DEFAULT_VM_NAME);

    let stop = run_minvmd(base.path(), &["--vm", "alpha", "stop"]);
    assert!(
        stop.status.success(),
        "stopping the named VM must succeed: {}",
        stop.output()
    );

    // The one-per-stop line belongs to the witness that observes the VM die (the `run` supervisor
    // or a foreground `boot`). The CLI never emits it, so a supervised stop is not logged twice.
    assert!(
        !stop.output().contains("stopping VM"),
        "the stop CLI must not log the one-per-stop line; the supervisor \
         watching the VMM child exit is its only witness: {}",
        stop.output()
    );

    let noop = run_minvmd(base.path(), &["--vm", "beta", "stop"]);
    assert!(
        noop.status.success(),
        "stopping a never-booted VM must succeed: {}",
        noop.output()
    );
    assert!(
        noop.output().contains("minvmd is not running"),
        "the no-op branch is the one under test: {}",
        noop.output()
    );
    assert!(
        !noop.output().contains("stopping VM"),
        "a no-op stop must not log a stop line: {}",
        noop.output()
    );

    assert!(
        stop.output().contains("connect to minimald at"),
        "the guest shutdown attempt must name the socket it dialed: {}",
        stop.output()
    );
    assert!(
        stop.output()
            .contains(&_alpha.dir().join(SSH_SOCK_FILE).display().to_string()),
        "stopping alpha must dial alpha's socket, not another VM's: {}",
        stop.output()
    );

    assert_eq!(
        _alpha.state_dir.read_state().unwrap().lifecycle,
        Lifecycle::Stopped,
        "the stopped VM's state must be reset"
    );
    assert!(
        !_alpha.state_dir.daemon_alive().unwrap(),
        "the stopped VM's daemon must be down"
    );

    assert_eq!(
        _default.state_dir.read_state().unwrap().lifecycle,
        Lifecycle::Running,
        "stopping one VM must leave the other VM's state alone"
    );
    assert!(
        _default.state_dir.daemon_alive().unwrap(),
        "the other VM's daemon must keep running"
    );
}
