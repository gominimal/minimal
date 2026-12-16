//! Boots a real microVM through a clean restart cycle and a SIGKILL of the VMM, and checks that
//! `status` repairs the stale record to Stopped and the next `run --detach` boots.
//!
//! The SIGTERM to SIGKILL escalation in `cmd/stop.rs` is not covered. It needs a guest that
//! ignores SIGTERM.
//!
//! Gated like `resource_vm_integration`: libkrun, `#[ignore]`, `MINVMD_E2E=1` and the three
//! image env vars.

#![cfg(minvmd_libkrun)]

mod common;

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serial_test::serial;

/// `MINVMD_BIN` when set, for CI's split build and test runners.
fn minvmd_bin() -> OsString {
    std::env::var_os("MINVMD_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_minvmd").into())
}

/// Isolated state dir under `/tmp`: macOS's `$TMPDIR` is deep enough that a
/// host socket beneath a default tempdir would overflow `sun_path` (104).
fn short_state_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("mnl")
        .tempdir_in("/tmp")
        .expect("creating isolated state dir")
}

/// A subprocess that overruns this cap means a wedged daemon. `Command::output()` would block
/// forever there, so `minvmd` polls `try_wait` and kills the child past the deadline. Output is
/// small, so reading it after exit cannot fill the pipe.
const SUBPROC_TIMEOUT: Duration = Duration::from_secs(120);

fn minvmd(state: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(minvmd_bin())
        .args(args)
        .env("HOME", state)
        .env("XDG_STATE_HOME", state)
        .env_remove("MINVMD_VM_RAM_MIB")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning minvmd");
    let deadline = Instant::now() + SUBPROC_TIMEOUT;
    loop {
        if child.try_wait().expect("polling minvmd").is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("minvmd {args:?} did not exit within {SUBPROC_TIMEOUT:?} (wedged daemon?)");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().expect("collecting minvmd output")
}

fn json(out: &Output) -> serde_json_lenient::Value {
    serde_json_lenient::from_slice(&out.stdout).unwrap_or(serde_json_lenient::Value::Null)
}

/// Boots detached and polls until Running. Returns the status JSON, which carries `vmm_pid`.
fn boot_to_running(sd: &Path) -> serde_json_lenient::Value {
    let run = minvmd(sd, &["run", "--detach", "--timeout", "60"]);
    assert!(
        run.status.success(),
        "run --detach failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    // `run --detach` returns once the host UDS accepts, slightly ahead of Starting to Running.
    // The deadline allows a slow cold boot on the mac lane.
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let v = json(&minvmd(sd, &["status", "--json"]));
        if v["state"] == "running" && v["vmm_pid"].is_number() {
            return v;
        }
        assert!(
            Instant::now() < deadline,
            "VM never reached Running; last status: {v}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn poll_until_stopped(sd: &Path, deadline: Duration) {
    let end = Instant::now() + deadline;
    loop {
        let v = json(&minvmd(sd, &["status", "--json"]));
        if v["state"] == "stopped" {
            return;
        }
        assert!(
            Instant::now() < end,
            "state never converged to Stopped; last status: {v}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Uses `/bin/kill` to avoid a libc dev-dependency. SIGKILL because a VMM inside
/// `krun_start_enter` ignores SIGTERM.
fn kill9(pid: i64) {
    let _ = Command::new("kill").arg("-9").arg(pid.to_string()).status();
}

#[test]
#[serial]
#[ignore = "gated MINVMD_E2E=1; requires libkrun + kernel/rootfs/initramfs"]
fn supervised_restart_cycle_and_dirty_kill_repair() {
    if !common::e2e() {
        common::skip_or_fail("supervision_integration", "MINVMD_E2E != 1");
        return;
    }
    for var in [
        "MINVMD_KERNEL_PATH",
        "MINVMD_ROOTFS_PATH",
        "MINVMD_INITRAMFS",
    ] {
        assert!(
            std::env::var(var).is_ok(),
            "supervision_integration: {var} must be set when MINVMD_E2E=1"
        );
    }

    let state = short_state_dir();
    let sd = state.path();

    // Stops the detached daemon even if an assertion panics.
    struct Stopper<'a>(&'a Path);
    impl Drop for Stopper<'_> {
        fn drop(&mut self) {
            let _ = minvmd(self.0, &["stop"]);
        }
    }
    let _stopper = Stopper(sd);

    boot_to_running(sd);
    let stop1 = minvmd(sd, &["stop"]);
    assert!(
        stop1.status.success(),
        "first stop failed: {}",
        String::from_utf8_lossy(&stop1.stderr)
    );
    let after1 = json(&minvmd(sd, &["status", "--json"]));
    assert_eq!(
        after1["state"], "stopped",
        "status after first stop: {after1}"
    );

    let running = boot_to_running(sd);
    let vmm_pid = running["vmm_pid"]
        .as_i64()
        .unwrap_or_else(|| panic!("running status missing numeric vmm_pid: {running}"));
    kill9(vmm_pid);

    // The record still says Running with a dead pid. Either the supervisor's own cleanup or
    // `read_repaired` converges it to Stopped.
    poll_until_stopped(sd, Duration::from_secs(30));

    boot_to_running(sd);
    let stop3 = minvmd(sd, &["stop"]);
    assert!(
        stop3.status.success(),
        "final stop failed: {}",
        String::from_utf8_lossy(&stop3.stderr)
    );
    let after3 = json(&minvmd(sd, &["status", "--json"]));
    assert_eq!(
        after3["state"], "stopped",
        "status after final stop: {after3}"
    );
}
