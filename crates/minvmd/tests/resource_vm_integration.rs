//! Boots a real microVM and checks that a `config set --ram` persisted before boot is reported by
//! the running VM's `status --json`, along with its resource `metrics`.
//!
//! Gated like `boot_integration`: libkrun, `#[ignore]`, `MINVMD_E2E=1` and the three image env
//! vars.

#![cfg(minvmd_libkrun)]

mod common;

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Output};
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

/// `MINVMD_VM_RAM_MIB` is cleared so an ambient override cannot mask the persisted config.
fn minvmd(state: &Path, args: &[&str]) -> Output {
    Command::new(minvmd_bin())
        .args(args)
        .env("HOME", state)
        .env("XDG_STATE_HOME", state)
        .env_remove("MINVMD_VM_RAM_MIB")
        .output()
        .expect("spawning minvmd")
}

fn json(out: &Output) -> serde_json_lenient::Value {
    serde_json_lenient::from_slice(&out.stdout).unwrap_or(serde_json_lenient::Value::Null)
}

#[test]
#[serial]
#[ignore = "gated MINVMD_E2E=1; requires libkrun + kernel/rootfs/initramfs"]
fn resource_metrics_and_config_consumed_at_boot() {
    if !common::e2e() {
        common::skip_or_fail("resource_vm_integration", "MINVMD_E2E != 1");
        return;
    }
    for var in [
        "MINVMD_KERNEL_PATH",
        "MINVMD_ROOTFS_PATH",
        "MINVMD_INITRAMFS",
    ] {
        assert!(
            std::env::var(var).is_ok(),
            "resource_vm_integration: {var} must be set when MINVMD_E2E=1"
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

    // 3072 MiB is below the x86_64 MMIO hole and differs from the arch defaults (2048 x86_64,
    // 4096 aarch64), so a running report of it proves the persisted value was used.
    let set = minvmd(sd, &["config", "set", "--ram", "3GB"]);
    assert!(
        set.status.success(),
        "config set failed: {}",
        String::from_utf8_lossy(&set.stderr)
    );
    let show = json(&minvmd(sd, &["config", "show", "--json"]));
    assert_eq!(show["ram_mib"], 3072, "config show: {show}");
    assert_eq!(show["ram_mib_source"], "config", "config show: {show}");

    let run = minvmd(sd, &["run", "--detach", "--timeout", "60"]);
    assert!(
        run.status.success(),
        "run --detach failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    // `run --detach` returns once the state is Running, the alive lock is held and the host UDS
    // accepts. The deadline allows a slow cold boot on the mac lane.
    let deadline = Instant::now() + Duration::from_secs(90);
    let status = loop {
        let v = json(&minvmd(sd, &["status", "--json"]));
        if v["state"] == "running" && v["vmm_pid"].is_number() {
            break v;
        }
        assert!(
            Instant::now() < deadline,
            "VM never reached Running; last status: {v}"
        );
        std::thread::sleep(Duration::from_millis(200));
    };

    // cpu_percent and the disk counters can be 0 on an idle VM, so they must only be numeric. A
    // live VMM process always has resident_bytes > 0.
    assert_eq!(
        status["ram_mib"], 3072,
        "running VM must report the persisted ram_mib: {status}"
    );
    assert!(status["vcpus"].is_number(), "vcpus: {status}");
    let m = &status["metrics"];
    assert!(
        m.is_object(),
        "metrics must be an object while running: {status}"
    );
    assert!(m["cpu_percent"].is_number(), "cpu_percent: {status}");
    assert!(
        m["resident_bytes"].as_u64().is_some_and(|b| b > 0),
        "resident_bytes must be > 0: {status}"
    );
    assert!(
        m["disk_read_bytes"].is_number(),
        "disk_read_bytes: {status}"
    );
    assert!(
        m["disk_written_bytes"].is_number(),
        "disk_written_bytes: {status}"
    );

    let stop = minvmd(sd, &["stop"]);
    assert!(
        stop.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    let after = json(&minvmd(sd, &["status", "--json"]));
    assert_eq!(after["state"], "stopped", "status after stop: {after}");
}
