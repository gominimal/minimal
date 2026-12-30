//! Boots a VM and waits for the `vm-up` marker, which confirms the guest wrote `READY\n` to the
//! vsock marker port.
//!
//! Needs libkrun, `--include-ignored`, `MINVMD_E2E=1`, and `MINVMD_KERNEL_PATH`,
//! `MINVMD_ROOTFS_PATH` and `MINVMD_INITRAMFS` set.

#![cfg(minvmd_libkrun)]

mod common;

use serial_test::serial;
use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;
/// Isolated `XDG_STATE_HOME` under /tmp: macOS's $TMPDIR is deep enough that
/// `<tempdir>/minimal/providers/local-minvmd0/*.sock` would overflow sun_path (104).
fn short_state_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("mnl")
        .tempdir_in("/tmp")
        .expect("creating isolated state dir")
}

/// `MINVMD_BIN` when set, because the `CARGO_BIN_EXE_minvmd` path does not exist on a runner
/// other than the one that compiled this harness.
fn minvmd_bin() -> std::ffi::OsString {
    std::env::var_os("MINVMD_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_minvmd").into())
}

#[test]
#[serial]
#[ignore = "gated MINVMD_E2E=1; requires Mac with libkrun, kernel, and rootfs"]
fn boot_integration_ready_marker_round_trip() {
    if !common::e2e() {
        common::skip_or_fail("boot_integration", "MINVMD_E2E != 1");
        return;
    }

    for var in &[
        "MINVMD_KERNEL_PATH",
        "MINVMD_ROOTFS_PATH",
        "MINVMD_INITRAMFS",
    ] {
        assert!(
            std::env::var(var).is_ok(),
            "boot_integration: {var} must be set when MINVMD_E2E=1"
        );
    }

    let state_dir = short_state_dir();

    let exe = minvmd_bin();
    let mut child = Command::new(exe)
        .args(["boot", "--foreground"])
        // A `dirs`-based fallback that ignores XDG on macOS must also land in the tempdir.
        .env("HOME", state_dir.path())
        .env("XDG_STATE_HOME", state_dir.path())
        // Its own process group, so teardown reaches the VMM child too; stdin
        // off the terminal, or libkrun's console setup stops the group.
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawning minvmd boot --foreground");

    let stdout = child.stdout.take().expect("child stdout");
    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if line.trim() == "vm-up" {
                let _ = tx.send(true);
                return;
            }
        }
        let _ = tx.send(false);
    });

    let got_vm_up = rx.recv_timeout(Duration::from_secs(10)).unwrap_or(false);

    common::kill_group(&mut child);

    assert!(
        got_vm_up,
        "boot_integration: did not receive 'vm-up' within 10 s; \
         check that the guest rootfs writes READY\\n to vsock port {}",
        minvmd::cmd::VSOCK_MARKER_PORT,
    );
}
