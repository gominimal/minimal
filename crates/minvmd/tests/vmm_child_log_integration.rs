//! Checks where the VMM child writes its log. The kernel image does not exist, so the child fails
//! before it starts a VM. It needs no hypervisor and runs on every lane with VM support.

#![cfg(minvmd_libkrun)]

use std::process::Command;

/// `MINVMD_BIN` when set, for CI's split build and test runners.
fn minvmd_bin() -> std::ffi::OsString {
    std::env::var_os("MINVMD_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_minvmd").into())
}

/// The child inherits `MINVMD_DETACHED` from a detached supervisor.
#[test]
fn a_detached_supervisors_vmm_child_logs_to_stderr() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let image = tmp.path().join("no-such-image");
    let out = Command::new(minvmd_bin())
        .arg("__krun-vmm")
        .env("HOME", tmp.path())
        .env("XDG_STATE_HOME", tmp.path())
        .env(minvmd::DETACHED_ENV, "1")
        .env(minvmd::cmd::MARKER_SOCK_ENV, tmp.path().join("marker.sock"))
        .env("MINVMD_KERNEL_PATH", &image)
        .env("MINVMD_ROOTFS_PATH", &image)
        .env("MINVMD_INITRAMFS", &image)
        .env_remove("RUST_LOG")
        .output()
        .expect("spawning the VMM child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(!out.status.success(), "no VM can start: {stderr}");
    assert!(
        stderr.contains("composed the guest boot line"),
        "the child's records must reach stderr; stdout: {stdout}; stderr: {stderr}"
    );
    assert_eq!(stdout, "");
    let logs = tmp.path().join("minimal/logs");
    assert!(!logs.exists(), "the child must not open {}", logs.display());
}
