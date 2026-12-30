//! libkrun FFI bring-up smoke test, run through the `krun_smoke_child` helper binary.
//!
//! Runs only on macOS with `--include-ignored` and `MINVMD_E2E=1`. Setting both
//! `MINVMD_KERNEL_PATH` and `MINVMD_ROOTFS_PATH` also makes the child call `start_enter`.

#![cfg(target_os = "macos")]

mod common;

use std::process::Command;

/// Markers the helper must print before any branch.
const BRING_UP_MARKERS: &[&str] = &[
    "STAGE: create_ctx ok",
    "STAGE: set_vm_config ok",
    "STAGE: set_exec ok",
];

#[test]
#[ignore = "gated MINVMD_E2E=1; requires Mac with libkrun"]
fn krun_smoke_bring_up() {
    if !common::e2e() {
        common::skip_or_fail("krun_smoke", "MINVMD_E2E != 1");
        return;
    }

    // The compile-time `CARGO_BIN_EXE_krun_smoke_child` path only exists on the machine that built
    // the helper. A nextest archive replayed elsewhere publishes the extracted helper as
    // `NEXTEST_BIN_EXE_krun_smoke_child`.
    let exe = std::env::var_os("NEXTEST_BIN_EXE_krun_smoke_child")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_krun_smoke_child").into());
    let output = Command::new(exe)
        .output()
        .expect("spawning krun_smoke_child helper binary");

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    eprintln!("--- child stdout ---\n{stdout}\n--- child stderr ---\n{stderr}");

    let code = output
        .status
        .code()
        .expect("child must exit with a code, not a signal");

    for marker in BRING_UP_MARKERS {
        assert!(
            stderr.contains(marker),
            "missing bring-up marker {marker:?} in child stderr (exit code {code})\n--- stderr ---\n{stderr}",
        );
    }

    let kernel_set = std::env::var("MINVMD_KERNEL_PATH").is_ok();
    let rootfs_set = std::env::var("MINVMD_ROOTFS_PATH").is_ok();

    if kernel_set && rootfs_set {
        assert!(
            stderr.contains("STAGE: start_enter"),
            "missing start_enter marker (full path)\n--- stderr ---\n{stderr}",
        );
        assert!(
            matches!(code, 0 | 2 | 125 | 126 | 127),
            "unexpected child exit code {code} on full path; expected 0 | 2 | 125 | 126 | 127",
        );
    } else {
        assert!(
            stderr.contains("STAGE: skip_start_enter"),
            "missing skip_start_enter marker (bring-up path)\n--- stderr ---\n{stderr}",
        );
        assert_eq!(
            code, 0,
            "bring-up path must exit 0; got {code}\n--- stderr ---\n{stderr}",
        );
    }
}
