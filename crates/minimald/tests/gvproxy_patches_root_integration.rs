//! The switch's carried patches keep the fixes they add: `scripts/build-gvproxy.sh --test-patches`
//! runs every Go test in `vendor/gvproxy/patches/` on the patched source.
//!
//! It needs no root. The `_root_integration` suffix puts it in the `minimald-root-integration`
//! job, which a change under `vendor/gvproxy/` starts and which already builds the switch from
//! source. It fetches that source and a Go toolchain, so it runs only with `MINIMALD_NETNS_TEST`
//! set, as that job sets it, and `just test-ignored` needs no network for it. Locally:
//! `just gvproxy-test-patches`, or `just test-root-integration` for the whole lane.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

#[test]
#[ignore = "fetches the switch's source and a Go toolchain; run by just test-root-integration"]
fn the_go_tests_the_switch_patches_add_pass() {
    if std::env::var_os("MINIMALD_NETNS_TEST").is_none() {
        eprintln!("skipping: MINIMALD_NETNS_TEST is not set");
        return;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/build-gvproxy.sh");
    let out = Command::new("bash")
        .arg(&script)
        .arg("--test-patches")
        .output()
        .expect("running scripts/build-gvproxy.sh");
    assert!(
        out.status.success(),
        "scripts/build-gvproxy.sh --test-patches: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}
