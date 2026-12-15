//! Shellchecks every script under `scripts/` through `scripts/lint-shell.sh`.
//! The test skips with a message when shellcheck is not installed.
//!
//! This is a test and not a workflow step because the installer workflow's shellcheck job lints
//! only the installer scripts. The workspace tests run on any change under `crates/` or
//! `scripts/`, so as a test the check covers every script with no workflow edit.

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root two levels above crates/common")
        .to_path_buf()
}

#[test]
fn all_scripts_pass_shellcheck() {
    if Command::new("shellcheck")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("shellcheck not installed — skipping all_scripts_pass_shellcheck");
        return;
    }

    let root = repo_root();
    let harness = root.join("scripts/lint-shell.sh");
    // shellcheck is on PATH here, so --strict turns a harness that cannot find it into a failure.
    let output = Command::new("bash")
        .arg(&harness)
        .arg("--strict")
        .current_dir(&root)
        .output()
        .expect("failed to run scripts/lint-shell.sh");

    assert!(
        output.status.success(),
        "scripts/lint-shell.sh reported shellcheck findings\n--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
