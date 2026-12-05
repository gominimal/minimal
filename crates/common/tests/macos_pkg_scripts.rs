//! Runs `packaging/macos/pkg/pkg_test.sh`: the macOS package's scripts, on any
//! machine. It reads the postinstall's launchctl and lsof readers against
//! output captured from macOS, removes a staged payload with the uninstaller's
//! removal functions where a link is on the way, and runs `build-pkg.sh`'s
//! signing-team check with stand-ins for macOS's tools. As with
//! `shell_lint.rs`, a test here puts a shell check into the workspace tests
//! without a change to `.github/workflows/`.

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is crates/common; the workspace root is two up.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root two levels above crates/common")
        .to_path_buf()
}

#[test]
fn macos_pkg_scripts_pass_their_tests() {
    let root = repo_root();
    let output = Command::new("sh")
        .arg(root.join("packaging/macos/pkg/pkg_test.sh"))
        .current_dir(&root)
        .output()
        .expect("failed to run packaging/macos/pkg/pkg_test.sh");

    assert!(
        output.status.success(),
        "packaging/macos/pkg/pkg_test.sh failed\n--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
