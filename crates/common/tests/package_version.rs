//! Fails when the workspace `package.version` is not the declared next release, by running
//! `scripts/next-version.sh --check`.
//!
//! The check needs tags and history back to the last release, so it skips itself on a shallow or
//! tagless clone.

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root two levels above crates/common")
        .to_path_buf()
}

/// `git <args>` in the repo root: trimmed stdout, or `None` when git fails or is absent.
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo_root())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[test]
fn package_version_is_the_declared_next_release() {
    let Some(shallow) = git(&["rev-parse", "--is-shallow-repository"]) else {
        eprintln!(
            "git unavailable or not a repository — skipping package_version_is_the_declared_next_release"
        );
        return;
    };
    if shallow == "true" {
        eprintln!(
            "shallow clone (no history back to the last release) — skipping \
             package_version_is_the_declared_next_release; `just check-version` on a full checkout is the proof"
        );
        return;
    }
    if git(&["tag", "-l", "v[0-9]*"])
        .unwrap_or_default()
        .is_empty()
    {
        eprintln!(
            "no v* tags fetched — skipping package_version_is_the_declared_next_release; \
             `just check-version` on a full checkout is the proof"
        );
        return;
    }

    let script = repo_root().join("scripts").join("next-version.sh");
    let output = Command::new("bash")
        .arg(&script)
        .arg("--check")
        .current_dir(repo_root())
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", script.display()));

    assert!(
        output.status.success(),
        "scripts/next-version.sh --check failed ({}):\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    println!("{}", String::from_utf8_lossy(&output.stdout).trim());
}
