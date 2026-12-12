//! Runs every `scripts/*_test.sh` harness and fails on a non-zero exit.
//!
//! Each harness skips itself when a tool it needs is missing. `just test-shell` runs the same set.

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is crates/common.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root two levels above crates/common")
        .to_path_buf()
}

#[test]
fn all_script_test_harnesses_pass() {
    let scripts_dir = repo_root().join("scripts");

    let mut harnesses = Vec::new();
    for entry in std::fs::read_dir(&scripts_dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", scripts_dir.display()))
    {
        // An unreadable entry must fail the gate, not silently drop a harness.
        let path = entry
            .unwrap_or_else(|e| {
                panic!(
                    "cannot enumerate an entry of {}: {e}",
                    scripts_dir.display()
                )
            })
            .path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with("_test.sh"))
        {
            harnesses.push(path);
        }
    }
    harnesses.sort();

    assert!(
        !harnesses.is_empty(),
        "no scripts/*_test.sh harnesses found — the convention-discovered shell gate found nothing to run"
    );

    // Harnesses run concurrently, so a harness must not write to a fixed path, a fixed port or the
    // checkout. `output()` reads the pipes while the process runs, so a full pipe cannot deadlock.
    let results: Vec<Option<String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = harnesses
            .iter()
            .map(|harness| {
                scope.spawn(move || {
                    let name = harness.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                    let output = Command::new(declared_interpreter(harness))
                        .arg(harness)
                        .current_dir(repo_root())
                        .output()
                        .unwrap_or_else(|e| panic!("cannot run {}: {e}", harness.display()));
                    if output.status.success() {
                        println!("{name}: ok");
                        None
                    } else {
                        Some(format!(
                            "{name} failed ({}):\n{}{}",
                            output.status,
                            String::from_utf8_lossy(&output.stdout),
                            String::from_utf8_lossy(&output.stderr),
                        ))
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("a harness thread panicked"))
            .collect()
    });
    let failures: Vec<String> = results.into_iter().flatten().collect();

    assert!(
        failures.is_empty(),
        "shell test harnesses failed:\n{}",
        failures.join("\n---\n")
    );
}

/// The interpreter on the script's shebang. `install_test.sh` is a POSIX-sh harness, and bash would
/// not test that.
fn declared_interpreter(script: &Path) -> &'static str {
    let first = std::fs::read_to_string(script)
        .ok()
        .and_then(|first| first.lines().next().map(str::to_owned))
        .unwrap_or_default();
    let bin = first
        .strip_prefix("#!")
        .unwrap_or("")
        .split_whitespace()
        .next_back()
        .unwrap_or("");
    if bin.rsplit('/').next_back() == Some("sh") {
        "sh"
    } else {
        "bash"
    }
}
