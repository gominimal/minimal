//! The Kani lane is path-scoped inside its frozen workflow: the `changes`
//! job runs the proofs on a pull request only when a listed prefix changed.
//! The Box Egress Proxy crate carries proofs of its own (docs/specs/24), so
//! a pull request touching only `crates/bep/**` must run the lane. This is
//! the plan's check for gominimal/minimal#1510: the frozen filter names the
//! crate, so no proof in it can go green by never being run.

// The in-process daemon's async bodies are deep: rustc's default query depth (128)
// overflows computing their layout (`queries overflow the depth limit!`), as the
// daemon crates themselves already declare.
#![recursion_limit = "256"]
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is crates/minimal; the workspace root is two up.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root two levels above crates/minimal")
        .to_path_buf()
}

/// The workflow's path and its `- "crates/..."` filter lines, trimmed.
fn kani_filter_lines() -> (PathBuf, Vec<String>) {
    let path = repo_root().join(".github/workflows/ci-kani.yml");
    let workflow =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let lines = workflow
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("- \"crates/"))
        .map(str::to_owned)
        .collect();
    (path, lines)
}

#[test]
fn kani_workflow_filter_names_bep_crate() {
    let (path, filter_lines) = kani_filter_lines();
    assert!(
        filter_lines.iter().any(|l| l == "- \"crates/bep/**\""),
        "the kani path filter in {} does not name crates/bep/**; found: {filter_lines:?}",
        path.display()
    );
}

/// The lane proves the harnesses `scripts/kani-harnesses.txt` names, so the
/// filter names that file and every crate in it: a pull request that changes
/// the list, or only one listed crate, runs the lane. A crate's harnesses
/// behind a feature are listed as `<crate>-<suffix>`; such a name stands for
/// its crate.
#[test]
fn kani_workflow_filter_names_the_harness_list_and_its_crates() {
    let (path, filter_lines) = kani_filter_lines();
    let workflow =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(
        workflow
            .lines()
            .any(|l| l.trim() == "- \"scripts/kani-harnesses.txt\""),
        "the kani path filter in {} does not name scripts/kani-harnesses.txt",
        path.display()
    );
    let list = repo_root().join("scripts/kani-harnesses.txt");
    let listed =
        std::fs::read_to_string(&list).unwrap_or_else(|e| panic!("read {}: {e}", list.display()));
    let names: Vec<&str> = listed
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    let is_crate = |name: &str| repo_root().join("crates").join(name).is_dir();
    let mut crates: Vec<&str> = names
        .iter()
        .map(|&name| {
            if is_crate(name) {
                return name;
            }
            name.rmatch_indices('-')
                .map(|(at, _)| &name[..at])
                .find(|&prefix| is_crate(prefix))
                .unwrap_or_else(|| panic!("{} names {name}, no crate", list.display()))
        })
        .collect();
    crates.sort_unstable();
    crates.dedup();
    assert!(!crates.is_empty(), "{} names no crate", list.display());
    for name in crates {
        let want = format!("- \"crates/{name}/**\"");
        assert!(
            filter_lines.contains(&want),
            "the kani path filter in {} does not name crates/{name}/**; found: {filter_lines:?}",
            path.display()
        );
    }
}

/// The crates of the runner's default lane: its `CRATES="..."` line.
fn default_lane_crates(runner: &str) -> Vec<&str> {
    runner
        .lines()
        .find_map(|l| l.strip_prefix("CRATES=\"")?.strip_suffix('"'))
        .expect("scripts/kani.sh has a CRATES=\"...\" line")
        .split_whitespace()
        .collect()
}

/// The workflow gives the default lane's crates to the jobs of a matrix,
/// `scripts/kani.sh only "<crate> ..."` for each entry. Every crate of the
/// lane must be in exactly one entry: one in none has its proofs unrun, and
/// the lane green.
#[test]
fn kani_workflow_matrix_runs_each_crate_of_the_default_lane_once() {
    let path = repo_root().join("scripts/kani.sh");
    let runner =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut want = default_lane_crates(&runner);
    want.sort_unstable();
    let path = repo_root().join(".github/workflows/ci-kani.yml");
    let workflow =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut have: Vec<&str> = workflow
        .lines()
        .map(str::trim)
        .skip_while(|&l| l != "crates:")
        .skip(1)
        .map_while(|l| l.strip_prefix("- "))
        .flat_map(str::split_whitespace)
        .collect();
    have.sort_unstable();
    assert_eq!(
        have,
        want,
        "the crates of the kani matrix in {} are not those of scripts/kani.sh's default lane, each once",
        path.display()
    );
    assert!(
        workflow.contains("run: ./scripts/kani.sh only \"$CRATES\""),
        "the kani job in {} does not run the matrix's crates",
        path.display()
    );
}

/// The telemetry crate and the VM host daemon carry Kani harnesses of their
/// own (the switches' opt-in and endpoint rules and the spool prune plan;
/// the guest boot line's token writer and budget). The lane's runner,
/// `scripts/kani.sh`, must prove them against the harnesses
/// `scripts/kani-harnesses.txt` names for each crate, so none can go green
/// by never being run.
///
/// The list is checked against Kani's own only when the lane runs; that a
/// pull request touching either crate runs it is
/// `kani_workflow_filter_names_the_harness_list_and_its_crates`. Spec:
/// TEL-001, TEL-002, TEL-004, TEL-017 (their Kani proofs).
#[test]
fn kani_runner_proves_the_telemetry_crates() {
    let path = repo_root().join("scripts/kani.sh");
    let runner =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let lane = default_lane_crates(&runner);
    let list_path = repo_root().join("scripts/kani-harnesses.txt");
    let list = std::fs::read_to_string(&list_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", list_path.display()));
    for crate_name in ["mlog", "minvmd"] {
        assert!(
            lane.contains(&crate_name),
            "{}'s default lane does not run {crate_name}; found: {lane:?}",
            path.display()
        );
        let listed = list
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter(|l| l.split_whitespace().next() == Some(crate_name))
            .count();
        assert!(
            listed > 0,
            "{} names no harness of {crate_name}",
            list_path.display()
        );
    }
}

/// One runaway harness cannot take the runner.
/// With `KANI_MEM_MAX` unset, the CI case, since the workflow sets none,
/// `scripts/kani.sh` caps each crate's `cargo kani` at 14G, and only an
/// explicit `KANI_MEM_MAX=off` runs without a ceiling. The runner's guard
/// block is run as written, under `sh` with no `systemd-run` on `PATH` (the
/// `ulimit` path a GitHub-hosted runner takes), and reports the ceiling it
/// chose.
#[test]
fn kani_runner_caps_memory_when_unset() {
    let path = repo_root().join("scripts/kani.sh");
    let runner =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let (_, from_guard) = runner
        .split_once("# The memory guard, decided once")
        .unwrap_or_else(|| panic!("{} has no memory guard block", path.display()));
    let (guard, _) = from_guard
        .split_once("\n# `cargo kani` on one crate")
        .expect("the guard block ends before kani_crate");
    let empty_path = tempfile::TempDir::new().unwrap();
    let decide = |max: Option<&str>| {
        let mut sh = std::process::Command::new("/bin/sh");
        sh.env_clear()
            .env("PATH", empty_path.path())
            .arg("-c")
            .arg(format!(
                "set -eu\n# The memory guard{guard}\necho \"guard=$kani_guard kib=$kani_mem_kib\""
            ));
        if let Some(max) = max {
            sh.env("KANI_MEM_MAX", max);
        }
        let out = sh.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    assert_eq!(decide(None), "guard=ulimit kib=14680064", "unset: 14G");
    assert_eq!(decide(Some("8G")), "guard=ulimit kib=8388608");
    assert_eq!(decide(Some("off")), "guard= kib=", "off: no ceiling");
}
