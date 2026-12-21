//! Runs the crate layer check, `scripts/metrics/layers.py`, on the workspace's live
//! `cargo metadata`, and fails with its report on a forbidden edge, an unassigned crate or a
//! stale exception in `metrics/layers.toml`.
//!
//! A second test fails if `minimal` or `minzoned` reaches `minvmd` through normal dependencies.
//! An `[[exception]]` in `metrics/layers.toml` can quiet the layer check, but not this test.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json_lenient::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root two levels above crates/common")
        .to_path_buf()
}

fn metadata_json(root: &Path) -> String {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(&cargo)
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .current_dir(root)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {cargo} metadata: {e}"));
    assert!(
        output.status.success(),
        "{cargo} metadata --no-deps --offline exited {}:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("cargo metadata prints UTF-8")
}

#[test]
fn workspace_passes_the_layer_check() {
    let root = repo_root();
    let dir = tempfile::tempdir().expect("create a temporary directory");
    let metadata = dir.path().join("metadata.json");
    std::fs::write(&metadata, metadata_json(&root)).expect("write cargo metadata to a file");

    let output = Command::new("python3")
        .arg(root.join("scripts/metrics/layers.py"))
        .arg("--rules")
        .arg(root.join("metrics/layers.toml"))
        .arg("--metadata")
        .arg(&metadata)
        .current_dir(&root)
        .output()
        .expect("failed to run python3 scripts/metrics/layers.py");
    assert!(
        output.status.success(),
        "scripts/metrics/layers.py exited {} (2 means findings, 1 a crash):\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Each workspace member's normal dependencies on other members.
fn member_edges(meta: &Value) -> BTreeMap<String, BTreeSet<String>> {
    let packages = meta["packages"].as_array().expect("metadata has packages");
    let names: BTreeSet<&str> = packages.iter().filter_map(|p| p["name"].as_str()).collect();
    packages
        .iter()
        .map(|p| {
            let deps = p["dependencies"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|d| d["kind"].is_null() && d["source"].is_null())
                .filter_map(|d| d["name"].as_str())
                .filter(|n| names.contains(n))
                .map(str::to_owned)
                .collect();
            (
                p["name"].as_str().expect("package has a name").to_owned(),
                deps,
            )
        })
        .collect()
}

/// The dependency path from `from` to `to`, if `to` is reachable.
fn path_to(
    edges: &BTreeMap<String, BTreeSet<String>>,
    from: &str,
    to: &str,
) -> Option<Vec<String>> {
    let mut parent: BTreeMap<&str, &str> = BTreeMap::new();
    let mut queue = std::collections::VecDeque::from([from]);
    while let Some(node) = queue.pop_front() {
        if node == to {
            let mut path = vec![to.to_owned()];
            let mut at = to;
            while let Some(&p) = parent.get(at) {
                path.push(p.to_owned());
                at = p;
            }
            path.reverse();
            return Some(path);
        }
        for next in edges.get(node).into_iter().flatten() {
            if next != from && !parent.contains_key(next.as_str()) {
                parent.insert(next, node);
                queue.push_back(next);
            }
        }
    }
    None
}

#[test]
fn command_line_and_name_service_do_not_reach_minvmd() {
    let meta: Value =
        serde_json_lenient::from_str(&metadata_json(&repo_root())).expect("parse cargo metadata");
    let edges = member_edges(&meta);
    assert!(
        edges.contains_key("minvmd"),
        "minvmd is not a workspace member"
    );
    for from in ["minimal", "minzoned"] {
        assert!(edges.contains_key(from), "{from} is not a workspace member");
        if let Some(path) = path_to(&edges, from, "minvmd") {
            panic!(
                "{from} depends on minvmd through {}; it must build without minvmd",
                path.join(" -> ")
            );
        }
    }
}
