//! Runs the crate layer check, `scripts/metrics/layers.py`, on the workspace's live
//! `cargo metadata`, and fails with its report on a forbidden edge, an unassigned crate or a
//! stale exception in `metrics/layers.toml`.
//!
//! A second test fails if `minimal` or `minzoned` reaches `minvmd`. From `minimal` and
//! `minzoned` the walk follows normal, build and dev dependencies, because building and testing
//! them compiles all three. Below them it follows normal and build dependencies only. An
//! `[[exception]]` in `metrics/layers.toml` can quiet the layer check, but not this test.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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

/// One dependency of a workspace member on another member.
struct Edge {
    to: String,
    /// `None` for a normal dependency, else `build` or `dev`.
    kind: Option<String>,
}

/// Each workspace member's path dependencies on other members, of every kind.
fn member_edges(meta: &Value) -> BTreeMap<String, Vec<Edge>> {
    let packages = meta["packages"].as_array().expect("metadata has packages");
    let names: BTreeSet<&str> = packages.iter().filter_map(|p| p["name"].as_str()).collect();
    packages
        .iter()
        .map(|p| {
            let deps = p["dependencies"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|d| d["source"].is_null())
                .filter_map(|d| {
                    let name = d["name"].as_str().filter(|n| names.contains(n))?;
                    Some(Edge {
                        to: name.to_owned(),
                        kind: d["kind"].as_str().map(str::to_owned),
                    })
                })
                .collect();
            (
                p["name"].as_str().expect("package has a name").to_owned(),
                deps,
            )
        })
        .collect()
}

/// Every dependency path from `root` that reaches `target`, as `a -> b (build) -> target`.
///
/// The walk follows every kind of dependency from `root`, and normal and build dependencies
/// below it. A step that is not a normal dependency carries its kind in parentheses.
fn paths_to(edges: &BTreeMap<String, Vec<Edge>>, root: &str, target: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::from([root.to_owned()]);
    let mut queue = VecDeque::from([(root.to_owned(), vec![root.to_owned()])]);
    while let Some((name, path)) = queue.pop_front() {
        for edge in edges.get(&name).into_iter().flatten() {
            if name != root && edge.kind.as_deref() == Some("dev") {
                continue;
            }
            let step = match &edge.kind {
                None => edge.to.clone(),
                Some(kind) => format!("{} ({kind})", edge.to),
            };
            let mut next = path.clone();
            next.push(step);
            if edge.to == target {
                found.push(next.join(" -> "));
            } else if seen.insert(edge.to.clone()) {
                queue.push_back((edge.to.clone(), next));
            }
        }
    }
    found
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
    let mut found = Vec::new();
    for root in ["minimal", "minzoned"] {
        assert!(edges.contains_key(root), "{root} is not a workspace member");
        found.extend(paths_to(&edges, root, "minvmd"));
    }
    assert!(
        found.is_empty(),
        "minimal and minzoned must build and test without minvmd, but they reach it through:\n{}",
        found.join("\n")
    );
}

#[test]
fn walk_follows_root_dev_and_lower_build_dependencies_only() {
    let meta: Value = serde_json_lenient::from_str(
        r#"{"packages": [
            {"name": "app", "dependencies": [
                {"name": "target", "kind": "dev", "source": null},
                {"name": "mid", "kind": null, "source": null},
                {"name": "helper", "kind": null, "source": null}
            ]},
            {"name": "mid", "dependencies": [
                {"name": "target", "kind": "build", "source": null}
            ]},
            {"name": "helper", "dependencies": [
                {"name": "target", "kind": "dev", "source": null}
            ]},
            {"name": "target", "dependencies": []}
        ]}"#,
    )
    .expect("parse the test graph");
    let found = paths_to(&member_edges(&meta), "app", "target");
    assert_eq!(
        found,
        ["app -> target (dev)", "app -> mid -> target (build)"],
        "the walk found the wrong paths"
    );
}
