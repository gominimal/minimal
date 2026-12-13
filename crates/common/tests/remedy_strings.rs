//! Fails when any Rust or shell source under `crates/` or `scripts/` spells a remedy with a
//! placeholder or a remote fetch instead of `min finalize-install`.
//!
//! `scripts/install_test.sh` is exempt because it names the retired spellings to assert their
//! absence. The `common` crate is outside the darwin-native scope `just test` runs, so on macOS
//! this runs only through `just test-cross`.

use std::path::{Path, PathBuf};

const RETIRED: &[&str] = &[
    "<cohort address>",
    "<node-plane address>",
    "<the account minimald runs as>",
    "raw.githubusercontent.com/gominimal/minimal",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root two levels above crates/common")
        .to_path_buf()
}

fn sources_with(dir: &Path, extension: &str, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a readable directory") {
        let path = entry.expect("a readable entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            sources_with(&path, extension, out);
        } else if path.extension().is_some_and(|ext| ext == extension) {
            out.push(path);
        }
    }
}

#[test]
fn no_rust_remedy_carries_a_placeholder_or_a_remote_fetch() {
    let mut sources = Vec::new();
    sources_with(&repo_root().join("crates"), "rs", &mut sources);
    assert!(sources.len() > 10, "the walk found the workspace's sources");
    sources_with(&repo_root().join("scripts"), "sh", &mut sources);
    let this = Path::new(file!())
        .file_name()
        .expect("this file has a name")
        .to_owned();
    let spared = [this.as_os_str(), "install_test.sh".as_ref()];
    let mut hits = Vec::new();
    for path in sources {
        if path.file_name().is_some_and(|name| spared.contains(&name)) {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a readable source");
        for (number, line) in text.lines().enumerate() {
            for retired in RETIRED {
                if line.contains(retired) {
                    hits.push(format!("{}:{}: {retired}", path.display(), number + 1));
                }
            }
        }
    }
    assert!(
        hits.is_empty(),
        "a remedy names `min finalize-install`, never a placeholder or a fetch:\n{}",
        hits.join("\n")
    );
}
