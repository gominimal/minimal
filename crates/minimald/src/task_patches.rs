//! The rule the daemon applies to a task's `patch.dir` and `patch.file` entries.
//!
//! The daemon reads `minimal.toml` from the box's working tree, which anything in the box can
//! edit, and holds no copy of the user's `[patches]` policy. So it allows only an entry under
//! `~/`, expanded against the session's home (see [`mctx::PatchHome::Session`]), where `mctx`
//! refuses a link or a `..` on the path. Any other
//! entry names a path on the daemon's machine, and the task is refused before anything is read
//! or mounted.
//!
//! A nested `run <task>` from a task's sandbox is judged by [`NestedTaskPatchGate`]. That path
//! expands `~/` against the daemon's own home, so it refuses every entry.

use std::sync::Arc;

/// The first entry of `patch` that is not under `~/`, and whether it is a file entry.
/// Directory entries come first, each kind in key order, so the same entry is named on every run.
fn first_entry_outside_home(patch: &mfile::EnvPatches) -> Option<(&str, bool)> {
    let dirs = patch.dir.keys().map(|key| (key.as_str(), false));
    let files = patch.file.keys().map(|key| (key.as_str(), true));
    dirs.chain(files).find(|(key, _)| !key.starts_with("~/"))
}

fn kind(is_file: bool) -> &'static str {
    if is_file { "patch.file" } else { "patch.dir" }
}

/// Refuses task `task_name` when `patch` declares an entry that is not under `~/`.
///
/// # Errors
///
/// The refusal text, naming the task and the first such entry.
pub(crate) fn refuse_patches_outside_home(
    task_name: &str,
    patch: &mfile::EnvPatches,
) -> Result<(), String> {
    let Some((entry, is_file)) = first_entry_outside_home(patch) else {
        return Ok(());
    };
    Err(format!(
        "refused task '{task}': its `{kind}` entry `{entry}` is not under `~/`, the session's \
         home, and a task may patch in only paths there; a loadout copies host files in at \
         activation, not as a live mount",
        task = task_name.escape_debug(),
        kind = kind(is_file),
        entry = entry.escape_debug(),
    ))
}

/// Refuses a nested `run <task>` that declares any patch entry. The refusal names
/// `min task run <task>` only when every entry is under `~/`, since that run refuses any other.
#[derive(Debug, Default)]
pub(crate) struct NestedTaskPatchGate;

impl mctx::TaskPatchGate for NestedTaskPatchGate {
    fn gate(
        &self,
        _ctx: &mctx::Context,
        task_name: &str,
        task: mfile::Task,
    ) -> Result<mctx::GatedTask, mctx::Error> {
        let dirs = task.patch.dir.keys().map(|key| (key.as_str(), false));
        let files = task.patch.file.keys().map(|key| (key.as_str(), true));
        match dirs.chain(files).next() {
            None => Ok(mctx::GatedTask {
                task,
                ignored: Vec::new(),
            }),
            Some((entry, is_file)) => {
                let task_name = task_name.escape_debug();
                let remedy = if first_entry_outside_home(&task.patch).is_none() {
                    format!("; run it with `min task run {task_name}` instead")
                } else {
                    String::new()
                };
                Err(mctx::Error::Other(anyhow::anyhow!(
                    "refused task '{task_name}': its `{kind}` entry `{entry}` cannot be patched \
                     in, since a task run from inside another task may patch in nothing{remedy}",
                    kind = kind(is_file),
                    entry = entry.escape_debug(),
                )))
            }
        }
    }
}

fn policy() -> mctx::TaskPatchPolicy {
    mctx::TaskPatchPolicy::Gated(Arc::new(NestedTaskPatchGate))
}

/// A config builder with [`policy`] set, for every context the daemon builds.
pub(crate) fn config_builder() -> mctx::ConfigBuilder {
    mctx::ConfigBuilder::new().with_task_patch_policy(policy())
}

/// A context over a scratch project whose `minimal.toml` holds `manifest` after an `[upstream]`
/// on mctx's fake package set. The returned directories must outlive the context.
#[cfg(test)]
pub(crate) fn fixture_ctx(manifest: &str) -> (tempfile::TempDir, tempfile::TempDir, mctx::Context) {
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let fakepkgs = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../mctx/testdata/fakepkgs")
        .canonicalize()
        .unwrap();
    std::fs::write(
        repo.path().join("minimal.toml"),
        format!(
            "[upstream]\ndir = {:?}\n\n{manifest}",
            fakepkgs.display().to_string()
        ),
    )
    .unwrap();
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let config = config_builder()
        .with_state_dir(state.path().to_path_buf())
        .with_repo_dir(repo.path().to_path_buf())
        .with_stdlib_dir(manifest_dir.join("../stdlib/minimal-ncl"))
        .with_no_fetch(true)
        .build()
        .unwrap();
    let ctx = mctx::Context::new(config).unwrap();
    (repo, state, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patches(dirs: &[&str], files: &[&str]) -> mfile::EnvPatches {
        let entries = |keys: &[&str]| {
            keys.iter()
                .map(|key| ((*key).to_string(), mfile::PatchSetting::ReadOnly))
                .collect()
        };
        mfile::EnvPatches {
            dir: entries(dirs),
            file: entries(files),
        }
    }

    #[test]
    fn an_entry_under_home_passes() {
        let patch = patches(&["~/.cache/tool"], &["~/.toolrc"]);
        assert_eq!(refuse_patches_outside_home("t", &patch), Ok(()));
        assert_eq!(refuse_patches_outside_home("t", &patches(&[], &[])), Ok(()));
    }

    #[test]
    fn an_absolute_entry_is_refused_with_the_task_and_the_entry() {
        let err =
            refuse_patches_outside_home("peek", &patches(&["~/ok", "/etc"], &[])).unwrap_err();
        assert_eq!(
            err,
            "refused task 'peek': its `patch.dir` entry `/etc` is not under `~/`, the session's \
             home, and a task may patch in only paths there; a loadout copies host files in at \
             activation, not as a live mount"
        );
        let err = refuse_patches_outside_home("peek", &patches(&[], &["/run/x.sock"])).unwrap_err();
        assert!(err.contains("`patch.file` entry `/run/x.sock`"), "{err}");
    }

    #[test]
    fn an_entry_that_is_neither_absolute_nor_under_home_is_refused() {
        for entry in ["relative/dir", "~", "~other/x", "./x"] {
            let err = refuse_patches_outside_home("t", &patches(&[entry], &[])).unwrap_err();
            assert!(err.contains(&format!("entry `{entry}`")), "{entry}: {err}");
        }
    }

    #[test]
    fn a_control_character_in_an_entry_is_escaped() {
        let err = refuse_patches_outside_home("t", &patches(&["/a\nb"], &[])).unwrap_err();
        assert!(err.contains("`/a\\nb`"), "{err}");
        assert!(!err.contains('\n'), "{err}");
    }

    #[test]
    fn the_daemon_config_gates_task_patches() {
        let config = config_builder().build().unwrap();
        assert!(matches!(
            config.task_patch_policy(),
            mctx::TaskPatchPolicy::Gated(_)
        ));
    }

    #[test]
    fn daemon_contexts_refuse_every_patch_on_a_nested_run() {
        let (_repo, _state, mut ctx) = fixture_ctx(
            "[tasks.abs]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
             patch.dir.\"/etc\" = \"read-only\"\n\n\
             [tasks.home]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
             patch.file.\"~/.toolrc\" = \"read-only\"\n\n\
             [tasks.plain]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n",
        );
        for (name, entry) in [
            ("abs", Some("/etc")),
            ("home", Some("~/.toolrc")),
            ("plain", None),
        ] {
            let graph = ctx.graph_from_all_packages().unwrap();
            let (task, _) = ctx.task(graph, name).unwrap().unwrap();
            let gated = mctx::gate_task_patches(&ctx, name, task);
            match entry {
                Some(entry) => {
                    let err = gated.unwrap_err().to_string();
                    assert!(err.contains(&format!("entry `{entry}`")), "{name}: {err}");
                    assert!(err.contains("may patch in nothing"), "{name}: {err}");
                    let remedy = format!("run it with `min task run {name}` instead");
                    assert_eq!(err.contains(&remedy), name == "home", "{name}: {err}");
                }
                None => assert!(gated.is_ok(), "{name}"),
            }
        }
    }
}
