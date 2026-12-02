//! The rule the daemon applies to a task's `patch.dir` / `patch.file` entries
//! (inbox#602).
//!
//! A task's entries come from the project's `minimal.toml`, and the copy the
//! daemon reads is the one in the box's working tree, which anything in the box
//! can edit. The daemon holds no copy of the user's `[patches]` policy to judge
//! them against, so it allows only what stays inside the box: an entry under
//! `~/`, which the daemon expands against the box's own home (see
//! [`mctx::PatchHome::Session`]; `mctx` refuses a link or a `..` on such a
//! path). Any other entry names a path on the machine the daemon runs on, and
//! the task is refused before anything is read or mounted. A path from the
//! host belongs in a loadout, whose patches `min` judges against the policy.
//!
//! A nested `run <task>` that a task's sandbox sends over its environment
//! channel is judged by [`NestedTaskPatchGate`], set on every context the
//! daemon builds ([`config_builder`]). That path expands `~/` against the
//! daemon's own home, not the box's, so it refuses every entry.

use std::sync::Arc;

/// The first entry of `patch` that is not under `~/`, as declared, and
/// whether it is a file entry. Directory entries come first, each kind in
/// declaration-key order, so the same entry is named on every run.
fn first_entry_outside_home(patch: &mfile::EnvPatches) -> Option<(&str, bool)> {
    let dirs = patch.dir.keys().map(|key| (key.as_str(), false));
    let files = patch.file.keys().map(|key| (key.as_str(), true));
    dirs.chain(files).find(|(key, _)| !key.starts_with("~/"))
}

/// `patch.dir` or `patch.file`, for a refusal naming an entry.
fn kind(is_file: bool) -> &'static str {
    if is_file { "patch.file" } else { "patch.dir" }
}

/// Refuses task `task_name` when `patch` declares an entry that is not under
/// `~/`.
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
        "task '{task}' declares `{kind}` entry `{entry}`, which is not under `~/`, so the \
         task did not run. A task may patch in only paths under `~/`, its box's own home. \
         Put a path from the host in a loadout instead",
        task = task_name.escape_debug(),
        kind = kind(is_file),
        entry = entry.escape_debug(),
    ))
}

/// The gate of a nested `run <task>` sent over a task sandbox's environment
/// channel, on a context the daemon built. It refuses a task that declares
/// any patch entry.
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
            Some((entry, is_file)) => Err(mctx::Error::Other(anyhow::anyhow!(
                "task '{task}' declares `{kind}` entry `{entry}`, so it did not run: a task run \
                 from inside another task may not patch anything in. Run it with \
                 `min task run {task}`",
                task = task_name.escape_debug(),
                kind = kind(is_file),
                entry = entry.escape_debug(),
            ))),
        }
    }
}

/// The task patch policy of every context the daemon builds.
fn policy() -> mctx::TaskPatchPolicy {
    mctx::TaskPatchPolicy::Gated(Arc::new(NestedTaskPatchGate))
}

/// A config builder for a context the daemon builds, with [`policy`] set.
pub(crate) fn config_builder() -> mctx::ConfigBuilder {
    mctx::ConfigBuilder::new().with_task_patch_policy(policy())
}

/// A context over a scratch project whose `minimal.toml` holds `manifest`
/// after an `[upstream]` on mctx's fake package set, built as the daemon
/// builds one ([`config_builder`]). Returns the project and state
/// directories, which must outlive the context.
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
            "task 'peek' declares `patch.dir` entry `/etc`, which is not under `~/`, so the \
             task did not run. A task may patch in only paths under `~/`, its box's own home. \
             Put a path from the host in a loadout instead"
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

    /// The daemon's contexts gate a nested `run <task>`: a task with any
    /// patch entry, `~/` or absolute, is refused, and one with none passes.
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
                    assert!(err.contains("may not patch anything in"), "{name}: {err}");
                }
                None => assert!(gated.is_ok(), "{name}"),
            }
        }
    }
}
