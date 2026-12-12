//! The `[patches]` gate for the tasks `mip` runs by name (inbox#1128).
//!
//! A task's `patch.dir` and `patch.file` entries come from the project's
//! `minimal.toml`, which is untrusted input: an entry can name any host path
//! the invoking user can read, and the task's sandbox binds it in. `min`
//! judges a project's patches against the user's `[patches]` policy in
//! `user_policy.toml`. This module judges a task's entries against the same
//! file, with the same precedence, before the sandbox is built.
//!
//! [`UserPolicyGate`] is the gate. `mip` builds every context with
//! [`mctx::TaskPatchPolicy::Gated`] holding one (see `base_config`), and
//! both ways a task is run by name in a [`mctx::Context`] reach it through
//! [`mctx::gate_task_patches`], the hook in `mctx`: `mip run <task>` on the
//! host, and a nested `run <task>` that a sandbox sends over its
//! `/run/minenv_sock` channel (the in-sandbox `min run <task>` helper). The
//! judge itself, [`mfile::task_patch_policy::judge_task_patches`], lives in
//! `mfile`, not in `mctx`, because its types are in `boxes`, a session-plane
//! crate the build-plane facade may not depend on. Its module docs say how each
//! entry is decided, and what can change between the check and the mount.
//!
//! A denied entry refuses the run (`policy denied ...`). An ignored entry is
//! dropped from the sandbox, and the caller says so. An entry no rule decides
//! needs approval, and `mip` has no prompt, so the run is refused with the
//! `[patches] allow` snippet that would approve it, as `min` does when it
//! cannot prompt.

use std::path::PathBuf;

use anyhow::anyhow;
use mctx::{Context, Error, GatedTask, PatchHome, TaskPatchGate};
use mfile::task_patch_policy::{ProcessEnv, judge_task_patches};

/// The `[patches]` gate `mip` runs a named task's patches through
/// (inbox#1128), behind [`mctx::TaskPatchGate`].
///
/// Judges the `patch.dir` / `patch.file` entries a task declares against the
/// user policy, and returns the task with only the entries the sandbox may
/// mount. `~/` expands against [`PatchHome::Ambient`], the home both callers
/// hand to `Context::make_env`.
#[derive(Debug)]
pub struct UserPolicyGate {
    /// The policy file; `None` for the user's own
    /// `<config>/minimal/user_policy.toml`, resolved only when a task has
    /// patches.
    policy_file: Option<PathBuf>,
}

impl UserPolicyGate {
    /// Judge against the `[patches]` section of the user's
    /// `<config>/minimal/user_policy.toml`, the file `min` reads.
    #[must_use]
    pub fn user() -> Self {
        Self { policy_file: None }
    }

    /// Judge against the policy in `policy_file`.
    #[cfg(test)]
    #[must_use]
    pub fn at(policy_file: PathBuf) -> Self {
        Self {
            policy_file: Some(policy_file),
        }
    }
}

impl TaskPatchGate for UserPolicyGate {
    /// # Errors
    ///
    /// - `policy denied ...` when a `deny` rule matches an entry, its
    ///   resolved path, or a path a directory entry holds.
    /// - A refusal carrying the `[patches] allow` snippet when an entry is
    ///   undecided: there is no prompt.
    /// - The policy file cannot be found, read or parsed; a pattern in it
    ///   does not expand; a directory's contents cannot be checked whole; or
    ///   a path cannot be resolved.
    fn gate(
        &self,
        ctx: &Context,
        task_name: &str,
        mut task: mfile::Task,
    ) -> Result<GatedTask, Error> {
        if task.patch.dir.is_empty() && task.patch.file.is_empty() {
            return Ok(GatedTask {
                task,
                ignored: Vec::new(),
            });
        }
        let policy_path = match &self.policy_file {
            Some(path) => path.clone(),
            None => user_policy_path().map_err(Error::Other)?,
        };
        let policy = boxes::core::policy::read_user_policy_or_default(&policy_path)
            .map_err(|e| Error::Other(anyhow!("{e}")))?;
        let (kept, ignored) = judge_task_patches(
            task_name,
            &task.patch,
            &policy,
            &policy_path,
            ctx.repo_dir()?,
            PatchHome::Ambient.resolve().as_deref(),
            &ProcessEnv::current(),
        )
        .map_err(Error::Other)?;
        // judged as the entries are now; the module docs say what can change
        // before `make_env` binds them
        task.patch = kept;
        Ok(GatedTask { task, ignored })
    }
}

/// `<config>/minimal/user_policy.toml`, the file `min` reads its policy
/// from (without `min`'s `--config-dir` override, which `mip` does not have).
///
/// # Errors
///
/// When there is no config directory to name: `XDG_CONFIG_HOME` is not an
/// absolute path and there is no home directory.
fn user_policy_path() -> anyhow::Result<PathBuf> {
    // the one resolution `paths` makes, without its panics: `None` when no
    // config directory can be named at all
    paths::try_minimal_config_dir_with_override(None)
        .map(|dir| dir.join("user_policy.toml"))
        .ok_or_else(|| {
            anyhow!(
                "cannot find user_policy.toml to check this task's patches against: \
                 XDG_CONFIG_HOME is not set to an absolute path and there is no home directory \
                 whose path is valid UTF-8"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gate as `mip`'s contexts carry it, through the hook in `mctx`: the
    /// fixture's task `peek-denied` declares a patch the policy file denies,
    /// and the refusal names that file. A task without patches passes.
    #[test]
    fn the_user_policy_gate_refuses_through_the_context_hook() {
        let state = tempfile::tempdir().unwrap();
        let cfg = tempfile::tempdir().unwrap();
        let policy_file = cfg.path().join("user_policy.toml");
        std::fs::write(
            &policy_file,
            "[patches]\ndeny = [\"/min-test-1128-denied\", \"/min-test-1128-denied/**\"]\n",
        )
        .unwrap();
        let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let user_gate = UserPolicyGate::at(policy_file.clone());
        let config = mctx::ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(manifest_dir.join("../mctx/testdata/patchrepo"))
            .with_stdlib_dir(manifest_dir.join("../stdlib/minimal-ncl"))
            .with_no_fetch(true)
            .with_task_patch_policy(mctx::TaskPatchPolicy::Gated(std::sync::Arc::new(user_gate)))
            .build()
            .unwrap();
        let mut ctx = Context::new(config).unwrap();
        let graph = ctx.graph_from_all_packages().unwrap();
        let (task, graph) = ctx.task(graph, "peek-denied").unwrap().unwrap();
        let err = mctx::gate_task_patches(&ctx, "peek-denied", task)
            .unwrap_err()
            .to_string();
        assert!(err.contains("policy denied"), "{err}");
        assert!(err.contains("/min-test-1128-denied"), "{err}");
        assert!(err.contains(policy_file.to_str().unwrap()), "{err}");

        let (task, _) = ctx.task(graph, "no-patches").unwrap().unwrap();
        let gated = mctx::gate_task_patches(&ctx, "no-patches", task).unwrap();
        assert!(gated.task.patch.dir.is_empty() && gated.task.patch.file.is_empty());
    }

    /// An entry an `ignore` rule dropped is named in the notice `mip run`
    /// prints, so the caller can say why a mount is missing.
    #[test]
    fn an_ignored_entry_is_named_in_the_notice() {
        let gated = GatedTask {
            task: mfile::Task::default(),
            ignored: vec!["/srv/drop".to_owned()],
        };
        let notice = gated.ignored_notice("peek").unwrap();
        assert!(notice.contains("/srv/drop"), "{notice}");
    }
}
