//! The `[patches]` gate for the tasks `mip` runs by name.
//!
//! A task's `attachments.dir` and `attachments.file` entries come from the project's
//! `minimal.toml`, which is untrusted input. [`UserPolicyGate`] judges them against the user's
//! `[patches]` policy in `user_policy.toml`, with the precedence `min` uses, before the sandbox
//! is built. `mip` builds every context with [`mctx::TaskAttachmentPolicy::Gated`] holding one,
//! and both ways a task is run by name reach it through [`mctx::gate_task_attachments`]:
//! `mip run <task>` on the host, and a nested `run <task>` a sandbox sends over its channel.
//!
//! The judge itself, [`mfile::task_attachment_policy::judge_task_attachments`], lives in `mfile`.
//! Its module docs say how each entry is decided, and what can change between the check and the
//! mount.
//!
//! A denied entry refuses the run. An ignored entry is dropped from the sandbox, and the caller
//! says so. An entry no rule decides refuses the run with the `[patches] allow` snippet that would
//! approve it, since `mip` has no prompt.

use std::path::PathBuf;

use anyhow::anyhow;
use mctx::{AttachmentHome, Context, Error, GatedTask, TaskAttachmentGate};
use mfile::task_attachment_policy::{ProcessEnv, judge_task_attachments};

/// Judges the `attachments.dir` / `attachments.file` entries a task declares against the user policy, and
/// returns the task with only the entries the sandbox may mount. `~/` expands against
/// [`AttachmentHome::Ambient`], the home both callers hand to `Context::make_env`.
#[derive(Debug)]
pub struct UserPolicyGate {
    /// The policy file; `None` for the user's own
    /// `<config>/minimal/user_policy.toml`, resolved only when a task has
    /// attachments.
    policy_file: Option<PathBuf>,
}

impl UserPolicyGate {
    #[must_use]
    pub fn user() -> Self {
        Self { policy_file: None }
    }

    #[cfg(test)]
    #[must_use]
    pub fn at(policy_file: PathBuf) -> Self {
        Self {
            policy_file: Some(policy_file),
        }
    }
}

impl TaskAttachmentGate for UserPolicyGate {
    fn gate(
        &self,
        ctx: &Context,
        task_name: &str,
        mut task: mfile::Task,
    ) -> Result<GatedTask, Error> {
        if task.attachment.dir.is_empty() && task.attachment.file.is_empty() {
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
        let (kept, ignored) = judge_task_attachments(
            task_name,
            &task.attachment,
            &policy,
            &policy_path,
            ctx.repo_dir()?,
            AttachmentHome::Ambient.resolve().as_deref(),
            &ProcessEnv::current(),
        )
        .map_err(Error::Other)?;
        // judged as the entries are now; the module docs say what can change
        // before `make_env` binds them
        task.attachment = kept;
        Ok(GatedTask { task, ignored })
    }
}

/// `<config>/minimal/user_policy.toml`, the file `min` reads its policy from. `mip` has no
/// `--config-dir` override.
fn user_policy_path() -> anyhow::Result<PathBuf> {
    // the one resolution `paths` makes, without its panics: `None` when no
    // config directory can be named at all
    paths::try_minimal_config_dir_with_override(None)
        .map(|dir| dir.join("user_policy.toml"))
        .ok_or_else(|| {
            anyhow!(
                "cannot find user_policy.toml to check this task's attachments against: \
                 XDG_CONFIG_HOME is not set to an absolute path and there is no home directory \
                 whose path is valid UTF-8"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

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
            .with_task_attachment_policy(mctx::TaskAttachmentPolicy::Gated(std::sync::Arc::new(
                user_gate,
            )))
            .build()
            .unwrap();
        let mut ctx = Context::new(config).unwrap();
        let graph = ctx.graph_from_all_packages().unwrap();
        let (task, graph) = ctx.task(graph, "peek-denied").unwrap().unwrap();
        let err = mctx::gate_task_attachments(&ctx, "peek-denied", task)
            .unwrap_err()
            .to_string();
        assert!(err.contains("policy denied"), "{err}");
        assert!(err.contains("/min-test-1128-denied"), "{err}");
        assert!(err.contains(policy_file.to_str().unwrap()), "{err}");

        let (task, _) = ctx.task(graph, "no-attachments").unwrap().unwrap();
        let gated = mctx::gate_task_attachments(&ctx, "no-attachments", task).unwrap();
        assert!(gated.task.attachment.dir.is_empty() && gated.task.attachment.file.is_empty());
    }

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
