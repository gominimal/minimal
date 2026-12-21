//! The gate every task run by name passes its `[patches]` through, on the host and for a nested
//! `run <task>` sent over `/run/minenv_sock`.
//!
//! The entries come from the project's `minimal.toml`, which is untrusted input: an entry can name
//! any host path the invoking user can read, and the task's sandbox binds it in. The gate runs
//! after the task is looked up and before [`Context::make_env`]. The user's `[patches]` policy
//! lives in `mip`, because its types belong to the session plane, which this crate does not reach.
//! The daemon sets a gate of its own.

use crate::{Context, Error, TaskAttachmentPolicy};

/// Judges the attachment entries of a task run by name, for a context built with
/// [`TaskAttachmentPolicy::Gated`].
pub trait TaskAttachmentGate: Send + Sync + std::fmt::Debug {
    /// Judges the `attachments.dir` and `attachments.file` entries of `task` and returns the task with only
    /// the entries its sandbox may mount. Called only for a task that declares attachments.
    ///
    /// # Errors
    ///
    /// When the task must not run: an entry is refused, or the entries
    /// cannot be judged. The error is shown to the person who ran the task.
    fn gate(&self, ctx: &Context, task_name: &str, task: mfile::Task) -> Result<GatedTask, Error>;

    /// Judge the mappings the packages of task `task_name` declare, for an
    /// environment whose `~/` is the ambient home ([`crate::AttachmentHome::Ambient`]).
    /// `mappings` holds each entry as the package declared it, with the
    /// package's name, directory entries first. The default allows them.
    ///
    /// Called only when at least one package declares a mapping, before
    /// anything is read or mounted.
    ///
    /// # Errors
    ///
    /// When the task must not run with these mappings. The error is shown to
    /// the person who ran the task.
    fn gate_package_mappings(
        &self,
        task_name: &str,
        mappings: &[PackageMapping<'_>],
    ) -> Result<(), Error> {
        let _ = (task_name, mappings);
        Ok(())
    }
}

/// One mapping a package declares, as [`TaskAttachmentGate::gate_package_mappings`]
/// is given it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageMapping<'a> {
    /// The path as the package declared it.
    pub declared: &'a str,
    /// Whether it maps a file rather than a directory.
    pub is_file: bool,
    /// The package that declares it.
    pub package: &'a str,
}

/// A task that passed [`gate_task_attachments`].
#[derive(Debug)]
pub struct GatedTask {
    /// The task, with only the attachment entries the sandbox may mount.
    pub task: mfile::Task,
    /// The entries an `ignore` rule dropped, as declared. The task runs without them.
    pub ignored: Vec<String>,
}

impl GatedTask {
    /// One line naming the dropped entries, or `None` when nothing was dropped.
    #[must_use]
    pub fn ignored_notice(&self, task_name: &str) -> Option<String> {
        if self.ignored.is_empty() {
            return None;
        }
        Some(format!(
            "task `{task_name}`: not mounting {} (ignored by `[patches]` in user_policy.toml)",
            self.ignored.join(", ")
        ))
    }
}

/// Applies the context's `[patches]` policy to a task run by name.
///
/// A task without attachments, or any task under [`TaskAttachmentPolicy::Ungated`], is returned untouched.
///
/// # Errors
///
/// Whatever the context's gate refuses the task with.
pub fn gate_task_attachments(
    ctx: &Context,
    task_name: &str,
    task: mfile::Task,
) -> Result<GatedTask, Error> {
    let has_attachments = !(task.attachment.dir.is_empty() && task.attachment.file.is_empty());
    match ctx.daemon.config.task_attachment_policy() {
        TaskAttachmentPolicy::Gated(gate) if has_attachments => gate.gate(ctx, task_name, task),
        TaskAttachmentPolicy::Ungated | TaskAttachmentPolicy::Gated(_) => Ok(GatedTask {
            task,
            ignored: Vec::new(),
        }),
    }
}
