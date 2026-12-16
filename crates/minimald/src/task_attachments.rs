//! The rule the daemon applies to a task's `attachments.dir` / `attachments.file` entries
//! (inbox#602).
//!
//! A task's entries come from the project's `minimal.toml`, and the copy the
//! daemon reads is the one in the box's working tree, which anything in the box
//! can edit. The daemon holds no copy of the user's `[patches]` policy to judge
//! them against, so by itself it allows only what stays inside the box: an
//! entry under `~/`, which the daemon expands against the session's home (see
//! [`mctx::AttachmentHome::Session`]; `mctx` refuses a link or a `..` on such a
//! path). Any other entry names a path on the machine the daemon runs on.
//!
//! `min task run` judges those entries of the host's file against the policy
//! before it creates the box, and the create carries each decision
//! ([`boxes::Record::host_task_attachments`]). A launch mounts an entry outside
//! `~/` only as the record holds it ([`launch_attachments`]), and refuses the
//! task for any other before anything is read or mounted. A daemon in a VM
//! refuses a create that carries one to be mounted
//! ([`refuse_host_entries_in_a_vm`]). A loadout's attachments, which `min` judges against the policy too, copy host
//! files into the box at activation; they are not a live mount.
//!
//! A nested `run <task>` that a task's sandbox sends over its environment
//! channel is judged by [`NestedTaskAttachmentGate`], set on every context the
//! daemon builds ([`config_builder`]). That path expands `~/` against the
//! daemon's own home, not the box's, so it refuses every entry.

use std::sync::Arc;

/// The first entry of `attachment` that is not under `~/`, as declared, and
/// whether it is a file entry. Directory entries come first, each kind in
/// declaration-key order, so the same entry is named on every run.
fn first_entry_outside_home(attachment: &mfile::EnvAttachments) -> Option<(&str, bool)> {
    let dirs = attachment.dir.keys().map(|key| (key.as_str(), false));
    let files = attachment.file.keys().map(|key| (key.as_str(), true));
    dirs.chain(files).find(|(key, _)| !key.starts_with("~/"))
}

/// `attachments.dir` or `attachments.file`, for a refusal naming an entry.
fn kind(is_file: bool) -> &'static str {
    if is_file {
        "attachments.file"
    } else {
        "attachments.dir"
    }
}

/// Refuses task `task_name` when `attachment` declares an entry that is not under
/// `~/`.
///
/// # Errors
///
/// The refusal text, naming the task and the first such entry.
pub(crate) fn refuse_attachments_outside_home(
    task_name: &str,
    attachment: &mfile::EnvAttachments,
) -> Result<(), String> {
    let Some((entry, is_file)) = first_entry_outside_home(attachment) else {
        return Ok(());
    };
    Err(format!(
        "refused task '{task}': its `{kind}` entry `{entry}` is not under `~/`, the session's \
         home, and a task may attach in only paths there; a loadout copies host files in at \
         activation, not as a live mount",
        task = task_name.escape_debug(),
        kind = kind(is_file),
        entry = entry.escape_debug(),
    ))
}

/// Refuses a create that carries `held`, task attachment entries outside
/// `~/`, on a daemon that runs in a VM (`in_microvm`, the daemon's own
/// [`crate::server::Config::in_microvm`]), when one of them is to be mounted.
/// Each names a path on the machine `min` runs on, and in a guest the same
/// path names something else. An entry the policy ignored is left out of the
/// box ([`launch_attachments`]), so it needs no path of either machine.
///
/// # Errors
///
/// The refusal text, naming the first entry to be mounted.
pub(crate) fn refuse_host_entries_in_a_vm(
    in_microvm: bool,
    held: &[boxes::HostTaskAttachment],
) -> Result<(), String> {
    let mounted = held
        .iter()
        .find(|entry| entry.decision != boxes::HostTaskAttachmentDecision::Ignored);
    match mounted {
        Some(entry) if in_microvm => Err(format!(
            "the task's attachment `{entry}` is not under `~/`: it names a path on the machine \
             `min` runs on, and this box runs in a VM, which does not see that path. Only a box \
             of a native Linux daemon can attach one. No box was created.",
            entry = entry.path.escape_debug(),
        )),
        _ => Ok(()),
    }
}

/// The entries of `attachment`, task `task_name`'s table, that a launch of
/// the task's box mounts.
///
/// An entry under `~/` is one. An entry outside it is one only when
/// `approved`, the entries the creating client judged against the user's
/// `[patches]` policy, holds it with the same kind and the setting the task
/// declares: the box's copy of the file cannot add an entry, or make a
/// read-only one read-write. An entry `approved` holds as ignored is left
/// out.
///
/// # Errors
///
/// The refusal text, naming the task and the first entry outside `~/` that
/// `approved` does not hold so. Directory entries come first, each kind in
/// declaration-key order.
pub(crate) fn launch_attachments(
    task_name: &str,
    mut attachment: mfile::EnvAttachments,
    approved: &[boxes::HostTaskAttachment],
) -> Result<mfile::EnvAttachments, String> {
    use boxes::HostTaskAttachmentDecision as Decision;
    for is_file in [false, true] {
        let table = if is_file {
            &mut attachment.file
        } else {
            &mut attachment.dir
        };
        let mut ignored = Vec::new();
        for (entry, setting) in table.iter() {
            if entry.starts_with("~/") {
                continue;
            }
            let declared = match setting {
                mfile::AttachmentSetting::ReadOnly => Decision::ReadOnly,
                mfile::AttachmentSetting::ReadWrite => Decision::ReadWrite,
            };
            let decided = approved
                .iter()
                .find(|held| held.file == is_file && held.path == *entry)
                .map(|held| held.decision);
            match decided {
                Some(Decision::Ignored) => ignored.push(entry.clone()),
                Some(decision) if decision == declared => {}
                _ => {
                    return Err(format!(
                        "refused task '{task}': its `{kind}` entry `{entry}` is not under `~/`, \
                         the session's home, and no `min task run` on the host approved it for \
                         this box; a loadout copies host files in at activation, not as a live \
                         mount",
                        task = task_name.escape_debug(),
                        kind = kind(is_file),
                        entry = entry.escape_debug(),
                    ));
                }
            }
        }
        for entry in ignored {
            table.remove(&entry);
        }
    }
    Ok(attachment)
}

/// The gate of a nested `run <task>` sent over a task sandbox's environment
/// channel, on a context the daemon built. It refuses a task that declares
/// any attachment entry. The refusal names `min task run <task>` only when every
/// entry is under `~/`, since that run refuses any other entry too.
#[derive(Debug, Default)]
pub(crate) struct NestedTaskAttachmentGate;

impl mctx::TaskAttachmentGate for NestedTaskAttachmentGate {
    fn gate(
        &self,
        _ctx: &mctx::Context,
        task_name: &str,
        task: mfile::Task,
    ) -> Result<mctx::GatedTask, mctx::Error> {
        let dirs = task.attachment.dir.keys().map(|key| (key.as_str(), false));
        let files = task.attachment.file.keys().map(|key| (key.as_str(), true));
        match dirs.chain(files).next() {
            None => Ok(mctx::GatedTask {
                task,
                ignored: Vec::new(),
            }),
            Some((entry, is_file)) => {
                let task_name = task_name.escape_debug();
                let remedy = if first_entry_outside_home(&task.attachment).is_none() {
                    format!("; run it with `min task run {task_name}` instead")
                } else {
                    String::new()
                };
                Err(mctx::Error::Other(anyhow::anyhow!(
                    "refused task '{task_name}': its `{kind}` entry `{entry}` cannot be attached, \
                       since a task run from inside another task may attach nothing{remedy}",
                    kind = kind(is_file),
                    entry = entry.escape_debug(),
                )))
            }
        }
    }
}

/// The task attachment policy of every context the daemon builds.
fn policy() -> mctx::TaskAttachmentPolicy {
    mctx::TaskAttachmentPolicy::Gated(Arc::new(NestedTaskAttachmentGate))
}

/// A config builder for a context the daemon builds, with [`policy`] set.
pub(crate) fn config_builder() -> mctx::ConfigBuilder {
    mctx::ConfigBuilder::new().with_task_attachment_policy(policy())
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

    #[test]
    fn a_daemon_in_a_vm_refuses_a_create_that_carries_a_host_entry() {
        let held = [boxes::HostTaskAttachment {
            path: "/work/build-cache".to_string(),
            file: false,
            decision: boxes::HostTaskAttachmentDecision::ReadWrite,
        }];
        let refused = refuse_host_entries_in_a_vm(true, &held).unwrap_err();
        assert!(
            refused.contains("`/work/build-cache`") && refused.contains("this box runs in a VM"),
            "{refused}"
        );
        assert!(refuse_host_entries_in_a_vm(false, &held).is_ok());
        assert!(refuse_host_entries_in_a_vm(true, &[]).is_ok());
    }

    /// An entry the policy ignored is left out of the box, so a VM's daemon
    /// admits a create whose every entry outside `~/` is ignored. Beside an
    /// entry to be mounted, the refusal names that entry.
    #[test]
    fn a_daemon_in_a_vm_admits_a_create_whose_host_entries_are_all_ignored() {
        use boxes::HostTaskAttachmentDecision as Decision;
        let held = |path: &str, decision: Decision| boxes::HostTaskAttachment {
            path: path.to_string(),
            file: false,
            decision,
        };
        let ignored = [held("/work/ignored", Decision::Ignored)];
        assert!(refuse_host_entries_in_a_vm(true, &ignored).is_ok());

        for decision in [Decision::ReadOnly, Decision::ReadWrite] {
            let mixed = [
                held("/work/ignored", Decision::Ignored),
                held("/work/build-cache", decision),
            ];
            let refused = refuse_host_entries_in_a_vm(true, &mixed).unwrap_err();
            assert!(
                refused.contains("`/work/build-cache`") && !refused.contains("/work/ignored"),
                "{decision:?}: {refused}"
            );
        }
    }

    fn attachments(dirs: &[&str], files: &[&str]) -> mfile::EnvAttachments {
        let entries = |keys: &[&str]| {
            keys.iter()
                .map(|key| ((*key).to_string(), mfile::AttachmentSetting::ReadOnly))
                .collect()
        };
        mfile::EnvAttachments {
            dir: entries(dirs),
            file: entries(files),
        }
    }

    #[test]
    fn an_entry_under_home_passes() {
        let attachment = attachments(&["~/.cache/tool"], &["~/.toolrc"]);
        assert_eq!(refuse_attachments_outside_home("t", &attachment), Ok(()));
        assert_eq!(
            refuse_attachments_outside_home("t", &attachments(&[], &[])),
            Ok(())
        );
    }

    #[test]
    fn an_absolute_entry_is_refused_with_the_task_and_the_entry() {
        let err = refuse_attachments_outside_home("peek", &attachments(&["~/ok", "/etc"], &[]))
            .unwrap_err();
        assert_eq!(
            err,
            "refused task 'peek': its `attachments.dir` entry `/etc` is not under `~/`, the session's \
             home, and a task may attach in only paths there; a loadout copies host files in at \
             activation, not as a live mount"
        );
        let err = refuse_attachments_outside_home("peek", &attachments(&[], &["/run/x.sock"]))
            .unwrap_err();
        assert!(
            err.contains("`attachments.file` entry `/run/x.sock`"),
            "{err}"
        );
    }

    #[test]
    fn an_entry_that_is_neither_absolute_nor_under_home_is_refused() {
        for entry in ["relative/dir", "~", "~other/x", "./x"] {
            let err =
                refuse_attachments_outside_home("t", &attachments(&[entry], &[])).unwrap_err();
            assert!(err.contains(&format!("entry `{entry}`")), "{entry}: {err}");
        }
    }

    #[test]
    fn a_control_character_in_an_entry_is_escaped() {
        let err = refuse_attachments_outside_home("t", &attachments(&["/a\nb"], &[])).unwrap_err();
        assert!(err.contains("`/a\\nb`"), "{err}");
        assert!(!err.contains('\n'), "{err}");
    }

    #[test]
    fn the_daemon_config_gates_task_attachments() {
        let config = config_builder().build().unwrap();
        assert!(matches!(
            config.task_attachment_policy(),
            mctx::TaskAttachmentPolicy::Gated(_)
        ));
    }

    /// The daemon's contexts gate a nested `run <task>`: a task with any
    /// attachment entry, `~/` or absolute, is refused, and one with none passes.
    #[test]
    fn daemon_contexts_refuse_every_attachment_on_a_nested_run() {
        let (_repo, _state, mut ctx) = fixture_ctx(
            "[tasks.abs]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
             attachments.dir.\"/etc\" = \"read-only\"\n\n\
             [tasks.home]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
             attachments.file.\"~/.toolrc\" = \"read-only\"\n\n\
             [tasks.plain]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n",
        );
        for (name, entry) in [
            ("abs", Some("/etc")),
            ("home", Some("~/.toolrc")),
            ("plain", None),
        ] {
            let graph = ctx.graph_from_all_packages().unwrap();
            let (task, _) = ctx.task(graph, name).unwrap().unwrap();
            let gated = mctx::gate_task_attachments(&ctx, name, task);
            match entry {
                Some(entry) => {
                    let err = gated.unwrap_err().to_string();
                    assert!(err.contains(&format!("entry `{entry}`")), "{name}: {err}");
                    assert!(err.contains("may attach nothing"), "{name}: {err}");
                    let remedy = format!("run it with `min task run {name}` instead");
                    assert_eq!(err.contains(&remedy), name == "home", "{name}: {err}");
                }
                None => assert!(gated.is_ok(), "{name}"),
            }
        }
    }
}
