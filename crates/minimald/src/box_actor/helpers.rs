//! Attachment materialization, lifecycle-hook running and logging, composition loading, name
//! registration, and the inherited-environment builder for [`super`]'s box implementation.

use super::*;

/// Copies every `composition.attachments()` entry from the staged `<workspace>/patches/<dest>` into
/// the session's home dir at the same relative path. A missing staged attachment is an `io::Error`.
///
/// `fs::copy` carries the source's permission bits across, which keeps an attached script
/// executable. A read-then-write would flatten every attachment to the daemon's umask default.
pub(crate) async fn materialize_attachments_into_home(
    attachments_dir: &DaemonAbsPath,
    home_dir: &DaemonAbsPath,
    composition: &Composition,
) -> Result<(), std::io::Error> {
    for sp in composition.attachments() {
        let dest = sp.attachment().destination().as_utf8_path();
        let src = attachments_dir.as_utf8_path().join(dest);
        let target = home_dir.as_utf8_path().join(dest);
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent.as_std_path()).await?;
        }
        tokio::fs::copy(src.as_std_path(), target.as_std_path())
            .await
            .map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!(
                        "materializing attachment {} → {}: {e}",
                        src.as_str(),
                        target.as_str()
                    ),
                )
            })?;
    }
    Ok(())
}

/// Runs the box's hooks for `event` and logs what each one did.
///
/// Returns an empty list when the box has no composition or no live host, because there is
/// no sandbox for a hook to enter. That is not an error, and teardown must proceed.
pub(super) async fn run_box_hooks(
    inner: &BoxInner,
    record: &BoxRecordHandle,
    event: crate::hooks::HookEvent,
) -> Vec<crate::hooks::HookOutcome> {
    use boxes::store::BoxObject as _;

    let BoxInner::Active {
        composition: Some(composition),
        host: Some((handle, _)),
        ..
    } = inner
    else {
        return Vec::new();
    };
    let object = match record.object().await {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(
                event = event.as_str(),
                error = %e,
                "reading the session record failed; skipping lifecycle hooks",
            );
            return Vec::new();
        }
    };
    let name = registry_name(object.record());
    let ctx = crate::hooks::HookContext {
        box_id: *record.id(),
        box_name: &name,
        composition,
        hooks_dir: object.hooks_path(),
        workspace: object.workspace_path(),
    };
    // Teardown hooks share one budget so they cannot hold a box open. Setup hooks run
    // unbounded (see [`crate::hooks::run_hooks`]).
    let budget = event.is_teardown().then_some(TEARDOWN_HOOK_BUDGET);
    let outcomes = crate::hooks::run_hooks(
        handle,
        &ctx,
        event,
        crate::hooks::HookOutput::Capture,
        budget,
    )
    .await;
    log_hook_outcomes(&name, &outcomes);
    outcomes
}

/// Emits one record per hook run. Failures are warnings and carry the captured output, which is
/// usually the only explanation of why the hook failed.
pub(crate) fn log_hook_outcomes(box_name: &str, outcomes: &[crate::hooks::HookOutcome]) {
    for o in outcomes {
        if o.failed() {
            tracing::warn!(
                session = box_name,
                event = o.event,
                declared_by = %o.declared_by,
                status = ?o.status,
                output = %o.output,
                "lifecycle hook failed",
            );
        } else {
            tracing::info!(
                session = box_name,
                event = o.event,
                declared_by = %o.declared_by,
                "lifecycle hook ran",
            );
        }
    }
}

/// True when `composition` has a hook whose external script reaches the daemon only through the
/// hook-script upload, so finalizing must wait for it.
///
/// Inline hooks carry their body in the composition and upload nothing. Project hooks arrive
/// with the project tree, and [`crate::hooks::read_script`] reads them from the workspace.
/// Waiting on the marker for either would wait on an upload that is never sent.
pub(crate) fn composition_needs_staged_scripts(composition: &Composition) -> bool {
    use boxes::core::lifecyclehook::{HookScript, HookScriptBody};
    use boxes::core::source::{Provenanced, Source};
    composition
        .lifecycle_hooks()
        .iter()
        .filter(|ph| !matches!(ph.source(), Source::Project { .. }))
        .any(|ph| {
            let hook = ph.hook();
            [
                hook.on_activate(),
                hook.on_destroy(),
                hook.on_attach(),
                hook.on_detach(),
            ]
            .into_iter()
            .flatten()
            .map(HookScript::body)
            .any(|b| matches!(b, HookScriptBody::External(_)))
        })
}

/// Loads the persisted composition snapshot for an `Active` session brought up from disk.
/// Returns `None` with a warning when the sidecar is missing or corrupt, and the launcher falls
/// back to its baseline set.
pub(crate) async fn load_composition(record: &BoxRecordHandle) -> Option<Arc<Composition>> {
    match record.load_composition().await {
        Ok(Some(comp)) => Some(Arc::new(comp)),
        Ok(None) => {
            tracing::warn!(
                session_id = %record.id(),
                "no composition snapshot for Active session; falling back to baseline",
            );
            None
        }
        Err(e) => {
            tracing::warn!(
                session_id = %record.id(),
                error = %e,
                "failed to load composition snapshot; falling back to baseline",
            );
            None
        }
    }
}

/// The session's name, or the project directory's basename when unnamed. Used as the registered
/// hostname and the session host's display name.
pub(crate) fn registry_name(record: &Record) -> String {
    match &record.name {
        Some(s) => s.clone(),
        None => record
            .project_path
            .file_name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "session".to_string()),
    }
}

/// The server-side `AcceptEnv` allowlist: `LANG`, `LC_*` and `TZ`. Everything else the client
/// set on the channel is control plumbing read by the daemon and must not leak into the shell
/// environment.
pub(crate) fn inherited_box_env(
    channel_env: &std::collections::BTreeMap<String, String>,
) -> Vec<(String, String)> {
    channel_env
        .iter()
        .filter(|(k, _)| k.as_str() == "LANG" || k.as_str() == "TZ" || k.starts_with("LC_"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}
