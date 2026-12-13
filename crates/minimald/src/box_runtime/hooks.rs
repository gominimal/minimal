//! The lifecycle hooks a host runs, and the per-attach environment files it publishes.

use super::*;

/// An owned snapshot of everything a hook run needs. A `Host` holds a non-`Sync` `dyn NetGuard`,
/// so a `&Host` kept across an await would make the session future non-`Send`.
pub(super) struct HookPlan {
    pub(super) event: crate::hooks::HookEvent,
    pub(super) commands: crate::hooks::InjectedCommands,
    pub(super) composition: Arc<boxes::core::compose::Composition>,
    pub(super) session_id: boxes::SessionId,
    pub(super) session_name: String,
    pub(super) hooks_dir: paths::DaemonAbsPath,
    pub(super) workspace: paths::DaemonAbsPath,
    pub(super) output: crate::hooks::HookOutput,
}

/// Writes `env` into [`ATTACH_ENV_SH_REL`], [`ATTACH_ENV_FISH_REL`], and [`ATTACH_ENV_JSON_REL`]
/// under the session's `home` directory. A running shell cannot have its `environ` rewritten, so
/// it re-reads these files through the hooks `crate::env` installs. The daemon writes them from
/// its side of the session home, so they work before anything runs in the session.
///
/// Best-effort. A failure costs a stale `TERM` and must not refuse an attach.
pub(super) async fn write_connection_env(home: paths::DaemonAbsPath, env: ConnectionEnv) {
    // A client that carries no facts could not describe its terminal. Leave the last attach's
    // files in place.
    if env.is_empty() {
        return;
    }

    let dir = home.sub_path_unchecked(ATTACH_ENV_DIR_REL);
    if let Err(e) = tokio::fs::create_dir_all(dir.as_str()).await {
        tracing::warn!(error = %e, dir = %dir, "creating the per-attach env dir");
        return;
    }

    let mut sh = String::from("# Written by minimald on attach; edits are lost.\n");
    let mut fish = sh.clone();
    for (k, v) in &env {
        // Single quotes are the only quoting both shells read literally. POSIX has no escape
        // inside them, so a quote is closed, escaped, and reopened. Fish takes a backslash escape.
        sh.push_str(&format!("export {k}='{}'\n", v.replace('\'', r"'\''")));
        fish.push_str(&format!(
            "set -gx {k} '{}'\n",
            v.replace('\\', r"\\").replace('\'', r"\'")
        ));
    }

    // A failure here is not fatal to the other files.
    let json = match serde_json_lenient::to_string_pretty(&env) {
        Ok(j) => Some(j),
        Err(e) => {
            tracing::warn!(error = %e, "rendering the per-attach env as JSON");
            None
        }
    };

    let files = [
        (ATTACH_ENV_SH_REL, Some(sh)),
        (ATTACH_ENV_FISH_REL, Some(fish)),
        (ATTACH_ENV_JSON_REL, json),
    ];
    for (rel, body) in files {
        let Some(body) = body else { continue };
        let path = home.sub_path_unchecked(rel);

        // Rename a sibling over the destination instead of truncating in place. A shell sources
        // these files before every command, and a truncated `export TERM='xterm-256co` is a
        // syntax error. `rename(2)` is atomic within a directory.
        let tmp = home.sub_path_unchecked(&format!(
            "{rel}.{}.{}.tmp",
            std::process::id(),
            ATTACH_ENV_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        if let Err(e) = tokio::fs::write(tmp.as_str(), body).await {
            tracing::warn!(error = %e, path = %tmp, "writing the per-attach env file");
            // The sibling may exist and must not accumulate.
            let _ = tokio::fs::remove_file(tmp.as_str()).await;
            continue;
        }
        if let Err(e) = tokio::fs::rename(tmp.as_str(), path.as_str()).await {
            tracing::warn!(error = %e, path = %path, "publishing the per-attach env file");
            let _ = tokio::fs::remove_file(tmp.as_str()).await;
        }
    }
}

/// Keeps two concurrent attaches from picking the same temporary file in
/// [`write_connection_env`].
pub(super) static ATTACH_ENV_SEQ: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Runs a snapshotted plan and warns on any hook that failed. A failing hook never refuses an
/// attach or blocks a detach.
pub(super) async fn run_hook_plan(plan: HookPlan) {
    let ctx = crate::hooks::HookContext {
        session_id: plan.session_id,
        session_name: &plan.session_name,
        composition: &plan.composition,
        hooks_dir: plan.hooks_dir,
        workspace: plan.workspace,
    };
    // No budget: `on_attach` is the only event routed through the host, and the user can
    // interrupt it.
    for o in crate::hooks::run_hooks(&plan.commands, &ctx, plan.event, plan.output, None).await {
        if o.failed() {
            tracing::warn!(
                session = plan.session_name,
                event = o.event,
                declared_by = %o.declared_by,
                status = ?o.status,
                "lifecycle hook failed",
            );
        }
    }
}
