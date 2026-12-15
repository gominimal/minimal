//! Resolves and validates external lifecycle-hook scripts on the client before upload.
//!
//! A script's relative path is anchored by the hook's [`Source`]:
//! `<config>/minimal/loadouts/<name>/` for a loadout, the project root for a project. Validation
//! runs here so a bad path fails locally, before a session exists on the daemon.

use camino::{Utf8Path, Utf8PathBuf};

use crate::core::lifecyclehook::{HookScript, HookScriptBody, staged_script_path};
use crate::core::source::{Provenanced, ProvenancedHook, Source};

/// Why an external hook script could not be staged.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StageError {
    #[error("hook script `{script}` from {declared_by}: no such directory `{anchor}`")]
    MissingAnchor {
        script: Utf8PathBuf,
        declared_by: String,
        anchor: Utf8PathBuf,
    },

    /// A component of the path is a symlink. A symlink is the one way a path that passes every
    /// other check can still resolve outside its anchor.
    #[error(
        "hook script `{script}` from {declared_by}: `{component}` is a symlink, which is not allowed"
    )]
    SymlinkComponent {
        script: Utf8PathBuf,
        declared_by: String,
        component: Utf8PathBuf,
    },

    #[error("hook script `{script}` from {declared_by}: no such file `{resolved}`")]
    NotFound {
        script: Utf8PathBuf,
        declared_by: String,
        resolved: Utf8PathBuf,
    },

    #[error("hook script `{script}` from {declared_by}: `{resolved}` is not a regular file")]
    NotAFile {
        script: Utf8PathBuf,
        declared_by: String,
        resolved: Utf8PathBuf,
    },

    #[error("hook script `{script}` from {declared_by}: reading `{resolved}`: {source_err}")]
    Io {
        script: Utf8PathBuf,
        declared_by: String,
        resolved: Utf8PathBuf,
        #[source]
        source_err: std::io::Error,
    },
}

/// Where each kind of contributor's external scripts are anchored.
///
/// Both anchors are [`HostAbsPath`](paths::HostAbsPath), because a relative anchor would silently
/// resolve against the process's working directory.
#[derive(Debug, Clone)]
pub struct ScriptAnchors {
    /// A loadout named `dev` anchors its scripts at `<loadouts_dir>/dev/`.
    pub loadouts_dir: paths::HostAbsPath,
    pub project_root: paths::HostAbsPath,
}

impl ScriptAnchors {
    /// The directory `source`'s scripts resolve against, or `None` for a source that cannot
    /// declare scripts.
    #[must_use]
    pub fn for_source(&self, source: &Source) -> Option<paths::HostAbsPath> {
        match source {
            // `Source::loadout_dir` rejects a loadout name that is not a single path component,
            // as `staged_script_path` does. Such a name has no anchor, so its scripts never stage.
            // `$LOADOUT_ROOT` resolves to the same directory, so a loadout's scripts and attachment
            // sources share it.
            Source::UserLoadout { .. } => source.loadout_dir(&self.loadouts_dir),
            Source::Project { .. } => Some(self.project_root.clone()),
            Source::Package { .. } => None,
        }
    }
}

/// One external script resolved on the host and ready to upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedScript {
    pub host_path: Utf8PathBuf,
    /// Path within the session's staged-hooks directory, from [`staged_script_path`]. The daemon
    /// recomputes the same value from the hook's source.
    pub staged: Utf8PathBuf,
}

/// Resolve and validate every external script the given hooks declare.
///
/// Inline scripts are skipped. Two hooks naming the same script from the same source stage it once.
///
/// # Errors
///
/// Returns the first [`StageError`].
pub fn stage_external_scripts(
    hooks: &[ProvenancedHook],
    anchors: &ScriptAnchors,
) -> Result<Vec<StagedScript>, StageError> {
    let mut out: Vec<StagedScript> = Vec::new();
    for ph in hooks {
        let source = ph.source();
        let Some(anchor) = anchors.for_source(source) else {
            // The gate denies any package-sourced hook.
            continue;
        };
        let hook = ph.hook();
        for script in [
            hook.on_activate(),
            hook.on_destroy(),
            hook.on_attach(),
            hook.on_detach(),
        ]
        .into_iter()
        .flatten()
        {
            let Some(staged) = external_staged_path(source, script) else {
                continue;
            };
            let HookScriptBody::External(rel) = script.body() else {
                continue;
            };
            let host_path = resolve_under_anchor(&anchor, rel.as_utf8_path(), source)?;
            let candidate = StagedScript { host_path, staged };
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        }
    }
    Ok(out)
}

/// The staged path for `script`, or `None` when it is inline or its source cannot stage.
fn external_staged_path(source: &Source, script: &HookScript) -> Option<Utf8PathBuf> {
    match script.body() {
        HookScriptBody::Inline(_) => None,
        HookScriptBody::External(rel) => staged_script_path(source, rel),
    }
}

/// Resolve `rel` under `anchor`, rejecting a symlink at any component.
///
/// Each component is stat'd with `symlink_metadata` as the path is walked. Canonicalizing instead
/// would follow symlinks and hide that a link was taken. `rel` comes from a
/// [`ConfigRelPath`](paths::ConfigRelPath), which rejects `..` and absolute paths.
fn resolve_under_anchor(
    anchor: &paths::HostAbsPath,
    rel: &Utf8Path,
    source: &Source,
) -> Result<Utf8PathBuf, StageError> {
    let label = source.to_string();
    let script = rel.to_owned();
    let anchor = anchor.as_utf8_path();

    match std::fs::symlink_metadata(anchor.as_std_path()) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(StageError::MissingAnchor {
                script,
                declared_by: label,
                anchor: anchor.to_owned(),
            });
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StageError::MissingAnchor {
                script,
                declared_by: label,
                anchor: anchor.to_owned(),
            });
        }
        Err(e) => {
            return Err(StageError::Io {
                script,
                declared_by: label,
                resolved: anchor.to_owned(),
                source_err: e,
            });
        }
    }

    let mut current = anchor.to_owned();
    let mut components = rel.components().peekable();
    while let Some(component) = components.next() {
        current = current.join(component.as_str());
        let is_last = components.peek().is_none();
        let meta = match std::fs::symlink_metadata(current.as_std_path()) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StageError::NotFound {
                    script,
                    declared_by: label,
                    resolved: current,
                });
            }
            Err(e) => {
                return Err(StageError::Io {
                    script,
                    declared_by: label,
                    resolved: current,
                    source_err: e,
                });
            }
        };
        // Checked on the last component too: a symlinked leaf can point outside the anchor.
        if meta.file_type().is_symlink() {
            return Err(StageError::SymlinkComponent {
                script,
                declared_by: label,
                component: current,
            });
        }
        if is_last && !meta.is_file() {
            return Err(StageError::NotAFile {
                script,
                declared_by: label,
                resolved: current,
            });
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lifecyclehook::LifecycleHook;

    fn anchors(root: &Utf8Path) -> ScriptAnchors {
        ScriptAnchors {
            loadouts_dir: paths::HostAbsPath::try_new(root.join("loadouts")).unwrap(),
            project_root: paths::HostAbsPath::try_new(root.join("proj")).unwrap(),
        }
    }

    fn loadout_source() -> Source {
        Source::UserLoadout { name: "dev".into() }
    }

    fn project_source(root: &Utf8Path) -> Source {
        Source::Project {
            path: paths::HostPath::try_new(root.join("proj")).unwrap(),
        }
    }

    fn hook_with_activate(script: HookScript, source: Source) -> ProvenancedHook {
        let h = LifecycleHook::builder()
            .with_on_activate(script)
            .build()
            .unwrap();
        ProvenancedHook::new(h, source)
    }

    fn make_loadout_dir(root: &Utf8Path) -> Utf8PathBuf {
        let d = root.join("loadouts").join("dev");
        std::fs::create_dir_all(d.as_std_path()).unwrap();
        d
    }

    #[test]
    fn inline_scripts_need_no_staging() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        make_loadout_dir(root);
        let hooks = vec![hook_with_activate(
            HookScript::inline("echo hi"),
            loadout_source(),
        )];
        let staged = stage_external_scripts(&hooks, &anchors(root)).unwrap();
        assert!(staged.is_empty(), "expected empty, got {staged:?}");
    }

    #[test]
    fn loadout_script_resolves_under_its_own_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let dir = make_loadout_dir(root);
        std::fs::write(dir.join("activate.sh").as_std_path(), "echo hi\n").unwrap();

        let hooks = vec![hook_with_activate(
            HookScript::try_external("activate.sh").unwrap(),
            loadout_source(),
        )];
        let staged = stage_external_scripts(&hooks, &anchors(root)).unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].host_path, dir.join("activate.sh"));
        assert_eq!(
            staged[0].staged,
            Utf8PathBuf::from("loadout/dev/activate.sh")
        );
    }

    #[test]
    fn project_script_resolves_under_the_project_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let proj = root.join("proj").join("scripts");
        std::fs::create_dir_all(proj.as_std_path()).unwrap();
        std::fs::write(proj.join("setup.sh").as_std_path(), "echo hi\n").unwrap();

        let hooks = vec![hook_with_activate(
            HookScript::try_external("scripts/setup.sh").unwrap(),
            project_source(root),
        )];
        let staged = stage_external_scripts(&hooks, &anchors(root)).unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(
            staged[0].staged,
            Utf8PathBuf::from("project/scripts/setup.sh")
        );
    }

    #[test]
    fn symlinked_script_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let dir = make_loadout_dir(root);
        std::fs::write(dir.join("real.sh").as_std_path(), "echo hi\n").unwrap();
        std::os::unix::fs::symlink(
            dir.join("real.sh").as_std_path(),
            dir.join("link.sh").as_std_path(),
        )
        .unwrap();

        let hooks = vec![hook_with_activate(
            HookScript::try_external("link.sh").unwrap(),
            loadout_source(),
        )];
        let err = stage_external_scripts(&hooks, &anchors(root)).unwrap_err();
        assert!(
            matches!(err, StageError::SymlinkComponent { .. }),
            "got: {err:?}",
        );
    }

    #[test]
    fn symlinked_intermediate_directory_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let dir = make_loadout_dir(root);
        let outside = root.join("outside");
        std::fs::create_dir_all(outside.as_std_path()).unwrap();
        std::fs::write(outside.join("evil.sh").as_std_path(), "echo pwned\n").unwrap();
        std::os::unix::fs::symlink(outside.as_std_path(), dir.join("sub").as_std_path()).unwrap();

        let hooks = vec![hook_with_activate(
            HookScript::try_external("sub/evil.sh").unwrap(),
            loadout_source(),
        )];
        let err = stage_external_scripts(&hooks, &anchors(root)).unwrap_err();
        assert!(
            matches!(err, StageError::SymlinkComponent { .. }),
            "got: {err:?}",
        );
    }

    #[test]
    fn missing_script_is_reported_with_its_path() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        make_loadout_dir(root);
        let hooks = vec![hook_with_activate(
            HookScript::try_external("nope.sh").unwrap(),
            loadout_source(),
        )];
        let err = stage_external_scripts(&hooks, &anchors(root)).unwrap_err();
        assert!(matches!(err, StageError::NotFound { .. }), "got: {err:?}");
        assert!(err.to_string().contains("nope.sh"), "got: {err}");
    }

    #[test]
    fn directory_in_place_of_a_script_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let dir = make_loadout_dir(root);
        std::fs::create_dir_all(dir.join("adir").as_std_path()).unwrap();
        let hooks = vec![hook_with_activate(
            HookScript::try_external("adir").unwrap(),
            loadout_source(),
        )];
        let err = stage_external_scripts(&hooks, &anchors(root)).unwrap_err();
        assert!(matches!(err, StageError::NotAFile { .. }), "got: {err:?}");
    }

    #[test]
    fn missing_loadout_script_directory_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let hooks = vec![hook_with_activate(
            HookScript::try_external("activate.sh").unwrap(),
            loadout_source(),
        )];
        let err = stage_external_scripts(&hooks, &anchors(root)).unwrap_err();
        assert!(
            matches!(err, StageError::MissingAnchor { .. }),
            "got: {err:?}",
        );
        assert!(err.to_string().contains("loadouts/dev"), "got: {err}");
    }

    #[test]
    fn duplicate_scripts_collapse() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let dir = make_loadout_dir(root);
        std::fs::write(dir.join("a.sh").as_std_path(), "echo hi\n").unwrap();

        let hooks = vec![
            hook_with_activate(HookScript::try_external("a.sh").unwrap(), loadout_source()),
            hook_with_activate(HookScript::try_external("a.sh").unwrap(), loadout_source()),
        ];
        assert_eq!(
            stage_external_scripts(&hooks, &anchors(root))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn all_four_transitions_are_staged() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let dir = make_loadout_dir(root);
        for f in ["a.sh", "d.sh", "at.sh", "dt.sh"] {
            std::fs::write(dir.join(f).as_std_path(), "echo hi\n").unwrap();
        }
        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::try_external("a.sh").unwrap())
            .with_on_destroy(HookScript::try_external("d.sh").unwrap())
            .with_on_attach(HookScript::try_external("at.sh").unwrap())
            .with_on_detach(HookScript::try_external("dt.sh").unwrap())
            .build()
            .unwrap();
        let hooks = vec![ProvenancedHook::new(hook, loadout_source())];
        assert_eq!(
            stage_external_scripts(&hooks, &anchors(root))
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn package_sourced_hooks_stage_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(tmp.path()).unwrap();
        let hooks = vec![hook_with_activate(
            HookScript::try_external("a.sh").unwrap(),
            Source::Package {
                name: "helix".into(),
            },
        )];
        let staged = stage_external_scripts(&hooks, &anchors(root)).unwrap();
        assert!(staged.is_empty(), "expected empty, got {staged:?}");
    }
}
