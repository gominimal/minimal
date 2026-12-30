//! Project scope for the `min bug` bundle: `project/project.json` and the same identity in
//! `manifest.json`.
//!
//! Only the project's root, its config file's relative path and the directory the command ran
//! from are recorded. No configuration values are read here.

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::Serialize;

use diagnostics::{BundleWriter, ProjectIdentity, ProjectScope, Redaction};

const PROJECT_DEST: &str = "project/project.json";

/// `project/project.json` and the manifest's project scope.
///
/// Not being inside a project is recorded in the manifest, not returned as an error.
pub async fn project(
    w: &mut BundleWriter,
    cwd: &Path,
    repo_dir: Option<&Path>,
) -> Result<(), anyhow::Error> {
    // `resolve` walks the filesystem synchronously. A wedged filesystem must strand a blocking
    // thread, not the worker: this collector reaches no `await` before `resolve`, so a blocked
    // resolver on the runtime would outlast the `collect_step!` timeout.
    let (cwd_owned, repo_owned) = (cwd.to_path_buf(), repo_dir.map(Path::to_path_buf));
    let (resolved, invoked_from) = tokio::task::spawn_blocking(move || {
        // `canonicalize` is a filesystem call too.
        let invoked_from = absolute(&cwd_owned);
        (resolve(&cwd_owned, repo_owned.as_deref()), invoked_from)
    })
    .await
    .context("project worker")?;

    let project = match resolved {
        Ok(project) => project,
        Err(reason) => {
            w.set_project(ProjectScope::Unknown {
                reason: reason.clone(),
            });
            w.skip(PROJECT_DEST, reason);
            return Ok(());
        }
    };

    let root = project.root.display().to_string();
    let invoked_from = invoked_from.display().to_string();
    w.set_project(ProjectScope::Identified(ProjectIdentity::new(
        &project.name,
        &root,
        &project.config,
    )));
    let report = ProjectReport {
        name: &project.name,
        root: &root,
        config: &project.config,
        // Differs from the project root when `min bug` ran in a subdirectory.
        invoked_from: &invoked_from,
    };
    let json = serde_json_lenient::to_vec_pretty(&report)?;
    w.add_bytes(PROJECT_DEST, &json, Redaction::None).await
}

/// The project a bundle is attributable to.
struct Project {
    /// The project root's directory name.
    name: String,
    /// Absolute path of the project root.
    root: PathBuf,
    /// The config file, relative to the root.
    config: String,
}

/// `project/project.json`.
#[derive(Serialize)]
struct ProjectReport<'a> {
    name: &'a str,
    root: &'a str,
    config: &'a str,
    invoked_from: &'a str,
}

/// The canonical path, or the path as given when it cannot be canonicalized. A `--repo-dir` that
/// does not exist then reports as "no project here" against the path the user typed.
fn absolute(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Resolves the project the way the rest of the CLI loads config, or returns the reason there
/// is none.
fn resolve(cwd: &Path, repo_dir: Option<&Path>) -> Result<Project, String> {
    // Either input can be relative, and `ProjectIdentity::root` must be absolute.
    let (found, searched) = match repo_dir {
        Some(dir) => {
            let dir = absolute(dir);
            (mfile::File::from_dir(&dir), format!("in {}", dir.display()))
        }
        None => {
            let cwd = absolute(cwd);
            (
                mfile::File::from_dir_recursive(&cwd),
                format!("at or above {}", cwd.display()),
            )
        }
    };
    let file = found.map_err(|e| {
        let name = mfile::MFILE_NAME;
        match e {
            mfile::Error::NotFound => {
                format!("no {name} {searched} — the bundle was not collected inside a project")
            }
            // A TOML parse error quotes a line of the user's config, which must not be published.
            mfile::Error::Format(_) => format!("the {name} {searched} is not valid TOML"),
            // This error quotes the user's table header too.
            mfile::Error::LinkConfig { .. } => {
                format!("the {name} {searched} has an invalid [upstream] or sideload table")
            }
            e => format!("the {name} {searched} could not be read: {e}"),
        }
    })?;

    // A path is `None` only for an mfile parsed from memory, which this path never does.
    let (Some(root), Some(config)) = (file.repo_path(), file.file_path()) else {
        return Err(format!(
            "the {name} found {searched} has no path on disk",
            name = mfile::MFILE_NAME,
        ));
    };
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.display().to_string());
    let config = config
        .strip_prefix(root)
        .unwrap_or(config.as_path())
        .display()
        .to_string();
    Ok(Project {
        name,
        root: root.to_path_buf(),
        config,
    })
}
