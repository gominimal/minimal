//! Copies a box's declared `[[file_exports]]` from `/workbench/<path>` in its retained files to the
//! same `<path>` under the project root, after the command that waited for the box to end.
//! Exports are claimed from the box's host first, and only the granted ones are copied and
//! reported. A folder export creates every folder, empty ones too, and deletes nothing. Each file
//! is renamed into place from a temporary name.

use super::*;

const BOX_PROJECT_DIR: &str = "/workbench";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExportKind {
    File,
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExportReadError {
    NotFound,
    Failed(String),
}

pub(crate) trait ExportSource {
    /// What is at `path`, after links.
    async fn kind(&mut self, path: &str) -> Result<ExportKind, ExportReadError>;

    /// A name that is neither a file nor a folder is left out.
    async fn list(&mut self, path: &str) -> Result<Vec<(String, ExportKind)>, ExportReadError>;

    async fn read_into(
        &mut self,
        path: &str,
        out: &mut (dyn std::io::Write + Send),
    ) -> Result<u64, ExportReadError>;

    /// Two paths to the same folder share one name, so a walk through links stops at a link to an
    /// ancestor. `None` when the source cannot tell.
    async fn identity(&mut self, _path: &str) -> Option<String> {
        None
    }

    async fn mode(&mut self, _path: &str) -> Option<u32> {
        None
    }

    async fn resolve(&mut self, path: &str) -> Result<String, ExportReadError> {
        Ok(path.to_owned())
    }
}

fn in_box_project(path: &str) -> bool {
    path == BOX_PROJECT_DIR
        || path
            .strip_prefix(BOX_PROJECT_DIR)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn lexical(path: &std::path::Path) -> std::path::PathBuf {
    let mut out = std::path::PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// Follows the links in the deepest part of `path` that exists, a link to nothing included, and
/// appends the rest. `None` when a link cannot be resolved, as for a loop.
fn resolve_dest(path: &std::path::Path, links: u8) -> Option<std::path::PathBuf> {
    for part in path.ancestors() {
        if part.as_os_str().is_empty() {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(part) else {
            continue;
        };
        let rest = path.strip_prefix(part).ok()?;
        return match std::fs::canonicalize(part) {
            Ok(real) => Some(lexical(&real.join(rest))),
            Err(_) if meta.file_type().is_symlink() && links > 0 => {
                let target = std::fs::read_link(part).ok()?;
                let target = match part.parent() {
                    Some(parent) if target.is_relative() => parent.join(target),
                    _ => target,
                };
                resolve_dest(&target.join(rest), links - 1)
            }
            Err(_) => None,
        };
    }
    None
}

/// `named` holds the git folders that a `.git` file places in the project under another name.
fn leads_into_git_dir(
    root: &std::path::Path,
    real: &std::path::Path,
    named: &[std::path::PathBuf],
) -> bool {
    if named.iter().any(|dir| real.starts_with(dir)) {
        return true;
    }
    real.strip_prefix(root).is_ok_and(|rest| {
        rest.components().any(|component| {
            matches!(component, std::path::Component::Normal(name)
                if name.to_str().is_some_and(mfile::expand::is_git_dir_name))
        })
    })
}

/// The git folders inside `root` under another name: the folder that the nearest `.git` file or
/// link at or above `root` names, and the common folder that its `commondir` file names. `Err` when
/// one of those files cannot be read, so the copy refuses rather than guess.
fn named_git_dirs(root: &std::path::Path) -> Result<Vec<std::path::PathBuf>, String> {
    let Some(entry) = root
        .ancestors()
        .map(|dir| dir.join(".git"))
        .find(|entry| std::fs::symlink_metadata(entry).is_ok())
    else {
        return Ok(Vec::new());
    };
    // A `.git` folder, or a link to one, is the git folder itself. Git reads
    // its `commondir` file either way.
    let gitdir = if entry.is_dir() {
        entry.clone()
    } else {
        let bytes = std::fs::read(&entry)
            .map_err(|e| format!("could not read {}: {e}", entry.display()))?;
        let path = git_pointer(&bytes, b"gitdir: ").ok_or_else(|| {
            format!(
                "could not read the git folder that {} names",
                entry.display()
            )
        })?;
        entry.parent().unwrap_or(root).join(path)
    };
    let mut dirs = Vec::new();
    let commondir = gitdir.join("commondir");
    match std::fs::read(&commondir) {
        Ok(bytes) => {
            let path = git_pointer(&bytes, b"").ok_or_else(|| {
                format!(
                    "could not read the folder that {} names",
                    commondir.display()
                )
            })?;
            push_git_dir(&mut dirs, root, &gitdir.join(path), &commondir)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("could not read {}: {e}", commondir.display())),
    }
    push_git_dir(&mut dirs, root, &gitdir, &entry)?;
    dirs.retain(|dir| dir.starts_with(root));
    Ok(dirs)
}

/// A folder that cannot be resolved because part of its path is missing is `Err` when its path
/// would land inside `root`, since git would read it once the part exists. One outside `root`
/// concerns no export.
fn push_git_dir(
    dirs: &mut Vec<std::path::PathBuf>,
    root: &std::path::Path,
    path: &std::path::Path,
    named_by: &std::path::Path,
) -> Result<(), String> {
    if let Ok(real) = std::fs::canonicalize(path) {
        dirs.push(real);
        return Ok(());
    }
    match resolve_dest(path, 40) {
        Some(guess) if !guess.starts_with(root) => Ok(()),
        _ => Err(format!(
            "the git folder that {} names is not in the project yet",
            named_by.display()
        )),
    }
}

/// Only the trailing line ends are removed, as git reads the file.
fn git_pointer(bytes: &[u8], prefix: &[u8]) -> Option<std::path::PathBuf> {
    let mut path = bytes.strip_prefix(prefix)?;
    while let Some(rest) = path
        .strip_suffix(b"\n")
        .or_else(|| path.strip_suffix(b"\r"))
    {
        path = rest;
    }
    if path.is_empty() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(path)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(path).ok().map(std::path::PathBuf::from)
    }
}

fn check_dests(project_root: &std::path::Path, dests: &[std::path::PathBuf]) -> Option<NotCopied> {
    let root = match std::fs::canonicalize(project_root) {
        Ok(root) => root,
        Err(e) => {
            return Some(NotCopied::Failed(format!(
                "could not read the project folder {}: {e}",
                project_root.display()
            )));
        }
    };
    let named = match named_git_dirs(&root) {
        Ok(named) => named,
        Err(reason) => return Some(NotCopied::Failed(reason)),
    };
    check_dests_against(&root, &named, dests)
}

fn check_dests_against(
    root: &std::path::Path,
    named: &[std::path::PathBuf],
    dests: &[std::path::PathBuf],
) -> Option<NotCopied> {
    for dest in dests {
        match resolve_dest(dest, 40) {
            Some(real) if real.starts_with(root) && real != root => {
                if leads_into_git_dir(root, &real, named) {
                    tracing::info!(
                        dest = %dest.display(),
                        resolved = %real.display(),
                        "a file export destination leads into a .git folder"
                    );
                    return Some(NotCopied::LeadsIntoGitDir);
                }
            }
            Some(real) => {
                tracing::info!(
                    dest = %dest.display(),
                    resolved = %real.display(),
                    "a file export destination leads outside the project folder"
                );
                return Some(NotCopied::LeadsOutsideProject);
            }
            None => {
                return Some(NotCopied::Failed(format!(
                    "could not resolve the links in {}",
                    dest.display()
                )));
            }
        }
    }
    None
}

fn in_box_git_dir(real: &str) -> bool {
    real.strip_prefix(BOX_PROJECT_DIR)
        .unwrap_or(real)
        .split('/')
        .any(mfile::expand::is_git_dir_name)
}

fn at_or_below(real: &str, dir: &str) -> bool {
    real == dir
        || real
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// `root` must not lead to a folder that holds it, and every other source must lead to `root`'s
/// folder or below, so a link is followed only inside the export's own tree.
async fn check_sources<S: ExportSource>(
    source: &mut S,
    root: &str,
    srcs: &[String],
) -> Option<NotCopied> {
    let mut real_root = None;
    for src in std::iter::once(root).chain(srcs.iter().map(String::as_str)) {
        let real = match source.resolve(src).await {
            Ok(real) => real,
            Err(ExportReadError::NotFound) => {
                return Some(NotCopied::Failed(format!("{src} is no longer in the box")));
            }
            Err(ExportReadError::Failed(reason)) => return Some(NotCopied::Failed(reason)),
        };
        if !in_box_project(&real) {
            tracing::info!(src = %src, resolved = %real, "a file export source leads outside /workbench");
            return Some(NotCopied::LeadsOutsideBox);
        }
        if in_box_git_dir(&real) {
            tracing::info!(src = %src, resolved = %real, "a file export source leads into a .git folder");
            return Some(NotCopied::LeadsIntoGitDir);
        }
        match &real_root {
            None => {
                // The export's own path: a link in it may lead elsewhere in
                // the project, but never to a folder that holds the path.
                if real == BOX_PROJECT_DIR || at_or_below(root, &real) && real != root {
                    tracing::info!(src = %src, resolved = %real, "a file export leads to a folder that holds it");
                    return Some(NotCopied::LeadsAboveItself);
                }
                real_root = Some(real);
            }
            Some(real_root) if at_or_below(&real, real_root) => {}
            Some(real_root) => {
                tracing::info!(
                    src = %src,
                    resolved = %real,
                    root = %real_root,
                    "a file export source leads out of the export's own folder"
                );
                return Some(NotCopied::LeadsOutOfExport);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportedFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportOutcome {
    pub path: String,
    pub copied: bool,
    pub files: Vec<ExportedFile>,
}

/// The code a run-style command gives to a failure on `min`'s side, used when an export was skipped
/// after the entrypoint exited 0.
pub(crate) const EXPORT_SKIPPED_EXIT_CODE: u8 = 125;

/// An export that wrote only part of its files counts as skipped.
pub(crate) fn any_export_skipped(outcomes: &[ExportOutcome]) -> bool {
    outcomes.iter().any(|outcome| !outcome.copied)
}

/// Only a code of 0 from an entrypoint that exited 0, with no timeout, out-of-memory or stop,
/// becomes [`EXPORT_SKIPPED_EXIT_CODE`] when an export was skipped. Every other code stands.
pub(crate) fn exit_code_after_exports(
    code: i32,
    entrypoint_succeeded: bool,
    outcomes: &[ExportOutcome],
) -> i32 {
    if code == 0 && entrypoint_succeeded && any_export_skipped(outcomes) {
        tracing::info!(
            skipped = outcomes.iter().filter(|outcome| !outcome.copied).count(),
            "a file export was skipped; the command exits 125 in place of 0"
        );
        i32::from(EXPORT_SKIPPED_EXIT_CODE)
    } else {
        code
    }
}

pub(crate) fn stored_export_paths(spec: &serde_json_lenient::Value) -> Vec<String> {
    let Some(items) = spec.get("file_exports").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| match item {
            serde_json_lenient::Value::String(path) => Some(path.clone()),
            serde_json_lenient::Value::Object(table) => table
                .get("path")
                .and_then(|p| p.as_str())
                .map(str::to_owned),
            _ => None,
        })
        .collect()
}

fn export_parts(path: &str) -> Option<Vec<String>> {
    if !mfile::expand::export_path_in_project(path) || mfile::expand::export_path_has_git_dir(path)
    {
        return None;
    }
    let parts = std::path::Path::new(path)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    Some(parts)
}

#[derive(Debug, Default)]
struct ExportTree {
    dirs: Vec<String>,
    files: Vec<String>,
    left_out: Vec<String>,
}

/// Reads the whole tree before anything is written. A link to a sibling folder is read under both
/// names. A link back to a folder on the current path is not followed, so a loop ends. Entries
/// named `.git` in any letter case, and folders `leave_out` names, are left out with all below
/// them.
async fn read_tree<S: ExportSource>(
    source: &mut S,
    root: &str,
    leave_out: impl Fn(&str) -> bool,
) -> Result<ExportTree, ExportReadError> {
    let mut tree = ExportTree::default();
    let root_id = source
        .identity(root)
        .await
        .unwrap_or_else(|| root.to_owned());
    // Each folder still to read, with the identities of the folders on its
    // path from `root`, itself included.
    let mut pending = std::collections::VecDeque::from([(String::new(), vec![root_id])]);
    while let Some((rel, ancestors)) = pending.pop_front() {
        let dir = if rel.is_empty() {
            root.to_owned()
        } else {
            format!("{root}/{rel}")
        };
        let mut names = source.list(&dir).await?;
        names.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, kind) in names {
            if name == "." || name == ".." || name.contains('/') {
                continue;
            }
            let is_git = mfile::expand::is_git_dir_name(&name);
            let child = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if is_git {
                tree.left_out.push(child);
                continue;
            }
            match kind {
                ExportKind::File => tree.files.push(child),
                ExportKind::Dir if leave_out(&child) => tree.left_out.push(child),
                ExportKind::Dir => {
                    let full = format!("{root}/{child}");
                    let id = source.identity(&full).await.unwrap_or(full);
                    if ancestors.contains(&id) {
                        tracing::info!(
                            path = %child,
                            "a folder export link leads back to a folder above it, not followed"
                        );
                        continue;
                    }
                    tree.dirs.push(child.clone());
                    // A folder that a link places outside the export's own
                    // tree, or in a `.git` folder, is not read: the check of
                    // the sources refuses the export at it, and a
                    // link to `/` would otherwise walk the whole box first.
                    let root_real = ancestors.first().map(String::as_str).unwrap_or(root);
                    if !at_or_below(&id, root_real) || in_box_git_dir(&id) {
                        continue;
                    }
                    let mut path = ancestors.clone();
                    path.push(id);
                    pending.push_back((child, path));
                }
            }
        }
    }
    Ok(tree)
}

struct HashingWriter<'a> {
    inner: &'a mut std::fs::File,
    hasher: sha2::Sha256,
    bytes: u64,
}

impl std::io::Write for HashingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        let written = buf.get(..n).unwrap_or_default();
        sha2::Digest::update(&mut self.hasher, written);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// A failed copy leaves `dest` as it was and removes the temporary file.
async fn write_file_atomically<S: ExportSource>(
    source: &mut S,
    src: &str,
    dest: &std::path::Path,
) -> Result<(u64, String), String> {
    let dir = match dest.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => std::path::Path::new("."),
    };
    let name = dest
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let prefix = format!(".{name}.min-export-");
    let mut builder = tempfile::Builder::new();
    builder.prefix(&prefix);
    // The file gets the permission bits of the box's file, so an exported
    // executable stays executable. When the box does not say, the file
    // gets the default mode and not the 0600 of a temporary file. The
    // umask applies to either mode, as it does to `cp`.
    let mode = source.mode(src).await.map_or(0o666, |mode| mode & 0o777);
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(mode));
    #[cfg(not(unix))]
    let _ = mode;
    let (mut file, partial) = builder
        .tempfile_in(dir)
        .map_err(|e| format!("could not write {}: {e}", dest.display()))?
        .into_parts();
    let mut out = HashingWriter {
        inner: &mut file,
        hasher: <sha2::Sha256 as sha2::Digest>::new(),
        bytes: 0,
    };
    match source.read_into(src, &mut out).await {
        Ok(_) => {}
        Err(ExportReadError::NotFound) => {
            return Err(format!("{src} is no longer in the box"));
        }
        Err(ExportReadError::Failed(reason)) => return Err(reason),
    }
    std::io::Write::flush(&mut out)
        .map_err(|e| format!("could not write {}: {e}", dest.display()))?;
    let bytes = out.bytes;
    let sha256 = hex::encode(sha2::Digest::finalize(out.hasher));
    drop(file);
    partial
        .persist(dest)
        .map_err(|e| format!("could not write {}: {}", dest.display(), e.error))?;
    Ok((bytes, sha256))
}

pub(crate) trait ExportReporter {
    async fn report(&mut self, outcome: &ExportOutcome) -> Result<(), String>;
}

#[cfg(test)]
pub(crate) struct NoReport;

#[cfg(test)]
impl ExportReporter for NoReport {
    async fn report(&mut self, _outcome: &ExportOutcome) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) async fn copy_exports<S, E>(
    source: &mut S,
    paths: &[String],
    project_root: &std::path::Path,
    label: &str,
    err: &mut E,
) -> Vec<ExportOutcome>
where
    S: ExportSource,
    E: std::io::Write,
{
    copy_and_report_exports(source, paths, project_root, label, err, &mut NoReport).await
}

/// A failed report stops the copy, because the command cannot tell a lost report from a lost
/// connection, and a lost connection releases the claim on each export not yet reported. Each
/// export not copied for this reason gets one line on `err` and no outcome.
pub(crate) async fn copy_and_report_exports<S, E, R>(
    source: &mut S,
    paths: &[String],
    project_root: &std::path::Path,
    label: &str,
    err: &mut E,
    reporter: &mut R,
) -> Vec<ExportOutcome>
where
    S: ExportSource,
    E: std::io::Write,
    R: ExportReporter,
{
    let mut outcomes = Vec::with_capacity(paths.len());
    for (index, path) in paths.iter().enumerate() {
        let mut outcome = ExportOutcome {
            path: path.clone(),
            copied: false,
            files: Vec::new(),
        };
        let mut left_out = Vec::new();
        let reason = copy_one(source, path, project_root, &mut outcome, &mut left_out).await;
        for entry in &left_out {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a line that stderr cannot take has nowhere else to go, as for the other lines here"
            )]
            let _ = writeln!(err, "{}", git_dir_left_out_line(path, entry));
        }
        match &reason {
            None => {
                outcome.copied = true;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a line that stderr cannot take has nowhere else to go, as for the other lines here"
                )]
                let _ = writeln!(err, "{}", copied_line(path));
            }
            Some(line) => {
                let _ = writeln!(err, "{}", line.text(path));
            }
        }
        tracing::info!(
            box_label = label,
            export = %path,
            copied = outcome.copied,
            files = outcome.files.len(),
            "file export"
        );
        let reported = reporter.report(&outcome).await;
        outcomes.push(outcome);
        if let Err(reason) = reported {
            tracing::warn!(
                box_label = label,
                export = %path,
                "file export: the report to the box's host failed, so the copy stops: {reason}"
            );
            let _ = writeln!(err, "{}", report_lost_line(path, label));
            for rest in paths.iter().skip(index + 1) {
                let _ = writeln!(err, "{}", copy_stopped_line(rest, label));
            }
            break;
        }
    }
    outcomes
}

/// A failed report stops the reports, because the end of the connection releases the rest.
pub(crate) async fn report_not_copied<E, R>(
    reporter: &mut R,
    paths: &[String],
    label: &str,
    reason: &str,
    err: &mut E,
) -> Vec<ExportOutcome>
where
    E: std::io::Write,
    R: ExportReporter,
{
    let mut outcomes = Vec::with_capacity(paths.len());
    let mut reporting = true;
    for path in paths {
        let _ = writeln!(err, "Export {path} was not copied: {reason}.");
        let outcome = ExportOutcome {
            path: path.clone(),
            copied: false,
            files: Vec::new(),
        };
        if reporting && let Err(why) = reporter.report(&outcome).await {
            tracing::warn!(
                box_label = label,
                export = %path,
                "file export: the report to the box's host failed: {why}"
            );
            let _ = writeln!(err, "{}", report_lost_line(path, label));
            reporting = false;
        }
        outcomes.push(outcome);
    }
    outcomes
}

pub(crate) fn copied_line(path: &str) -> String {
    format!("  copied {path}")
}

pub(crate) fn git_dir_left_out_line(path: &str, entry: &str) -> String {
    format!("Export {path} left out {entry}: an export never writes into a git folder.")
}

pub(crate) fn report_lost_line(path: &str, label: &str) -> String {
    format!(
        "min could not confirm that the record of box {label} holds an entry for export `{path}`."
    )
}

/// The command's connection ends when it exits, which releases the export for the next wait.
pub(crate) fn copy_stopped_line(path: &str, label: &str) -> String {
    format!(
        "Export {path} was not copied: min could not confirm an earlier export with \
         the box's host. Run `min box wait {label}` in this project to copy it."
    )
}

/// The other command holds the claim or reported the export, copied or not, so the line does not
/// say it was copied.
pub(crate) fn claimed_elsewhere_line(path: &str, label: &str) -> String {
    format!(
        "Export {path} was not copied: another min command holds it or has already \
         reported its result. Run `min box events {label}` to see that result."
    )
}

enum NotCopied {
    Outside,
    LeadsOutsideProject,
    LeadsIntoGitDir,
    LeadsOutsideBox,
    LeadsOutOfExport,
    LeadsAboveItself,
    NotFound,
    Failed(String),
}

impl NotCopied {
    fn text(&self, path: &str) -> String {
        format!("Export {path} was not copied: {}.", self.why())
    }

    fn why(&self) -> String {
        let why = match self {
            NotCopied::Outside | NotCopied::LeadsOutsideProject => {
                "it leads outside the project folder"
            }
            NotCopied::LeadsIntoGitDir => "it leads into a git folder",
            NotCopied::LeadsOutsideBox => "it leads outside the box's copy of the project",
            NotCopied::LeadsOutOfExport => "a link in it leads outside it",
            NotCopied::LeadsAboveItself => "it leads to a folder that holds it",
            NotCopied::NotFound => "it was not found in the box",
            NotCopied::Failed(reason) => reason.as_str(),
        };
        why.to_owned()
    }
}

async fn copy_one<S: ExportSource>(
    source: &mut S,
    path: &str,
    project_root: &std::path::Path,
    outcome: &mut ExportOutcome,
    left_out: &mut Vec<String>,
) -> Option<NotCopied> {
    if mfile::expand::export_path_has_git_dir(path) {
        return Some(NotCopied::LeadsIntoGitDir);
    }
    let Some(parts) = export_parts(path) else {
        return Some(NotCopied::Outside);
    };
    let rel = parts.join("/");
    let src = format!("{BOX_PROJECT_DIR}/{rel}");
    let dest = parts
        .iter()
        .fold(project_root.to_path_buf(), |dest, part| dest.join(part));
    let real_root = std::fs::canonicalize(project_root).ok();
    let named = match real_root.as_deref().map(named_git_dirs) {
        Some(Ok(named)) => named,
        Some(Err(reason)) => return Some(NotCopied::Failed(reason)),
        None => Vec::new(),
    };
    let lexical_dest = real_root.as_ref().map(|root| root.join(&rel));
    if lexical_dest
        .as_ref()
        .is_some_and(|at| named.iter().any(|dir| at.starts_with(dir)))
    {
        return Some(NotCopied::LeadsIntoGitDir);
    }
    let kind = match source.kind(&src).await {
        Ok(kind) => kind,
        Err(ExportReadError::NotFound) => return Some(NotCopied::NotFound),
        Err(ExportReadError::Failed(reason)) => return Some(NotCopied::Failed(reason)),
    };
    match kind {
        ExportKind::File => {
            if let Some(refused) = check_sources(source, &src, &[]).await {
                return Some(refused);
            }
            if let Some(refused) = check_dests(project_root, std::slice::from_ref(&dest)) {
                return Some(refused);
            }
            if let Some(parent) = dest.parent()
                && let Err(e) = std::fs::create_dir_all(parent)
            {
                return Some(NotCopied::Failed(format!(
                    "could not create the folder {}: {e}",
                    parent.display()
                )));
            }
            match write_file_atomically(source, &src, &dest).await {
                Ok((size, sha256)) => {
                    outcome.files.push(ExportedFile {
                        path: rel,
                        size,
                        sha256,
                    });
                    None
                }
                Err(reason) => Some(NotCopied::Failed(reason)),
            }
        }
        ExportKind::Dir => {
            let lands_on_git_dir = |child: &str| {
                lexical_dest.as_ref().is_some_and(|at| {
                    let path = at.join(child);
                    named.iter().any(|dir| path.starts_with(dir))
                })
            };
            let tree = match read_tree(source, &src, lands_on_git_dir).await {
                Ok(tree) => tree,
                Err(ExportReadError::NotFound) => {
                    return Some(NotCopied::Failed(format!(
                        "a folder inside {src} is no longer in the box"
                    )));
                }
                Err(ExportReadError::Failed(reason)) => return Some(NotCopied::Failed(reason)),
            };
            // Every source and every destination is checked before the
            // first write, so a refused export writes nothing.
            let srcs: Vec<String> = tree
                .dirs
                .iter()
                .map(|dir| format!("{src}/{dir}"))
                .chain(tree.files.iter().map(|file| format!("{src}/{file}")))
                .collect();
            if let Some(refused) = check_sources(source, &src, &srcs).await {
                return Some(refused);
            }
            let dests: Vec<std::path::PathBuf> = std::iter::once(dest.clone())
                .chain(tree.dirs.iter().map(|dir| dest.join(dir)))
                .chain(tree.files.iter().map(|file| dest.join(file)))
                .collect();
            if let Some(refused) = check_dests(project_root, &dests) {
                return Some(refused);
            }
            // The copy starts here. A refused export wrote nothing and names
            // nothing it left out; one that fails part way names them, since
            // it wrote some of its tree.
            left_out.extend(tree.left_out.iter().map(|entry| format!("{rel}/{entry}")));
            let mut failed = None;
            if let Err(e) = std::fs::create_dir_all(&dest) {
                return Some(NotCopied::Failed(format!(
                    "could not create the folder {}: {e}",
                    dest.display()
                )));
            }
            // Each write checks its destination again, on the project as it
            // is then, its git folders read again too.
            let recheck = |target: &std::path::PathBuf| {
                check_dests(project_root, std::slice::from_ref(target))
            };
            for dir in &tree.dirs {
                let target = dest.join(dir);
                if let Some(refused) = recheck(&target) {
                    failed.get_or_insert_with(|| refused.why());
                    continue;
                }
                if let Err(e) = std::fs::create_dir_all(&target) {
                    failed.get_or_insert_with(|| {
                        format!("could not create the folder {}: {e}", target.display())
                    });
                }
            }
            for file in &tree.files {
                let target = dest.join(file);
                if let Some(refused) = recheck(&target) {
                    failed.get_or_insert_with(|| refused.why());
                    continue;
                }
                match write_file_atomically(source, &format!("{src}/{file}"), &target).await {
                    Ok((size, sha256)) => outcome.files.push(ExportedFile {
                        path: format!("{rel}/{file}"),
                        size,
                        sha256,
                    }),
                    Err(reason) => {
                        failed.get_or_insert(reason);
                    }
                }
            }
            failed.map(NotCopied::Failed)
        }
    }
}

struct BoxFiles {
    sftp: russh_sftp::client::SftpSession,
}

fn read_error(path: &str, e: &russh_sftp::client::error::Error) -> ExportReadError {
    use russh_sftp::protocol::StatusCode;
    match e {
        russh_sftp::client::error::Error::Status(status)
            if status.status_code == StatusCode::NoSuchFile =>
        {
            ExportReadError::NotFound
        }
        russh_sftp::client::error::Error::Status(status)
            if status.status_code == StatusCode::PermissionDenied =>
        {
            ExportReadError::Failed(format!("the box did not allow min to read {path}"))
        }
        other => {
            tracing::warn!(path, "read the box's file: {other}");
            ExportReadError::Failed(format!("could not read {path} from the box"))
        }
    }
}

impl ExportSource for BoxFiles {
    async fn kind(&mut self, path: &str) -> Result<ExportKind, ExportReadError> {
        let meta = self
            .sftp
            .metadata(path)
            .await
            .map_err(|e| read_error(path, &e))?;
        if meta.file_type().is_dir() {
            Ok(ExportKind::Dir)
        } else {
            Ok(ExportKind::File)
        }
    }

    async fn list(&mut self, path: &str) -> Result<Vec<(String, ExportKind)>, ExportReadError> {
        let entries = self
            .sftp
            .read_dir(path)
            .await
            .map_err(|e| read_error(path, &e))?;
        let mut names = Vec::new();
        for entry in entries {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let file_type = entry.file_type();
            let kind = if file_type.is_dir() {
                ExportKind::Dir
            } else if file_type.is_file() {
                ExportKind::File
            } else if file_type.is_symlink() {
                // A link to nothing has no content to copy. It is left
                // out, so the other files of the folder still come back.
                match self.kind(&format!("{path}/{name}")).await {
                    Ok(kind) => kind,
                    Err(ExportReadError::NotFound) => {
                        tracing::debug!(
                            path,
                            name,
                            "a file export skips a link that points to nothing"
                        );
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            } else {
                tracing::debug!(
                    path,
                    name,
                    "a file export skips an entry that is not a file or a folder"
                );
                continue;
            };
            names.push((name, kind));
        }
        Ok(names)
    }

    async fn read_into(
        &mut self,
        path: &str,
        out: &mut (dyn std::io::Write + Send),
    ) -> Result<u64, ExportReadError> {
        let mut file = self
            .sftp
            .open(path)
            .await
            .map_err(|e| read_error(path, &e))?;
        let mut buf = vec![0_u8; 64 * 1024];
        let mut copied = 0_u64;
        loop {
            let n = file.read(&mut buf).await.map_err(|e| {
                tracing::warn!(path, copied, "read the box's file: {e}");
                ExportReadError::Failed(format!("could not read all of {path} from the box"))
            })?;
            let Some(chunk) = buf.get(..n).filter(|chunk| !chunk.is_empty()) else {
                break;
            };
            out.write_all(chunk)
                .map_err(|e| ExportReadError::Failed(format!("could not write {path}: {e}")))?;
            copied += n as u64;
        }
        drop(file.shutdown().await);
        Ok(copied)
    }

    async fn identity(&mut self, path: &str) -> Option<String> {
        self.sftp.canonicalize(path).await.ok()
    }

    async fn mode(&mut self, path: &str) -> Option<u32> {
        self.sftp.metadata(path).await.ok()?.permissions
    }

    async fn resolve(&mut self, path: &str) -> Result<String, ExportReadError> {
        self.sftp
            .canonicalize(path)
            .await
            .map_err(|e| read_error(path, &e))
    }
}

/// Nothing is copied unless `here`, the project root of the command that waited, is `project_root`.
/// Otherwise there is no outcome, so the exit code does not change.
pub(crate) async fn copy_box_exports_on_host<E: std::io::Write>(
    host: &crate::cmd::list::LocalHost,
    id: boxes::SessionId,
    label: &str,
    project_root: Option<&std::path::Path>,
    here: Option<&std::path::Path>,
    err: &mut E,
) -> Vec<ExportOutcome> {
    let mut client = match box_host_client(host).await {
        Ok(client) => client,
        Err(e) => {
            tracing::warn!(box_id = %id, "file exports: could not reach the box's host: {e:#}");
            return Vec::new();
        }
    };
    copy_box_exports(&mut client, id, label, project_root, here, err).await
}

/// A host that does not answer, or a spec that is not readable, declares none.
pub(crate) async fn box_declares_exports_on_host(
    host: &crate::cmd::list::LocalHost,
    id: boxes::SessionId,
) -> bool {
    use minimald_rpc::{Errorable, GetBoxSpec, GetBoxSpecRequest};

    let Ok(mut client) = box_host_client(host).await else {
        return false;
    };
    match client
        .oneshot_rpc::<GetBoxSpec>(GetBoxSpecRequest { id })
        .await
    {
        Ok(Errorable::Ok(reply)) => reply
            .spec
            .as_ref()
            .is_some_and(|spec| !stored_export_paths(spec).is_empty()),
        _ => false,
    }
}

pub(crate) fn exports_elsewhere_line(label: &str, project_root: &std::path::Path) -> String {
    format!(
        "Box {label} was created in {}, so its exports were not copied here.",
        project_root.display()
    )
}

/// A refused export has no outcome, so it changes no exit code, and a later command on the same
/// end does not return 125 for an export that an earlier command reported.
pub(crate) async fn copy_box_exports<E: std::io::Write>(
    client: &mut client::Client,
    id: boxes::SessionId,
    label: &str,
    project_root: Option<&std::path::Path>,
    here: Option<&std::path::Path>,
    err: &mut E,
) -> Vec<ExportOutcome> {
    copy_box_exports_from(client, id, label, project_root, here, err, open_box_files).await
}

async fn open_box_files(client: &mut client::Client, id: boxes::SessionId) -> Result<BoxFiles, ()> {
    let channel = match client.open_box_subsystem(id, "sftp").await {
        Ok(channel) => channel,
        Err(e) => {
            tracing::warn!(box_id = %id, "file exports: open the box's files: {e:#}");
            return Err(());
        }
    };
    match russh_sftp::client::SftpSession::new(channel.into_stream()).await {
        Ok(sftp) => Ok(BoxFiles { sftp }),
        Err(e) => {
            tracing::warn!(box_id = %id, "file exports: start the file conversation: {e}");
            Err(())
        }
    }
}

#[cfg(test)]
pub(crate) async fn copy_box_exports_unreadable_on_host<E: std::io::Write>(
    host: &crate::cmd::list::LocalHost,
    id: boxes::SessionId,
    label: &str,
    project_root: Option<&std::path::Path>,
    here: Option<&std::path::Path>,
    err: &mut E,
) -> Vec<ExportOutcome> {
    let mut client = box_host_client(host).await.expect("the box's host");
    let unreadable = async |_: &mut client::Client, _: boxes::SessionId| Err::<BoxFiles, ()>(());
    copy_box_exports_from(&mut client, id, label, project_root, here, err, unreadable).await
}

/// When `open` fails, each granted export is reported with no files, so the record holds an entry
/// for it.
async fn copy_box_exports_from<E, S, F>(
    client: &mut client::Client,
    id: boxes::SessionId,
    label: &str,
    project_root: Option<&std::path::Path>,
    here: Option<&std::path::Path>,
    err: &mut E,
    open: F,
) -> Vec<ExportOutcome>
where
    E: std::io::Write,
    S: ExportSource,
    F: AsyncFnOnce(&mut client::Client, boxes::SessionId) -> Result<S, ()>,
{
    use minimald_rpc::{Errorable, GetBoxSpec, GetBoxSpecRequest};

    let spec = match client
        .oneshot_rpc::<GetBoxSpec>(GetBoxSpecRequest { id })
        .await
    {
        Ok(Errorable::Ok(reply)) => reply.spec,
        Ok(Errorable::Err { error }) => {
            // A box that its host removed, such as a task with no spec of
            // its own, keeps no files to copy.
            tracing::info!(box_id = %id, "file exports: the box's spec is not readable: {error}");
            None
        }
        Err(e) => {
            tracing::warn!(box_id = %id, "file exports: could not read the box's spec: {e:#}");
            None
        }
    };
    let paths = spec.as_ref().map(stored_export_paths).unwrap_or_default();
    if paths.is_empty() {
        return Vec::new();
    }
    let none_copied = |which: &[String]| {
        which
            .iter()
            .map(|path| ExportOutcome {
                path: path.clone(),
                copied: false,
                files: Vec::new(),
            })
            .collect::<Vec<_>>()
    };
    let not_copied = |err: &mut E, which: &[String], reason: &str| {
        for path in which {
            let _ = writeln!(err, "Export {path} was not copied: {reason}.");
        }
        none_copied(which)
    };
    let Some(project_root) = project_root else {
        tracing::warn!(box_id = %id, "file exports: the box's record names no project folder");
        return not_copied(err, &paths, "the box's record names no project folder");
    };
    // A box's exports are copied only in the project that made it.
    if here != Some(project_root) {
        tracing::info!(
            box_id = %id,
            record_root = %project_root.display(),
            here = ?here,
            "file exports: the waiting command is in another project"
        );
        let _ = writeln!(err, "{}", exports_elsewhere_line(label, project_root));
        // No outcome: this is not a skipped export, and it changes no exit
        // code.
        return Vec::new();
    }
    // The claim comes after the project check, so a command in another project never claims the
    // end.
    let claim = match claim_exports(client, id, &paths).await {
        Ok(claim) => claim,
        Err(reason) => return not_copied(err, &paths, &reason),
    };
    for path in &claim.refused {
        let _ = writeln!(err, "{}", claimed_elsewhere_line(path, label));
    }
    let (end, granted) = (claim.end, claim.granted);
    if granted.is_empty() {
        return Vec::new();
    }
    let Ok(mut files) = open(client, id).await else {
        let unreadable = "min could not read the box's files";
        let mut reporter = HostReport { client, id, end };
        return report_not_copied(&mut reporter, &granted, label, unreadable, err).await;
    };
    let mut reporter = HostReport { client, id, end };
    copy_and_report_exports(
        &mut files,
        &granted,
        project_root,
        label,
        err,
        &mut reporter,
    )
    .await
}

async fn claim_exports(
    client: &mut client::Client,
    id: boxes::SessionId,
    paths: &[String],
) -> Result<minimald_rpc::ClaimExportsResponse, String> {
    use minimald_rpc::{ClaimExports, ClaimExportsRequest, Errorable};

    match client
        .oneshot_rpc::<ClaimExports>(ClaimExportsRequest {
            id,
            paths: paths.to_vec(),
        })
        .await
    {
        Ok(Errorable::Ok(reply)) => Ok(reply),
        Ok(Errorable::Err { error }) => {
            tracing::info!(box_id = %id, "file exports: the claim was refused: {error}");
            Err(error)
        }
        Err(e) => {
            tracing::warn!(box_id = %id, "file exports: the claim did not reach the host: {e:#}");
            Err("min could not reach the box's host".to_owned())
        }
    }
}

struct HostReport<'a> {
    client: &'a mut client::Client,
    id: boxes::SessionId,
    end: u64,
}

impl ExportReporter for HostReport<'_> {
    async fn report(&mut self, outcome: &ExportOutcome) -> Result<(), String> {
        use minimald_rpc::{Errorable, ExportedFileReport, ReportExport, ReportExportRequest};

        let request = ReportExportRequest {
            id: self.id,
            end: self.end,
            path: outcome.path.clone(),
            copied: outcome.copied,
            files: outcome
                .files
                .iter()
                .map(|file| ExportedFileReport {
                    path: file.path.clone(),
                    size: file.size,
                    sha256: file.sha256.clone(),
                })
                .collect(),
        };
        match self.client.oneshot_rpc::<ReportExport>(request).await {
            Ok(Errorable::Ok(_)) => Ok(()),
            Ok(Errorable::Err { error }) => Err(error),
            Err(e) => Err(format!("{e:#}")),
        }
    }
}
