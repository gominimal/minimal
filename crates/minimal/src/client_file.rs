//! The one rule for writing a client file (spec 33, CFW-001 to CFW-014).
//!
//! A client file is `config.toml`, `user_policy.toml`, or the Cedar policy
//! file that replaces it. Every writer of such a file goes through
//! [`replace`], so a new writer cannot leave the rule out. The rule:
//!
//! - Test first whether the file can be replaced ([`can_replace`]). A write is
//!   one rename, and a rename ignores the permissions of the file it replaces,
//!   so a read-only file would be replaced without the test.
//! - Write through a symlink, to the file it names, and keep the link.
//! - Tell the two failures apart. [`WriteError::Unwritable`] is a supported
//!   setup (a read-only file, as Nix leaves it). [`WriteError::Failed`] is a
//!   write that went wrong, such as a full disk.
//! - Print the path, the reason and the lines to add or to remove
//!   ([`Report`]), on standard error, and after the attach ends when the
//!   command attaches a shell ([`defer`], [`flush_deferred`]).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use nix::unistd::{AccessFlags, access};

/// Why a client file was not written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// `min` cannot replace the file (CFW-001). The file is unchanged. This
    /// is a supported setup, not a failure of the command (CFW-003).
    Unwritable {
        /// The path the person knows the file by.
        path: PathBuf,
        /// What the permission test found.
        reason: String,
    },
    /// The write was tried and failed (CFW-006), or the file could not be
    /// read to change it. The file keeps the content it had (CFW-009).
    Failed {
        /// The path the person knows the file by.
        path: PathBuf,
        /// The cause, as the operating system reports it.
        cause: String,
    },
}

impl WriteError {
    /// The path of the file that was not written.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Unwritable { path, .. } | Self::Failed { path, .. } => path,
        }
    }

    /// Whether the file is one `min` cannot replace (CFW-003), as opposed to
    /// a write that failed (CFW-008).
    #[must_use]
    pub fn is_unwritable(&self) -> bool {
        matches!(self, Self::Unwritable { .. })
    }

    /// The reason or the cause, in the words the person reads.
    #[must_use]
    pub fn why(&self) -> &str {
        match self {
            Self::Unwritable { reason, .. } => reason,
            Self::Failed { cause, .. } => cause,
        }
    }
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unwritable { path, reason } => {
                write!(f, "`{}` was not changed: {reason}", path.display())
            }
            Self::Failed { path, cause } => {
                write!(f, "write `{}` failed: {cause}", path.display())
            }
        }
    }
}

impl std::error::Error for WriteError {}

/// The file a write to `path` changes: the target when `path` is a symlink
/// (CFW-010), so the rename keeps the link. A dangling link resolves to the
/// path it names.
#[must_use]
pub fn target_of(path: &Path) -> PathBuf {
    // A link that resolves all the way gives the file it ends at.
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
        && let Ok(real) = std::fs::canonicalize(path)
    {
        return real;
    }
    // A link to a file that does not exist yet: follow every hop, up to a
    // bound, so the write creates the file the last link names. A path that
    // is no link, or a chain that runs out of bound, is returned as it
    // stands; [`replace`] refuses the second, and never replaces a link.
    let mut current = path.to_path_buf();
    for _ in 0..MAX_LINK_HOPS {
        let is_link =
            std::fs::symlink_metadata(&current).is_ok_and(|meta| meta.file_type().is_symlink());
        if !is_link {
            return current;
        }
        let Ok(link) = std::fs::read_link(&current) else {
            return current;
        };
        current = match current.parent() {
            Some(dir) => dir.join(link),
            None => link,
        };
    }
    current
}

/// How many links [`target_of`] follows before it stops.
const MAX_LINK_HOPS: usize = 40;

/// The folder a file at `path` is created in. A bare file name lives in the
/// current directory.
fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// The test of CFW-001, on `path` as the person knows it.
///
/// `min` can replace a client file when the file, or the target of a symlink
/// at its path, allows the person to write it, and the folder of the file
/// `min` writes allows the person to create a file. A missing folder is
/// created, so the nearest existing folder above it must allow the person to
/// create a folder. A file that does not exist needs only the folder test.
///
/// The test asks the kernel what `open(..., O_WRONLY)` would answer
/// (`access(2)`), not what the mode bits suggest: a root-owned file with mode
/// 0644 is not writable for another user. The test passes for root on a file
/// with mode 0444 outside a read-only filesystem, as the spec's Generality
/// note says.
///
/// # Errors
///
/// [`WriteError::Unwritable`] naming `path` and the reason.
pub fn can_replace(path: &Path) -> Result<(), WriteError> {
    let unwritable = |reason: String| WriteError::Unwritable {
        path: path.to_path_buf(),
        reason,
    };
    let target = target_of(path);
    match std::fs::metadata(&target) {
        Ok(meta) if meta.is_dir() => {
            return Err(unwritable("it is a folder, not a file".to_string()));
        }
        Ok(_) => {
            if access(&target, AccessFlags::W_OK).is_err() {
                return Err(unwritable(if target == path {
                    "the file is read-only".to_string()
                } else {
                    format!("the file is read-only: it links to `{}`", target.display())
                }));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(unwritable(format!("the file cannot be read: {e}"))),
    }
    let folder = folder_of(&target);
    match std::fs::metadata(folder) {
        Ok(meta) if meta.is_dir() => {
            if access(folder, AccessFlags::W_OK | AccessFlags::X_OK).is_err() {
                return Err(unwritable(format!(
                    "the folder `{}` does not allow a new file in it",
                    folder.display()
                )));
            }
        }
        Ok(_) => {
            return Err(unwritable(format!(
                "`{}` is not a folder",
                folder.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The write creates the folder, so the nearest folder that
            // exists must let a folder be created in it.
            let mut nearest = folder.parent();
            while let Some(dir) = nearest {
                let probe = if dir.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    dir
                };
                match std::fs::metadata(probe) {
                    Ok(meta) if meta.is_dir() => {
                        if access(probe, AccessFlags::W_OK | AccessFlags::X_OK).is_err() {
                            return Err(unwritable(format!(
                                "the folder `{}` does not allow a new folder in it",
                                probe.display()
                            )));
                        }
                        return Ok(());
                    }
                    Ok(_) => {
                        return Err(unwritable(format!("`{}` is not a folder", probe.display())));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => nearest = dir.parent(),
                    Err(e) => return Err(unwritable(format!("`{}`: {e}", probe.display()))),
                }
            }
            return Err(unwritable("no folder above it exists".to_string()));
        }
        Err(e) => return Err(unwritable(format!("`{}`: {e}", folder.display()))),
    }
    Ok(())
}

/// Replace the client file at `path` with `bytes` in one rename (CFW-001,
/// CFW-009, CFW-010). A file that [`can_replace`] refuses stays as it is.
///
/// The write goes to the target of a symlink and keeps the link. The new file
/// keeps the mode of the one it replaces. A missing folder is created.
///
/// # Errors
///
/// [`WriteError::Unwritable`] when the file cannot be replaced, and
/// [`WriteError::Failed`] when the write fails. Both leave the file as it was.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), WriteError> {
    can_replace(path)?;
    let failed = |cause: String| WriteError::Failed {
        path: path.to_path_buf(),
        cause,
    };
    let target = target_of(path);
    // CFW-010: a write goes to the file at the end of a link and keeps the
    // link. A chain too long to follow ends on a link, and replacing it would
    // drop the link, so it is refused.
    if std::fs::symlink_metadata(&target).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(failed(format!(
            "it is a chain of more than {MAX_LINK_HOPS} links, and min cannot tell which file \
             it names"
        )));
    }
    let folder = folder_of(&target);
    std::fs::create_dir_all(folder)
        .map_err(|e| failed(format!("create the folder `{}`: {e}", folder.display())))?;
    let mut tmp = tempfile::NamedTempFile::new_in(folder).map_err(|e| failed(e.to_string()))?;
    if let Ok(meta) = std::fs::metadata(&target) {
        // Keep the old file's mode. A failure leaves the default mode.
        if let Err(e) = tmp.as_file().set_permissions(meta.permissions()) {
            tracing::debug!(file = %target.display(), error = %e, "mode of the old client file not kept");
        }
    }
    tmp.write_all(bytes)
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|e| failed(e.to_string()))?;
    tmp.persist(&target)
        .map_err(|e| failed(e.error.to_string()))?;
    Ok(())
}

/// The backup of the client file at `path`, `<name>.bak` beside it (CFW-013).
#[must_use]
pub fn backup_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map_or_else(|| "client-file".into(), std::ffi::OsStr::to_os_string);
    name.push(".bak");
    path.with_file_name(name)
}

/// Copy the client file at `path` to its backup through a temporary file and a
/// rename, so a copy that fails leaves the earlier backup as it was
/// (CFW-013). A file that does not exist has nothing to back up.
///
/// The backup is not a client file, so a failure is not a [`WriteError`]
/// with lines to add. The caller still saves the client file (CFW-014).
///
/// # Errors
///
/// The reason the backup was not written, naming the backup.
pub fn write_backup(path: &Path) -> Result<(), String> {
    let target = target_of(path);
    let bytes = match std::fs::read(&target) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read `{}`: {e}", target.display())),
    };
    let bak = backup_path(path);
    let folder = folder_of(&bak);
    let write = || -> std::io::Result<()> {
        let mut tmp = tempfile::NamedTempFile::new_in(folder)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&bak).map_err(|e| e.error)?;
        Ok(())
    };
    write().map_err(|e| format!("write the backup `{}`: {e}", bak.display()))
}

/// Whether the lines of a [`Report`] are added to the file or taken out of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    /// The person adds the lines (CFW-004, CFW-007).
    Add,
    /// The person removes the lines, as after `min secret rm` (BEP-053).
    Remove,
}

/// What the person reads when a client file was not written (CFW-004,
/// CFW-007). It never holds a secret value (CFW-005): the caller builds
/// `lines` from the fields of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Why the file was not written.
    pub error: WriteError,
    /// Whether the lines are added or removed.
    pub edit: Edit,
    /// The lines to add or to remove, one per element.
    pub lines: Vec<String>,
    /// When the file already has an entry for the same item (CFW-011), what
    /// the new lines replace, in words, such as `the [secret-store-rules.foo]
    /// section`.
    pub replaces: Option<String>,
}

impl Report {
    /// A report for `error`, with `lines` to add.
    #[must_use]
    pub fn add(error: WriteError, lines: Vec<String>) -> Self {
        Self {
            error,
            edit: Edit::Add,
            lines,
            replaces: None,
        }
    }

    /// A report for `error`, with `lines` to remove.
    #[must_use]
    pub fn remove(error: WriteError, lines: Vec<String>) -> Self {
        Self {
            error,
            edit: Edit::Remove,
            lines,
            replaces: None,
        }
    }

    /// Say which existing entry the lines replace (CFW-011).
    #[must_use]
    pub fn replacing(mut self, existing: impl Into<String>) -> Self {
        self.replaces = Some(existing.into());
        self
    }

    /// The text for standard error: the path, why the file did not change,
    /// and the lines.
    #[must_use]
    pub fn render(&self) -> String {
        let path = self.error.path().display();
        let mut text = match &self.error {
            WriteError::Unwritable { reason, .. } => {
                format!("`{path}` was not changed: {reason}.")
            }
            WriteError::Failed { cause, .. } => {
                format!("`{path}` was not saved: {cause}. It keeps the content it had.")
            }
        };
        let (verb, lines) = match self.edit {
            Edit::Add => ("Add", "these lines to it"),
            Edit::Remove => ("Remove", "these lines from it"),
        };
        if self.lines.is_empty() {
            return text;
        }
        text.push(' ');
        text.push_str(&format!("{verb} {lines}:\n\n"));
        for line in &self.lines {
            text.push_str("    ");
            text.push_str(line);
            text.push('\n');
        }
        if let Some(existing) = &self.replaces {
            text.push_str(&format!(
                "\nThe file already has {existing}. Replace it with these lines, so the file \
                 does not hold two entries for one item.\n"
            ));
        }
        text
    }

    /// Print the report on standard error at once.
    pub fn eprint(&self) {
        eprintln!("{}", self.render());
    }
}

static DEFERRED: Mutex<Vec<String>> = Mutex::new(Vec::new());
static FAILED_WRITE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Keep `report` for [`flush_deferred`], for a command that attaches a shell.
/// The first paint of the shell replaces any line printed before it, so
/// nothing about a client file prints until the attach ends (CFW-012).
pub fn defer(report: &Report) {
    if matches!(report.error, WriteError::Failed { .. }) {
        FAILED_WRITE.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    if let Ok(mut held) = DEFERRED.lock() {
        held.push(report.render());
    }
}

/// Print every deferred report on standard error, once the attach has ended
/// by exit or detach (CFW-012). Returns how many were printed.
pub fn flush_deferred() -> usize {
    flush_deferred_into(&mut std::io::stderr())
}

/// [`flush_deferred`], writing to `out`. A command that fails before its
/// attach ends in the failure printer, which prints what was deferred beside
/// the error, so a saved answer that did not save still shows its lines.
pub fn flush_deferred_into(out: &mut dyn std::io::Write) -> usize {
    let held = DEFERRED
        .lock()
        .map(|mut held| std::mem::take(&mut *held))
        .unwrap_or_default();
    for text in &held {
        // A stream that cannot be written has nowhere else for the rest to go.
        if writeln!(out, "{text}").is_err() {
            break;
        }
    }
    held.len()
}

/// End a command that attached a shell (CFW-008, CFW-012): print what was
/// deferred, and turn a success into a failure when a write failed. A file
/// that `min` cannot replace does not fail the command (CFW-003). A
/// command's own error is kept as it is.
///
/// # Errors
///
/// `result`'s error, or one that says a file was not saved.
pub fn finish_after_attach(result: anyhow::Result<()>) -> anyhow::Result<()> {
    flush_deferred();
    let failed = FAILED_WRITE.swap(false, std::sync::atomic::Ordering::SeqCst);
    match result {
        Ok(()) if failed => anyhow::bail!(
            "a file that min writes was not saved. The path, the cause and the lines to change are printed above"
        ),
        other => other,
    }
}

/// Whether a report was deferred and not yet printed. A command that attaches
/// a shell exits non-zero for a failed write (CFW-008) after it flushes.
#[must_use]
pub fn has_deferred() -> bool {
    DEFERRED.lock().is_ok_and(|held| !held.is_empty())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use tempfile::TempDir;

    use super::*;

    /// The deferred reports and the failed-write flag are one queue for the
    /// process, so the tests that use them take turns.
    fn queue_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn read_only(path: &Path) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
    }

    /// Skip a test that needs a permission the process ignores, as root does.
    fn root() -> bool {
        nix::unistd::Uid::effective().is_root()
    }

    #[test]
    fn client_file_write_tests_writability_first() {
        if root() {
            return;
        }
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "old\n").unwrap();
        read_only(&path);
        let err = replace(&path, b"new\n").expect_err("a read-only file is not replaced");
        assert!(err.is_unwritable(), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old\n");
    }

    #[test]
    fn unwritable_client_file_is_left_unchanged() {
        if root() {
            return;
        }
        // A read-only file.
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("a.toml");
        std::fs::write(&file, "keep\n").unwrap();
        read_only(&file);
        assert!(replace(&file, b"x").is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep\n");
        // A writable file in a read-only folder.
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        let inside = locked.join("b.toml");
        std::fs::write(&inside, "keep\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = replace(&inside, b"x");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = result.expect_err("a folder that refuses a new file");
        assert!(err.is_unwritable(), "{err}");
        assert!(err.why().contains("does not allow a new file"), "{err}");
        assert_eq!(std::fs::read_to_string(&inside).unwrap(), "keep\n");
        // A link to a read-only target in a read-only folder.
        let store = dir.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let real = store.join("c.toml");
        std::fs::write(&real, "keep\n").unwrap();
        read_only(&real);
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o555)).unwrap();
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let result = replace(&link, b"x");
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            result
                .expect_err("a link into a read-only place")
                .is_unwritable()
        );
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "keep\n");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn missing_file_needs_only_the_folder_test() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("deep").join("er").join("config.toml");
        can_replace(&path).unwrap();
        replace(&path, b"hello\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello\n");
    }

    #[test]
    fn missing_folder_under_a_read_only_one_is_unwritable() {
        if root() {
            return;
        }
        let dir = TempDir::new().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = can_replace(&dir.path().join("new").join("config.toml"));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = result.expect_err("no folder can be created");
        assert!(err.why().contains("new folder"), "{err}");
    }

    #[test]
    fn client_file_write_goes_through_symlink_and_keeps_it() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.toml");
        std::fs::write(&real, "old\n").unwrap();
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        replace(&link, b"new\n").unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link stays a link"
        );
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "new\n");
    }

    #[test]
    fn a_dangling_link_is_written_at_its_target() {
        let dir = TempDir::new().unwrap();
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink("real.toml", &link).unwrap();
        replace(&link, b"made\n").unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("real.toml")).unwrap(),
            "made\n"
        );
    }

    #[test]
    fn replace_keeps_the_mode_of_the_old_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "old\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        replace(&path, b"new\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn failed_client_file_write_leaves_old_file() {
        // The target is a folder at the file's path: the write fails and the
        // old content cannot have changed. A file that cannot be created in
        // a missing folder behind a regular file does the same.
        let dir = TempDir::new().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "keep\n").unwrap();
        let err = replace(&blocker.join("config.toml"), b"x").expect_err("not a folder");
        assert!(err.is_unwritable() || matches!(err, WriteError::Failed { .. }));
        assert_eq!(std::fs::read_to_string(&blocker).unwrap(), "keep\n");
    }

    #[test]
    fn failed_backup_write_leaves_earlier_backup() {
        if root() {
            return;
        }
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("user_policy.toml");
        std::fs::write(&path, "v2\n").unwrap();
        std::fs::write(backup_path(&path), "v1\n").unwrap();
        // A read-only folder refuses the temporary file, so the earlier
        // backup stays.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = write_backup(&path);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(backup_path(&path)).unwrap(), "v1\n");
    }

    #[test]
    fn backup_is_a_copy_and_a_missing_file_has_none() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("user_policy.toml");
        write_backup(&path).unwrap();
        assert!(!backup_path(&path).exists());
        std::fs::write(&path, "v1\n").unwrap();
        write_backup(&path).unwrap();
        assert_eq!(std::fs::read_to_string(backup_path(&path)).unwrap(), "v1\n");
    }

    #[test]
    fn read_only_client_file_prints_path_and_lines_on_stderr() {
        let report = Report::add(
            WriteError::Unwritable {
                path: PathBuf::from("/home/p/.config/minimal/config.toml"),
                reason: "the file is read-only".into(),
            },
            vec![
                "[secret-store-rules.claude]".into(),
                "authorities = [\"api.anthropic.com\"]".into(),
            ],
        );
        let text = report.render();
        assert!(
            text.contains("/home/p/.config/minimal/config.toml"),
            "{text}"
        );
        assert!(text.contains("the file is read-only"), "{text}");
        assert!(text.contains("Add these lines"), "{text}");
        assert!(text.contains("[secret-store-rules.claude]"), "{text}");
    }

    #[test]
    fn failed_client_file_write_prints_path_cause_and_lines() {
        let _queue = queue_lock();
        let report = Report::remove(
            WriteError::Failed {
                path: PathBuf::from("/c/config.toml"),
                cause: "No space left on device".into(),
            },
            vec!["[secret-store-rules.claude]".into()],
        );
        let text = report.render();
        assert!(text.contains("/c/config.toml"), "{text}");
        assert!(text.contains("No space left on device"), "{text}");
        assert!(text.contains("Remove these lines"), "{text}");
    }

    #[test]
    fn printed_lines_say_which_existing_entry_they_replace() {
        let report = Report::add(
            WriteError::Unwritable {
                path: PathBuf::from("/c/config.toml"),
                reason: "the file is read-only".into(),
            },
            vec!["[secret-store-rules.claude]".into()],
        )
        .replacing("a [secret-store-rules.claude] section");
        let text = report.render();
        assert!(
            text.contains("already has a [secret-store-rules.claude] section"),
            "{text}"
        );
        assert!(text.contains("Replace it"), "{text}");
    }

    #[test]
    fn attach_prints_client_file_lines_after_shell_exits() {
        let _queue = queue_lock();
        // Drain anything another test deferred, then defer one report.
        flush_deferred();
        let report = Report::add(
            WriteError::Unwritable {
                path: PathBuf::from("/c/user_policy.toml"),
                reason: "the file is read-only".into(),
            },
            vec!["allow = [\"FOO\"]".into()],
        );
        defer(&report);
        assert!(has_deferred(), "held until the attach ends");
        assert_eq!(flush_deferred(), 1);
        assert!(!has_deferred());
        // A file `min cannot replace` does not fail the command.
        defer(&report);
        finish_after_attach(Ok(())).unwrap();
    }

    #[test]
    fn failed_client_file_write_exits_nonzero() {
        let _queue = queue_lock();
        flush_deferred();
        defer(&Report::add(
            WriteError::Failed {
                path: PathBuf::from("/c/config.toml"),
                cause: "No space left on device".into(),
            },
            vec!["x = 1".into()],
        ));
        assert!(finish_after_attach(Ok(())).is_err());
        // The flag is spent: the next command starts clean.
        finish_after_attach(Ok(())).unwrap();
    }

    #[test]
    fn deferred_lines_print_beside_a_failure() {
        let _queue = queue_lock();
        flush_deferred();
        defer(&Report::add(
            WriteError::Failed {
                path: "/tmp/user_policy.toml".into(),
                cause: "disk full".into(),
            },
            vec!["[credential-rules]".into()],
        ));
        let mut out = Vec::new();
        assert_eq!(flush_deferred_into(&mut out), 1);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("/tmp/user_policy.toml"), "{text}");
        assert!(text.contains("[credential-rules]"), "{text}");
        assert!(!has_deferred());
        // The failed-write flag is read and cleared by the attach path only.
        drop(finish_after_attach(Ok(())));
    }

    #[test]
    fn target_of_follows_every_hop_to_a_file_that_does_not_exist_yet() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.toml");
        let mid = dir.path().join("mid.toml");
        let first = dir.path().join("first.toml");
        std::os::unix::fs::symlink(&real, &mid).unwrap();
        std::os::unix::fs::symlink(&mid, &first).unwrap();
        assert_eq!(target_of(&first), real);
        // A write through the chain creates the last file and keeps the links.
        replace(&first, b"x\n").unwrap();
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "x\n");
        assert!(
            std::fs::symlink_metadata(&first)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::symlink_metadata(&mid)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // A chain too long to follow is refused, and no link is replaced.
        let mut previous = dir.path().join("loop0.toml");
        let start = previous.clone();
        for i in 1..=(MAX_LINK_HOPS + 2) {
            let next = dir.path().join(format!("loop{i}.toml"));
            std::os::unix::fs::symlink(&next, &previous).unwrap();
            previous = next;
        }
        let err = replace(&start, b"x").expect_err("too many links");
        assert!(matches!(err, WriteError::Failed { .. }), "{err}");
        assert!(
            std::fs::symlink_metadata(&start)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
