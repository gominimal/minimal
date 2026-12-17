//! Replacing a file so that a reader, or the file after a crash, holds the old
//! bytes or the new bytes and never a part of either.
//!
//! The new bytes go to a staging file beside the target, opened with
//! `O_CREAT | O_EXCL` so it is never a file or a link that was already there.
//! The staging file is synced, renamed over the target, and the directory is
//! synced so the rename is on disk. A staging file that a stopped process
//! left is removed by a later replacement of the same file.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

/// A failed replacement of the file at [`path`](ReplaceError::path).
#[derive(Debug)]
pub struct ReplaceError {
    path: PathBuf,
    source: io::Error,
}

impl ReplaceError {
    fn new(path: &Path, source: io::Error) -> Self {
        Self {
            path: path.to_owned(),
            source,
        }
    }

    /// The file that was not replaced.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The kind of the I/O error that stopped the replacement.
    #[must_use]
    pub fn kind(&self) -> io::ErrorKind {
        self.source.kind()
    }

    /// The I/O error that stopped the replacement, without the path.
    #[must_use]
    pub fn into_io_error(self) -> io::Error {
        self.source
    }
}

impl fmt::Display for ReplaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot write {}: {}", self.path.display(), self.source)
    }
}

impl std::error::Error for ReplaceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl From<ReplaceError> for io::Error {
    fn from(err: ReplaceError) -> Self {
        io::Error::new(err.kind(), err.to_string())
    }
}

/// Replaces the file at `path` with `bytes`, at mode `mode` whatever the
/// umask. A crash at any point leaves the old file or the new one at `path`.
///
/// # Errors
///
/// A [`ReplaceError`] that names `path` when the staging file cannot be
/// written or synced, or the rename or the directory sync fails. The file at
/// `path` is then left as it was, except after a failed directory sync.
pub fn replace_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ReplaceError> {
    StagedFile::write(path, bytes, mode)?.commit()
}

/// New bytes for a file, written and synced beside it and not yet in place.
///
/// Dropping a `StagedFile` without [`commit`](StagedFile::commit) or
/// [`commit_new`](StagedFile::commit_new) removes the staging file.
#[derive(Debug)]
pub struct StagedFile {
    staged: PathBuf,
    target: PathBuf,
}

/// Separates the staging files that one process writes at once.
static NEXT: AtomicU64 = AtomicU64::new(0);

/// How many taken staging names [`StagedFile::write`] skips before it fails.
/// A name is taken only when a process with the same id left it behind.
const ATTEMPTS: u32 = 64;

impl StagedFile {
    /// Writes `bytes` at mode `mode` to a new file in the directory of
    /// `path`, and syncs it. The staging file's name is
    /// `.<file name>.<process id>.<number>.tmp`.
    ///
    /// # Errors
    ///
    /// A [`ReplaceError`] that names `path` when `path` has no file name, or
    /// the staging file cannot be created, written or synced.
    pub fn write(path: &Path, bytes: &[u8], mode: u32) -> Result<Self, ReplaceError> {
        let fail = |source| ReplaceError::new(path, source);
        let name = path.file_name().ok_or_else(|| {
            fail(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the path names no file",
            ))
        })?;
        let dir = parent(path);
        let mut attempt = 0;
        let (staged, mut file) = loop {
            let mut staged_name = std::ffi::OsString::from(".");
            staged_name.push(name);
            staged_name.push(format!(
                ".{}.{}.tmp",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let staged = dir.join(staged_name);
            match open_new(&staged, mode) {
                Ok(file) => break (staged, file),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < ATTEMPTS => {
                    attempt += 1;
                }
                Err(err) => return Err(fail(err)),
            }
        };
        let staged = Self {
            staged,
            target: path.to_owned(),
        };
        set_mode(&file, mode)
            .and_then(|()| file.write_all(bytes))
            .and_then(|()| file.sync_all())
            .map_err(fail)?;
        Ok(staged)
    }

    /// Renames the staging file over the target, and syncs the directory.
    ///
    /// # Errors
    ///
    /// A [`ReplaceError`] that names the target when the rename or the
    /// directory sync fails.
    pub fn commit(self) -> Result<(), ReplaceError> {
        let target = self.target.clone();
        self.rename()?;
        sync_dir(parent(&target)).map_err(|err| ReplaceError::new(&target, err))
    }

    /// Renames the staging file over the target, and does not sync the
    /// directory. A crash before the caller syncs the directory can leave
    /// the old file at the target.
    ///
    /// # Errors
    ///
    /// A [`ReplaceError`] that names the target when the rename fails. The
    /// target is then left as it was.
    pub fn rename(self) -> Result<(), ReplaceError> {
        fs::rename(&self.staged, &self.target)
            .map_err(|err| ReplaceError::new(&self.target, err))?;
        remove_stale(&self.target);
        Ok(())
    }

    /// Puts the staging file at the target only when nothing is there, and
    /// syncs the directory. `false` when a file is at the target, and that
    /// file is left as it was.
    ///
    /// # Errors
    ///
    /// A [`ReplaceError`] that names the target when the link fails for any
    /// reason other than a file at the target, or the directory sync fails.
    pub fn commit_new(self) -> Result<bool, ReplaceError> {
        // A hard link fails when the name is taken, where a rename replaces.
        match fs::hard_link(&self.staged, &self.target) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
            Err(err) => return Err(ReplaceError::new(&self.target, err)),
        }
        remove_stale(&self.target);
        sync_dir(parent(&self.target)).map_err(|err| ReplaceError::new(&self.target, err))?;
        Ok(true)
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        // After a rename the staging name is gone, and NotFound is expected.
        // Any other failure leaves a `.tmp` file that no reader opens.
        drop(fs::remove_file(&self.staged));
    }
}

/// How old a staging file of another write must be before
/// [`remove_stale`] removes it. A write holds its staging file for the time
/// it takes to sync and rename it, so a file this old was left by a process
/// that stopped between the write and the rename.
const STALE_AFTER: Duration = Duration::from_secs(600);

/// Removes the staging files for `target` that are older than
/// [`STALE_AFTER`]. A failure leaves the file, which no reader opens.
fn remove_stale(target: &Path) {
    let Some(name) = target.file_name() else {
        return;
    };
    let Ok(entries) = fs::read_dir(parent(target)) else {
        return;
    };
    let Some(now) = SystemTime::now().checked_sub(STALE_AFTER) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        if !is_staging_name(&file_name, name) {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| modified < now);
        if stale {
            drop(fs::remove_file(entry.path()));
        }
    }
}

/// Whether `candidate` is `.<name>.<digits>.<digits>.tmp`, the name
/// [`StagedFile::write`] gives a staging file for a file named `name`.
fn is_staging_name(candidate: &OsStr, name: &OsStr) -> bool {
    let (Some(candidate), Some(name)) = (candidate.to_str(), name.to_str()) else {
        return false;
    };
    let Some(rest) = candidate
        .strip_prefix('.')
        .and_then(|rest| rest.strip_prefix(name))
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".tmp"))
    else {
        return false;
    };
    let mut parts = rest.split('.');
    let digits = |part: Option<&str>| {
        part.is_some_and(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    };
    digits(parts.next()) && digits(parts.next()) && parts.next().is_none()
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

fn open_new(path: &Path, mode: u32) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}

/// Sets the mode on the open file, since the umask narrows the mode given to
/// `open`.
fn set_mode(file: &fs::File, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
        Ok(())
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn replaced_file_is_whole_or_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.json");

        replace_file(&path, b"first", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        replace_file(&path, b"second", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(names(dir.path()), ["record.json"]);

        // A staged file that is dropped leaves the target as it was.
        let staged = StagedFile::write(&path, b"third", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        drop(staged);
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(names(dir.path()), ["record.json"]);

        // A rename that fails leaves the target as it was, and the error
        // names the target.
        let blocked = dir.path().join("blocked");
        fs::create_dir(&blocked).unwrap();
        fs::write(blocked.join("inside"), b"x").unwrap();
        let err = replace_file(&blocked, b"new", 0o600).unwrap_err();
        assert_eq!(err.path(), blocked);
        assert!(
            err.to_string().contains(&blocked.display().to_string()),
            "{err}"
        );
        assert_eq!(fs::read(blocked.join("inside")).unwrap(), b"x");
        assert_eq!(names(dir.path()), ["blocked", "record.json"]);

        // A staging write into a missing directory fails with the target's
        // path.
        let missing = dir.path().join("missing/record.json");
        let err = replace_file(&missing, b"new", 0o600).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            io::Error::from(err)
                .to_string()
                .contains(&missing.display().to_string())
        );
    }

    #[test]
    fn a_staging_file_left_by_a_stopped_process_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.json");
        let old = dir.path().join(".record.json.1.0.tmp");
        let fresh = dir.path().join(".record.json.2.0.tmp");
        let other = dir.path().join(".record.json.x.1.0.tmp");
        for left in [&old, &fresh, &other] {
            fs::write(left, b"left").unwrap();
        }
        let long_ago = SystemTime::now() - STALE_AFTER * 2;
        for left in [&old, &other] {
            fs::File::options()
                .write(true)
                .open(left)
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
        }

        replace_file(&path, b"new", 0o600).unwrap();
        assert_eq!(
            names(dir.path()),
            [
                ".record.json.2.0.tmp",
                ".record.json.x.1.0.tmp",
                "record.json"
            ]
        );
    }

    #[test]
    fn a_new_file_is_put_only_where_none_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let put = |bytes: &[u8]| {
            StagedFile::write(&path, bytes, 0o600)
                .unwrap()
                .commit_new()
                .unwrap()
        };
        assert!(put(b"first"));
        assert!(!put(b"second"));
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(names(dir.path()), ["key"]);
    }

    #[cfg(unix)]
    #[test]
    fn replaced_file_has_the_mode_asked_for() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        replace_file(&path, b"new", 0o600).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);

        // A link at the target is replaced, and what it pointed to is not
        // written.
        let elsewhere = dir.path().join("elsewhere");
        fs::write(&elsewhere, b"kept").unwrap();
        let link = dir.path().join("link");
        symlink(&elsewhere, &link).unwrap();
        replace_file(&link, b"new", 0o640).unwrap();
        assert_eq!(fs::read(&elsewhere).unwrap(), b"kept");
        assert!(!fs::symlink_metadata(&link).unwrap().is_symlink());
        let mode = fs::metadata(&link).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640);

        // A link planted at the staging names the next replacement takes is
        // not followed, and is left as it was.
        let target = dir.path().join("target");
        let next = NEXT.load(Ordering::Relaxed);
        let planted: Vec<PathBuf> = (next..next + 4)
            .map(|n| {
                dir.path()
                    .join(format!(".secret.{}.{n}.tmp", std::process::id()))
            })
            .collect();
        for staged in &planted {
            symlink(&target, staged).unwrap();
        }
        replace_file(&path, b"newer", 0o600).unwrap();
        assert!(!target.exists());
        assert_eq!(fs::read(&path).unwrap(), b"newer");
        for staged in &planted {
            assert!(fs::symlink_metadata(staged).unwrap().is_symlink());
        }
    }
}
