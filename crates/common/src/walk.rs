//! Directory walks with a bound on open directories, and walk errors whose
//! text says why.
//!
//! [`new`] builds every walk: it holds a bounded number of directories open,
//! so a tree deeper than the process's open-file limit is walked whole.
//!
//! walkdir prints a walk error as `<path>: i/o error for operation`: the I/O
//! error itself is left out of the text and kept only as the error's source,
//! so a message that prints a walk error with `{}` says that something
//! failed but not why. [`error_text`], [`io_error`] and [`metadata_error`]
//! give a text with the path and the I/O error, or the symlink loop.

use std::path::Path;

/// The most directories a walk holds open at once.
const MAX_OPEN: usize = 10;

/// A walk of `root` that holds at most [`MAX_OPEN`] directories open at once.
///
/// Without the bound walkdir holds every directory from the root to the
/// entry open, so a tree deeper than the process's open-file limit fails with
/// "too many open files" part way down. With it the walk reaches every depth.
/// `WalkDir::new` is disallowed in clippy.toml so that every walk is built
/// here.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a walk is built; it sets the bound"
)]
pub fn new(root: impl AsRef<Path>) -> walkdir::WalkDir {
    walkdir::WalkDir::new(root).max_open(MAX_OPEN)
}

/// The text of the walk error `e`: `IO error for operation on <path>: <error>`,
/// the bare I/O error when it names no path, or the symlink loop it found.
#[must_use]
pub fn error_text(e: &walkdir::Error) -> String {
    Walk(e).to_string()
}

/// The walk error `e` as an I/O error of the same kind (`Other` for a
/// symlink loop), whose text is [`error_text`] and whose source is the
/// I/O error the walk met.
#[must_use]
pub fn io_error(e: walkdir::Error) -> std::io::Error {
    let kind = e
        .io_error()
        .map_or(std::io::ErrorKind::Other, std::io::Error::kind);
    std::io::Error::new(kind, Owned(e))
}

/// The failure `err` to read the metadata of the walked entry at `path`,
/// in the words a walk error gives it: see [`error_text`].
#[must_use]
pub fn metadata_error(path: &Path, err: std::io::Error) -> std::io::Error {
    let kind = err.kind();
    std::io::Error::new(
        kind,
        AtPath {
            path: path.to_path_buf(),
            err,
        },
    )
}

struct Walk<'a>(&'a walkdir::Error);

impl std::fmt::Display for Walk<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let e = self.0;
        match (e.loop_ancestor(), e.io_error(), e.path()) {
            (Some(ancestor), _, child) => write!(
                f,
                "File system loop found: {} points to an ancestor {}",
                child.unwrap_or(Path::new("")).display(),
                ancestor.display()
            ),
            (None, Some(err), Some(path)) => {
                write!(f, "IO error for operation on {}: {err}", path.display())
            }
            (None, Some(err), None) => err.fmt(f),
            (None, None, _) => e.fmt(f),
        }
    }
}

#[derive(Debug)]
struct Owned(walkdir::Error);

impl std::fmt::Display for Owned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Walk(&self.0).fmt(f)
    }
}

impl std::error::Error for Owned {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.io_error().map(|e| e as _)
    }
}

#[derive(Debug)]
struct AtPath {
    path: std::path::PathBuf,
    err: std::io::Error,
}

impl std::fmt::Display for AtPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "IO error for operation on {}: {}",
            self.path.display(),
            self.err
        )
    }
}

impl std::error::Error for AtPath {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.err)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    fn first_error(walk: walkdir::WalkDir) -> walkdir::Error {
        walk.into_iter()
            .find_map(Result::err)
            .expect("the walk meets an error")
    }

    #[test]
    fn a_missing_root_names_the_path_and_the_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("absent");
        let e = first_error(new(&root));
        let os = std::fs::symlink_metadata(&root).unwrap_err();
        assert_eq!(
            error_text(&e),
            format!("IO error for operation on {}: {os}", root.display())
        );
        let io = io_error(e);
        assert_eq!(io.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(
            io.to_string(),
            format!("IO error for operation on {}: {os}", root.display())
        );
    }

    #[test]
    fn an_unreadable_directory_names_the_directory_and_the_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        let locked = tmp.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&locked).is_ok() {
            // Root reads it anyway: there is no error to look at.
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let e = first_error(new(tmp.path()));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(e.path(), Some(locked.as_path()));
        let text = error_text(&e);
        assert!(
            text.starts_with(&format!("IO error for operation on {}: ", locked.display())),
            "{text}"
        );
        assert!(text.contains("ermission denied"), "{text}");
        assert_eq!(io_error(e).kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_symlink_loop_names_the_link_and_its_ancestor() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("a")).unwrap();
        symlink("..", tmp.path().join("a/back")).unwrap();
        let e = first_error(new(tmp.path()).follow_links(true));
        assert_eq!(
            error_text(&e),
            format!(
                "File system loop found: {} points to an ancestor {}",
                tmp.path().join("a/back").display(),
                tmp.path().display()
            )
        );
        assert_eq!(io_error(e).kind(), std::io::ErrorKind::Other);
    }

    /// A walk built by [`new`] holds about [`MAX_OPEN`] descriptors however
    /// deep the tree; without the bound walkdir holds one per level.
    #[test]
    fn max_open_bounds_the_descriptors_a_deep_walk_holds() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut deepest = tmp.path().to_path_buf();
        for _ in 0..300 {
            deepest.push("d");
        }
        std::fs::create_dir_all(&deepest).unwrap();
        std::fs::write(deepest.join("leaf"), "x").unwrap();
        let open = || std::fs::read_dir("/dev/fd").unwrap().count();
        let at_start = open();
        let mut most = 0;
        let mut entries = 0;
        for entry in new(tmp.path()) {
            entry.unwrap();
            entries += 1;
            most = most.max(open());
        }
        assert_eq!(entries, 302, "the root, 300 levels and the leaf");
        assert!(
            most < at_start + 100,
            "{most} descriptors open at most, {at_start} at the start"
        );
    }

    #[test]
    fn a_metadata_error_reads_as_a_walk_error() {
        let path = Path::new("/nowhere/at/all");
        let err = std::fs::symlink_metadata(path).unwrap_err();
        let text = format!("IO error for operation on /nowhere/at/all: {err}");
        let wrapped = metadata_error(path, err);
        assert_eq!(wrapped.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(wrapped.to_string(), text);
        assert!(std::error::Error::source(&wrapped).is_some());
    }
}
