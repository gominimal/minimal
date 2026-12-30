//! Selection of rotated log files for diagnostic bundles.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// The newest `limit` files in `dir` whose names start with `prefix`,
/// newest first.
///
/// Newest is by modified time, not filename, because date-suffixed names
/// (`app.log.2026-07-15`) and numeric shifting (`app.log.1` is the most recently rotated) sort in
/// opposite directions by name. Name order (descending) breaks ties. A missing or unreadable `dir`
/// yields an empty list.
pub async fn newest_rotated(dir: &Path, prefix: &str, limit: usize) -> Vec<PathBuf> {
    newest_matching(dir, limit, |name| name.starts_with(prefix)).await
}

/// The newest `limit` files in `dir` whose names satisfy `keep`, newest first.
/// Ordering and missing-dir behavior are those of [`newest_rotated`].
pub async fn newest_matching(
    dir: &Path,
    limit: usize,
    keep: impl Fn(&str) -> bool,
) -> Vec<PathBuf> {
    try_newest_matching(dir, limit, keep)
        .await
        .unwrap_or_default()
}

/// [`newest_matching`] that returns the directory read's error instead of an empty list.
///
/// Use it where "no directory" must not read as "nothing matched", such as a panic-report
/// directory the OS denied access to.
pub async fn try_newest_matching(
    dir: &Path,
    limit: usize,
    keep: impl Fn(&str) -> bool,
) -> std::io::Result<Vec<PathBuf>> {
    let mut entries = tokio::fs::read_dir(dir).await?;
    let mut matches: Vec<(SystemTime, PathBuf)> = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        if path.file_name().and_then(|n| n.to_str()).is_some_and(&keep) {
            let mtime = entry
                .metadata()
                .await
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            matches.push((mtime, path));
        }
    }
    matches.sort_by(|(at, ap), (bt, bp)| bt.cmp(at).then_with(|| bp.cmp(ap)));
    matches.truncate(limit);
    Ok(matches.into_iter().map(|(_, path)| path).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn write_with_mtime(path: &Path, age_secs: u64) {
        let file = std::fs::File::create(path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(age_secs))
            .unwrap();
    }

    #[tokio::test]
    async fn newest_first_capped_and_prefix_filtered() {
        let tmp = tempfile::TempDir::new().unwrap();
        for day in 1..=7 {
            write_with_mtime(
                &tmp.path().join(format!("app.log.2026-07-{day:02}")),
                (8 - day) * 100,
            );
        }
        write_with_mtime(&tmp.path().join("other.log.2026-07-09"), 1);

        let picked = newest_rotated(tmp.path(), "app.log", 5).await;
        let names: Vec<&str> = picked
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "app.log.2026-07-07",
                "app.log.2026-07-06",
                "app.log.2026-07-05",
                "app.log.2026-07-04",
                "app.log.2026-07-03",
            ],
            "newest five, other prefixes excluded"
        );
    }

    #[tokio::test]
    async fn logrotate_style_numeric_suffixes_order_by_recency() {
        let tmp = tempfile::TempDir::new().unwrap();
        write_with_mtime(&tmp.path().join("app.log"), 0);
        write_with_mtime(&tmp.path().join("app.log.1"), 100);
        write_with_mtime(&tmp.path().join("app.log.2"), 200);
        write_with_mtime(&tmp.path().join("app.log.10"), 1000);

        let picked = newest_rotated(tmp.path(), "app.log", 3).await;
        let names: Vec<&str> = picked
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap())
            .collect();
        assert_eq!(names, ["app.log", "app.log.1", "app.log.2"]);
    }

    #[tokio::test]
    async fn missing_dir_is_empty() {
        assert!(
            newest_rotated(Path::new("/nonexistent/diag-log-dir"), "app.log", 5)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn try_form_reports_why_the_directory_could_not_be_read() {
        let missing = try_newest_matching(Path::new("/nonexistent/diag-log-dir"), 5, |_| true)
            .await
            .expect_err("a missing directory is an error, not an empty list");
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);

        // A regular file makes `read_dir` fail with `ENOTDIR`, standing in for a directory that
        // is not readable.
        let tmp = tempfile::TempDir::new().unwrap();
        let not_a_dir = tmp.path().join("regular-file");
        std::fs::write(&not_a_dir, "").unwrap();
        let err = try_newest_matching(&not_a_dir, 5, |_| true)
            .await
            .expect_err("an unlistable directory is an error");
        assert_ne!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "unreadable must stay distinguishable from absent: {err}"
        );

        let tmp = tempfile::TempDir::new().unwrap();
        assert!(
            try_newest_matching(tmp.path(), 5, |_| true)
                .await
                .expect("a readable directory reads")
                .is_empty(),
            "an empty directory is an empty list, not an error"
        );
    }
}
