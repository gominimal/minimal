//! Metadata-only directory listings for diagnostic bundles.
//!
//! Shared by host-side collectors and the daemon diagnostic RPC: both need to
//! show *what exists* (names, sizes, types, modes) without ever copying file
//! contents.

use std::path::Path;

use anyhow::Context as _;

/// A completed listing. Structured so a caller can tell failure from
/// emptiness and record truncation in its manifest.
#[derive(Debug)]
#[non_exhaustive]
pub struct Listing {
    /// One `type\tsize\tmtime\tmode\tpath` line per entry, header first.
    pub text: String,
    /// True when the entry cap was hit; `text` ends with an explicit marker.
    pub truncated: bool,
}

/// Lists everything under `root`, depth-first with sorted siblings
/// (deterministic, diffable), capped at `max_entries`.
///
/// An unreadable `root` is an error — the caller records it in the manifest
/// instead of shipping a listing indistinguishable from an empty directory.
/// Per-entry read failures are recorded inline; hitting the cap appends an
/// explicit trailing truncation marker. The walk is iterative (walkdir), so a
/// pathologically deep tree cannot blow the stack, and symlinks are never
/// followed.
///
/// The walk is synchronous. Async callers must wrap it in
/// `tokio::task::spawn_blocking`, or a wedged filesystem blocks the worker
/// thread and their timeouts never fire.
pub fn listing(root: &Path, max_entries: usize) -> Result<Listing, anyhow::Error> {
    listing_pruned(root, max_entries, |_| false)
}

/// Like [`listing`], but `prune(rel)` — given each entry's path relative to
/// `root` — may return true for a directory whose subtree should be summarised
/// rather than walked: the directory itself is still listed, a single
/// `<pruned: …>` line stands in for its contents, and neither the descent nor
/// those contents count against `max_entries`. A caller uses this to keep a
/// content-addressed store, whose files can number in the hundreds of
/// thousands, from spending the whole entry budget before the rest of the tree
/// is reached.
pub fn listing_pruned(
    root: &Path,
    max_entries: usize,
    prune: impl Fn(&Path) -> bool,
) -> Result<Listing, anyhow::Error> {
    use std::fmt::Write as _;
    use std::os::unix::fs::MetadataExt as _;

    std::fs::read_dir(root).with_context(|| format!("listing {}", root.display()))?;
    let mut text = String::from("type\tsize\tmtime\tmode\tpath\n");
    let mut truncated = false;
    // At most 10 directories open at once, walkdir 2's bound: walkdir 3 holds
    // one open per level, so a tree deeper than the open-file limit would
    // stop part way down.
    let mut walk = walkdir::WalkDir::new(root)
        .min_depth(1)
        .sort_by_file_name()
        .max_open(10)
        .into_iter();
    let mut seen = 0;
    while let Some(entry) = walk.next() {
        if seen >= max_entries {
            truncated = true;
            text.push_str("<truncated: listing cap reached>\n");
            break;
        }
        match entry {
            Ok(entry) => {
                let rel = entry.path().strip_prefix(root).unwrap_or(entry.path());
                // An lstat: a symlink reports itself, never its target.
                let (kind, size, mtime, mode) = match std::fs::symlink_metadata(entry.path()) {
                    Ok(m) => (
                        file_kind(&m),
                        m.len().to_string(),
                        m.mtime().to_string(),
                        format!("{:o}", m.mode() & 0o7777),
                    ),
                    Err(_) => ('?', "-".into(), "-".into(), "-".into()),
                };
                let _ = writeln!(text, "{kind}\t{size}\t{mtime}\t{mode}\t{}", rel.display());
                // A pruned directory is listed, but a single summary line stands
                // in for its subtree, which is never descended into — so its
                // entries cannot spend the cap before the rest of the tree is
                // reached. The pruned directory itself is not charged to the
                // cap either: more pruned siblings than `max_entries` must not
                // exhaust the budget before later, diagnosis-relevant entries.
                if entry.file_type().is_dir() && prune(rel) {
                    let _ = writeln!(text, "<pruned: {} — contents not listed>", rel.display());
                    walk.skip_current_dir();
                    continue;
                }
            }
            Err(err) => {
                let rel = err
                    .path()
                    .map(|p| p.strip_prefix(root).unwrap_or(p).display().to_string())
                    .unwrap_or_else(|| "?".into());
                let _ = writeln!(text, "?\t-\t-\t-\t{rel} <unreadable>");
            }
        }
        seen += 1;
    }
    Ok(Listing { text, truncated })
}

fn file_kind(meta: &std::fs::Metadata) -> char {
    let ft = meta.file_type();
    if ft.is_dir() {
        'd'
    } else if ft.is_symlink() {
        'l'
    } else if ft.is_file() {
        'f'
    } else {
        's' // socket/fifo/device — "special"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_is_metadata_only_and_sorted() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("b-dir")).unwrap();
        std::fs::write(tmp.path().join("b-dir/inner.txt"), "contents!").unwrap();
        std::fs::write(tmp.path().join("a.txt"), "secret-data").unwrap();

        let listing = listing(tmp.path(), 100_000).unwrap();
        assert!(!listing.truncated);
        let lines: Vec<&str> = listing.text.lines().collect();
        assert!(lines[1].ends_with("\ta.txt"), "got: {}", lines[1]);
        assert!(lines[1].starts_with("f\t11\t"), "got: {}", lines[1]);
        assert!(lines[2].ends_with("\tb-dir"), "got: {}", lines[2]);
        assert!(lines[3].ends_with("b-dir/inner.txt"), "got: {}", lines[3]);
        assert!(
            !listing.text.contains("secret-data") && !listing.text.contains("contents!"),
            "listing must never include file contents"
        );
    }

    #[test]
    fn listing_truncates_at_the_cap() {
        let tmp = tempfile::TempDir::new().unwrap();
        for i in 0..10 {
            std::fs::write(tmp.path().join(format!("f{i}")), "").unwrap();
        }
        let listing = listing(tmp.path(), 3).unwrap();
        assert!(listing.truncated);
        assert_eq!(
            listing.text.lines().count(),
            1 + 3 + 1,
            "header + 3 + marker"
        );
        assert!(listing.text.ends_with("<truncated: listing cap reached>\n"));
    }

    #[test]
    fn exactly_at_the_cap_is_not_truncated() {
        let tmp = tempfile::TempDir::new().unwrap();
        for i in 0..3 {
            std::fs::write(tmp.path().join(format!("f{i}")), "").unwrap();
        }
        let listing = listing(tmp.path(), 3).unwrap();
        assert!(!listing.truncated, "a complete listing is not truncated");
        assert_eq!(listing.text.lines().count(), 1 + 3, "header + 3, no marker");
    }

    #[test]
    fn symlinks_report_themselves_not_their_targets() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::write(tmp.path().join("target"), "x").unwrap();
        std::os::unix::fs::symlink(tmp.path().join("target"), tmp.path().join("z-link")).unwrap();

        let listing = listing(tmp.path(), 10).unwrap();
        let link_line = listing
            .text
            .lines()
            .find(|l| l.ends_with("z-link"))
            .unwrap();
        assert!(link_line.starts_with('l'), "got: {link_line}");
    }

    #[test]
    fn mode_and_mtime_are_the_entry_s_own() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::TempDir::new().unwrap();
        let file = tmp.path().join("file");
        std::fs::write(&file, "12345").unwrap();
        let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(when)
            .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink("file", tmp.path().join("link")).unwrap();

        let listing = listing(tmp.path(), 10).unwrap();
        let lines: Vec<&str> = listing.text.lines().collect();
        assert_eq!(lines[1], "f\t5\t1000000000\t640\tfile", "{}", listing.text);
        let link = std::fs::symlink_metadata(tmp.path().join("link")).unwrap();
        let expected = format!(
            "l\t4\t{}\t{:o}\tlink",
            std::os::unix::fs::MetadataExt::mtime(&link),
            std::os::unix::fs::MetadataExt::mode(&link) & 0o7777
        );
        assert_eq!(lines[2], expected, "{}", listing.text);
    }

    /// A directory the walk cannot read is listed, a line marks it
    /// unreadable, and the walk goes on to its later siblings. Skipped when
    /// the process reads it anyway (it runs as root).
    #[test]
    fn an_unreadable_directory_is_marked_and_the_walk_goes_on() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::TempDir::new().unwrap();
        let locked = tmp.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("hidden"), "x").unwrap();
        std::fs::write(tmp.path().join("z-after"), "x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let privileged = std::fs::read_dir(&locked).is_ok();
        let listing = listing(tmp.path(), 10);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        if privileged {
            return;
        }
        let text = listing.unwrap().text;
        let lines: Vec<&str> = text.lines().skip(1).collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(
            lines[0].starts_with("d\t") && lines[0].ends_with("\t0\tlocked"),
            "{text}"
        );
        assert_eq!(lines[1], "?\t-\t-\t-\tlocked <unreadable>", "{text}");
        assert!(lines[2].ends_with("\tz-after"), "{text}");
    }

    /// A link back to an ancestor is listed as a link and never walked.
    #[test]
    fn a_symlink_loop_is_listed_once_and_not_walked() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("a")).unwrap();
        std::fs::write(tmp.path().join("a/f"), "x").unwrap();
        std::os::unix::fs::symlink("..", tmp.path().join("a/back")).unwrap();

        let listing = listing(tmp.path(), 100).unwrap();
        let names: Vec<&str> = listing
            .text
            .lines()
            .skip(1)
            .map(|l| l.rsplit('\t').next().unwrap())
            .collect();
        assert_eq!(names, ["a", "a/back", "a/f"], "{}", listing.text);
        assert!(
            listing.text.lines().nth(2).unwrap().starts_with("l\t"),
            "{}",
            listing.text
        );
    }

    #[test]
    fn unreadable_root_is_an_error_not_an_empty_listing() {
        let err = listing(Path::new("/nonexistent/diag-listing-root"), 10).unwrap_err();
        assert!(err.to_string().contains("listing"), "got: {err:#}");
    }

    #[test]
    fn listing_pruned_summarises_a_subtree_without_spending_the_cap() {
        let tmp = tempfile::TempDir::new().unwrap();
        // A store-shaped subtree with more files than the cap, beside a sibling
        // that sorts after it (c < s) and must still be reached.
        let store = tmp.path().join("cache/built/aa/deadbeef");
        std::fs::create_dir_all(&store).unwrap();
        for i in 0..50 {
            std::fs::write(store.join(format!("blob{i}.bin")), "").unwrap();
        }
        std::fs::create_dir_all(tmp.path().join("sessions/x")).unwrap();
        std::fs::write(tmp.path().join("sessions/x/record.json"), "{}").unwrap();

        // Prune the store entry `cache/built/<hh>/<hash>`: list it, summarise
        // its contents.
        let prune = |rel: &Path| {
            let names: Vec<_> = rel.components().map(|c| c.as_os_str()).collect();
            names.len() == 4 && names[0] == "cache" && names[1] == "built"
        };
        let listing = listing_pruned(tmp.path(), 20, prune).unwrap();

        assert!(
            !listing.truncated,
            "the store must not exhaust the cap: {}",
            listing.text
        );
        assert!(
            listing.text.contains("cache/built/aa/deadbeef"),
            "the store entry is still listed, one line: {}",
            listing.text
        );
        assert!(
            listing.text.contains("<pruned:"),
            "a summary line stands in for the subtree: {}",
            listing.text
        );
        assert!(
            !listing.text.contains("blob0.bin"),
            "the store contents are summarised, not walked: {}",
            listing.text
        );
        assert!(
            listing.text.contains("sessions/x/record.json"),
            "the walk still reaches the diagnosis-relevant siblings: {}",
            listing.text
        );
    }

    #[test]
    fn pruned_siblings_do_not_charge_the_cap() {
        let tmp = tempfile::TempDir::new().unwrap();
        // More pruned store entries than the cap, each with contents that would
        // otherwise exhaust the budget, plus a `sessions/` sibling that sorts
        // after `cache` and must still be reached.
        for i in 0..10 {
            let store = tmp.path().join(format!("cache/built/aa/hash{i:02}"));
            std::fs::create_dir_all(&store).unwrap();
            std::fs::write(store.join("blob.bin"), "").unwrap();
        }
        std::fs::create_dir_all(tmp.path().join("sessions/x")).unwrap();
        std::fs::write(tmp.path().join("sessions/x/record.json"), "{}").unwrap();

        let prune = |rel: &Path| {
            let names: Vec<_> = rel.components().map(|c| c.as_os_str()).collect();
            names.len() == 4 && names[0] == "cache" && names[1] == "built"
        };
        // Six non-pruned entries (cache, cache/built, cache/built/aa, sessions,
        // sessions/x, sessions/x/record.json) fit exactly; the ten pruned
        // siblings would push the walk past the cap if they were charged.
        let listing = listing_pruned(tmp.path(), 6, prune).unwrap();

        assert!(
            !listing.truncated,
            "pruned siblings must not charge the cap: {}",
            listing.text
        );
        assert!(
            listing.text.contains("sessions/x/record.json"),
            "the walk still reaches the diagnosis-relevant siblings: {}",
            listing.text
        );
    }

    #[test]
    fn empty_root_is_a_valid_empty_listing() {
        let tmp = tempfile::TempDir::new().unwrap();
        let listing = listing(tmp.path(), 10).unwrap();
        assert!(!listing.truncated);
        assert_eq!(listing.text.lines().count(), 1, "header only");
    }
}
