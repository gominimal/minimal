//! Walk patch sources and enumerate matched files.

use camino::{Utf8Path, Utf8PathBuf};

use paths::{HostAbsPath, SandboxRelPath};

use crate::core::compose::ComposeError;
use crate::core::primitives::{FileSet, PatchDest, PatchError};
use crate::core::source::{Provenanced, Source};

/// Directory names excluded by default when walking a plain-directory
/// patch source. These are common VCS and dependency directories that
/// are almost never intended to be patched into a session.
///
/// This is a fixed allowlist of well-known names, not a `.gitignore`
/// walk. A `.gitignore`-driven exclusion would be a moving target:
/// it varies per directory, can be negated (`!keep/`), and would
/// silently change what a loadout copies depending on which ignore
/// files happen to exist on the host. Keeping the list explicit makes
/// the copy set predictable and reviewable.
const DEFAULT_EXCLUDED_DIRS: &[&str] = &[".git", ".hg", ".svn", "CVS", ".jj", "node_modules"];

/// Maximum total size in bytes for files enumerated from a single
/// plain-directory patch source (100 MiB). Exceeding this produces a
/// hard error rather than silently copying an unbounded tree.
const MAX_PLAIN_DIR_TOTAL_BYTES: u64 = 100 * 1024 * 1024;

/// Per-file entry derived from a [`Patch`] after its source
/// [`FileSet`] is walked. `link_path` is `Some` only when symlink
/// resolution produced a distinct path (i.e. `follow_symlinks: true`
/// and the walker traversed a symlink). Policy matching runs
/// against both when present; deny on either wins.
///
/// [`Patch`]: crate::core::primitives::Patch
/// [`FileSet`]: crate::core::primitives::FileSet
pub(crate) struct PatchFile {
    /// `Some` when the file was reached via a symlink that resolved
    /// to a distinct canonical target; `None` when no link is in play
    /// (the common case).
    pub(crate) link_path: Option<HostAbsPath>,
    /// Canonical absolute path the link resolves to. Always the path
    /// used for actual host I/O.
    pub(crate) target_path: HostAbsPath,
    /// Destination for this file, relative to the sandbox user's home
    /// directory. Derived from the user-facing path (link when present,
    /// target otherwise) relative to the patch's walk root, joined
    /// under the patch's `dest`.
    pub(crate) dest: SandboxRelPath,
    /// The original patch's provenance.
    pub(crate) provenance: Source,
}

impl PatchFile {
    /// The path the user "asked for" — the link form when distinct
    /// from the target, otherwise the target itself. Used for
    /// user-facing display (error messages, prompt context) and dest
    /// computation.
    pub(crate) fn user_facing(&self) -> &HostAbsPath {
        self.link_path.as_ref().unwrap_or(&self.target_path)
    }
}

impl Provenanced for PatchFile {
    fn source(&self) -> &Source {
        &self.provenance
    }
}

/// A patch whose source string has been expanded into a concrete
/// [`FileSet`] against the session's resolved vars. Internal handoff
/// type between `expand_patch_sources` and [`enumerate_patch_files`].
pub(crate) struct ExpandedProvenancedPatch {
    pub(crate) source: FileSet,
    pub(crate) dest: PatchDest,
    pub(crate) provenance: Source,
    /// Whether the walker should follow symlinks for this patch.
    /// Resolved by [`expand_patch_sources`] from the compose default
    /// and any per-patch override carried on [`ProvenancedPatch`], so
    /// `enumerate_patch_files` reads it per-item and doesn't need to
    /// consult any sidecar map.
    ///
    /// [`expand_patch_sources`]: crate::core::compose::expand_patch_sources
    /// [`ProvenancedPatch`]: crate::core::source::ProvenancedPatch
    pub(crate) follow_symlinks: bool,
    /// Whether the source was a plain directory (no glob metacharacters
    /// naming an existing directory) that expansion rewrote to
    /// `dir/**/*`. The default-directory excludes and the total-size
    /// cap apply only to these sources; explicit globs and literal
    /// files are copied verbatim.
    pub(crate) plain_directory: bool,
}

/// Walk each pre-expanded patch's `FileSet` and produce one
/// [`PatchFile`] per matched host file.
///
/// **Per-item follow behavior.** Each [`ExpandedProvenancedPatch`]
/// carries its own resolved `follow_symlinks` bool — the walker
/// reads it per iteration, so two patches in the same call can
/// drive different follow behavior.
///
/// **Path safety:** every yielded file is canonicalized via
/// [`std::fs::canonicalize`] when the item's `follow_symlinks` is
/// true, so the symlink target is known and dual-path policy checks
/// become possible downstream. The walk itself starts from the
/// un-canonical `walk_root` so the yielded link paths preserve the
/// user's structural intent (matching against the original glob
/// pattern and driving dest computation).
///
/// `..` and `.` components are rejected at expansion time, so they
/// can't appear in the walk root or yielded paths. A non-existent
/// walk root surfaces as a walkdir error on first iteration.
///
/// A patch whose walk root doesn't exist is *not* a hard error —
/// a `tracing::warn!` names the missing path and the patch is
/// dropped, so a loadout that opportunistically patches something
/// like `~/dotfiles/helix/` doesn't fail activation on a host that
/// doesn't have that dotfile tree. Other walk failures (permission
/// denied, non-UTF-8 paths, etc.) still accumulate and surface as
/// [`ComposeError::PatchWalk`].
pub(crate) fn enumerate_patch_files(
    items: Vec<ExpandedProvenancedPatch>,
) -> Result<Vec<PatchFile>, ComposeError> {
    let mut out = Vec::new();
    let mut accumulated_errors = Vec::new();
    for pp in items {
        let follow_symlinks = pp.follow_symlinks;
        let Some(walk_root) = pp.source.walk_root() else {
            accumulated_errors.push(PatchError::NoWalkRoot {
                pattern: pp.source.pattern().to_owned(),
            });
            continue;
        };
        let walk_root_path = walk_root.as_utf8_path().to_path_buf();
        let dest_root = pp.dest.as_sandbox_path().as_utf8_path();
        let plain_directory = pp.plain_directory;
        let mut total_bytes: u64 = 0;
        let walker = walk_entries(&walk_root_path, follow_symlinks, plain_directory);
        for entry_result in walker {
            let entry = match entry_result {
                Ok(entry) => entry,
                Err(source) => {
                    if source
                        .io_error()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                    {
                        tracing::warn!(
                            source_pattern = %pp.source.pattern(),
                            walk_root = %walk_root_path,
                            missing_path = ?source.path(),
                            "patch source not found on host filesystem; dropping"
                        );
                        continue;
                    }
                    accumulated_errors.push(PatchError::WalkFailure {
                        root: walk_root_path.clone(),
                        source,
                    });
                    continue;
                }
            };
            match classify_entry(&entry, follow_symlinks, &walk_root_path) {
                EntryClass::Skip => continue,
                EntryClass::WarnSymlinkDrop => {
                    tracing::warn!(
                        source_pattern = %pp.source.pattern(),
                        walk_root = %walk_root_path,
                        "patch source is a symlink and follow_symlinks is off; dropping (set follow_symlinks = true to include it)"
                    );
                    continue;
                }
                EntryClass::Process => {}
            }
            let link_path = match Utf8PathBuf::from_path_buf(entry.into_path()) {
                Ok(p) => p,
                Err(p) => {
                    accumulated_errors.push(PatchError::NonUtf8Path {
                        path_lossy: p.to_string_lossy().into_owned(),
                    });
                    continue;
                }
            };
            if !pp.source.is_match(&link_path) {
                continue;
            }
            if plain_directory {
                match accumulate_size(&mut total_bytes, &link_path, &walk_root_path) {
                    Ok(()) => {}
                    Err(err) => {
                        accumulated_errors.push(err);
                        break;
                    }
                }
            }
            let walker_path = HostAbsPath::new_unchecked(link_path.clone());
            let Some((link_path, target_path)) = resolve_symlink_target(
                follow_symlinks,
                &link_path,
                &walker_path,
                &mut accumulated_errors,
            ) else {
                continue;
            };
            let user_facing = link_path.as_ref().unwrap_or(&target_path);
            let dest = compute_dest(user_facing.as_utf8_path(), &walk_root_path, dest_root);
            out.push(PatchFile {
                link_path,
                target_path,
                dest,
                provenance: pp.provenance.clone(),
            });
        }
    }
    if accumulated_errors.is_empty() {
        return Ok(out);
    }
    Err(ComposeError::PatchWalk {
        sources: accumulated_errors,
    })
}

/// Build the walkdir iterator for a patch source. Plain-directory
/// sources apply the default-directory excludes; explicit globs and
/// literal files walk everything.
fn walk_entries(
    walk_root_path: &Utf8PathBuf,
    follow_symlinks: bool,
    plain_directory: bool,
) -> Box<dyn Iterator<Item = Result<walkdir::DirEntry, walkdir::Error>>> {
    let walker = walkdir::WalkDir::new(walk_root_path.as_std_path())
        .follow_links(follow_symlinks)
        .max_open(common::walk::MAX_OPEN)
        .into_iter();
    if plain_directory {
        Box::new(walker.filter_entry(|e| !is_default_excluded_dir(e)))
    } else {
        Box::new(walker)
    }
}

/// Classification of a walkdir entry for [`enumerate_patch_files`].
enum EntryClass {
    /// Skip this entry (directory, excluded dir, non-file).
    Skip,
    /// The walk root is a symlink to a file and `follow_symlinks` is
    /// off — warn and skip.
    WarnSymlinkDrop,
    /// A regular file — process it.
    Process,
}

/// Classify a walkdir entry: skip excluded directories, warn on
/// symlink-to-file walk roots when not following, and identify
/// regular files for processing.
fn classify_entry(
    entry: &walkdir::DirEntry,
    follow_symlinks: bool,
    walk_root_path: &Utf8PathBuf,
) -> EntryClass {
    if !entry.file_type().is_file() {
        // A literal patch source that is itself a symlink to a
        // *file* is the walk root (depth 0). With follow_symlinks
        // off the walker won't traverse it, so it's dropped with no
        // other signal — warn. A symlink to a *directory* is
        // different: the OS resolves it during path resolution, so
        // walkdir *does* traverse into it and files are copied —
        // suppress the warning in that case.
        if !follow_symlinks
            && entry.depth() == 0
            && entry.file_type().is_symlink()
            && !walk_root_path.as_std_path().is_dir()
        {
            return EntryClass::WarnSymlinkDrop;
        }
        return EntryClass::Skip;
    }
    EntryClass::Process
}

/// Whether a walkdir entry is a default-excluded directory name.
fn is_default_excluded_dir(entry: &walkdir::DirEntry) -> bool {
    entry.file_type().is_dir()
        && entry
            .file_name()
            .to_str()
            .is_some_and(|n| DEFAULT_EXCLUDED_DIRS.contains(&n))
}

/// Add `path`'s file size to `total` and return a
/// [`PatchError::SizeCapExceeded`] if the cap is breached. A metadata
/// read failure is a hard error: the file's size is unknown, so the
/// cap cannot be enforced and the file must not be emitted.
fn accumulate_size(
    total: &mut u64,
    path: &Utf8PathBuf,
    root: &Utf8PathBuf,
) -> Result<(), PatchError> {
    let meta = path
        .as_std_path()
        .metadata()
        .map_err(|source| PatchError::SizeMetadataFailure {
            path: path.clone(),
            source,
        })?;
    *total = total.saturating_add(meta.len());
    if *total > MAX_PLAIN_DIR_TOTAL_BYTES {
        Err(PatchError::SizeCapExceeded {
            root: root.clone(),
            limit_bytes: MAX_PLAIN_DIR_TOTAL_BYTES,
        })
    } else {
        Ok(())
    }
}

/// Resolve a symlink target when `follow_symlinks` is true.
/// Returns `Some((link_path, target_path))` on success, or pushes an
/// error and returns `None` on failure.
fn resolve_symlink_target(
    follow_symlinks: bool,
    link_path: &Utf8PathBuf,
    walker_path: &HostAbsPath,
    errors: &mut Vec<PatchError>,
) -> Option<(Option<HostAbsPath>, HostAbsPath)> {
    if !follow_symlinks {
        return Some((None, walker_path.clone()));
    }
    let canonical = match canonicalize_utf8(link_path) {
        Ok(p) => p,
        Err(e) => {
            errors.push(e);
            return None;
        }
    };
    let target = HostAbsPath::new_unchecked(canonical);
    let link = if target.as_utf8_path() == walker_path.as_utf8_path() {
        None
    } else {
        Some(walker_path.clone())
    };
    Some((link, target))
}

/// [`std::fs::canonicalize`] with UTF-8 enforcement.
///
/// Returns [`PatchError::CanonicalizeFailure`] for any IO
/// error — the path doesn't exist, the process can't traverse the
/// prefix, or (most subtly) the path is a symlink loop. Returns
/// [`PatchError::NonUtf8CanonicalPath`] if the canonical
/// form contains non-UTF-8 bytes (e.g. a parent directory with a
/// non-UTF-8 name).
pub(crate) fn canonicalize_utf8(path: &Utf8Path) -> Result<Utf8PathBuf, PatchError> {
    match std::fs::canonicalize(path.as_std_path()) {
        Ok(p) => Utf8PathBuf::from_path_buf(p).map_err(|p| PatchError::NonUtf8CanonicalPath {
            path_lossy: p.to_string_lossy().into_owned(),
        }),
        Err(source) => Err(PatchError::CanonicalizeFailure {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Compute the destination for a single source file under a patch's
/// `dest`. The result is relative to the sandbox user's home directory,
/// inherited from the patch's [`PatchDest`].
///
/// - **Single-file patches** (`walk_root == source_path`): `dest` is
///   used verbatim.
/// - **Multi-file patches**: the source path's components beneath
///   `walk_root` are appended to `dest`. The strip is path-component
///   aware (camino's `strip_prefix`), so `/etc/xdg` will not match
///   `/etc/xdgfoo/`.
///
/// # Invariants (panic conditions)
///
/// Both panics describe internal contracts that
/// `enumerate_patch_files` is responsible for upholding. They should
/// be unreachable in normal operation; if one fires, it indicates a
/// bug in this crate.
///
/// 1. `walk_root` must be a path-component prefix of `source_path`.
///    `enumerate_patch_files` walks `walk_root`, so every file it
///    yields is a descendant.
/// 2. `dest_root` is relative (it came from a [`SandboxRelPath`]) and
///    `suffix` is relative (it's the stripped tail), so the join
///    cannot produce an absolute path.
pub(crate) fn compute_dest(
    source_path: &Utf8Path,
    walk_root: &Utf8Path,
    dest_root: &Utf8Path,
) -> SandboxRelPath {
    let root_path = walk_root;
    let joined: Utf8PathBuf = if source_path == root_path {
        dest_root.to_path_buf()
    } else {
        let suffix = source_path.strip_prefix(root_path).unwrap_or_else(|_| {
            panic!("compose invariant: source path {source_path} is outside walk root {root_path}")
        });
        if dest_root.as_str().is_empty() {
            suffix.to_path_buf()
        } else {
            dest_root.join(suffix)
        }
    };
    SandboxRelPath::try_new(joined)
        .expect("compose invariant: dest_root and suffix are both relative")
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // =================================================================
    // compute_dest invariants
    // =================================================================

    #[test]
    fn multi_file_appends_relative_path() {
        let source = Utf8Path::new("/etc/xdg/sub/file.conf");
        let walk_root = Utf8Path::new("/etc/xdg");
        let dest = compute_dest(source, walk_root, Utf8Path::new("config"));
        assert_eq!(dest.as_str(), "config/sub/file.conf");
    }

    #[test]
    fn single_file_uses_dest_verbatim() {
        let source = Utf8Path::new("/home/u/file.conf");
        let walk_root = Utf8Path::new("/home/u/file.conf");
        let dest = compute_dest(source, walk_root, Utf8Path::new("etc/foo.conf"));
        assert_eq!(dest.as_str(), "etc/foo.conf");
    }

    /// Regression for component-boundary strip — `/etc/xdg` must
    /// not match `/etc/xdgfoo/bar`. Compose invariant; we panic
    /// rather than produce a garbage dest.
    #[test]
    #[should_panic(expected = "outside walk root")]
    fn panics_on_source_outside_walk_root() {
        let source = Utf8Path::new("/etc/xdgfoo/bar");
        let walk_root = Utf8Path::new("/etc/xdg");
        let _ = compute_dest(source, walk_root, Utf8Path::new("dst"));
    }

    // =================================================================
    // FileSet::resolve direct (unit, not via the gate)
    // =================================================================

    #[test]
    fn fileset_resolve_errors_when_pattern_has_no_walk_root() {
        let fs = crate::core::primitives::FileSet::try_new("**/*.pem").unwrap();
        let (paths, errors) = fs.resolve(false);
        assert!(paths.is_empty(), "expected empty, got {paths:?}");
        assert_eq!(errors.len(), 1);
        assert!(
            matches!(
                &errors[0],
                crate::core::primitives::PatchError::NoWalkRoot { .. }
            ),
            "got: {:?}",
            errors[0],
        );
    }

    /// A *literal* (non-glob) patch source that resolves to a symlink
    /// is the walk root itself, so with `follow_symlinks` off the walker
    /// skips it and the patch is dropped (now with a warn — see the
    /// `is_file()` skip branch). Turning `follow_symlinks` on recovers
    /// it, which pins the cause to the follow decision rather than
    /// anything else about the patch. Mirrors the issue's own control.
    #[test]
    fn literal_symlink_source_drops_off_and_lands_on() {
        use crate::core::primitives::{FileSet, PatchDest};
        use crate::core::source::Source;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        std::fs::write(root.join("real.txt").as_std_path(), "x").unwrap();
        std::os::unix::fs::symlink(
            root.join("real.txt").as_std_path(),
            root.join("link.txt").as_std_path(),
        )
        .unwrap();

        let make_item = |follow_symlinks| ExpandedProvenancedPatch {
            source: FileSet::try_new(root.join("link.txt").as_str()).unwrap(),
            dest: PatchDest::try_new("FROMLINK.txt").unwrap(),
            provenance: Source::UserLoadout {
                name: "symsrc".to_string(),
            },
            follow_symlinks,
            plain_directory: false,
        };

        let dropped = enumerate_patch_files(vec![make_item(false)]).unwrap();
        assert!(
            dropped.is_empty(),
            "literal symlink source must drop when follow_symlinks is off",
        );

        let landed = enumerate_patch_files(vec![make_item(true)]).unwrap();
        assert_eq!(
            landed.len(),
            1,
            "literal symlink source must land when follow_symlinks is on",
        );
    }

    // =================================================================
    // Per-patch `follow_symlinks` — each item drives its own walker
    // =================================================================

    /// Two patches in a single `enumerate_patch_files` call: one
    /// follows a symlink, the other doesn't. Verifies the walker
    /// reads the bool per-item rather than from a call-level arg.
    #[test]
    fn per_patch_follow_symlinks_drives_each_walker_independently() {
        use crate::core::primitives::{FileSet, PatchDest};
        use crate::core::source::Source;

        let tmp = tempfile::tempdir().unwrap();
        // Canonicalize upfront to sidestep macOS's `/tmp -> /private/tmp`
        // prefix symlink. Without this, `canonicalize_utf8` inside
        // `enumerate_patch_files` returns the `/private/tmp/...`
        // form for every file — including the plain files — so
        // `target != walker_path` fires spuriously and the assertion
        // "at least one entry has link_path = None" fails. Two
        // sibling symlink tests in compose.rs do the same thing for
        // the same reason.
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        // Two sibling dirs, each with one real file. Each dir also
        // contains a symlink named `link` pointing at a third dir's
        // real file. When follow_symlinks is on, we get 2 files
        // (target + link); when off, we get 1 (just the real file).
        let target_dir = root.join("target");
        std::fs::create_dir(target_dir.as_std_path()).unwrap();
        std::fs::write(target_dir.join("real.conf").as_std_path(), "t").unwrap();

        let follow_dir = root.join("follow");
        std::fs::create_dir(follow_dir.as_std_path()).unwrap();
        std::fs::write(follow_dir.join("real.conf").as_std_path(), "f").unwrap();
        std::os::unix::fs::symlink(
            target_dir.join("real.conf").as_std_path(),
            follow_dir.join("link.conf").as_std_path(),
        )
        .unwrap();

        let nofollow_dir = root.join("nofollow");
        std::fs::create_dir(nofollow_dir.as_std_path()).unwrap();
        std::fs::write(nofollow_dir.join("real.conf").as_std_path(), "n").unwrap();
        std::os::unix::fs::symlink(
            target_dir.join("real.conf").as_std_path(),
            nofollow_dir.join("link.conf").as_std_path(),
        )
        .unwrap();

        let items = vec![
            ExpandedProvenancedPatch {
                source: FileSet::try_new(format!("{}/*.conf", follow_dir.as_str())).unwrap(),
                dest: PatchDest::try_new("dest_follow").unwrap(),
                provenance: Source::UserLoadout {
                    name: "follow".to_string(),
                },
                follow_symlinks: true,
                plain_directory: false,
            },
            ExpandedProvenancedPatch {
                source: FileSet::try_new(format!("{}/*.conf", nofollow_dir.as_str())).unwrap(),
                dest: PatchDest::try_new("dest_nofollow").unwrap(),
                provenance: Source::UserLoadout {
                    name: "nofollow".to_string(),
                },
                follow_symlinks: false,
                plain_directory: false,
            },
        ];

        let files = enumerate_patch_files(items).unwrap();

        // Bucket by dest to identify which patch produced which.
        let follow_files: Vec<_> = files
            .iter()
            .filter(|f| f.dest.as_str().starts_with("dest_follow"))
            .collect();
        let nofollow_files: Vec<_> = files
            .iter()
            .filter(|f| f.dest.as_str().starts_with("dest_nofollow"))
            .collect();

        // Follow: two files (real.conf + link.conf as symlink to target).
        assert_eq!(
            follow_files.len(),
            2,
            "follow patch should yield real + link entries",
        );
        // A followed symlink populates `link_path`; the plain file
        // has `link_path = None`.
        assert!(follow_files.iter().any(|f| f.link_path.is_some()));
        assert!(follow_files.iter().any(|f| f.link_path.is_none()));

        // No-follow: just the single real file (walkdir skips the
        // symlink because `is_file()` on a symlink entry is false
        // when follow_links is off).
        assert_eq!(
            nofollow_files.len(),
            1,
            "no-follow patch should yield the real file only",
        );
        assert!(nofollow_files[0].link_path.is_none());
    }

    // =================================================================
    // Default excludes + size cap
    // =================================================================

    /// A plain-directory source skips default-excluded directory
    /// names (`.git`, `node_modules`, etc.) at any depth.
    #[test]
    fn plain_directory_source_skips_default_excluded_dirs() {
        use crate::core::primitives::{FileSet, PatchDest};
        use crate::core::source::Source;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        std::fs::write(root.join("keep.txt").as_std_path(), "k").unwrap();
        std::fs::create_dir(root.join(".git").as_std_path()).unwrap();
        std::fs::write(root.join(".git").join("config").as_std_path(), "g").unwrap();
        std::fs::create_dir(root.join("node_modules").as_std_path()).unwrap();
        std::fs::write(root.join("node_modules").join("dep.js").as_std_path(), "n").unwrap();

        let item = ExpandedProvenancedPatch {
            source: FileSet::try_new(format!("{}/**/*", root.as_str())).unwrap(),
            dest: PatchDest::try_new("dest").unwrap(),
            provenance: Source::UserLoadout {
                name: "excludes".to_string(),
            },
            follow_symlinks: false,
            plain_directory: true,
        };

        let files = enumerate_patch_files(vec![item]).unwrap();
        let dests: Vec<_> = files.iter().map(|f| f.dest.as_str()).collect();
        assert_eq!(dests, vec!["dest/keep.txt"]);
    }

    /// A symlinked *directory* source copies files without the false
    /// "dropping" warning — the OS resolves the symlink during path
    /// resolution, so walkdir traverses into it even with
    /// `follow_symlinks` off.
    #[test]
    fn symlinked_directory_source_copies_files_without_dropping() {
        use crate::core::primitives::{FileSet, PatchDest};
        use crate::core::source::Source;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let real_dir = root.join("real");
        std::fs::create_dir(real_dir.as_std_path()).unwrap();
        std::fs::write(real_dir.join("file.txt").as_std_path(), "x").unwrap();
        let link_dir = root.join("link");
        std::os::unix::fs::symlink(real_dir.as_std_path(), link_dir.as_std_path()).unwrap();

        let item = ExpandedProvenancedPatch {
            source: FileSet::try_new(format!("{}/**/*", link_dir.as_str())).unwrap(),
            dest: PatchDest::try_new("dest").unwrap(),
            provenance: Source::UserLoadout {
                name: "symdir".to_string(),
            },
            follow_symlinks: false,
            plain_directory: false,
        };

        let files = enumerate_patch_files(vec![item]).unwrap();
        assert_eq!(
            files.len(),
            1,
            "symlinked directory source must copy its files",
        );
        assert_eq!(files[0].dest.as_str(), "dest/file.txt");
    }

    /// A plain-directory source exceeding the size cap produces a
    /// `SizeCapExceeded` error rather than silently copying. Tested
    /// via `accumulate_size` directly to avoid writing 100 MiB of
    /// fixture data.
    #[test]
    fn plain_directory_source_over_size_cap_errors() {
        let root = Utf8PathBuf::from("/tmp/plain-dir");
        // Seed total just below the cap.
        let mut total = MAX_PLAIN_DIR_TOTAL_BYTES - 1;
        // A 2-byte file pushes it over.
        let tmp = tempfile::tempdir().unwrap();
        let small = Utf8PathBuf::from_path_buf(tmp.path().join("small.bin")).unwrap();
        std::fs::write(small.as_std_path(), vec![0u8; 2]).unwrap();
        let err = accumulate_size(&mut total, &small, &root).unwrap_err();
        assert!(matches!(err, PatchError::SizeCapExceeded { .. }));
    }

    // =================================================================
    // Walk behaviour the walkdir 3 port must keep
    // =================================================================

    fn walked_glob(root: &Utf8PathBuf, follow_symlinks: bool) -> ExpandedProvenancedPatch {
        use crate::core::primitives::{FileSet, PatchDest};
        use crate::core::source::Source;
        ExpandedProvenancedPatch {
            source: FileSet::try_new(format!("{}/**/*", root.as_str())).unwrap(),
            dest: PatchDest::try_new("dest").unwrap(),
            provenance: Source::UserLoadout {
                name: "walked".to_string(),
            },
            follow_symlinks,
            plain_directory: false,
        }
    }

    /// A followed link back to an ancestor fails the patch with the loop
    /// named, and the walk does not go round it.
    #[test]
    fn a_followed_symlink_loop_fails_the_patch_and_names_the_loop() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        std::fs::create_dir(root.join("a").as_std_path()).unwrap();
        std::fs::write(root.join("a/f.txt").as_std_path(), "x").unwrap();
        std::os::unix::fs::symlink("..", root.join("a/back").as_std_path()).unwrap();

        let files = enumerate_patch_files(vec![walked_glob(&root, false)]).unwrap();
        assert_eq!(files.len(), 1, "unfollowed, the loop is one link");

        let Err(ComposeError::PatchWalk { sources }) =
            enumerate_patch_files(vec![walked_glob(&root, true)])
        else {
            panic!("a followed loop must fail the patch");
        };
        assert_eq!(sources.len(), 1, "{sources:?}");
        assert_eq!(
            sources[0].to_string(),
            format!(
                "Failed to walk {root}: File system loop found: {} points to an ancestor {root}",
                root.join("a/back")
            )
        );
    }

    /// A followed link to nothing is dropped like a missing source: the
    /// patch keeps its other files and fails nothing.
    #[test]
    fn a_followed_dangling_symlink_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        std::fs::write(root.join("real.txt").as_std_path(), "x").unwrap();
        std::os::unix::fs::symlink("missing", root.join("gone.txt").as_std_path()).unwrap();

        for follow in [false, true] {
            let files = enumerate_patch_files(vec![walked_glob(&root, follow)]).unwrap();
            let dests: Vec<_> = files.iter().map(|f| f.dest.as_str().to_owned()).collect();
            assert_eq!(dests, ["dest/real.txt"], "follow_symlinks = {follow}");
        }
    }

    /// A directory the walk cannot read fails the patch, naming the
    /// directory and the reason. Skipped when the process reads it anyway
    /// (it runs as root).
    #[test]
    fn an_unreadable_directory_fails_the_patch_and_names_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let locked = root.join("locked");
        std::fs::create_dir(locked.as_std_path()).unwrap();
        std::fs::write(locked.join("f.txt").as_std_path(), "x").unwrap();
        std::fs::set_permissions(locked.as_std_path(), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let privileged = std::fs::read_dir(locked.as_std_path()).is_ok();
        let result = enumerate_patch_files(vec![walked_glob(&root, false)]);
        std::fs::set_permissions(locked.as_std_path(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        if privileged {
            return;
        }
        let Err(ComposeError::PatchWalk { sources }) = result else {
            panic!("an unreadable directory must fail the patch");
        };
        assert_eq!(sources.len(), 1, "{sources:?}");
        let text = sources[0].to_string();
        assert!(
            text.starts_with(&format!(
                "Failed to walk {root}: IO error for operation on {locked}: "
            )),
            "{text}"
        );
        assert!(text.contains("ermission denied"), "{text}");
    }
}
