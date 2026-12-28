//! Walk attachment sources and enumerate matched files.

use camino::{Utf8Path, Utf8PathBuf};

use paths::{HostAbsPath, SandboxRelPath};

use crate::core::compose::ComposeError;
use crate::core::primitives::{AttachmentDest, AttachmentError, FileSet};
use crate::core::source::{Provenanced, Source};

/// VCS and dependency directories skipped when walking a plain-directory attachment source.
///
/// A fixed list rather than a `.gitignore` walk, so the copy set does not depend on which ignore
/// files exist on the host.
const DEFAULT_EXCLUDED_DIRS: &[&str] = &[".git", ".hg", ".svn", "CVS", ".jj", "node_modules"];

/// Maximum total size in bytes for files enumerated from one plain-directory attachment source
/// (100 MiB). Exceeding it is a hard error.
const MAX_PLAIN_DIR_TOTAL_BYTES: u64 = 100 * 1024 * 1024;

/// Per-file entry from walking an attachment's source. Policy matching runs against both paths when
/// `link_path` is present, and deny on either wins.
pub struct AttachmentFile {
    /// `Some` only when the file was reached through a symlink that resolved to a distinct target.
    pub link_path: Option<HostAbsPath>,
    /// Canonical path, always the one used for host I/O.
    pub target_path: HostAbsPath,
    /// Destination relative to the sandbox user's home directory.
    pub dest: SandboxRelPath,
    pub provenance: Source,
}

impl AttachmentFile {
    /// The link path when distinct from the target, otherwise the target. Used for display and
    /// dest computation.
    #[must_use]
    pub fn user_facing(&self) -> &HostAbsPath {
        self.link_path.as_ref().unwrap_or(&self.target_path)
    }
}

impl Provenanced for AttachmentFile {
    fn source(&self) -> &Source {
        &self.provenance
    }
}

/// An attachment whose source has been expanded into a concrete [`FileSet`]. Handoff type between
/// `expand_attachment_sources` and [`enumerate_attachment_files`].
pub struct ExpandedProvenancedAttachment {
    pub source: FileSet,
    pub dest: AttachmentDest,
    pub provenance: Source,
    /// Resolved from the compose default and any per-attachment override.
    pub follow_symlinks: bool,
    /// Whether the source was a plain directory that expansion rewrote to `dir/**/*`. The default
    /// excludes and the size cap apply only to these. Explicit globs and literal files are copied
    /// verbatim.
    pub plain_directory: bool,
}

/// Walk each pre-expanded attachment's `FileSet` and produce one [`AttachmentFile`] per matched host file.
///
/// Each item's own `follow_symlinks` applies. When it is true every yielded file is canonicalized
/// so policy can check the target too. The walk starts from the un-canonical `walk_root` so link
/// paths match the original glob pattern and drive dest computation.
///
/// A missing walk root is not an error. A warning names the path and the attachment is dropped, so a
/// loadout attaching an optional path does not fail activation. Other walk failures accumulate and
/// surface as [`ComposeError::AttachmentWalk`].
///
/// # Errors
///
/// [`ComposeError::AttachmentWalk`] with every walk failure other than a missing walk root.
pub fn enumerate_attachment_files(
    items: Vec<ExpandedProvenancedAttachment>,
) -> Result<Vec<AttachmentFile>, ComposeError> {
    let mut out = Vec::new();
    let mut accumulated_errors = Vec::new();
    for pp in items {
        let follow_symlinks = pp.follow_symlinks;
        let Some(walk_root) = pp.source.walk_root() else {
            accumulated_errors.push(AttachmentError::NoWalkRoot {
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
                            "attachment source not found on host filesystem; dropping"
                        );
                        continue;
                    }
                    accumulated_errors.push(AttachmentError::WalkFailure {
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
                        "attachment source is a symlink and follow_symlinks is off; dropping (set follow_symlinks = true to include it)"
                    );
                    continue;
                }
                EntryClass::Process => {}
            }
            let link_path = match Utf8PathBuf::from_path_buf(entry.into_path()) {
                Ok(p) => p,
                Err(p) => {
                    accumulated_errors.push(AttachmentError::NonUtf8Path {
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
            out.push(AttachmentFile {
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
    Err(ComposeError::AttachmentWalk {
        sources: accumulated_errors,
    })
}

fn walk_entries(
    walk_root_path: &Utf8PathBuf,
    follow_symlinks: bool,
    plain_directory: bool,
) -> Box<dyn Iterator<Item = Result<walkdir::DirEntry, walkdir::Error>>> {
    let walker = common::walk::new(walk_root_path.as_std_path())
        .follow_links(follow_symlinks)
        .into_iter();
    if plain_directory {
        Box::new(walker.filter_entry(|e| !is_default_excluded_dir(e)))
    } else {
        Box::new(walker)
    }
}

enum EntryClass {
    Skip,
    /// The walk root is a symlink to a file and `follow_symlinks` is off.
    WarnSymlinkDrop,
    Process,
}

fn classify_entry(
    entry: &walkdir::DirEntry,
    follow_symlinks: bool,
    walk_root_path: &Utf8PathBuf,
) -> EntryClass {
    if !entry.file_type().is_file() {
        // A literal source that is a symlink to a file is the walk root (depth 0). With
        // follow_symlinks off it is dropped with no other signal, so warn. A symlink to a
        // directory is resolved by the OS and walkdir traverses it, so no warning.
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

fn is_default_excluded_dir(entry: &walkdir::DirEntry) -> bool {
    entry.file_type().is_dir()
        && entry
            .file_name()
            .to_str()
            .is_some_and(|n| DEFAULT_EXCLUDED_DIRS.contains(&n))
}

/// Add `path`'s file size to `total` and return [`AttachmentError::SizeCapExceeded`] if the cap is
/// breached. A metadata read failure is a hard error because the size is unknown and the cap
/// cannot be enforced.
fn accumulate_size(
    total: &mut u64,
    path: &Utf8PathBuf,
    root: &Utf8PathBuf,
) -> Result<(), AttachmentError> {
    let meta =
        path.as_std_path()
            .metadata()
            .map_err(|source| AttachmentError::SizeMetadataFailure {
                path: path.clone(),
                source,
            })?;
    *total = total.saturating_add(meta.len());
    if *total > MAX_PLAIN_DIR_TOTAL_BYTES {
        Err(AttachmentError::SizeCapExceeded {
            root: root.clone(),
            limit_bytes: MAX_PLAIN_DIR_TOTAL_BYTES,
        })
    } else {
        Ok(())
    }
}

/// Returns `Some((link_path, target_path))`, or pushes an error and returns `None`.
fn resolve_symlink_target(
    follow_symlinks: bool,
    link_path: &Utf8PathBuf,
    walker_path: &HostAbsPath,
    errors: &mut Vec<AttachmentError>,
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
/// Returns [`AttachmentError::CanonicalizeFailure`] for any IO error, including a symlink loop, and
/// [`AttachmentError::NonUtf8CanonicalPath`] if the canonical form is not UTF-8.
pub(crate) fn canonicalize_utf8(path: &Utf8Path) -> Result<Utf8PathBuf, AttachmentError> {
    match std::fs::canonicalize(path.as_std_path()) {
        Ok(p) => Utf8PathBuf::from_path_buf(p).map_err(|p| AttachmentError::NonUtf8CanonicalPath {
            path_lossy: p.to_string_lossy().into_owned(),
        }),
        Err(source) => Err(AttachmentError::CanonicalizeFailure {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Destination for a source file under an attachment's `dest`, relative to the sandbox user's home.
///
/// A source equal to `walk_root` gets `dest` verbatim. Otherwise the components beneath
/// `walk_root` are appended. The strip is component aware, so `/etc/xdg` does not match
/// `/etc/xdgfoo/`.
///
/// # Panics
///
/// If `source_path` is outside `walk_root`, which `enumerate_attachment_files` never yields.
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

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    #[should_panic(expected = "outside walk root")]
    fn panics_on_source_outside_walk_root() {
        let source = Utf8Path::new("/etc/xdgfoo/bar");
        let walk_root = Utf8Path::new("/etc/xdg");
        let _ = compute_dest(source, walk_root, Utf8Path::new("dst"));
    }

    #[test]
    fn fileset_resolve_errors_when_pattern_has_no_walk_root() {
        let fs = crate::core::primitives::FileSet::try_new("**/*.pem").unwrap();
        let (paths, errors) = fs.resolve(false);
        assert!(paths.is_empty(), "expected empty, got {paths:?}");
        assert_eq!(errors.len(), 1);
        assert!(
            matches!(
                &errors[0],
                crate::core::primitives::AttachmentError::NoWalkRoot { .. }
            ),
            "got: {:?}",
            errors[0],
        );
    }

    #[test]
    fn literal_symlink_source_drops_off_and_lands_on() {
        use crate::core::primitives::{AttachmentDest, FileSet};
        use crate::core::source::Source;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        std::fs::write(root.join("real.txt").as_std_path(), "x").unwrap();
        std::os::unix::fs::symlink(
            root.join("real.txt").as_std_path(),
            root.join("link.txt").as_std_path(),
        )
        .unwrap();

        let make_item = |follow_symlinks| ExpandedProvenancedAttachment {
            source: FileSet::try_new(root.join("link.txt").as_str()).unwrap(),
            dest: AttachmentDest::try_new("FROMLINK.txt").unwrap(),
            provenance: Source::UserLoadout {
                name: "symsrc".to_string(),
            },
            follow_symlinks,
            plain_directory: false,
        };

        let dropped = enumerate_attachment_files(vec![make_item(false)]).unwrap();
        assert!(
            dropped.is_empty(),
            "literal symlink source must drop when follow_symlinks is off",
        );

        let landed = enumerate_attachment_files(vec![make_item(true)]).unwrap();
        assert_eq!(
            landed.len(),
            1,
            "literal symlink source must land when follow_symlinks is on",
        );
    }

    #[test]
    fn per_attachment_follow_symlinks_drives_each_walker_independently() {
        use crate::core::primitives::{AttachmentDest, FileSet};
        use crate::core::source::Source;

        let tmp = tempfile::tempdir().unwrap();
        // Canonicalize so macOS's `/tmp -> /private/tmp` symlink does not make every file look
        // like a followed link.
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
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
            ExpandedProvenancedAttachment {
                source: FileSet::try_new(format!("{}/*.conf", follow_dir.as_str())).unwrap(),
                dest: AttachmentDest::try_new("dest_follow").unwrap(),
                provenance: Source::UserLoadout {
                    name: "follow".to_string(),
                },
                follow_symlinks: true,
                plain_directory: false,
            },
            ExpandedProvenancedAttachment {
                source: FileSet::try_new(format!("{}/*.conf", nofollow_dir.as_str())).unwrap(),
                dest: AttachmentDest::try_new("dest_nofollow").unwrap(),
                provenance: Source::UserLoadout {
                    name: "nofollow".to_string(),
                },
                follow_symlinks: false,
                plain_directory: false,
            },
        ];

        let files = enumerate_attachment_files(items).unwrap();

        let follow_files: Vec<_> = files
            .iter()
            .filter(|f| f.dest.as_str().starts_with("dest_follow"))
            .collect();
        let nofollow_files: Vec<_> = files
            .iter()
            .filter(|f| f.dest.as_str().starts_with("dest_nofollow"))
            .collect();

        assert_eq!(
            follow_files.len(),
            2,
            "follow attachment should yield real + link entries",
        );
        assert!(follow_files.iter().any(|f| f.link_path.is_some()));
        assert!(follow_files.iter().any(|f| f.link_path.is_none()));

        assert_eq!(
            nofollow_files.len(),
            1,
            "no-follow attachment should yield the real file only",
        );
        assert!(nofollow_files[0].link_path.is_none());
    }

    #[test]
    fn plain_directory_source_skips_default_excluded_dirs() {
        use crate::core::primitives::{AttachmentDest, FileSet};
        use crate::core::source::Source;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        std::fs::write(root.join("keep.txt").as_std_path(), "k").unwrap();
        std::fs::create_dir(root.join(".git").as_std_path()).unwrap();
        std::fs::write(root.join(".git").join("config").as_std_path(), "g").unwrap();
        std::fs::create_dir(root.join("node_modules").as_std_path()).unwrap();
        std::fs::write(root.join("node_modules").join("dep.js").as_std_path(), "n").unwrap();

        let item = ExpandedProvenancedAttachment {
            source: FileSet::try_new(format!("{}/**/*", root.as_str())).unwrap(),
            dest: AttachmentDest::try_new("dest").unwrap(),
            provenance: Source::UserLoadout {
                name: "excludes".to_string(),
            },
            follow_symlinks: false,
            plain_directory: true,
        };

        let files = enumerate_attachment_files(vec![item]).unwrap();
        let dests: Vec<_> = files.iter().map(|f| f.dest.as_str()).collect();
        assert_eq!(dests, vec!["dest/keep.txt"]);
    }

    #[test]
    fn symlinked_directory_source_copies_files_without_dropping() {
        use crate::core::primitives::{AttachmentDest, FileSet};
        use crate::core::source::Source;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let real_dir = root.join("real");
        std::fs::create_dir(real_dir.as_std_path()).unwrap();
        std::fs::write(real_dir.join("file.txt").as_std_path(), "x").unwrap();
        let link_dir = root.join("link");
        std::os::unix::fs::symlink(real_dir.as_std_path(), link_dir.as_std_path()).unwrap();

        let item = ExpandedProvenancedAttachment {
            source: FileSet::try_new(format!("{}/**/*", link_dir.as_str())).unwrap(),
            dest: AttachmentDest::try_new("dest").unwrap(),
            provenance: Source::UserLoadout {
                name: "symdir".to_string(),
            },
            follow_symlinks: false,
            plain_directory: false,
        };

        let files = enumerate_attachment_files(vec![item]).unwrap();
        assert_eq!(
            files.len(),
            1,
            "symlinked directory source must copy its files",
        );
        assert_eq!(files[0].dest.as_str(), "dest/file.txt");
    }

    #[test]
    fn plain_directory_source_over_size_cap_errors() {
        let root = Utf8PathBuf::from("/tmp/plain-dir");
        let mut total = MAX_PLAIN_DIR_TOTAL_BYTES - 1;
        let tmp = tempfile::tempdir().unwrap();
        let small = Utf8PathBuf::from_path_buf(tmp.path().join("small.bin")).unwrap();
        std::fs::write(small.as_std_path(), vec![0u8; 2]).unwrap();
        let err = accumulate_size(&mut total, &small, &root).unwrap_err();
        assert!(matches!(err, AttachmentError::SizeCapExceeded { .. }));
    }

    // =================================================================
    // Symlink loops, dangling links and unreadable directories
    // =================================================================

    fn walked_glob(root: &Utf8PathBuf, follow_symlinks: bool) -> ExpandedProvenancedAttachment {
        use crate::core::primitives::{AttachmentDest, FileSet};
        use crate::core::source::Source;
        ExpandedProvenancedAttachment {
            source: FileSet::try_new(format!("{}/**/*", root.as_str())).unwrap(),
            dest: AttachmentDest::try_new("dest").unwrap(),
            provenance: Source::UserLoadout {
                name: "walked".to_string(),
            },
            follow_symlinks,
            plain_directory: false,
        }
    }

    /// A followed link back to an ancestor fails the attachment with the loop
    /// named, and the walk does not go round it.
    #[test]
    fn a_followed_symlink_loop_fails_the_attachment_and_names_the_loop() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        std::fs::create_dir(root.join("a").as_std_path()).unwrap();
        std::fs::write(root.join("a/f.txt").as_std_path(), "x").unwrap();
        std::os::unix::fs::symlink("..", root.join("a/back").as_std_path()).unwrap();

        let files = enumerate_attachment_files(vec![walked_glob(&root, false)]).unwrap();
        assert_eq!(files.len(), 1, "unfollowed, the loop is one link");

        let Err(ComposeError::AttachmentWalk { sources }) =
            enumerate_attachment_files(vec![walked_glob(&root, true)])
        else {
            panic!("a followed loop must fail the attachment");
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
    /// attachment keeps its other files and fails nothing.
    #[test]
    fn a_followed_dangling_symlink_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        std::fs::write(root.join("real.txt").as_std_path(), "x").unwrap();
        std::os::unix::fs::symlink("missing", root.join("gone.txt").as_std_path()).unwrap();

        for follow in [false, true] {
            let files = enumerate_attachment_files(vec![walked_glob(&root, follow)]).unwrap();
            let dests: Vec<_> = files.iter().map(|f| f.dest.as_str().to_owned()).collect();
            assert_eq!(dests, ["dest/real.txt"], "follow_symlinks = {follow}");
        }
    }

    /// A directory the walk cannot read fails the attachment, naming the
    /// directory and the reason. Skipped when the process reads it anyway
    /// (it runs as root).
    #[test]
    fn an_unreadable_directory_fails_the_attachment_and_names_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let locked = root.join("locked");
        std::fs::create_dir(locked.as_std_path()).unwrap();
        std::fs::write(locked.join("f.txt").as_std_path(), "x").unwrap();
        std::fs::set_permissions(locked.as_std_path(), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let privileged = std::fs::read_dir(locked.as_std_path()).is_ok();
        let result = enumerate_attachment_files(vec![walked_glob(&root, false)]);
        std::fs::set_permissions(locked.as_std_path(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        if privileged {
            return;
        }
        let Err(ComposeError::AttachmentWalk { sources }) = result else {
            panic!("an unreadable directory must fail the attachment");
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
