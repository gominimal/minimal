//! Loadout discovery under the user's loadouts directory, which the caller resolves.
//!
//! A loadout is `<loadouts>/<name>.toml` ([`Layout::Flat`]) or `<loadouts>/<name>/loadout.toml`
//! ([`Layout::Directory`]). Its name is the filename stem or the directory name, never a field in
//! the file. A name defined in both layouts is [`LoadError::ConflictingLayouts`]. The loadout's own
//! directory is `<loadouts>/<name>/` in both layouts, because [`Source::loadout_dir`] derives it
//! from the name.
//!
//! [`Source::loadout_dir`]: crate::core::source::Source::loadout_dir

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::core::loadout::{Loadout, LoadoutFile, LoadoutName};

/// The filename of a [`Layout::Directory`] loadout, inside the directory named after it.
pub const LOADOUT_FILE_NAME: &str = "loadout.toml";

/// Which on-disk shape a loadout was found in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// `<loadouts>/<name>.toml`.
    Flat,
    /// `<loadouts>/<name>/loadout.toml`.
    Directory,
}

impl Layout {
    /// The path this layout puts loadout `name` at, under the loadouts directory `dir`.
    ///
    /// A [`LoadoutName`] is a single path component, so both joins land directly under `dir`.
    #[must_use]
    pub fn path_for(self, dir: &Path, name: &LoadoutName) -> PathBuf {
        match self {
            Self::Flat => dir.join(format!("{name}.toml")),
            Self::Directory => dir.join(name.as_ref()).join(LOADOUT_FILE_NAME),
        }
    }
}

/// Failure loading a single loadout file.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    #[error("read `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parse `{path}`: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    /// The name taken from the filesystem is not a valid loadout name. Checked before the TOML is
    /// parsed, so the user sees a filename error.
    #[error("loadout file `{path}` has an invalid stem: {source}")]
    InvalidStem {
        path: PathBuf,
        #[source]
        source: crate::core::loadout::LoadoutNameError,
    },
    /// One name defined in both layouts. Refused because whichever file lost precedence would look
    /// live and have no effect.
    #[error("loadout `{name}` is defined twice:\n  {}\n  {}\nremove one.", flat.display(), directory.display())]
    ConflictingLayouts {
        name: String,
        flat: PathBuf,
        directory: PathBuf,
    },
    /// No loadout by this name in either layout. Separate from [`LoadError::Io`] so a caller can
    /// treat absence as normal.
    #[error("no loadout `{name}` in `{}` (looked for `{name}.toml` and `{name}/{LOADOUT_FILE_NAME}`)", dir.display())]
    NotFound {
        name: String,
        dir: PathBuf,
        /// The candidate paths probed, in order.
        tried: Vec<PathBuf>,
    },
}

/// An entry produced by [`list_loadouts`]: the name, and either the parsed [`Loadout`] or the error
/// that prevented parsing.
#[derive(Debug)]
#[non_exhaustive]
pub struct LoadoutEntry {
    /// The name taken from the filesystem.
    pub name: String,
    pub layout: Layout,
    /// The loadout file itself, not the directory. Absolute, because `list_loadouts` canonicalizes
    /// its input.
    pub path: PathBuf,
    /// The parsed loadout, or why it could not be loaded.
    pub loadout: Result<Loadout, LoadError>,
}

/// Failure enumerating the loadouts directory itself. Per-entry errors are in [`LoadoutEntry`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ListError {
    #[error("loadouts directory `{path}` does not exist")]
    NotFound { path: PathBuf },
    #[error("`{path}` is not a directory")]
    NotADirectory { path: PathBuf },
    #[error("read directory `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Parses a [`Layout::Flat`] loadout, naming it after its filename stem, which must be a valid
/// [`LoadoutName`]. A `name` field in the file is warned about and ignored.
///
/// # Errors
///
/// See [`LoadError`].
pub fn read_loadout_file(path: &Path) -> Result<Loadout, LoadError> {
    let file_stem_str = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let name = LoadoutName::try_new(file_stem_str).map_err(|source| LoadError::InvalidStem {
        path: path.to_path_buf(),
        source,
    })?;
    parse_named(path, &name)
}

/// Parses a [`Layout::Directory`] loadout, reading `dir/loadout.toml` and naming it after `dir`,
/// which must be a valid [`LoadoutName`].
///
/// This is separate from [`read_loadout_file`] because a flat loadout may be named `loadout`, and
/// sniffing the filename would name `<loadouts>/loadout.toml` after `loadouts`.
///
/// # Errors
///
/// See [`LoadError`]. A `dir` with no `loadout.toml` is [`LoadError::Io`], where [`load_loadout`]
/// reports [`LoadError::NotFound`].
pub fn read_loadout_dir(dir: &Path) -> Result<Loadout, LoadError> {
    let path = dir.join(LOADOUT_FILE_NAME);
    // `InvalidStem` names `dir`, not the file inside it, because the operator renames `dir`.
    let dir_name = dir.file_name().and_then(|s| s.to_str()).unwrap_or_default();
    let name = LoadoutName::try_new(dir_name).map_err(|source| LoadError::InvalidStem {
        path: dir.to_path_buf(),
        source,
    })?;
    parse_named(&path, &name)
}

fn parse_named(path: &Path, name: &LoadoutName) -> Result<Loadout, LoadError> {
    let contents = std::fs::read_to_string(path).map_err(|source| LoadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file: LoadoutFile = toml::from_str(&contents).map_err(|source| LoadError::Parse {
        path: path.to_path_buf(),
        source,
    })?;

    match DeclaredName::classify(file.declared_name(), name) {
        DeclaredName::Absent => {}
        DeclaredName::Redundant => tracing::warn!(
            path = %path.display(),
            loadout = %name,
            "loadout `{name}` declares a `name` field; a loadout is now named \
             after its file, so the field is no longer required and can be deleted",
        ),
        DeclaredName::Mismatched(declared) => tracing::warn!(
            path = %path.display(),
            loadout = %name,
            declared_name = %declared,
            "loadout `{name}` declares the name `{declared}`, which does not match \
             its filename; a loadout is now named after its file, so the field is no \
             longer required — using `{name}` and ignoring the declared name",
        ),
    }

    Ok(file.into_loadout(name.clone()))
}

/// Resolves loadout `name` under the loadouts directory `dir`, across both layouts.
///
/// # Errors
///
/// [`LoadError::NotFound`] when neither layout has it, [`LoadError::ConflictingLayouts`] when both
/// do, otherwise see [`LoadError`].
pub fn load_loadout(dir: &Path, name: &LoadoutName) -> Result<(Loadout, Layout), LoadError> {
    let flat = Layout::Flat.path_for(dir, name);
    let directory = Layout::Directory.path_for(dir, name);

    // `exists()` follows symlinks: a symlinked `dev.toml` is a loadout, and the read below fails if
    // the target is gone.
    match (flat.exists(), directory.exists()) {
        (true, true) => Err(LoadError::ConflictingLayouts {
            name: name.as_ref().to_owned(),
            flat,
            directory,
        }),
        (true, false) => read_loadout_file(&flat).map(|l| (l, Layout::Flat)),
        // `read_loadout_dir` takes the loadout's directory, which is where it reads the name from.
        (false, true) => read_loadout_dir(&dir.join(name.as_ref())).map(|l| (l, Layout::Directory)),
        (false, false) => Err(LoadError::NotFound {
            name: name.as_ref().to_owned(),
            dir: dir.to_path_buf(),
            tried: vec![flat, directory],
        }),
    }
}

/// How a loadout file's declared `name` field compares to its filename.
#[derive(Debug, PartialEq, Eq)]
enum DeclaredName<'a> {
    Absent,
    Redundant,
    /// The filename wins and the declared name is discarded.
    Mismatched(&'a LoadoutName),
}

impl<'a> DeclaredName<'a> {
    fn classify(declared: Option<&'a LoadoutName>, file_stem: &LoadoutName) -> Self {
        match declared {
            None => Self::Absent,
            Some(name) if name == file_stem => Self::Redundant,
            Some(name) => Self::Mismatched(name),
        }
    }
}

/// Lists every loadout in `dir`, in both layouts, as one [`LoadoutEntry`] per name sorted by name.
/// A parse failure is in the entry's `loadout` field, so one bad file does not abort the scan.
///
/// A name found in both layouts is one entry carrying [`LoadError::ConflictingLayouts`]. A
/// subdirectory with no `loadout.toml` is ignored, because it is the asset directory of a flat
/// `<name>.toml`.
///
/// # Errors
///
/// See [`ListError`].
pub fn list_loadouts(dir: &Path) -> Result<Vec<LoadoutEntry>, ListError> {
    // Canonicalized so every `LoadoutEntry.path` is absolute.
    let dir = std::fs::canonicalize(dir).map_err(|source| match source.kind() {
        std::io::ErrorKind::NotFound => ListError::NotFound {
            path: dir.to_path_buf(),
        },
        _ => ListError::Io {
            path: dir.to_path_buf(),
            source,
        },
    })?;
    let read_dir = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(source) if source.kind() == std::io::ErrorKind::NotADirectory => {
            return Err(ListError::NotADirectory { path: dir });
        }
        Err(source) => {
            return Err(ListError::Io { path: dir, source });
        }
    };

    // Keyed by name, so a name is one entry however many files claim it. `BTreeMap` gives the name
    // order.
    let mut found: BTreeMap<String, LoadoutEntry> = BTreeMap::new();
    for entry in read_dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                // A per-entry read error is usually transient, so skip the entry and warn.
                tracing::warn!(
                    dir = %dir.display(),
                    error = %e,
                    "skipping loadouts directory entry: read failed",
                );
                continue;
            }
        };
        let path = entry.path();
        let Some((name, layout, file)) = classify_dirent(&path) else {
            continue;
        };
        match found.entry(name.clone()) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                let loadout = match layout {
                    Layout::Flat => read_loadout_file(&file),
                    Layout::Directory => read_loadout_dir(&path),
                };
                slot.insert(LoadoutEntry {
                    name,
                    layout,
                    path: file,
                    loadout,
                });
            }
            // Second sighting of a name: the other layout has it too. The entry is pinned to the
            // flat form because `read_dir` order is undefined, and a layout and path that flipped
            // between runs would change the listing without the directory changing.
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let existing = slot.get().path.clone();
                let (flat, directory) = match layout {
                    Layout::Flat => (file, existing),
                    Layout::Directory => (existing, file),
                };
                let entry = slot.get_mut();
                entry.layout = Layout::Flat;
                entry.path.clone_from(&flat);
                entry.loadout = Err(LoadError::ConflictingLayouts {
                    name: entry.name.clone(),
                    flat,
                    directory,
                });
            }
        }
    }
    Ok(found.into_values().collect())
}

/// Classifies one entry of the loadouts directory into `(name, layout, loadout file path)`, or
/// `None` when it is not a loadout.
///
/// The path is checked directly and not through a `DirEntry`, so `is_file` and `is_dir` follow
/// symlinks and a symlinked `dev.toml` or `dev/` still lists.
fn classify_dirent(path: &Path) -> Option<(String, Layout, PathBuf)> {
    if path.is_dir() {
        let file = path.join(LOADOUT_FILE_NAME);
        // A directory without one is the asset directory beside a flat `<name>.toml`.
        if !file.is_file() {
            return None;
        }
        let name = path.file_name().and_then(|s| s.to_str())?.to_string();
        return Some((name, Layout::Directory, file));
    }
    if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("toml") {
        return None;
    }
    let name = path.file_stem().and_then(|s| s.to_str())?.to_string();
    Some((name, Layout::Flat, path.to_path_buf()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn write_file(dir: &Path, name: &str, contents: &str) -> PathBuf {
        let path = dir.join(name);
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(contents.as_bytes()).unwrap();
        path
    }

    fn write_dir_loadout(dir: &Path, name: &str, contents: &str) -> PathBuf {
        let root = dir.join(name);
        std::fs::create_dir_all(&root).unwrap();
        write_file(&root, LOADOUT_FILE_NAME, contents)
    }

    fn name(s: &str) -> LoadoutName {
        LoadoutName::try_new(s).unwrap()
    }

    /// The tempdir root as [`list_loadouts`] reports it. It canonicalizes, which rewrites
    /// `/var/…` to `/private/var/…` on macOS.
    fn listed_root(dir: &TempDir) -> PathBuf {
        std::fs::canonicalize(dir.path()).unwrap()
    }

    #[test]
    fn read_loadout_file_names_from_file_stem() {
        let dir = TempDir::new().unwrap();
        let path = write_file(dir.path(), "dev.toml", r#"packages = ["helix"]"#);
        let loadout = read_loadout_file(&path).expect("valid loadout should load");
        assert_eq!(loadout.name().as_ref(), "dev");
    }

    #[test]
    fn read_loadout_file_redundant_name_still_loads() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "dev.toml",
            "name = \"dev\"\npackages = [\"helix\"]\n",
        );
        let loadout = read_loadout_file(&path).expect("a redundant name is not an error");
        assert_eq!(loadout.name().as_ref(), "dev");
        assert_eq!(loadout.packages(), &["helix"]);
    }

    #[test]
    fn read_loadout_file_mismatched_name_is_discarded() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "dev.toml",
            "name = \"other\"\npackages = [\"helix\"]\n",
        );
        let loadout = read_loadout_file(&path).expect("a mismatched name is not an error");
        assert_eq!(loadout.name().as_ref(), "dev");
        assert_eq!(loadout.packages(), &["helix"]);
    }

    #[test]
    fn declared_name_classification() {
        let stem = LoadoutName::try_new("dev").unwrap();
        let same = LoadoutName::try_new("dev").unwrap();
        let other = LoadoutName::try_new("other").unwrap();
        assert_eq!(DeclaredName::classify(None, &stem), DeclaredName::Absent);
        assert_eq!(
            DeclaredName::classify(Some(&same), &stem),
            DeclaredName::Redundant
        );
        assert_eq!(
            DeclaredName::classify(Some(&other), &stem),
            DeclaredName::Mismatched(&other)
        );
    }

    #[test]
    fn read_loadout_file_parse_error() {
        let dir = TempDir::new().unwrap();
        let path = write_file(dir.path(), "bad.toml", "= not = toml =");
        let err = read_loadout_file(&path).expect_err("malformed toml should error");
        assert!(matches!(err, LoadError::Parse { .. }));
    }

    #[test]
    fn list_loadouts_enumerates_and_sorts() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "beta.toml", r#"packages = ["zellij"]"#);
        write_file(dir.path(), "alpha.toml", r#"packages = ["helix"]"#);
        write_file(dir.path(), "readme.txt", "not a loadout");
        write_dir_loadout(dir.path(), "gamma", r#"packages = ["fish"]"#);
        std::fs::create_dir(dir.path().join("nested")).unwrap();
        write_file(dir.path(), "broken.toml", "= bad =");
        write_file(dir.path(), "renamed.toml", r#"name = "different""#);

        let entries = list_loadouts(dir.path()).expect("should list");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["alpha", "beta", "broken", "gamma", "renamed"],
            "both layouts list, in one name order; `nested` and `readme.txt` do not",
        );

        assert!(entries[0].loadout.is_ok());
        assert_eq!(entries[0].layout, Layout::Flat);
        assert!(entries[1].loadout.is_ok());
        assert!(matches!(entries[2].loadout, Err(LoadError::Parse { .. })));

        let gamma = &entries[3];
        assert_eq!(gamma.layout, Layout::Directory);
        assert_eq!(
            gamma.path,
            listed_root(&dir).join("gamma").join(LOADOUT_FILE_NAME)
        );
        assert_eq!(
            gamma.loadout.as_ref().expect("gamma").packages(),
            &["fish"],
            "a directory loadout is named after its directory",
        );
        assert_eq!(
            gamma.loadout.as_ref().expect("gamma").name().as_ref(),
            "gamma"
        );

        assert_eq!(
            entries[4]
                .loadout
                .as_ref()
                .expect("renamed")
                .name()
                .as_ref(),
            "renamed"
        );
    }

    #[test]
    fn list_loadouts_reports_a_name_in_both_layouts_once() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "dev.toml", r#"packages = ["helix"]"#);
        write_dir_loadout(dir.path(), "dev", r#"packages = ["zellij"]"#);
        write_file(dir.path(), "ok.toml", "");

        let entries = list_loadouts(dir.path()).expect("should list");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["dev", "ok"], "one entry per name");

        let Err(LoadError::ConflictingLayouts {
            name,
            flat,
            directory,
        }) = &entries[0].loadout
        else {
            panic!("expected a conflict, got: {:?}", entries[0].loadout);
        };
        let root = listed_root(&dir);
        assert_eq!(name, "dev");
        assert_eq!(flat, &root.join("dev.toml"));
        assert_eq!(directory, &root.join("dev").join(LOADOUT_FILE_NAME));
        assert!(entries[1].loadout.is_ok());
    }

    #[test]
    fn list_loadouts_missing_dir_returns_not_found() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("nope");
        let err = list_loadouts(&missing).expect_err("missing dir should error");
        assert!(matches!(err, ListError::NotFound { .. }));
    }

    #[test]
    fn read_loadout_dir_names_from_the_directory() {
        let dir = TempDir::new().unwrap();
        write_dir_loadout(dir.path(), "dev", r#"packages = ["helix"]"#);
        let loadout = read_loadout_dir(&dir.path().join("dev")).expect("should load");
        assert_eq!(loadout.name().as_ref(), "dev");
        assert_eq!(loadout.packages(), &["helix"]);
    }

    #[test]
    fn load_loadout_resolves_either_layout() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "flat.toml", r#"packages = ["helix"]"#);
        write_dir_loadout(dir.path(), "vc", r#"packages = ["helix"]"#);

        let (flat, layout) = load_loadout(dir.path(), &name("flat")).expect("flat");
        assert_eq!(layout, Layout::Flat);
        assert_eq!(flat.name().as_ref(), "flat");

        let (vc, layout) = load_loadout(dir.path(), &name("vc")).expect("directory");
        assert_eq!(layout, Layout::Directory);
        assert_eq!(vc.name().as_ref(), "vc");
        assert_eq!(vc.packages(), flat.packages());
    }

    #[test]
    fn load_loadout_refuses_a_name_in_both_layouts() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "dev.toml", "");
        write_dir_loadout(dir.path(), "dev", "");

        let err = load_loadout(dir.path(), &name("dev")).expect_err("ambiguous");
        assert!(matches!(err, LoadError::ConflictingLayouts { .. }));
        // "remove one" is only actionable if the message names both files.
        let msg = err.to_string();
        assert!(msg.contains("dev.toml"), "got: {msg}");
        assert!(msg.contains(LOADOUT_FILE_NAME), "got: {msg}");
    }

    #[test]
    fn load_loadout_missing_names_both_candidates() {
        let dir = TempDir::new().unwrap();
        let err = load_loadout(dir.path(), &name("nope")).expect_err("missing");
        let LoadError::NotFound { tried, .. } = &err else {
            panic!("expected NotFound, got: {err:?}");
        };
        assert_eq!(
            tried,
            &[
                dir.path().join("nope.toml"),
                dir.path().join("nope").join(LOADOUT_FILE_NAME),
            ]
        );
        let msg = err.to_string();
        assert!(msg.contains("nope.toml"), "got: {msg}");
        assert!(msg.contains("nope/loadout.toml"), "got: {msg}");
    }

    #[test]
    fn an_asset_directory_beside_a_flat_loadout_is_not_a_conflict() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "dev.toml", r#"packages = ["helix"]"#);
        std::fs::create_dir(dir.path().join("dev")).unwrap();
        write_file(&dir.path().join("dev"), "config.toml", "theme = 'nord'");

        let (loadout, layout) = load_loadout(dir.path(), &name("dev")).expect("flat still wins");
        assert_eq!(layout, Layout::Flat);
        assert_eq!(loadout.packages(), &["helix"]);
    }

    #[test]
    fn a_flat_loadout_named_loadout_is_named_after_its_stem() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), LOADOUT_FILE_NAME, r#"packages = ["helix"]"#);

        let (loadout, layout) = load_loadout(dir.path(), &name("loadout")).expect("should load");
        assert_eq!(layout, Layout::Flat);
        assert_eq!(loadout.name().as_ref(), "loadout");

        let entries = list_loadouts(dir.path()).expect("should list");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "loadout");
        assert_eq!(entries[0].layout, Layout::Flat);
    }

    #[test]
    fn layout_path_for_spells_both_shapes() {
        let dir = Path::new("/cfg/minimal/loadouts");
        assert_eq!(
            Layout::Flat.path_for(dir, &name("dev")),
            PathBuf::from("/cfg/minimal/loadouts/dev.toml")
        );
        assert_eq!(
            Layout::Directory.path_for(dir, &name("dev")),
            PathBuf::from("/cfg/minimal/loadouts/dev/loadout.toml")
        );
    }
}
