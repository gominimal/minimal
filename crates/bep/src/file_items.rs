//! Items in private files, for a host with no Secret Service.
//!
//! [`FileItems`] keeps each item in one file under `secrets` in the Minimal
//! data directory. [`HostItems`](crate::host_items::HostItems) uses it only
//! when no Secret Service takes the item.
//!
//! Nothing protects a value at rest. A file holds the value as it was
//! given, so whoever reads the disk, or a backup of the home directory,
//! reads the value. The directory has mode 0700 and each file mode 0600,
//! which keeps other users of the host out and nobody else.
//!
//! A file is the item's label and attributes as one line of JSON, and then
//! the value, byte for byte. Its name is the SHA-256 of the attributes, so
//! a store under the same attributes writes the same file. A write goes to
//! a temporary file in the same directory, which is then renamed, so a
//! reader sees the old item or the new one and never a part of either.
//!
//! Every call refuses a directory or a file that another user owns, or that
//! the group or other users can use. A refusal is [`Cause::Files`].

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::secret_items::{Cause, Items};

/// The directory of the files, under the Minimal data directory.
const DIR: &str = "secrets";

/// The first line of an item's file.
#[derive(Debug, Serialize, Deserialize)]
struct Header {
    label: String,
    attributes: BTreeMap<String, String>,
}

impl Header {
    fn matches(&self, attributes: &[(&str, &str)]) -> bool {
        attributes
            .iter()
            .all(|(key, value)| self.attributes.get(*key).map(String::as_str) == Some(*value))
    }
}

/// One item, as its file holds it.
struct Held {
    path: PathBuf,
    header: Header,
    value: Zeroizing<Vec<u8>>,
}

/// Items in private files. Attributes match as Secret Service matches them.
#[derive(Debug, Clone)]
pub struct FileItems {
    /// `None` when no home directory is known.
    dir: Option<PathBuf>,
}

impl FileItems {
    /// The items under `secrets` in the Minimal data directory:
    /// `$XDG_DATA_HOME/minimal/secrets`, or `~/.local/share/minimal/secrets`.
    #[must_use]
    pub fn at_home() -> Self {
        Self {
            dir: paths::try_minimal_data_dir().map(|data| AsRef::<Path>::as_ref(&data).join(DIR)),
        }
    }

    /// The items in `dir`.
    #[must_use]
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: Some(dir.into()),
        }
    }

    /// The directory of the files.
    ///
    /// # Errors
    ///
    /// When no home directory is known.
    pub fn dir(&self) -> Result<&Path, Cause> {
        self.dir.as_deref().ok_or_else(|| {
            Cause::Files(
                "no home directory is known, so there is no directory for the private files".into(),
            )
        })
    }

    /// The directory, when it is there. Refuses one that is not this
    /// user's alone.
    fn present_dir(&self) -> Result<Option<&Path>, Cause> {
        let dir = self.dir()?;
        match fs::symlink_metadata(dir) {
            Ok(meta) if !meta.is_dir() => Err(Cause::Files(format!(
                "{} is not a directory",
                dir.display()
            ))),
            Ok(meta) => check_private(dir, &meta, 0o700).map(|()| Some(dir)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(failed("read", dir, &err)),
        }
    }

    /// The directory, made with mode 0700 when it is not there.
    fn made_dir(&self) -> Result<&Path, Cause> {
        let dir = self.dir()?;
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent).map_err(|err| failed("make", parent, &err))?;
        }
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(failed("make", dir, &err)),
        }
        self.present_dir()?;
        Ok(dir)
    }

    /// Every item under `attributes`, in the order of the file names. Each
    /// file in the directory is checked, so one that is not private stops
    /// the call whatever it holds.
    fn held(&self, attributes: &[(&str, &str)]) -> Result<Vec<Held>, Cause> {
        let Some(dir) = self.present_dir()? else {
            return Ok(Vec::new());
        };
        let mut paths = fs::read_dir(dir)
            .and_then(|entries| {
                entries
                    .map(|entry| entry.map(|entry| entry.path()))
                    .collect::<io::Result<Vec<_>>>()
            })
            .map_err(|err| failed("read", dir, &err))?;
        // A name that starts with a dot is a write that did not finish.
        paths.retain(|path| !file_name(path).starts_with('.'));
        paths.sort();
        let held = paths
            .into_iter()
            .map(read_item)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(held
            .into_iter()
            .filter(|item| item.header.matches(attributes))
            .collect())
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn failed(action: &str, path: &Path, err: &io::Error) -> Cause {
    Cause::Files(format!("did not {action} {}: {err}", path.display()))
}

/// Refuses `path` unless this user owns it and no one else can use it.
/// `mode` is the mode that the refusal says to set.
fn check_private(path: &Path, meta: &fs::Metadata, mode: u32) -> Result<(), Cause> {
    // SAFETY: `geteuid` takes no argument, reads process state and cannot
    // fail.
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        return Err(Cause::Files(format!(
            "{} belongs to user id {} and not to this user",
            path.display(),
            meta.uid()
        )));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(Cause::Files(format!(
            "other users can read or write {path} (mode {held:04o}). Run `chmod {mode:o} {path}`, then run the command again",
            path = path.display(),
            held = meta.mode() & 0o7777,
        )));
    }
    Ok(())
}

/// Reads the item in the file at `path`. The file is checked through the
/// open descriptor, so the file that is checked is the file that is read.
fn read_item(path: PathBuf) -> Result<Held, Cause> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|err| failed("open", &path, &err))?;
    let meta = file.metadata().map_err(|err| failed("read", &path, &err))?;
    if !meta.is_file() {
        return Err(Cause::Files(format!("{} is not a file", path.display())));
    }
    check_private(&path, &meta, 0o600)?;
    // The space is taken once, so no copy of the value is left behind by a
    // buffer that grew.
    let size = usize::try_from(meta.len()).unwrap_or(0);
    let mut bytes = Zeroizing::new(Vec::with_capacity(size.saturating_add(1)));
    file.read_to_end(&mut bytes)
        .map_err(|err| failed("read", &path, &err))?;
    let not_an_item = |why: &dyn std::fmt::Display| {
        Cause::Files(format!(
            "{} is not an item that `min` wrote: {why}",
            path.display()
        ))
    };
    let mut parts = bytes.splitn(2, |byte| *byte == b'\n');
    let (Some(line), Some(value)) = (parts.next(), parts.next()) else {
        return Err(not_an_item(&"it has no line end"));
    };
    let header = serde_json::from_slice(line).map_err(|err| not_an_item(&err))?;
    let value = Zeroizing::new(value.to_vec());
    Ok(Held {
        path,
        header,
        value,
    })
}

/// The file name of the item under `attributes`: the SHA-256 of them, in
/// the order of their keys.
fn name_of(attributes: &BTreeMap<String, String>) -> String {
    let encoded = serde_json::to_vec(attributes).expect("a map of strings is JSON");
    hex(Sha256::digest(&encoded).as_slice())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Writes `bytes` to a new file of mode 0600 at `path`.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

impl Items for FileItems {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        Ok(self
            .held(attributes)?
            .into_iter()
            .next()
            .map(|item| item.value))
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        let dir = self.made_dir()?;
        let replaced = self.held(attributes)?.into_iter().next();
        let header = Header {
            label: label.to_owned(),
            attributes: attributes
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        };
        let path = dir.join(name_of(&header.attributes));
        let line = serde_json::to_vec(&header)
            .map_err(|err| Cause::Files(format!("did not encode the item: {err}")))?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(line.len() + 1 + secret.len()));
        bytes.extend_from_slice(&line);
        bytes.push(b'\n');
        bytes.extend_from_slice(secret);

        let mut random = [0u8; 8];
        getrandom::fill(&mut random)
            .map_err(|err| Cause::Files(format!("the random source failed: {err}")))?;
        let temporary = dir.join(format!(".{}.tmp", hex(&random)));
        write_new(&temporary, &bytes)
            .and_then(|()| fs::rename(&temporary, &path))
            .map_err(|err| {
                // The file may not be there, and the write failed either way.
                if let Err(error) = fs::remove_file(&temporary) {
                    tracing::debug!(%error, "no temporary file was removed");
                }
                failed("write", &path, &err)
            })?;
        // The item that is replaced carried more attributes, so its file
        // has another name.
        match replaced {
            Some(old) if old.path != path => fs::remove_file(&old.path).map_err(|err| {
                Cause::Unsettled(format!(
                    "the new item is in {}, and the item it replaces is still in {}: {err}",
                    path.display(),
                    old.path.display()
                ))
            }),
            _ => Ok(()),
        }
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        let held = self.held(attributes)?;
        let matching = held.len();
        for (removed, item) in held.iter().enumerate() {
            if let Err(err) = fs::remove_file(&item.path) {
                let cause = failed("remove", &item.path, &err);
                // A refusal of the first removal removed nothing.
                return Err(if removed == 0 {
                    cause
                } else {
                    Cause::Unsettled(format!(
                        "{removed} of {matching} matching private files are removed, and then: {cause}"
                    ))
                });
            }
        }
        Ok(matching)
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        let mut values: Vec<String> = self
            .held(attributes)?
            .into_iter()
            .filter_map(|mut item| item.header.attributes.remove(key))
            .collect();
        values.sort();
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const ONE: &[(&str, &str)] = &[("service", "dev.minimal.test"), ("id", "one")];
    const TWO: &[(&str, &str)] = &[("service", "dev.minimal.test"), ("id", "two")];
    const SERVICE: &[(&str, &str)] = &[("service", "dev.minimal.test")];

    fn items() -> (tempfile::TempDir, FileItems) {
        let home = tempfile::tempdir().unwrap();
        let items = FileItems::at(home.path().join("minimal/secrets"));
        (home, items)
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn files(items: &FileItems) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = fs::read_dir(items.dir().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        files
    }

    // The files answer as Secret Service does: the same calls as
    // `memory_items_match_replace_and_lock_as_secret_service_does`.
    #[test]
    fn file_items_store_replace_look_up_search_and_clear() {
        let (_home, items) = items();
        // A directory that is not there holds nothing, and no read makes it.
        assert_eq!(items.lookup(ONE).unwrap(), None);
        assert_eq!(items.clear(ONE).unwrap(), 0);
        assert!(items.attribute_values(SERVICE, "id").unwrap().is_empty());
        assert!(!items.dir().unwrap().exists());

        // A value is bytes, of any length and in any encoding.
        let binary: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        items.store("one", ONE, b"\xff\x00first\n").unwrap();
        items.store("two", TWO, &binary).unwrap();
        // The exact attributes replace. A subset of them matches.
        items.store("one", ONE, b"\xff\x00second\n").unwrap();
        assert_eq!(files(&items).len(), 2);
        assert_eq!(
            items.lookup(ONE).unwrap().unwrap().as_slice(),
            b"\xff\x00second\n"
        );
        assert_eq!(items.lookup(TWO).unwrap().unwrap().as_slice(), &binary[..]);
        assert_eq!(
            items.attribute_values(SERVICE, "id").unwrap(),
            vec!["one", "two"]
        );
        assert_eq!(items.lookup(&[("id", "absent")]).unwrap(), None);
        assert_eq!(items.clear(&[("id", "absent")]).unwrap(), 0);

        // The directory and each file are for this user alone, and no
        // temporary file is left.
        let dir = items.dir().unwrap();
        assert_eq!(mode(dir), 0o700);
        for file in files(&items) {
            assert_eq!(mode(&file), 0o600, "{}", file.display());
            assert!(!file_name(&file).starts_with('.'), "{}", file.display());
        }

        assert_eq!(items.clear(SERVICE).unwrap(), 2);
        assert!(files(&items).is_empty());
    }

    // A store replaces an item that carries more attributes than it gives,
    // and the new item carries the given attributes alone.
    #[test]
    fn a_store_replaces_an_item_that_carries_more_attributes() {
        let (_home, items) = items();
        let written = [
            ("service", "dev.minimal.test"),
            ("id", "one"),
            ("xdg:schema", "org.freedesktop.Secret.Generic"),
        ];
        items.store("old", &written, b"old").unwrap();
        items.store("other", TWO, b"other").unwrap();
        items.store("new", ONE, b"new").unwrap();
        assert_eq!(files(&items).len(), 2);
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"new");
        assert_eq!(items.lookup(&written).unwrap(), None);
        assert_eq!(items.lookup(TWO).unwrap().unwrap().as_slice(), b"other");
    }

    // The file is the label and the attributes on one line, and then the
    // value as it was given. Its name does not depend on the order in which
    // the attributes are given.
    #[test]
    fn a_file_is_one_line_of_json_and_then_the_value() {
        let (_home, items) = items();
        items
            .store("a \"label\"\n", ONE, b"line one\nline two")
            .unwrap();
        let file = files(&items).remove(0);
        assert_eq!(
            fs::read(&file).unwrap(),
            b"{\"label\":\"a \\\"label\\\"\\n\",\"attributes\":{\"id\":\"one\",\"service\":\"dev.minimal.test\"}}\nline one\nline two"
        );
        let turned = [("id", "one"), ("service", "dev.minimal.test")];
        items.store("turned", &turned, b"v").unwrap();
        assert_eq!(files(&items), vec![file]);
    }

    // A directory or a file that the group or other users can use is
    // refused by every call, with the command that ends the refusal.
    #[test]
    fn a_directory_or_a_file_that_others_can_use_is_refused() {
        let (_home, items) = items();
        items.store("one", ONE, b"v").unwrap();
        let dir = items.dir().unwrap().to_owned();
        let file = files(&items).remove(0);
        let every_call = |items: &FileItems| {
            [
                items.lookup(TWO).map(|_| ()),
                items.store("two", TWO, b"v"),
                items.clear(TWO).map(|_| ()),
                items.attribute_values(SERVICE, "id").map(|_| ()),
            ]
        };

        for held in [0o750, 0o705, 0o770] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(held)).unwrap();
            for answer in every_call(&items) {
                assert_eq!(
                    answer,
                    Err(Cause::Files(format!(
                        "other users can read or write {dir} (mode {held:04o}). Run `chmod 700 {dir}`, then run the command again",
                        dir = dir.display()
                    )))
                );
            }
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        // The file is refused whatever item the call asks for.
        for held in [0o640, 0o604, 0o660] {
            fs::set_permissions(&file, fs::Permissions::from_mode(held)).unwrap();
            for answer in every_call(&items) {
                assert_eq!(
                    answer,
                    Err(Cause::Files(format!(
                        "other users can read or write {file} (mode {held:04o}). Run `chmod 600 {file}`, then run the command again",
                        file = file.display()
                    )))
                );
            }
        }
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(files(&items).len(), 1, "a refused store wrote nothing");
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"v");
    }

    // A directory or a file that another user owns is refused.
    #[test]
    fn what_another_user_owns_is_refused() {
        // No test can give a file to another user, so the check reads the
        // owner of `/`, which is root's, unless root runs the test.
        let root = fs::metadata("/").unwrap();
        // SAFETY: `geteuid` takes no argument and cannot fail.
        if unsafe { libc::geteuid() } == root.uid() {
            return;
        }
        assert_eq!(
            check_private(Path::new("/"), &root, 0o700),
            Err(Cause::Files(format!(
                "/ belongs to user id {} and not to this user",
                root.uid()
            )))
        );
    }

    // A link in place of the directory or of a file is refused, and so is
    // a file that holds no item.
    #[test]
    fn a_link_or_a_file_that_is_no_item_is_refused() {
        let (home, items) = items();
        items.store("one", ONE, b"v").unwrap();
        let dir = items.dir().unwrap().to_owned();

        let stray = dir.join("stray");
        write_new(&stray, b"no line end").unwrap();
        assert_eq!(
            items.lookup(ONE),
            Err(Cause::Files(format!(
                "{} is not an item that `min` wrote: it has no line end",
                stray.display()
            )))
        );
        fs::remove_file(&stray).unwrap();

        let target = home.path().join("target");
        write_new(&target, b"{\"label\":\"\",\"attributes\":{}}\nv").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("link")).unwrap();
        let answer = items.lookup(ONE);
        assert!(
            matches!(&answer, Err(Cause::Files(detail)) if detail.starts_with(&format!("did not open {}", dir.join("link").display()))),
            "{answer:?}"
        );

        let linked = FileItems::at(home.path().join("linked"));
        std::os::unix::fs::symlink(&dir, linked.dir().unwrap()).unwrap();
        assert_eq!(
            linked.lookup(ONE),
            Err(Cause::Files(format!(
                "{} is not a directory",
                linked.dir().unwrap().display()
            )))
        );
    }

    // A write that did not finish leaves a file whose name starts with a
    // dot, and no call reads it as an item.
    #[test]
    fn a_write_that_did_not_finish_is_not_an_item() {
        let (_home, items) = items();
        items.store("one", ONE, b"v").unwrap();
        write_new(&items.dir().unwrap().join(".0011223344556677.tmp"), b"part").unwrap();
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"v");
        assert_eq!(items.clear(SERVICE).unwrap(), 1);
    }

    // With no home directory, every call says so.
    #[test]
    fn no_home_directory_is_an_error() {
        let items = FileItems { dir: None };
        assert_eq!(
            items.lookup(ONE),
            Err(Cause::Files(
                "no home directory is known, so there is no directory for the private files".into()
            ))
        );
    }
}
