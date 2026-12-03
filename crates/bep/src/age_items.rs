//! Items in files encrypted with `age`, for a Linux host with no Secret
//! Service.
//!
//! [`AgeItems`] keeps each item in one file under
//! `$XDG_DATA_HOME/minimal/secrets`. [`HostItems`](crate::secret_items::HostItems)
//! reads and writes it where Secret Service is absent.
//!
//! # What the encryption protects
//!
//! Each file is encrypted to one age X25519 identity. A headless host has
//! nobody to type a passphrase when `min` or the proxy reads an item, so
//! the identity is made on the first write and kept in a file of mode 0600
//! beside the directory: `$XDG_DATA_HOME/minimal/secrets-identity.txt`.
//!
//! - It protects an item file that leaves the host alone: a stray copy, a
//!   backup of the directory without the identity file, a paste. Without
//!   the identity, the file's content gives up no label, attribute or
//!   value. Its name is a hash of the attributes with no key, so someone
//!   who guesses an item's attributes can confirm that the item exists.
//! - It does not protect against someone who reads the whole home
//!   directory, or a program that runs as the user. The identity is there,
//!   and it decrypts every item. For that reader, the store is as open as
//!   plain files of mode 0600.
//! - The format is the age v1 format, so
//!   `age -d -i secrets-identity.txt secrets/<name>.age` prints an item.
//!
//! # The files
//!
//! An item's file name is the SHA-256 of its sorted attributes, in hex,
//! with `.age` after it. The plaintext is one line of JSON that holds the
//! label and the attributes, a line feed, and then the value as it was
//! given, of any bytes.
//!
//! The directory has mode 0700 and each file 0600. A directory or a file
//! that another user owns, or that group or others can reach, is refused
//! and never read. A write goes to a temporary file in the directory and
//! is renamed over the item, so a reader sees the old item or the new one.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret as _;
use age::x25519::Identity;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::secret_items::{Cause, Items, Place, Placed};

/// The extension of an item's file.
const EXTENSION: &str = "age";

/// The first characters of the line that holds the identity, as
/// `age-keygen` writes it.
const IDENTITY_PREFIX: &str = "AGE-SECRET-KEY-";

/// The first line of an item's plaintext.
#[derive(Serialize, Deserialize)]
struct Header {
    label: String,
    attributes: BTreeMap<String, String>,
}

/// One item, decrypted.
struct Item {
    path: PathBuf,
    attributes: BTreeMap<String, String>,
    secret: Zeroizing<Vec<u8>>,
}

impl Item {
    fn matches(&self, attributes: &[(&str, &str)]) -> bool {
        attributes
            .iter()
            .all(|(key, value)| self.attributes.get(*key).map(String::as_str) == Some(*value))
    }
}

/// Items in age-encrypted files. Each call reads the files again, so two
/// programs that use one directory see each other's writes.
#[derive(Debug, Clone)]
pub struct AgeItems {
    /// The directory of the item files, when the host has a place for it.
    home: Option<Home>,
    /// The user that must own the directory and every file.
    uid: u32,
}

/// Where the store keeps its files.
#[derive(Debug, Clone)]
struct Home {
    dir: PathBuf,
    identity: PathBuf,
}

impl AgeItems {
    /// The store in `$XDG_DATA_HOME/minimal/secrets`, with its identity in
    /// `$XDG_DATA_HOME/minimal/secrets-identity.txt`. On a host with no
    /// home directory, every call that needs a file fails.
    #[must_use]
    pub fn at_data_dir() -> Self {
        let home = paths::try_minimal_data_dir().map(|data| {
            let data = data.as_utf8_path().as_std_path();
            Home {
                dir: data.join("secrets"),
                identity: data.join("secrets-identity.txt"),
            }
        });
        Self {
            home,
            uid: effective_uid(),
        }
    }

    /// The store in `dir`, with its identity in `identity`.
    #[must_use]
    pub fn at(dir: PathBuf, identity: PathBuf) -> Self {
        Self {
            home: Some(Home { dir, identity }),
            uid: effective_uid(),
        }
    }

    /// The same store for the user `uid`, so a test sees the refusal of
    /// files that another user owns.
    #[cfg(test)]
    fn owned_by(mut self, uid: u32) -> Self {
        self.uid = uid;
        self
    }

    /// The directory of the item files, or `None` on a host with no home
    /// directory.
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        self.home.as_ref().map(|home| home.dir.as_path())
    }

    fn home(&self) -> Result<&Home, Cause> {
        self.home.as_ref().ok_or_else(|| {
            Cause::Files(
                "the encrypted file store has no directory, because this user has no home directory"
                    .into(),
            )
        })
    }

    /// Refuses `path` unless it is of the kind `want`, this user owns it,
    /// and group and others cannot reach it.
    fn check_private(
        &self,
        path: &Path,
        meta: &std::fs::Metadata,
        want: Kind,
    ) -> Result<(), Cause> {
        let kind_ok = match want {
            Kind::Directory => meta.file_type().is_dir(),
            Kind::File => meta.file_type().is_file(),
        };
        if !kind_ok {
            return Err(Cause::Files(format!(
                "{} is not a {}",
                path.display(),
                want.noun()
            )));
        }
        if meta.uid() != self.uid {
            return Err(Cause::Files(format!(
                "{} belongs to user id {}, not to this user",
                path.display(),
                meta.uid()
            )));
        }
        let mode = meta.mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(Cause::Files(format!(
                "other users can read or write {path} (mode {mode:04o}). Run `chmod {want} '{path}'`, then run the command again",
                path = path.display(),
                want = want.mode()
            )));
        }
        Ok(())
    }

    /// The metadata of `path` after [`check_private`](Self::check_private),
    /// or `None` when nothing is there. A symbolic link is not followed, so
    /// it is refused as not a file or not a directory.
    fn private(&self, path: &Path, want: Kind) -> Result<Option<std::fs::Metadata>, Cause> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                self.check_private(path, &meta, want)?;
                Ok(Some(meta))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(io("read", path, &err)),
        }
    }

    /// The item files, in the order of their names. None when the
    /// directory is not there, and none on a host with no place for it:
    /// such a store holds nothing, so a read of it finds nothing.
    fn entries(&self) -> Result<Vec<PathBuf>, Cause> {
        let Some(Home { dir, .. }) = &self.home else {
            return Ok(Vec::new());
        };
        if self.private(dir, Kind::Directory)?.is_none() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|err| io("read", dir, &err))? {
            let path = entry.map_err(|err| io("read", dir, &err))?.path();
            if path.extension().is_some_and(|ext| ext == EXTENSION) {
                entries.push(path);
            }
        }
        entries.sort();
        Ok(entries)
    }

    /// The identity in its file, or `None` when the file is not there.
    fn identity(&self) -> Result<Option<Identity>, Cause> {
        let path = &self.home()?.identity;
        if self.private(path, Kind::File)?.is_none() {
            return Ok(None);
        }
        let text =
            Zeroizing::new(std::fs::read_to_string(path).map_err(|err| io("read", path, &err))?);
        text.lines()
            .map(str::trim)
            .find(|line| line.starts_with(IDENTITY_PREFIX))
            .and_then(|line| line.parse::<Identity>().ok())
            .map(Some)
            .ok_or_else(|| Cause::Files(format!("{} holds no age identity", path.display())))
    }

    /// The identity that decrypts the items in the directory. An item
    /// without it cannot be read, so its absence is an error here.
    fn identity_of_items(&self) -> Result<Identity, Cause> {
        let home = self.home()?;
        self.identity()?.ok_or_else(|| {
            Cause::Files(format!(
                "{} holds items, and the identity that decrypts them is not at {}",
                home.dir.display(),
                home.identity.display()
            ))
        })
    }

    /// The identity for a write: the one in the file, or a new one when the
    /// store is empty. A directory that holds items without their identity
    /// gets no new identity, since a second one would hide that the items
    /// are lost.
    fn identity_for_write(&self) -> Result<Identity, Cause> {
        if let Some(identity) = self.identity()? {
            return Ok(identity);
        }
        if !self.entries()?.is_empty() {
            return self.identity_of_items();
        }
        let home = self.home()?;
        let identity = new_identity();
        let secret = identity.to_string();
        let text = Zeroizing::new(format!(
            "# The identity of the encrypted file store of Minimal in {}.\n# public key: {}\n{}\n",
            home.dir.display(),
            identity.to_public(),
            secret.expose_secret()
        ));
        let parent = home.identity.parent().unwrap_or(Path::new("/"));
        let temporary = write_temporary(parent, text.as_bytes())?;
        // A hard link never replaces a file. When another program made the
        // identity first, that one stays, and both programs read it.
        let linked = std::fs::hard_link(&temporary, &home.identity);
        drop(std::fs::remove_file(&temporary));
        match linked {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(io("write", &home.identity, &err)),
        }
        self.identity_of_items()
    }

    /// Makes the directory with mode 0700 when it is not there, and checks
    /// it when it is.
    fn make_dir(&self) -> Result<&Path, Cause> {
        let dir = &self.home()?.dir;
        if self.private(dir, Kind::Directory)?.is_none() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|err| io("make", dir, &err))?;
            self.private(dir, Kind::Directory)?;
        }
        Ok(dir)
    }

    /// Decrypts the item in `path`.
    fn open(&self, identity: &Identity, path: &Path) -> Result<Item, Cause> {
        let home = self.home()?;
        if self.private(path, Kind::File)?.is_none() {
            return Err(Cause::Files(format!("{} is gone", path.display())));
        }
        let ciphertext = std::fs::read(path).map_err(|err| io("read", path, &err))?;
        let undecrypted = || {
            Cause::Files(format!(
                "{} does not decrypt with the identity in {}",
                path.display(),
                home.identity.display()
            ))
        };
        // The plaintext is shorter than the file, so this buffer never
        // grows, and no copy of the plaintext is left behind unzeroed.
        let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        age::Decryptor::new_buffered(ciphertext.as_slice())
            .and_then(|decryptor| {
                decryptor.decrypt(std::iter::once(identity as &dyn age::Identity))
            })
            .map_err(|_err| undecrypted())?
            .read_to_end(&mut plaintext)
            .map_err(|_err| undecrypted())?;
        let not_an_item = || {
            Cause::Files(format!(
                "{} decrypts, and it is not an item of this store",
                path.display()
            ))
        };
        let end = plaintext
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or_else(not_an_item)?;
        let (first, rest) = plaintext.split_at(end);
        let header: Header = serde_json::from_slice(first).map_err(|_err| not_an_item())?;
        Ok(Item {
            path: path.to_path_buf(),
            attributes: header.attributes,
            // `rest` starts at the line feed.
            secret: Zeroizing::new(rest.iter().skip(1).copied().collect()),
        })
    }

    /// Every item that carries each of `attributes`, in the order of the
    /// file names.
    fn matching(&self, attributes: &[(&str, &str)]) -> Result<Vec<Item>, Cause> {
        let entries = self.entries()?;
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let identity = self.identity_of_items()?;
        let mut items = Vec::new();
        for path in entries {
            let item = self.open(&identity, &path)?;
            if item.matches(attributes) {
                items.push(item);
            }
        }
        Ok(items)
    }

    /// The item whose attributes are `attributes` and no others, when its
    /// file is there. This reads one file, and no other file's damage
    /// stops it.
    fn exact(&self, attributes: &[(&str, &str)]) -> Result<Option<Item>, Cause> {
        let Some(home) = &self.home else {
            return Ok(None);
        };
        if self.private(&home.dir, Kind::Directory)?.is_none() {
            return Ok(None);
        }
        let path = home.dir.join(file_name(attributes));
        if self.private(&path, Kind::File)?.is_none() {
            return Ok(None);
        }
        let item = self.open(&self.identity_of_items()?, &path)?;
        // The name says which item the file holds. A file under another
        // item's name, as a restore can leave, is not that item.
        if item.attributes != sorted(attributes) {
            return Err(Cause::Files(format!(
                "{} holds another item than its name says",
                path.display()
            )));
        }
        Ok(Some(item))
    }

    /// The first item under `attributes`: the one with these attributes
    /// alone, or else the first that carries more.
    fn first(&self, attributes: &[(&str, &str)]) -> Result<Option<Item>, Cause> {
        if let Some(item) = self.exact(attributes)? {
            return Ok(Some(item));
        }
        Ok(self.matching(attributes)?.into_iter().next())
    }

    fn place(&self) -> Result<Place, Cause> {
        Ok(Place::Files(self.home()?.dir.clone()))
    }
}

impl Items for AgeItems {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        Ok(self.first(attributes)?.map(|item| item.secret))
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        let dir = self.make_dir()?;
        let identity = self.identity_for_write()?;
        let path = dir.join(file_name(attributes));
        // As Secret Service does, the write replaces one item that carries
        // every one of these attributes. The item with these attributes
        // alone is replaced by the rename. With none, the first item that
        // carries more goes once the new one is written.
        let replaced = if self.private(&path, Kind::File)?.is_some() {
            None
        } else {
            self.matching(attributes)?.into_iter().next()
        };
        let header = serde_json::to_vec(&Header {
            label: label.to_owned(),
            attributes: sorted(attributes),
        })
        .map_err(|err| Cause::Files(format!("the item did not encode: {err}")))?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(header.len() + 1 + secret.len()));
        plaintext.extend_from_slice(&header);
        plaintext.push(b'\n');
        plaintext.extend_from_slice(secret);
        let ciphertext = encrypt(&identity, &plaintext)
            .map_err(|err| Cause::Files(format!("the item did not encrypt: {err}")))?;
        let temporary = write_temporary(dir, &ciphertext)?;
        if let Err(err) = std::fs::rename(&temporary, &path) {
            drop(std::fs::remove_file(&temporary));
            return Err(io("write", &path, &err));
        }
        if let Some(replaced) = replaced {
            std::fs::remove_file(&replaced.path).map_err(|err| {
                Cause::Unsettled(format!(
                    "the new item is written, and the item it replaces is still there: {}",
                    io("remove", &replaced.path, &err)
                ))
            })?;
        }
        // The rename and the removal are in the directory, so the directory
        // is synced too. Without it a power loss can bring the old item
        // back. The new item is in place by now, so a failure here is of a
        // change that is made and not yet settled.
        std::fs::File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|err| {
                Cause::Unsettled(format!(
                    "the item is written, and {} was not synced to disk: {err}",
                    dir.display()
                ))
            })?;
        Ok(())
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        let matching = self.matching(attributes)?;
        for (removed, item) in matching.iter().enumerate() {
            if let Err(err) = std::fs::remove_file(&item.path) {
                let cause = io("remove", &item.path, &err);
                return Err(if removed == 0 {
                    cause
                } else {
                    Cause::Unsettled(format!(
                        "the encrypted file store removed {removed} of {} matching items, and then: {cause}",
                        matching.len()
                    ))
                });
            }
        }
        Ok(matching.len())
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        let mut values: Vec<String> = self
            .matching(attributes)?
            .into_iter()
            .filter_map(|mut item| item.attributes.remove(key))
            .collect();
        values.sort();
        Ok(values)
    }

    fn lookup_placed(&self, attributes: &[(&str, &str)]) -> Result<Option<Placed>, Cause> {
        match self.lookup(attributes)? {
            Some(secret) => Ok(Some((self.place()?, secret))),
            None => Ok(None),
        }
    }

    fn store_placed(
        &self,
        label: &str,
        attributes: &[(&str, &str)],
        secret: &[u8],
    ) -> Result<Place, Cause> {
        self.store(label, attributes, secret)?;
        self.place()
    }

    fn attribute_values_placed(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<(String, Place)>, Cause> {
        let values = self.attribute_values(attributes, key)?;
        if values.is_empty() {
            return Ok(Vec::new());
        }
        let place = self.place()?;
        Ok(values
            .into_iter()
            .map(|value| (value, place.clone()))
            .collect())
    }
}

/// What a path of the store must be.
#[derive(Clone, Copy)]
enum Kind {
    Directory,
    File,
}

impl Kind {
    fn noun(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::File => "regular file",
        }
    }

    /// The mode that `chmod` gives a path of this kind.
    fn mode(self) -> &'static str {
        match self {
            Self::Directory => "700",
            Self::File => "600",
        }
    }
}

/// The effective user id of this process.
fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no argument, reads process state and cannot
    // fail.
    unsafe { libc::geteuid() }
}

fn io(action: &str, path: &Path, err: &std::io::Error) -> Cause {
    Cause::Files(format!(
        "the encrypted file store did not {action} {}: {err}",
        path.display()
    ))
}

fn sorted(attributes: &[(&str, &str)]) -> BTreeMap<String, String> {
    attributes
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

/// The file name of the item with `attributes` and no others: the SHA-256
/// of the sorted attributes as JSON, in hex. An attribute's value can be
/// one that a file name cannot hold, and the name tells nothing of it.
fn file_name(attributes: &[(&str, &str)]) -> String {
    use std::fmt::Write as _;
    let encoded = serde_json::to_vec(&sorted(attributes)).expect("a map of strings encodes");
    let mut name = String::new();
    for byte in Sha256::digest(&encoded) {
        write!(name, "{byte:02x}").expect("a write to a string");
    }
    name.push('.');
    name.push_str(EXTENSION);
    name
}

// age 0.13 marks X25519 as deprecated in favour of its post-quantum
// hybrid. This store keeps X25519 because every released `age` program
// reads it, and the hybrid needs age 1.3 or newer. The identity lies beside
// the items, so the store claims nothing that the hybrid would add to.
#[expect(
    deprecated,
    reason = "X25519 is the identity that every released age program reads"
)]
fn new_identity() -> Identity {
    Identity::generate()
}

fn encrypt(identity: &Identity, plaintext: &[u8]) -> std::io::Result<Vec<u8>> {
    let recipient = identity.to_public();
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(std::io::Error::other)?;
    let mut ciphertext = Vec::with_capacity(plaintext.len() + 256);
    let mut writer = encryptor.wrap_output(&mut ciphertext)?;
    writer.write_all(plaintext)?;
    writer.finish()?;
    Ok(ciphertext)
}

/// Writes `bytes` to a new file of mode 0600 in `dir`, and gives its path.
/// The name starts with a dot and ends in `.tmp`, so no listing of items
/// reads it.
fn write_temporary(dir: &Path, bytes: &[u8]) -> Result<PathBuf, Cause> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|err| Cause::Files(format!("the random source failed: {err}")))?;
    let path = dir.join(format!(".{:016x}.tmp", u64::from_le_bytes(random)));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        });
    if let Err(err) = written {
        drop(std::fs::remove_file(&path));
        return Err(io("write", &path, &err));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const ONE: &[(&str, &str)] = &[("service", "dev.minimal.test"), ("id", "one")];
    const TWO: &[(&str, &str)] = &[("service", "dev.minimal.test"), ("id", "two")];
    const SERVICE: &[(&str, &str)] = &[("service", "dev.minimal.test")];

    struct Store {
        _root: tempfile::TempDir,
        dir: PathBuf,
        identity: PathBuf,
        items: AgeItems,
    }

    fn store() -> Store {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("minimal/secrets");
        let identity = root.path().join("minimal/secrets-identity.txt");
        Store {
            items: AgeItems::at(dir.clone(), identity.clone()),
            _root: root,
            dir,
            identity,
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn files(dir: &Path) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        files
    }

    fn text(cause: Result<impl std::fmt::Debug, Cause>) -> String {
        match cause {
            Err(Cause::Files(detail)) => detail,
            other => panic!("not a refusal of the file store: {other:?}"),
        }
    }

    // A read of a store that was never written makes nothing: no
    // directory and no identity.
    #[test]
    fn a_read_of_an_empty_store_makes_no_file() {
        let store = store();
        assert_eq!(store.items.lookup(ONE).unwrap(), None);
        assert_eq!(store.items.clear(ONE).unwrap(), 0);
        assert!(
            store
                .items
                .attribute_values(SERVICE, "id")
                .unwrap()
                .is_empty()
        );
        assert!(!store.dir.exists());
        assert!(!store.identity.exists());
    }

    // The value is bytes, and it comes back as given. The directory, the
    // identity and the item are for this user alone, and no temporary file
    // is left.
    #[test]
    fn a_value_round_trips_in_private_files() {
        let store = store();
        let value = b"\xff\x00first\nsecond line\n";
        store.items.store("one", ONE, value).unwrap();
        assert_eq!(store.items.lookup(ONE).unwrap().unwrap().as_slice(), value);
        assert_eq!(mode(&store.dir), 0o700);
        assert_eq!(mode(&store.identity), 0o600);
        let files = files(&store.dir);
        assert_eq!(files, vec![store.dir.join(file_name(ONE))]);
        assert_eq!(mode(&files[0]), 0o600);
        // The same store through a new value, as another program opens it.
        let again = AgeItems::at(store.dir.clone(), store.identity.clone());
        assert_eq!(again.lookup(ONE).unwrap().unwrap().as_slice(), value);
        assert_eq!(
            again.lookup_placed(ONE).unwrap().unwrap().0,
            Place::Files(store.dir.clone())
        );
    }

    // The file holds no label, attribute or value in the clear, and its
    // name is a hash. The identity file is in the form `age -i` reads.
    #[test]
    fn an_item_file_tells_nothing_without_the_identity() {
        let store = store();
        store
            .items
            .store("a label to find", ONE, b"a value to find")
            .unwrap();
        let path = store.dir.join(file_name(ONE));
        let name = path.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 64 + ".age".len(), "{name}");
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(b"age-encryption.org/v1\n"));
        for clear in ["a label to find", "a value to find", "dev.minimal.test"] {
            assert!(
                !bytes
                    .windows(clear.len())
                    .any(|window| window == clear.as_bytes()),
                "{clear} is in the file"
            );
        }
        let identity = std::fs::read_to_string(&store.identity).unwrap();
        let lines: Vec<&str> = identity.lines().collect();
        assert!(lines[1].starts_with("# public key: age1"), "{}", lines[1]);
        assert!(lines[2].starts_with("AGE-SECRET-KEY-1"));
        assert_eq!(lines.len(), 3);
    }

    // A store replaces the item with the same attributes, and one item
    // that carries more, as Secret Service does. A subset of the attributes
    // finds the items, and their values come in order.
    #[test]
    fn a_store_replaces_and_a_subset_of_the_attributes_matches() {
        let store = store();
        let items = &store.items;
        let written = [
            ("service", "dev.minimal.test"),
            ("id", "one"),
            ("xdg:schema", "org.freedesktop.Secret.Generic"),
        ];
        items.store("old", &written, b"old").unwrap();
        items.store("two", TWO, b"2").unwrap();
        items.store("one", ONE, b"first").unwrap();
        assert_eq!(files(&store.dir).len(), 2);
        assert_eq!(items.lookup(&written).unwrap(), None);
        items.store("one", ONE, b"second").unwrap();
        assert_eq!(files(&store.dir).len(), 2);
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"second");
        assert_eq!(items.lookup(TWO).unwrap().unwrap().as_slice(), b"2");
        assert_eq!(
            items.attribute_values(SERVICE, "id").unwrap(),
            vec!["one", "two"]
        );
        assert_eq!(
            items.attribute_values_placed(ONE, "id").unwrap(),
            vec![("one".to_owned(), Place::Files(store.dir.clone()))]
        );
        assert!(items.lookup(SERVICE).unwrap().is_some());
        assert_eq!(items.lookup(&[("id", "absent")]).unwrap(), None);
    }

    #[test]
    fn a_clear_removes_every_matching_item() {
        let store = store();
        let items = &store.items;
        let other = [("service", "dev.minimal.other"), ("id", "one")];
        items.store("one", ONE, b"1").unwrap();
        items.store("two", TWO, b"2").unwrap();
        items.store("other", &other, b"3").unwrap();
        assert_eq!(items.clear(&[("id", "absent")]).unwrap(), 0);
        assert_eq!(items.clear(SERVICE).unwrap(), 2);
        assert_eq!(items.lookup(ONE).unwrap(), None);
        assert_eq!(items.lookup(&other).unwrap().unwrap().as_slice(), b"3");
        assert_eq!(items.clear(&other).unwrap(), 1);
        assert!(files(&store.dir).is_empty());
        // The identity stays, and the next item is written to it.
        assert!(store.identity.exists());
        items.store("one", ONE, b"again").unwrap();
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"again");
    }

    // A directory, an item or an identity that group or others can reach
    // is refused, with the command that closes it.
    #[test]
    fn a_path_open_to_other_users_is_refused() {
        let store = store();
        let items = &store.items;
        items.store("one", ONE, b"1").unwrap();
        let item = store.dir.join(file_name(ONE));

        set_mode(&store.dir, 0o750);
        let refusal = format!(
            "other users can read or write {dir} (mode 0750). Run `chmod 700 '{dir}'`, then run the command again",
            dir = store.dir.display()
        );
        assert_eq!(text(items.lookup(ONE)), refusal);
        assert_eq!(text(items.store("one", ONE, b"2")), refusal);
        assert_eq!(text(items.clear(ONE)), refusal);
        assert_eq!(text(items.attribute_values(SERVICE, "id")), refusal);
        set_mode(&store.dir, 0o700);

        set_mode(&item, 0o604);
        let refusal = format!(
            "other users can read or write {item} (mode 0604). Run `chmod 600 '{item}'`, then run the command again",
            item = item.display()
        );
        assert_eq!(text(items.lookup(ONE)), refusal);
        assert_eq!(text(items.attribute_values(SERVICE, "id")), refusal);
        set_mode(&item, 0o600);

        set_mode(&store.identity, 0o640);
        assert_eq!(
            text(items.lookup(ONE)),
            format!(
                "other users can read or write {identity} (mode 0640). Run `chmod 600 '{identity}'`, then run the command again",
                identity = store.identity.display()
            )
        );
        set_mode(&store.identity, 0o600);
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"1");
    }

    // A directory or a file of another user is refused. A symbolic link
    // is not followed.
    #[test]
    fn a_path_of_another_user_or_a_link_is_refused() {
        let store = store();
        store.items.store("one", ONE, b"1").unwrap();
        let uid = effective_uid();
        let other = store.items.clone().owned_by(uid + 1);
        assert_eq!(
            text(other.lookup(ONE)),
            format!(
                "{} belongs to user id {uid}, not to this user",
                store.dir.display()
            )
        );
        assert_eq!(
            text(other.store("two", TWO, b"2")),
            format!(
                "{} belongs to user id {uid}, not to this user",
                store.dir.display()
            )
        );

        let elsewhere = tempfile::tempdir().unwrap();
        let linked = AgeItems::at(elsewhere.path().join("link"), store.identity.clone());
        std::os::unix::fs::symlink(&store.dir, elsewhere.path().join("link")).unwrap();
        assert_eq!(
            text(linked.lookup(ONE)),
            format!(
                "{} is not a directory",
                elsewhere.path().join("link").display()
            )
        );
    }

    // A file that does not decrypt is an error that names it, and never
    // an item that is not there.
    #[test]
    fn a_file_that_does_not_decrypt_is_named() {
        let store = store();
        let items = &store.items;
        items.store("one", ONE, b"1").unwrap();
        items.store("two", TWO, b"2").unwrap();
        let damaged = store.dir.join(file_name(ONE));
        std::fs::write(&damaged, b"not an age file").unwrap();
        let refusal = format!(
            "{} does not decrypt with the identity in {}",
            damaged.display(),
            store.identity.display()
        );
        assert_eq!(text(items.lookup(ONE)), refusal);
        assert_eq!(text(items.attribute_values(SERVICE, "id")), refusal);
        assert_eq!(text(items.clear(SERVICE)), refusal);
        // The item in a whole file is still read by its own attributes.
        assert_eq!(items.lookup(TWO).unwrap().unwrap().as_slice(), b"2");
        // A write over the damaged item puts it right.
        items.store("one", ONE, b"new").unwrap();
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"new");

        // An item encrypted to another identity does not decrypt either.
        let foreign = encrypt(&new_identity(), b"{}\nvalue").unwrap();
        std::fs::write(&damaged, foreign).unwrap();
        assert_eq!(text(items.lookup(ONE)), refusal);

        // A whole item under another item's file name is not that item.
        std::fs::copy(store.dir.join(file_name(TWO)), &damaged).unwrap();
        assert_eq!(
            text(items.lookup(ONE)),
            format!(
                "{} holds another item than its name says",
                damaged.display()
            )
        );
    }

    // With items and no identity, nothing is read and nothing is written:
    // a new identity would hide that the items are lost.
    #[test]
    fn a_missing_identity_with_items_present_is_refused() {
        let store = store();
        let items = &store.items;
        items.store("one", ONE, b"1").unwrap();
        std::fs::remove_file(&store.identity).unwrap();
        let refusal = format!(
            "{} holds items, and the identity that decrypts them is not at {}",
            store.dir.display(),
            store.identity.display()
        );
        assert_eq!(text(items.lookup(ONE)), refusal);
        assert_eq!(text(items.lookup(TWO)), refusal);
        assert_eq!(text(items.store("two", TWO, b"2")), refusal);
        assert_eq!(text(items.clear(ONE)), refusal);
        assert!(!store.identity.exists());

        // An identity file with no identity in it is refused as well.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&store.identity)
            .unwrap();
        assert_eq!(
            text(items.lookup(ONE)),
            format!("{} holds no age identity", store.identity.display())
        );
    }

    // Two sets of attributes never share a file name, whatever their
    // order, and a value with a path separator stays out of the name.
    #[test]
    fn the_file_name_is_a_hash_of_the_sorted_attributes() {
        let swapped = [("id", "one"), ("service", "dev.minimal.test")];
        assert_eq!(file_name(ONE), file_name(&swapped));
        assert_ne!(file_name(ONE), file_name(TWO));
        assert_ne!(
            file_name(&[("a", "b"), ("c", "d")]),
            file_name(&[("a", "b\",\"c\":\"d")])
        );
        assert!(!file_name(&[("id", "../../etc/passwd")]).contains('/'));
    }

    #[test]
    fn a_host_with_no_home_directory_holds_nothing_and_takes_no_write() {
        let items = AgeItems {
            home: None,
            uid: effective_uid(),
        };
        let refusal =
            "the encrypted file store has no directory, because this user has no home directory";
        assert_eq!(items.lookup(ONE).unwrap(), None);
        assert_eq!(items.attribute_values(ONE, "id").unwrap(), [""; 0]);
        assert_eq!(items.clear(ONE).unwrap(), 0);
        assert_eq!(text(items.store("one", ONE, b"1")), refusal);
        assert_eq!(items.dir(), None);
    }
}
