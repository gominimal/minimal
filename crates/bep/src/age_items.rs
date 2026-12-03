//! Minimal's encrypted file store: items in files encrypted with `age`, for
//! a Linux host with no Secret Service.
//!
//! A host with no Secret Service, such as a server reached over SSH, keeps
//! its items here ([`HostItems`](crate::host_items::HostItems) decides
//! when). [`AgeItems`] keeps each item in one file of the directory
//! `<data>/minimal/secrets`.
//!
//! # The files
//!
//! An item's file name is the SHA-256 of its sorted attributes, in hex,
//! with `.age` after it. The hash has no key, so someone who guesses an
//! item's attributes can confirm from a file name that the item exists.
//! The file is in the age v1 format. Its plaintext is one line of JSON that
//! holds the label and the attributes, a line feed, and then the value as
//! it was given, of any bytes. So a search decrypts each file, and needs
//! the store's key.
//!
//! The directory has mode 0700 and each file 0600. A directory or a file
//! that another user owns, or that group or others can reach, is refused
//! and never read, and a symbolic link is not followed. A write goes to a
//! temporary file in the directory and is renamed over the item, so a
//! reader sees the old item or the new one.
//!
//! # The key
//!
//! Every file is encrypted to one age identity, the store's key. It is a
//! post-quantum hybrid identity ([`age::pq::Identity`], ML-KEM-768 with
//! X25519), 32 bytes that `age` writes as one line of 77 characters. A
//! headless host has nobody to type a passphrase, so the key is made on
//! the first write and kept beside the directory. A [`KeySource`] holds it,
//! and [`HostKeys`] is the one a host uses:
//!
//! * [`Backend::Tpm`]: the TPM seals the key ([`TpmSeal`]), and only the
//!   sealed blob is on disk, in [`TPM_KEY_FILE`]. Only that TPM opens it,
//!   so a copy of the home directory opens on no other machine. The
//!   process that needs the key asks the TPM for it, so a program running
//!   as the user can ask too. What protects the key is the TPM's seal. The
//!   post-quantum encryption adds nothing against someone who can use that
//!   TPM as this user.
//! * [`Backend::File`]: the key is in [`FILE_KEY_FILE`], in the form that
//!   `age -i` reads. This protects an item file that leaves the host
//!   without the key file: a stray copy, or a backup of the directory
//!   alone. Such a file gives up no label, attribute or value, and the
//!   post-quantum hybrid keeps that true against a later quantum computer.
//!   It does not protect against someone who reads the whole home
//!   directory, or a program that runs as the user: the key is there, and
//!   it decrypts every item. Each process that uses a key from the file
//!   logs one warning.
//!
//! The backend is chosen when the key is made ([`decide`]): the TPM when
//! it is usable, and otherwise the file. After that the store uses the
//! backend that holds the key, and never makes a second key. A key that
//! the TPM seals is never replaced by a key in a file, and a TPM that is
//! there and fails is an error. A host that gains a TPM later keeps its
//! key in the file. No key is made while item files are there without one,
//! since a new key would hide that those items are lost.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use age::pq::Identity;
use age::secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::secret_items::{Cause, Items, Place};

/// What comes after the directory's path in the path of the file that
/// holds the key as the TPM sealed it.
pub const TPM_KEY_FILE: &str = "-key.tpm";

/// What comes after the directory's path in the path of the file that
/// holds the key itself.
pub const FILE_KEY_FILE: &str = "-key.txt";

/// The most bytes a TPM seals in one data object: `MAX_SYM_DATA` of the
/// TPM 2.0 specification. The key as `age` writes it is shorter.
pub const SEALED_MAX: usize = 128;

/// The extension of an item's file.
const EXTENSION: &str = "age";

/// The first characters of the line that holds the key, as `age-keygen
/// -pq` writes it.
const IDENTITY_PREFIX: &str = "AGE-SECRET-KEY-PQ-";

/// The most an item file or a key file can hold. A file past it is not
/// read whole.
const FILE_MAX: u64 = 16 * 1024 * 1024;

/// What holds the store's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// The TPM seals the key.
    Tpm,
    /// A file holds the key.
    File,
}

impl Backend {
    /// The place of an item whose key this backend holds.
    #[must_use]
    pub const fn place(self) -> Place {
        match self {
            Self::Tpm => Place::FileStoreTpm,
            Self::File => Place::FileStoreFile,
        }
    }
}

/// The backend for the store's key.
///
/// `held` is the backend that holds a key now. `tpm_usable` says whether
/// the TPM sealed a new key, and matters only while no key is held.
///
/// A held key decides: the store never makes a second key, so a key that
/// the TPM seals is used through the TPM, and a key in a file stays in its
/// file when a TPM appears. With no key held, the TPM takes the new key
/// when it is usable, and otherwise the file takes it.
#[must_use]
pub const fn decide(held: Option<Backend>, tpm_usable: bool) -> Backend {
    match (held, tpm_usable) {
        (Some(Backend::Tpm), _) | (None, true) => Backend::Tpm,
        (Some(Backend::File), _) | (None, false) => Backend::File,
    }
}

/// Why the TPM did not seal or unseal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmFailure {
    /// This process has no TPM to use. The text says why, as the first
    /// words of a sentence for a person.
    Absent(String),
    /// A TPM is there and did not do it.
    Failed(String),
}

/// A TPM that seals the store's key.
pub trait TpmSeal {
    /// Seals `secret`, of at most [`SEALED_MAX`] bytes, and gives the blob
    /// that [`unseal`](TpmSeal::unseal) opens on this TPM alone.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::Absent`] when this process has no TPM to use.
    fn seal(&self, secret: &[u8]) -> Result<Vec<u8>, TpmFailure>;

    /// The secret in `blob`.
    ///
    /// # Errors
    ///
    /// When the TPM does not open the blob.
    fn unseal(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmFailure>;
}

/// What holds the key of one store directory.
pub trait KeySource {
    /// The backend that holds a key now, or `None` when no key is made
    /// yet. Reads no key.
    ///
    /// # Errors
    ///
    /// When a key file is not one the store may use.
    fn held(&self) -> Result<Option<Backend>, Cause>;

    /// The held key, or `None` when no key is made yet.
    ///
    /// # Errors
    ///
    /// [`Cause::Files`] when the key is not read.
    fn open(&self) -> Result<Option<(Identity, Backend)>, Cause>;

    /// The held key, or a new one in the backend that [`decide`] chooses.
    ///
    /// # Errors
    ///
    /// As [`open`](KeySource::open), and when a TPM that is there does not
    /// seal the new key.
    fn open_or_create(&self) -> Result<(Identity, Backend), Cause>;
}

/// The key of a host's store: sealed by the TPM, or in a file on a host
/// with no usable TPM.
#[derive(Debug, Clone)]
pub struct HostKeys<T> {
    tpm_file: PathBuf,
    key_file: PathBuf,
    tpm: T,
}

/// `dir` with `suffix` after its last name.
fn beside(dir: &Path, suffix: &str) -> PathBuf {
    let mut path = dir.as_os_str().to_owned();
    path.push(suffix);
    PathBuf::from(path)
}

impl<T: TpmSeal> HostKeys<T> {
    /// The key of the store in `dir`, sealed by `tpm` when it is usable.
    /// The key files are beside `dir`: its path with [`TPM_KEY_FILE`] or
    /// [`FILE_KEY_FILE`] after it.
    pub fn new(dir: &Path, tpm: T) -> Self {
        Self {
            tpm_file: beside(dir, TPM_KEY_FILE),
            key_file: beside(dir, FILE_KEY_FILE),
            tpm,
        }
    }

    fn open_tpm(&self) -> Result<(Identity, Backend), Cause> {
        let path = &self.tpm_file;
        let blob = read_private(path)?.ok_or_else(|| gone(path))?;
        let kept = "Minimal keeps the file and makes no other key";
        let text = match self.tpm.unseal(&blob) {
            Ok(text) => text,
            Err(TpmFailure::Absent(why)) => {
                return Err(Cause::Files(format!(
                    "{why}, and a TPM seals the key of the encrypted file store, in {}. {kept}",
                    path.display()
                )));
            }
            Err(TpmFailure::Failed(why)) => {
                return Err(Cause::Files(format!(
                    "the TPM did not unseal the key of the encrypted file store, in {}: {why}. {kept}",
                    path.display()
                )));
            }
        };
        std::str::from_utf8(&text)
            .ok()
            .and_then(|text| text.parse::<Identity>().ok())
            .map(|identity| (identity, Backend::Tpm))
            .ok_or_else(|| {
                Cause::Files(format!(
                    "the TPM unsealed {}, and it holds no key of the encrypted file store",
                    path.display()
                ))
            })
    }

    fn open_file(&self) -> Result<(Identity, Backend), Cause> {
        // Once for each process: one command opens the key several times.
        static WARNED: std::sync::Once = std::sync::Once::new();
        let path = &self.key_file;
        let bytes = Zeroizing::new(read_private(path)?.ok_or_else(|| gone(path))?);
        let identity = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| {
                text.lines()
                    .map(str::trim)
                    .find(|line| line.starts_with(IDENTITY_PREFIX))
            })
            .and_then(|line| line.parse::<Identity>().ok())
            .ok_or_else(|| {
                Cause::Files(format!(
                    "{} holds no key of the encrypted file store",
                    path.display()
                ))
            })?;
        WARNED.call_once(|| {
            tracing::warn!(
                key = %path.display(),
                "the encrypted file store used its key from a file: anyone who reads this user's files, and any program running as this user, can decrypt its items"
            );
        });
        Ok((identity, Backend::File))
    }

    fn open_held(&self, held: Backend) -> Result<(Identity, Backend), Cause> {
        match decide(Some(held), false) {
            Backend::Tpm => self.open_tpm(),
            Backend::File => self.open_file(),
        }
    }
}

fn gone(path: &Path) -> Cause {
    Cause::Files(format!(
        "{} was removed while the encrypted file store read it",
        path.display()
    ))
}

impl<T: TpmSeal> KeySource for HostKeys<T> {
    fn held(&self) -> Result<Option<Backend>, Cause> {
        // A key that the TPM seals is used before a key in a file, so a
        // file that someone adds beside it changes nothing.
        for (path, backend) in [
            (&self.tpm_file, Backend::Tpm),
            (&self.key_file, Backend::File),
        ] {
            match fs::symlink_metadata(path) {
                Ok(_) => return Ok(Some(backend)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(io_cause("read", path, &err)),
            }
        }
        Ok(None)
    }

    fn open(&self) -> Result<Option<(Identity, Backend)>, Cause> {
        self.held()?.map(|held| self.open_held(held)).transpose()
    }

    fn open_or_create(&self) -> Result<(Identity, Backend), Cause> {
        if let Some(held) = self.held()? {
            return self.open_held(held);
        }
        let identity = Identity::generate();
        let secret = identity.to_string();
        let sealed = match self.tpm.seal(secret.expose_secret().as_bytes()) {
            Ok(blob) => Some(blob),
            Err(TpmFailure::Absent(why)) => {
                tracing::info!(
                    why = %why,
                    "no TPM seals the key of the encrypted file store, so the key is in a file"
                );
                None
            }
            // A TPM that is there and fails can work at the next call, so
            // the key does not go to a file in its place.
            Err(TpmFailure::Failed(why)) => {
                return Err(Cause::Files(format!(
                    "the TPM did not seal a key for the encrypted file store: {why}"
                )));
            }
        };
        let text;
        let (path, bytes) = match (decide(None, sealed.is_some()), &sealed) {
            (Backend::Tpm, Some(blob)) => (&self.tpm_file, blob.as_slice()),
            _ => {
                text = Zeroizing::new(format!(
                    "# The key of Minimal's encrypted file store.\n# public key: {}\n{}\n",
                    identity.to_public(),
                    secret.expose_secret()
                ));
                (&self.key_file, text.as_bytes())
            }
        };
        let parent = path.parent().unwrap_or(Path::new("/"));
        fs::create_dir_all(parent).map_err(|err| io_cause("make", parent, &err))?;
        if write_new(path, bytes)? {
            tracing::info!(key = %path.display(), "made the key of the encrypted file store");
        }
        // The key file is a new name in its directory, so the directory is
        // synced too. Without it a power loss can lose the key of items
        // that are written after it.
        sync_dir(parent).map_err(|err| io_cause("sync", parent, &err))?;
        // Another process can have made the key first. Then that key is
        // the store's, and this one is dropped.
        match self.held()? {
            Some(held) => self.open_held(held),
            None => Err(gone(path)),
        }
    }
}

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

/// The items of one store directory, encrypted to the key that `K` holds.
/// Each call reads the files again, so two programs that use one directory
/// see each other's writes.
#[derive(Debug, Clone)]
pub struct AgeItems<K> {
    dir: PathBuf,
    keys: K,
}

impl<K: KeySource> AgeItems<K> {
    /// The items in `dir`, under the key that `keys` holds.
    pub fn new(dir: PathBuf, keys: K) -> Self {
        Self { dir, keys }
    }

    /// The store's directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The backend that holds the store's key, or `None` when no key is
    /// made yet.
    ///
    /// # Errors
    ///
    /// When a key file is not one the store may use.
    pub fn backend(&self) -> Result<Option<Backend>, Cause> {
        self.keys.held()
    }

    /// Checks that the store can take an item now, and makes its key when
    /// it has none. A command asks before a person types a secret or signs
    /// in, so a failure comes first.
    ///
    /// # Errors
    ///
    /// As [`KeySource::open_or_create`], and when the directory holds
    /// items and no key.
    pub fn ready(&self) -> Result<Backend, Cause> {
        self.key_for_write().map(|(_, backend)| backend)
    }

    /// The item files, in the order of their names. None when the
    /// directory is not there.
    fn entries(&self) -> Result<Vec<PathBuf>, Cause> {
        if !check_dir(&self.dir)? {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(|err| io_cause("read", &self.dir, &err))? {
            let path = entry
                .map_err(|err| io_cause("read", &self.dir, &err))?
                .path();
            if path.extension().is_some_and(|ext| ext == EXTENSION) {
                entries.push(path);
            }
        }
        entries.sort();
        Ok(entries)
    }

    fn no_key(&self) -> Cause {
        Cause::Files(format!(
            "{dir} holds items, and the key that decrypts them is gone, so nothing can read them. Minimal makes no new key while they are there. Run `rm -r '{dir}'` to remove them",
            dir = self.dir.display()
        ))
    }

    /// The key that decrypts the items in the directory. An item without
    /// it cannot be read, so its absence is an error here.
    fn key_of_items(&self) -> Result<Identity, Cause> {
        match self.keys.open()? {
            Some((identity, _)) => Ok(identity),
            None => Err(self.no_key()),
        }
    }

    /// The key for a write: the held one, or a new one when the store is
    /// empty. A directory that holds items without their key gets no new
    /// key, since a second one would hide that the items are lost.
    fn key_for_write(&self) -> Result<(Identity, Backend), Cause> {
        if let Some(held) = self.keys.open()? {
            return Ok(held);
        }
        if !self.entries()?.is_empty() {
            return Err(self.no_key());
        }
        self.keys.open_or_create()
    }

    /// Decrypts the item in `path`, or `None` when the file is not there.
    fn open(&self, identity: &Identity, path: &Path) -> Result<Option<Item>, Cause> {
        let Some(ciphertext) = read_private(path)? else {
            return Ok(None);
        };
        let undecrypted = || {
            Cause::Files(format!(
                "{} does not decrypt with the key of the encrypted file store: the file was changed, or it was encrypted to another key",
                path.display()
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
                "{} decrypts, and it is not an item of the encrypted file store",
                path.display()
            ))
        };
        let end = plaintext
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or_else(not_an_item)?;
        let (first, rest) = plaintext.split_at(end);
        let header: Header = serde_json::from_slice(first).map_err(|_err| not_an_item())?;
        Ok(Some(Item {
            path: path.to_path_buf(),
            attributes: header.attributes,
            // `rest` starts at the line feed.
            secret: Zeroizing::new(rest.iter().skip(1).copied().collect()),
        }))
    }

    /// Every item that carries each of `attributes`, in the order of the
    /// file names. One file that does not decrypt fails the search: a
    /// search that skipped it could miss the item it was asked for.
    fn matching(&self, attributes: &[(&str, &str)]) -> Result<Vec<Item>, Cause> {
        let entries = self.entries()?;
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let identity = self.key_of_items()?;
        let mut items = Vec::new();
        for path in entries {
            // `None` is an item that another process removed since the
            // listing.
            if let Some(item) = self.open(&identity, &path)?
                && item.matches(attributes)
            {
                items.push(item);
            }
        }
        Ok(items)
    }

    /// The item whose attributes are `attributes` and no others, when its
    /// file is there. This reads one file, and no other file's damage
    /// stops it.
    fn exact(&self, attributes: &[(&str, &str)]) -> Result<Option<Item>, Cause> {
        if !check_dir(&self.dir)? {
            return Ok(None);
        }
        let path = self.dir.join(file_name(attributes));
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_cause("read", &path, &err)),
        }
        let Some(item) = self.open(&self.key_of_items()?, &path)? else {
            return Ok(None);
        };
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

    /// Syncs the directory after a change that is made in it. `done` says
    /// what is made, for a failure of a change that is not yet settled.
    fn settle(&self, done: &str) -> Result<(), Cause> {
        sync_dir(&self.dir).map_err(|err| {
            Cause::Unsettled(format!(
                "{done}, and {} was not synced to disk: {err}",
                self.dir.display()
            ))
        })
    }
}

impl<K: KeySource> Items for AgeItems<K> {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        Ok(self.first(attributes)?.map(|item| item.secret))
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        // The key first, so a write that has no key makes no directory.
        let (identity, _) = self.key_for_write()?;
        make_dir(&self.dir)?;
        let path = self.dir.join(file_name(attributes));
        // As Secret Service does, the write replaces one item that carries
        // every one of these attributes. The item with these attributes
        // alone is replaced by the rename. With none, the first item that
        // carries more goes once the new one is written.
        let replaced = match fs::symlink_metadata(&path) {
            Ok(_) => None,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.matching(attributes)?.into_iter().next()
            }
            Err(err) => return Err(io_cause("read", &path, &err)),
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
        let temporary = write_temporary(&self.dir, &ciphertext)?;
        if let Err(err) = fs::rename(&temporary, &path) {
            discard(&temporary);
            return Err(io_cause("write", &path, &err));
        }
        if let Some(replaced) = replaced {
            remove(&replaced.path).map_err(|cause| {
                Cause::Unsettled(format!(
                    "the new item is written, and the item it replaces is still there: {cause}"
                ))
            })?;
        }
        // The rename and the removal are in the directory, so the directory
        // is synced too. Without it a power loss can bring the old item
        // back.
        self.settle("the item is written")
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        let matching = self.matching(attributes)?;
        if matching.is_empty() {
            return Ok(0);
        }
        for (removed, item) in matching.iter().enumerate() {
            if let Err(cause) = remove(&item.path) {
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
        // Without the sync a power loss can bring a removed item back.
        self.settle("the items are removed")?;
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

    fn place(&self, attributes: &[(&str, &str)]) -> Result<Option<Place>, Cause> {
        if self.first(attributes)?.is_none() {
            return Ok(None);
        }
        Ok(self.keys.held()?.map(Backend::place))
    }
}

fn io_cause(action: &str, path: &Path, err: &io::Error) -> Cause {
    Cause::Files(format!(
        "the encrypted file store did not {action} {}: {err}",
        path.display()
    ))
}

fn euid() -> u32 {
    // SAFETY: `geteuid` takes no argument, reads process state and cannot
    // fail.
    unsafe { libc::geteuid() }
}

/// Refuses a file or directory of the store that belongs to another user,
/// or that group or other users can reach. `mode` is the mode that `chmod`
/// gives it.
fn check_private(path: &Path, meta: &fs::Metadata, mode: &str) -> Result<(), Cause> {
    if meta.uid() != euid() {
        return Err(Cause::Files(format!(
            "{} belongs to user id {}, not to this user, so the encrypted file store does not use it",
            path.display(),
            meta.uid()
        )));
    }
    let held = meta.mode() & 0o7777;
    if held & 0o077 != 0 {
        return Err(Cause::Files(format!(
            "other users can read or write {path} (mode {held:04o}), so the encrypted file store does not use it. Run `chmod {mode} '{path}'`, then run the command again",
            path = path.display()
        )));
    }
    Ok(())
}

/// Whether the store's directory is there. A directory that is there is
/// checked. A symbolic link is not followed, so it is not a directory.
fn check_dir(dir: &Path) -> Result<bool, Cause> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(io_cause("read", dir, &err)),
    };
    if !meta.is_dir() {
        return Err(Cause::Files(format!(
            "{} is not a directory, so the encrypted file store does not use it",
            dir.display()
        )));
    }
    check_private(dir, &meta, "700").map(|()| true)
}

/// Makes the store's directory, for its user alone, when it is not there.
fn make_dir(dir: &Path) -> Result<(), Cause> {
    if check_dir(dir)? {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent).map_err(|err| io_cause("make", parent, &err))?;
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        // Another process made it first. It is checked like any other.
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => check_dir(dir).map(|_| ()),
        Err(err) => Err(io_cause("make", dir, &err)),
    }
}

/// The bytes of a file of the store, or `None` when it is not there. The
/// check and the read use one open file, and a symbolic link is refused.
fn read_private(path: &Path) -> Result<Option<Vec<u8>>, Cause> {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_cause("read", path, &err)),
    };
    let meta = file
        .metadata()
        .map_err(|err| io_cause("read", path, &err))?;
    if !meta.is_file() {
        return Err(Cause::Files(format!(
            "{} is not a regular file, so the encrypted file store does not use it",
            path.display()
        )));
    }
    check_private(path, &meta, "600")?;
    let mut bytes = Vec::new();
    file.take(FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| io_cause("read", path, &err))?;
    if bytes.len() as u64 > FILE_MAX {
        return Err(Cause::Files(format!(
            "{} holds more than {FILE_MAX} bytes, so the encrypted file store does not read it",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

/// Removes a temporary file that a write leaves. A file that stays is as
/// private as the file it was for, and no read uses it, so a failure is
/// for the log alone.
fn discard(temporary: &Path) {
    if let Err(err) = fs::remove_file(temporary) {
        tracing::debug!(file = %temporary.display(), error = %err, "a temporary file of the encrypted file store stays");
    }
}

/// Writes `bytes` to a new file of mode 0600 in `dir`, and gives its path.
/// The name starts with a dot and ends in `.tmp`, so no listing of items
/// reads it.
fn write_temporary(dir: &Path, bytes: &[u8]) -> Result<PathBuf, Cause> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|err| Cause::Files(format!("the random source failed: {err}")))?;
    let path = dir.join(format!(".{:016x}.tmp", u64::from_le_bytes(random)));
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        });
    if let Err(err) = written {
        discard(&path);
        return Err(io_cause("write", &path, &err));
    }
    Ok(path)
}

/// Puts `bytes` at `path` unless a file is there. `false` when one is, and
/// that file is left as it was.
fn write_new(path: &Path, bytes: &[u8]) -> Result<bool, Cause> {
    let parent = path.parent().unwrap_or(Path::new("/"));
    let temporary = write_temporary(parent, bytes)?;
    // A hard link fails when the name is taken, where a rename replaces.
    let linked = fs::hard_link(&temporary, path);
    discard(&temporary);
    match linked {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(io_cause("write", path, &err)),
    }
}

fn remove(path: &Path) -> Result<(), Cause> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_cause("remove", path, &err)),
    }
}

/// Syncs a directory, so the names made and removed in it are on disk.
fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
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

fn encrypt(identity: &Identity, plaintext: &[u8]) -> io::Result<Vec<u8>> {
    let recipient = identity.to_public();
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(io::Error::other)?;
    let mut ciphertext = Vec::with_capacity(plaintext.len() + 2048);
    let mut writer = encryptor.wrap_output(&mut ciphertext)?;
    writer.write_all(plaintext)?;
    writer.finish()?;
    Ok(ciphertext)
}

/// A key source and a TPM held in memory, for tests.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::{Arc, Mutex};

    use super::{Backend, Cause, Identity, KeySource, TpmFailure, TpmSeal};
    use zeroize::Zeroizing;

    /// A key source that holds its key in memory, as a TPM-sealed one.
    #[derive(Clone, Default)]
    pub(crate) struct MemoryKeys {
        key: Arc<Mutex<Option<Identity>>>,
    }

    impl std::fmt::Debug for MemoryKeys {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("MemoryKeys").finish_non_exhaustive()
        }
    }

    impl MemoryKeys {
        fn key(&self) -> std::sync::MutexGuard<'_, Option<Identity>> {
            self.key
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    impl KeySource for MemoryKeys {
        fn held(&self) -> Result<Option<Backend>, Cause> {
            Ok(self.key().as_ref().map(|_| Backend::Tpm))
        }

        fn open(&self) -> Result<Option<(Identity, Backend)>, Cause> {
            Ok(self.key().clone().map(|key| (key, Backend::Tpm)))
        }

        fn open_or_create(&self) -> Result<(Identity, Backend), Cause> {
            let key = self.key().get_or_insert_with(Identity::generate).clone();
            Ok((key, Backend::Tpm))
        }
    }

    /// A TPM in memory. Its blob is the secret under a mask, so only a TPM
    /// with the same mask opens it.
    #[derive(Debug, Clone)]
    pub(crate) struct MemoryTpm {
        pub(crate) mask: u8,
        pub(crate) failure: Option<TpmFailure>,
    }

    impl MemoryTpm {
        pub(crate) fn usable() -> Self {
            Self {
                mask: 0x5a,
                failure: None,
            }
        }

        pub(crate) fn failing(failure: TpmFailure) -> Self {
            Self {
                mask: 0x5a,
                failure: Some(failure),
            }
        }
    }

    impl TpmSeal for MemoryTpm {
        fn seal(&self, secret: &[u8]) -> Result<Vec<u8>, TpmFailure> {
            match &self.failure {
                Some(failure) => Err(failure.clone()),
                None => Ok(secret.iter().map(|byte| byte ^ self.mask).collect()),
            }
        }

        fn unseal(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmFailure> {
            match &self.failure {
                Some(failure) => Err(failure.clone()),
                None => Ok(Zeroizing::new(
                    blob.iter().map(|byte| byte ^ self.mask).collect(),
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::testing::{MemoryKeys, MemoryTpm};
    use super::*;

    const ONE: &[(&str, &str)] = &[("service", "dev.minimal.test"), ("id", "one")];
    const TWO: &[(&str, &str)] = &[("service", "dev.minimal.test"), ("id", "two")];
    const SERVICE: &[(&str, &str)] = &[("service", "dev.minimal.test")];
    const NO_TPM: &str = "This host has no TPM device at /dev/tpmrm0";

    fn store() -> (tempfile::TempDir, AgeItems<MemoryKeys>) {
        let root = tempfile::tempdir().unwrap();
        let items = AgeItems::new(root.path().join("minimal/secrets"), MemoryKeys::default());
        (root, items)
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn files(dir: &Path) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        files
    }

    fn text<V>(result: Result<V, Cause>) -> String {
        match result {
            Err(Cause::Files(detail)) => detail,
            Err(other) => panic!("not a refusal of the file store: {other:?}"),
            Ok(_) => panic!("the file store did not refuse"),
        }
    }

    // A read of a store that was never written makes nothing: no
    // directory and no key.
    #[test]
    fn a_read_of_an_empty_store_makes_no_file() {
        let (_root, items) = store();
        assert_eq!(items.lookup(ONE).unwrap(), None);
        assert_eq!(items.clear(ONE).unwrap(), 0);
        assert!(items.attribute_values(SERVICE, "id").unwrap().is_empty());
        assert_eq!(items.place(ONE).unwrap(), None);
        assert!(!items.dir().exists());
        assert_eq!(items.backend().unwrap(), None);
    }

    // The value is bytes, and it comes back as given. The directory and
    // the item are for this user alone, and no temporary file is left.
    #[test]
    fn a_value_round_trips_in_private_files() {
        let (_root, items) = store();
        let value = b"\xff\x00first\nsecond line\n";
        items.store("one", ONE, value).unwrap();
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), value);
        assert_eq!(mode(items.dir()), 0o700);
        let files = files(items.dir());
        assert_eq!(files, vec![items.dir().join(file_name(ONE))]);
        assert_eq!(mode(&files[0]), 0o600);
        assert_eq!(items.place(ONE).unwrap(), Some(Place::FileStoreTpm));
    }

    // The file holds no label, attribute or value in the clear, its name
    // is a hash, and it is encrypted to the post-quantum hybrid recipient.
    #[test]
    fn an_item_file_tells_nothing_without_the_key() {
        let (_root, items) = store();
        items
            .store("a label to find", ONE, b"a value to find")
            .unwrap();
        let path = items.dir().join(file_name(ONE));
        let name = path.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 64 + ".age".len(), "{name}");
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(b"age-encryption.org/v1\n-> mlkem768x25519 "));
        for clear in ["a label to find", "a value to find", "dev.minimal.test"] {
            assert!(
                !bytes
                    .windows(clear.len())
                    .any(|window| window == clear.as_bytes()),
                "{clear} is in the file"
            );
        }
    }

    // The key as `age` writes it is what the TPM seals, so it must fit in
    // one sealed data object.
    #[test]
    fn the_key_fits_in_a_sealed_data_object() {
        let key = Identity::generate().to_string();
        let key = key.expose_secret();
        assert!(key.starts_with("AGE-SECRET-KEY-PQ-1"), "the key's form");
        assert_eq!(key.len(), 77);
        assert!(key.len() <= SEALED_MAX);
    }

    // A store replaces the item with the same attributes, and one item
    // that carries more, as Secret Service does. A subset of the attributes
    // finds the items, and their values come in order.
    #[test]
    fn a_store_replaces_and_a_subset_of_the_attributes_matches() {
        let (_root, items) = store();
        let written = [
            ("service", "dev.minimal.test"),
            ("id", "one"),
            ("xdg:schema", "org.freedesktop.Secret.Generic"),
        ];
        items.store("old", &written, b"old").unwrap();
        items.store("two", TWO, b"2").unwrap();
        items.store("one", ONE, b"first").unwrap();
        assert_eq!(files(items.dir()).len(), 2);
        assert_eq!(items.lookup(&written).unwrap(), None);
        items.store("one", ONE, b"second").unwrap();
        assert_eq!(files(items.dir()).len(), 2);
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"second");
        assert_eq!(items.lookup(TWO).unwrap().unwrap().as_slice(), b"2");
        assert_eq!(
            items.attribute_values(SERVICE, "id").unwrap(),
            vec!["one", "two"]
        );
        assert!(items.lookup(SERVICE).unwrap().is_some());
        assert_eq!(items.lookup(&[("id", "absent")]).unwrap(), None);
        assert_eq!(items.place(&[("id", "absent")]).unwrap(), None);
    }

    #[test]
    fn a_clear_removes_every_matching_item() {
        let (_root, items) = store();
        let other = [("service", "dev.minimal.other"), ("id", "one")];
        items.store("one", ONE, b"1").unwrap();
        items.store("two", TWO, b"2").unwrap();
        items.store("other", &other, b"3").unwrap();
        assert_eq!(items.clear(&[("id", "absent")]).unwrap(), 0);
        assert_eq!(items.clear(SERVICE).unwrap(), 2);
        assert_eq!(items.lookup(ONE).unwrap(), None);
        assert_eq!(items.lookup(&other).unwrap().unwrap().as_slice(), b"3");
        assert_eq!(items.clear(&other).unwrap(), 1);
        assert!(files(items.dir()).is_empty());
        // The key stays, and the next item is written to it.
        items.store("one", ONE, b"again").unwrap();
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"again");
    }

    // A directory or an item that group or others can reach is refused,
    // with the command that closes it.
    #[test]
    fn a_path_open_to_other_users_is_refused() {
        let (_root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        let item = items.dir().join(file_name(ONE));

        for open in [0o750, 0o705, 0o755] {
            set_mode(items.dir(), open);
            let refusal = format!(
                "other users can read or write {dir} (mode {open:04o}), so the encrypted file store does not use it. Run `chmod 700 '{dir}'`, then run the command again",
                dir = items.dir().display()
            );
            assert_eq!(text(items.lookup(ONE)), refusal);
            assert_eq!(text(items.store("one", ONE, b"2")), refusal);
            assert_eq!(text(items.clear(ONE)), refusal);
            assert_eq!(text(items.attribute_values(SERVICE, "id")), refusal);
        }
        set_mode(items.dir(), 0o700);

        for open in [0o640, 0o604, 0o660, 0o644] {
            set_mode(&item, open);
            let refusal = format!(
                "other users can read or write {item} (mode {open:04o}), so the encrypted file store does not use it. Run `chmod 600 '{item}'`, then run the command again",
                item = item.display()
            );
            assert_eq!(text(items.lookup(ONE)), refusal);
            assert_eq!(text(items.attribute_values(SERVICE, "id")), refusal);
        }
        set_mode(&item, 0o600);
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"1");
    }

    #[test]
    fn a_file_or_directory_of_another_user_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o700);
        let meta = fs::metadata(dir.path()).unwrap();
        check_private(dir.path(), &meta, "700").expect("this user's own directory");

        // No test can make a file of another user without root, so the
        // check runs against the metadata of a file that root owns.
        let root = Path::new("/");
        let meta = fs::metadata(root).unwrap();
        if meta.uid() == euid() {
            return;
        }
        assert_eq!(
            text(check_private(root, &meta, "700")),
            format!(
                "/ belongs to user id {}, not to this user, so the encrypted file store does not use it",
                meta.uid()
            )
        );
    }

    #[test]
    fn a_symbolic_link_in_place_of_an_item_or_the_directory_is_refused() {
        let (root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        let file = items.dir().join(file_name(ONE));
        let elsewhere = root.path().join("elsewhere");
        fs::rename(&file, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        text(items.lookup(ONE));
        text(items.attribute_values(SERVICE, "id"));

        let link = root.path().join("link");
        std::os::unix::fs::symlink(items.dir(), &link).unwrap();
        let linked = AgeItems::new(link.clone(), MemoryKeys::default());
        assert_eq!(
            text(linked.lookup(ONE)),
            format!(
                "{} is not a directory, so the encrypted file store does not use it",
                link.display()
            )
        );
    }

    // A file that does not decrypt is an error that names it, and never
    // an item that is not there.
    #[test]
    fn a_file_that_does_not_decrypt_is_named() {
        let (_root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        items.store("two", TWO, b"2").unwrap();
        let damaged = items.dir().join(file_name(ONE));
        fs::write(&damaged, b"not an age file").unwrap();
        let refusal = format!(
            "{} does not decrypt with the key of the encrypted file store: the file was changed, or it was encrypted to another key",
            damaged.display()
        );
        assert_eq!(text(items.lookup(ONE)), refusal);
        assert_eq!(text(items.attribute_values(SERVICE, "id")), refusal);
        assert_eq!(text(items.clear(SERVICE)), refusal);
        assert!(damaged.exists(), "a refused clear removed a file");
        // The item in a whole file is still read by its own attributes.
        assert_eq!(items.lookup(TWO).unwrap().unwrap().as_slice(), b"2");
        // A write over the damaged item puts it right.
        items.store("one", ONE, b"new").unwrap();
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"new");

        // An item encrypted to another key does not decrypt either.
        let foreign = encrypt(&Identity::generate(), b"{}\nvalue").unwrap();
        fs::write(&damaged, foreign).unwrap();
        assert_eq!(text(items.lookup(ONE)), refusal);

        // A whole item under another item's file name is not that item.
        fs::copy(items.dir().join(file_name(TWO)), &damaged).unwrap();
        assert_eq!(
            text(items.lookup(ONE)),
            format!(
                "{} holds another item than its name says",
                damaged.display()
            )
        );
    }

    // With items and no key, nothing is read and nothing is written: a new
    // key would hide that the items are lost.
    #[test]
    fn items_with_no_key_are_refused_and_no_key_is_made() {
        let (_root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        let keyless = AgeItems::new(items.dir().to_path_buf(), MemoryKeys::default());
        let refusal = format!(
            "{dir} holds items, and the key that decrypts them is gone, so nothing can read them. Minimal makes no new key while they are there. Run `rm -r '{dir}'` to remove them",
            dir = items.dir().display()
        );
        assert_eq!(text(keyless.lookup(ONE)), refusal);
        assert_eq!(text(keyless.lookup(TWO)), refusal);
        assert_eq!(text(keyless.store("two", TWO, b"2")), refusal);
        assert_eq!(text(keyless.clear(ONE)), refusal);
        assert_eq!(text(keyless.ready()), refusal);
        assert_eq!(keyless.backend().unwrap(), None);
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

    // Every row of the table: the held key, and whether the TPM is usable.
    #[test]
    fn the_backend_follows_the_held_key_and_then_the_tpm() {
        use Backend::{File, Tpm};
        let rows = [
            (None, true, Tpm),
            (None, false, File),
            (Some(Tpm), true, Tpm),
            (Some(Tpm), false, Tpm),
            (Some(File), false, File),
            (Some(File), true, File),
        ];
        for (held, tpm_usable, backend) in rows {
            assert_eq!(
                decide(held, tpm_usable),
                backend,
                "held {held:?}, TPM usable {tpm_usable}"
            );
        }
    }

    /// A host: a data directory with the store in it, and a TPM.
    struct Host {
        root: tempfile::TempDir,
    }

    impl Host {
        fn new() -> Self {
            Self {
                root: tempfile::tempdir().unwrap(),
            }
        }

        fn secrets(&self) -> PathBuf {
            self.root.path().join("minimal/secrets")
        }

        fn tpm_file(&self) -> PathBuf {
            self.root.path().join("minimal/secrets-key.tpm")
        }

        fn key_file(&self) -> PathBuf {
            self.root.path().join("minimal/secrets-key.txt")
        }

        fn items(&self, tpm: MemoryTpm) -> AgeItems<HostKeys<MemoryTpm>> {
            AgeItems::new(self.secrets(), HostKeys::new(&self.secrets(), tpm))
        }

        fn no_tpm(&self) -> AgeItems<HostKeys<MemoryTpm>> {
            self.items(MemoryTpm::failing(TpmFailure::Absent(NO_TPM.into())))
        }
    }

    #[test]
    fn a_usable_tpm_seals_the_key_and_no_file_holds_it_in_the_clear() {
        let host = Host::new();
        let items = host.items(MemoryTpm::usable());
        assert_eq!(items.backend().unwrap(), None);
        items.store("one", ONE, b"value").unwrap();

        assert_eq!(items.backend().unwrap(), Some(Backend::Tpm));
        assert_eq!(items.place(ONE).unwrap(), Some(Place::FileStoreTpm));
        assert_eq!(mode(&host.tpm_file()), 0o600);
        assert!(!host.key_file().exists());
        let blob = fs::read(host.tpm_file()).unwrap();
        assert!(
            !blob
                .windows(IDENTITY_PREFIX.len())
                .any(|window| window == IDENTITY_PREFIX.as_bytes()),
            "the sealed file holds the key in the clear"
        );
        // Nothing but the store and the sealed key is in the data
        // directory: no temporary file is left.
        assert_eq!(files(host.secrets().parent().unwrap()).len(), 2);

        // A later process reads the item through the TPM, and makes no
        // second key.
        let again = host.items(MemoryTpm::usable());
        assert_eq!(again.lookup(ONE).unwrap().unwrap().as_slice(), b"value");
        again.store("two", TWO, b"more").unwrap();
        assert_eq!(fs::read(host.tpm_file()).unwrap(), blob);
        assert!(!host.key_file().exists());
    }

    #[test]
    fn a_copy_of_the_store_does_not_open_on_another_tpm() {
        let host = Host::new();
        host.items(MemoryTpm::usable())
            .store("one", ONE, b"value")
            .unwrap();
        let other = MemoryTpm {
            mask: 0x33,
            failure: None,
        };
        assert_eq!(
            text(host.items(other).lookup(ONE)),
            format!(
                "the TPM unsealed {}, and it holds no key of the encrypted file store",
                host.tpm_file().display()
            )
        );
    }

    #[test]
    fn a_tpm_sealed_key_is_kept_when_the_tpm_does_not_open_it() {
        let host = Host::new();
        host.items(MemoryTpm::usable())
            .store("one", ONE, b"value")
            .unwrap();
        let sealed = fs::read(host.tpm_file()).unwrap();

        let gone = host.no_tpm();
        let refusal = format!(
            "{NO_TPM}, and a TPM seals the key of the encrypted file store, in {}. Minimal keeps the file and makes no other key",
            host.tpm_file().display()
        );
        assert_eq!(text(gone.lookup(ONE)), refusal);
        assert_eq!(text(gone.store("two", TWO, b"v")), refusal);
        assert_eq!(text(gone.ready()), refusal);

        let failed = host.items(MemoryTpm::failing(TpmFailure::Failed("0x9a2".into())));
        assert_eq!(
            text(failed.lookup(ONE)),
            format!(
                "the TPM did not unseal the key of the encrypted file store, in {}: 0x9a2. Minimal keeps the file and makes no other key",
                host.tpm_file().display()
            )
        );
        assert_eq!(fs::read(host.tpm_file()).unwrap(), sealed);
        assert!(!host.key_file().exists());
    }

    #[test]
    fn a_host_with_no_tpm_keeps_the_key_in_a_file_beside_the_store() {
        let host = Host::new();
        let items = host.no_tpm();
        // A read of a store that holds nothing makes no key.
        assert_eq!(items.lookup(ONE).unwrap(), None);
        assert!(!host.key_file().exists());

        items.store("one", ONE, b"value").unwrap();
        assert_eq!(mode(&host.key_file()), 0o600);
        assert!(!host.tpm_file().exists());
        assert_eq!(items.backend().unwrap(), Some(Backend::File));
        assert_eq!(items.place(ONE).unwrap(), Some(Place::FileStoreFile));
        // The key file is in the form that `age -i` reads.
        let key = fs::read_to_string(host.key_file()).unwrap();
        let lines: Vec<&str> = key.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "# The key of Minimal's encrypted file store.");
        assert!(
            lines[1].starts_with("# public key: age1pq1"),
            "{}",
            lines[1]
        );
        assert!(lines[2].starts_with("AGE-SECRET-KEY-PQ-1"));
        assert_eq!(
            host.no_tpm().lookup(ONE).unwrap().unwrap().as_slice(),
            b"value"
        );

        // A TPM that appears later does not take the key over.
        let later = host.items(MemoryTpm::usable());
        later.store("two", TWO, b"more").unwrap();
        assert_eq!(later.backend().unwrap(), Some(Backend::File));
        assert_eq!(later.lookup(ONE).unwrap().unwrap().as_slice(), b"value");
        assert!(!host.tpm_file().exists());
        assert_eq!(fs::read_to_string(host.key_file()).unwrap(), key);
    }

    #[test]
    fn a_tpm_that_fails_does_not_send_the_key_to_a_file() {
        let host = Host::new();
        let items = host.items(MemoryTpm::failing(TpmFailure::Failed("0x922".into())));
        assert_eq!(
            text(items.store("one", ONE, b"value")),
            "the TPM did not seal a key for the encrypted file store: 0x922"
        );
        assert!(!host.secrets().exists(), "a refused write made the store");
        assert!(!host.key_file().exists());
        assert!(!host.tpm_file().exists());
    }

    #[test]
    fn a_key_file_that_is_open_or_holds_no_key_is_refused() {
        let host = Host::new();
        let items = host.no_tpm();
        items.store("one", ONE, b"value").unwrap();
        let key = host.key_file();
        set_mode(&key, 0o644);
        assert_eq!(
            text(items.lookup(ONE)),
            format!(
                "other users can read or write {key} (mode 0644), so the encrypted file store does not use it. Run `chmod 600 '{key}'`, then run the command again",
                key = key.display()
            )
        );

        set_mode(&key, 0o600);
        fs::write(&key, "# no key here\n").unwrap();
        let refusal = format!("{} holds no key of the encrypted file store", key.display());
        assert_eq!(text(items.lookup(ONE)), refusal);
        // A write makes no second key in its place.
        assert_eq!(text(items.store("two", TWO, b"v")), refusal);
    }

    #[test]
    fn a_key_made_by_another_process_first_is_the_one_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        assert!(write_new(&path, b"first").unwrap());
        assert!(!write_new(&path, b"second").unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
