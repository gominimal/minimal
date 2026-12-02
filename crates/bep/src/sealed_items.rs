//! Minimal's sealed store: items in files, each sealed under one key.
//!
//! A Linux host with no Secret Service, such as a server reached over SSH,
//! keeps its items here ([`HostItems`](crate::host_items::HostItems) decides
//! when). The store is a directory, `<data>/minimal/secrets`, that only its
//! user can enter. Each item is one file in it, which only that user can
//! read. The store refuses a directory or a file that belongs to another
//! user, or that group or other users can reach.
//!
//! **Items.** An item file holds the item's label and attributes in the
//! clear, as Secret Service keeps them, and the secret sealed with
//! AES-256-GCM under the store's key. Each write takes a new random nonce.
//! The label and the attributes are the associated data of the seal, so a
//! secret opens only under the label and attributes it was stored with. A
//! search reads the attributes alone and needs no key. A file is written
//! beside its name and then renamed, so a reader never sees half an item.
//!
//! **The key.** One key seals every item of the directory. A [`KeySource`]
//! holds it, and [`HostKeys`] is the one a host uses:
//!
//! * [`Backend::Tpm`]: the TPM seals the key ([`TpmSeal`]), and the sealed
//!   blob is the file [`TPM_KEY_FILE`]. Only that TPM opens it, so a copy
//!   of the directory opens nowhere else. The process that needs the key
//!   asks the TPM for it, so a program running as the user can ask too.
//! * [`Backend::File`]: the key is the file [`FILE_KEY_FILE`], in the
//!   clear. Nothing protects the items from whoever reads the user's files.
//!   A person chooses this backend with `[secrets] unprotected_key_file` in
//!   the client's `config.toml`. Without that setting the store refuses,
//!   and the refusal names the setting. Each process that uses it logs a
//!   warning.
//!
//! The backend is chosen when the key is made ([`decide`]). After that the
//! store uses the backend that holds the key, and never makes a second key.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::secret_items::{Cause, Items, Place};

/// The length of the store's key, in bytes.
pub const KEY_LEN: usize = 32;

/// The file that holds the key as the TPM sealed it.
pub const TPM_KEY_FILE: &str = "tpm-sealed.key";

/// The file that holds the key in the clear.
pub const FILE_KEY_FILE: &str = "unprotected.key";

/// The setting that chooses [`Backend::File`], in the `[secrets]` table of
/// the client's `config.toml`.
pub const FILE_KEY_SETTING: &str = "unprotected_key_file";

/// The extension of an item file.
const ITEM_EXTENSION: &str = "item";

/// The first bytes of the associated data of every seal.
const SEAL_CONTEXT: &[u8] = b"minimal sealed item v1";

/// The most an item file or a key file can hold. A file past it is not
/// read whole.
const FILE_MAX: u64 = 16 * 1024 * 1024;

/// The store's key.
pub type Key = Zeroizing<[u8; KEY_LEN]>;

/// What holds the store's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// The TPM seals the key.
    Tpm,
    /// A file holds the key in the clear.
    File,
}

impl Backend {
    /// The place of an item whose key this backend holds.
    #[must_use]
    pub const fn place(self) -> Place {
        match self {
            Self::Tpm => Place::SealedTpm,
            Self::File => Place::SealedFile,
        }
    }
}

/// Why [`decide`] chose no backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// No key is held, no TPM is usable, and the file backend is not
    /// chosen.
    NoTpm,
    /// A file holds the key, and the file backend is not chosen.
    FileNotChosen,
}

/// The backend for the store's key.
///
/// `held` is the backend that holds a key now. `tpm_usable` says whether
/// the TPM sealed a new key, and matters only while no key is held.
/// `file_chosen` is the `unprotected_key_file` setting.
///
/// A held key decides: the store never makes a second key, so a key in the
/// TPM is used through the TPM even when the file backend is chosen, and a
/// key in a file is used only while the file backend is chosen. With no key
/// held, the TPM takes the new key when it is usable, and the file takes it
/// only when the file backend is chosen.
///
/// # Errors
///
/// [`Refused`] when the only backend left is the file and it is not chosen.
pub const fn decide(
    held: Option<Backend>,
    tpm_usable: bool,
    file_chosen: bool,
) -> Result<Backend, Refused> {
    match (held, tpm_usable, file_chosen) {
        (Some(Backend::Tpm), _, _) | (None, true, _) => Ok(Backend::Tpm),
        (Some(Backend::File), _, true) | (None, false, true) => Ok(Backend::File),
        (Some(Backend::File), _, false) => Err(Refused::FileNotChosen),
        (None, false, false) => Err(Refused::NoTpm),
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
    /// Seals `key`, and gives the blob that [`unseal`](TpmSeal::unseal)
    /// opens on this TPM alone.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::Absent`] when this process has no TPM to use.
    fn seal(&self, key: &[u8; KEY_LEN]) -> Result<Vec<u8>, TpmFailure>;

    /// The key in `blob`.
    ///
    /// # Errors
    ///
    /// When the TPM does not open the blob.
    fn unseal(&self, blob: &[u8]) -> Result<Key, TpmFailure>;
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
    /// [`Cause::NoStore`] when a file holds the key and the file backend is
    /// not chosen. [`Cause::Sealed`] when the key is not read.
    fn open(&self) -> Result<Option<(Key, Backend)>, Cause>;

    /// The held key, or a new one in the backend that [`decide`] chooses.
    ///
    /// # Errors
    ///
    /// As [`open`](KeySource::open), and [`Cause::NoStore`] when no backend
    /// may take a new key.
    fn open_or_create(&self) -> Result<(Key, Backend), Cause>;
}

/// The key of a host's store: sealed by the TPM, or in a file when the
/// client configuration chooses that.
#[derive(Debug, Clone)]
pub struct HostKeys<T> {
    dir: PathBuf,
    tpm: T,
    config: PathBuf,
}

impl<T: TpmSeal> HostKeys<T> {
    /// The key of the store in `dir`, sealed by `tpm`. The client
    /// configuration at `config` holds the `unprotected_key_file` setting.
    pub fn new(dir: PathBuf, tpm: T, config: PathBuf) -> Self {
        Self { dir, tpm, config }
    }

    fn tpm_file(&self) -> PathBuf {
        self.dir.join(TPM_KEY_FILE)
    }

    fn key_file(&self) -> PathBuf {
        self.dir.join(FILE_KEY_FILE)
    }

    /// Whether the client configuration chooses the file backend. A missing
    /// file chooses nothing.
    fn file_chosen(&self) -> Result<bool, Cause> {
        client_config::config::read_config_or_default(&self.config)
            .map(|config| config.secrets.unprotected_key_file)
            .map_err(|err| {
                Cause::Sealed(format!(
                    "Minimal did not read its `{FILE_KEY_SETTING}` setting: {err}"
                ))
            })
    }

    /// The sentences that name the setting and what it gives up.
    fn setting_step(&self) -> String {
        format!(
            "set `{FILE_KEY_SETTING} = true` under `[secrets]` in {}, then run the command again. With that setting, nothing protects those secrets from a program running as your user, or from anyone who reads your files or a copy of them",
            self.config.display()
        )
    }

    fn refuse_new(&self, tpm: &str) -> Cause {
        Cause::NoStore(format!(
            "{tpm}, so Minimal has no protected place to keep its secrets. To keep them in files that only your user can read, under a key in a file beside them, {}",
            self.setting_step()
        ))
    }

    fn refuse_file(&self) -> Cause {
        Cause::NoStore(format!(
            "Minimal's secrets on this host are under a key in an unprotected file, {}, and `{FILE_KEY_SETTING}` is not set. To use them, {}",
            self.key_file().display(),
            self.setting_step()
        ))
    }

    fn open_tpm(&self) -> Result<(Key, Backend), Cause> {
        let path = self.tpm_file();
        let blob = read_private(&path)?.ok_or_else(|| gone(&path))?;
        match self.tpm.unseal(&blob) {
            Ok(key) => Ok((key, Backend::Tpm)),
            Err(TpmFailure::Absent(why)) => Err(Cause::Sealed(format!(
                "{why}, and the TPM seals the key of Minimal's sealed store, {}. The key is kept",
                path.display()
            ))),
            Err(TpmFailure::Failed(why)) => Err(Cause::Sealed(format!(
                "the TPM did not unseal the key of Minimal's sealed store, {}: {why}. The key is kept",
                path.display()
            ))),
        }
    }

    fn open_file(&self) -> Result<(Key, Backend), Cause> {
        // Once for each process: one command opens the key several times.
        static WARNED: std::sync::Once = std::sync::Once::new();
        let path = self.key_file();
        let bytes = Zeroizing::new(read_private(&path)?.ok_or_else(|| gone(&path))?);
        let key: [u8; KEY_LEN] = bytes.as_slice().try_into().ok().ok_or_else(|| {
            Cause::Sealed(format!(
                "{} is not a key of Minimal's sealed store",
                path.display()
            ))
        })?;
        WARNED.call_once(|| {
            tracing::warn!(
                key = %path.display(),
                setting = FILE_KEY_SETTING,
                "Minimal's sealed store used its key from an unprotected file: nothing protects its secrets at rest"
            );
        });
        Ok((Zeroizing::new(key), Backend::File))
    }

    fn open_held(&self, held: Backend) -> Result<(Key, Backend), Cause> {
        // Only a key in a file needs the setting, so a key in the TPM
        // opens whatever the configuration file holds.
        let file_chosen = held == Backend::File && self.file_chosen()?;
        match decide(Some(held), false, file_chosen) {
            Ok(Backend::Tpm) => self.open_tpm(),
            Ok(Backend::File) => self.open_file(),
            Err(_) => Err(self.refuse_file()),
        }
    }
}

fn gone(path: &Path) -> Cause {
    Cause::Sealed(format!(
        "{} was removed while Minimal's sealed store read it",
        path.display()
    ))
}

impl<T: TpmSeal> KeySource for HostKeys<T> {
    fn held(&self) -> Result<Option<Backend>, Cause> {
        if !check_dir(&self.dir)? {
            return Ok(None);
        }
        // A key that the TPM seals is used before a key in a file, so a
        // file that someone adds beside it changes nothing.
        for (path, backend) in [
            (self.tpm_file(), Backend::Tpm),
            (self.key_file(), Backend::File),
        ] {
            match fs::symlink_metadata(&path) {
                Ok(_) => return Ok(Some(backend)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(io_cause("read", &path, &err)),
            }
        }
        Ok(None)
    }

    fn open(&self) -> Result<Option<(Key, Backend)>, Cause> {
        self.held()?.map(|held| self.open_held(held)).transpose()
    }

    fn open_or_create(&self) -> Result<(Key, Backend), Cause> {
        if let Some(held) = self.held()? {
            return self.open_held(held);
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(key.as_mut())
            .map_err(|err| Cause::Sealed(format!("the random source failed: {err}")))?;
        let (sealed, absent) = match self.tpm.seal(&key) {
            Ok(blob) => (Some(blob), String::new()),
            Err(TpmFailure::Absent(why)) => (None, why),
            // A TPM that is there and fails can work at the next call, so
            // the key does not go to a file in its place.
            Err(TpmFailure::Failed(why)) => {
                return Err(Cause::Sealed(format!(
                    "the TPM did not seal a key for Minimal's sealed store: {why}"
                )));
            }
        };
        let file_chosen = sealed.is_none() && self.file_chosen()?;
        let Ok(backend) = decide(None, sealed.is_some(), file_chosen) else {
            return Err(self.refuse_new(&absent));
        };
        make_dir(&self.dir)?;
        let (path, bytes) = match (backend, &sealed) {
            (Backend::Tpm, Some(blob)) => (self.tpm_file(), blob.as_slice()),
            _ => (self.key_file(), key.as_slice()),
        };
        if write_new(&path, bytes)? {
            tracing::info!(key = %path.display(), "made the key of Minimal's sealed store");
        }
        // Another process can have made the key first. Then that key is
        // the store's, and this one is dropped.
        match self.held()? {
            Some(held) => self.open_held(held),
            None => Err(gone(&path)),
        }
    }
}

/// The items of one store directory, sealed under the key that `K` holds.
#[derive(Debug, Clone)]
pub struct SealedItems<K> {
    dir: PathBuf,
    keys: K,
}

/// One item file, as it is on disk.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemFile {
    version: u32,
    label: String,
    attributes: BTreeMap<String, String>,
    /// The nonce of the seal, in base64.
    nonce: String,
    /// The sealed secret with its tag, in base64.
    sealed: String,
}

impl ItemFile {
    fn matches(&self, attributes: &[(&str, &str)]) -> bool {
        attributes
            .iter()
            .all(|(key, value)| self.attributes.get(*key).is_some_and(|held| held == value))
    }
}

fn sized(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The associated data of an item's seal: its label and its attributes, in
/// order, each with its length.
fn associated(label: &str, attributes: &BTreeMap<String, String>) -> Vec<u8> {
    let mut out = SEAL_CONTEXT.to_vec();
    sized(&mut out, label.as_bytes());
    out.extend_from_slice(&(attributes.len() as u64).to_be_bytes());
    for (key, value) in attributes {
        sized(&mut out, key.as_bytes());
        sized(&mut out, value.as_bytes());
    }
    out
}

/// The file name of the item with exactly `attributes`.
fn item_name(attributes: &BTreeMap<String, String>) -> String {
    let digest = Sha256::digest(associated("", attributes));
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{hex}.{ITEM_EXTENSION}")
}

fn damaged(path: &Path) -> Cause {
    Cause::Sealed(format!(
        "{} is not an item of Minimal's sealed store",
        path.display()
    ))
}

fn cipher(key: &Key) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key.as_ref()).expect("the key is an AES-256 key")
}

impl<K: KeySource> SealedItems<K> {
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
    /// in, so the refusal comes first.
    ///
    /// # Errors
    ///
    /// As [`KeySource::open_or_create`].
    pub fn ready(&self) -> Result<Backend, Cause> {
        self.keys.open_or_create().map(|(_, backend)| backend)
    }

    /// Every item under `attributes`, with its path, in the order of the
    /// file names.
    fn matching(&self, attributes: &[(&str, &str)]) -> Result<Vec<(PathBuf, ItemFile)>, Cause> {
        if !check_dir(&self.dir)? {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&self.dir).map_err(|err| io_cause("list", &self.dir, &err))?;
        let mut paths = Vec::new();
        for entry in entries {
            let path = entry
                .map_err(|err| io_cause("list", &self.dir, &err))?
                .path();
            if path.extension().is_some_and(|ext| ext == ITEM_EXTENSION) {
                paths.push(path);
            }
        }
        paths.sort();
        let mut found = Vec::new();
        for path in paths {
            // An item that another process removed since the listing.
            let Some(bytes) = read_private(&path)? else {
                continue;
            };
            let item: ItemFile = serde_json::from_slice(&bytes).map_err(|err| {
                tracing::debug!(file = %path.display(), error = %err, "a file of the sealed store is not an item");
                damaged(&path)
            })?;
            let named = path.file_name().and_then(|name| name.to_str());
            if item.version != 1 || named != Some(item_name(&item.attributes).as_str()) {
                return Err(damaged(&path));
            }
            if item.matches(attributes) {
                found.push((path, item));
            }
        }
        Ok(found)
    }

    fn unseal(key: &Key, path: &Path, item: &ItemFile) -> Result<Zeroizing<Vec<u8>>, Cause> {
        let decode = |text: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .ok()
                .ok_or_else(|| damaged(path))
        };
        let nonce: [u8; 12] = decode(&item.nonce)?
            .try_into()
            .ok()
            .ok_or_else(|| damaged(path))?;
        let sealed = decode(&item.sealed)?;
        cipher(key)
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &sealed,
                    aad: &associated(&item.label, &item.attributes),
                },
            )
            .map(Zeroizing::new)
            .ok()
            .ok_or_else(|| {
                Cause::Sealed(format!(
                    "{} does not open under the key of Minimal's sealed store: the file was changed, or it was sealed under another key",
                    path.display()
                ))
            })
    }
}

impl<K: KeySource> Items for SealedItems<K> {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        let found = self.matching(attributes)?;
        let Some((path, item)) = found.first() else {
            return Ok(None);
        };
        let Some((key, _)) = self.keys.open()? else {
            return Err(Cause::Sealed(format!(
                "Minimal's sealed store, {}, holds items and no key that opens them",
                self.dir.display()
            )));
        };
        Self::unseal(&key, path, item).map(Some)
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        let (key, _) = self.keys.open_or_create()?;
        make_dir(&self.dir)?;
        let held: BTreeMap<String, String> = attributes
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce)
            .map_err(|err| Cause::Sealed(format!("the random source failed: {err}")))?;
        let sealed = cipher(&key)
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: secret,
                    aad: &associated(label, &held),
                },
            )
            .ok()
            .ok_or_else(|| Cause::Sealed("the secret was not sealed".into()))?;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let path = self.dir.join(item_name(&held));
        let item = ItemFile {
            version: 1,
            label: label.to_owned(),
            attributes: held,
            nonce: encode(&nonce),
            sealed: encode(&sealed),
        };
        let bytes = serde_json::to_vec(&item)
            .map_err(|err| Cause::Sealed(format!("the item was not encoded: {err}")))?;
        // The new item is in place before an item it replaces goes, so a
        // failure leaves one of them.
        write_private(&path, &bytes)?;
        for (other, _) in self.matching(attributes)? {
            if other != path {
                remove(&other)?;
            }
        }
        Ok(())
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        let found = self.matching(attributes)?;
        for (path, _) in &found {
            remove(path)?;
        }
        Ok(found.len())
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        let mut values: Vec<String> = self
            .matching(attributes)?
            .into_iter()
            .filter_map(|(_, mut item)| item.attributes.remove(key))
            .collect();
        values.sort();
        Ok(values)
    }

    fn place(&self, attributes: &[(&str, &str)]) -> Result<Option<Place>, Cause> {
        if self.matching(attributes)?.is_empty() {
            return Ok(None);
        }
        Ok(self.keys.held()?.map(Backend::place))
    }
}

fn io_cause(action: &str, path: &Path, err: &io::Error) -> Cause {
    Cause::Sealed(format!(
        "Minimal's sealed store did not {action} {}: {err}",
        path.display()
    ))
}

fn euid() -> u32 {
    // SAFETY: `geteuid` takes no argument, reads process state and cannot
    // fail.
    unsafe { libc::geteuid() }
}

/// Refuses a file or directory of the store that belongs to another user,
/// or that group or other users can reach.
fn check_private(path: &Path, meta: &fs::Metadata) -> Result<(), Cause> {
    if meta.uid() != euid() {
        return Err(Cause::Sealed(format!(
            "{} belongs to user id {} and not to this user, so Minimal's sealed store does not use it",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(Cause::Sealed(format!(
            "other users can reach {} (mode {mode:04o}), so Minimal's sealed store does not use it. Run `chmod go-rwx {}`",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

/// Whether the store's directory is there. A directory that is there is
/// checked.
fn check_dir(dir: &Path) -> Result<bool, Cause> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(io_cause("read", dir, &err)),
    };
    if !meta.is_dir() {
        return Err(Cause::Sealed(format!(
            "{} is not a directory, so Minimal's sealed store does not use it",
            dir.display()
        )));
    }
    check_private(dir, &meta).map(|()| true)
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
        return Err(Cause::Sealed(format!(
            "{} is not a regular file, so Minimal's sealed store does not use it",
            path.display()
        )));
    }
    check_private(path, &meta)?;
    let mut bytes = Vec::new();
    file.take(FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| io_cause("read", path, &err))?;
    if bytes.len() as u64 > FILE_MAX {
        return Err(Cause::Sealed(format!(
            "{} holds more than {FILE_MAX} bytes, so Minimal's sealed store does not read it",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

/// A number that no other temporary file of this process carries.
static TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// Removes a temporary file that a write leaves. A file that stays is as
/// private as the file it was for, and no read uses it, so a failure is
/// for the log alone.
fn discard(tmp: &Path) {
    if let Err(err) = fs::remove_file(tmp) {
        tracing::debug!(file = %tmp.display(), error = %err, "a temporary file of the sealed store stays");
    }
}

/// Writes `bytes` to a new file beside `path` that only its user can read.
fn write_temporary(path: &Path, bytes: &[u8]) -> Result<PathBuf, Cause> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(
        ".tmp-{}-{}",
        std::process::id(),
        TEMPORARY.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = PathBuf::from(name);
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    match written {
        Ok(()) => Ok(tmp),
        Err(err) => {
            discard(&tmp);
            Err(io_cause("write", path, &err))
        }
    }
}

/// Puts `bytes` at `path`, in place of any file there, through a file
/// beside it, so a reader never sees half a file.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), Cause> {
    let tmp = write_temporary(path, bytes)?;
    fs::rename(&tmp, path).map_err(|err| {
        discard(&tmp);
        io_cause("write", path, &err)
    })
}

/// Puts `bytes` at `path` unless a file is there. `false` when one is, and
/// that file is left as it was.
fn write_new(path: &Path, bytes: &[u8]) -> Result<bool, Cause> {
    let tmp = write_temporary(path, bytes)?;
    // A hard link fails when the name is taken, where a rename replaces.
    let linked = fs::hard_link(&tmp, path);
    discard(&tmp);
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

/// A key source and a TPM held in memory, for tests.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::{Arc, Mutex};

    use super::{Backend, Cause, KEY_LEN, Key, KeySource, TpmFailure, TpmSeal};
    use zeroize::Zeroizing;

    /// A key source that holds its key in memory.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct MemoryKeys {
        key: Arc<Mutex<Option<[u8; KEY_LEN]>>>,
    }

    impl MemoryKeys {
        /// A source that holds `key`.
        pub(crate) fn holding(key: [u8; KEY_LEN]) -> Self {
            Self {
                key: Arc::new(Mutex::new(Some(key))),
            }
        }
    }

    impl KeySource for MemoryKeys {
        fn held(&self) -> Result<Option<Backend>, Cause> {
            Ok(self
                .key
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .map(|_| Backend::Tpm))
        }

        fn open(&self) -> Result<Option<(Key, Backend)>, Cause> {
            Ok(self
                .key
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .map(|key| (Zeroizing::new(key), Backend::Tpm)))
        }

        fn open_or_create(&self) -> Result<(Key, Backend), Cause> {
            let key = *self
                .key
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_or_insert([7u8; KEY_LEN]);
            Ok((Zeroizing::new(key), Backend::Tpm))
        }
    }

    /// A TPM in memory. Its blob is the key under a mask, so only a TPM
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
        fn seal(&self, key: &[u8; KEY_LEN]) -> Result<Vec<u8>, TpmFailure> {
            match &self.failure {
                Some(failure) => Err(failure.clone()),
                None => Ok(key.iter().map(|byte| byte ^ self.mask).collect()),
            }
        }

        fn unseal(&self, blob: &[u8]) -> Result<Key, TpmFailure> {
            if let Some(failure) = &self.failure {
                return Err(failure.clone());
            }
            let bytes: Vec<u8> = blob.iter().map(|byte| byte ^ self.mask).collect();
            bytes
                .try_into()
                .map(Zeroizing::new)
                .ok()
                .ok_or_else(|| TpmFailure::Failed("the blob is not a sealed key".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::testing::{MemoryKeys, MemoryTpm};
    use super::*;

    const NO_TPM: &str = "This host has no TPM device at /dev/tpmrm0";

    fn store() -> (tempfile::TempDir, SealedItems<MemoryKeys>) {
        let dir = tempfile::tempdir().unwrap();
        let items = SealedItems::new(dir.path().join("secrets"), MemoryKeys::default());
        (dir, items)
    }

    fn item_files(dir: &Path) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == ITEM_EXTENSION))
            .collect();
        files.sort();
        files
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn sealed_detail(result: Result<impl std::fmt::Debug, Cause>) -> String {
        match result {
            Err(Cause::Sealed(detail)) => detail,
            other => panic!("not a sealed store failure: {other:?}"),
        }
    }

    #[test]
    fn an_item_is_sealed_in_a_file_only_its_user_can_read() {
        let (_dir, items) = store();
        assert_eq!(items.lookup(&[("service", "a")]).unwrap(), None);
        assert_eq!(items.clear(&[("service", "a")]).unwrap(), 0);
        assert!(!items.dir().exists(), "a read made the directory");

        items
            .store("A label", &[("service", "a")], b"the secret value")
            .unwrap();
        assert_eq!(
            items
                .lookup(&[("service", "a")])
                .unwrap()
                .unwrap()
                .as_slice(),
            b"the secret value"
        );
        assert_eq!(mode(items.dir()), 0o700);
        let files = item_files(items.dir());
        assert_eq!(files.len(), 1);
        assert_eq!(mode(&files[0]), 0o600);
        let on_disk = fs::read(&files[0]).unwrap();
        assert!(
            !on_disk
                .windows(b"the secret value".len())
                .any(|window| window == b"the secret value"),
            "the file holds the secret in the clear"
        );
        // Nothing but the item is left in the directory.
        assert_eq!(fs::read_dir(items.dir()).unwrap().count(), 1);
    }

    #[test]
    fn each_write_takes_a_new_nonce() {
        let (_dir, items) = store();
        let nonce = |items: &SealedItems<MemoryKeys>| {
            let file = &item_files(items.dir())[0];
            let item: ItemFile = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
            (item.nonce, item.sealed)
        };
        items.store("l", &[("service", "a")], b"same").unwrap();
        let first = nonce(&items);
        items.store("l", &[("service", "a")], b"same").unwrap();
        let second = nonce(&items);
        assert_ne!(first.0, second.0);
        assert_ne!(first.1, second.1);
    }

    #[test]
    fn items_match_replace_and_clear_as_secret_service_does() {
        let (_dir, items) = store();
        items
            .store("one", &[("service", "s"), ("id", "one")], b"1")
            .unwrap();
        items
            .store("two", &[("service", "s"), ("id", "two")], b"2")
            .unwrap();
        items.store("other", &[("service", "t")], b"3").unwrap();

        // A search matches every item that carries the attributes.
        assert_eq!(
            items.attribute_values(&[("service", "s")], "id").unwrap(),
            ["one", "two"]
        );
        assert_eq!(
            items
                .lookup(&[("service", "s"), ("id", "two")])
                .unwrap()
                .unwrap()
                .as_slice(),
            b"2"
        );
        assert_eq!(items.lookup(&[("service", "none")]).unwrap(), None);
        assert_eq!(
            items.place(&[("service", "t")]).unwrap(),
            Some(Place::SealedTpm)
        );
        assert_eq!(items.place(&[("service", "none")]).unwrap(), None);

        // A store replaces the item with the same attributes in place.
        items
            .store("one", &[("service", "s"), ("id", "one")], b"new")
            .unwrap();
        assert_eq!(item_files(items.dir()).len(), 3);
        assert_eq!(
            items
                .lookup(&[("service", "s"), ("id", "one")])
                .unwrap()
                .unwrap()
                .as_slice(),
            b"new"
        );

        // A store replaces every item that carries its attributes, and
        // the new item carries these alone.
        items.store("all", &[("service", "s")], b"all").unwrap();
        assert_eq!(item_files(items.dir()).len(), 2);
        assert_eq!(
            items.attribute_values(&[("service", "s")], "id").unwrap(),
            [""; 0]
        );
        assert_eq!(
            items
                .lookup(&[("service", "s")])
                .unwrap()
                .unwrap()
                .as_slice(),
            b"all"
        );

        assert_eq!(items.clear(&[("service", "s")]).unwrap(), 1);
        assert_eq!(items.clear(&[("service", "s")]).unwrap(), 0);
        assert_eq!(items.lookup(&[("service", "s")]).unwrap(), None);
        assert_eq!(
            items
                .lookup(&[("service", "t")])
                .unwrap()
                .unwrap()
                .as_slice(),
            b"3"
        );
    }

    #[test]
    fn a_changed_byte_of_the_sealed_secret_fails_the_read() {
        let (_dir, items) = store();
        items.store("l", &[("service", "a")], b"value").unwrap();
        let file = item_files(items.dir()).remove(0);
        let mut item: ItemFile = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        let mut sealed = base64::engine::general_purpose::STANDARD
            .decode(&item.sealed)
            .unwrap();
        sealed[0] ^= 1;
        item.sealed = base64::engine::general_purpose::STANDARD.encode(&sealed);
        fs::write(&file, serde_json::to_vec(&item).unwrap()).unwrap();

        let detail = sealed_detail(items.lookup(&[("service", "a")]));
        assert!(
            detail.ends_with(
                "does not open under the key of Minimal's sealed store: the file was changed, or it was sealed under another key"
            ),
            "{detail}"
        );
    }

    #[test]
    fn a_secret_does_not_open_under_another_label_or_attributes() {
        let (_dir, items) = store();
        items.store("l", &[("service", "a")], b"value").unwrap();
        let file = item_files(items.dir()).remove(0);
        let original = fs::read(&file).unwrap();

        // Another label.
        let mut item: ItemFile = serde_json::from_slice(&original).unwrap();
        item.label = "another".into();
        fs::write(&file, serde_json::to_vec(&item).unwrap()).unwrap();
        let detail = sealed_detail(items.lookup(&[("service", "a")]));
        assert!(detail.contains("does not open under the key"), "{detail}");

        // The sealed secret of one item under the attributes of another,
        // in the file that those attributes name.
        let mut item: ItemFile = serde_json::from_slice(&original).unwrap();
        item.attributes = BTreeMap::from([("service".to_owned(), "b".to_owned())]);
        let moved = items.dir().join(item_name(&item.attributes));
        fs::remove_file(&file).unwrap();
        fs::write(&moved, serde_json::to_vec(&item).unwrap()).unwrap();
        fs::set_permissions(&moved, fs::Permissions::from_mode(0o600)).unwrap();
        let detail = sealed_detail(items.lookup(&[("service", "b")]));
        assert!(detail.contains("does not open under the key"), "{detail}");
    }

    #[test]
    fn an_item_under_another_key_does_not_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secrets");
        let first = SealedItems::new(path.clone(), MemoryKeys::holding([1; KEY_LEN]));
        first.store("l", &[("service", "a")], b"value").unwrap();
        let second = SealedItems::new(path, MemoryKeys::holding([2; KEY_LEN]));
        let detail = sealed_detail(second.lookup(&[("service", "a")]));
        assert!(detail.contains("sealed under another key"), "{detail}");
    }

    #[test]
    fn a_file_that_is_not_an_item_is_refused_by_name() {
        let (_dir, items) = store();
        items.store("l", &[("service", "a")], b"value").unwrap();
        let file = item_files(items.dir()).remove(0);

        // An item in a file that its attributes do not name.
        let renamed = items.dir().join(format!("{}.item", "0".repeat(64)));
        fs::rename(&file, &renamed).unwrap();
        let detail = sealed_detail(items.attribute_values(&[], "service"));
        assert_eq!(
            detail,
            format!(
                "{} is not an item of Minimal's sealed store",
                renamed.display()
            )
        );

        fs::write(&renamed, b"not json").unwrap();
        let detail = sealed_detail(items.clear(&[("service", "a")]));
        assert!(
            detail.ends_with("is not an item of Minimal's sealed store"),
            "{detail}"
        );
        assert!(renamed.exists(), "a refused clear removed a file");
    }

    #[test]
    fn a_directory_or_file_that_others_can_reach_is_refused() {
        let (_dir, items) = store();
        items.store("l", &[("service", "a")], b"value").unwrap();
        let file = item_files(items.dir()).remove(0);

        for open in [0o640, 0o604, 0o660, 0o644] {
            fs::set_permissions(&file, fs::Permissions::from_mode(open)).unwrap();
            let detail = sealed_detail(items.lookup(&[("service", "a")]));
            assert_eq!(
                detail,
                format!(
                    "other users can reach {file} (mode {open:04o}), so Minimal's sealed store does not use it. Run `chmod go-rwx {file}`",
                    file = file.display()
                )
            );
        }
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();

        for open in [0o750, 0o705, 0o755] {
            fs::set_permissions(items.dir(), fs::Permissions::from_mode(open)).unwrap();
            for result in [
                items.lookup(&[("service", "a")]).map(|_| ()),
                items.store("l", &[("service", "b")], b"v"),
                items.clear(&[("service", "a")]).map(|_| ()),
                items.attribute_values(&[], "service").map(|_| ()),
            ] {
                let detail = sealed_detail(result);
                assert!(
                    detail.starts_with(&format!(
                        "other users can reach {} (mode {open:04o})",
                        items.dir().display()
                    )),
                    "{detail}"
                );
            }
        }
        fs::set_permissions(items.dir(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(items.lookup(&[("service", "a")]).unwrap().is_some());
    }

    #[test]
    fn a_file_or_directory_of_another_user_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let meta = fs::metadata(dir.path()).unwrap();
        check_private(dir.path(), &meta).expect("this user's own directory");

        // No test can make a file of another user without root, so the
        // check runs against the metadata of a file that root owns.
        let root = Path::new("/");
        let meta = fs::metadata(root).unwrap();
        if meta.uid() == euid() {
            return;
        }
        let detail = sealed_detail(check_private(root, &meta));
        assert_eq!(
            detail,
            format!(
                "/ belongs to user id {} and not to this user, so Minimal's sealed store does not use it",
                meta.uid()
            )
        );
    }

    #[test]
    fn a_symbolic_link_in_place_of_an_item_is_refused() {
        let (dir, items) = store();
        items.store("l", &[("service", "a")], b"value").unwrap();
        let file = item_files(items.dir()).remove(0);
        let elsewhere = dir.path().join("elsewhere");
        fs::rename(&file, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        sealed_detail(items.lookup(&[("service", "a")]));

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(items.dir(), &link).unwrap();
        let linked = SealedItems::new(link.clone(), MemoryKeys::default());
        let detail = sealed_detail(linked.lookup(&[("service", "a")]));
        assert_eq!(
            detail,
            format!(
                "{} is not a directory, so Minimal's sealed store does not use it",
                link.display()
            )
        );
    }

    #[test]
    fn items_with_no_key_that_opens_them_are_an_error() {
        let (_dir, items) = store();
        items.store("l", &[("service", "a")], b"value").unwrap();
        let keyless = SealedItems::new(items.dir().to_path_buf(), MemoryKeys::default());
        let detail = sealed_detail(keyless.lookup(&[("service", "a")]));
        assert!(
            detail.ends_with("holds items and no key that opens them"),
            "{detail}"
        );
        // A search and a removal need no key.
        assert_eq!(
            keyless.attribute_values(&[], "service").unwrap(),
            ["a".to_owned()]
        );
        assert_eq!(keyless.clear(&[("service", "a")]).unwrap(), 1);
    }

    // Every row of the table: the held key, whether the TPM is usable, and
    // whether the file backend is chosen.
    #[test]
    fn the_backend_follows_the_held_key_then_the_tpm_then_the_setting() {
        use Backend::{File, Tpm};
        let rows = [
            (None, true, false, Ok(Tpm)),
            (None, true, true, Ok(Tpm)),
            (None, false, true, Ok(File)),
            (None, false, false, Err(Refused::NoTpm)),
            (Some(Tpm), true, false, Ok(Tpm)),
            (Some(Tpm), true, true, Ok(Tpm)),
            (Some(Tpm), false, false, Ok(Tpm)),
            (Some(Tpm), false, true, Ok(Tpm)),
            (Some(File), false, true, Ok(File)),
            (Some(File), true, true, Ok(File)),
            (Some(File), false, false, Err(Refused::FileNotChosen)),
            (Some(File), true, false, Err(Refused::FileNotChosen)),
        ];
        for (held, tpm_usable, file_chosen, backend) in rows {
            assert_eq!(
                decide(held, tpm_usable, file_chosen),
                backend,
                "held {held:?}, TPM usable {tpm_usable}, file chosen {file_chosen}"
            );
        }
    }

    /// A host: a store directory, a client configuration, and a TPM.
    struct Host {
        dir: tempfile::TempDir,
    }

    impl Host {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn secrets(&self) -> PathBuf {
            self.dir.path().join("secrets")
        }

        fn config(&self) -> PathBuf {
            self.dir.path().join("config.toml")
        }

        fn choose_file(&self, chosen: bool) {
            fs::write(
                self.config(),
                format!("[secrets]\n{FILE_KEY_SETTING} = {chosen}\n"),
            )
            .unwrap();
        }

        fn items(&self, tpm: MemoryTpm) -> SealedItems<HostKeys<MemoryTpm>> {
            SealedItems::new(
                self.secrets(),
                HostKeys::new(self.secrets(), tpm, self.config()),
            )
        }

        fn no_tpm(&self) -> SealedItems<HostKeys<MemoryTpm>> {
            self.items(MemoryTpm::failing(TpmFailure::Absent(NO_TPM.into())))
        }
    }

    #[test]
    fn a_usable_tpm_seals_the_key_and_no_file_holds_it_in_the_clear() {
        let host = Host::new();
        let items = host.items(MemoryTpm::usable());
        assert_eq!(items.backend().unwrap(), None);
        items.store("l", &[("service", "a")], b"value").unwrap();

        assert_eq!(items.backend().unwrap(), Some(Backend::Tpm));
        assert_eq!(
            items.place(&[("service", "a")]).unwrap(),
            Some(Place::SealedTpm)
        );
        assert_eq!(mode(&host.secrets().join(TPM_KEY_FILE)), 0o600);
        assert!(!host.secrets().join(FILE_KEY_FILE).exists());

        // A later process reads the item through the TPM, and makes no
        // second key.
        let blob = fs::read(host.secrets().join(TPM_KEY_FILE)).unwrap();
        let again = host.items(MemoryTpm::usable());
        assert_eq!(
            again
                .lookup(&[("service", "a")])
                .unwrap()
                .unwrap()
                .as_slice(),
            b"value"
        );
        again.store("l", &[("service", "b")], b"more").unwrap();
        assert_eq!(fs::read(host.secrets().join(TPM_KEY_FILE)).unwrap(), blob);

        // The file backend, chosen later, does not move the key.
        host.choose_file(true);
        again.store("l", &[("service", "c")], b"more").unwrap();
        assert_eq!(again.backend().unwrap(), Some(Backend::Tpm));
        assert!(!host.secrets().join(FILE_KEY_FILE).exists());
    }

    #[test]
    fn a_copy_of_the_store_does_not_open_on_another_tpm() {
        let host = Host::new();
        host.items(MemoryTpm::usable())
            .store("l", &[("service", "a")], b"value")
            .unwrap();
        let other = MemoryTpm {
            mask: 0x33,
            failure: None,
        };
        let detail = sealed_detail(host.items(other).lookup(&[("service", "a")]));
        assert!(detail.contains("sealed under another key"), "{detail}");
    }

    #[test]
    fn a_tpm_sealed_key_is_kept_when_the_tpm_does_not_open_it() {
        let host = Host::new();
        host.items(MemoryTpm::usable())
            .store("l", &[("service", "a")], b"value")
            .unwrap();
        // The file backend is chosen, and still takes no key.
        host.choose_file(true);
        let key = host.secrets().join(TPM_KEY_FILE);

        let gone = host.no_tpm();
        let detail = sealed_detail(gone.lookup(&[("service", "a")]));
        assert_eq!(
            detail,
            format!(
                "{NO_TPM}, and the TPM seals the key of Minimal's sealed store, {}. The key is kept",
                key.display()
            )
        );
        let detail = sealed_detail(gone.store("l", &[("service", "b")], b"v"));
        assert!(detail.ends_with("The key is kept"), "{detail}");

        let failed = host.items(MemoryTpm::failing(TpmFailure::Failed("0x9a2".into())));
        let detail = sealed_detail(failed.lookup(&[("service", "a")]));
        assert_eq!(
            detail,
            format!(
                "the TPM did not unseal the key of Minimal's sealed store, {}: 0x9a2. The key is kept",
                key.display()
            )
        );
        assert!(key.exists());
        assert!(!host.secrets().join(FILE_KEY_FILE).exists());
    }

    #[test]
    fn no_tpm_and_no_setting_refuses_and_names_the_setting() {
        let host = Host::new();
        let items = host.no_tpm();
        // A read of a store that holds nothing refuses nothing.
        assert_eq!(items.lookup(&[("service", "a")]).unwrap(), None);

        let refusal = items
            .store("l", &[("service", "a")], b"value")
            .expect_err("no backend is chosen");
        assert_eq!(
            refusal,
            Cause::NoStore(format!(
                "This host has no TPM device at /dev/tpmrm0, so Minimal has no protected place to keep its secrets. To keep them in files that only your user can read, under a key in a file beside them, set `unprotected_key_file = true` under `[secrets]` in {}, then run the command again. With that setting, nothing protects those secrets from a program running as your user, or from anyone who reads your files or a copy of them",
                host.config().display()
            ))
        );
        assert!(!host.secrets().exists(), "a refused write made the store");

        // The setting written as false chooses nothing either.
        host.choose_file(false);
        assert!(matches!(
            items.store("l", &[("service", "a")], b"value"),
            Err(Cause::NoStore(_))
        ));
    }

    #[test]
    fn the_setting_puts_the_key_in_a_named_file_when_there_is_no_tpm() {
        let host = Host::new();
        host.choose_file(true);
        let items = host.no_tpm();
        items.store("l", &[("service", "a")], b"value").unwrap();

        let key = host.secrets().join(FILE_KEY_FILE);
        assert_eq!(key.file_name().unwrap(), "unprotected.key");
        assert_eq!(mode(&key), 0o600);
        assert_eq!(fs::read(&key).unwrap().len(), KEY_LEN);
        assert_eq!(items.backend().unwrap(), Some(Backend::File));
        assert_eq!(
            items.place(&[("service", "a")]).unwrap(),
            Some(Place::SealedFile)
        );
        assert_eq!(
            host.no_tpm()
                .lookup(&[("service", "a")])
                .unwrap()
                .unwrap()
                .as_slice(),
            b"value"
        );

        // With the setting off again, the held key is not used, and the
        // refusal names the key file and the setting.
        host.choose_file(false);
        let refusal = items
            .lookup(&[("service", "a")])
            .expect_err("the file backend is not chosen");
        assert_eq!(
            refusal,
            Cause::NoStore(format!(
                "Minimal's secrets on this host are under a key in an unprotected file, {}, and `unprotected_key_file` is not set. To use them, set `unprotected_key_file = true` under `[secrets]` in {}, then run the command again. With that setting, nothing protects those secrets from a program running as your user, or from anyone who reads your files or a copy of them",
                key.display(),
                host.config().display()
            ))
        );
        // A TPM that appears later does not take the key over.
        assert!(matches!(
            host.items(MemoryTpm::usable())
                .store("l", &[("service", "b")], b"v"),
            Err(Cause::NoStore(_))
        ));
        assert!(!host.secrets().join(TPM_KEY_FILE).exists());
    }

    #[test]
    fn a_tpm_that_fails_does_not_send_the_key_to_a_file() {
        let host = Host::new();
        host.choose_file(true);
        let items = host.items(MemoryTpm::failing(TpmFailure::Failed("0x922".into())));
        let detail = sealed_detail(items.store("l", &[("service", "a")], b"value"));
        assert_eq!(
            detail,
            "the TPM did not seal a key for Minimal's sealed store: 0x922"
        );
        assert!(!host.secrets().exists());
    }

    #[test]
    fn a_key_file_that_others_can_read_is_refused() {
        let host = Host::new();
        host.choose_file(true);
        let items = host.no_tpm();
        items.store("l", &[("service", "a")], b"value").unwrap();
        let key = host.secrets().join(FILE_KEY_FILE);
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        let detail = sealed_detail(items.lookup(&[("service", "a")]));
        assert!(
            detail.starts_with(&format!("other users can reach {}", key.display())),
            "{detail}"
        );
    }

    #[test]
    fn a_configuration_that_does_not_parse_is_an_error_and_not_a_choice() {
        let host = Host::new();
        fs::write(host.config(), "[secrets]\nunprotected_key_file = 3\n").unwrap();
        let detail = sealed_detail(host.no_tpm().store("l", &[("service", "a")], b"v"));
        assert!(
            detail.starts_with("Minimal did not read its `unprotected_key_file` setting: "),
            "{detail}"
        );
        assert!(!host.secrets().exists());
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
