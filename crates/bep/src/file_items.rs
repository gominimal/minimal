//! Minimal's encrypted file store: items in encrypted files, for a Linux
//! host with no Secret Service.
//!
//! A host with no Secret Service, such as a server reached over SSH, keeps
//! its items here ([`HostItems`](crate::host_items::HostItems) decides
//! when). [`FileItems`] keeps each item in one file of the directory
//! `<data>/minimal/secrets`.
//!
//! # The files
//!
//! An item's file name is the SHA-256 of its sorted attributes, in hex,
//! with `.item` after it. The hash has no key, so someone who guesses an
//! item's attributes can confirm from a file name that the item exists.
//! The file holds [`MAGIC`], a nonce, and the item encrypted with
//! AES-256-GCM under the store's key. Each write takes a new random nonce.
//! The plaintext is one line of JSON that holds the label and the
//! attributes, a line feed, and then the value as it was given, of any
//! bytes. So the label and the attributes are encrypted and authenticated
//! with the value, no file tells a secret's name, and a search decrypts
//! each file and needs the store's key.
//!
//! The directory has mode 0700 and each file 0600. A directory or a file
//! that another user owns, or that group or others can reach, is refused
//! and never read, and a symbolic link is not followed. A write goes to a
//! temporary file in the directory and is renamed over the item, so a
//! reader sees the old item or the new one. The directory is synced after
//! each change of a name in it.
//!
//! # The key
//!
//! One random key of 256 bits encrypts every item of the directory.
//! Whoever reads or writes an item holds that key, so a symmetric cipher
//! protects as well here as a public-key scheme would. A headless host has
//! nobody to type a passphrase, so the key is made on the first write and
//! kept beside the directory. A [`KeySource`] holds it, and [`HostKeys`]
//! is the one a host uses:
//!
//! * [`Backend::Tpm`]: the TPM seals the key ([`TpmSeal`]), and only the
//!   sealed blob is on disk, in [`TPM_KEY_FILE`]. Only that TPM opens it,
//!   so a copy of the home directory opens on no other machine. The
//!   process that needs the key asks the TPM for it, so a program running
//!   as the user can ask too.
//! * [`Backend::File`]: the key is in [`FILE_KEY_FILE`]. This protects an
//!   item file that leaves the host without the key file: a stray copy, or
//!   a backup of the directory alone. It does not protect against someone
//!   who reads the whole home directory, or a program that runs as the
//!   user: the key is there, and it decrypts every item. Each process that
//!   uses a key from the file logs one warning.
//!
//! The backend is chosen when the key is made ([`decide`]): the TPM when
//! it is usable, and otherwise the file. After that the store uses the
//! backend that holds the key, and never makes a second key. A key that
//! the TPM seals is never replaced by a key in a file, and a TPM that is
//! there and fails is an error. A host that gains a TPM later keeps its
//! key in the file. No key is made while item files are there without one,
//! since a new key would hide that those items are lost.
//!
//! Two programs share one store, `min` and the proxy. A key is made under
//! an exclusive lock on [`LOCK_FILE`], and the maker looks for a key again
//! once it holds the lock, so two programs that start on an empty store
//! make one key between them, whatever backend each would choose. Every
//! write takes the same lock and syncs the directory that holds the key
//! before it uses the key, so no write is acknowledged under a key whose
//! name a power loss could still take away.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::secret_items::{Cause, Items, Place};

/// The length of the store's key, in bytes.
pub const KEY_LEN: usize = 32;

/// The store's key.
pub type Key = Zeroizing<[u8; KEY_LEN]>;

/// What comes after the directory's path in the path of the file that
/// holds the key as the TPM sealed it.
pub const TPM_KEY_FILE: &str = "-key.tpm";

/// What comes after the directory's path in the path of the file that
/// holds the key itself.
pub const FILE_KEY_FILE: &str = "-key.txt";

/// What comes after the directory's path in the path of the file that a
/// program locks while it makes the key or writes an item. The file is
/// empty and is never removed.
pub const LOCK_FILE: &str = "-key.lock";

/// The most bytes a TPM seals in one data object: `MAX_SYM_DATA` of the
/// TPM 2.0 specification.
pub const SEALED_MAX: usize = 128;

/// The extension of an item's file.
const EXTENSION: &str = "item";

/// The first bytes of every item file, and the associated data of its
/// encryption.
pub const MAGIC: &[u8; 16] = b"minimal-item-v1\n";

/// The length of the nonce of an item's encryption.
const NONCE_LEN: usize = 12;

/// The length of the tag that AES-GCM puts after the ciphertext.
const TAG_LEN: usize = 16;

/// The first line of the file that holds the key itself.
const KEY_FILE_COMMENT: &str = "# The key of Minimal's encrypted file store.";

/// The most an item file or a key file can hold. A file past it is not
/// read whole, and a value that would make one is not written.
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
    /// This host has no TPM device. The text says why, as the first words
    /// of a sentence for a person.
    Absent(String),
    /// A TPM device is there, and this process's user cannot open it. The
    /// text says why, as the first words of a sentence for a person.
    Denied(String),
    /// The TPM's owner hierarchy has a password, which Minimal does not
    /// have ([`OWNER_PASSWORD`]).
    OwnerPassword,
    /// The TPM's persistent storage key that sealed the key is gone from
    /// its handle, or another key is there. The text says why, as the
    /// first words of a sentence for a person.
    Parent(String),
    /// A TPM is there and did not do it.
    Failed(String),
}

/// Why a TPM whose owner hierarchy has a password is not one Minimal uses,
/// as the first words of a sentence.
pub const OWNER_PASSWORD: &str =
    "The owner hierarchy of this host's TPM has a password, which Minimal does not have";

impl TpmFailure {
    /// Why this process has no TPM that it can use, or `None` for a TPM
    /// that is there and failed.
    #[must_use]
    pub fn unusable(&self) -> Option<&str> {
        match self {
            Self::Absent(why) | Self::Denied(why) => Some(why),
            Self::OwnerPassword => Some(OWNER_PASSWORD),
            Self::Parent(_) | Self::Failed(_) => None,
        }
    }

    /// Why the TPM did not seal or unseal, as words for a person.
    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::Absent(why) | Self::Denied(why) | Self::Parent(why) | Self::Failed(why) => why,
            Self::OwnerPassword => OWNER_PASSWORD,
        }
    }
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

/// The secret that a TPM unsealed, kept with the blob it came from.
pub type Unsealed = (Vec<u8>, Zeroizing<Vec<u8>>);

/// What a [`Keeping`] keeps, and whether its owner closed it.
#[derive(Default)]
pub struct KeptKey {
    unsealed: Option<Unsealed>,
    closed: bool,
}

impl std::fmt::Debug for KeptKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key.
        f.debug_struct("KeptKey")
            .field("kept", &self.unsealed.is_some())
            .field("closed", &self.closed)
            .finish()
    }
}

/// Where a [`Keeping`] keeps what the TPM unsealed.
pub type Kept = Arc<Mutex<KeptKey>>;

/// Zeroes the key in `kept`, and keeps nothing there again. A call that
/// holds the place already, and waits for its lock, finds it closed.
pub fn close(kept: &Kept) {
    let mut kept = kept.lock().unwrap_or_else(PoisonError::into_inner);
    kept.closed = true;
    kept.unsealed = None;
}

/// A TPM whose last unsealed secret can stay in memory, for a program
/// that runs long and reads the store at each request: the proxy.
///
/// With a place to keep it, the TPM unseals a blob once. A later
/// [`unseal`](TpmSeal::unseal) of the same bytes answers from memory and
/// sends the TPM nothing. The caller still reads the blob's file each
/// time, so a file that is replaced is unsealed again, and a file that is
/// removed is a store with no key at the next read. The secret is zeroed
/// when the place drops. With no place, every call goes to the TPM.
///
/// A `Keeping` holds the place weakly, and its owner closes it with
/// [`close`] before it drops it. After that every call goes to the TPM
/// again and nothing is kept, also for a call that held the place when it
/// closed, so no secret outlives the owner in a `Keeping` made before.
#[derive(Debug, Clone)]
pub struct Keeping<T> {
    tpm: T,
    kept: Option<Weak<Mutex<KeptKey>>>,
}

impl<T> Keeping<T> {
    /// `tpm`, keeping what it unseals in `kept` while its owner holds it.
    pub fn new(tpm: T, kept: Option<&Kept>) -> Self {
        Self {
            tpm,
            kept: kept.map(Arc::downgrade),
        }
    }
}

impl<T: TpmSeal> TpmSeal for Keeping<T> {
    fn seal(&self, secret: &[u8]) -> Result<Vec<u8>, TpmFailure> {
        self.tpm.seal(secret)
    }

    fn unseal(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmFailure> {
        let Some(kept) = self.kept.as_ref().and_then(Weak::upgrade) else {
            return self.tpm.unseal(blob);
        };
        // The lock is held across the unseal, so two requests that start
        // together send the TPM one command.
        let mut kept = kept.lock().unwrap_or_else(PoisonError::into_inner);
        if kept.closed {
            drop(kept);
            return self.tpm.unseal(blob);
        }
        if let Some((sealed, secret)) = kept.unsealed.as_ref()
            && sealed == blob
        {
            return Ok(secret.clone());
        }
        let secret = self.tpm.unseal(blob)?;
        kept.unsealed = Some((blob.to_vec(), secret.clone()));
        Ok(secret)
    }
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
    fn open(&self) -> Result<Option<(Key, Backend)>, Cause>;

    /// The key for a write: the held key, or a new one in the backend
    /// that [`decide`] chooses. The key's own name is on disk when this
    /// returns, so a write under it can be acknowledged.
    ///
    /// # Errors
    ///
    /// As [`open`](KeySource::open), and when a TPM that is there does not
    /// seal the new key.
    fn open_or_create(&self) -> Result<(Key, Backend), Cause>;

    /// The files that can hold the key, for a message about a key that is
    /// gone.
    fn files(&self) -> Vec<PathBuf>;
}

/// The key of a host's store: sealed by the TPM, or in a file on a host
/// with no usable TPM.
#[derive(Debug, Clone)]
pub struct HostKeys<T> {
    dir: PathBuf,
    tpm_file: PathBuf,
    key_file: PathBuf,
    lock_file: PathBuf,
    tpm: T,
}

/// `dir` with `suffix` after its last name.
fn beside(dir: &Path, suffix: &str) -> PathBuf {
    let mut path = dir.as_os_str().to_owned();
    path.push(suffix);
    PathBuf::from(path)
}

/// `path` as one word of a shell command, in single quotes.
pub(crate) fn quoted(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

/// A new random key.
fn new_key() -> Result<Key, Cause> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(key.as_mut_slice())
        .map_err(|err| Cause::Files(format!("the random source failed: {err}")))?;
    Ok(key)
}

/// An exclusive lock on a lock file, held until this drops.
struct Locked {
    _file: fs::File,
}

impl Locked {
    fn take(path: &Path) -> Result<Self, Cause> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|err| io_cause("lock", path, &err))?;
        loop {
            // SAFETY: `flock` takes a file descriptor that `file` keeps
            // open, and changes no memory.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(Self { _file: file });
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(io_cause("lock", path, &err));
            }
        }
    }
}

impl<T: TpmSeal> HostKeys<T> {
    /// The key of the store in `dir`, sealed by `tpm` when it is usable.
    /// The key files are beside `dir`: its path with [`TPM_KEY_FILE`] or
    /// [`FILE_KEY_FILE`] after it.
    pub fn new(dir: &Path, tpm: T) -> Self {
        Self {
            dir: dir.to_path_buf(),
            tpm_file: beside(dir, TPM_KEY_FILE),
            key_file: beside(dir, FILE_KEY_FILE),
            lock_file: beside(dir, LOCK_FILE),
            tpm,
        }
    }

    /// What a person does when the TPM that sealed the key is cleared or
    /// replaced: the key cannot come back, so the items are removed and
    /// stored again.
    fn recovery(&self) -> String {
        format!(
            "Minimal keeps the file and makes no other key. If the TPM was cleared or replaced, the items are lost: run `rm {tpm}` and `rm -r {dir}`, then `min auth login`, and `min secret set <name>` for each secret",
            tpm = quoted(&self.tpm_file),
            dir = quoted(&self.dir),
        )
    }

    fn open_tpm(&self) -> Result<(Key, Backend), Cause> {
        let path = &self.tpm_file;
        let blob = read_private(path)?.ok_or_else(|| gone(path))?;
        // Each refusal says what brings the store back. Only a TPM that is
        // gone or fails can mean that the items are lost.
        let secret = match self.tpm.unseal(&blob) {
            Ok(secret) => secret,
            Err(TpmFailure::Absent(why)) => {
                return Err(Cause::Files(format!(
                    "{why}, and a TPM seals the key of the encrypted file store, in {}. If this machine's TPM is turned off in its firmware, the store opens again once it is on. {}",
                    path.display(),
                    self.recovery()
                )));
            }
            Err(TpmFailure::Denied(why)) => {
                return Err(Cause::Files(format!(
                    "{why}, and a TPM seals the key of the encrypted file store, in {}. Minimal keeps the file and makes no other key. The store opens again for a program whose user is in the group that owns the TPM device: run `min finalize-install --tpm`, then log out and back in, or restart the daemon from a new login. The group lets every program you run send the TPM any command, which on a TPM whose owner and lockout hierarchies have no password includes clearing it",
                    path.display()
                )));
            }
            Err(TpmFailure::OwnerPassword) => {
                return Err(Cause::Files(format!(
                    "{OWNER_PASSWORD}, and a TPM seals the key of the encrypted file store, in {}. Minimal keeps the file and makes no other key. The store opens again once the owner hierarchy of the TPM has no password",
                    path.display()
                )));
            }
            Err(TpmFailure::Parent(why)) => {
                return Err(Cause::Files(format!(
                    "{why}, so the TPM cannot unseal the key of the encrypted file store, in {}. Minimal keeps the file and makes no other key. The store opens again once that storage key is back at its handle. The TPM makes the same key again under the owner hierarchy from the template that made it, unless someone cleared the TPM since, so whoever made that key can put it back. If it does not come back, the items are lost: run `rm {tpm}` and `rm -r {dir}`, then `min auth login`, and `min secret set <name>` for each secret",
                    path.display(),
                    tpm = quoted(&self.tpm_file),
                    dir = quoted(&self.dir),
                )));
            }
            Err(TpmFailure::Failed(why)) => {
                return Err(Cause::Files(format!(
                    "the TPM did not unseal the key of the encrypted file store, in {}: {why}. {}",
                    path.display(),
                    self.recovery()
                )));
            }
        };
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        if secret.len() != KEY_LEN {
            return Err(Cause::Files(format!(
                "the TPM unsealed {}, and it holds no key of the encrypted file store",
                path.display()
            )));
        }
        key.copy_from_slice(&secret);
        Ok((key, Backend::Tpm))
    }

    fn open_file(&self) -> Result<(Key, Backend), Cause> {
        // Once for each process: one command opens the key several times.
        static WARNED: std::sync::Once = std::sync::Once::new();
        let path = &self.key_file;
        let bytes = Zeroizing::new(read_private(path)?.ok_or_else(|| gone(path))?);
        let key = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| {
                text.lines()
                    .map(str::trim)
                    .find(|line| !line.is_empty() && !line.starts_with('#'))
            })
            .and_then(key_from_hex)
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
        Ok((key, Backend::File))
    }

    fn open_held(&self, held: Backend) -> Result<(Key, Backend), Cause> {
        match decide(Some(held), false) {
            Backend::Tpm => self.open_tpm(),
            Backend::File => self.open_file(),
        }
    }

    /// Makes a key. The caller holds the lock and found no key under it.
    fn create(&self) -> Result<(), Cause> {
        let key = new_key()?;
        let sealed = match self.tpm.seal(key.as_slice()) {
            Ok(blob) => Some(blob),
            Err(failure) => match failure.unusable() {
                Some(why) => {
                    tracing::info!(
                        why,
                        "no TPM seals the key of the encrypted file store, so the key is in a file"
                    );
                    None
                }
                // A TPM that is there and fails can work at the next call,
                // so the key does not go to a file in its place.
                None => {
                    return Err(Cause::Files(format!(
                        "the TPM did not seal a key for the encrypted file store: {}",
                        failure.reason()
                    )));
                }
            },
        };
        let text;
        let (path, bytes) = match (decide(None, sealed.is_some()), &sealed) {
            (Backend::Tpm, Some(blob)) => (&self.tpm_file, blob.as_slice()),
            _ => {
                text = Zeroizing::new(format!(
                    "{KEY_FILE_COMMENT}\n{}\n",
                    hex(key.as_slice()).as_str()
                ));
                (&self.key_file, text.as_bytes())
            }
        };
        if write_new(path, bytes)? {
            tracing::info!(key = %path.display(), "made the key of the encrypted file store");
        }
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> Zeroizing<String> {
    use std::fmt::Write as _;
    let mut text = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for byte in bytes {
        write!(text, "{byte:02x}").expect("a write to a string");
    }
    text
}

fn key_from_hex(text: &str) -> Option<Key> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    // `from_str_radix` takes a sign, so each character is checked here.
    if text.len() != KEY_LEN * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    for (byte, pair) in key.iter_mut().zip(pairs) {
        let pair = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(key)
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

    fn open(&self) -> Result<Option<(Key, Backend)>, Cause> {
        self.held()?.map(|held| self.open_held(held)).transpose()
    }

    fn open_or_create(&self) -> Result<(Key, Backend), Cause> {
        let parent = self.lock_file.parent().unwrap_or(Path::new("/"));
        make_dirs(parent).map_err(|err| io_cause("make", parent, &err))?;
        // One lock for both backends: a program that would seal the key
        // and one that would put it in a file make one key between them.
        let _locked = Locked::take(&self.lock_file)?;
        remove_key_temporaries(parent);
        if self.held()?.is_none() {
            self.create()?;
        }
        // The key file is a name in its directory, so the directory is
        // synced before any write uses the key. This program can have
        // made the key, or another can have, and stopped before its own
        // sync. Without it a power loss can lose the key of items that
        // are written after it.
        sync_dir(parent).map_err(|err| io_cause("sync", parent, &err))?;
        match self.held()? {
            Some(held) => self.open_held(held),
            None => Err(gone(&self.key_file)),
        }
    }

    fn files(&self) -> Vec<PathBuf> {
        vec![self.tpm_file.clone(), self.key_file.clone()]
    }
}

/// A file that [`FileItems::publish`] put in place of the item.
#[derive(Debug)]
#[must_use = "`settled` says whether the file is on disk"]
pub struct Published {
    /// The file's bytes, for [`FileItems::forget_written`].
    pub bytes: Vec<u8>,
    /// The sync of the directory after the file was put in place.
    /// [`Cause::Unsettled`] when it failed: the file is there, and a power
    /// loss can still take it away.
    pub settled: Result<(), Cause>,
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

/// The items of one store directory, encrypted under the key that `K`
/// holds. Each call reads the files again, so two programs that use one
/// directory see each other's writes.
#[derive(Debug, Clone)]
pub struct FileItems<K> {
    dir: PathBuf,
    keys: K,
}

impl<K: KeySource> FileItems<K> {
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
        let (_, backend) = self.key_for_write()?;
        // A directory that is private and that this user cannot write in
        // passes the checks above, and a write would fail after the
        // person gave the secret.
        // A directory that is not there yet is made in the nearest
        // directory above it that is there.
        if check_dir(&self.dir)? {
            writable_dir(&self.dir)?;
        } else {
            let above = self
                .dir
                .ancestors()
                .skip(1)
                .find(|dir| dir.is_dir())
                .unwrap_or(Path::new("/"));
            writable_dir(above)?;
        }
        Ok(backend)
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

    /// The refusal for a directory that holds items and no key. It says
    /// first what would bring the items back, and only then how to remove
    /// them.
    fn no_key(&self) -> Cause {
        let dir = self.dir.display();
        let files: Vec<String> = self
            .keys
            .files()
            .iter()
            .map(|file| file.display().to_string())
            .collect();
        let was = if files.is_empty() {
            "the key that decrypts them is gone".to_owned()
        } else {
            format!(
                "the key that decrypts them is gone: it was in {}",
                files.join(" or ")
            )
        };
        Cause::Files(format!(
            "{dir} holds items, and {was}. Minimal makes no new key while the items are there. The items can be read again once that file is back where it was, from a backup. To remove the items instead, which cannot be undone, run `rm -r {}`",
            quoted(&self.dir)
        ))
    }

    /// The key that decrypts the items in the directory. An item without
    /// it cannot be read, so its absence is an error here.
    fn key_of_items(&self) -> Result<Key, Cause> {
        match self.keys.open()? {
            Some((key, _)) => Ok(key),
            None => Err(self.no_key()),
        }
    }

    /// The key for a write: the held one, or a new one when the store is
    /// empty. A directory that holds items without their key gets no new
    /// key, since a second one would hide that the items are lost.
    fn key_for_write(&self) -> Result<(Key, Backend), Cause> {
        // The listing checks the directory too, so a directory that the
        // store may not use is refused before a key is opened or made.
        let entries = self.entries()?;
        if self.keys.held()?.is_none() && !entries.is_empty() {
            return Err(self.no_key());
        }
        self.keys.open_or_create()
    }

    /// Decrypts the item in `path`, or `None` when the file is not there.
    fn open(key: &Key, path: &Path) -> Result<Option<Item>, Cause> {
        let Some(bytes) = read_private(path)? else {
            return Ok(None);
        };
        let undecrypted = || {
            Cause::Files(format!(
                "{} does not decrypt with the key of the encrypted file store: the file was changed, or it was encrypted under another key",
                path.display()
            ))
        };
        let (nonce, ciphertext) = bytes
            .strip_prefix(MAGIC.as_slice())
            .and_then(|rest| rest.split_at_checked(NONCE_LEN))
            .ok_or_else(undecrypted)?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_err| undecrypted())?;
        let plaintext = cipher(key)
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: MAGIC,
                },
            )
            .map(Zeroizing::new)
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
        // The name says which item the file holds. A file under another
        // item's name, as a restore can leave, is not that item, and a
        // search that took it would list its item twice.
        if path.file_name().and_then(|name| name.to_str()) != Some(&name_of(&header.attributes)) {
            return Err(Cause::Files(format!(
                "{} holds another item than its name says",
                path.display()
            )));
        }
        Ok(Some(Item {
            path: path.to_path_buf(),
            attributes: header.attributes,
            // `rest` starts at the line feed.
            secret: Zeroizing::new(rest.iter().skip(1).copied().collect()),
        }))
    }

    /// Every item among `entries` that carries each of `attributes`, in
    /// the order of the file names. One file that does not decrypt fails
    /// the search: a search that skipped it could miss the item it was
    /// asked for.
    fn matching(
        key: &Key,
        entries: Vec<PathBuf>,
        attributes: &[(&str, &str)],
    ) -> Result<Vec<Item>, Cause> {
        let mut items = Vec::new();
        for path in entries {
            // `None` is an item that another process removed since the
            // listing.
            if let Some(item) = Self::open(key, &path)?
                && item.matches(attributes)
            {
                items.push(item);
            }
        }
        Ok(items)
    }

    /// Every item that carries each of `attributes`. A store with no item
    /// file needs no key and reads none.
    fn search(&self, attributes: &[(&str, &str)]) -> Result<Vec<Item>, Cause> {
        let entries = self.entries()?;
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        Self::matching(&self.key_of_items()?, entries, attributes)
    }

    /// The first item under `attributes`: the one with these attributes
    /// alone, or else the first that carries more. The key is opened
    /// once. The item with these attributes alone is one file, and no
    /// other file's damage stops its read.
    fn first(&self, attributes: &[(&str, &str)]) -> Result<Option<Item>, Cause> {
        let entries = self.entries()?;
        if entries.is_empty() {
            return Ok(None);
        }
        let key = self.key_of_items()?;
        let path = self.dir.join(file_name(attributes));
        // A filter with a repeated key names a file for one of its
        // values, so the item there answers only when it matches the
        // whole filter.
        if entries.contains(&path)
            && let Some(item) = Self::open(&key, &path)?
            && item.matches(attributes)
        {
            return Ok(Some(item));
        }
        Ok(Self::matching(&key, entries, attributes)?
            .into_iter()
            .next())
    }

    /// As [`Items::store`], and gives the bytes of the file it wrote. Each
    /// write has a new random nonce, so the bytes tell this write's file
    /// from any other, for [`forget_written`](FileItems::forget_written).
    ///
    /// # Errors
    ///
    /// As [`Items::store`].
    pub fn write(
        &self,
        label: &str,
        attributes: &[(&str, &str)],
        secret: &[u8],
    ) -> Result<Vec<u8>, Cause> {
        let published = self.publish(label, attributes, secret, || Ok(()))?;
        published.settled.map(|()| published.bytes)
    }

    /// As [`write`](FileItems::write), in two parts for a caller that
    /// must act on a file it published. `before` runs under the store's
    /// lock just before the file replaces the item held, and an error from
    /// it leaves that item as it was. A file that is published comes back
    /// with its bytes, also when the directory's sync then fails, which
    /// [`Published::settled`] says.
    ///
    /// # Errors
    ///
    /// As [`Items::store`] before the file is published, and the error of
    /// `before`.
    pub fn publish(
        &self,
        label: &str,
        attributes: &[(&str, &str)],
        secret: &[u8],
        before: impl FnOnce() -> Result<(), Cause>,
    ) -> Result<Published, Cause> {
        let header = serde_json::to_vec(&Header {
            label: label.to_owned(),
            attributes: sorted(attributes),
        })
        .map_err(|err| Cause::Files(format!("the item did not encode: {err}")))?;
        // The size first: a file past the limit is never read again, so a
        // value that would make one must not replace the item held now.
        let size = MAGIC.len() + NONCE_LEN + header.len() + 1 + secret.len() + TAG_LEN;
        if size as u64 > FILE_MAX {
            return Err(Cause::Files(format!(
                "the value is too long for the encrypted file store: its file would hold {size} bytes, and the most is {FILE_MAX}"
            )));
        }
        // The key next, so a write that has no key makes no directory.
        let (key, _) = self.key_for_write()?;
        make_dir(&self.dir)?;
        let path = self.dir.join(file_name(attributes));
        let mut plaintext = Zeroizing::new(Vec::with_capacity(header.len() + 1 + secret.len()));
        plaintext.extend_from_slice(&header);
        plaintext.push(b'\n');
        plaintext.extend_from_slice(secret);
        let file = encrypt(&key, &plaintext)?;
        let temporary = write_temporary(&self.dir, ".", &file)?;
        // Under the lock, so a removal by `forget_written` sees this file
        // whole or not at all.
        let locked = match Locked::take(&beside(&self.dir, LOCK_FILE)).and_then(|locked| {
            before()?;
            Ok(locked)
        }) {
            Ok(locked) => locked,
            Err(cause) => {
                discard(&temporary);
                return Err(cause);
            }
        };
        if let Err(err) = fs::rename(&temporary, &path) {
            discard(&temporary);
            return Err(io_cause("write", &path, &err));
        }
        drop(locked);
        // The rename is in the directory, so the directory is synced too.
        // Without it a power loss can bring the old item back.
        Ok(Published {
            bytes: file,
            settled: self.settle("the item is written"),
        })
    }

    /// Removes the item with these attributes and no others when its file
    /// still holds `written`, the bytes that [`write`](FileItems::write)
    /// gave. A file that another write published since then is left as it
    /// is. `true` when the file was removed.
    ///
    /// # Errors
    ///
    /// As [`forget`](FileItems::forget).
    pub fn forget_written(
        &self,
        attributes: &[(&str, &str)],
        written: &[u8],
    ) -> Result<bool, Cause> {
        if !check_dir(&self.dir)? {
            return Ok(false);
        }
        let path = self.dir.join(file_name(attributes));
        let _locked = Locked::take(&beside(&self.dir, LOCK_FILE))?;
        if read_private(&path)?.as_deref() != Some(written) {
            return Ok(false);
        }
        remove(&path)?;
        self.settle("the item is removed")?;
        Ok(true)
    }

    /// Removes the item with these attributes and no others, when the
    /// store holds one. It reads no file and needs no key, so a file that
    /// does not decrypt, and a TPM that is gone, do not stop it.
    ///
    /// # Errors
    ///
    /// When the directory is not one the store may use, and when the file
    /// is not removed. [`Cause::Unsettled`] when it is removed and the
    /// directory is not synced.
    pub fn forget(&self, attributes: &[(&str, &str)]) -> Result<(), Cause> {
        if !check_dir(&self.dir)? {
            return Ok(());
        }
        let path = self.dir.join(file_name(attributes));
        match fs::remove_file(&path) {
            Ok(()) => self.settle("the item is removed"),
            // An earlier call can have removed the file and failed the
            // sync, so the directory is synced here too.
            Err(err) if err.kind() == io::ErrorKind::NotFound => self.settle("the item is removed"),
            Err(err) => Err(io_cause("remove", &path, &err)),
        }
    }

    /// Syncs the directory after a change that is made in it. `done` says
    /// what is made, for a failure of a change that is not yet settled.
    fn settle(&self, done: &str) -> Result<(), Cause> {
        sync_dir(&self.dir).map_err(|err| {
            Cause::Unsettled(format!(
                "{done}, and {} was not synced to disk: {err}. The encrypted file store made the change, and a power loss can still undo it",
                self.dir.display()
            ))
        })
    }
}

impl<K: KeySource> Items for FileItems<K> {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        Ok(self.first(attributes)?.map(|item| item.secret))
    }

    /// Every item that carries each of `attributes`, in the order of the
    /// file names. The store has no locked item, so a match is never
    /// out of sight.
    fn lookup_all(&self, attributes: &[(&str, &str)]) -> Result<Vec<Zeroizing<Vec<u8>>>, Cause> {
        Ok(self
            .search(attributes)?
            .into_iter()
            .map(|item| item.secret)
            .collect())
    }

    /// Writes the item with these attributes and no others, in place of
    /// the one the store holds. An item that carries more attributes is
    /// another item and stays: every item of Minimal is written and read
    /// under one fixed set of attributes. So a write reads no other file,
    /// and no other file's damage stops it.
    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        self.write(label, attributes, secret).map(|_| ())
    }

    /// As [`ready`](FileItems::ready), so it makes the key when the store
    /// has none.
    fn writable(&self) -> Result<(), Cause> {
        self.ready().map(|_| ())
    }

    /// Removes the item with these attributes alone first. That is one
    /// file, removed with no key and no read, so a file that does not
    /// decrypt, or a key that is gone, does not stop its removal. Every
    /// item of Minimal is written under one fixed set of attributes, so it
    /// is the item a caller asks to remove. The items that carry more
    /// attributes are searched for after it, and a search that fails then
    /// is logged and does not fail the removal that was made.
    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        if !check_dir(&self.dir)? {
            return Ok(0);
        }
        // A filter that names one key twice is no item's own set of
        // attributes, and its file name would keep one value of the two.
        let own_set = sorted(attributes).len() == attributes.len();
        let own = self.dir.join(file_name(attributes));
        let removed_own = own_set
            && match fs::remove_file(&own) {
                Ok(()) => true,
                Err(err) if err.kind() == io::ErrorKind::NotFound => false,
                Err(err) => return Err(io_cause("remove", &own, &err)),
            };
        let matching = match self.search(attributes) {
            Ok(matching) => matching,
            // The item is removed. Items that carry more attributes were
            // not checked, so the caller learns that the removal can be
            // part of what it asked for.
            Err(cause) if removed_own => {
                return Err(match self.settle("the item is removed") {
                    Ok(()) => Cause::Unsettled(format!(
                        "the encrypted file store removed the item, and could not check for other items that match: {cause}"
                    )),
                    Err(unsynced) => unsynced,
                });
            }
            // An earlier call can have removed the item and failed the
            // sync, so the directory is synced before the search's error
            // is returned. A failed sync is logged, and the search's error
            // is the answer.
            Err(cause) => {
                if let Err(unsynced) = self.settle("the items are removed") {
                    tracing::warn!(error = %unsynced, "the encrypted file store's directory was not synced");
                }
                return Err(cause);
            }
        };
        for (removed, item) in matching.iter().enumerate() {
            if let Err(cause) = remove(&item.path) {
                let removed = removed + usize::from(removed_own);
                return Err(if removed == 0 {
                    cause
                } else {
                    Cause::Unsettled(format!(
                        "the encrypted file store removed {removed} of {} matching items, and then: {cause}",
                        matching.len() + usize::from(removed_own)
                    ))
                });
            }
        }
        // Without the sync a power loss can bring a removed item back. An
        // earlier call can have removed the items and failed the sync, so
        // the directory is synced when nothing was removed too.
        self.settle("the items are removed")?;
        Ok(matching.len() + usize::from(removed_own))
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        let mut values: Vec<String> = self
            .search(attributes)?
            .into_iter()
            .filter_map(|mut item| item.attributes.remove(key))
            .collect();
        values.sort();
        Ok(values)
    }

    fn place(&self, attributes: &[(&str, &str)]) -> Result<Option<Place>, Cause> {
        // The contract of `Items::place`: an empty filter names no item.
        if attributes.is_empty() {
            return Ok(None);
        }
        // Every item of Minimal is written under one fixed set of
        // attributes, so its own file answers with no key and no read. A
        // listing asks this once for each item.
        if sorted(attributes).len() == attributes.len()
            && check_dir(&self.dir)?
            && fs::symlink_metadata(self.dir.join(file_name(attributes))).is_ok()
        {
            return Ok(self.keys.held()?.map(Backend::place));
        }
        if self.first(attributes)?.is_none() {
            return Ok(None);
        }
        Ok(self.keys.held()?.map(Backend::place))
    }
}

fn cipher(key: &Key) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key.as_slice()).expect("the key is an AES-256 key")
}

/// An item file for `plaintext`: [`MAGIC`], a new random nonce, and the
/// ciphertext with its tag.
fn encrypt(key: &Key, plaintext: &[u8]) -> Result<Vec<u8>, Cause> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|err| Cause::Files(format!("the random source failed: {err}")))?;
    let ciphertext = cipher(key)
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: MAGIC,
            },
        )
        .map_err(|_err| Cause::Files("the item did not encrypt".into()))?;
    let mut file = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
    file.extend_from_slice(MAGIC);
    file.extend_from_slice(&nonce);
    file.extend_from_slice(&ciphertext);
    Ok(file)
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
            "other users can read or write {} (mode {held:04o}), so the encrypted file store does not use it. Run `chmod {mode} {}`, then run the command again",
            path.display(),
            quoted(path)
        )));
    }
    Ok(())
}

/// Refuses a directory that this user cannot make files in.
fn writable_dir(dir: &Path) -> Result<(), Cause> {
    use std::os::unix::ffi::OsStrExt as _;

    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|err| Cause::Files(format!("{} is not a path: {err}", dir.display())))?;
    // SAFETY: `path` is a NUL-terminated string that lives across the
    // call, and `faccessat` only reads it.
    let answer = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::W_OK | libc::X_OK,
            libc::AT_EACCESS,
        )
    };
    if answer == 0 {
        return Ok(());
    }
    Err(Cause::Files(format!(
        "this user cannot write in {}, so the encrypted file store cannot take an item there: {}. Run `chmod 700 {}`, then run the command again",
        dir.display(),
        io::Error::last_os_error(),
        quoted(dir)
    )))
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
    let parent = dir.parent().unwrap_or(Path::new("/"));
    if !check_dir(dir)? {
        make_dirs(parent).map_err(|err| io_cause("make", parent, &err))?;
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            // Another process made it first. It is checked like any other.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                check_dir(dir)?;
            }
            Err(err) => return Err(io_cause("make", dir, &err)),
        }
    }
    // The directory is a name in its parent. Another process can have
    // made it and not yet synced the parent, or a sync can have failed
    // before, so the parent is synced before each write in it.
    sync_dir(parent).map_err(|err| io_cause("sync", parent, &err))
}

/// Makes `dir` and each directory above it that is not there, and syncs
/// the parent of each, so their names are on disk before a file in them
/// is. A directory of this user's that is there already is synced in its
/// parent too: another process can have made it and stopped before its
/// sync, or a sync can have failed. A directory of another user, such as
/// `/home`, is not this program's to make, and the walk stops there. Its
/// own entry for this user's directory is still synced, and a parent of
/// another user that this user cannot open is left as it is.
pub(crate) fn make_dirs(dir: &Path) -> io::Result<()> {
    // The root has no parent to hold its name.
    let Some(parent) = dir.parent() else {
        return Ok(());
    };
    let made = match fs::metadata(dir) {
        Ok(meta) if meta.is_dir() && meta.uid() != euid() => return Ok(()),
        Ok(meta) if meta.is_dir() => {
            make_dirs(parent)?;
            false
        }
        _ => {
            make_dirs(parent)?;
            match fs::create_dir(dir) {
                Ok(()) => true,
                // Another process made it, and can have stopped before its
                // sync.
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
                Err(err) => return Err(err),
            }
        }
    };
    match sync_dir(parent) {
        Ok(()) => Ok(()),
        Err(err) if !made && fs::metadata(parent).is_ok_and(|meta| meta.uid() != euid()) => {
            tracing::debug!(dir = %parent.display(), error = %err, "a directory of another user was not synced");
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// The bytes of a file of the store, or `None` when it is not there. The
/// check and the read use one open file, and a symbolic link is refused.
fn read_private(path: &Path) -> Result<Option<Vec<u8>>, Cause> {
    let file = match fs::OpenOptions::new()
        .read(true)
        // A FIFO with no writer would block the open, before the check
        // below can refuse it.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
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

/// The start of the name of a temporary file that holds a key. A program
/// killed between its write and its removal leaves it, so a program that
/// takes the lock removes it.
const KEY_TEMPORARY: &str = ".secrets-key.";

/// Writes `bytes` to a new file of mode 0600 in `dir`, and gives its path.
/// The name starts with `prefix`, a dot, and ends in `.tmp`, so no listing
/// of items reads it.
fn write_temporary(dir: &Path, prefix: &str, bytes: &[u8]) -> Result<PathBuf, Cause> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|err| Cause::Files(format!("the random source failed: {err}")))?;
    let path = dir.join(format!("{prefix}{:016x}.tmp", u64::from_le_bytes(random)));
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
    let temporary = write_temporary(parent, KEY_TEMPORARY, bytes)?;
    // A hard link fails when the name is taken, where a rename replaces.
    let linked = fs::hard_link(&temporary, path);
    discard(&temporary);
    match linked {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(io_cause("write", path, &err)),
    }
}

/// Removes the key's temporary files that a killed program left in `dir`.
/// The caller holds the lock, so no program is writing one. Other
/// temporary files stay: the marker's is written without that lock.
fn remove_key_temporaries(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(KEY_TEMPORARY) && name.ends_with(".tmp") {
            discard(&entry.path());
        }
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
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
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
    name_of(&sorted(attributes))
}

/// [`file_name`] for attributes that are sorted already.
fn name_of(attributes: &BTreeMap<String, String>) -> String {
    use std::fmt::Write as _;
    let encoded = serde_json::to_vec(attributes).expect("a map of strings encodes");
    let mut name = String::new();
    for byte in Sha256::digest(&encoded) {
        write!(name, "{byte:02x}").expect("a write to a string");
    }
    name.push('.');
    name.push_str(EXTENSION);
    name
}

/// A key source and a TPM held in memory, for tests.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use std::path::PathBuf;

    use super::{Backend, Cause, Key, KeySource, TpmFailure, TpmSeal, new_key};
    use zeroize::Zeroizing;

    /// A key source that holds its key in memory, as a TPM-sealed one.
    #[derive(Clone, Default)]
    pub(crate) struct MemoryKeys {
        key: Arc<Mutex<Option<Key>>>,
    }

    impl std::fmt::Debug for MemoryKeys {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("MemoryKeys").finish_non_exhaustive()
        }
    }

    impl MemoryKeys {
        fn key(&self) -> std::sync::MutexGuard<'_, Option<Key>> {
            self.key
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    impl KeySource for MemoryKeys {
        fn held(&self) -> Result<Option<Backend>, Cause> {
            Ok(self.key().as_ref().map(|_| Backend::Tpm))
        }

        fn open(&self) -> Result<Option<(Key, Backend)>, Cause> {
            Ok(self.key().clone().map(|key| (key, Backend::Tpm)))
        }

        fn open_or_create(&self) -> Result<(Key, Backend), Cause> {
            let mut held = self.key();
            let key = match held.as_ref() {
                Some(key) => key.clone(),
                None => held.insert(new_key()?).clone(),
            };
            Ok((key, Backend::Tpm))
        }

        fn files(&self) -> Vec<PathBuf> {
            Vec::new()
        }
    }

    /// A TPM in memory. Its blob is the secret under a mask, so only a TPM
    /// with the same mask opens it.
    #[derive(Debug, Clone)]
    pub(crate) struct MemoryTpm {
        pub(crate) mask: u8,
        pub(crate) failure: Option<TpmFailure>,
        /// How many blobs this TPM, and each clone of it, unsealed.
        pub(crate) unseals: Arc<AtomicUsize>,
    }

    impl MemoryTpm {
        pub(crate) fn usable() -> Self {
            Self {
                mask: 0x5a,
                failure: None,
                unseals: Arc::default(),
            }
        }

        /// A usable TPM that seals under another key than [`usable`](Self::usable).
        pub(crate) fn other() -> Self {
            Self {
                mask: 0x33,
                ..Self::usable()
            }
        }

        pub(crate) fn failing(failure: TpmFailure) -> Self {
            Self {
                mask: 0x5a,
                failure: Some(failure),
                unseals: Arc::default(),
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
                None => {
                    self.unseals.fetch_add(1, Ordering::SeqCst);
                    Ok(Zeroizing::new(
                        blob.iter().map(|byte| byte ^ self.mask).collect(),
                    ))
                }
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

    fn store() -> (tempfile::TempDir, FileItems<MemoryKeys>) {
        let root = tempfile::tempdir().unwrap();
        let items = FileItems::new(root.path().join("minimal/secrets"), MemoryKeys::default());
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

    // The file holds no label, attribute or value in the clear, and its
    // name is a hash. Two writes of one item share no nonce.
    #[test]
    fn an_item_file_tells_nothing_without_the_key() {
        let (_root, items) = store();
        items
            .store("a label to find", ONE, b"a value to find")
            .unwrap();
        let path = items.dir().join(file_name(ONE));
        let name = path.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 64 + ".item".len(), "{name}");
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(MAGIC));
        assert_eq!(
            bytes.len(),
            MAGIC.len()
                + NONCE_LEN
                + r#"{"label":"a label to find","attributes":{"id":"one","service":"dev.minimal.test"}}"#
                    .len()
                + 1
                + b"a value to find".len()
                + TAG_LEN
        );
        for clear in ["a label to find", "a value to find", "dev.minimal.test"] {
            assert!(
                !bytes
                    .windows(clear.len())
                    .any(|window| window == clear.as_bytes()),
                "{clear} is in the file"
            );
        }
        items
            .store("a label to find", ONE, b"a value to find")
            .unwrap();
        let again = fs::read(&path).unwrap();
        let nonce = MAGIC.len()..MAGIC.len() + NONCE_LEN;
        assert_ne!(bytes[nonce.clone()], again[nonce]);
    }

    // The key is what the TPM seals, so it must fit in one sealed data
    // object. The file that holds a key holds it as one line of hex.
    #[test]
    fn the_key_fits_in_a_sealed_data_object_and_reads_back_from_hex() {
        const { assert!(KEY_LEN <= SEALED_MAX) };
        let key = new_key().unwrap();
        let text = hex(key.as_slice());
        assert_eq!(text.len(), 64);
        assert_eq!(key_from_hex(&text).unwrap().as_slice(), key.as_slice());
        for not_a_key in ["", "00", &text[1..], &format!("{}g", &text[1..])] {
            assert!(key_from_hex(not_a_key).is_none(), "{not_a_key}");
        }
    }

    // A store replaces the item with the same attributes and no other
    // item. A subset of the attributes finds the items, and their values
    // come in order.
    #[test]
    fn a_store_replaces_its_own_item_and_a_subset_of_the_attributes_matches() {
        let (_root, items) = store();
        let wider = [
            ("service", "dev.minimal.test"),
            ("id", "one"),
            ("xdg:schema", "org.freedesktop.Secret.Generic"),
        ];
        items.store("wider", &wider, b"wider").unwrap();
        items.store("two", TWO, b"2").unwrap();
        items.store("one", ONE, b"first").unwrap();
        assert_eq!(files(items.dir()).len(), 3);
        items.store("one", ONE, b"second").unwrap();
        assert_eq!(files(items.dir()).len(), 3);
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"second");
        assert_eq!(items.lookup(&wider).unwrap().unwrap().as_slice(), b"wider");
        assert_eq!(items.lookup(TWO).unwrap().unwrap().as_slice(), b"2");
        assert_eq!(
            items.attribute_values(SERVICE, "id").unwrap(),
            vec!["one", "one", "two"]
        );
        assert!(items.lookup(SERVICE).unwrap().is_some());
        assert_eq!(items.lookup(&[("id", "absent")]).unwrap(), None);
        assert_eq!(items.place(&[("id", "absent")]).unwrap(), None);
    }

    // A value whose file would pass the limit is refused before anything
    // is written, so the item held now stays.
    #[test]
    fn a_value_too_long_to_read_back_does_not_replace_the_item() {
        let (_root, items) = store();
        items.store("one", ONE, b"kept").unwrap();
        let long = vec![0u8; usize::try_from(FILE_MAX).unwrap()];
        let refusal = text(items.store("one", ONE, &long));
        assert!(
            refusal.starts_with(
                "the value is too long for the encrypted file store: its file would hold "
            ) && refusal.ends_with(" bytes, and the most is 16777216"),
            "{refusal}"
        );
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"kept");
        assert_eq!(files(items.dir()).len(), 1);
    }

    // The removal of one item by its own name reads no file and needs no
    // key.
    #[test]
    fn an_item_is_forgotten_without_the_key() {
        let (_root, items) = store();
        items.forget(ONE).unwrap();
        assert!(!items.dir().exists());
        items.store("one", ONE, b"1").unwrap();
        items.store("two", TWO, b"2").unwrap();
        fs::write(items.dir().join(file_name(TWO)), b"damaged").unwrap();
        let keyless = FileItems::new(items.dir().to_path_buf(), MemoryKeys::default());
        keyless.forget(ONE).unwrap();
        keyless.forget(ONE).unwrap();
        assert_eq!(files(items.dir()), vec![items.dir().join(file_name(TWO))]);
    }

    // A write reads no other item, so a damaged file beside it does not
    // stop it.
    #[test]
    fn a_write_does_not_read_the_other_items() {
        let (_root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        fs::write(items.dir().join(file_name(ONE)), b"damaged").unwrap();
        items.store("two", TWO, b"2").unwrap();
        assert_eq!(items.lookup(TWO).unwrap().unwrap().as_slice(), b"2");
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

    // A private directory that this user cannot write in is refused before
    // a person gives a secret. Root writes in any directory, so the test
    // says nothing as root.
    #[test]
    fn a_directory_this_user_cannot_write_in_is_refused_before_a_write() {
        if euid() == 0 {
            return;
        }
        let (_root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        set_mode(items.dir(), 0o500);
        let refusal = text(items.ready());
        set_mode(items.dir(), 0o700);
        assert_eq!(
            refusal,
            format!(
                "this user cannot write in {dir}, so the encrypted file store cannot take an item there: Permission denied (os error 13). Run `chmod 700 '{dir}'`, then run the command again",
                dir = items.dir().display()
            )
        );
        items.ready().expect("the directory takes a write again");
    }

    // A store directory that is not there yet is checked in the directory
    // it would be made in.
    #[test]
    fn a_parent_this_user_cannot_write_in_is_refused_before_a_first_write() {
        if euid() == 0 {
            return;
        }
        let (root, items) = store();
        let parent = root.path().join("minimal");
        fs::create_dir(&parent).unwrap();
        set_mode(&parent, 0o500);
        let refusal = text(items.ready());
        set_mode(&parent, 0o700);
        assert_eq!(
            refusal,
            format!(
                "this user cannot write in {dir}, so the encrypted file store cannot take an item there: Permission denied (os error 13). Run `chmod 700 '{dir}'`, then run the command again",
                dir = parent.display()
            )
        );
        items.ready().expect("the parent takes the directory again");
    }

    // A removal of what a write wrote leaves a file that another write
    // published since, and removes the write's own file.
    #[test]
    fn a_removal_of_a_written_file_leaves_a_later_write() {
        let (_root, items) = store();
        let first = items.write("one", ONE, b"first").unwrap();
        let second = items.write("one", ONE, b"second").unwrap();
        assert_ne!(first, second, "two writes of one item made the same file");
        assert!(!items.forget_written(ONE, &first).unwrap());
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"second");
        assert!(items.forget_written(ONE, &second).unwrap());
        assert_eq!(items.lookup(ONE).unwrap(), None);
        assert!(!items.forget_written(ONE, &second).unwrap());
    }

    // The walk up stops at the root, which has no parent, and makes the
    // directories that are not there.
    #[test]
    fn making_directories_stops_at_the_root() {
        make_dirs(Path::new("/")).unwrap();
        let root = tempfile::tempdir().unwrap();
        let deep = root.path().join("a/b/c");
        make_dirs(&deep).unwrap();
        assert!(deep.is_dir());
        make_dirs(&deep).unwrap();
    }

    // An item is removed though another file does not decrypt, and though
    // the key is gone.
    #[test]
    fn a_removal_needs_no_key_and_no_other_file() {
        let (_root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        items.store("two", TWO, b"2").unwrap();
        fs::write(items.dir().join(file_name(TWO)), b"damaged").unwrap();
        set_mode(&items.dir().join(file_name(TWO)), 0o600);
        match items.clear(ONE) {
            Err(Cause::Unsettled(detail)) => assert!(
                detail.starts_with(
                    "the encrypted file store removed the item, and could not check for other items that match: "
                ),
                "{detail}"
            ),
            other => panic!("the removal did not say what it could not check: {other:?}"),
        }
        assert!(!items.dir().join(file_name(ONE)).exists());
        // A filter that names no item's own file still searches, and the
        // damaged file fails it.
        assert!(matches!(items.clear(SERVICE), Err(Cause::Files(_))));

        let (_root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        let no_key = FileItems::new(items.dir().to_path_buf(), MemoryKeys::default());
        assert_eq!(no_key.clear(ONE).unwrap(), 1);
        assert_eq!(no_key.clear(ONE).unwrap(), 0);
    }

    // A filter that names one key twice removes no item by its file name.
    #[test]
    fn a_filter_with_a_repeated_key_removes_no_item_by_name() {
        let (_root, items) = store();
        let b = [("service", "b")];
        items.store("b", &b, b"1").unwrap();
        assert_eq!(
            items.clear(&[("service", "a"), ("service", "b")]).unwrap(),
            0
        );
        assert_eq!(items.lookup(&b).unwrap().unwrap().as_slice(), b"1");
    }

    // An empty filter names no item, so it has no place.
    #[test]
    fn an_empty_filter_has_no_place() {
        let (_root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        assert_eq!(items.place(&[]).unwrap(), None);
        assert_eq!(items.place(ONE).unwrap(), Some(Place::FileStoreTpm));
    }

    // A key's temporary file that a killed program left is removed at the
    // next use of the key, and no other temporary file is.
    #[test]
    fn a_key_left_in_a_temporary_file_is_removed_under_the_lock() {
        let host = Host::new();
        let data = host.key_file().parent().unwrap().to_path_buf();
        fs::create_dir_all(&data).unwrap();
        let stale = data.join(format!("{KEY_TEMPORARY}0123456789abcdef.tmp"));
        let other = data.join(".0123456789abcdef.tmp");
        fs::write(&stale, "ab".repeat(KEY_LEN)).unwrap();
        fs::write(&other, b"marker").unwrap();
        host.no_tpm().store("one", ONE, b"1").unwrap();
        assert!(!stale.exists());
        assert!(other.exists());
        let left: Vec<_> = fs::read_dir(&data)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(KEY_TEMPORARY))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    // The item with exactly these attributes is found by its file name,
    // so a listing that asks for each item's place unseals nothing. A
    // filter that names part of an item still reads the store.
    #[test]
    fn the_place_of_an_item_by_its_own_attributes_needs_no_unseal() {
        let host = Host::new();
        let tpm = MemoryTpm::usable();
        let unseals = || tpm.unseals.load(std::sync::atomic::Ordering::SeqCst);
        let items = host.items(tpm.clone());
        items.store("one", ONE, b"1").unwrap();
        let before = unseals();
        assert_eq!(items.place(ONE).unwrap(), Some(Place::FileStoreTpm));
        assert_eq!(items.place(TWO).unwrap(), None);
        assert_eq!(unseals(), before + 1);
        assert_eq!(
            items.place(&[("id", "one")]).unwrap(),
            Some(Place::FileStoreTpm)
        );
    }

    // A key line is hex digits alone. A sign that `from_str_radix` would
    // take is not one.
    #[test]
    fn a_key_line_with_a_sign_is_not_a_key() {
        let key = "ab".repeat(KEY_LEN);
        assert!(key_from_hex(&key).is_some());
        assert!(key_from_hex(&key.to_uppercase()).is_some());
        assert!(key_from_hex(&format!("+1{}", &key[2..])).is_none());
        assert!(key_from_hex(&format!("1{}g", &key[2..])).is_none());
    }

    // A path with an apostrophe stays one word of the command printed.
    #[test]
    fn a_printed_command_quotes_an_apostrophe_in_the_path() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("it's/secrets");
        let items = FileItems::new(dir.clone(), MemoryKeys::default());
        items.store("one", ONE, b"1").unwrap();
        set_mode(&dir, 0o755);
        let shell = format!("{}/it'\\''s/secrets", root.path().display());
        assert_eq!(
            text(items.lookup(ONE)),
            format!(
                "other users can read or write {} (mode 0755), so the encrypted file store does not use it. Run `chmod 700 '{shell}'`, then run the command again",
                dir.display()
            )
        );
        set_mode(&dir, 0o700);
        let host = HostKeys::new(&dir, MemoryTpm::usable());
        assert!(
            host.recovery()
                .contains(&format!("`rm '{shell}-key.tpm'` and `rm -r '{shell}'`")),
            "{}",
            host.recovery()
        );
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
        let linked = FileItems::new(link.clone(), MemoryKeys::default());
        assert_eq!(
            text(linked.lookup(ONE)),
            format!(
                "{} is not a directory, so the encrypted file store does not use it",
                link.display()
            )
        );
    }

    // A check before a person types a secret refuses a directory that the
    // write would refuse.
    #[test]
    fn a_directory_open_to_other_users_is_refused_before_a_write() {
        let (_root, items) = store();
        items.store("one", ONE, b"1").unwrap();
        set_mode(items.dir(), 0o755);
        let refusal = text(items.ready());
        assert!(
            refusal.contains("other users can read or write"),
            "{refusal}"
        );
    }

    // A FIFO with no writer blocks an open that waits for one. The store
    // refuses it and does not wait.
    #[test]
    fn a_fifo_in_place_of_an_item_is_refused_and_does_not_block() {
        use std::os::unix::ffi::OsStrExt as _;

        let (_root, items) = store();
        items.store("two", TWO, b"2").unwrap();
        let fifo = items.dir().join(file_name(ONE));
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a C string that lives through the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(
            text(items.lookup(ONE)),
            format!(
                "{} is not a regular file, so the encrypted file store does not use it",
                fifo.display()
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
        fs::write(&damaged, b"not an item file").unwrap();
        let refusal = format!(
            "{} does not decrypt with the key of the encrypted file store: the file was changed, or it was encrypted under another key",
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

        // An item encrypted under another key does not decrypt either.
        let foreign = encrypt(&new_key().unwrap(), b"{}\nvalue").unwrap();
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
        // A search refuses it too, and does not list the item twice.
        assert_eq!(
            text(items.attribute_values(SERVICE, "id")),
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
        let keyless = FileItems::new(items.dir().to_path_buf(), MemoryKeys::default());
        let refusal = format!(
            "{dir} holds items, and the key that decrypts them is gone. Minimal makes no new key while the items are there. The items can be read again once that file is back where it was, from a backup. To remove the items instead, which cannot be undone, run `rm -r '{dir}'`",
            dir = items.dir().display()
        );
        assert_eq!(text(keyless.lookup(ONE)), refusal);
        assert_eq!(text(keyless.lookup(TWO)), refusal);
        assert_eq!(text(keyless.store("two", TWO, b"2")), refusal);
        // A removal of an item with no file of its own searches, and needs
        // the key.
        assert_eq!(text(keyless.clear(TWO)), refusal);
        assert_eq!(text(keyless.ready()), refusal);
        assert_eq!(keyless.backend().unwrap(), None);
        // The item's own file is removed with no key.
        assert_eq!(keyless.clear(ONE).unwrap(), 1);
        assert_eq!(keyless.backend().unwrap(), None);
    }

    // On a host, the refusal names the files that held the key, and the
    // command quotes a path that a shell would split.
    #[test]
    fn a_host_store_with_no_key_names_the_key_files() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("it's here/secrets");
        let host = |tpm| FileItems::new(dir.clone(), HostKeys::new(&dir, tpm));
        host(MemoryTpm::usable()).store("one", ONE, b"1").unwrap();
        let sealed = root.path().join("it's here/secrets-key.tpm");
        fs::remove_file(&sealed).unwrap();
        let shown = dir.display().to_string();
        assert_eq!(
            text(host(MemoryTpm::usable()).store("two", TWO, b"2")),
            format!(
                "{shown} holds items, and the key that decrypts them is gone: it was in {} or {}. Minimal makes no new key while the items are there. The items can be read again once that file is back where it was, from a backup. To remove the items instead, which cannot be undone, run `rm -r '{}'`",
                sealed.display(),
                root.path().join("it's here/secrets-key.txt").display(),
                shown.replace('\'', "'\\''"),
            )
        );
        assert!(!sealed.exists(), "a refused write made a key");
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

        fn items(&self, tpm: MemoryTpm) -> FileItems<HostKeys<MemoryTpm>> {
            FileItems::new(self.secrets(), HostKeys::new(&self.secrets(), tpm))
        }

        fn no_tpm(&self) -> FileItems<HostKeys<MemoryTpm>> {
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
        assert_eq!(blob.len(), KEY_LEN);
        // The memory TPM seals under a mask, so its blob opens the item
        // only once the mask is off.
        let masked: Key = Zeroizing::new(<[u8; KEY_LEN]>::try_from(blob.as_slice()).unwrap());
        let item = host.secrets().join(file_name(ONE));
        assert!(FileItems::<MemoryKeys>::open(&masked, &item).is_err());
        // Nothing but the store, the sealed key and the lock file is in
        // the data directory: no temporary file is left.
        assert_eq!(
            files(host.secrets().parent().unwrap()),
            vec![
                host.secrets(),
                host.root.path().join("minimal/secrets-key.lock"),
                host.tpm_file(),
            ]
        );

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
        // The memory TPM unseals any blob, to other bytes: the item then
        // does not decrypt. A real TPM refuses the blob, which is the
        // next test.
        let item = host.secrets().join(file_name(ONE));
        assert_eq!(
            text(host.items(MemoryTpm::other()).lookup(ONE)),
            format!(
                "{} does not decrypt with the key of the encrypted file store: the file was changed, or it was encrypted under another key",
                item.display()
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
        let recovery = format!(
            "Minimal keeps the file and makes no other key. If the TPM was cleared or replaced, the items are lost: run `rm '{}'` and `rm -r '{}'`, then `min auth login`, and `min secret set <name>` for each secret",
            host.tpm_file().display(),
            host.secrets().display()
        );
        let refusal = format!(
            "{NO_TPM}, and a TPM seals the key of the encrypted file store, in {}. If this machine's TPM is turned off in its firmware, the store opens again once it is on. {recovery}",
            host.tpm_file().display()
        );
        assert_eq!(text(gone.lookup(ONE)), refusal);
        assert_eq!(text(gone.store("two", TWO, b"v")), refusal);
        assert_eq!(text(gone.ready()), refusal);

        let failed = host.items(MemoryTpm::failing(TpmFailure::Failed("0x9a2".into())));
        assert_eq!(
            text(failed.lookup(ONE)),
            format!(
                "the TPM did not unseal the key of the encrypted file store, in {}: 0x9a2. {recovery}",
                host.tpm_file().display()
            )
        );
        // A TPM that this user cannot open, or whose owner hierarchy has a
        // password, has not lost the store: each refusal says what opens it
        // again, and neither removes anything.
        let denied = host.items(MemoryTpm::failing(TpmFailure::Denied(
            "This user cannot open the TPM device /dev/tpmrm0, which belongs to another user and group".into(),
        )));
        assert_eq!(
            text(denied.lookup(ONE)),
            format!(
                "This user cannot open the TPM device /dev/tpmrm0, which belongs to another user and group, and a TPM seals the key of the encrypted file store, in {}. Minimal keeps the file and makes no other key. The store opens again for a program whose user is in the group that owns the TPM device: run `min finalize-install --tpm`, then log out and back in, or restart the daemon from a new login. The group lets every program you run send the TPM any command, which on a TPM whose owner and lockout hierarchies have no password includes clearing it",
                host.tpm_file().display()
            )
        );
        let owned = host.items(MemoryTpm::failing(TpmFailure::OwnerPassword));
        assert_eq!(
            text(owned.lookup(ONE)),
            format!(
                "The owner hierarchy of this host's TPM has a password, which Minimal does not have, and a TPM seals the key of the encrypted file store, in {}. Minimal keeps the file and makes no other key. The store opens again once the owner hierarchy of the TPM has no password",
                host.tpm_file().display()
            )
        );
        let moved = host.items(MemoryTpm::failing(TpmFailure::Parent(
            "The TPM no longer holds the storage key at handle 0x81000001 that sealed this key"
                .into(),
        )));
        assert_eq!(
            text(moved.lookup(ONE)),
            format!(
                "The TPM no longer holds the storage key at handle 0x81000001 that sealed this key, so the TPM cannot unseal the key of the encrypted file store, in {}. Minimal keeps the file and makes no other key. The store opens again once that storage key is back at its handle. The TPM makes the same key again under the owner hierarchy from the template that made it, unless someone cleared the TPM since, so whoever made that key can put it back. If it does not come back, the items are lost: run `rm '{}'` and `rm -r '{}'`, then `min auth login`, and `min secret set <name>` for each secret",
                host.tpm_file().display(),
                host.tpm_file().display(),
                host.secrets().display()
            )
        );
        // A new store keeps its key in a file in both cases.
        for failure in [
            TpmFailure::Denied("denied".into()),
            TpmFailure::OwnerPassword,
        ] {
            let other = Host::new();
            other
                .items(MemoryTpm::failing(failure))
                .store("one", ONE, b"v")
                .unwrap();
            assert!(other.key_file().exists());
        }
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
        // The key file is a comment and the key, as one line of hex.
        let key = fs::read_to_string(host.key_file()).unwrap();
        let lines: Vec<&str> = key.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "# The key of Minimal's encrypted file store.");
        assert_eq!(lines[1].len(), KEY_LEN * 2);
        assert!(key_from_hex(lines[1]).is_some());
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

    // The proxy's TPM keeps what it unsealed: several reads send the TPM
    // one unseal, while the item files are read each time. A sealed file
    // that is replaced is unsealed again, and one that is removed is a
    // store with no key at the next read.
    #[test]
    fn a_keeping_tpm_unseals_once_for_many_reads() {
        let host = Host::new();
        let tpm = MemoryTpm::usable();
        let unseals = || tpm.unseals.load(std::sync::atomic::Ordering::SeqCst);
        let kept = Kept::default();
        let keeping = || {
            let tpm = Keeping::new(tpm.clone(), Some(&kept));
            FileItems::new(host.secrets(), HostKeys::new(&host.secrets(), tpm))
        };

        // Without a place to keep it, each read is an unseal.
        let plain = host.items(tpm.clone());
        plain.store("one", ONE, b"first").unwrap();
        assert_eq!(unseals(), 1);
        plain.lookup(ONE).unwrap();
        plain.lookup(ONE).unwrap();
        assert_eq!(unseals(), 3);

        for _ in 0..5 {
            assert_eq!(keeping().lookup(ONE).unwrap().unwrap().as_slice(), b"first");
        }
        assert_eq!(unseals(), 4);
        // Another program's write is seen: the item file is read again.
        plain.store("one", ONE, b"second").unwrap();
        assert_eq!(unseals(), 5);
        assert_eq!(
            keeping().lookup(ONE).unwrap().unwrap().as_slice(),
            b"second"
        );
        keeping().store("two", TWO, b"2").unwrap();
        assert_eq!(unseals(), 5);

        // A sealed file with other bytes is unsealed again, and the old
        // key is not used for it.
        let sealed = fs::read(host.tpm_file()).unwrap();
        let mut replaced = sealed.clone();
        replaced[0] ^= 0xff;
        fs::write(host.tpm_file(), &replaced).unwrap();
        text(keeping().lookup(ONE));
        assert_eq!(unseals(), 6);
        fs::write(host.tpm_file(), &sealed).unwrap();
        assert_eq!(
            keeping().lookup(ONE).unwrap().unwrap().as_slice(),
            b"second"
        );
        assert_eq!(unseals(), 7);

        // A sealed file that is removed is a store with no key, though
        // the key is still in memory.
        fs::remove_file(host.tpm_file()).unwrap();
        assert!(text(keeping().lookup(ONE)).contains("the key that decrypts them is gone"));
        assert_eq!(unseals(), 7);
    }

    // A call that held the place when its owner closed it, and waited for
    // the lock, keeps nothing: the place stays empty.
    #[test]
    fn a_keeping_tpm_keeps_nothing_after_its_place_is_closed() {
        let host = Host::new();
        let tpm = MemoryTpm::usable();
        let kept = Kept::default();
        let items = FileItems::new(
            host.secrets(),
            HostKeys::new(&host.secrets(), Keeping::new(tpm.clone(), Some(&kept))),
        );
        items.store("one", ONE, b"1").unwrap();
        assert!(kept.lock().unwrap().unsealed.is_some());
        // `in_flight` stands for a call that upgraded the place before it
        // closed.
        let in_flight = Arc::clone(&kept);
        close(&kept);
        drop(kept);
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"1");
        let state = in_flight.lock().unwrap();
        assert!(state.closed);
        assert!(state.unsealed.is_none(), "a closed place was filled");
    }

    // A read that took the place before it closed, and waits for its lock
    // while the owner closes it, keeps nothing once it gets the lock.
    #[test]
    fn a_read_that_waits_for_the_lock_while_the_place_closes_keeps_nothing() {
        let host = Host::new();
        let tpm = MemoryTpm::usable();
        let kept = Kept::default();
        let items = FileItems::new(
            host.secrets(),
            HostKeys::new(&host.secrets(), Keeping::new(tpm.clone(), Some(&kept))),
        );
        items.store("one", ONE, b"1").unwrap();
        let unseals = || tpm.unseals.load(std::sync::atomic::Ordering::SeqCst);
        let before = unseals();
        let held = kept.lock().unwrap();
        std::thread::scope(|scope| {
            let read = scope.spawn(|| items.lookup(ONE));
            // The stores hold the place weakly, so a second strong count is
            // the read that took it, and it now waits for the lock.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while Arc::strong_count(&kept) < 2 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the read did not take the place"
                );
                std::thread::yield_now();
            }
            assert!(!read.is_finished(), "the read did not wait for the lock");
            // What `close` does, under the lock the read waits for.
            let mut held = held;
            held.closed = true;
            held.unsealed = None;
            drop(held);
            assert_eq!(read.join().unwrap().unwrap().unwrap().as_slice(), b"1");
        });
        let state = kept.lock().unwrap();
        assert!(state.unsealed.is_none(), "a closed place was filled");
        assert_eq!(unseals(), before + 1, "the read did not ask the TPM");
    }

    // A store made while the place was held keeps nothing once its owner
    // drops it: each read asks the TPM, and no secret stays in memory.
    #[test]
    fn a_keeping_tpm_keeps_nothing_once_its_place_is_dropped() {
        let host = Host::new();
        let tpm = MemoryTpm::usable();
        let unseals = || tpm.unseals.load(std::sync::atomic::Ordering::SeqCst);
        let kept = Kept::default();
        let items = FileItems::new(
            host.secrets(),
            HostKeys::new(&host.secrets(), Keeping::new(tpm.clone(), Some(&kept))),
        );
        // The write unseals once, and the read after it uses the kept key.
        items.store("one", ONE, b"1").unwrap();
        items.lookup(ONE).unwrap();
        assert_eq!(unseals(), 1);
        let weak = Arc::downgrade(&kept);
        drop(kept);
        assert!(weak.upgrade().is_none(), "the place outlived its owner");
        items.lookup(ONE).unwrap();
        items.lookup(ONE).unwrap();
        assert_eq!(unseals(), 3);
        assert!(weak.upgrade().is_none(), "a read made a place again");
    }

    /// Runs a first write from each of `tpms` at once, each from its own
    /// store over the one directory, as separate programs do. Gives each
    /// write's result.
    fn race(host: &Host, tpms: Vec<MemoryTpm>) -> Vec<Result<(), Cause>> {
        let start = Arc::new(std::sync::Barrier::new(tpms.len()));
        let writers: Vec<_> = tpms
            .into_iter()
            .enumerate()
            .map(|(number, tpm)| {
                let items = host.items(tpm);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    let id = number.to_string();
                    start.wait();
                    items.store("raced", &[("id", id.as_str())], id.as_bytes())
                })
            })
            .collect();
        writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .collect()
    }

    // Many first writes at once make one key, and every item is written
    // under it.
    #[test]
    fn first_writes_at_once_make_one_key() {
        for _ in 0..20 {
            let host = Host::new();
            let results = race(&host, vec![MemoryTpm::usable(); 8]);
            assert!(results.iter().all(Result::is_ok), "{results:?}");
            assert!(host.tpm_file().exists());
            assert!(!host.key_file().exists());
            let reader = host.items(MemoryTpm::usable());
            for number in 0..8 {
                let id = number.to_string();
                assert_eq!(
                    reader
                        .lookup(&[("id", id.as_str())])
                        .unwrap()
                        .unwrap()
                        .as_slice(),
                    id.as_bytes()
                );
            }
        }
    }

    // A program that would seal the key and one that would put it in a
    // file still make one key between them. A writer with no TPM, on a
    // store whose key the TPM took, is refused and writes nothing under a
    // second key.
    #[test]
    fn first_writes_at_once_with_and_without_a_tpm_make_one_key() {
        for _ in 0..20 {
            let host = Host::new();
            let absent = || MemoryTpm::failing(TpmFailure::Absent(NO_TPM.into()));
            let tpms = (0..8)
                .map(|number| {
                    if number % 2 == 0 {
                        MemoryTpm::usable()
                    } else {
                        absent()
                    }
                })
                .collect();
            let results = race(&host, tpms);
            let sealed = host.tpm_file().exists();
            assert_ne!(sealed, host.key_file().exists(), "one key, in one place");
            let reader = host.items(MemoryTpm::usable());
            for (number, result) in results.into_iter().enumerate() {
                let id = number.to_string();
                let held = reader.lookup(&[("id", id.as_str())]).unwrap();
                match result {
                    Ok(()) => assert_eq!(held.unwrap().as_slice(), id.as_bytes()),
                    Err(cause) => {
                        assert!(sealed && number % 2 == 1, "{cause:?}");
                        assert!(text::<()>(Err(cause)).starts_with(NO_TPM));
                        assert_eq!(held, None);
                    }
                }
            }
        }
    }

    // The lock file is private, is left in place, and a symbolic link in
    // its place is refused.
    #[test]
    fn the_lock_file_is_private_and_is_not_followed() {
        let host = Host::new();
        let lock = host.root.path().join("minimal/secrets-key.lock");
        host.no_tpm().store("one", ONE, b"1").unwrap();
        assert_eq!(mode(&lock), 0o600);
        assert_eq!(fs::read(&lock).unwrap(), b"");

        fs::remove_file(&lock).unwrap();
        std::os::unix::fs::symlink(host.root.path().join("elsewhere"), &lock).unwrap();
        let refusal = text(host.no_tpm().store("two", TWO, b"2"));
        assert!(
            refusal.starts_with(&format!(
                "the encrypted file store did not lock {}: ",
                lock.display()
            )),
            "{refusal}"
        );
        assert!(!host.root.path().join("elsewhere").exists());
    }
}
