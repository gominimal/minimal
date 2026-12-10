//! The sign-in reference that a box with a GitHub grant carries, and the
//! box's registration with the Box Egress Proxy (BEP-003, BEP-005).
//!
//! On a host that is not enrolled, `min` mints one member for each GitHub
//! grant when it creates the box. The member is a sign-in reference: a
//! handle in the store-handle wire format ([`bep::handle`]), signed under
//! the client's key. The handle names the held sign-in item by the module
//! and the item's instance identifier. It carries the module's authorities
//! as its authorities and no injection form, and it expires when the
//! proxy's root CA does. It carries no token. The proxy resolves the
//! reference against the sign-in item at each request.
//!
//! A store reference is a handle of the same wire format, signed under the
//! same key: the store, the item's identifier, the rule's registered
//! authorities and injection form, and the root CA's validity end as its
//! expiry ([`mint_store_handle`], BEP-063).
//!
//! The client's key is registered with the proxy over the proxy's control
//! socket before any handle signed under it leaves this process (BEP-063).
//! The proxy keeps the registration across its restarts. The target is one
//! local key that a [`ClientKeyStore`] keeps. When the store refuses this
//! program that key, [`local_client_key_at`] replaces it. The proxy registers
//! the replacement first. After the store keeps the replacement, the proxy
//! revokes every other client key, so no handle signed under the refused
//! key verifies again. A revoke that fails is retried at the next creation.
//!
//! Box creation reads that key from the host keychain
//! ([`HostClientKeyStore`]), so every creation signs under one key and the
//! proxy keeps one registration for this client.
//! Box creation seals each store handle as a `store` member, one sealed
//! value for each store reference that a rule accepts
//! ([`mint_store_members`], BEP-032).
//!
//! A mint refuses a root CA whose validity ended: every handle minted under
//! it would be expired already.
//!
//! The member is sealed from the proxy's published identity
//! ([`bep::publish`]): sealing is public-key work, so a mint never opens the
//! proxy's key store. The Box Host a value binds is the fingerprint of the
//! proxy's sealing key, which is the name `bep serve` redeems under.
//!
//! The same control socket then registers the box with its declared egress
//! and its address stance, so the proxy admits the box's requests to those
//! authorities. Last, it records one `mint` record per member in the
//! proxy's audit log, the log the proxy's decisions go to (BEP-067).

use std::fmt;
use std::io::{self, BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bep::boxes::Stance;
use bep::control::{Reply, Request};
use bep::handle::{self, Claims, StoreRule};
use bep::module::{GITHUB, Module};
use bep::publish::{Identity, PublishError};
use bep::seal::{Breadth, Context, Member, MemberKind, MemberList, Mode};
use bep::signin::{Keychain, SignInError};
use p256::ecdsa::SigningKey;
use zeroize::Zeroizing;

/// How long a control socket request waits for the proxy.
pub(crate) const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the forget of a failed creation waits for the proxy. It is
/// short, so a stuck proxy does not hold up the end of the creation.
const FORGET_TIMEOUT: Duration = Duration::from_secs(2);

/// What a refused client key registration names, in [`MintError::Refused`].
const CLIENT_KEY: &str = "this client's signing key";

/// `~/.minimal/bep/identity.json`, where the proxy publishes its keys.
#[must_use]
pub fn identity_path() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".minimal/bep/identity.json"))
}

/// `~/.minimal/bep/control.sock`, the proxy's control socket.
#[must_use]
pub fn control_path() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".minimal/bep/control.sock"))
}

/// How much of the end of `bep.log` [`last_error_line`] reads.
const LOG_TAIL_BYTES: u64 = 64 * 1024;

/// The longest error line a refusal quotes, in characters.
const ERROR_LINE_CHARS: usize = 300;

/// The error that ends the proxy's log at `log`, or `None` when the file
/// is not read or this run of the proxy did not end in an error.
///
/// `bep.log` keeps the records of earlier runs, so only the end of the
/// log counts. When `control` is the socket file that the last `bep serve`
/// made as it started to listen, its modification time is where that run
/// starts: records time-stamped before it, and the lines before the first
/// record after it, belong to earlier runs and are not read. With no such
/// file, the start is not known, and only the end-of-log rule applies.
///
/// When the last `tracing` record is an `ERROR`, its text after the level
/// is kept, with the lines with no level after it as part of it, joined by
/// spaces. After any other record, lines with no level are what `bep`
/// printed when it stopped, and the first of them is kept, so the tail of
/// a backtrace is not quoted. An `INFO`, `WARN`, `DEBUG` or `TRACE` record
/// with no such lines after it gives `None`: an error before it did not
/// stop the proxy. Colour codes are removed, and other control characters
/// are escaped.
pub(crate) fn last_error_line(log: &Path, control: Option<&Path>) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(log).ok()?;
    let len = file.metadata().ok()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(LOG_TAIL_BYTES)))
        .ok()?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail).ok()?;
    let tail = String::from_utf8_lossy(&tail);
    let since = control
        .and_then(|control| std::fs::symlink_metadata(control).ok())
        .and_then(|meta| meta.modified().ok())
        .map(run_start_stamp);
    let line = final_error(&tail, since.as_deref())?;
    let line: String = line
        .chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .take(ERROR_LINE_CHARS)
        .collect();
    (!line.is_empty()).then_some(line)
}

/// The length of a `tracing` time stamp to the second:
/// `YYYY-MM-DDTHH:MM:SS`.
const STAMP_LEN: usize = 19;

/// `at` in UTC to the second, in the form that starts a `tracing` record,
/// so the two compare as strings.
pub(crate) fn run_start_stamp(at: std::time::SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(at)
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string()
}

/// The time stamp, to the second, that starts `line`, when it has one.
fn record_stamp(line: &str) -> Option<&str> {
    let word = line.split_whitespace().next()?;
    let stamp = word.get(..STAMP_LEN)?;
    let shape = stamp.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        10 => b == b'T',
        13 | 16 => b == b':',
        _ => b.is_ascii_digit(),
    });
    shape.then_some(stamp)
}

/// The error that ends `tail`, a run of log lines, as [`last_error_line`]
/// describes it, before its characters are escaped. `since` is the start
/// of this run as [`run_start_stamp`] gives it: the lines before the first
/// record stamped at or after it are not read, and with no such record
/// nothing is.
fn final_error(tail: &str, since: Option<&str>) -> Option<String> {
    const LEVELS: [&str; 5] = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"];
    let lines: Vec<String> = tail
        .lines()
        .map(strip_ansi)
        .filter(|line| !line.trim().is_empty())
        .collect();
    let start = match since {
        Some(since) => lines
            .iter()
            .position(|line| record_stamp(line).is_some_and(|stamp| stamp >= since))?,
        None => 0,
    };
    let lines = &lines[start..];
    let level = |line: &str| {
        line.split_whitespace()
            .take(3)
            .find(|word| LEVELS.contains(word))
            .map(str::to_owned)
    };
    let last = lines.iter().rposition(|line| level(line).is_some());
    let Some(last) = last else {
        return lines.first().map(|line| line.trim().to_owned());
    };
    let after = &lines[last + 1..];
    if level(&lines[last]).as_deref() == Some("ERROR") {
        let (_, text) = lines[last].split_once("ERROR")?;
        let parts: Vec<&str> = std::iter::once(text.trim())
            .chain(after.iter().map(|line| line.trim()))
            .filter(|part| !part.is_empty())
            .collect();
        return Some(parts.join(" "));
    }
    after.first().map(|line| line.trim().to_owned())
}

/// `line` with its ANSI colour sequences (`ESC [ ... letter`) removed.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.clone().next() == Some('[') {
                chars.next();
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Why a box's members were not minted, or the box was not registered.
#[derive(Debug)]
pub enum MintError {
    /// The host keychain did not give the sign-in item's metadata.
    SignIn(SignInError),
    /// No GitHub sign-in is held.
    NoSignIn,
    /// The proxy's published identity was not read, or is not usable.
    Identity {
        /// The identity file.
        path: PathBuf,
        /// Why.
        error: PublishError,
    },
    /// Nothing answers on the control socket.
    NotRunning {
        /// The control socket.
        path: PathBuf,
        /// Why.
        error: io::Error,
        /// The proxy's log file, `bep.log`, when the caller knows it and
        /// it exists.
        log: Option<PathBuf>,
        /// The last error line in that log, when it has one.
        last_error: Option<String>,
    },
    /// The control socket connection failed during a request.
    Control(io::Error),
    /// The proxy refused a request.
    Refused {
        /// What was asked.
        what: &'static str,
        /// The proxy's reason.
        error: String,
    },
    /// The box id is not 32 hex digits or a UUID.
    BoxId(String),
    /// The host has no random source for the client key or the handle id.
    Random,
    /// The root CA's validity ended at or before the mint.
    RootExpired,
    /// The client key store failed for a reason other than a refusal.
    KeyStore(String),
    /// The proxy holds its bound of client keys, and running boxes use each
    /// one, so it refused this client's key.
    KeysInUse {
        /// The proxy's bound.
        max: usize,
    },
    /// The rule is read from a `min --config-dir` override, and the files
    /// that `bep serve` reads hold no rule for the item, so it would not
    /// redeem the handle.
    RuleNotRead {
        /// The rule's item identifier.
        id: String,
        /// The client configuration that `bep serve` reads.
        bep_config: PathBuf,
        /// The `--config-dir` override.
        config_dir: PathBuf,
    },
    /// A configuration file that `bep serve` reads store rules from does
    /// not read, so `bep serve` holds no store rules at all.
    BepConfigUnread {
        /// The rule's item identifier.
        id: String,
        /// The file that does not read.
        file: PathBuf,
        /// Why it does not read.
        error: String,
    },
    /// `bep serve` refuses its own rule for the item when it reads it.
    BepRuleRefused {
        /// The rule's item identifier.
        id: String,
        /// The refusal, which names its file.
        refusal: String,
    },
    /// The rules that `bep serve` reads give the item a `deny` action.
    BepRuleDenied {
        /// The rule's item identifier.
        id: String,
        /// The files that `bep serve` reads store rules from.
        files: String,
    },
    /// `bep serve` holds a rule for the item in another form.
    BepRuleDiffers {
        /// The rule's item identifier.
        id: String,
        /// The files that `bep serve` reads store rules from.
        files: String,
        /// The rule fields that differ, as the configuration names them.
        fields: Vec<&'static str>,
    },
}

impl fmt::Display for MintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_for(f, false)
    }
}

/// A [`MintError`] for a box whose only proxy-served secrets are
/// `source = "store"` references. Its text names those secrets, not a
/// GitHub grant. Every other variant prints as [`MintError`] prints it.
#[derive(Debug)]
pub struct StoreOnlyMintError(pub MintError);

impl fmt::Display for StoreOnlyMintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.write_for(f, true)
    }
}

impl std::error::Error for StoreOnlyMintError {}

impl MintError {
    /// Gives a [`MintError::NotRunning`] the proxy's log at `log`, when that
    /// file exists, and its last error line. Other errors are unchanged.
    #[must_use]
    pub(crate) fn with_proxy_log(self, log: Option<&Path>) -> Self {
        match self {
            Self::NotRunning { path, error, .. } => {
                let log = log.filter(|log| log.exists());
                let last_error = log.and_then(|log| last_error_line(log, Some(&path)));
                Self::NotRunning {
                    path,
                    error,
                    log: log.map(Path::to_owned),
                    last_error,
                }
            }
            other => other,
        }
    }

    /// The error's text. `stored` says the box declares store references
    /// only, so the text names no GitHub grant.
    fn write_for(&self, f: &mut fmt::Formatter<'_>, stored: bool) -> fmt::Result {
        let declares = if stored {
            "a secret from the host's secret store"
        } else {
            "a GitHub grant"
        };
        match self {
            Self::SignIn(error) => write!(
                f,
                "Cannot start the box: the GitHub sign-in was not read from the host keychain: {error}"
            ),
            // The same text as the refusal at creation (BEP-003).
            Self::NoSignIn => write!(
                f,
                "{}",
                boxes::core::bep::BepRefusal::SignInRequired { grants: Vec::new() }
            ),
            Self::Identity {
                path,
                error: PublishError::Io { source, .. },
            } if source.kind() == io::ErrorKind::NotFound => write!(
                f,
                "Cannot start the box: it declares {declares}, and the Box Egress Proxy \
                 has not published its keys at {}.",
                path.display()
            ),
            Self::Identity { error, .. } => {
                write!(f, "Cannot start the box: it declares {declares}. {error}")
            }
            Self::NotRunning {
                path,
                error,
                log,
                last_error,
            } => {
                write!(
                    f,
                    "Cannot start the box: it declares {declares}, and the Box Egress Proxy \
                     does not answer on {}: {error}.",
                    path.display()
                )?;
                if let Some(log) = log {
                    write!(f, " The proxy's log is at {}.", log.display())?;
                }
                boxes::core::bep::write_restart_step(f, last_error.as_deref())
            }
            Self::Control(error) => write!(
                f,
                "Cannot start the box: the connection to the Box Egress Proxy failed: {error}."
            ),
            // The exact text the task fixes for a refused key registration.
            // The proxy's reason goes to the log.
            Self::Refused { what, .. } if *what == CLIENT_KEY => write!(
                f,
                "The proxy did not accept this client's signing key, so the box was not created."
            ),
            Self::Refused { what, error } => write!(
                f,
                "Cannot start the box: the Box Egress Proxy refused to register {what}: {error}."
            ),
            Self::BoxId(id) => write!(
                f,
                "Cannot start the box: its id {id} is not one the Box Egress Proxy accepts."
            ),
            Self::Random if stored => write!(
                f,
                "Cannot start the box: this machine gave no random bytes for the store handle's key."
            ),
            Self::Random => write!(
                f,
                "Cannot start the box: this machine gave no random bytes for the GitHub grant's key."
            ),
            Self::RootExpired => write!(
                f,
                "Cannot start the box: the Box Egress Proxy's root certificate is expired. \
                 Run `bep --replace-key root` to make a new one."
            ),
            Self::KeyStore(detail) => write!(
                f,
                "Cannot start the box: the host keychain did not give this client's signing key: {detail}."
            ),
            // The exact text the task fixes for a registration that the
            // bound refuses (BEP-063).
            Self::KeysInUse { max } => write!(
                f,
                "min did not create the box: the Box Egress Proxy already holds {max} client keys, \
                 and running boxes use each one. A key is freed when the last box created under it ends."
            ),
            // The exact text the task fixes for a rule that `bep serve`
            // does not read (BEP-032).
            Self::RuleNotRead {
                id,
                bep_config,
                config_dir,
            } => write!(
                f,
                "min did not mint a store handle for {id}: bep serve reads store rules from {}, \
                 not from --config-dir {}.",
                bep_config.display(),
                config_dir.display()
            ),
            Self::BepConfigUnread { id, file, error } => write!(
                f,
                "min did not mint a store handle for {id}: bep serve cannot read {}, \
                 so it holds no store rules. {error}",
                file.display()
            ),
            Self::BepRuleRefused { id, refusal } => write!(
                f,
                "min did not mint a store handle for {id}: bep serve refuses its rule for {id}. \
                 {refusal}"
            ),
            Self::BepRuleDenied { id, files } => write!(
                f,
                "min did not mint a store handle for {id}: the store rules that bep serve reads \
                 from {files} set action = \"deny\" for {id}."
            ),
            Self::BepRuleDiffers { id, files, fields } => write!(
                f,
                "min did not mint a store handle for {id}: the rule for {id} that bep serve reads \
                 from {files} has different values for {}. Give both rules the same {}.",
                fields.join(" and "),
                fields.join(" and ")
            ),
        }
    }
}

impl std::error::Error for MintError {}

/// The client's handle-signing key. [`local_client_key_at`] gives the one key a
/// [`ClientKeyStore`] keeps, and box creation reads it from
/// [`HostClientKeyStore`].
pub struct ClientKey(SigningKey);

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ClientKey").field(&self.kid()).finish()
    }
}

impl ClientKey {
    /// A new key from the operating system's random source.
    ///
    /// # Errors
    ///
    /// [`MintError::Random`] when the host gives no random bytes.
    pub fn generate() -> Result<Self, MintError> {
        // A random 32-byte string is a valid scalar except with negligible
        // odds. Draw again in that case.
        for _ in 0..8 {
            let mut bytes = Zeroizing::new([0u8; 32]);
            getrandom::fill(bytes.as_mut()).map_err(|_| MintError::Random)?;
            if let Ok(key) = SigningKey::from_bytes(&(*bytes).into()) {
                return Ok(Self(key));
            }
        }
        Err(MintError::Random)
    }

    /// The key from its 32-byte secret scalar, as a [`ClientKeyStore`] keeps
    /// it. `None` when the bytes are not a valid scalar.
    #[must_use]
    pub fn from_secret(bytes: &[u8; 32]) -> Option<Self> {
        SigningKey::from_bytes(&(*bytes).into()).ok().map(Self)
    }

    /// The 32-byte secret scalar, for a [`ClientKeyStore`] to keep.
    #[must_use]
    pub fn secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes().into())
    }

    /// The SEC1 encoding of the public half, unpadded base64url, as the
    /// control socket takes it.
    #[must_use]
    pub fn public(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.verifying_key().to_sec1_bytes())
    }

    /// The key's thumbprint, which a handle's `kid` carries.
    #[must_use]
    pub fn kid(&self) -> String {
        handle::kid(self.0.verifying_key())
    }
}

/// Why a [`ClientKeyStore`] did not give the client's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientKeyError {
    /// The store holds the key and refused this program its use.
    Refused(String),
    /// The store failed for another reason, as a locked keychain does.
    Store(String),
}

/// The store that keeps the client's one handle-signing key across
/// creations, the host keychain on a laptop.
pub trait ClientKeyStore {
    /// The key the store keeps, or `None` when it keeps none.
    ///
    /// # Errors
    ///
    /// [`ClientKeyError::Refused`] when the store holds a key and refuses
    /// it to this program.
    fn find(&self) -> Result<Option<ClientKey>, ClientKeyError>;

    /// Keeps `key` in place of any key the store holds.
    ///
    /// # Errors
    ///
    /// [`ClientKeyError::Store`] when the store does not keep it.
    fn replace(&self, key: &ClientKey) -> Result<(), ClientKeyError>;
}

/// The client's local key from `store`. A store that keeps no key gets a
/// new one. A store that refuses this program its key gets a replacement
/// (BEP-063): the key signs handles only, and every mint registers the key
/// it signs under, so the replacement needs no step from the operator. The
/// proxy at the control socket `control` registers the replacement before
/// the store keeps it, and revokes the key it replaces after the store
/// keeps it.
///
/// The client cannot read the key that the store refused, so it cannot name
/// that key to the proxy. The replacement goes to the proxy with
/// `replace_client_key`, which revokes every other registered key. The
/// steps go in this order:
///
/// 1. `register_client_key` registers the replacement and revokes nothing.
///    A proxy that is down or refuses leaves the refused key in the store,
///    and the next creation tries again.
/// 2. The store keeps the replacement. A store that fails leaves every old
///    key registered, so running boxes keep their store handles.
/// 3. `replace_client_key` revokes every other key that no running box
///    uses. A key that a running box uses keeps verifying until the last
///    such box is forgotten, and then the proxy revokes it. Before this
///    step, a pending-revoke file next to the control socket records the
///    replacement's identifier, and the client removes the file when the
///    revoke succeeds.
///    A failure here leaves the replacement registered and in the store,
///    and is logged at warn. The next creation finds the replacement in the
///    store and the pending file under its identifier, and revokes again.
///
/// A lock file next to the control socket serialises the replacement and
/// the retry across `min` processes. A creation that waited on the lock
/// reads the store again, and uses a key that another creation kept.
///
/// # Errors
///
/// [`MintError::Random`] when the host gives no random bytes, and
/// [`MintError::KeyStore`] when the store fails for another reason. A
/// replacement also fails with the control socket's errors.
pub fn local_client_key_at(
    store: &dyn ClientKeyStore,
    control: &Path,
) -> Result<ClientKey, MintError> {
    let store_error = |error| match error {
        ClientKeyError::Refused(detail) | ClientKeyError::Store(detail) => {
            MintError::KeyStore(detail)
        }
    };
    let pending = pending_revoke_path(control);
    let replacing = match store.find() {
        Ok(Some(key)) => {
            if !pending.exists() {
                return Ok(key);
            }
            // A pending revoke is retried under the lock, against the key
            // that the store holds then.
            let _lock = ReplaceLock::acquire(control);
            return match store.find() {
                Ok(Some(key)) => {
                    retry_pending_revoke(&key, control, &pending);
                    Ok(key)
                }
                Ok(None) => Ok(key),
                Err(error) => Err(store_error(error)),
            };
        }
        Ok(None) => false,
        Err(ClientKeyError::Refused(detail)) => {
            tracing::warn!(%detail, "the keychain refused the client's signing key; replacing it");
            true
        }
        Err(error) => return Err(store_error(error)),
    };
    // Two creations that both get a refusal replace the key one after the
    // other. The second one finds the first one's replacement in the store
    // and uses it, so the revoke never removes the key that the store keeps.
    let _lock = replacing.then(|| ReplaceLock::acquire(control));
    if replacing && let Ok(Some(key)) = store.find() {
        retry_pending_revoke(&key, control, &pending);
        return Ok(key);
    }
    let key = ClientKey::generate()?;
    if replacing {
        ControlClient::connect(control)?.register_client_key(&key, None)?;
    }
    if replacing && let Err(error) = std::fs::write(&pending, key.kid()) {
        // Without the file, a failed revoke below is not retried.
        tracing::warn!(path = %pending.display(), %error, "did not record the pending client key revoke");
    }
    store.replace(&key).map_err(store_error)?;
    if replacing {
        revoke_others(&key, control, &pending);
    }
    tracing::info!(kid = %key.kid(), "made a new client signing key");
    Ok(key)
}

/// An exclusive lock on the file next to the control socket at `control`.
/// It serialises the replacement of the client's key, and the retry of a
/// pending revoke, across `min` processes. The lock ends when it is dropped.
struct ReplaceLock {
    _file: Option<std::fs::File>,
}

impl ReplaceLock {
    /// Waits for the lock. A lock file that does not open, or a lock that
    /// fails, is logged at warn, and the caller goes on without the lock.
    fn acquire(control: &Path) -> Self {
        let mut name = control.as_os_str().to_owned();
        name.push(".replace-lock");
        let path = PathBuf::from(name);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .and_then(|file| file.lock().map(|()| file));
        match file {
            Ok(file) => Self { _file: Some(file) },
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "did not lock the client key replacement");
                Self { _file: None }
            }
        }
    }
}

/// The file next to the control socket at `control` that names a kept
/// replacement key whose revoke of the other keys did not finish.
fn pending_revoke_path(control: &Path) -> PathBuf {
    let mut name = control.as_os_str().to_owned();
    name.push(".revoke-pending");
    PathBuf::from(name)
}

/// Revokes every client key but `key` at the proxy at `control`, when the
/// file at `pending` names `key`. A file that names another key is stale:
/// that key is not in the store, so the file is removed.
fn retry_pending_revoke(key: &ClientKey, control: &Path, pending: &Path) {
    let Ok(named) = std::fs::read_to_string(pending) else {
        return;
    };
    if named.trim() == key.kid() {
        tracing::info!(kid = %key.kid(), "retrying the revoke of the replaced client signing keys");
        revoke_others(key, control, pending);
    } else {
        let _ = std::fs::remove_file(pending);
    }
}

/// Revokes every client key but `key` at the proxy at `control`, and
/// removes the file at `pending` when the proxy records the revoke.
fn revoke_others(key: &ClientKey, control: &Path, pending: &Path) {
    match ControlClient::connect(control).and_then(|mut client| client.replace_client_key(key)) {
        Ok(()) => {
            let _ = std::fs::remove_file(pending);
        }
        Err(error) => tracing::warn!(
            kid = %key.kid(),
            %error,
            "did not revoke the replaced client signing keys at the proxy; the next creation tries again"
        ),
    }
}

/// The keychain item that keeps the client's key: its service.
const CLIENT_KEY_SERVICE: &str = "dev.minimal.client-key";

/// The keychain item that keeps the client's key: its account.
const CLIENT_KEY_ACCOUNT: &str = "minimal";

/// The keychain item that keeps the client's key: its label.
const CLIENT_KEY_LABEL: &str = "Minimal client signing key";

/// The host keychain as a [`ClientKeyStore`]: the login keychain through
/// `/usr/bin/security` on macOS, and Secret Service on Linux. The item holds
/// the key's secret scalar, unpadded base64url. On macOS the secret goes to
/// the tool on its stdin, never on a command line.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostClientKeyStore;

impl HostClientKeyStore {
    /// The key from the item's text. An item that holds no valid key is
    /// refused, so [`local_client_key_at`] replaces it.
    fn decode(text: &Zeroizing<Vec<u8>>) -> Result<ClientKey, ClientKeyError> {
        std::str::from_utf8(text)
            .ok()
            .and_then(|text| URL_SAFE_NO_PAD.decode(text.trim()).ok())
            .map(Zeroizing::new)
            .and_then(|bytes| {
                <[u8; 32]>::try_from(bytes.as_slice())
                    .ok()
                    .map(Zeroizing::new)
            })
            .and_then(|bytes| ClientKey::from_secret(&bytes))
            .ok_or_else(|| ClientKeyError::Refused("the kept item holds no valid key".into()))
    }
}

impl ClientKeyStore for HostClientKeyStore {
    fn find(&self) -> Result<Option<ClientKey>, ClientKeyError> {
        match host_key::find()? {
            Some(text) => Self::decode(&text).map(Some),
            None => Ok(None),
        }
    }

    fn replace(&self, key: &ClientKey) -> Result<(), ClientKeyError> {
        let secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(key.secret().as_slice()));
        host_key::store(&secret)?;
        // Read the key back: a keychain tool can exit 0 and store nothing.
        match self.find() {
            Ok(Some(kept)) if kept.kid() == key.kid() => Ok(()),
            _ => Err(ClientKeyError::Store(
                "the keychain does not hold the new key after the write".into(),
            )),
        }
    }
}

#[cfg(target_os = "macos")]
/// How long a keychain tool can run. The tool can wait on an unlock or
/// access prompt that nobody answers, as in an SSH session, and box
/// creation must not wait for it forever.
const KEY_TOOL_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(target_os = "macos")]
/// Runs a keychain tool with `stdin` on its standard input, and gives its
/// output. A tool that runs past `timeout` is killed. The child is reaped
/// on every path.
fn run_key_tool(
    tool: &str,
    cmd: std::process::Command,
    stdin: Option<&str>,
) -> Result<std::process::Output, ClientKeyError> {
    run_key_tool_within(tool, cmd, stdin, KEY_TOOL_TIMEOUT)
}

#[cfg(target_os = "macos")]
fn run_key_tool_within(
    tool: &str,
    mut cmd: std::process::Command,
    stdin: Option<&str>,
    timeout: Duration,
) -> Result<std::process::Output, ClientKeyError> {
    use std::io::Read as _;
    use std::process::Stdio;
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            ClientKeyError::Store(format!("`{tool}` is not installed"))
        } else {
            ClientKeyError::Store(format!("`{tool}` did not start: {error}"))
        }
    })?;
    let stop = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take())
        && let Err(error) = pipe.write_all(input.as_bytes())
    {
        drop(pipe);
        stop(&mut child);
        return Err(ClientKeyError::Store(format!(
            "`{tool}` did not take its input: {error}"
        )));
    }
    // The pipes are read on their own threads, so a full pipe never stops
    // the tool while this thread waits on the deadline.
    let reader = |pipe: Option<Box<dyn io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = reader(
        child
            .stdout
            .take()
            .map(|pipe| Box::new(pipe) as Box<dyn io::Read + Send>),
    );
    let stderr = reader(
        child
            .stderr
            .take()
            .map(|pipe| Box::new(pipe) as Box<dyn io::Read + Send>),
    );
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                stop(&mut child);
                let _ = (stdout.join(), stderr.join());
                return Err(ClientKeyError::Store(format!(
                    "`{tool}` did not finish in {} seconds. The keychain can be locked, \
                     or it can wait for an answer to a prompt",
                    timeout.as_secs()
                )));
            }
            Err(error) => {
                stop(&mut child);
                let _ = (stdout.join(), stderr.join());
                return Err(ClientKeyError::Store(error.to_string()));
            }
        }
    };
    Ok(std::process::Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

/// The text a keychain tool printed on its standard error.
#[cfg(target_os = "macos")]
fn key_tool_error(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr).trim().to_owned()
}

#[cfg(target_os = "macos")]
mod host_key {
    use std::process::Command;

    use zeroize::{Zeroize as _, Zeroizing};

    use super::{
        CLIENT_KEY_ACCOUNT, CLIENT_KEY_LABEL, CLIENT_KEY_SERVICE, ClientKeyError, key_tool_error,
        run_key_tool,
    };

    const SECURITY: &str = "/usr/bin/security";
    /// `security` exits with the low byte of the keychain status. No item
    /// matched: `errSecItemNotFound`.
    const NOT_FOUND: i32 = 44;
    /// The keychain holds the item and refused it to this program:
    /// `errSecAuthFailed`, `errSecNoAccessForItem` and `userCanceled`.
    const REFUSED: [i32; 3] = [51, 101, 128];

    pub(super) fn find() -> Result<Option<Zeroizing<Vec<u8>>>, ClientKeyError> {
        let mut cmd = Command::new(SECURITY);
        cmd.args([
            "find-generic-password",
            "-s",
            CLIENT_KEY_SERVICE,
            "-a",
            CLIENT_KEY_ACCOUNT,
            "-w",
        ]);
        let mut out = run_key_tool(SECURITY, cmd, None)?;
        match out.status.code() {
            _ if out.status.success() => Ok(Some(Zeroizing::new(out.stdout))),
            Some(NOT_FOUND) => {
                out.stdout.zeroize();
                Ok(None)
            }
            Some(code) if REFUSED.contains(&code) => {
                out.stdout.zeroize();
                Err(ClientKeyError::Refused(key_tool_error(&out.stderr)))
            }
            _ => {
                out.stdout.zeroize();
                Err(ClientKeyError::Store(key_tool_error(&out.stderr)))
            }
        }
    }

    pub(super) fn store(secret: &str) -> Result<(), ClientKeyError> {
        // A replacement follows only a missing or a refused item. An item
        // whose access list refuses this program can refuse an update in
        // place too, so the old item goes first and a new one is added.
        delete()?;
        // Every part is quoted, and none carries a quote or a backslash:
        // the names are fixed, and the secret is base64url.
        let line = Zeroizing::new(format!(
            "add-generic-password -s \"{CLIENT_KEY_SERVICE}\" -a \"{CLIENT_KEY_ACCOUNT}\" \
             -l \"{CLIENT_KEY_LABEL}\" -w \"{secret}\"\n"
        ));
        let mut cmd = Command::new(SECURITY);
        cmd.arg("-i");
        let out = run_key_tool(SECURITY, cmd, Some(&line))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(ClientKeyError::Store(key_tool_error(&out.stderr)))
        }
    }

    /// Deletes the kept item. No item to delete is no error.
    fn delete() -> Result<(), ClientKeyError> {
        let mut cmd = Command::new(SECURITY);
        cmd.args([
            "delete-generic-password",
            "-s",
            CLIENT_KEY_SERVICE,
            "-a",
            CLIENT_KEY_ACCOUNT,
        ]);
        let out = run_key_tool(SECURITY, cmd, None)?;
        if out.status.success() || out.status.code() == Some(NOT_FOUND) {
            Ok(())
        } else {
            Err(ClientKeyError::Store(key_tool_error(&out.stderr)))
        }
    }
}

#[cfg(target_os = "linux")]
mod host_key {
    use bep::host_items::HostItems;
    use bep::secret_items::Items;
    use zeroize::Zeroizing;

    use super::{CLIENT_KEY_ACCOUNT, CLIENT_KEY_LABEL, CLIENT_KEY_SERVICE, ClientKeyError};

    /// The attributes of the item that keeps the client's key.
    const ATTRIBUTES: [(&str, &str); 2] = [
        ("service", CLIENT_KEY_SERVICE),
        ("account", CLIENT_KEY_ACCOUNT),
    ];

    pub(super) fn find() -> Result<Option<Zeroizing<Vec<u8>>>, ClientKeyError> {
        find_in(&HostItems::new())
    }

    pub(super) fn store(secret: &str) -> Result<(), ClientKeyError> {
        store_in(&HostItems::new(), secret)
    }

    /// The kept item's text. Every failure is [`ClientKeyError::Store`]: a
    /// locked keyring keeps the key, so nothing replaces it, and the error
    /// says to unlock it.
    pub(super) fn find_in(
        items: &impl Items,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ClientKeyError> {
        items
            .lookup(&ATTRIBUTES)
            .map(|held| held.filter(|text| !text.is_empty()))
            .map_err(|cause| ClientKeyError::Store(cause.with_next_step()))
    }

    pub(super) fn store_in(items: &impl Items, secret: &str) -> Result<(), ClientKeyError> {
        // Secret Service replaces the item whose attributes all match.
        items
            .store(CLIENT_KEY_LABEL, &ATTRIBUTES, secret.as_bytes())
            .map_err(|cause| ClientKeyError::Store(cause.with_next_step()))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod host_key {
    use zeroize::Zeroizing;

    use super::ClientKeyError;

    fn none<T>() -> Result<T, ClientKeyError> {
        Err(ClientKeyError::Store(
            "min keeps its signing key in the macOS Keychain or in Secret Service on Linux, and this host has neither".into(),
        ))
    }

    pub(super) fn find() -> Result<Option<Zeroizing<Vec<u8>>>, ClientKeyError> {
        none()
    }

    pub(super) fn store(_: &str) -> Result<(), ClientKeyError> {
        none()
    }
}

/// The end of the root CA's validity, the expiry of every handle minted
/// under it. A root whose validity ends at or before `now` mints nothing.
fn root_expiry(identity: &Identity, identity_path: &Path, now: u64) -> Result<u64, MintError> {
    let not_after = identity
        .root_not_after()
        .map_err(|error| MintError::Identity {
            path: identity_path.to_owned(),
            error,
        })?;
    if not_after <= now {
        tracing::error!(not_after, now, "refused a mint under an expired root CA");
        return Err(MintError::RootExpired);
    }
    Ok(not_after)
}

/// What one read of the proxy's audit log gave back.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditBatch {
    /// The record lines, in log order, as the log holds them.
    pub lines: Vec<String>,
    /// The lines the proxy skipped because they are not records.
    pub skipped: usize,
    /// The proxy's log has no directory yet.
    pub no_log: bool,
}

/// The records of a followed audit read, batch by batch.
pub struct AuditStream {
    client: ControlClient,
    /// The bytes of a line that the proxy has not finished.
    pending: Vec<u8>,
    /// The records read since the last `caught_up` line.
    batch: AuditBatch,
}

impl AuditStream {
    fn new(client: ControlClient) -> Self {
        Self {
            client,
            pending: Vec::new(),
            batch: AuditBatch::default(),
        }
    }

    /// The next batch: the records up to the proxy's next `caught_up` line.
    /// `None` when the read timed out first. The records read so far are
    /// kept for the next call.
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the connection fails or closes, and
    /// [`MintError::Refused`] when the proxy refuses the read.
    pub fn next_batch(&mut self) -> Result<Option<AuditBatch>, MintError> {
        loop {
            match self.client.stream.read_until(b'\n', &mut self.pending) {
                Ok(0) => return Err(MintError::Control(io::ErrorKind::UnexpectedEof.into())),
                Ok(_) if !self.pending.ends_with(b"\n") => {
                    return Err(MintError::Control(io::ErrorKind::UnexpectedEof.into()));
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(MintError::Control(error)),
            }
            let line = std::mem::take(&mut self.pending);
            let reply: bep::control::AuditReply =
                serde_json_lenient::from_slice(&line).map_err(|error| {
                    MintError::Control(io::Error::new(io::ErrorKind::InvalidData, error))
                })?;
            if !reply.ok {
                return Err(MintError::Refused {
                    what: "the read of its audit log",
                    error: reply.error.unwrap_or_default(),
                });
            }
            if let Some(record) = reply.record {
                self.batch.lines.push(record);
            }
            if reply.caught_up {
                self.batch.skipped = reply.skipped;
                self.batch.no_log = reply.no_log;
                return Ok(Some(std::mem::take(&mut self.batch)));
            }
        }
    }
}

/// One connection to the proxy's control socket.
pub struct ControlClient {
    path: PathBuf,
    stream: BufReader<UnixStream>,
}

impl ControlClient {
    /// Connects to the control socket at `path`.
    ///
    /// # Errors
    ///
    /// [`MintError::NotRunning`] when nothing answers there.
    pub fn connect(path: &Path) -> Result<Self, MintError> {
        Self::connect_with_timeout(path, CONTROL_TIMEOUT)
    }

    /// Connects to the control socket at `path`, and waits at most
    /// `timeout` for each read and write.
    fn connect_with_timeout(path: &Path, timeout: Duration) -> Result<Self, MintError> {
        let not_running = |error| MintError::NotRunning {
            path: path.to_owned(),
            error,
            log: None,
            last_error: None,
        };
        let stream = UnixStream::connect(path).map_err(not_running)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(not_running)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(not_running)?;
        Ok(Self {
            path: path.to_owned(),
            stream: BufReader::new(stream),
        })
    }

    fn ask(
        &mut self,
        request: &impl serde::Serialize,
        what: &'static str,
    ) -> Result<Reply, MintError> {
        let mut line = serde_json_lenient::to_string(request).map_err(|error| {
            MintError::Control(io::Error::new(io::ErrorKind::InvalidData, error))
        })?;
        line.push('\n');
        self.stream
            .get_mut()
            .write_all(line.as_bytes())
            .map_err(MintError::Control)?;
        let mut answer = String::new();
        let read = self
            .stream
            .read_line(&mut answer)
            .map_err(MintError::Control)?;
        if read == 0 {
            return Err(MintError::Control(io::ErrorKind::UnexpectedEof.into()));
        }
        let reply: Reply = serde_json_lenient::from_str(&answer).map_err(|error| {
            MintError::Control(io::Error::new(io::ErrorKind::InvalidData, error))
        })?;
        if reply.ok {
            Ok(reply)
        } else {
            Err(MintError::Refused {
                what,
                error: reply.error.unwrap_or_default(),
            })
        }
    }

    /// Reads the audit records whose subject is one of `subjects`, each
    /// box id in the proxy's text form, from the proxy's log (BEP-042). The
    /// proxy reads its log files, and this client opens none of them.
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the connection fails, and
    /// [`MintError::Refused`] when the proxy refuses the read. A proxy that
    /// sends nothing for the connection's read timeout gives
    /// [`MintError::Control`] with [`io::ErrorKind::TimedOut`], so the read
    /// never waits without end.
    pub fn read_audit(mut self, subjects: &[String]) -> Result<AuditBatch, MintError> {
        self.send_audit(subjects, false)?;
        let mut stream = AuditStream::new(self);
        stream
            .next_batch()?
            .ok_or_else(|| MintError::Control(io::ErrorKind::TimedOut.into()))
    }

    /// Reads the audit records whose subject is one of `subjects`, and then
    /// each new one as the proxy writes it, until the stream is dropped and
    /// the connection closes.
    /// Each [`AuditStream::next_batch`] waits at most `poll` for the proxy.
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the request is not sent.
    pub fn follow_audit(
        mut self,
        subjects: &[String],
        poll: Duration,
    ) -> Result<AuditStream, MintError> {
        self.stream
            .get_ref()
            .set_read_timeout(Some(poll))
            .map_err(MintError::Control)?;
        self.send_audit(subjects, true)?;
        Ok(AuditStream::new(self))
    }

    fn send_audit(&mut self, subjects: &[String], follow: bool) -> Result<(), MintError> {
        let mut line = serde_json_lenient::to_string(&bep::control::AuditRequest::ReadAudit {
            subjects: subjects.to_vec(),
            follow,
        })
        .map_err(|error| MintError::Control(io::Error::new(io::ErrorKind::InvalidData, error)))?;
        line.push('\n');
        self.stream
            .get_mut()
            .write_all(line.as_bytes())
            .map_err(MintError::Control)?;
        tracing::debug!(?subjects, follow, path = %self.path.display(), "asked the proxy for the audit records");
        Ok(())
    }

    /// Registers `key` with the proxy, so it verifies handles signed under
    /// it (BEP-063). With `box_id`, the proxy records that the box uses the
    /// key, and keeps the key until the box is forgotten.
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the connection fails,
    /// [`MintError::KeysInUse`] when the proxy's bound is full of keys that
    /// running boxes use, and [`MintError::Refused`] when the proxy refuses
    /// the key for another reason.
    pub fn register_client_key(
        &mut self,
        key: &ClientKey,
        box_id: Option<&str>,
    ) -> Result<(), MintError> {
        let kid = key.kid();
        match self.ask(
            &Request::RegisterClientKey {
                key: key.public(),
                box_id: box_id.map(str::to_owned),
            },
            CLIENT_KEY,
        ) {
            Ok(_) => {
                // The info line is at the key's first use, in
                // [`local_client_key_at`]. Each mint registers the key again.
                tracing::debug!(kid, "registered the client signing key with the proxy");
                Ok(())
            }
            Err(error) => {
                if let MintError::Refused { error: reason, .. } = &error {
                    tracing::warn!(kid, reason, "the proxy refused the client signing key");
                    if let Some(max) = bep::control::keys_in_use_bound(reason) {
                        return Err(MintError::KeysInUse { max });
                    }
                }
                Err(error)
            }
        }
    }

    /// Registers `key` with the proxy in place of every other client key,
    /// which the proxy revokes (BEP-063).
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the connection fails, and
    /// [`MintError::Refused`] when the proxy refuses the key or does not
    /// record the revocation.
    pub fn replace_client_key(&mut self, key: &ClientKey) -> Result<(), MintError> {
        let kid = key.kid();
        match self.ask(&Request::ReplaceClientKey { key: key.public() }, CLIENT_KEY) {
            Ok(reply) => {
                for revoked in &reply.revoked {
                    tracing::info!(kid = %revoked, replacement = %kid, "revoked the replaced client signing key at the proxy");
                }
                Ok(())
            }
            Err(error) => {
                if let MintError::Refused { error: reason, .. } = &error {
                    tracing::warn!(
                        kid,
                        reason,
                        "the proxy refused the replacement client signing key"
                    );
                }
                Err(error)
            }
        }
    }

    /// Asks the proxy to re-certify its root for the current store rules,
    /// after `min secret set` wrote one (BEP-013). The proxy replies after
    /// it re-issued the root and published it to the identity file, so a box
    /// created after an `Ok` reads a root that permits the rule's authorities.
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the connection fails, and
    /// [`MintError::Refused`] when the proxy did not re-issue or publish the
    /// root, with its reason.
    pub fn recertify_root(&mut self) -> Result<(), MintError> {
        self.ask(
            &bep::control::RecertifyRequest::RecertifyRoot,
            "the re-issue of its root certificate",
        )?;
        tracing::debug!("the proxy re-certified its root for the store rules");
        Ok(())
    }

    /// Tells the proxy to forget the box `box_id`.
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the connection fails, and
    /// [`MintError::Refused`] when the proxy refuses the request.
    pub fn forget_box(&mut self, box_id: &str) -> Result<(), MintError> {
        self.ask(
            &Request::ForgetBox {
                box_id: box_id.to_owned(),
            },
            "the box's removal",
        )?;
        tracing::debug!(box_id, "withdrew the box's declared egress from the proxy");
        Ok(())
    }

    /// Records the mint of the member `identifier` for the box `box_id` in
    /// the proxy's audit log (BEP-067).
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the connection fails, and
    /// [`MintError::Refused`] when the proxy refuses the record.
    pub fn record_mint(&mut self, box_id: &str, identifier: &str) -> Result<(), MintError> {
        self.ask(
            &Request::RecordMint {
                box_id: box_id.to_owned(),
                identifier: identifier.to_owned(),
            },
            "the mint record",
        )?;
        tracing::debug!(box_id, identifier, "recorded the mint with the proxy");
        Ok(())
    }

    /// Revokes every sealed value that names the box `box_id`, and records
    /// the revocation in the proxy's audit log (BEP-043, BEP-067). `minvmd`
    /// sends this request when a live box is destroyed, and `min` never
    /// does, so only the tests use it here.
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the connection fails, and
    /// [`MintError::Refused`] when the proxy refuses the revocation.
    #[cfg(test)]
    pub(crate) fn revoke_box(&mut self, box_id: &str) -> Result<(), MintError> {
        self.ask(
            &Request::RevokeBox {
                box_id: box_id.to_owned(),
            },
            "the box's revocation",
        )?;
        tracing::debug!(box_id, "revoked the box's sealed values at the proxy");
        Ok(())
    }

    /// Registers the box `box_id` with its declared egress and its address
    /// stance. `owner` is the listener of the proxy that the box's VM host
    /// starts: only that host's `live_boxes` list drops the box's kept
    /// registration after a restart (#4077).
    ///
    /// # Errors
    ///
    /// [`MintError::Control`] when the connection fails, and
    /// [`MintError::Refused`] when the proxy refuses the registration.
    pub fn register_box(
        &mut self,
        box_id: &str,
        egress: &[String],
        stance: Stance,
        owner: Option<&str>,
    ) -> Result<(), MintError> {
        self.ask(
            &Request::RegisterBox {
                box_id: box_id.to_owned(),
                egress: egress.to_vec(),
                stance,
                owner: owner.map(str::to_owned),
            },
            "the box",
        )?;
        tracing::debug!(
            box_id,
            authorities = egress.len(),
            "registered the box's declared egress with the proxy"
        );
        Ok(())
    }
}

/// A box id as the proxy names a box: 32 lowercase hex digits. A UUID loses
/// its hyphens.
///
/// # Errors
///
/// [`MintError::BoxId`] for any other text.
pub fn box_id_hex(box_id: &str) -> Result<String, MintError> {
    let digits: String = box_id.trim().chars().filter(|c| *c != '-').collect();
    if digits.len() == 32 && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(digits.to_ascii_lowercase())
    } else {
        Err(MintError::BoxId(box_id.to_owned()))
    }
}

/// A unique handle id: 128 random bits as lowercase hex.
fn handle_id() -> Result<String, MintError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| MintError::Random)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The authorities of `module`, each `host` or `host:port`, as a handle's
/// `authorities` carries them.
fn module_authorities(module: &Module) -> Vec<String> {
    module
        .hosts
        .iter()
        .map(|authority| {
            if authority.port == bep::module::HTTPS_PORT {
                authority.host.to_owned()
            } else {
                format!("{}:{}", authority.host, authority.port)
            }
        })
        .collect()
}

/// The claims of a sign-in reference for box `box_id` on Box Host `node`:
/// the module as its store, the sign-in's `instance` as its identifier, the
/// module's authorities as its own, no injection form, and
/// `expiry` as its expiry.
#[must_use]
pub fn sign_in_claims(
    box_id: &str,
    node: &str,
    module: &Module,
    instance: &str,
    now: u64,
    expiry: u64,
    jti: String,
) -> Claims {
    Claims {
        sub: box_id.to_owned(),
        node_id: node.to_owned(),
        store: module.id.to_owned(),
        id: instance.to_owned(),
        authorities: module_authorities(module),
        inject: None,
        iat: now,
        exp: expiry,
        jti,
        github: None,
    }
}

/// One grant's sealed value.
pub struct Minted {
    /// The grant: the environment variable the value is for.
    pub grant: String,
    /// The sealed value. The create request carries it to the box, which
    /// holds it in the grant's environment variable (BEP-007).
    pub sealed: Zeroizing<String>,
    /// The member's expiry, in seconds since the Unix epoch: the end of the
    /// root CA's validity.
    pub expiry: u64,
}

impl fmt::Debug for Minted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Minted")
            .field("grant", &self.grant)
            .field("sealed", &"<redacted>")
            .field("expiry", &self.expiry)
            .finish()
    }
}

/// A box with GitHub grants, as the mint and the registration read it.
#[derive(Debug, Clone)]
pub struct GrantBox {
    /// The box id the host minted for this creation.
    pub box_id: String,
    /// The GitHub grants, by the environment variable each one lands in.
    pub grants: Vec<String>,
    /// The narrowing of each grant whose scopes name repositories, by the
    /// grant's name. A grant with none is minted `full` (BEP-057).
    pub narrowings: std::collections::BTreeMap<String, bep::handle::Narrowing>,
    /// The authorities the box's declared egress admits.
    pub egress: Vec<String>,
    /// The box's address stance.
    pub stance: Stance,
    /// The owner the box registers under ([`ControlClient::register_box`]).
    pub owner: Option<String>,
}

/// Mints and seals a sign-in reference for each of `grant_box`'s grants
/// under `key`, and registers the box and then the key with the proxy over
/// `control` (BEP-005, BEP-063). `now` is the time of the mint, in seconds
/// since the Unix epoch.
///
/// The client's key is registered last, after every other step succeeded,
/// so a failed mint leaves no key the proxy trusts and no box uses. After
/// it, one `mint` record per member goes to the proxy's audit log
/// (BEP-067). A record the proxy does not take is a warn line, and the
/// mint stands: the box and its key are registered by then. When
/// the key's registration fails, the box is forgotten again, so a failed
/// mint leaves neither a key nor a box behind. The
/// sealed values leave this process only after this function returns, so
/// no handle is delivered under a key the proxy does not know. Nothing
/// here asks for a sign-in: the keychain gives the item's metadata only.
///
/// # Errors
///
/// [`MintError::NoSignIn`] when no sign-in is held, [`MintError::SignIn`]
/// when the keychain does not give it, [`MintError::Identity`] when the
/// identity has no usable sealing key or root validity, and the control
/// socket's errors.
pub fn mint_and_register(
    keychain: &dyn Keychain,
    identity: &Identity,
    identity_path: &Path,
    control: &mut ControlClient,
    key: &ClientKey,
    grant_box: &GrantBox,
    now: u64,
) -> Result<Vec<Minted>, MintError> {
    let box_id = box_id_hex(&grant_box.box_id)?;
    let held = keychain
        .metadata()
        .map_err(MintError::SignIn)?
        .ok_or(MintError::NoSignIn)?;
    let identity_error = |error| MintError::Identity {
        path: identity_path.to_owned(),
        error,
    };
    let sealing = identity
        .key(bep::keys::Role::Sealing)
        .map_err(identity_error)?;
    // BEP-005: the member lives as long as the root it is trusted under.
    let expiry = root_expiry(identity, identity_path, now)?;
    // The Box Host is the sealing key's fingerprint, the name `bep serve`
    // opens values under.
    let node = sealing.kid();

    let mut minted = Vec::with_capacity(grant_box.grants.len());
    let mut identifiers = Vec::with_capacity(grant_box.grants.len());
    for grant in &grant_box.grants {
        let narrowing = grant_box.narrowings.get(grant).cloned();
        let breadth = if narrowing.is_some() {
            Breadth::Narrow
        } else {
            Breadth::Full
        };
        let mut claims = sign_in_claims(
            &box_id,
            &node,
            &GITHUB,
            &held.instance,
            now,
            expiry,
            handle_id()?,
        );
        // BEP-057: the narrowing is in the signed handle, so the proxy
        // reads it only from a handle that verifies.
        claims.github = narrowing;
        identifiers.push(claims.identifier());
        let jws = Zeroizing::new(handle::sign(&key.0, &claims));
        let context = Context {
            box_id: box_id.clone(),
            host: node.clone(),
            module: GITHUB.id.to_owned(),
            host_set_version: GITHUB.host_set_version,
            mode: Mode::User,
            iat: now,
            expiry,
            kid: node.clone(),
        };
        let members = MemberList {
            members: vec![Member {
                kind: MemberKind::SignIn,
                breadth,
                jws,
                exp: Some(expiry),
            }],
            default_owner: None,
        };
        let sealed = Zeroizing::new(identity.seal(&context, &members).map_err(identity_error)?);
        tracing::info!(
            box_id = %box_id,
            module = GITHUB.id,
            expiry,
            "minted a GitHub sign-in reference"
        );
        minted.push(Minted {
            grant: grant.clone(),
            sealed,
            expiry,
        });
    }

    if let Err(error) = control.register_box(
        &box_id,
        &grant_box.egress,
        grant_box.stance,
        grant_box.owner.as_deref(),
    ) {
        // BEP-003: a reply that fails, a read timeout for one, can follow a
        // box the proxy stored. That connection can still carry the late
        // reply, so the forget goes over a new one.
        if !matches!(error, MintError::NotRunning { .. }) {
            forget_on_a_new_connection(&control.path, &box_id, "its registration failed");
        }
        return Err(error);
    }
    // BEP-063: the key is registered before a handle signed under it is
    // delivered. It goes last, so no failed step leaves it registered.
    // A failed key reply, a read timeout for one, can leave the late reply
    // on this connection, so the forget goes over a new one here too.
    if let Err(error) = control.register_client_key(key, Some(&box_id)) {
        forget_on_a_new_connection(&control.path, &box_id, "its key was refused");
        return Err(error);
    }
    // BEP-067: one `mint` record per member, through the proxy, the log's
    // only writer.
    for identifier in &identifiers {
        if let Err(error) = control.record_mint(&box_id, identifier) {
            tracing::warn!(
                box_id = %box_id,
                identifier = %identifier,
                error = %error,
                "the proxy did not record the mint"
            );
        }
    }
    Ok(minted)
}

/// The claims of a store handle for box `box_id` on Box Host `node`, under
/// `rule`: its store and identifier, its registered authorities as the
/// authorities, its injection form, and `expiry` as the expiry.
#[must_use]
pub fn store_claims(
    box_id: &str,
    node: &str,
    rule: &StoreRule,
    now: u64,
    expiry: u64,
    jti: String,
) -> Claims {
    Claims {
        sub: box_id.to_owned(),
        node_id: node.to_owned(),
        store: rule.store.clone(),
        id: rule.id.clone(),
        authorities: rule.authorities.clone(),
        inject: Some(rule.inject.clone()),
        iat: now,
        exp: expiry,
        jti,
        github: None,
    }
}

/// One minted store handle.
pub struct StoreHandle {
    /// The handle, a JWS of `typ` `gatehouse-store-handle+jws`.
    pub jws: Zeroizing<String>,
    /// The handle's unique id.
    pub jti: String,
    /// The handle's expiry, in seconds since the Unix epoch: the end of the
    /// root CA's validity.
    pub expiry: u64,
}

impl fmt::Debug for StoreHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreHandle")
            .field("jws", &"<redacted>")
            .field("jti", &self.jti)
            .field("expiry", &self.expiry)
            .finish()
    }
}

/// Mints a store handle for the box `box_id` under `rule`, signed under
/// `key`, and registers `key` with the proxy over `control` before it
/// returns the handle (BEP-063). `now` is the time of the mint, in seconds
/// since the Unix epoch.
///
/// The handle's Box Host is the fingerprint of the proxy's sealing key, and
/// its expiry is the end of the root CA's validity. The handle carries no
/// value: the proxy reads the value from the store at each request.
///
/// # Errors
///
/// [`MintError::BoxId`] for a box id that is not one,
/// [`MintError::Identity`] when the identity has no usable sealing key or
/// root validity, [`MintError::RootExpired`] when that validity ended, and
/// the control socket's errors. A refused key is [`MintError::Refused`].
/// [`MintError::RuleNotRead`], [`MintError::BepConfigUnread`],
/// [`MintError::BepRuleRefused`], [`MintError::BepRuleDenied`] and
/// [`MintError::BepRuleDiffers`] when `config_dir`, the `min --config-dir`
/// override, gives a rule that `bep serve` does not hold as given.
#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct fact of the mint, and the caller holds each one"
)]
pub fn mint_store_handle(
    identity: &Identity,
    identity_path: &Path,
    control: &mut ControlClient,
    key: &ClientKey,
    box_id: &str,
    rule: &StoreRule,
    config_dir: Option<&Path>,
    now: u64,
) -> Result<StoreHandle, MintError> {
    if let Some(dir) = config_dir {
        let bep_config = paths::minimal_config_dir_with_override(None).join("config.toml");
        bep_reads_store_rule(
            rule,
            dir,
            &bep_config,
            Path::new(crate::config::ORGANIZATION_CONFIG_PATH),
        )?;
    }
    let box_id = box_id_hex(box_id)?;
    let node = identity
        .key(bep::keys::Role::Sealing)
        .map_err(|error| MintError::Identity {
            path: identity_path.to_owned(),
            error,
        })?
        .kid();
    let expiry = root_expiry(identity, identity_path, now)?;
    let jti = handle_id()?;
    let claims = store_claims(&box_id, &node, rule, now, expiry, jti.clone());
    let jws = Zeroizing::new(handle::sign(&key.0, &claims));
    // BEP-063: the key is registered before the handle leaves this process.
    control.register_client_key(key, Some(&box_id))?;
    tracing::info!(
        box_id = %box_id,
        store = %rule.store,
        id = %rule.id,
        authorities = ?rule.authorities,
        jti,
        expiry,
        "minted a store handle"
    );
    Ok(StoreHandle { jws, jti, expiry })
}

/// A store reference that a `[secret-store-rules]` rule accepted: the grant
/// the value lands in, and the rule the proxy redeems it under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreGrant {
    /// The grant: the environment variable the value is for.
    pub grant: String,
    /// The accepted rule, in the form the proxy holds it.
    pub rule: StoreRule,
}

/// Mints a store handle for each of `grants` for the box `box_id`, and
/// seals each one as a `store` member (BEP-032, BEP-063). Each grant gets
/// its own sealed value. [`mint_store_handle`] registers `key` before it
/// gives a handle, so no handle leaves this process under a key the proxy
/// does not know. After each mint, one `mint` record goes to the proxy's
/// audit log (BEP-067). A record that the proxy does not take is a warn
/// line, and the mint stands.
///
/// The box must be registered with the proxy before this runs: the caller
/// does that, and forgets the box when this fails.
///
/// # Errors
///
/// As [`mint_store_handle`] says, and [`MintError::Identity`] when the
/// value does not seal.
#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct fact of the mint, and the caller holds each one"
)]
pub fn mint_store_members(
    identity: &Identity,
    identity_path: &Path,
    control: &mut ControlClient,
    key: &ClientKey,
    box_id: &str,
    grants: &[StoreGrant],
    config_dir: Option<&Path>,
    now: u64,
) -> Result<Vec<Minted>, MintError> {
    let mut minted = Vec::with_capacity(grants.len());
    if grants.is_empty() {
        return Ok(minted);
    }
    let box_id = box_id_hex(box_id)?;
    let identity_error = |error| MintError::Identity {
        path: identity_path.to_owned(),
        error,
    };
    let node = identity
        .key(bep::keys::Role::Sealing)
        .map_err(identity_error)?
        .kid();
    for grant in grants {
        let handle = mint_store_handle(
            identity,
            identity_path,
            control,
            key,
            &box_id,
            &grant.rule,
            config_dir,
            now,
        )?;
        // The proxy opens every value under its one module, so a store
        // member is sealed under it too, as `bep serve` reads it.
        let context = Context {
            box_id: box_id.clone(),
            host: node.clone(),
            module: GITHUB.id.to_owned(),
            host_set_version: GITHUB.host_set_version,
            mode: Mode::User,
            iat: now,
            expiry: handle.expiry,
            kid: node.clone(),
        };
        let members = MemberList {
            members: vec![Member {
                kind: MemberKind::Store,
                breadth: Breadth::Full,
                jws: handle.jws,
                exp: Some(handle.expiry),
            }],
            default_owner: None,
        };
        let sealed = Zeroizing::new(identity.seal(&context, &members).map_err(identity_error)?);
        let identifier = format!("{}:{}", grant.rule.store, grant.rule.id);
        if let Err(error) = control.record_mint(&box_id, &identifier) {
            tracing::warn!(
                box_id = %box_id,
                identifier = %identifier,
                error = %error,
                "the proxy did not record the mint"
            );
        }
        tracing::info!(
            box_id = %box_id,
            grant = %grant.grant,
            identifier = %identifier,
            jti = %handle.jti,
            "sealed a store handle as a store member"
        );
        minted.push(Minted {
            grant: grant.grant.clone(),
            sealed,
            expiry: handle.expiry,
        });
    }
    Ok(minted)
}

/// Refuses `rule`, read under the `min --config-dir` override `config_dir`,
/// unless `bep serve` holds the same rule (BEP-032). `bep serve` reads
/// `bep_config` merged over `organization` and never the override, because
/// `minvmd` starts it with no `--config-dir`. A handle under a rule that it
/// does not hold, or holds in another form, is not redeemed as minted. Each
/// cause has its own error, so the person edits the right file.
fn bep_reads_store_rule(
    rule: &StoreRule,
    config_dir: &Path,
    bep_config: &Path,
    organization: &Path,
) -> Result<(), MintError> {
    let user = paths::minimal_config_dir_with_override(Some(config_dir)).join("config.toml");
    if user == bep_config {
        return Ok(());
    }
    let id = rule.id.clone();
    let module_hosts = crate::config::store_module_hosts();
    // A file that does not read gives `bep serve` no rules at all.
    let read = boxes::client::config::read_client_store_rules(
        bep_config,
        organization,
        crate::config::store_deny_set(&module_hosts),
    )
    .map_err(|err| MintError::BepConfigUnread {
        id: id.clone(),
        file: bep_config.to_owned(),
        error: err.to_string(),
    })?;
    if let Some(err) = &read.organization_error {
        return Err(MintError::BepConfigUnread {
            id,
            file: organization.to_owned(),
            error: err.to_string(),
        });
    }
    if let Some(refusal) = read.refused.iter().find(|r| r.rule == rule.id) {
        return Err(MintError::BepRuleRefused {
            id,
            refusal: refusal.to_string(),
        });
    }
    let files = if organization.exists() {
        format!("{} and {}", bep_config.display(), organization.display())
    } else {
        bep_config.display().to_string()
    };
    let Some(held) = read.rules.get(&rule.id) else {
        return Err(MintError::RuleNotRead {
            id,
            bep_config: bep_config.to_owned(),
            config_dir: config_dir.to_owned(),
        });
    };
    if held.action == Some(boxes::core::bep::StoreAction::Deny) {
        return Err(MintError::BepRuleDenied { id, files });
    }
    let fields = StoreRule::from_config(&rule.id, held).map_or_else(
        || vec!["header and basic_auth"],
        |held| differing_fields(&held, rule),
    );
    if fields.is_empty() {
        return Ok(());
    }
    Err(MintError::BepRuleDiffers { id, files, fields })
}

/// The configuration fields in which `held`, the rule `bep serve` holds,
/// differs from `rule`, the rule `min` mints under.
fn differing_fields(held: &StoreRule, rule: &StoreRule) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if held.store != rule.store {
        fields.push("store");
    }
    if held.authorities != rule.authorities {
        fields.push("authorities");
    }
    match (&held.inject, &rule.inject) {
        (
            handle::Inject::Header { name, prefix },
            handle::Inject::Header {
                name: other_name,
                prefix: other_prefix,
            },
        ) => {
            if name != other_name {
                fields.push("header");
            }
            if prefix != other_prefix {
                fields.push("prefix");
            }
        }
        (handle::Inject::BasicAuth { field }, handle::Inject::BasicAuth { field: other }) => {
            if field != other {
                fields.push("basic_auth");
            }
        }
        _ => fields.push("header and basic_auth"),
    }
    fields
}

/// Tells the proxy at `path` to forget `box_id` over a new connection, so
/// no late reply to an earlier request reads as the forget's answer. A
/// forget that fails is logged with `after` as its cause.
fn forget_on_a_new_connection(path: &Path, box_id: &str, after: &str) {
    let forgot = ControlClient::connect_with_timeout(path, FORGET_TIMEOUT)
        .and_then(|mut fresh| fresh.forget_box(box_id));
    if let Err(forget) = forgot {
        tracing::warn!(
            box_id = %box_id,
            error = %forget,
            "the proxy did not forget the box after {after}"
        );
    }
}

/// A box the proxy holds for a creation that has not finished. Dropped
/// before [`ProxyRegistration::keep`], it tells the proxy to forget the
/// box, so a creation that fails after the mint leaves no declared egress
/// behind (BEP-003).
///
/// The client's key stays registered: the control socket has no request
/// that withdraws a key. The forget ends the box's use of the key, and the
/// client keeps that key for its next mint.
///
/// The forget runs only on a failed creation. A Ctrl-C ends the process
/// in `std::process::exit`, which runs no destructor, so it leaves the box
/// at the proxy until the box's destroy forgets it: `minvmd` revokes and
/// forgets a live box when it withdraws the box's row. Inside a
/// tokio runtime it runs on a blocking thread, so it never holds up a
/// runtime worker. It waits at most [`FORGET_TIMEOUT`] for each read and
/// write.
#[must_use = "a dropped registration forgets the box at the proxy"]
#[derive(Debug)]
pub struct ProxyRegistration {
    control_path: PathBuf,
    box_id: Option<String>,
}

impl ProxyRegistration {
    /// A registration of the box `box_id` with the proxy that serves
    /// `control_path`.
    ///
    /// # Errors
    ///
    /// [`MintError::BoxId`] when `box_id` is not a box id.
    pub fn new(control_path: PathBuf, box_id: &str) -> Result<Self, MintError> {
        Ok(Self {
            control_path,
            box_id: Some(box_id_hex(box_id)?),
        })
    }

    /// Keeps the box at the proxy: the creation finished.
    pub fn keep(mut self) {
        self.box_id = None;
    }
}

impl Drop for ProxyRegistration {
    fn drop(&mut self) {
        let Some(box_id) = self.box_id.take() else {
            return;
        };
        let control_path = std::mem::take(&mut self.control_path);
        let forget = move || {
            let forgot = ControlClient::connect_with_timeout(&control_path, FORGET_TIMEOUT)
                .and_then(|mut control| control.forget_box(&box_id));
            if let Err(error) = forgot {
                tracing::warn!(
                    box_id = %box_id,
                    error = %error,
                    "the proxy did not forget the box after its creation failed"
                );
            }
        };
        match tokio::runtime::Handle::try_current() {
            // The runtime waits for its blocking threads before it shuts
            // down, so a runtime shutdown does not lose the forget. A
            // Ctrl-C exits the process with no drop, and the box's
            // destroy forgets that box.
            Ok(runtime) => drop(runtime.spawn_blocking(forget)),
            Err(_) => forget(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::sync::Arc;

    use bep::boxes::BoxRegistry;
    use bep::control::{Control, Registry};
    use bep::handle::Inject;
    use bep::publish::PublishedKey;
    use bep::seal::{ProxyKey, ProxyPublicKey};

    use super::*;

    const BOX_ID: &str = "0192f0c1-7a2b-7c3d-8e4f-a0b1c2d3e4f5";
    const BOX_HEX: &str = "0192f0c17a2b7c3d8e4fa0b1c2d3e4f5";
    const NOW: u64 = 1_800_000_000;
    const ROOT_END: u64 = 2_000_000_000;

    fn published(key: &ProxyPublicKey) -> PublishedKey {
        PublishedKey {
            public: URL_SAFE_NO_PAD.encode(key.to_sec1_bytes()),
            kid: key.kid(),
            store: None,
        }
    }

    fn proxy_identity(root_not_after: u64) -> (ProxyKey, Identity) {
        let sealing = ProxyKey::generate().unwrap();
        let identity = Identity {
            sealing: Some(published(&sealing.public())),
            root: Some(published(&ProxyKey::generate().unwrap().public())),
            signing: Some(published(&ProxyKey::generate().unwrap().public())),
            root_not_after: Some(root_not_after),
            root_certificate: None,
        };
        (sealing, identity)
    }

    fn rule() -> StoreRule {
        StoreRule {
            store: "keychain".into(),
            id: "npm-token".into(),
            authorities: vec!["registry.npmjs.org".into()],
            inject: Inject::Header {
                name: "Authorization".into(),
                prefix: Some("Bearer ".into()),
            },
        }
    }

    /// A key store that refuses its key until it keeps a replacement, as a
    /// keychain does to a rebuilt program.
    #[derive(Default)]
    struct RefusingOnce {
        replaced: RefCell<bool>,
        kept: RefCell<Option<[u8; 32]>>,
    }

    impl ClientKeyStore for RefusingOnce {
        fn find(&self) -> Result<Option<ClientKey>, ClientKeyError> {
            if !*self.replaced.borrow() {
                return Err(ClientKeyError::Refused("not this program".into()));
            }
            Ok(self.kept.borrow().and_then(|b| ClientKey::from_secret(&b)))
        }

        fn replace(&self, key: &ClientKey) -> Result<(), ClientKeyError> {
            *self.kept.borrow_mut() = Some(*key.secret());
            *self.replaced.borrow_mut() = true;
            Ok(())
        }
    }

    /// A key store that is locked: it gives no key and keeps none.
    struct Locked;

    impl ClientKeyStore for Locked {
        fn find(&self) -> Result<Option<ClientKey>, ClientKeyError> {
            Err(ClientKeyError::Store("locked".into()))
        }

        fn replace(&self, _: &ClientKey) -> Result<(), ClientKeyError> {
            Err(ClientKeyError::Store("locked".into()))
        }
    }

    /// A control socket that refuses every request, on a thread of its own.
    fn serve_refusing(path: &Path) {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let mut read = BufReader::new(stream.try_clone().unwrap());
                let mut write = stream;
                let mut line = String::new();
                while read.read_line(&mut line).unwrap_or(0) > 0 {
                    let _ = write.write_all(b"{\"ok\":false,\"error\":\"refused\"}\n");
                    line.clear();
                }
            }
        });
    }

    /// A control socket that accepts each connection and never answers.
    /// Its thread holds each connection open until the test ends.
    pub(crate) fn serve_silent(path: &Path) {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                held.push(stream);
            }
        });
    }

    // Architecture principle 3: a proxy that accepts the audit read and
    // never answers ends the read with a timeout, not a wait without end.
    #[test]
    fn an_audit_read_the_proxy_never_answers_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        serve_silent(&path);
        let client =
            ControlClient::connect_with_timeout(&path, Duration::from_millis(100)).unwrap();
        let started = std::time::Instant::now();
        let error = client.read_audit(&["00".repeat(16)]).unwrap_err();
        assert!(
            matches!(&error, MintError::Control(error) if error.kind() == io::ErrorKind::TimedOut),
            "{error:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    // BEP-063: a store handle is a `gatehouse-store-handle+jws` signed under
    // the client's key, with the box, the host, the rule and the root's
    // validity end, and the key is registered before the handle returns.
    #[test]
    fn store_handle_signed_and_key_registered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let clients = Registry::default();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let control = runtime
            .block_on(async { Control::bind(&path, Arc::clone(&clients), BoxRegistry::default()) })
            .unwrap();
        runtime.spawn(control.run());

        // A keychain that refuses the key gets a replacement, registered at
        // the proxy and kept for the next mint.
        let store = RefusingOnce::default();
        let key = local_client_key_at(&store, &path).unwrap();
        assert_eq!(local_client_key_at(&store, &path).unwrap().kid(), key.kid());
        assert!(clients.read().unwrap().contains(&key.kid()));
        // A locked keychain is not a refusal: no key is replaced.
        let err = local_client_key_at(&Locked, &path).unwrap_err();
        assert!(matches!(err, MintError::KeyStore(_)), "{err}");

        let (sealing, identity) = proxy_identity(ROOT_END);
        let identity_path = Path::new("identity.json");
        let mut client = ControlClient::connect(&path).unwrap();
        let minted = mint_store_handle(
            &identity,
            identity_path,
            &mut client,
            &key,
            BOX_ID,
            &rule(),
            None,
            NOW,
        )
        .unwrap();
        assert!(clients.read().unwrap().contains(&key.kid()));
        assert_eq!(minted.expiry, ROOT_END);

        let header = minted.jws.split('.').next().unwrap();
        let header: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
        assert_eq!(header["typ"], handle::TYP);
        assert_eq!(header["kid"], key.kid());
        let claims = handle::verify(&minted.jws, &clients.read().unwrap()).unwrap();
        assert_eq!(
            claims,
            Claims {
                sub: BOX_HEX.into(),
                node_id: sealing.public().kid(),
                store: "keychain".into(),
                id: "npm-token".into(),
                authorities: vec!["registry.npmjs.org".into()],
                inject: rule().inject.into(),
                iat: NOW,
                exp: ROOT_END,
                jti: minted.jti.clone(),
                github: None,
            }
        );
        let again = mint_store_handle(
            &identity,
            identity_path,
            &mut client,
            &key,
            BOX_ID,
            &rule(),
            None,
            NOW,
        )
        .unwrap();
        assert_ne!(again.jti, minted.jti);

        // A root whose validity ended mints nothing and names the command
        // that replaces it.
        let (_, expired) = proxy_identity(NOW);
        let err = mint_store_handle(
            &expired,
            identity_path,
            &mut client,
            &key,
            BOX_ID,
            &rule(),
            None,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(err, MintError::RootExpired), "{err}");
        assert!(
            err.to_string().contains("`bep --replace-key root`"),
            "{err}"
        );

        // A proxy that refuses the key gets no handle, and the person reads
        // why the box was not created.
        let refusing = dir.path().join("refusing.sock");
        serve_refusing(&refusing);
        let mut client = ControlClient::connect(&refusing).unwrap();
        let err = mint_store_handle(
            &identity,
            identity_path,
            &mut client,
            &key,
            BOX_ID,
            &rule(),
            None,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(err, MintError::Refused { .. }), "{err}");
        assert_eq!(
            err.to_string(),
            "The proxy did not accept this client's signing key, so the box was not created."
        );
    }

    /// A key store that keeps its key in memory.
    #[derive(Default)]
    struct Kept(RefCell<Option<[u8; 32]>>);

    impl ClientKeyStore for Kept {
        fn find(&self) -> Result<Option<ClientKey>, ClientKeyError> {
            Ok(self.0.borrow().and_then(|b| ClientKey::from_secret(&b)))
        }

        fn replace(&self, key: &ClientKey) -> Result<(), ClientKeyError> {
            *self.0.borrow_mut() = Some(*key.secret());
            Ok(())
        }
    }

    fn signed_in() -> bep::signin::MemoryKeychain {
        use bep::signin::{Completed, Flow, Material, MemoryKeychain, store_sign_in};
        let keychain = MemoryKeychain::default();
        store_sign_in(
            &keychain,
            &Completed {
                account: "octocat".into(),
                flow: Flow::Device,
                material: Material {
                    instance: String::new(),
                    access_token: "ghu_secret_token_value".into(),
                    refresh_token: "ghr_secret_refresh_value".into(),
                },
                token_expires_at: NOW + 3_600,
                refresh_expires_at: NOW + 86_400,
            },
        )
        .unwrap();
        keychain
    }

    fn grant_box(box_id: &str) -> GrantBox {
        GrantBox {
            box_id: box_id.into(),
            grants: vec!["GH_TOKEN".into()],
            narrowings: Default::default(),
            egress: vec!["github.com".into(), "api.github.com".into()],
            stance: Stance::OwnIp,
            owner: None,
        }
    }

    /// A control socket at `path` on a runtime of its own, and the client
    /// keys it registers.
    fn serve_control(path: &Path) -> (tokio::runtime::Runtime, Registry) {
        let clients = Registry::default();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let control = runtime
            .block_on(async { Control::bind(path, Arc::clone(&clients), BoxRegistry::default()) })
            .unwrap();
        runtime.spawn(control.run());
        (runtime, clients)
    }

    // #4077: a box registers under the owner the client names, the listener
    // of its own VM host's proxy, and the proxy keeps that owner with the
    // box, whichever host started the proxy.
    #[test]
    fn register_box_keeps_the_owner_the_client_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let (_runtime, _clients) = serve_control(&path);
        let mut client = ControlClient::connect(&path).unwrap();
        client
            .register_box(
                BOX_HEX,
                &["github.com".into()],
                Stance::HostIp,
                Some("/state/vm-b/gvproxy-bep.sock"),
            )
            .unwrap();
        let kept = std::fs::read_to_string(bep::control::box_registrations_path(&path)).unwrap();
        assert_eq!(kept.lines().count(), 1, "{kept}");
        assert!(kept.contains(&format!(r#""box_id":"{BOX_HEX}""#)), "{kept}");
        assert!(
            kept.contains(r#""owner":"/state/vm-b/gvproxy-bep.sock""#),
            "{kept}"
        );
    }

    /// The client keys the proxy at `path` keeps across its restarts.
    fn kept_registrations(path: &Path) -> Vec<String> {
        std::fs::read_to_string(bep::control::client_keys_path(path))
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter_map(|line| line.split_whitespace().next())
            .map(str::to_owned)
            .collect()
    }

    /// One creation as `mint_grants` does it: the key from `store`, then
    /// the mint and the registrations over a new connection.
    fn create(
        store: &dyn ClientKeyStore,
        identity: &Identity,
        path: &Path,
        box_id: &str,
    ) -> Result<(ClientKey, Vec<Minted>), MintError> {
        let key = local_client_key_at(store, path)?;
        let mut control = ControlClient::connect(path)?;
        let minted = mint_and_register(
            &signed_in(),
            identity,
            Path::new("identity.json"),
            &mut control,
            &key,
            &grant_box(box_id),
            NOW,
        )?;
        Ok((key, minted))
    }

    // BEP-063: every creation signs under the client's one kept key, so two
    // creations leave one client key at the proxy, not one for each box.
    #[test]
    fn two_creations_register_one_client_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let (_runtime, clients) = serve_control(&path);
        let (_, identity) = proxy_identity(ROOT_END);
        let store = Kept::default();

        let (first, minted) = create(&store, &identity, &path, BOX_ID).unwrap();
        assert_eq!(minted.len(), 1);
        let (second, minted) = create(
            &store,
            &identity,
            &path,
            "0192f0c1-7a2b-7c3d-8e4f-a0b1c2d3e4f6",
        )
        .unwrap();
        assert_eq!(minted.len(), 1);

        assert_eq!(first.kid(), second.kid());
        assert!(clients.read().unwrap().contains(&first.kid()));
        assert_eq!(kept_registrations(&path), vec![first.public()]);
    }

    // A keychain tool that waits on a prompt nobody answers is killed at
    // the deadline, and creation gets an error, not a hang.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_key_tool_past_its_deadline_is_killed() {
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("30");
        let started = std::time::Instant::now();
        let err = run_key_tool_within("sleep", cmd, None, Duration::from_millis(200)).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(
            matches!(&err, ClientKeyError::Store(detail) if detail.contains("did not finish")),
            "{err:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_key_tool_gives_its_output_and_takes_its_input() {
        let cmd = std::process::Command::new("cat");
        let out = run_key_tool_within("cat", cmd, Some("secret"), Duration::from_secs(10)).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"secret");
    }

    // On Linux the client's key is one Secret Service item under `service`
    // and `account`, as text. A locked keyring keeps the key, so its error
    // never reads as a refused key that the client replaces.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_linux_client_key_is_one_secret_service_item() {
        use bep::secret_items::{Cause, Items as _, MemoryItems};

        let items = MemoryItems::default();
        assert_eq!(host_key::find_in(&items).unwrap(), None);
        let key = ClientKey::generate().unwrap();
        let secret = URL_SAFE_NO_PAD.encode(key.secret().as_slice());
        host_key::store_in(&items, "replaced").unwrap();
        host_key::store_in(&items, &secret).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(
            items
                .attribute_values(&[("service", "dev.minimal.client-key")], "account")
                .unwrap(),
            vec!["minimal"]
        );
        let held = host_key::find_in(&items).unwrap().unwrap();
        assert_eq!(HostClientKeyStore::decode(&held).unwrap().kid(), key.kid());
        // An item written with a line end holds the same key.
        let line = Zeroizing::new(format!("{secret}\n").into_bytes());
        assert_eq!(HostClientKeyStore::decode(&line).unwrap().kid(), key.kid());

        // A locked keyring refuses with the step that ends it, in the
        // message that box creation prints.
        items.set_locked(true);
        let Err(ClientKeyError::Store(detail)) = host_key::find_in(&items) else {
            panic!("a locked keyring gave the key")
        };
        assert_eq!(
            MintError::KeyStore(detail).to_string(),
            "Cannot start the box: the host keychain did not give this client's signing key: \
             Secret Service lists the item, and it is locked. Unlock the login keyring, then \
             run the command again."
        );
        assert_eq!(
            host_key::store_in(&items, &secret),
            Err(ClientKeyError::Store(
                "the default collection is locked. Unlock the login keyring, then run the \
                 command again"
                    .into()
            ))
        );
        items.set_locked(false);
        items.set_failure(Some(Cause::NoAnswer(Duration::from_secs(60))));
        assert_eq!(
            host_key::find_in(&items),
            Err(ClientKeyError::Store(
                "Secret Service did not answer in 60 s".into()
            ))
        );
    }

    // BEP-063: a key the keychain refuses this program is replaced, kept for
    // the next creation, and registered before the mint gives a sealed value.
    #[test]
    fn a_refused_client_key_is_replaced_and_registered_before_the_mint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let (_runtime, clients) = serve_control(&path);
        let (_, identity) = proxy_identity(ROOT_END);

        // An earlier creation kept and registered this key.
        let old = ClientKey::generate().unwrap();
        ControlClient::connect(&path)
            .unwrap()
            .register_client_key(&old, None)
            .unwrap();
        let store = RefusingOnce {
            replaced: RefCell::new(false),
            kept: RefCell::new(Some(*old.secret())),
        };

        let (replacement, minted) = create(&store, &identity, &path, BOX_ID).unwrap();
        assert_eq!(minted.len(), 1);
        assert_ne!(replacement.kid(), old.kid());
        // The replacement is registered by the time the sealed value leaves
        // the mint, and the proxy revoked the old key.
        assert!(clients.read().unwrap().contains(&replacement.kid()));
        assert!(!clients.read().unwrap().contains(&old.kid()));
        assert_eq!(kept_registrations(&path), vec![replacement.public()]);
        // The keychain keeps the replacement for the next creation.
        assert_eq!(
            local_client_key_at(&store, &path).unwrap().kid(),
            replacement.kid()
        );

        // A proxy that refuses the replacement gets no sealed value.
        let refusing = dir.path().join("refusing.sock");
        serve_refusing(&refusing);
        let err = create(&store, &identity, &refusing, BOX_ID).unwrap_err();
        assert!(matches!(err, MintError::Refused { .. }), "{err}");
    }

    // BEP-063: a key the keychain refuses is replaced, and the proxy keeps
    // the old key verifying the store handles and sign-in references of the
    // boxes created under it until those boxes end, after a restart too
    // (the ruling on gominimal/arch#144). The forget of the last such box
    // revokes the old key. A proxy that refuses the replacement leaves the
    // store as it was, so the next creation tries again.
    #[test]
    fn a_replaced_client_key_keeps_verifying_until_its_boxes_end() {
        const SIGNED_IN_BOX: &str = "0192f0c1-7a2b-7c3d-8e4f-a0b1c2d3e4f6";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let (_, identity) = proxy_identity(ROOT_END);
        let identity_path = Path::new("identity.json");
        let old = ClientKey::generate().unwrap();
        let mint = |key: &ClientKey| {
            let mut control = ControlClient::connect(&path).unwrap();
            let minted = mint_store_handle(
                &identity,
                identity_path,
                &mut control,
                key,
                BOX_ID,
                &rule(),
                None,
                NOW,
            )
            .unwrap();
            minted.jws.to_string()
        };
        let verifies = |clients: &Registry, jws: &str| {
            bep::handle::verify(jws, &clients.read().unwrap()).is_ok()
        };
        let holds =
            |clients: &Registry, key: &ClientKey| clients.read().unwrap().contains(&key.kid());

        let (runtime, clients) = serve_control(&path);
        // One box holds a store handle under the old key, and another a
        // sign-in reference.
        let before = mint(&old);
        assert!(verifies(&clients, &before));
        let kept = Kept::default();
        kept.replace(&old).unwrap();
        let (signed, _) = create(&kept, &identity, &path, SIGNED_IN_BOX).unwrap();
        assert_eq!(signed.kid(), old.kid());

        let store = RefusingOnce {
            replaced: RefCell::new(false),
            kept: RefCell::new(Some(*old.secret())),
        };
        let replacement = local_client_key_at(&store, &path).unwrap();
        assert_ne!(replacement.kid(), old.kid());
        assert!(holds(&clients, &replacement));
        // The replacement finished, and the old key still verifies.
        assert!(!pending_revoke_path(&path).exists());
        assert!(verifies(&clients, &before));
        assert!(holds(&clients, &old));
        drop(runtime);

        let (runtime, clients) = serve_control(&path);
        assert!(verifies(&clients, &before));
        assert!(holds(&clients, &replacement));

        // The store handle's box ends. The sign-in reference's box runs on,
        // so the old key stays.
        ControlClient::connect(&path)
            .unwrap()
            .forget_box(BOX_HEX)
            .unwrap();
        assert!(verifies(&clients, &before));
        // The last box ends, and the old key no longer verifies.
        ControlClient::connect(&path)
            .unwrap()
            .forget_box(&box_id_hex(SIGNED_IN_BOX).unwrap())
            .unwrap();
        assert!(!verifies(&clients, &before));
        assert!(!holds(&clients, &old));
        assert!(holds(&clients, &replacement));
        assert_eq!(kept_registrations(&path), vec![replacement.public()]);
        drop(runtime);

        let (_restarted, clients) = serve_control(&path);
        assert!(!verifies(&clients, &before));
        assert!(holds(&clients, &replacement));

        let refusing = dir.path().join("refusing.sock");
        serve_refusing(&refusing);
        let store = RefusingOnce {
            replaced: RefCell::new(false),
            kept: RefCell::new(Some(*old.secret())),
        };
        let err = local_client_key_at(&store, &refusing).unwrap_err();
        assert!(matches!(err, MintError::Refused { .. }), "{err}");
        assert_eq!(*store.kept.borrow(), Some(*old.secret()));
    }

    // BEP-063: when running boxes use every key the proxy holds, a
    // replacement is refused, the creation fails with text that says why,
    // and the store keeps the key it had.
    #[test]
    fn a_replacement_past_a_bound_of_keys_in_use_fails_the_creation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let (_runtime, clients) = serve_control(&path);
        let mut control = ControlClient::connect(&path).unwrap();
        for n in 0..bep::control::KeyBound::DEFAULT_MAX_KEYS {
            let key = ClientKey::generate().unwrap();
            control
                .register_client_key(&key, Some(&format!("{n:032x}")))
                .unwrap();
        }
        let old = ClientKey::generate().unwrap();
        let store = RefusingOnce {
            replaced: RefCell::new(false),
            kept: RefCell::new(Some(*old.secret())),
        };
        let err = local_client_key_at(&store, &path).unwrap_err();
        assert!(matches!(err, MintError::KeysInUse { max: 16 }), "{err:?}");
        assert_eq!(
            err.to_string(),
            "min did not create the box: the Box Egress Proxy already holds 16 client keys, \
             and running boxes use each one. A key is freed when the last box created under it ends."
        );
        assert_eq!(*store.kept.borrow(), Some(*old.secret()));
        assert!(!clients.read().unwrap().contains(&old.kid()));
        assert_eq!(
            kept_registrations(&path).len(),
            bep::control::KeyBound::DEFAULT_MAX_KEYS
        );
    }

    /// A key store that refuses its key once, and that removes the proxy's
    /// control socket when it keeps the replacement, so the revoke after
    /// it does not reach the proxy.
    struct RefusingThenUnlinking {
        inner: RefusingOnce,
        socket: PathBuf,
    }

    impl ClientKeyStore for RefusingThenUnlinking {
        fn find(&self) -> Result<Option<ClientKey>, ClientKeyError> {
            self.inner.find()
        }

        fn replace(&self, key: &ClientKey) -> Result<(), ClientKeyError> {
            std::fs::remove_file(&self.socket).unwrap();
            self.inner.replace(key)
        }
    }

    // BEP-063: a revoke that fails after the store keeps the replacement is
    // retried at the next creation, so the replaced key does not stay
    // registered.
    #[test]
    fn a_replaced_client_key_is_revoked_at_the_proxy_after_a_failed_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let (runtime, _) = serve_control(&path);
        let old = ClientKey::generate().unwrap();
        ControlClient::connect(&path)
            .unwrap()
            .register_client_key(&old, None)
            .unwrap();
        let store = RefusingThenUnlinking {
            inner: RefusingOnce {
                replaced: RefCell::new(false),
                kept: RefCell::new(Some(*old.secret())),
            },
            socket: path.clone(),
        };

        let replacement = local_client_key_at(&store, &path).unwrap();
        drop(runtime);
        let pending = pending_revoke_path(&path);
        assert_eq!(
            std::fs::read_to_string(&pending).unwrap(),
            replacement.kid()
        );

        let (_restarted, clients) = serve_control(&path);
        assert!(clients.read().unwrap().contains(&old.kid()));
        let found = local_client_key_at(&store.inner, &path).unwrap();
        assert_eq!(found.kid(), replacement.kid());
        assert!(!clients.read().unwrap().contains(&old.kid()));
        assert!(clients.read().unwrap().contains(&replacement.kid()));
        assert!(!pending.exists());
    }

    /// A key store that refuses its key once. Then it gives `other`, as a
    /// keychain does after another creation kept its replacement.
    struct ReplacedMeanwhile {
        found: RefCell<bool>,
        other: [u8; 32],
    }

    impl ClientKeyStore for ReplacedMeanwhile {
        fn find(&self) -> Result<Option<ClientKey>, ClientKeyError> {
            if !self.found.replace(true) {
                return Err(ClientKeyError::Refused("not this program".into()));
            }
            Ok(ClientKey::from_secret(&self.other))
        }

        fn replace(&self, _: &ClientKey) -> Result<(), ClientKeyError> {
            panic!("a creation replaced a key that another creation kept");
        }
    }

    // BEP-063: a creation that gets a refusal after another creation kept a
    // replacement uses that replacement, and revokes no key the store keeps.
    #[test]
    fn a_replaced_client_key_is_revoked_at_the_proxy_once_for_two_creations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let (_runtime, clients) = serve_control(&path);
        let other = ClientKey::generate().unwrap();
        ControlClient::connect(&path)
            .unwrap()
            .register_client_key(&other, None)
            .unwrap();
        let store = ReplacedMeanwhile {
            found: RefCell::new(false),
            other: *other.secret(),
        };

        let key = local_client_key_at(&store, &path).unwrap();
        assert_eq!(key.kid(), other.kid());
        assert!(clients.read().unwrap().contains(&other.kid()));
        assert_eq!(kept_registrations(&path), vec![other.public()]);
    }

    /// A key store that refuses its key, and then fails to keep the
    /// replacement, as a keychain that locks between the two steps does.
    struct RefusingThenFailing;

    impl ClientKeyStore for RefusingThenFailing {
        fn find(&self) -> Result<Option<ClientKey>, ClientKeyError> {
            Err(ClientKeyError::Refused("not this program".into()))
        }

        fn replace(&self, _: &ClientKey) -> Result<(), ClientKeyError> {
            Err(ClientKeyError::Store("locked".into()))
        }
    }

    // BEP-063: a replacement that the store does not keep revokes no key at
    // the proxy, so running boxes keep their store handles.
    #[test]
    fn a_replacement_the_store_does_not_keep_revokes_no_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let (_runtime, clients) = serve_control(&path);
        let old = ClientKey::generate().unwrap();
        ControlClient::connect(&path)
            .unwrap()
            .register_client_key(&old, None)
            .unwrap();

        let err = local_client_key_at(&RefusingThenFailing, &path).unwrap_err();
        assert!(matches!(err, MintError::KeyStore(_)), "{err}");
        assert!(clients.read().unwrap().contains(&old.kid()));
    }

    // BEP-032: `bep serve` reads the default config dir only, so a store
    // handle under a rule from a `--config-dir` override is minted only when
    // `bep serve` holds the same rule, and refused with the reason otherwise.
    #[test]
    fn a_store_rule_under_config_dir_is_minted_only_when_bep_reads_it() {
        const NPM: &str = "[secret-store-rules.npm-token]\n\
                           authorities = [\"registry.npmjs.org\"]\n\
                           header = \"Authorization\"\n\
                           prefix = \"Bearer \"\n";
        let dir = tempfile::tempdir().unwrap();
        let bep_config = dir.path().join("default/minimal/config.toml");
        let organization = dir.path().join("etc/config.toml");
        let over = dir.path().join("over");
        std::fs::create_dir_all(over.join("minimal")).unwrap();
        std::fs::write(over.join("minimal/config.toml"), NPM).unwrap();
        let check = || bep_reads_store_rule(&rule(), &over, &bep_config, &organization);

        // The rule exists only below the override: refused, with the reason.
        let err = check().unwrap_err();
        assert!(matches!(err, MintError::RuleNotRead { .. }), "{err}");
        assert_eq!(
            err.to_string(),
            format!(
                "min did not mint a store handle for npm-token: bep serve reads store rules from {}, \
                 not from --config-dir {}.",
                bep_config.display(),
                over.display()
            )
        );

        // `bep serve` holds the rule in another form: refused.
        std::fs::create_dir_all(bep_config.parent().unwrap()).unwrap();
        std::fs::write(&bep_config, NPM.replace("Bearer ", "Token ")).unwrap();
        assert!(matches!(check(), Err(MintError::BepRuleDiffers { .. })));

        // `bep serve` holds the same rule: minted.
        std::fs::write(&bep_config, NPM).unwrap();
        check().unwrap();

        // An override that names the default config dir is what `bep serve`
        // reads, whatever the file holds.
        std::fs::write(&bep_config, "").unwrap();
        bep_reads_store_rule(
            &rule(),
            &dir.path().join("default"),
            &bep_config,
            &organization,
        )
        .unwrap();
    }

    /// The checked rule `npm-token` under an override, and the paths of the
    /// files that `bep serve` reads, all below `dir`.
    fn bep_files(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        const NPM: &str = "[secret-store-rules.npm-token]\n\
                           authorities = [\"registry.npmjs.org\"]\n\
                           header = \"Authorization\"\n\
                           prefix = \"Bearer \"\n";
        let bep_config = dir.join("default/minimal/config.toml");
        let organization = dir.join("etc/config.toml");
        let over = dir.join("over");
        std::fs::create_dir_all(over.join("minimal")).unwrap();
        std::fs::write(over.join("minimal/config.toml"), NPM).unwrap();
        std::fs::create_dir_all(bep_config.parent().unwrap()).unwrap();
        (bep_config, organization, over)
    }

    // BEP-032: a rule that differs in `bep serve`'s file names that file and
    // each field that differs, not the override.
    #[test]
    fn a_rule_that_differs_for_bep_names_its_fields() {
        let dir = tempfile::tempdir().unwrap();
        let (bep_config, organization, over) = bep_files(dir.path());
        std::fs::write(
            &bep_config,
            "[secret-store-rules.npm-token]\n\
             authorities = [\"npm.example.com\"]\n\
             header = \"Authorization\"\n\
             prefix = \"Token \"\n",
        )
        .unwrap();
        let err = bep_reads_store_rule(&rule(), &over, &bep_config, &organization).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "min did not mint a store handle for npm-token: the rule for npm-token that bep \
                 serve reads from {} has different values for authorities and prefix. Give both \
                 rules the same authorities and prefix.",
                bep_config.display()
            )
        );
    }

    // BEP-032: a `deny` rule in `bep serve`'s file is named as a deny.
    #[test]
    fn a_rule_that_bep_denies_says_deny() {
        let dir = tempfile::tempdir().unwrap();
        let (bep_config, organization, over) = bep_files(dir.path());
        std::fs::write(
            &bep_config,
            "[secret-store-rules.npm-token]\n\
             authorities = [\"registry.npmjs.org\"]\n\
             header = \"Authorization\"\n\
             prefix = \"Bearer \"\n",
        )
        .unwrap();
        // Only the organization configuration keeps `action` (BEP-094).
        std::fs::create_dir_all(organization.parent().unwrap()).unwrap();
        std::fs::write(
            &organization,
            "[secret-store-rules.npm-token]\n\
             authorities = [\"registry.npmjs.org\"]\n\
             header = \"Authorization\"\n\
             prefix = \"Bearer \"\n\
             action = \"deny\"\n",
        )
        .unwrap();
        let err = bep_reads_store_rule(&rule(), &over, &bep_config, &organization).unwrap_err();
        assert!(matches!(err, MintError::BepRuleDenied { .. }), "{err}");
        assert_eq!(
            err.to_string(),
            format!(
                "min did not mint a store handle for npm-token: the store rules that bep serve \
                 reads from {} and {} set action = \"deny\" for npm-token.",
                bep_config.display(),
                organization.display()
            )
        );
    }

    // BEP-032: a file that `bep serve` cannot read is named, with why.
    #[test]
    fn a_bep_config_that_does_not_read_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let (bep_config, organization, over) = bep_files(dir.path());
        std::fs::write(&bep_config, "not toml [").unwrap();
        let err = bep_reads_store_rule(&rule(), &over, &bep_config, &organization).unwrap_err();
        let MintError::BepConfigUnread { file, .. } = &err else {
            panic!("{err}");
        };
        assert_eq!(file, &bep_config);
        let text = err.to_string();
        assert!(
            text.starts_with(&format!(
                "min did not mint a store handle for npm-token: bep serve cannot read {}, \
                 so it holds no store rules. ",
                bep_config.display()
            )),
            "{text}"
        );
        assert!(!text.contains("--config-dir"), "{text}");

        // An organization file that does not read is named in its place.
        std::fs::write(&bep_config, "").unwrap();
        std::fs::create_dir_all(organization.parent().unwrap()).unwrap();
        std::fs::write(&organization, "not toml [").unwrap();
        let err = bep_reads_store_rule(&rule(), &over, &bep_config, &organization).unwrap_err();
        let MintError::BepConfigUnread { file, .. } = &err else {
            panic!("{err}");
        };
        assert_eq!(file, &organization);
    }

    // BEP-032: a rule that `bep serve` refuses when it reads it gives the
    // refusal, which names the file.
    #[test]
    fn a_rule_that_bep_refuses_gives_the_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let (bep_config, organization, over) = bep_files(dir.path());
        std::fs::write(
            &bep_config,
            "[secret-store-rules.npm-token]\n\
             authorities = [\"github.com\"]\n\
             header = \"Authorization\"\n",
        )
        .unwrap();
        let err = bep_reads_store_rule(&rule(), &over, &bep_config, &organization).unwrap_err();
        let MintError::BepRuleRefused { refusal, .. } = &err else {
            panic!("{err}");
        };
        assert!(
            refusal.contains(&bep_config.display().to_string()),
            "{refusal}"
        );
        assert!(
            err.to_string()
                .starts_with("min did not mint a store handle for npm-token: bep serve refuses its rule for npm-token. "),
            "{err}"
        );
    }
}
