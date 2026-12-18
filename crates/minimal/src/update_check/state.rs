//! The install description, the state file and its writers, the daily cadence, and the spawn lock.
//! Each writer re-reads the file and changes only its own fields so none clobbers a concurrent one.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{INSTALL_FILE, INTERVAL, LOCK_STALE, SOURCE_CHANNEL};

/// How this binary was installed. `key` is the channel pointer at install time, which the check
/// compares against. `origin` is where the install command was copied from (`docs`, `gh`, …) and
/// goes into the update check and no other request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Install {
    pub channel: String,
    pub method: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

impl Install {
    /// A build with no install file: reports on the `source` channel with the build's own key.
    pub fn source() -> Self {
        Self {
            channel: SOURCE_CHANNEL.to_string(),
            method: SOURCE_CHANNEL.to_string(),
            key: build_key(version::VERSION),
            origin: None,
        }
    }
}

/// The key a build with no install file compares by: the commit hash in the version string
/// (`0.8.0-dev.198.ge8f53f6e` → `e8f53f6e`), else the version itself.
pub fn build_key(version: &str) -> String {
    let hash = version.rsplit(".g").next().filter(|h| {
        version.contains(".g") && h.len() >= 7 && h.chars().all(|c| c.is_ascii_hexdigit())
    });
    hash.unwrap_or(version).to_string()
}

/// The installer's own charset, bounded, so a field is safe in a request path, a query or a
/// terminal.
pub fn valid_field(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

impl Install {
    fn valid(&self) -> bool {
        valid_field(&self.channel) && valid_field(&self.method) && valid_field(&self.key)
    }

    /// The origin only labels the check, so one outside the charset is dropped and the rest of the
    /// record kept.
    fn with_valid_origin(mut self) -> Self {
        self.origin = self.origin.filter(|o| valid_field(o));
        self
    }
}

/// The per-user file as the installer writes it. `bin` ties it to the binary it installed.
#[derive(Deserialize)]
struct InstallRecord {
    channel: String,
    method: String,
    key: String,
    #[serde(default)]
    origin: Option<String>,
    bin: PathBuf,
}

/// The per-user file when its `bin` is the running binary, else the read-only one a package ships
/// at `<prefix>/share/minimal/install.toml`, else [`Install::source`]. A development build or a
/// copy in another prefix is not the install the per-user file describes, and reads as `source`. A
/// file that does not parse, or whose fields are outside the charset, counts as absent.
pub fn read_install(state_dir: &Path, exe: Option<&Path>) -> Install {
    let per_user = || {
        let text = std::fs::read_to_string(state_dir.join(INSTALL_FILE)).ok()?;
        let record = toml::from_str::<InstallRecord>(&text).ok()?;
        same_file(&record.bin, exe?).then_some(Install {
            channel: record.channel,
            method: record.method,
            key: record.key,
            origin: record.origin,
        })
    };
    let packaged = || {
        let prefix = exe?.parent()?.parent()?;
        let path = prefix.join("share").join("minimal").join(INSTALL_FILE);
        toml::from_str::<Install>(&std::fs::read_to_string(path).ok()?).ok()
    };
    per_user()
        .filter(Install::valid)
        .or_else(|| packaged().filter(Install::valid))
        .map(Install::with_valid_origin)
        .unwrap_or_else(Install::source)
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// What the last check learned, and what this install has already been told. A missing or
/// unreadable file reads as the default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Minted on the first run. Deleting the file rotates it.
    pub install_id: Option<String>,
    /// Unix seconds of the last completed check (succeeded or not).
    pub checked_at: Option<u64>,
    pub latest: Option<String>,
    pub latest_channel: Option<String>,
    /// The installed key that answer was asked for. An answer for another key is not this build's.
    pub latest_key: Option<String>,
    /// The pointer the user was last told about. The notice prints once per new pointer.
    pub notified: Option<String>,
    pub disclosed: bool,
}

/// The id goes into the request query and the pointer onto the terminal, and the file is the
/// user's to edit. A value outside the charset is dropped, so an id is minted again and a pointer
/// is fetched again.
pub fn read_state(path: &Path) -> State {
    let mut state: State = std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json_lenient::from_str(&t).ok())
        .unwrap_or_default();
    state.install_id = state.install_id.filter(|id| valid_install_id(id));
    state.latest = state.latest.filter(|s| valid_field(s));
    state.latest_channel = state.latest_channel.filter(|s| valid_field(s));
    state.latest_key = state.latest_key.filter(|s| valid_field(s));
    state.notified = state.notified.filter(|s| valid_field(s));
    state
}

/// The shape [`new_install_id`] mints: a hyphenated UUID, lowercase hex.
pub fn valid_install_id(id: &str) -> bool {
    id.len() == 36
        && id.chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
            }
        })
}

/// Replaces the state file whole, so a reader never sees a partial file.
///
/// # Errors
///
/// The I/O error when the directory cannot be created or the file cannot be replaced.
pub fn write_state(path: &Path, state: &State) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let json = serde_json_lenient::to_vec_pretty(state).map_err(std::io::Error::other)?;
    paths::replace::replace_file(path, &json, 0o644)
        .map_err(paths::replace::ReplaceError::into_io_error)
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A `checked_at` ahead of now by less than [`INTERVAL`] is a clock that stepped back a little and
/// is not due. One ahead by more (a clock set wrong once, a copied state file) is due, so the check
/// is not held off until the clock catches up.
pub fn due(state: &State, now: u64) -> bool {
    let day = INTERVAL.as_secs();
    state
        .checked_at
        .is_none_or(|t| t > now + day || now.saturating_sub(t) >= day)
}

/// `O_EXCL` on `LOCK_FILE` keeps two concurrent invocations from both spawning a check. A lock
/// older than [`LOCK_STALE`] is a dead child's and is taken over. The directory is made first,
/// because on a fresh install nothing has created `<state>/minimal` and a lock that cannot exist
/// would read as held on every run.
pub fn acquire_lock(path: &Path) -> bool {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let try_create = || {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .is_ok()
    };
    if try_create() {
        return true;
    }
    let stale = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age >= LOCK_STALE);
    stale && std::fs::remove_file(path).is_ok() && try_create()
}

pub fn release_lock(path: &Path) {
    let _ = std::fs::remove_file(path);
}

pub(super) fn new_install_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Taken under the spawn lock so two first commands mint one id between them, and written by
/// re-reading the file so nothing another command wrote meanwhile is put back. Fails with
/// [`ClaimFailed`] when the lock is held (the other command is minting or has spawned the check, so
/// this one does nothing and the next finds the id) or the write failed.
pub(super) fn claim_install_id(dir: &Path, state_path: &Path) -> Result<State, ClaimFailed> {
    let lock = dir.join(super::LOCK_FILE);
    if !acquire_lock(&lock) {
        return Err(ClaimFailed::Locked);
    }
    let mut state = read_state(state_path);
    let written = match state.install_id {
        Some(_) => Ok(()),
        None => {
            state.install_id = Some(new_install_id());
            write_state(state_path, &state)
        }
    };
    release_lock(&lock);
    written
        .map(|()| state)
        .map_err(|err| ClaimFailed::NotSaved {
            path: state_path.to_path_buf(),
            err,
        })
}

/// The two are told apart because only `Locked` is cured by running the command again.
#[derive(Debug)]
pub(super) enum ClaimFailed {
    Locked,
    /// A read-only or full directory. It fails the same way next time, so the message names the
    /// file.
    NotSaved {
        path: std::path::PathBuf,
        err: std::io::Error,
    },
}

impl std::fmt::Display for ClaimFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Locked => {
                write!(
                    f,
                    "another min command is running the check. Run this again."
                )
            }
            Self::NotSaved { path, err } => {
                write!(
                    f,
                    "the update check could not write {}: {err}. Make its directory writable, \
                     or free space on that disk, then run this again.",
                    path.display()
                )
            }
        }
    }
}

pub(super) fn record_disclosed(state_path: &Path) -> std::io::Result<()> {
    let mut state = read_state(state_path);
    state.disclosed = true;
    write_state(state_path, &state)
}

/// Re-reads the file and changes only `notified`: the child this command may have just spawned can
/// finish in between, and overwriting its answer would repeat the check and the notice.
pub fn record_notified(state_path: &Path, latest: &str) {
    let mut state = read_state(state_path);
    state.notified = Some(latest.to_string());
    // A state file that cannot be written costs one repeated notice on a later command.
    let _ = write_state(state_path, &state);
}

/// Re-reads the file and changes only the check's fields: a command that ran during the request
/// (up to `REQUEST_BUDGET`) may have written `notified`, and stale state would put the old value
/// back.
pub fn record_answer(state_path: &Path, key: &str, answer: Option<(String, String)>) {
    let mut state = read_state(state_path);
    if let Some((channel, latest)) = answer {
        state.latest = Some(latest);
        state.latest_channel = Some(channel);
        state.latest_key = Some(key.to_string());
    }
    state.checked_at = Some(now_secs());
    // Unwritable: the next command finds the check still due. This is the silent background child,
    // with nobody to tell.
    let _ = write_state(state_path, &state);
}
