//! Absolute and relative UTF-8 path types tagged with the filesystem realm they belong to
//! ([`Host`], [`Sandbox`], [`Daemon`] or [`ConfigRelative`]). Crossing realms goes through a
//! [`Translator`].
//!
//! # Example
//!
//! ```
//! use paths::{AbsPath, Host, RelPath};
//!
//! let base: AbsPath<Host> = AbsPath::try_new("/etc/minimal").unwrap();
//! let rel: RelPath<Host> = RelPath::try_new("hooks/cleanup.sh").unwrap();
//!
//! let joined = base.join(&rel);
//! assert_eq!(joined.as_utf8_path().as_str(), "/etc/minimal/hooks/cleanup.sh");
//!
//! assert!(RelPath::<Host>::try_new("/oops/absolute").is_err());
//! ```

pub mod replace;

use camino::{Utf8Components, Utf8Path, Utf8PathBuf};
use core::fmt;
use core::marker::PhantomData;
use std::borrow::Borrow;
use std::cmp::Ordering;
use std::path::Path;
use std::str::FromStr;

/// Marker trait for filesystem realms.
pub trait Realm: 'static {
    /// Lowercase identifier used in [`fmt::Debug`] output.
    const NAME: &'static str;
}

/// The user's host filesystem.
#[derive(Debug, Copy, Clone)]
pub struct Host;
impl Realm for Host {
    const NAME: &'static str = "host";
}

/// A sandbox rootfs constructed by `sandbox`.
#[derive(Debug, Copy, Clone)]
pub struct Sandbox;
impl Realm for Sandbox {
    const NAME: &'static str = "sandbox";
}

/// The minimald daemon's filesystem view.
#[derive(Debug, Copy, Clone)]
pub struct Daemon;
impl Realm for Daemon {
    const NAME: &'static str = "daemon";
}

/// A path anchored at the directory of the config file it was decoded from.
///
/// Bind it to a host directory with [`RelPath::<ConfigRelative>::bind_to_host`] before use.
#[derive(Debug, Copy, Clone)]
pub struct ConfigRelative;
impl Realm for ConfigRelative {
    const NAME: &'static str = "config-relative";
}

/// Absolute path on the user's host filesystem.
pub type HostAbsPath = AbsPath<Host>;
/// Relative path resolved against a [`Host`]-realm anchor.
pub type HostRelPath = RelPath<Host>;
/// Either an absolute or relative path in the [`Host`] realm.
pub type HostPath = EitherPath<Host>;
/// Absolute path inside a sandbox rootfs.
pub type SandboxAbsPath = AbsPath<Sandbox>;
/// Relative path resolved against a [`Sandbox`]-realm anchor.
pub type SandboxRelPath = RelPath<Sandbox>;
/// Either an absolute or relative path in the [`Sandbox`] realm.
pub type SandboxPath = EitherPath<Sandbox>;
/// Absolute path in the minimald daemon's filesystem view.
pub type DaemonAbsPath = AbsPath<Daemon>;
/// Relative path resolved against a [`Daemon`]-realm anchor.
pub type DaemonRelPath = RelPath<Daemon>;
/// Either an absolute or relative path in the [`Daemon`] realm.
pub type DaemonPath = EitherPath<Daemon>;
/// Relative path anchored to the directory of the config file it was decoded from.
///
/// There is no absolute variant.
pub type ConfigRelPath = RelPath<ConfigRelative>;

/// Returns minimal's default cache directory, `<cache>/minimal`, under the platform cache
/// directory or `~/.cache`.
///
/// # Panics
///
/// Panics if neither a cache directory nor a home directory can be resolved,
/// or if the resulting path is not valid UTF-8.
pub fn minimal_cache_dir() -> DaemonAbsPath {
    default_dir(dirs::cache_dir, ".cache")
}

/// Returns minimal's default state directory, `<state>/minimal`.
///
/// The base is `$XDG_STATE_HOME` when set to an absolute path (honored on all platforms, while
/// `dirs::state_dir` ignores it on macOS), else the platform state directory, else
/// `~/.local/state`.
///
/// # Panics
///
/// Panics if neither a state directory nor a home directory can be resolved,
/// or if the resulting path is not valid UTF-8.
pub fn minimal_state_dir() -> DaemonAbsPath {
    try_minimal_state_dir().expect("could not determine home directory")
}

/// [`minimal_state_dir`] without the panics: `None` where it would panic.
pub fn try_minimal_state_dir() -> Option<DaemonAbsPath> {
    let explicit = std::env::var_os("XDG_STATE_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute());
    try_default_dir(|| explicit.or_else(dirs::state_dir), ".local/state")
}

/// File name of the daemon SSH socket in a host dir.
pub const SSH_SOCK_FILE: &str = "ssh.sock";
/// File name of the Box Egress Proxy's listener socket in a VM host dir.
pub const BEP_LISTENER_FILE: &str = "gvproxy-bep.sock";
/// File name of the SSH `known_hosts` in a host dir, recording the daemon's host key under the
/// `local-<kind><instance>` hostname.
pub const KNOWN_HOSTS_FILE: &str = "known_hosts";
/// Native minimald's single-instance lock, held for the daemon's lifetime.
pub const MINIMALD_LOCK_FILE: &str = "minimald.lock";
/// The minvmd supervisor's alive lock, held for the daemon's lifetime.
pub const MINVMD_LOCK_FILE: &str = "minvmd.lock";
/// The socket the placement unit `min finalize-install` installs listens on
/// (`minimald-place.socket`), which native minimald connects to once its listener is bound.
///
/// systemd holds it in `/run`, owned by the delegated account with mode 0600. The placer finds
/// the daemon from the holders of its listening socket, never from the connection, so a
/// connection asks for a placement and names nothing.
pub const PLACE_REQUEST_SOCKET: &str = "/run/minimald-place.sock";

/// Which local daemon backend (box host) an instance directory belongs to.
///
/// The kind is part of the host name, so the two backends never share a host dir or an SSH
/// host-key identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// Native host minimald.
    Minimald,
    /// minimald inside the minvmd microVM.
    Minvmd,
}

impl HostKind {
    /// The tag embedded in the instance name (`local-<tag><instance>`).
    #[must_use]
    pub fn tag(self) -> &'static str {
        match self {
            HostKind::Minimald => "minimald",
            HostKind::Minvmd => "minvmd",
        }
    }
}

/// The host name, `local-<kind><instance>` (e.g. `local-minimald0`, `local-minvmd0`).
///
/// It is the `providers/<name>` directory name and the SSH host-key identity in `known_hosts`.
#[must_use]
pub fn host_name(kind: HostKind, instance: u32) -> String {
    format!("local-{}{instance}", kind.tag())
}

/// The SSH host alias a client connects with for a host directory, which is also its
/// `known_hosts` host identity.
///
/// A host dir (`providers/<name>`) maps to its basename. A named VM's dir
/// (`providers/local-minvmd0/<vm>`) maps to `<vm>.local-minvmd0`, because ssh matches the host
/// argument against the user's `~/.ssh/config` `Host` blocks and a bare VM name such as `dev`
/// could pick up a block meant for a real machine. VM names never contain `.`, so the
/// namespaced form cannot clash with another VM's alias.
#[must_use]
pub fn ssh_host_alias(host_dir: &Path) -> Option<String> {
    let name = host_dir.file_name()?.to_str()?;
    match host_dir
        .parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
    {
        Some(parent) if parent != "providers" => Some(format!("{name}.{parent}")),
        _ => Some(name.to_owned()),
    }
}

/// The host dir, `<state_dir>/providers/local-<kind><instance>`, holding the sockets, locks and
/// state files of one local daemon instance.
pub fn host_dir(state_dir: &DaemonAbsPath, kind: HostKind, instance: u32) -> DaemonAbsPath {
    sub_path!(state_dir, "providers").sub_path_unchecked(&host_name(kind, instance))
}

/// The VM name of the default VM, whose paths are the host dir itself rather than a per-name
/// subdirectory, so state written before named VMs existed stays where it is.
pub const DEFAULT_VM_NAME: &str = "default";

/// The longest VM name [`validate_vm_name`] accepts. The 104-byte macOS `sun_path` limit leaves
/// about this much for the name in `.../providers/local-minvmd0/<name>/gvproxy-switch.sock` at
/// the default state dir.
const MAX_VM_NAME_BYTES: usize = 24;

/// The VM name reserved for the in-guest diagnostic bundle's directory in a host dir
/// (`providers/<host>/guest/`), which a VM named `guest` would collide with.
const RESERVED_VM_NAME: &str = "guest";

fn vm_name_byte_allowed(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

/// Validates a VM name (`--vm <NAME>`): ASCII lowercase letters, digits and `-`, at most
/// [`MAX_VM_NAME_BYTES`] bytes, starting with a letter or digit, and not [`RESERVED_VM_NAME`].
///
/// A valid name only selects a subdirectory under the host dir. It cannot escape it or shadow
/// one of its own files (`ssh.sock`, the `guest/` dir).
///
/// # Errors
///
/// [`Error::InvalidVmName`] when `vm` breaks a rule above.
pub fn validate_vm_name(vm: &str) -> Result<(), Error> {
    let bytes = vm.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_VM_NAME_BYTES
        || bytes[0] == b'-'
        || vm == RESERVED_VM_NAME
        || !bytes.iter().all(|b| vm_name_byte_allowed(*b))
    {
        return Err(Error::InvalidVmName(vm.to_owned()));
    }
    Ok(())
}

/// The host dir of VM `vm`: `<state_dir>/providers/local-<kind><instance>/<vm>/`, or the
/// [`host_dir`] itself for [`DEFAULT_VM_NAME`].
///
/// # Errors
///
/// [`Error::InvalidVmName`] when `vm` breaks the naming rule (see
/// [`validate_vm_name`]).
pub fn host_dir_named(
    state_dir: &DaemonAbsPath,
    kind: HostKind,
    instance: u32,
    vm: &str,
) -> Result<DaemonAbsPath, Error> {
    let base = host_dir(state_dir, kind, instance);
    if vm == DEFAULT_VM_NAME {
        return Ok(base);
    }
    validate_vm_name(vm)?;
    Ok(base.sub_path_unchecked(vm))
}

/// Renames `providers/local-<N>` dirs to the kind-tagged `local-minimald<N>` or
/// `local-minvmd<N>`.
///
/// The kind comes from [`classify_legacy_host_dir`]. A dir whose kind is ambiguous or whose
/// target already exists is left in place silently, because the CLI runs this on every command.
/// Only I/O failures warn on stderr. It does not coordinate with a running daemon, which keeps
/// serving through its open socket and lock inodes because they survive a dir rename on Unix.
pub fn migrate_legacy_host_dirs(state_dir: &DaemonAbsPath) {
    let providers = sub_path!(state_dir, "providers");
    let providers = providers.as_utf8_path().as_std_path();
    let entries = match std::fs::read_dir(providers) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            eprintln!(
                "warning: could not scan {} for legacy provider dirs: {e}",
                providers.display()
            );
            return;
        }
    };

    for entry in entries {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some(instance) = legacy_instance_num(&name) else {
            continue;
        };

        let path = entry.path();
        let Some(kind) = classify_legacy_host_dir(&path) else {
            continue;
        };

        let target_name = host_name(kind, instance);
        let target = providers.join(&target_name);
        if target.exists() {
            continue;
        }
        if let Err(e) = std::fs::rename(&path, &target) {
            eprintln!(
                "warning: failed to migrate legacy provider dir {name} -> {target_name}: {e}"
            );
        }
    }
}

/// Parses `<N>` from a `local-<N>` dir name where `<N>` is one or more decimal digits, and
/// returns `None` for anything else, including the kind-tagged names.
fn legacy_instance_num(name: &str) -> Option<u32> {
    let suffix = name.strip_prefix("local-")?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    suffix.parse().ok()
}

/// Infers the backend of a `local-<N>` host dir from marker files, or `None` when both or
/// neither class is present.
///
/// A minvmd instance has `minvmd.toml`, its alive lock or the data-volume image. A native
/// minimald dir has an on-disk SSH host key (the guest daemon keeps its key inside the VM) or its
/// own lock.
fn classify_legacy_host_dir(dir: &std::path::Path) -> Option<HostKind> {
    let has = |file: &str| dir.join(file).exists();
    let minvmd = has("minvmd.toml") || has(MINVMD_LOCK_FILE) || has("data-vol.raw");
    let minimald = has("ssh_host_ed25519_key") || has(MINIMALD_LOCK_FILE);
    match (minvmd, minimald) {
        (true, false) => Some(HostKind::Minvmd),
        (false, true) => Some(HostKind::Minimald),
        _ => None,
    }
}

/// Removes the [`KNOWN_HOSTS_FILE`] entries for `host` at `port` from the file at `path`.
///
/// russh's `learn_known_hosts_path` appends unconditionally and the VM guest regenerates its
/// host key on every boot, so without pruning first the file accumulates stale keys.
///
/// Matching is by the OpenSSH host marker in a line's first field: the bare `host` at port 22,
/// or `[host]:port` otherwise. Lines for other hosts are preserved verbatim.
///
/// # Errors
///
/// Returns any I/O error other than "file not found" from reading or rewriting
/// `path`.
pub fn prune_known_hosts_entries(path: &Path, host: &str, port: u16) -> std::io::Result<()> {
    let existing = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let marker = if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    };
    let mut kept = String::with_capacity(existing.len());
    let mut removed = false;
    for line in existing.lines() {
        if line.split_whitespace().next() == Some(marker.as_str()) {
            removed = true;
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    if removed {
        std::fs::write(path, kept)?;
    }
    Ok(())
}

/// Returns minimal's default config directory, `<config>/minimal`.
///
/// The base is `$XDG_CONFIG_HOME` when set to an absolute path, otherwise `~/.config` on every
/// platform. It does not use [`dirs::config_dir`], which is `~/Library/Application Support` on
/// macOS.
///
/// # Panics
///
/// Panics if neither `$XDG_CONFIG_HOME` nor a home directory can be
/// resolved, or if the resulting path is not valid UTF-8.
pub fn minimal_config_dir() -> DaemonAbsPath {
    default_dir(xdg_config_home, ".config")
}

/// Returns minimal's config directory: `<override>/minimal` when `over` is given, else
/// [`minimal_config_dir`].
///
/// The return is a plain [`std::path::PathBuf`] because a user-passed override is not
/// daemon-realm data.
#[must_use]
pub fn minimal_config_dir_with_override(over: Option<&Path>) -> std::path::PathBuf {
    match over {
        Some(dir) => dir.join("minimal"),
        None => minimal_config_dir()
            .as_utf8_path()
            .as_std_path()
            .to_path_buf(),
    }
}

/// [`minimal_config_dir_with_override`] without the panics: `None` where it would panic.
#[must_use]
pub fn try_minimal_config_dir_with_override(over: Option<&Path>) -> Option<std::path::PathBuf> {
    match over {
        Some(dir) => Some(dir.join("minimal")),
        None => try_default_dir(xdg_config_home, ".config")
            .map(|p| p.as_utf8_path().as_std_path().to_path_buf()),
    }
}

/// The certificate files the retired HTTPS reverse proxy left in the config
/// directory: the daemon-issued client certificate, its key, and the CA.
pub const RETIRED_PROXY_CREDENTIAL_FILES: [&str; 3] = ["client.pem", "client.key", "ca.pem"];

/// Deletes the retired HTTPS reverse proxy's certificate files
/// ([`RETIRED_PROXY_CREDENTIAL_FILES`]) from `config_dir`, and returns the
/// path of each file it removed.
///
/// A file that is absent or cannot be removed is skipped. This crate has no logger, so the
/// caller logs each returned path.
#[must_use]
pub fn remove_retired_proxy_credentials(config_dir: &Path) -> Vec<std::path::PathBuf> {
    RETIRED_PROXY_CREDENTIAL_FILES
        .iter()
        .map(|name| config_dir.join(name))
        .filter(|path| std::fs::remove_file(path).is_ok())
        .collect()
}

/// Return `$XDG_CONFIG_HOME` if it's set to an absolute path. Matches the
/// spec: [XDG Base Directory Specification, "XDG_CONFIG_HOME"](https://specifications.freedesktop.org/basedir-spec/basedir-spec-latest.html)
/// says relative paths are invalid and should be ignored.
fn xdg_config_home() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// Returns minimal's default data directory, `<data>/minimal`.
///
/// The base is `$XDG_DATA_HOME` when set to an absolute path, otherwise
/// `~/.local/share` on every platform, the resolution `scripts/install.sh` uses for
/// `data`-prefix components. It does not use [`dirs::data_dir`], which is
/// `~/Library/Application Support` on macOS.
///
/// # Panics
///
/// Panics if neither `$XDG_DATA_HOME` nor a home directory can be resolved,
/// or if the resulting path is not valid UTF-8.
pub fn minimal_data_dir() -> DaemonAbsPath {
    default_dir(xdg_data_home, ".local/share")
}

/// [`minimal_data_dir`] without the panics: `None` where it would panic.
#[must_use]
pub fn try_minimal_data_dir() -> Option<DaemonAbsPath> {
    try_default_dir(xdg_data_home, ".local/share")
}

/// Return `$XDG_DATA_HOME` if it's set to an absolute path, per the XDG
/// spec's rule that relative paths are invalid and should be ignored.
fn xdg_data_home() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// [`default_dir`] without the panics: `None` where it would panic.
fn try_default_dir(
    base_dir: impl FnOnce() -> Option<std::path::PathBuf>,
    home_fallback: &str,
) -> Option<DaemonAbsPath> {
    let base = match base_dir() {
        Some(b) => b,
        None => dirs::home_dir()?.join(home_fallback),
    };
    let path = Utf8PathBuf::from_path_buf(base.join("minimal")).ok()?;
    DaemonAbsPath::try_new(path).ok()
}

/// Computes `<base>/minimal`, where `base` comes from `base_dir` or, failing
/// that, `~/<home_fallback>`.
fn default_dir(
    base_dir: impl FnOnce() -> Option<std::path::PathBuf>,
    home_fallback: &str,
) -> DaemonAbsPath {
    let base = base_dir().unwrap_or_else(|| {
        dirs::home_dir()
            .expect("could not determine home directory")
            .join(home_fallback)
    });
    let path = Utf8PathBuf::from_path_buf(base.join("minimal"))
        .expect("default directory path is not valid UTF-8");
    DaemonAbsPath::try_new(path).expect("default directory path is not absolute")
}

/// Errors produced when constructing a path.
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("expected an absolute path, got: {0}")]
    NotAbsolute(Utf8PathBuf),
    #[error("expected a relative path, got: {0}")]
    IsAbsolute(Utf8PathBuf),
    /// A [`RelPath`] contained a `..` component, which would let it escape the base it is joined
    /// against.
    #[error("path contains a `..` traversal component: {0}")]
    ContainsParentDir(Utf8PathBuf),
    /// A VM name broke the naming rule, so it cannot name a per-VM subdirectory.
    #[error(
        "invalid VM name `{0}`: names are at most 24 bytes of ASCII lowercase letters, digits and `-`, start with a letter or digit, and `guest` is reserved"
    )]
    InvalidVmName(String),
}

#[doc(hidden)]
pub const fn _validate_subdir(s: &str) {
    let bytes = s.as_bytes();
    assert!(!bytes.is_empty(), "`sub_path` component must not be empty");
    let mut i = 0;
    while i < bytes.len() {
        assert!(
            bytes[i] != b'/',
            "`sub_path` component must not contain `/`"
        );
        i += 1;
    }
    assert!(
        !(bytes.len() == 2 && bytes[0] == b'.' && bytes[1] == b'.'),
        "`sub_path` component must not be `..`"
    );
}

/// Joins a literal sub-component onto a path, with a compile-time error if the literal is
/// empty, contains `/`, or is `..`.
#[macro_export]
macro_rules! sub_path {
    ($base:expr, $dir:literal) => {{
        #[allow(clippy::used_underscore_items)]
        const _: () = $crate::_validate_subdir($dir);
        ($base).sub_path_unchecked($dir)
    }};
}

/// An *absolute* UTF-8 path in realm `R`.
///
/// Invariant: `inner.is_absolute()` is always true.
#[must_use]
pub struct AbsPath<R: Realm> {
    inner: Utf8PathBuf,
    _realm: PhantomData<fn() -> R>,
}

impl<R: Realm> AbsPath<R> {
    /// Constructs an [`AbsPath`] after verifying the input is absolute.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotAbsolute`] if `p` is relative.
    pub fn try_new(p: impl Into<Utf8PathBuf>) -> Result<Self, Error> {
        let inner = p.into();
        if inner.is_absolute() {
            Ok(Self {
                inner,
                _realm: PhantomData,
            })
        } else {
            Err(Error::NotAbsolute(inner))
        }
    }

    /// Constructs an [`AbsPath`] without checking that `p` is absolute.
    ///
    /// A `debug_assert!` catches misuse in debug builds only.
    pub fn new_unchecked(p: impl Into<Utf8PathBuf>) -> Self {
        let p = p.into();
        debug_assert!(p.is_absolute());
        Self {
            inner: p,
            _realm: PhantomData,
        }
    }

    /// Returns the root path (`/`), which assumes a POSIX-like system.
    pub fn root() -> Self {
        Self {
            inner: Utf8PathBuf::from("/"),
            _realm: PhantomData,
        }
    }

    /// Borrows the underlying UTF-8 path.
    #[must_use]
    pub fn as_utf8_path(&self) -> &Utf8Path {
        &self.inner
    }

    /// Borrows the underlying path as a `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// Joins a relative path *in the same realm*, producing a new
    /// [`AbsPath<R>`].
    ///
    /// Unlike [`Utf8PathBuf::join`], this cannot replace the base, because a [`RelPath`] is
    /// never absolute.
    pub fn join(&self, rel: &RelPath<R>) -> AbsPath<R> {
        AbsPath {
            inner: self.inner.join(&rel.inner),
            _realm: PhantomData,
        }
    }

    /// Joins a single sub-component *in the same realm* without validating it.
    ///
    /// Prefer the [`sub_path!`] macro at literal call sites.
    pub fn sub_path_unchecked(&self, dir: &str) -> AbsPath<R> {
        AbsPath {
            inner: self.inner.join(dir),
            _realm: PhantomData,
        }
    }

    /// Returns the parent directory, if any.
    #[must_use]
    pub fn parent(&self) -> Option<AbsPath<R>> {
        self.inner.parent().map(|p| AbsPath {
            inner: p.to_owned(),
            _realm: PhantomData,
        })
    }

    /// Strips `base` from the front of this path and returns the suffix as
    /// a [`RelPath<R>`].
    ///
    /// # Errors
    ///
    /// Returns [`std::path::StripPrefixError`] when `base` is not a prefix.
    pub fn strip_prefix(
        &self,
        base: &AbsPath<R>,
    ) -> Result<RelPath<R>, std::path::StripPrefixError> {
        self.inner.strip_prefix(&base.inner).map(|p| RelPath {
            inner: p.to_owned(),
            _realm: PhantomData,
        })
    }

    /// Returns true if `base` is a prefix of this path.
    ///
    /// Matching is by whole components, so `/srv/work` is not a prefix of
    /// `/srv/workbench`.
    #[must_use]
    pub fn starts_with(&self, base: &AbsPath<R>) -> bool {
        self.inner.starts_with(&base.inner)
    }

    /// The final component of the path, if any.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        self.inner.file_name()
    }

    /// The extension of the final component, if any.
    #[must_use]
    pub fn extension(&self) -> Option<&str> {
        self.inner.extension()
    }

    /// Iterator over the path's components.
    pub fn components(&self) -> Utf8Components<'_> {
        self.inner.components()
    }

    /// Returns an absolute path representing the current
    /// working directory in the current realm.
    ///
    /// # Errors
    ///
    ///  * The current directory is not accessible
    ///  * The current directory contains non-UTF8 characters.
    pub fn from_cwd() -> Result<Self, std::io::Error> {
        let Ok(cwd) = Utf8PathBuf::from_path_buf(std::env::current_dir()?) else {
            return Err(std::io::Error::other("cwd contains not-utf8 characters"));
        };
        Ok(Self {
            inner: cwd,
            _realm: PhantomData,
        })
    }
}

impl<R: Realm> Clone for AbsPath<R> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            _realm: PhantomData,
        }
    }
}

impl<R: Realm> PartialEq for AbsPath<R> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<R: Realm> Eq for AbsPath<R> {}

impl<R: Realm> std::hash::Hash for AbsPath<R> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.inner.hash(state);
    }
}

impl<R: Realm> PartialOrd for AbsPath<R> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<R: Realm> Ord for AbsPath<R> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.inner.cmp(&other.inner)
    }
}

impl<R: Realm> AsRef<Utf8Path> for AbsPath<R> {
    fn as_ref(&self) -> &Utf8Path {
        &self.inner
    }
}

impl<R: Realm> AsRef<Path> for AbsPath<R> {
    fn as_ref(&self) -> &Path {
        self.inner.as_std_path()
    }
}

impl<R: Realm> AsRef<str> for AbsPath<R> {
    fn as_ref(&self) -> &str {
        self.inner.as_str()
    }
}

impl<R: Realm> Borrow<Utf8Path> for AbsPath<R> {
    fn borrow(&self) -> &Utf8Path {
        &self.inner
    }
}

impl<R: Realm> FromStr for AbsPath<R> {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

impl<R: Realm> fmt::Debug for AbsPath<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AbsPath<{}>({})", R::NAME, self.inner)
    }
}

impl<R: Realm> fmt::Display for AbsPath<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}

impl<R: Realm> serde::Serialize for AbsPath<R> {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(ser)
    }
}

impl<'de, R: Realm> serde::Deserialize<'de> for AbsPath<R> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let p = Utf8PathBuf::deserialize(deserializer)?;
        Self::try_new(p).map_err(serde::de::Error::custom)
    }
}

/// A *relative* UTF-8 path, tagged with the realm it will resolve in.
///
/// Invariant: `inner` is never absolute and never contains a `..` component.
#[must_use]
pub struct RelPath<R: Realm> {
    inner: Utf8PathBuf,
    _realm: PhantomData<fn() -> R>,
}

impl<R: Realm> RelPath<R> {
    /// Constructs a [`RelPath`] after verifying the input is neither
    /// absolute nor contains a `..` traversal component.
    ///
    /// Because `..` is rejected, joining the result onto a base cannot escape that base.
    ///
    /// # Errors
    ///
    /// - [`Error::IsAbsolute`] if `p` is an absolute path.
    /// - [`Error::ContainsParentDir`] if any component is `..`.
    pub fn try_new(p: impl Into<Utf8PathBuf>) -> Result<Self, Error> {
        let inner = p.into();
        if inner.is_absolute() {
            return Err(Error::IsAbsolute(inner));
        }
        if inner
            .components()
            .any(|c| matches!(c, camino::Utf8Component::ParentDir))
        {
            return Err(Error::ContainsParentDir(inner));
        }
        Ok(Self {
            inner,
            _realm: PhantomData,
        })
    }

    /// Constructs a [`RelPath`] without checking that `p` is relative and free of `..`.
    ///
    /// `debug_assert!`s catch misuse in debug builds only.
    pub fn new_unchecked(p: impl Into<Utf8PathBuf>) -> Self {
        let p = p.into();
        debug_assert!(p.is_relative());
        debug_assert!(
            !p.components()
                .any(|c| matches!(c, camino::Utf8Component::ParentDir)),
            "`RelPath::new_unchecked` fed a path with a `..` component: {p}"
        );
        Self {
            inner: p,
            _realm: PhantomData,
        }
    }

    /// Borrows the underlying UTF-8 path.
    #[must_use]
    pub fn as_utf8_path(&self) -> &Utf8Path {
        &self.inner
    }

    /// Borrows the underlying path as a `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// Joins another relative path in the same realm.
    pub fn join(&self, other: &RelPath<R>) -> RelPath<R> {
        RelPath {
            inner: self.inner.join(&other.inner),
            _realm: PhantomData,
        }
    }

    /// Joins a single sub-component *in the same realm* without validating it.
    ///
    /// Prefer the [`sub_path!`] macro at literal call sites.
    pub fn sub_path_unchecked(&self, dir: &str) -> RelPath<R> {
        RelPath {
            inner: self.inner.join(dir),
            _realm: PhantomData,
        }
    }

    /// Resolves this relative path against an absolute base in the *same* realm.
    pub fn resolve_against(&self, base: &AbsPath<R>) -> AbsPath<R> {
        base.join(self)
    }

    /// Returns the parent directory, if any.
    #[must_use]
    pub fn parent(&self) -> Option<RelPath<R>> {
        self.inner.parent().map(|p| RelPath {
            inner: p.to_owned(),
            _realm: PhantomData,
        })
    }

    /// The final component of the path, if any.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        self.inner.file_name()
    }

    /// The extension of the final component, if any.
    #[must_use]
    pub fn extension(&self) -> Option<&str> {
        self.inner.extension()
    }

    /// Iterator over the path's components.
    pub fn components(&self) -> Utf8Components<'_> {
        self.inner.components()
    }
}

impl RelPath<ConfigRelative> {
    /// Anchors a config-relative path against a host-side config directory,
    /// producing a host-realm absolute path.
    ///
    /// This is the only way to leave the [`ConfigRelative`] realm. The result is not
    /// canonicalized, so interior `.` or `..` components survive.
    pub fn bind_to_host(&self, config_dir: &AbsPath<Host>) -> AbsPath<Host> {
        AbsPath {
            inner: config_dir.inner.join(&self.inner),
            _realm: PhantomData,
        }
    }
}

impl<R: Realm> Clone for RelPath<R> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            _realm: PhantomData,
        }
    }
}

impl<R: Realm> PartialEq for RelPath<R> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<R: Realm> Eq for RelPath<R> {}

impl<R: Realm> std::hash::Hash for RelPath<R> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.inner.hash(state);
    }
}

impl<R: Realm> PartialOrd for RelPath<R> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<R: Realm> Ord for RelPath<R> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.inner.cmp(&other.inner)
    }
}

impl<R: Realm> AsRef<Utf8Path> for RelPath<R> {
    fn as_ref(&self) -> &Utf8Path {
        &self.inner
    }
}

impl<R: Realm> AsRef<Path> for RelPath<R> {
    fn as_ref(&self) -> &Path {
        self.inner.as_std_path()
    }
}

impl<R: Realm> AsRef<str> for RelPath<R> {
    fn as_ref(&self) -> &str {
        self.inner.as_str()
    }
}

impl<R: Realm> Borrow<Utf8Path> for RelPath<R> {
    fn borrow(&self) -> &Utf8Path {
        &self.inner
    }
}

impl<R: Realm> FromStr for RelPath<R> {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

impl<R: Realm> fmt::Debug for RelPath<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelPath<{}>({})", R::NAME, self.inner)
    }
}

impl<R: Realm> fmt::Display for RelPath<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}

impl<R: Realm> serde::Serialize for RelPath<R> {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(ser)
    }
}

impl<'de, R: Realm> serde::Deserialize<'de> for RelPath<R> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let p = Utf8PathBuf::deserialize(deserializer)?;
        Self::try_new(p).map_err(serde::de::Error::custom)
    }
}

/// Either an [`AbsPath<R>`] or a [`RelPath<R>`], for config fields where the user may supply
/// either.
///
/// # Wire form
///
/// Serializes as a bare path string. Deserialization parses a leading `/` as
/// [`Abs`](Self::Abs) and anything else as [`Rel`](Self::Rel).
///
/// ```
/// use paths::HostPath;
///
/// let abs: HostPath = toml::from_str::<Wrap>(r#"x = "/etc/minimal""#).unwrap().x;
/// let rel: HostPath = toml::from_str::<Wrap>(r#"x = "etc/minimal""#).unwrap().x;
/// assert!(abs.is_absolute());
/// assert!(!rel.is_absolute());
/// # #[derive(serde::Deserialize)] struct Wrap { x: HostPath }
/// ```
pub enum EitherPath<R: Realm> {
    /// An absolute path.
    Abs(AbsPath<R>),
    /// A relative path with the no-`..` guarantee.
    ///
    /// A path that may climb is a [`CwdRelative`], not this.
    Rel(RelPath<R>),
}

impl<R: Realm> Clone for EitherPath<R> {
    fn clone(&self) -> Self {
        match self {
            Self::Abs(p) => Self::Abs(p.clone()),
            Self::Rel(p) => Self::Rel(p.clone()),
        }
    }
}

impl<R: Realm> PartialEq for EitherPath<R> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Abs(a), Self::Abs(b)) => a == b,
            (Self::Rel(a), Self::Rel(b)) => a == b,
            _ => false,
        }
    }
}

impl<R: Realm> Eq for EitherPath<R> {}

impl<R: Realm> std::hash::Hash for EitherPath<R> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::mem::discriminant(self).hash(state);
        match self {
            Self::Abs(p) => p.hash(state),
            Self::Rel(p) => p.hash(state),
        }
    }
}

impl<R: Realm> fmt::Debug for EitherPath<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Abs(p) => write!(f, "EitherPath::Abs({p:?})"),
            Self::Rel(p) => write!(f, "EitherPath::Rel({p:?})"),
        }
    }
}

impl<R: Realm> EitherPath<R> {
    /// Constructs an `EitherPath`, validating through [`AbsPath::try_new`] or
    /// [`RelPath::try_new`].
    ///
    /// # Errors
    ///
    /// [`Error::ContainsParentDir`] if `p` is relative and climbs. Use [`CwdRelative`] for a
    /// path that may.
    pub fn try_new(p: impl Into<Utf8PathBuf>) -> Result<Self, Error> {
        let inner = p.into();
        if inner.is_absolute() {
            Ok(Self::Abs(AbsPath::try_new(inner)?))
        } else {
            Ok(Self::Rel(RelPath::try_new(inner)?))
        }
    }

    /// Borrows the underlying UTF-8 path regardless of variant.
    #[must_use]
    pub fn as_utf8_path(&self) -> &Utf8Path {
        match self {
            Self::Abs(p) => p.as_utf8_path(),
            Self::Rel(p) => p.as_utf8_path(),
        }
    }

    /// Borrows the underlying path as a `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.as_utf8_path().as_str()
    }

    /// Returns `true` if this is the [`Abs`](Self::Abs) variant.
    #[must_use]
    pub fn is_absolute(&self) -> bool {
        matches!(self, Self::Abs(_))
    }

    /// Returns the absolute variant, if any.
    #[must_use]
    pub fn as_abs(&self) -> Option<&AbsPath<R>> {
        match self {
            Self::Abs(p) => Some(p),
            Self::Rel(_) => None,
        }
    }

    /// Returns the relative variant, if any.
    #[must_use]
    pub fn as_rel(&self) -> Option<&RelPath<R>> {
        match self {
            Self::Abs(_) => None,
            Self::Rel(p) => Some(p),
        }
    }

    /// The final component of the path, if any.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        self.as_utf8_path().file_name()
    }

    /// The extension of the final component, if any.
    #[must_use]
    pub fn extension(&self) -> Option<&str> {
        self.as_utf8_path().extension()
    }

    /// Iterator over the path's components.
    pub fn components(&self) -> Utf8Components<'_> {
        self.as_utf8_path().components()
    }
}

impl<R: Realm> PartialOrd for EitherPath<R> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<R: Realm> Ord for EitherPath<R> {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Abs(a), Self::Abs(b)) => a.cmp(b),
            (Self::Rel(a), Self::Rel(b)) => a.cmp(b),
            (Self::Abs(_), Self::Rel(_)) => Ordering::Less,
            (Self::Rel(_), Self::Abs(_)) => Ordering::Greater,
        }
    }
}

impl<R: Realm> AsRef<Utf8Path> for EitherPath<R> {
    fn as_ref(&self) -> &Utf8Path {
        self.as_utf8_path()
    }
}

impl<R: Realm> AsRef<Path> for EitherPath<R> {
    fn as_ref(&self) -> &Path {
        self.as_utf8_path().as_std_path()
    }
}

impl<R: Realm> AsRef<str> for EitherPath<R> {
    fn as_ref(&self) -> &str {
        self.as_utf8_path().as_str()
    }
}

impl<R: Realm> FromStr for EitherPath<R> {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

impl<R: Realm> From<AbsPath<R>> for EitherPath<R> {
    fn from(p: AbsPath<R>) -> Self {
        Self::Abs(p)
    }
}

impl<R: Realm> From<RelPath<R>> for EitherPath<R> {
    fn from(p: RelPath<R>) -> Self {
        Self::Rel(p)
    }
}

impl<R: Realm> fmt::Display for EitherPath<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Abs(p) => fmt::Display::fmt(p, f),
            Self::Rel(p) => fmt::Display::fmt(p, f),
        }
    }
}

impl<R: Realm> serde::Serialize for EitherPath<R> {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        self.as_utf8_path().serialize(ser)
    }
}

impl<'de, R: Realm> serde::Deserialize<'de> for EitherPath<R> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let p = Utf8PathBuf::deserialize(deserializer)?;
        // Goes through `try_new` so a climbing path is rejected at the boundary.
        Self::try_new(p).map_err(serde::de::Error::custom)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Host {}
    impl Sealed for super::Daemon {}
}

/// Marker trait for realms whose relative paths can be resolved against the process current
/// working directory.
///
/// Sealed: only [`Host`] and [`Daemon`] qualify. The host process's cwd is not a path inside a
/// [`Sandbox`] rootfs.
pub trait CwdResolvable: Realm + sealed::Sealed {}

impl CwdResolvable for Host {}
impl CwdResolvable for Daemon {}

/// Errors produced when resolving a [`CwdRelative`] against the
/// process current working directory.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum CwdResolveError {
    /// `std::env::current_dir` failed.
    #[error("failed to read the current working directory")]
    Cwd(#[source] std::io::Error),
    /// The cwd is not valid UTF-8.
    #[error("current working directory `{}` is not valid UTF-8", .0.display())]
    NonUtf8Cwd(std::path::PathBuf),
    /// The cwd is somehow not absolute (an OS-level invariant violation).
    #[error("current working directory `{0}` is not absolute")]
    CwdNotAbsolute(Utf8PathBuf),
}

/// A CLI-supplied path: absolute is taken as-is, relative is captured for later resolution
/// against the process current working directory.
///
/// Holds the path as the user supplied it, which may climb (`--minimal-state-dir ../state`).
/// [`Self::resolve`] is the only way out, and it yields an [`AbsPath`]. [`FromStr`] does not
/// touch the filesystem, so the cwd is read once, at `resolve`.
///
/// Designed for direct use in clap derive contexts:
///
/// ```ignore
/// #[derive(clap::Parser)]
/// struct Args {
///     #[arg(long)]
///     minimal_dir: Option<paths::CwdRelative<paths::Daemon>>,
/// }
/// ```
///
/// `CwdRelative<Sandbox>` is not spellable:
///
/// ```compile_fail
/// use paths::{CwdRelative, Sandbox};
/// let _: CwdRelative<Sandbox>;
/// ```
pub struct CwdRelative<R: CwdResolvable> {
    raw: Utf8PathBuf,
    _realm: PhantomData<R>,
}

impl<R: CwdResolvable> CwdRelative<R> {
    /// The path as supplied by the user, before resolution. It is unvalidated until
    /// [`Self::resolve`] runs.
    #[must_use]
    pub fn as_unresolved(&self) -> &Utf8Path {
        &self.raw
    }

    /// `true` if the supplied path was absolute (i.e. [`Self::resolve`]
    /// will not consult the cwd).
    #[must_use]
    pub fn is_absolute(&self) -> bool {
        self.raw.is_absolute()
    }

    /// Resolve to an [`AbsPath<R>`]: absolute as-is, relative joined
    /// against the current working directory.
    ///
    /// # Errors
    ///
    /// Returns [`CwdResolveError`] if `getcwd` fails, returns a
    /// non-UTF-8 path, or somehow returns a non-absolute path.
    pub fn resolve(&self) -> Result<AbsPath<R>, CwdResolveError> {
        if self.raw.is_absolute() {
            return AbsPath::try_new(self.raw.clone())
                .map_err(|_| CwdResolveError::CwdNotAbsolute(self.raw.clone()));
        }
        {
            {
                let r = &self.raw;
                let cwd = std::env::current_dir().map_err(CwdResolveError::Cwd)?;
                let cwd = Utf8PathBuf::from_path_buf(cwd).map_err(CwdResolveError::NonUtf8Cwd)?;
                let cwd_abs = AbsPath::<R>::try_new(cwd.clone())
                    .map_err(|_| CwdResolveError::CwdNotAbsolute(cwd))?;
                // Not `AbsPath::join`: it takes a validated `RelPath`, and a cwd-relative CLI
                // path may climb (`--minimal-state-dir ../state`). `cwd_abs` is absolute, so
                // the `AbsPath` invariant holds.
                Ok(AbsPath::new_unchecked(cwd_abs.as_utf8_path().join(r)))
            }
        }
    }
}

impl<R: CwdResolvable> FromStr for CwdRelative<R> {
    type Err = core::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Infallible: validation happens at `resolve`.
        Ok(Self {
            raw: s.into(),
            _realm: PhantomData,
        })
    }
}

impl<R: CwdResolvable> From<AbsPath<R>> for CwdRelative<R> {
    fn from(value: AbsPath<R>) -> Self {
        Self {
            raw: value.as_utf8_path().to_owned(),
            _realm: PhantomData,
        }
    }
}

impl<R: CwdResolvable> Clone for CwdRelative<R> {
    fn clone(&self) -> Self {
        Self {
            raw: self.raw.clone(),
            _realm: PhantomData,
        }
    }
}

impl<R: CwdResolvable> PartialEq for CwdRelative<R> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl<R: CwdResolvable> Eq for CwdRelative<R> {}

impl<R: CwdResolvable> std::hash::Hash for CwdRelative<R> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl<R: CwdResolvable> fmt::Debug for CwdRelative<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CwdRelative<{}>({})", R::NAME, self.raw)
    }
}

impl<R: CwdResolvable> fmt::Display for CwdRelative<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.raw, f)
    }
}

/// Translates absolute paths from realm `Src` into realm `Dst`, which can fail: a host path may
/// have no sandbox image, and an in-sandbox path may not map back to the host.
pub trait Translator<Src: Realm, Dst: Realm> {
    /// Reason translation failed.
    type Error;

    /// Translates `src` from realm `Src` into realm `Dst`.
    ///
    /// # Errors
    ///
    /// Implementations decide what counts as a failure (no mapping, path
    /// outside the mapped subtree, etc.).
    fn translate(&self, src: &AbsPath<Src>) -> Result<AbsPath<Dst>, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_proxy_credentials_removed_from_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path();
        for name in RETIRED_PROXY_CREDENTIAL_FILES {
            std::fs::write(config.join(name), "pem").unwrap();
        }
        std::fs::write(config.join("config.toml"), "").unwrap();

        let mut removed = remove_retired_proxy_credentials(config);
        removed.sort();
        let mut expected: Vec<_> = RETIRED_PROXY_CREDENTIAL_FILES
            .iter()
            .map(|name| config.join(name))
            .collect();
        expected.sort();
        assert_eq!(removed, expected);
        for name in RETIRED_PROXY_CREDENTIAL_FILES {
            assert!(!config.join(name).exists(), "{name} is still present");
        }
        assert!(config.join("config.toml").exists(), "other config is kept");

        assert_eq!(
            remove_retired_proxy_credentials(config),
            Vec::<std::path::PathBuf>::new()
        );
        assert_eq!(
            remove_retired_proxy_credentials(&config.join("absent")),
            Vec::<std::path::PathBuf>::new()
        );
    }

    #[test]
    fn abs_path_rejects_relative_input() {
        let err = AbsPath::<Host>::try_new("relative/thing").unwrap_err();
        assert!(matches!(err, Error::NotAbsolute(_)));
    }

    #[test]
    fn rel_path_rejects_absolute_input() {
        let err = RelPath::<Host>::try_new("/absolute/thing").unwrap_err();
        assert!(matches!(err, Error::IsAbsolute(_)));
    }

    #[test]
    fn abs_join_only_accepts_relpath_so_base_is_preserved() {
        let base = AbsPath::<Host>::try_new("/etc/minimal").unwrap();
        let rel = RelPath::<Host>::try_new("hooks/run.sh").unwrap();
        assert_eq!(
            base.join(&rel).as_utf8_path().as_str(),
            "/etc/minimal/hooks/run.sh",
        );
    }

    #[test]
    fn resolve_against_is_join_in_reverse() {
        let base = AbsPath::<Host>::try_new("/etc/minimal").unwrap();
        let rel = RelPath::<Host>::try_new("hooks/run.sh").unwrap();
        assert_eq!(rel.resolve_against(&base), base.join(&rel));
    }

    #[test]
    fn parent_of_root_is_none() {
        let root = AbsPath::<Host>::try_new("/").unwrap();
        assert!(root.parent().is_none());
    }

    #[test]
    fn parent_of_nested_drops_last_component() {
        let p = AbsPath::<Host>::try_new("/a/b/c").unwrap();
        assert_eq!(p.parent().unwrap().as_utf8_path().as_str(), "/a/b");
    }

    #[test]
    fn config_relative_binds_only_to_host() {
        let cfg_dir = AbsPath::<Host>::try_new("/home/u/project").unwrap();
        let hook = RelPath::<ConfigRelative>::try_new("./scripts/cleanup.sh").unwrap();
        let bound = hook.bind_to_host(&cfg_dir);
        assert_eq!(
            bound.as_utf8_path().as_str(),
            "/home/u/project/./scripts/cleanup.sh",
        );
    }

    #[test]
    fn debug_includes_realm_tag() {
        let host = AbsPath::<Host>::try_new("/x").unwrap();
        let sandbox = AbsPath::<Sandbox>::try_new("/x").unwrap();
        assert_eq!(format!("{host:?}"), "AbsPath<host>(/x)");
        assert_eq!(format!("{sandbox:?}"), "AbsPath<sandbox>(/x)");
    }

    #[test]
    fn display_omits_realm_tag() {
        let p = AbsPath::<Host>::try_new("/x/y").unwrap();
        assert_eq!(format!("{p}"), "/x/y");
    }

    #[test]
    fn equality_and_hash_ignore_realm_phantom() {
        let a = AbsPath::<Host>::try_new("/x").unwrap();
        let b = AbsPath::<Host>::try_new("/x").unwrap();
        assert_eq!(a, b);
    }

    #[derive(Debug, serde::Deserialize, serde::Serialize)]
    struct Wrap<T> {
        x: T,
    }

    #[test]
    fn abs_path_serializes_as_bare_string() {
        let p = HostAbsPath::try_new("/etc/minimal").unwrap();
        let s = toml::to_string(&Wrap { x: p }).unwrap();
        assert_eq!(s.trim(), r#"x = "/etc/minimal""#);
    }

    #[test]
    fn abs_path_round_trips_through_toml() {
        let original = HostAbsPath::try_new("/etc/minimal").unwrap();
        let s = toml::to_string(&Wrap {
            x: original.clone(),
        })
        .unwrap();
        let parsed: Wrap<HostAbsPath> = toml::from_str(&s).unwrap();
        assert_eq!(parsed.x, original);
    }

    #[test]
    fn abs_path_deserialize_rejects_relative_input() {
        let err = toml::from_str::<Wrap<HostAbsPath>>(r#"x = "etc/minimal""#).unwrap_err();
        assert!(err.to_string().contains("absolute"), "got: {err}");
    }

    #[test]
    fn rel_path_round_trips_through_toml() {
        let original = ConfigRelPath::try_new("hooks/cleanup.sh").unwrap();
        let s = toml::to_string(&Wrap {
            x: original.clone(),
        })
        .unwrap();
        let parsed: Wrap<ConfigRelPath> = toml::from_str(&s).unwrap();
        assert_eq!(parsed.x, original);
    }

    #[test]
    fn rel_path_deserialize_rejects_absolute_input() {
        let err = toml::from_str::<Wrap<HostRelPath>>(r#"x = "/etc/minimal""#).unwrap_err();
        assert!(err.to_string().contains("relative"), "got: {err}");
    }

    #[test]
    fn realm_aliases_resolve_to_the_underlying_generic_types() {
        let _: HostAbsPath = AbsPath::<Host>::try_new("/h").unwrap();
        let _: HostRelPath = RelPath::<Host>::try_new("h").unwrap();
        let _: SandboxAbsPath = AbsPath::<Sandbox>::try_new("/s").unwrap();
        let _: SandboxRelPath = RelPath::<Sandbox>::try_new("s").unwrap();
        let _: DaemonAbsPath = AbsPath::<Daemon>::try_new("/d").unwrap();
        let _: DaemonRelPath = RelPath::<Daemon>::try_new("d").unwrap();
        let _: ConfigRelPath = RelPath::<ConfigRelative>::try_new("c").unwrap();
        let _: HostPath = EitherPath::<Host>::try_new("/h").unwrap();
        let _: SandboxPath = EitherPath::<Sandbox>::try_new("s").unwrap();
        let _: DaemonPath = EitherPath::<Daemon>::try_new("/d").unwrap();
    }

    #[test]
    fn either_path_new_routes_by_absoluteness() {
        let abs: HostPath = EitherPath::try_new("/etc/minimal").unwrap();
        let rel: HostPath = EitherPath::try_new("etc/minimal").unwrap();
        assert!(abs.is_absolute());
        assert!(!rel.is_absolute());
        assert!(abs.as_abs().is_some());
        assert!(abs.as_rel().is_none());
        assert!(rel.as_rel().is_some());
        assert!(rel.as_abs().is_none());
    }

    #[test]
    fn either_path_deserializes_absolute_into_abs_variant() {
        let parsed: Wrap<HostPath> = toml::from_str(r#"x = "/etc/minimal""#).unwrap();
        assert!(matches!(parsed.x, EitherPath::Abs(_)));
        assert_eq!(parsed.x.as_utf8_path().as_str(), "/etc/minimal");
    }

    #[test]
    fn either_path_deserializes_relative_into_rel_variant() {
        let parsed: Wrap<HostPath> = toml::from_str(r#"x = "etc/minimal""#).unwrap();
        assert!(matches!(parsed.x, EitherPath::Rel(_)));
        assert_eq!(parsed.x.as_utf8_path().as_str(), "etc/minimal");
    }

    #[test]
    fn either_path_round_trips_through_toml() {
        let abs: HostPath = EitherPath::try_new("/etc/minimal").unwrap();
        let rel: HostPath = EitherPath::try_new("hooks/run.sh").unwrap();
        for original in [abs, rel] {
            let s = toml::to_string(&Wrap {
                x: original.clone(),
            })
            .unwrap();
            let parsed: Wrap<HostPath> = toml::from_str(&s).unwrap();
            assert_eq!(parsed.x, original);
        }
    }

    #[test]
    fn either_path_serializes_as_bare_string_without_tag() {
        let abs: HostPath = EitherPath::try_new("/etc/minimal").unwrap();
        let s = toml::to_string(&Wrap { x: abs }).unwrap();
        assert_eq!(s.trim(), r#"x = "/etc/minimal""#);
    }

    #[test]
    fn either_path_from_impls_lift_either_variant() {
        let abs = HostAbsPath::try_new("/h").unwrap();
        let rel = HostRelPath::try_new("h").unwrap();
        let lifted_abs: HostPath = abs.clone().into();
        let lifted_rel: HostPath = rel.clone().into();
        assert_eq!(lifted_abs.as_abs(), Some(&abs));
        assert_eq!(lifted_rel.as_rel(), Some(&rel));
    }

    /// `EitherPath` must never hand out a value carrying `RelPath`'s no-`..` guarantee without
    /// having checked it.
    #[test]
    fn either_path_cannot_forge_a_relpath() {
        let escaping = "../../etc/passwd";
        assert!(
            RelPath::<Host>::try_new(escaping).is_err(),
            "precondition: try_new rejects `..`",
        );

        assert!(
            matches!(
                EitherPath::<Host>::try_new(escaping),
                Err(Error::ContainsParentDir(_))
            ),
            "EitherPath must not accept a climbing path",
        );

        let cli: CwdRelative<Host> = escaping.parse().unwrap();
        assert!(!cli.is_absolute());
        assert_eq!(cli.as_unresolved().as_str(), escaping);
    }

    /// A validated `RelPath` joined onto any base stays under that base, once `..`/`.` are
    /// resolved.
    #[test]
    fn validated_relpath_join_is_contained() {
        let base = AbsPath::<Host>::try_new("/srv/sandbox/home").unwrap();
        for candidate in ["a/b", "./a", "a/./b", "", "x", "a/../b"] {
            let Ok(rel) = RelPath::<Host>::try_new(candidate) else {
                continue;
            };
            let joined = base.join(&rel);
            let mut resolved = Utf8PathBuf::new();
            for c in joined.as_utf8_path().components() {
                match c {
                    camino::Utf8Component::ParentDir => {
                        resolved.pop();
                    }
                    camino::Utf8Component::CurDir => {}
                    other => resolved.push(other.as_str()),
                }
            }
            assert!(
                resolved.starts_with("/srv/sandbox/home"),
                "{candidate:?} escaped: {resolved}",
            );
        }
    }

    fn takes_path(p: impl AsRef<Path>) -> std::path::PathBuf {
        p.as_ref().to_path_buf()
    }

    #[test]
    fn as_ref_into_std_path_works_for_owned_types() {
        let abs = HostAbsPath::try_new("/etc/minimal").unwrap();
        let rel = HostRelPath::try_new("hooks/run.sh").unwrap();
        let either: HostPath = EitherPath::try_new("/etc/minimal").unwrap();
        assert_eq!(takes_path(&abs), Path::new("/etc/minimal"));
        assert_eq!(takes_path(&rel), Path::new("hooks/run.sh"));
        assert_eq!(takes_path(&either), Path::new("/etc/minimal"));
    }

    #[test]
    fn as_ref_str_returns_inner_path_string() {
        let p = HostAbsPath::try_new("/etc/minimal").unwrap();
        let s: &str = p.as_ref();
        assert_eq!(s, "/etc/minimal");
        assert_eq!(p.as_str(), "/etc/minimal");
    }

    #[test]
    fn borrow_supports_map_lookup_by_utf8_path() {
        use std::collections::HashMap;
        let mut m: HashMap<HostAbsPath, u8> = HashMap::new();
        m.insert(HostAbsPath::try_new("/x").unwrap(), 1);
        let key = Utf8Path::new("/x");
        assert_eq!(m.get(key).copied(), Some(1));
    }

    #[test]
    fn from_str_parses_abs_and_rel() {
        let abs: HostAbsPath = "/etc/minimal".parse().unwrap();
        let rel: HostRelPath = "hooks/run.sh".parse().unwrap();
        let either: HostPath = "/etc/minimal".parse().unwrap();
        assert_eq!(abs.as_str(), "/etc/minimal");
        assert_eq!(rel.as_str(), "hooks/run.sh");
        assert!(either.is_absolute());
    }

    #[test]
    fn from_str_rejects_wrong_orientation() {
        assert!("etc/minimal".parse::<HostAbsPath>().is_err());
        assert!("/etc/minimal".parse::<HostRelPath>().is_err());
    }

    #[test]
    fn ord_sorts_lexicographically_within_a_realm() {
        let mut v = [
            HostAbsPath::try_new("/b").unwrap(),
            HostAbsPath::try_new("/a/b").unwrap(),
            HostAbsPath::try_new("/a").unwrap(),
        ];
        v.sort();
        let strs: Vec<_> = v.iter().map(HostAbsPath::as_str).collect();
        assert_eq!(strs, ["/a", "/a/b", "/b"]);
    }

    #[test]
    fn either_path_ord_puts_abs_before_rel() {
        let abs: HostPath = EitherPath::try_new("/zz").unwrap();
        let rel: HostPath = EitherPath::try_new("aa").unwrap();
        assert!(abs < rel);
    }

    #[test]
    fn strip_prefix_yields_a_relpath_in_the_same_realm() {
        let base = HostAbsPath::try_new("/home/u").unwrap();
        let full = HostAbsPath::try_new("/home/u/projects/minimal").unwrap();
        let rel = full.strip_prefix(&base).unwrap();
        assert_eq!(rel.as_str(), "projects/minimal");
    }

    #[test]
    fn strip_prefix_returns_err_when_not_a_prefix() {
        let base = HostAbsPath::try_new("/var").unwrap();
        let full = HostAbsPath::try_new("/home/u").unwrap();
        assert!(full.strip_prefix(&base).is_err());
    }

    #[test]
    fn starts_with_matches_a_prefix_and_the_path_itself() {
        let base = HostAbsPath::try_new("/home/u").unwrap();
        assert!(
            HostAbsPath::try_new("/home/u/projects")
                .unwrap()
                .starts_with(&base)
        );
        assert!(base.starts_with(&base));
    }

    #[test]
    fn starts_with_matches_whole_components_only() {
        let base = HostAbsPath::try_new("/srv/work").unwrap();
        assert!(
            !HostAbsPath::try_new("/srv/workbench")
                .unwrap()
                .starts_with(&base)
        );
    }

    #[test]
    fn file_name_extension_and_components() {
        let p = HostAbsPath::try_new("/a/b/c.txt").unwrap();
        assert_eq!(p.file_name(), Some("c.txt"));
        assert_eq!(p.extension(), Some("txt"));
        let parts: Vec<_> = p.components().map(|c| c.as_str().to_owned()).collect();
        assert_eq!(parts, ["/", "a", "b", "c.txt"]);
    }

    #[test]
    fn cwd_relative_from_str_is_infallible_and_routes_to_either() {
        let abs: CwdRelative<Host> = "/etc/minimal".parse().unwrap();
        let rel: CwdRelative<Host> = "config/foo".parse().unwrap();
        assert!(abs.is_absolute());
        assert!(!rel.is_absolute());
        assert!(abs.as_unresolved().is_absolute());
        assert!(!rel.as_unresolved().is_absolute());
    }

    #[test]
    fn cwd_relative_resolve_passes_absolute_through_unchanged() {
        let cli: CwdRelative<Host> = "/etc/minimal".parse().unwrap();
        let resolved = cli
            .resolve()
            .expect("resolve does not consult cwd for abs paths");
        assert_eq!(resolved.as_str(), "/etc/minimal");
    }

    #[test]
    fn cwd_relative_resolve_joins_relative_to_process_cwd() {
        let cli: CwdRelative<Host> = "config/foo".parse().unwrap();
        let resolved = cli.resolve().expect("test process cwd is well-defined");

        let cwd_std = std::env::current_dir().unwrap();
        let cwd_utf8 = Utf8PathBuf::from_path_buf(cwd_std).unwrap();
        let expected = HostAbsPath::try_new(cwd_utf8)
            .unwrap()
            .join(&HostRelPath::try_new("config/foo").unwrap());
        assert_eq!(resolved, expected);
    }

    #[test]
    fn cwd_relative_clone_and_equality() {
        let a: CwdRelative<Daemon> = "/var/lib/x".parse().unwrap();
        let b = a.clone();
        assert_eq!(a, b);

        let c: CwdRelative<Daemon> = "/var/lib/y".parse().unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn cwd_relative_works_for_host_and_daemon_realms() {
        let _: CwdRelative<Host> = "/h".parse().unwrap();
        let _: CwdRelative<Daemon> = "/d".parse().unwrap();
    }

    #[test]
    fn cwd_relative_debug_includes_realm_tag() {
        let p: CwdRelative<Host> = "/x".parse().unwrap();
        assert_eq!(format!("{p:?}"), "CwdRelative<host>(/x)");
    }

    #[test]
    fn host_dir_layout() {
        let state = DaemonAbsPath::try_new("/state/minimal").unwrap();
        assert_eq!(
            host_dir(&state, HostKind::Minimald, 0).as_str(),
            "/state/minimal/providers/local-minimald0",
        );
        assert_eq!(
            host_dir(&state, HostKind::Minimald, 3).as_str(),
            "/state/minimal/providers/local-minimald3",
        );
        assert_eq!(
            host_dir(&state, HostKind::Minvmd, 0).as_str(),
            "/state/minimal/providers/local-minvmd0",
        );
    }

    #[test]
    fn ssh_host_alias_namespaces_named_vms() {
        assert_eq!(
            ssh_host_alias(Path::new("/state/minimal/providers/local-minvmd0")).as_deref(),
            Some("local-minvmd0"),
        );
        assert_eq!(
            ssh_host_alias(Path::new("/state/minimal/providers/local-minvmd0/alpha")).as_deref(),
            Some("alpha.local-minvmd0"),
        );
        assert_eq!(ssh_host_alias(Path::new("/")), None);
    }

    #[test]
    fn host_dir_accepts_a_name() {
        let state = DaemonAbsPath::try_new("/state/minimal").unwrap();

        assert_eq!(
            host_dir_named(&state, HostKind::Minvmd, 0, "alpha")
                .unwrap()
                .as_str(),
            "/state/minimal/providers/local-minvmd0/alpha",
        );
        assert_eq!(
            host_dir_named(&state, HostKind::Minvmd, 0, DEFAULT_VM_NAME)
                .unwrap()
                .as_str(),
            host_dir(&state, HostKind::Minvmd, 0).as_str(),
        );
        assert_eq!(
            host_dir_named(&state, HostKind::Minimald, 2, DEFAULT_VM_NAME)
                .unwrap()
                .as_str(),
            host_dir(&state, HostKind::Minimald, 2).as_str(),
        );

        let capped = "a".repeat(24);
        assert!(
            host_dir_named(&state, HostKind::Minvmd, 0, &capped).is_ok(),
            "a 24-byte name is at the cap, not over it"
        );

        let bad_names: Vec<String> = [
            "",
            ".",
            "..",
            "a/b",
            "../sibling",
            "a b",
            "Alpha",
            "-alpha",
            "ssh.sock",
            "guest",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain(std::iter::once("a".repeat(25)))
        .collect();
        for bad in &bad_names {
            let err = host_dir_named(&state, HostKind::Minvmd, 0, bad)
                .expect_err("an invalid VM name must be rejected");
            assert_eq!(err, Error::InvalidVmName(bad.clone()));
        }

        let rule = Error::InvalidVmName(String::new()).to_string();
        for expected in ["24 bytes", "lowercase", "letter or digit", "`guest`"] {
            assert!(
                rule.contains(expected),
                "the rejection must state the rule, missing {expected:?}: {rule}"
            );
        }
    }

    fn state_root(tmp: &tempfile::TempDir) -> DaemonAbsPath {
        DaemonAbsPath::try_new(tmp.path().to_str().unwrap()).unwrap()
    }

    #[test]
    fn migrate_renames_legacy_dirs_by_content() {
        let tmp = tempfile::tempdir().unwrap();
        let providers = tmp.path().join("providers");

        let vm = providers.join("local-0");
        std::fs::create_dir_all(&vm).unwrap();
        std::fs::write(vm.join("minvmd.toml"), "lifecycle = \"Stopped\"\n").unwrap();
        let native = providers.join("local-2");
        std::fs::create_dir_all(&native).unwrap();
        std::fs::write(native.join("ssh_host_ed25519_key"), b"key").unwrap();

        migrate_legacy_host_dirs(&state_root(&tmp));

        assert!(providers.join("local-minvmd0").join("minvmd.toml").exists());
        assert!(!providers.join("local-0").exists());
        assert!(
            providers
                .join("local-minimald2")
                .join("ssh_host_ed25519_key")
                .exists()
        );
        assert!(!providers.join("local-2").exists());
    }

    #[test]
    fn migrate_skips_when_target_already_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let providers = tmp.path().join("providers");

        let legacy = providers.join("local-0");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("minvmd.toml"), "x").unwrap();
        let target = providers.join("local-minvmd0");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep"), b"keep").unwrap();

        migrate_legacy_host_dirs(&state_root(&tmp));

        assert!(
            legacy.exists(),
            "legacy dir left in place when target exists"
        );
        assert!(target.join("keep").exists(), "existing target untouched");
    }

    #[test]
    fn migrate_leaves_new_scheme_and_ambiguous_dirs_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let providers = tmp.path().join("providers");

        for kept in ["local-minvmd0", "local-minimald1", "remote-x"] {
            std::fs::create_dir_all(providers.join(kept)).unwrap();
        }
        let both = providers.join("local-0");
        std::fs::create_dir_all(&both).unwrap();
        std::fs::write(both.join("minvmd.toml"), "x").unwrap();
        std::fs::write(both.join("ssh_host_ed25519_key"), b"k").unwrap();
        let empty = providers.join("local-9");
        std::fs::create_dir_all(&empty).unwrap();

        migrate_legacy_host_dirs(&state_root(&tmp));

        for kept in ["local-minvmd0", "local-minimald1", "remote-x"] {
            assert!(providers.join(kept).exists(), "{kept} must be left alone");
        }
        assert!(both.exists(), "ambiguous legacy dir left in place");
        assert!(empty.exists(), "empty legacy dir left in place");
        assert!(!providers.join("local-minvmd9").exists());
        assert!(!providers.join("local-minimald9").exists());
    }

    #[test]
    fn migrate_classifies_via_the_alternate_markers() {
        let tmp = tempfile::tempdir().unwrap();
        let providers = tmp.path().join("providers");

        let vm_lock_dir = providers.join("local-0");
        std::fs::create_dir_all(&vm_lock_dir).unwrap();
        std::fs::write(vm_lock_dir.join(MINVMD_LOCK_FILE), b"").unwrap();
        let vm_volume_dir = providers.join("local-1");
        std::fs::create_dir_all(&vm_volume_dir).unwrap();
        std::fs::write(vm_volume_dir.join("data-vol.raw"), b"").unwrap();
        let native_lock_dir = providers.join("local-2");
        std::fs::create_dir_all(&native_lock_dir).unwrap();
        std::fs::write(native_lock_dir.join(MINIMALD_LOCK_FILE), b"").unwrap();

        migrate_legacy_host_dirs(&state_root(&tmp));

        assert!(providers.join("local-minvmd0").exists());
        assert!(providers.join("local-minvmd1").exists());
        assert!(providers.join("local-minimald2").exists());
    }

    #[test]
    fn migrate_is_idempotent_on_a_second_run() {
        let tmp = tempfile::tempdir().unwrap();
        let providers = tmp.path().join("providers");
        let legacy = providers.join("local-0");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("minvmd.toml"), "x").unwrap();

        migrate_legacy_host_dirs(&state_root(&tmp));
        migrate_legacy_host_dirs(&state_root(&tmp));

        assert!(providers.join("local-minvmd0").join("minvmd.toml").exists());
        assert!(!providers.join("local-0").exists());
    }

    #[test]
    fn legacy_instance_num_matches_only_all_digit_suffixes() {
        assert_eq!(legacy_instance_num("local-0"), Some(0));
        assert_eq!(legacy_instance_num("local-12"), Some(12));
        assert_eq!(legacy_instance_num("local-minvmd0"), None);
        assert_eq!(legacy_instance_num("local-minimald3"), None);
        assert_eq!(legacy_instance_num("local-"), None);
        assert_eq!(legacy_instance_num("remote-0"), None);
        assert_eq!(legacy_instance_num("local-1a"), None);
    }

    #[test]
    fn prune_known_hosts_removes_only_matching_host_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("known_hosts");
        std::fs::write(
            &path,
            "local-0 ssh-ed25519 AAAAoldkey1\n\
             other-host ssh-ed25519 BBBBkeep\n\
             local-0 ssh-ed25519 AAAAoldkey2\n",
        )
        .unwrap();
        prune_known_hosts_entries(&path, "local-0", 22).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "other-host ssh-ed25519 BBBBkeep\n",
        );
    }

    #[test]
    fn prune_known_hosts_matches_bracketed_marker_for_non_default_port() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("known_hosts");
        std::fs::write(&path, "[local-0]:2222 ssh-ed25519 AAAAkey\n").unwrap();
        prune_known_hosts_entries(&path, "local-0", 2222).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn prune_known_hosts_is_noop_when_file_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("known_hosts");
        prune_known_hosts_entries(&path, "local-0", 22).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn prune_known_hosts_leaves_file_untouched_when_nothing_matches() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("known_hosts");
        let original = "other-host ssh-ed25519 AAAAkeep\n\
                        [local-9]:2222 ssh-ed25519 CCCCkeep\n";
        std::fs::write(&path, original).unwrap();
        prune_known_hosts_entries(&path, "local-0", 22).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn minimal_state_dir_honors_xdg_state_home() {
        // Only this test reads `XDG_STATE_HOME`, so it does not take `ENV_LOCK`.
        let prev = std::env::var_os("XDG_STATE_HOME");
        unsafe { std::env::set_var("XDG_STATE_HOME", "/custom/state") };
        let dir = minimal_state_dir();
        match prev {
            Some(v) => unsafe { std::env::set_var("XDG_STATE_HOME", v) },
            None => unsafe { std::env::remove_var("XDG_STATE_HOME") },
        }
        assert_eq!(dir.as_str(), "/custom/state/minimal");
    }

    #[test]
    fn sub_path_abs() {
        let p = HostAbsPath::try_new("/silly").unwrap();
        assert_eq!(
            sub_path!(p, "goose"),
            HostAbsPath::try_new("/silly/goose").unwrap()
        );
    }
    #[test]
    fn sub_path_rel() {
        let p = HostRelPath::try_new("silly").unwrap();
        assert_eq!(
            sub_path!(p, "moose"),
            HostRelPath::try_new("silly/moose").unwrap()
        );
    }

    /// Cargo runs tests in parallel in one process, so tests that mutate `XDG_CONFIG_HOME` must
    /// hold this lock.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn xdg_config_home_resolution() {
        let _lock = ENV_LOCK.lock().unwrap();
        // SAFETY: `ENV_LOCK` serializes every env-touching test in
        // this crate; the block runs single-threaded w.r.t. any
        // sibling test that might read or write these vars.
        unsafe { std::env::remove_var("XDG_CONFIG_HOME") };
        assert_eq!(xdg_config_home(), None, "unset → None");

        unsafe { std::env::set_var("XDG_CONFIG_HOME", "not/absolute") };
        assert_eq!(xdg_config_home(), None, "relative → ignored per spec");

        unsafe { std::env::set_var("XDG_CONFIG_HOME", "/some/absolute/xdg") };
        assert_eq!(
            xdg_config_home(),
            Some(std::path::PathBuf::from("/some/absolute/xdg")),
            "absolute → returned verbatim",
        );

        unsafe { std::env::remove_var("XDG_CONFIG_HOME") };
    }
}
