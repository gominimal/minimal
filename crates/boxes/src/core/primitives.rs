//! Vars and attachments without provenance: variable names and values, resolved vars, glob-based
//! [`FileSet`]s, attachment destinations and attachments.
//!
//! [`FileSet`] stores patterns as written and does no expansion.

use core::fmt;
use std::str::FromStr;

use camino::{Utf8Component, Utf8PathBuf};
use paths::{HostAbsPath, HostPath, SandboxRelPath};

/// Errors produced when constructing var primitives.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum VarError {
    #[error("variable name must not be empty")]
    EmptyName,
    #[error(
        "variable name `{0}` is not POSIX-shaped: a name holds only ASCII letters, \
         digits and `_`, and does not start with a digit"
    )]
    NotPosixName(String),
    #[error("variable name `{0}` contains `=` or NUL, which the kernel rejects")]
    InvalidLenientName(String),
    #[error("invalid glob pattern `{pattern}`: {source}")]
    InvalidGlob {
        pattern: String,
        #[source]
        source: globset::Error,
    },
    #[error("unable to get value of environment variable {name}: {source}")]
    ResolutionFailure {
        name: String,
        #[source]
        source: std::env::VarError,
    },
    #[error("failed to compile combined glob matcher: {source}")]
    InvalidGlobSet {
        #[source]
        source: globset::Error,
    },
}

/// Errors produced when constructing attachment types.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum AttachmentError {
    #[error("invalid glob pattern `{pattern}`: {source}")]
    InvalidGlob {
        pattern: String,
        #[source]
        source: globset::Error,
    },
    #[error("attachment destination must not be empty")]
    EmptyDest,
    #[error("attachment destination `{0}` must not contain `..` components")]
    DestTraversal(Utf8PathBuf),
    #[error("Attachment destination must be relative to the home directory: {0}")]
    AbsoluteDestPath(#[source] paths::Error),
    #[error("Failed to walk {root}: {}", common::walk::error_text(source))]
    WalkFailure {
        root: Utf8PathBuf,
        #[source]
        source: walkdir::Error,
    },
    #[error("Cannot handle non-utf8 path {path_lossy}")]
    NonUtf8Path { path_lossy: String },
    /// Walking a pattern with no literal path prefix would start at `/`.
    #[error(
        "pattern `{pattern}` has no literal path prefix; \
         anchor it to a directory (e.g. `~/dotfiles/{pattern}`)"
    )]
    NoWalkRoot { pattern: String },
    #[error("failed to canonicalize {path}: {source}")]
    CanonicalizeFailure {
        path: Utf8PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("canonical path is not valid UTF-8: {path_lossy}")]
    NonUtf8CanonicalPath { path_lossy: String },
    #[error(
        "attachment source {root} exceeds the {limit_bytes} byte size cap \
         for plain-directory sources; split it into narrower globs \
         or raise the cap"
    )]
    SizeCapExceeded { root: Utf8PathBuf, limit_bytes: u64 },
    /// The file whose size could not be read is not emitted.
    #[error("failed to read size of {path}: {source}")]
    SizeMetadataFailure {
        path: Utf8PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// A POSIX-shaped environment variable name: `[A-Za-z_][A-Za-z0-9_]*`.
///
/// Lower-case letters are POSIX-shaped too, so `http_proxy` is a strict name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StrictVarName(String);

impl StrictVarName {
    /// Construct after validating against POSIX rules.
    ///
    /// # Errors
    ///
    /// Returns [`VarError::EmptyName`] for empty input, or
    /// [`VarError::NotPosixName`] if the name contains anything outside
    /// `[A-Za-z_][A-Za-z0-9_]*`.
    pub fn try_new(s: impl Into<String>) -> Result<Self, VarError> {
        let s = s.into();
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(VarError::EmptyName);
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return Err(VarError::NotPosixName(s));
        }
        for c in chars {
            if !(c.is_ascii_alphanumeric() || c == '_') {
                return Err(VarError::NotPosixName(s));
            }
        }
        Ok(Self(s))
    }

    /// Borrow the underlying name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the newtype and return the underlying [`String`].
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for StrictVarName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StrictVarName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl serde::Serialize for StrictVarName {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for StrictVarName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::try_new(s).map_err(serde::de::Error::custom)
    }
}

impl FromStr for StrictVarName {
    type Err = VarError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

/// A lenient environment variable name: anything the Linux kernel accepts (no `=`, no NUL byte).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LenientVarName(String);

impl LenientVarName {
    /// Construct after rejecting `=` and NUL.
    ///
    /// # Errors
    ///
    /// Returns [`VarError::EmptyName`] for empty input, or
    /// [`VarError::InvalidLenientName`] if the name contains `=` or NUL.
    pub fn try_new(s: impl Into<String>) -> Result<Self, VarError> {
        let s = s.into();
        if s.is_empty() {
            return Err(VarError::EmptyName);
        }
        if s.contains('=') || s.contains('\0') {
            return Err(VarError::InvalidLenientName(s));
        }
        Ok(Self(s))
    }

    /// Borrow the underlying name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the newtype and return the underlying [`String`].
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for LenientVarName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LenientVarName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl serde::Serialize for LenientVarName {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for LenientVarName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::try_new(s).map_err(serde::de::Error::custom)
    }
}

impl FromStr for LenientVarName {
    type Err = VarError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

/// One entry in a `[[vars_lenient]]` array: a non-POSIX variable name paired with its value.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LenientVarEntry {
    name: LenientVarName,
    value: VarValue,
}

impl LenientVarEntry {
    /// Construct an entry from a pre-validated name.
    #[must_use]
    pub fn new(name: LenientVarName, value: VarValue) -> Self {
        Self { name, value }
    }

    /// Construct an entry from a raw string name, validating it.
    ///
    /// # Errors
    ///
    /// Returns the [`VarError`] from [`LenientVarName::try_new`] if `name`
    /// is empty or contains `=` / NUL.
    pub fn try_new(name: impl Into<String>, value: VarValue) -> Result<Self, VarError> {
        Ok(Self {
            name: LenientVarName::try_new(name)?,
            value,
        })
    }

    /// The variable's name.
    #[must_use]
    pub fn name(&self) -> &LenientVarName {
        &self.name
    }

    /// The resolution rule.
    #[must_use]
    pub fn value(&self) -> &VarValue {
        &self.value
    }

    /// Consume the entry and return its components.
    #[must_use]
    pub fn into_parts(self) -> (LenientVarName, VarValue) {
        (self.name, self.value)
    }
}

impl From<(LenientVarName, VarValue)> for LenientVarEntry {
    fn from((name, value): (LenientVarName, VarValue)) -> Self {
        Self { name, value }
    }
}

/// A variable name, either [`Strict`](Self::Strict) or [`Lenient`](Self::Lenient).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VarName {
    /// POSIX-shaped.
    Strict(StrictVarName),
    /// Linux-permissive.
    Lenient(LenientVarName),
}

impl VarName {
    /// Borrow the underlying name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Strict(n) => n.as_str(),
            Self::Lenient(n) => n.as_str(),
        }
    }
}

impl fmt::Display for VarName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<StrictVarName> for VarName {
    fn from(n: StrictVarName) -> Self {
        Self::Strict(n)
    }
}

impl From<LenientVarName> for VarName {
    fn from(n: LenientVarName) -> Self {
        Self::Lenient(n)
    }
}

/// The resolution rule for a variable: inherited, inherited with a
/// fallback, or set to a literal value.
///
/// # Wire form
///
/// Untagged — the shape distinguishes the variant:
///
/// ```toml
/// EDITOR = "vim"                                # → Specified
/// HOME   = { inherit = true }                   # → Inherit
/// LANG   = { inherit = true, default = "C" }    # → InheritWithDefault
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum VarValue {
    /// Pass through from the parent environment.
    Inherit,
    /// Pass through; fall back to `default` if the parent is unset.
    InheritWithDefault {
        /// Value to use when the parent env has no entry.
        default: String,
    },
    /// Set to `value`, ignoring the parent environment.
    Specified {
        /// Literal value.
        value: String,
    },
}

impl VarValue {
    /// Construct a [`Specified`](Self::Specified) value.
    #[must_use]
    pub fn specified(value: impl Into<String>) -> Self {
        Self::Specified {
            value: value.into(),
        }
    }

    /// Construct an [`InheritWithDefault`](Self::InheritWithDefault) value.
    #[must_use]
    pub fn inherit_with_default(default: impl Into<String>) -> Self {
        Self::InheritWithDefault {
            default: default.into(),
        }
    }
}

impl serde::Serialize for VarValue {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        match self {
            Self::Specified { value } => ser.serialize_str(value),
            Self::Inherit => {
                let mut st = ser.serialize_struct("Inherit", 1)?;
                st.serialize_field("inherit", &true)?;
                st.end()
            }
            Self::InheritWithDefault { default } => {
                let mut st = ser.serialize_struct("InheritWithDefault", 2)?;
                st.serialize_field("inherit", &true)?;
                st.serialize_field("default", default)?;
                st.end()
            }
        }
    }
}

impl<'de> serde::Deserialize<'de> for VarValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Specified(String),
            Inherit {
                inherit: bool,
                #[serde(default)]
                default: Option<String>,
            },
        }
        match Repr::deserialize(deserializer)? {
            Repr::Specified(value) => Ok(Self::Specified { value }),
            Repr::Inherit {
                inherit: true,
                default: Some(default),
            } => Ok(Self::InheritWithDefault { default }),
            Repr::Inherit {
                inherit: true,
                default: None,
            } => Ok(Self::Inherit),
            Repr::Inherit { inherit: false, .. } => Err(serde::de::Error::custom(
                "`inherit = false` is not a meaningful variable specification; \
                 omit the variable entirely instead",
            )),
        }
    }
}

/// A variable name paired with the value it resolved to after applying [`VarValue`] semantics.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ResolvedVar {
    name: String,
    value: String,
    /// Whether `value` came from the user's environment rather than a literal or a fallback
    /// default. The policy gate skips vars that carry no user data.
    carries_user_data: bool,
    /// The pre-resolution spec, kept so `contribution_to_pending` can ship an inherited var to the
    /// client instead of the daemon's resolved value. Constructors for already-resolved values
    /// record a [`VarValue::Specified`] of the value.
    spec: VarValue,
}

impl ResolvedVar {
    /// The variable's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The resolved value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Whether the resolved value came from the user's environment rather than a literal or a
    /// fallback default.
    #[must_use]
    pub fn carries_user_data(&self) -> bool {
        self.carries_user_data
    }

    /// The original, pre-resolution spec.
    #[must_use]
    pub fn spec(&self) -> &VarValue {
        &self.spec
    }

    /// Construct a [`ResolvedVar`] whose value came from a host env lookup, so `carries_user_data`
    /// is true.
    #[must_use]
    pub fn from_env_value(name: String, value: String) -> Self {
        Self {
            name,
            spec: VarValue::specified(value.clone()),
            value,
            carries_user_data: true,
        }
    }

    /// Construct a [`ResolvedVar`] whose value came from a literal or a fallback default, so
    /// `carries_user_data` is false.
    #[must_use]
    pub fn from_literal(name: String, value: String) -> Self {
        Self {
            name,
            spec: VarValue::specified(value.clone()),
            value,
            carries_user_data: false,
        }
    }

    /// Construct a [`ResolvedVar`] with an explicit `carries_user_data` bit.
    #[must_use]
    pub fn from_env_value_or_literal(name: String, value: String, carries_user_data: bool) -> Self {
        Self {
            name,
            spec: VarValue::specified(value.clone()),
            value,
            carries_user_data,
        }
    }

    /// Consume the [`ResolvedVar`] and return `(name, value)`.
    #[must_use]
    pub fn into_parts(self) -> (String, String) {
        (self.name, self.value)
    }

    /// Consume the [`ResolvedVar`] and return `(name, value, carries_user_data)`.
    #[must_use]
    pub fn into_parts_with_provenance(self) -> (String, String, bool) {
        (self.name, self.value, self.carries_user_data)
    }

    /// Resolve a variable against an arbitrary environment-lookup function.
    ///
    /// # Errors
    ///
    /// Returns [`VarError::ResolutionFailure`] if `lookup` returns an error
    /// that the variant's semantics surface (every error for
    /// [`VarValue::Inherit`]; only [`std::env::VarError::NotUnicode`] for
    /// [`VarValue::InheritWithDefault`]).
    pub fn resolve_with<F>(name: String, value: VarValue, lookup: F) -> Result<Self, VarError>
    where
        F: FnOnce(&str) -> Result<String, std::env::VarError>,
    {
        let spec = value.clone();
        let (resolved_value, carries_user_data) = match value {
            VarValue::Specified { value } => (value, false),
            VarValue::Inherit => {
                let v = lookup(&name).map_err(|source| VarError::ResolutionFailure {
                    name: name.clone(),
                    source,
                })?;
                (v, true)
            }
            VarValue::InheritWithDefault { default } => match lookup(&name) {
                Ok(value) => (value, true),
                Err(std::env::VarError::NotPresent) => (default, false),
                Err(source @ std::env::VarError::NotUnicode(_)) => {
                    return Err(VarError::ResolutionFailure {
                        name: name.clone(),
                        source,
                    });
                }
            },
        };
        Ok(Self {
            name,
            value: resolved_value,
            carries_user_data,
            spec,
        })
    }

    /// Resolve a variable against the process environment via [`std::env::var`].
    ///
    /// # Errors
    ///
    /// See [`Self::resolve_with`].
    pub fn resolve(name: String, value: VarValue) -> Result<Self, VarError> {
        Self::resolve_with(name, value, |l| std::env::var(l))
    }
}

impl TryFrom<(StrictVarName, VarValue)> for ResolvedVar {
    type Error = VarError;
    fn try_from((name, value): (StrictVarName, VarValue)) -> Result<Self, VarError> {
        Self::resolve(name.into_inner(), value)
    }
}

impl TryFrom<LenientVarEntry> for ResolvedVar {
    type Error = VarError;
    fn try_from(entry: LenientVarEntry) -> Result<Self, Self::Error> {
        let (name, value) = entry.into_parts();
        Self::resolve(name.into_inner(), value)
    }
}

impl From<crate::wire::primitives::WireResolvedVar> for ResolvedVar {
    fn from(v: crate::wire::primitives::WireResolvedVar) -> Self {
        Self {
            name: v.name,
            spec: VarValue::specified(v.value.clone()),
            value: v.value,
            carries_user_data: v.carries_user_data,
        }
    }
}

impl From<crate::wire::primitives::WireVarSpec> for VarValue {
    fn from(spec: crate::wire::primitives::WireVarSpec) -> Self {
        match spec {
            crate::wire::primitives::WireVarSpec::Specified { value } => Self::Specified { value },
            crate::wire::primitives::WireVarSpec::Inherit => Self::Inherit,
            crate::wire::primitives::WireVarSpec::InheritWithDefault { default } => {
                Self::InheritWithDefault { default }
            }
        }
    }
}

impl From<VarValue> for crate::wire::primitives::WireVarSpec {
    fn from(spec: VarValue) -> Self {
        match spec {
            VarValue::Specified { value } => Self::Specified { value },
            VarValue::Inherit => Self::Inherit,
            VarValue::InheritWithDefault { default } => Self::InheritWithDefault { default },
        }
    }
}

/// A set of host-filesystem files described by a single glob pattern.
///
/// Patterns are parsed at construction, so malformed input fails at config load rather than at
/// apply time.
///
/// # Wire format
///
/// A bare string. Lists of patterns live one level up, at the attachments array or in the policy
/// fields.
///
/// ```toml
/// allow  = ["~/.config/**", "/etc/xdg/**"]
/// source = "~/dotfiles/nvim/**/*.lua"
/// ```
#[derive(Clone, Debug)]
pub struct FileSet {
    glob: globset::Glob,
    matcher: globset::GlobMatcher,
}

impl FileSet {
    /// Construct a [`FileSet`] from a raw pattern.
    ///
    /// # Errors
    ///
    /// Returns [`AttachmentError::InvalidGlob`] if `pattern` fails to parse.
    pub fn try_new(pattern: impl Into<String>) -> Result<Self, AttachmentError> {
        let pattern = pattern.into();
        let glob = globset::Glob::new(&pattern)
            .map_err(|source| AttachmentError::InvalidGlob { pattern, source })?;
        let matcher = glob.compile_matcher();
        Ok(Self { glob, matcher })
    }

    /// The original pattern string (suitable for re-serialization).
    #[must_use]
    pub fn pattern(&self) -> &str {
        self.glob.glob()
    }

    /// The compiled glob, for matching.
    #[must_use]
    pub fn glob(&self) -> &globset::Glob {
        &self.glob
    }

    /// `true` iff this pattern matches `path`.
    #[must_use]
    pub fn is_match(&self, path: impl AsRef<std::path::Path>) -> bool {
        self.matcher.is_match(path.as_ref())
    }

    /// The longest literal path prefix in the pattern, the directory a walker should start from.
    ///
    /// Returns [`None`] when the pattern has no literal prefix (e.g. `**/*.pem`, `*.lua`).
    /// Otherwise returns the prefix up to, but not including, the slash before the first
    /// metacharacter (`*`, `?`, `[`, `{`) as a [`HostPath`]. A pattern with no metacharacters
    /// returns the whole pattern. The [`HostPath`] is unexpanded: `~` and `$VAR` are still raw.
    ///
    /// # Panics
    ///
    /// Cannot panic in practice. The one `expect` covers an unreachable case, because the loop
    /// guard `i < bytes.len()` guarantees the next character exists.
    #[must_use]
    pub fn walk_root(&self) -> Option<HostPath> {
        let pattern = self.pattern();
        let bytes = pattern.as_bytes();
        let mut literal = String::with_capacity(pattern.len());
        let mut last_slash = None;
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            match c {
                b'/' => {
                    last_slash = Some(literal.len());
                    literal.push('/');
                    i += 1;
                }
                b'*' | b'?' | b'{' => {
                    return last_slash
                        .and_then(|s| HostPath::try_new(literal[..s].to_owned()).ok());
                }
                // A single-byte bracket class `[X]` is the literal `X`, which is what
                // `expansion::escape_glob_metas` emits for a glob metacharacter in a path. Without
                // this arm `walk_root` would truncate at the inserted `[` and walk a wider tree.
                //
                // Reading `bytes[i + 1]` as `char` is safe: `bytes[i + 2] == b']'` is ASCII and a
                // UTF-8 continuation byte (0x80..=0xBF) cannot be `]`, so `bytes[i + 1]` is an
                // ASCII char boundary.
                b'[' if i + 2 < bytes.len() && bytes[i + 2] == b']' => {
                    literal.push(bytes[i + 1] as char);
                    i += 3;
                }
                b'[' => {
                    return last_slash
                        .and_then(|s| HostPath::try_new(literal[..s].to_owned()).ok());
                }
                _ => {
                    let ch_len = pattern[i..]
                        .chars()
                        .next()
                        .expect("non-empty slice has at least one char")
                        .len_utf8();
                    literal.push_str(&pattern[i..i + ch_len]);
                    i += ch_len;
                }
            }
        }
        HostPath::try_new(literal).ok()
    }

    /// Walk the host filesystem under [`Self::walk_root`] and collect every file whose path matches
    /// this pattern.
    ///
    /// Per-entry failures (walk errors, non-UTF-8 paths) are accumulated into the returned
    /// `Vec<AttachmentError>` rather than aborting the walk.
    ///
    /// `~` and `$VAR` are not expanded, so `~/...` patterns resolve to nothing unless expanded
    /// first. A pattern with no literal path prefix would start at `/`, so it produces an empty
    /// result with a single [`AttachmentError::NoWalkRoot`] entry instead.
    #[must_use]
    pub fn resolve(&self, follow_links: bool) -> (Vec<HostPath>, Vec<AttachmentError>) {
        let Some(root) = self.walk_root() else {
            return (
                Vec::new(),
                vec![AttachmentError::NoWalkRoot {
                    pattern: self.pattern().to_owned(),
                }],
            );
        };
        let root_path = root.as_utf8_path().to_path_buf();

        let mut paths = Vec::new();
        let mut errors = Vec::new();
        for entry_result in common::walk::new(&root).follow_links(follow_links) {
            match entry_result {
                Ok(entry) if !entry.file_type().is_file() => {}
                Ok(entry) => match Utf8PathBuf::from_path_buf(entry.into_path()) {
                    Ok(p) if self.is_match(&p) => {
                        // walkdir yields concrete on-disk paths under `root`, so this cannot climb.
                        // Skip anything that somehow does rather than forging a path.
                        if let Ok(hp) = HostPath::try_new(p) {
                            paths.push(hp);
                        }
                    }
                    Ok(_) => {}
                    Err(p) => errors.push(AttachmentError::NonUtf8Path {
                        path_lossy: p.to_string_lossy().into_owned(),
                    }),
                },
                Err(source) => errors.push(AttachmentError::WalkFailure {
                    root: root_path.clone(),
                    source,
                }),
            }
        }
        (paths, errors)
    }
}

impl PartialEq for FileSet {
    fn eq(&self, other: &Self) -> bool {
        self.pattern() == other.pattern()
    }
}
impl Eq for FileSet {}

impl std::hash::Hash for FileSet {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.pattern().hash(state);
    }
}

impl serde::Serialize for FileSet {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(self.pattern())
    }
}

impl<'de> serde::Deserialize<'de> for FileSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::try_new(s).map_err(serde::de::Error::custom)
    }
}

/// A validated attachment destination, relative to the sandbox user's home directory.
///
/// Rejected at construction: empty paths, absolute paths, and paths containing `..` components.
/// `.` components and redundant slashes are dropped, so `etc/./foo//bar` becomes `etc/foo/bar`.
///
/// There is no `AsRef<std::path::Path>`, so a destination cannot reach host I/O without going
/// through a [`paths::Translator`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AttachmentDest(SandboxRelPath);

impl AttachmentDest {
    /// Construct a `AttachmentDest` after validation and normalization.
    ///
    /// # Errors
    ///
    /// Returns [`AttachmentError::EmptyDest`] for empty paths, or
    /// [`AttachmentError::DestTraversal`] for paths containing `..` components.
    pub fn try_new(path: impl Into<Utf8PathBuf>) -> Result<Self, AttachmentError> {
        let path = path.into();
        if path.as_str().is_empty() {
            return Err(AttachmentError::EmptyDest);
        }
        // Destinations are relative to the sandbox home, so a leading `~/` means "under home",
        // not a literal `~` directory. Strip it so no consumer creates `/home/~/.claude`. A bare
        // `~` becomes empty and hits the empty-dest check below.
        let path: Utf8PathBuf = match path.as_str().strip_prefix("~/") {
            Some(rest) => rest.into(),
            None if path.as_str() == "~" => Utf8PathBuf::new(),
            None => path,
        };
        if path.as_str().is_empty() {
            return Err(AttachmentError::EmptyDest);
        }
        // Drop CurDir, fail on ParentDir, keep the rest. RootDir is let through so
        // `SandboxRelPath::try_new` produces the more specific `AbsoluteDestPath` error.
        let mut normalized = Utf8PathBuf::new();
        for component in path.components() {
            match component {
                Utf8Component::CurDir => {}
                Utf8Component::ParentDir => return Err(AttachmentError::DestTraversal(path)),
                other => normalized.push(other.as_str()),
            }
        }
        Ok(Self(
            SandboxRelPath::try_new(normalized).map_err(AttachmentError::AbsoluteDestPath)?,
        ))
    }

    /// Borrow the underlying sandbox-home-relative path.
    #[must_use]
    pub fn as_sandbox_path(&self) -> &SandboxRelPath {
        &self.0
    }
}

impl serde::Serialize for AttachmentDest {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(ser)
    }
}

impl<'de> serde::Deserialize<'de> for AttachmentDest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let p = Utf8PathBuf::deserialize(deserializer)?;
        Self::try_new(p).map_err(serde::de::Error::custom)
    }
}

/// A source path expression on the host and the destination inside the sandbox, relative to the
/// sandbox user's home directory.
///
/// `source` is the raw, unexpanded string from the wire and may contain `~/` or `$VAR` / `${VAR}`
/// references. Parsing it as a glob directly would silently match a literal `$VAR` directory name,
/// so expand it first with [`crate::core::expansion::expand_source`].
///
/// For a single-file source `dest` is the destination file path. For a multi-file source (lists,
/// globs, directory copies) it is the destination directory. The apply layer enforces this,
/// because it needs the expanded paths.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Attachment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    source: String,
    dest: AttachmentDest,
}

impl Attachment {
    /// Construct a new attachment.
    #[must_use]
    pub fn new(source: impl Into<String>, dest: AttachmentDest) -> Self {
        Self {
            source: source.into(),
            dest,
            description: None,
        }
    }

    /// The raw, unexpanded source path expression.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The destination path inside the sandbox.
    #[must_use]
    pub fn dest(&self) -> &AttachmentDest {
        &self.dest
    }
}

/// An ordered collection of [`Attachment`] entries, the wire form of a `attachments = [...]` array.
///
/// A wire row with a list of sources fans out into one [`Attachment`] per pattern, sharing `description`
/// and `dest`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(transparent)]
pub struct Attachments(Vec<Attachment>);

impl<'de> serde::Deserialize<'de> for Attachments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Source {
            One(String),
            Many(Vec<String>),
        }
        #[derive(serde::Deserialize)]
        struct Row {
            #[serde(default)]
            description: Option<String>,
            source: Source,
            dest: AttachmentDest,
        }
        let rows: Vec<Row> = Vec::deserialize(deserializer)?;
        let mut out = Vec::with_capacity(rows.len());
        for Row {
            description,
            source,
            dest,
        } in rows
        {
            match source {
                Source::One(s) => out.push(Attachment {
                    description,
                    source: s,
                    dest,
                }),
                Source::Many(ss) => {
                    for s in ss {
                        out.push(Attachment {
                            description: description.clone(),
                            source: s,
                            dest: dest.clone(),
                        });
                    }
                }
            }
        }
        Ok(Self(out))
    }
}

impl Attachments {
    /// Construct an empty collection.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Construct from a vector of attachments.
    #[must_use]
    pub fn new(attachments: Vec<Attachment>) -> Self {
        Self(attachments)
    }

    /// Append an attachment in place.
    pub fn push(&mut self, attachment: Attachment) {
        self.0.push(attachment);
    }

    /// Returns `true` if there are no attachments.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of attachments.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Iterate over the attachments.
    pub fn iter(&self) -> std::slice::Iter<'_, Attachment> {
        self.0.iter()
    }

    /// Append all attachments from another collection.
    pub fn extend(&mut self, other: Attachments) {
        self.0.extend(other.0);
    }
}

impl FromIterator<Attachment> for Attachments {
    fn from_iter<I: IntoIterator<Item = Attachment>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl<'a> IntoIterator for &'a Attachments {
    type Item = &'a Attachment;
    type IntoIter = std::slice::Iter<'a, Attachment>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl IntoIterator for Attachments {
    type Item = Attachment;
    type IntoIter = std::vec::IntoIter<Attachment>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// A single attachment's resolved endpoints: where the file lives on the
/// host, and where it lands inside the sandbox (relative to the
/// sandbox user's home directory).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolvedAttachment {
    host_path: HostAbsPath,
    destination: SandboxRelPath,
}

impl ResolvedAttachment {
    #[must_use]
    pub fn new(host_path: HostAbsPath, destination: SandboxRelPath) -> Self {
        Self {
            host_path,
            destination,
        }
    }

    /// The absolute host path of the file being copied.
    #[must_use]
    pub fn host_path(&self) -> &HostAbsPath {
        &self.host_path
    }

    /// The destination the file is copied to, relative to the sandbox
    /// user's home directory.
    #[must_use]
    pub fn destination(&self) -> &SandboxRelPath {
        &self.destination
    }

    /// Consume the [`ResolvedAttachment`] and return `(host_path, destination)`.
    pub fn into_parts(self) -> (HostAbsPath, SandboxRelPath) {
        (self.host_path, self.destination)
    }
}

impl core::fmt::Display for ResolvedAttachment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} → {}",
            self.host_path.as_str(),
            self.destination.as_str(),
        )
    }
}

impl From<crate::wire::primitives::WireResolvedAttachment> for ResolvedAttachment {
    fn from(p: crate::wire::primitives::WireResolvedAttachment) -> Self {
        Self {
            host_path: p.host_path,
            destination: p.destination,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `FileSet::resolve` under a followed link back to an ancestor: the
    /// file is found once, the loop is reported by name, and the walk does
    /// not go round it.
    #[test]
    fn fileset_resolve_reports_a_followed_loop_and_finds_each_file_once() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        std::fs::create_dir(root.join("a").as_std_path()).unwrap();
        std::fs::write(root.join("a/f.txt").as_std_path(), "x").unwrap();
        std::os::unix::fs::symlink("..", root.join("a/back").as_std_path()).unwrap();
        let set = FileSet::try_new(format!("{root}/**/*")).unwrap();

        let (paths, errors) = set.resolve(false);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(paths.len(), 1, "{paths:?}");

        let (paths, errors) = set.resolve(true);
        assert_eq!(paths.len(), 1, "{paths:?}");
        assert!(paths[0].as_utf8_path().ends_with("a/f.txt"), "{paths:?}");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(
            errors[0].to_string(),
            format!(
                "Failed to walk {root}: File system loop found: {} points to an ancestor {root}",
                root.join("a/back")
            )
        );
    }

    #[derive(Debug, serde::Deserialize, serde::Serialize)]
    struct Wrap<T> {
        x: T,
    }

    fn parse<T: serde::de::DeserializeOwned>(toml_str: &str) -> T {
        toml::from_str::<Wrap<T>>(toml_str).unwrap().x
    }

    #[test]
    fn strict_accepts_canonical_names() {
        for n in ["FOO", "_BAR", "MY_APP_HOME", "X1", "_"] {
            assert!(StrictVarName::try_new(n).is_ok(), "rejected: {n}");
        }
    }

    #[test]
    fn strict_rejects_non_posix_shapes() {
        for n in [
            "", "1FOO", "1foo", "FOO-BAR", "FOO BAR", "FOO=BAR", "foo.bar",
        ] {
            assert!(StrictVarName::try_new(n).is_err(), "accepted: {n}");
        }
    }

    #[test]
    fn strict_var_name_accepts_lower_case_names() {
        for n in ["http_proxy", "lowercase", "Mixed_Case1", "_x"] {
            assert!(StrictVarName::try_new(n).is_ok(), "rejected: {n}");
        }
        let parsed: StrictVarName = parse(r#"x = "no_proxy""#);
        assert_eq!(parsed.as_str(), "no_proxy");
    }

    #[test]
    fn strict_deserialize_rejects_non_posix() {
        let err = toml::from_str::<Wrap<StrictVarName>>(r#"x = "foo-bar""#).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("POSIX"), "got: {msg}");
        assert!(!msg.contains("vars_lenient"), "got: {msg}");
    }

    #[test]
    fn strict_round_trips_through_toml() {
        let original = StrictVarName::try_new("MY_APP_HOME").unwrap();
        let s = toml::to_string(&Wrap {
            x: original.clone(),
        })
        .unwrap();
        let parsed: StrictVarName = parse(&s);
        assert_eq!(parsed, original);
    }

    #[test]
    fn lenient_accepts_unusual_but_kernel_legal_names() {
        for n in ["weird-thing", "lowercase", "1foo", "foo.bar"] {
            assert!(LenientVarName::try_new(n).is_ok(), "rejected: {n}");
        }
    }

    #[test]
    fn lenient_rejects_kernel_illegal_names() {
        assert!(LenientVarName::try_new("").is_err());
        assert!(LenientVarName::try_new("foo=bar").is_err());
        assert!(LenientVarName::try_new("foo\0bar").is_err());
    }

    #[test]
    fn varvalue_rejects_inherit_false() {
        let err = toml::from_str::<Wrap<VarValue>>(r"x = { inherit = false }").unwrap_err();
        assert!(err.to_string().contains("inherit = false"), "got: {err}");
    }

    #[test]
    fn varvalue_specified_round_trips_as_bare_string() {
        let v = VarValue::Specified {
            value: "vim".into(),
        };
        let s = toml::to_string(&Wrap { x: v.clone() }).unwrap();
        assert_eq!(s.trim(), r#"x = "vim""#);
        let parsed: VarValue = parse(&s);
        assert_eq!(parsed, v);
    }

    #[test]
    fn varvalue_inherit_round_trips_as_table() {
        for original in [
            VarValue::Inherit,
            VarValue::InheritWithDefault {
                default: "C".into(),
            },
        ] {
            let s = toml::to_string(&Wrap {
                x: original.clone(),
            })
            .unwrap();
            let parsed: VarValue = parse(&s);
            assert_eq!(parsed, original);
        }
    }

    #[test]
    fn varvalue_specified_helper() {
        let v = VarValue::specified("vim");
        assert_eq!(
            v,
            VarValue::Specified {
                value: "vim".into()
            }
        );
    }

    #[test]
    fn varvalue_inherit_with_default_helper() {
        let v = VarValue::inherit_with_default("C");
        assert_eq!(
            v,
            VarValue::InheritWithDefault {
                default: "C".into()
            }
        );
    }

    #[test]
    fn strict_var_name_parses_via_from_str() {
        let n: StrictVarName = "EDITOR".parse().unwrap();
        assert_eq!(n.as_str(), "EDITOR");
        let err = "foo-bar".parse::<StrictVarName>().unwrap_err();
        assert!(matches!(err, VarError::NotPosixName(_)));
    }

    #[test]
    fn lenient_var_name_parses_via_from_str() {
        let n: LenientVarName = "weird-thing".parse().unwrap();
        assert_eq!(n.as_str(), "weird-thing");
        let err = "foo=bar".parse::<LenientVarName>().unwrap_err();
        assert!(matches!(err, VarError::InvalidLenientName(_)));
    }

    #[test]
    fn lenient_entry_try_new_validates_name() {
        let e = LenientVarEntry::try_new("weird-thing", VarValue::specified("x")).unwrap();
        assert_eq!(e.name().as_str(), "weird-thing");
    }

    #[test]
    fn lenient_entry_try_new_rejects_bad_name() {
        let err = LenientVarEntry::try_new("a=b", VarValue::specified("x")).unwrap_err();
        assert!(matches!(err, VarError::InvalidLenientName(_)));
    }

    #[test]
    fn lenient_entry_from_tuple() {
        let n = LenientVarName::try_new("x").unwrap();
        let v = VarValue::specified("1");
        let e: LenientVarEntry = (n.clone(), v.clone()).into();
        assert_eq!(e.name(), &n);
        assert_eq!(e.value(), &v);
    }

    fn make_lookup<'a>(
        entries: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&str) -> Result<String, std::env::VarError> + 'a {
        move |name| {
            entries
                .iter()
                .find_map(|(k, v)| (*k == name).then(|| (*v).to_owned()))
                .ok_or(std::env::VarError::NotPresent)
        }
    }

    #[test]
    fn resolved_var_specified_does_not_consult_lookup() {
        let r = ResolvedVar::resolve_with("EDITOR".into(), VarValue::specified("hx"), |_| {
            panic!("lookup must not be called for Specified")
        })
        .unwrap();
        assert_eq!(r.name(), "EDITOR");
        assert_eq!(r.value(), "hx");
    }

    #[test]
    fn resolved_var_inherit_returns_lookup_value() {
        let lookup = make_lookup(&[("LANG", "en_US.UTF-8")]);
        let r = ResolvedVar::resolve_with("LANG".into(), VarValue::Inherit, lookup).unwrap();
        assert_eq!(r.value(), "en_US.UTF-8");
    }

    #[test]
    fn resolved_var_inherit_surfaces_not_present_as_error() {
        let lookup = make_lookup(&[]);
        let err = ResolvedVar::resolve_with("LANG".into(), VarValue::Inherit, lookup).unwrap_err();
        assert!(matches!(
            err,
            VarError::ResolutionFailure {
                source: std::env::VarError::NotPresent,
                ..
            },
        ));
    }

    #[test]
    fn resolved_var_inherit_with_default_falls_back_when_unset() {
        let lookup = make_lookup(&[]);
        let r =
            ResolvedVar::resolve_with("LANG".into(), VarValue::inherit_with_default("C"), lookup)
                .unwrap();
        assert_eq!(r.value(), "C");
    }

    #[test]
    fn resolved_var_inherit_with_default_prefers_env_value() {
        let lookup = make_lookup(&[("LANG", "en_US.UTF-8")]);
        let r =
            ResolvedVar::resolve_with("LANG".into(), VarValue::inherit_with_default("C"), lookup)
                .unwrap();
        assert_eq!(r.value(), "en_US.UTF-8");
    }

    #[test]
    fn resolved_var_inherit_with_default_surfaces_not_unicode_as_error() {
        use std::ffi::OsString;
        let lookup = |_: &str| Err(std::env::VarError::NotUnicode(OsString::from("bad")));
        let err =
            ResolvedVar::resolve_with("LANG".into(), VarValue::inherit_with_default("C"), lookup)
                .unwrap_err();
        assert!(matches!(
            err,
            VarError::ResolutionFailure {
                source: std::env::VarError::NotUnicode(_),
                ..
            },
        ));
    }

    #[test]
    fn resolved_var_error_source_chain_includes_var_error() {
        let lookup = make_lookup(&[]);
        let err = ResolvedVar::resolve_with("LANG".into(), VarValue::Inherit, lookup).unwrap_err();
        let source = std::error::Error::source(&err);
        assert!(source.is_some(), "expected source on ResolutionFailure");
    }

    #[test]
    fn fileset_from_bare_string() {
        let fs: FileSet = parse(r#"x = "~/.gitconfig""#);
        assert_eq!(fs.pattern(), "~/.gitconfig");
    }

    #[test]
    fn fileset_rejects_invalid_glob() {
        let err = toml::from_str::<Wrap<FileSet>>(r#"x = "[invalid""#).unwrap_err();
        assert!(err.to_string().contains("invalid glob"), "got: {err}");
    }

    #[test]
    fn fileset_round_trips_as_bare_string() {
        let original = FileSet::try_new("./themes/**/*.toml").unwrap();
        let s = toml::to_string(&Wrap {
            x: original.clone(),
        })
        .unwrap();
        assert_eq!(s.trim(), r#"x = "./themes/**/*.toml""#);
        let parsed: FileSet = parse(&s);
        assert_eq!(parsed, original);
    }

    #[test]
    fn fileset_walk_root_extracts_literal_prefix() {
        let cases = [
            ("~/dotfiles/nvim/**/*.lua", Some("~/dotfiles/nvim")),
            ("/etc/xdg/**", Some("/etc/xdg")),
            ("~/.gitconfig", Some("~/.gitconfig")),
            ("**/*.pem", None),
            ("*.lua", None),
            ("src/?oo.rs", Some("src")),
            ("a/b/{c,d}", Some("a/b")),
        ];
        for (pattern, expected) in cases {
            let fs = FileSet::try_new(pattern).unwrap();
            let expected = expected.map(|p| HostPath::try_new(p).unwrap());
            assert_eq!(fs.walk_root(), expected, "pattern: {pattern}");
        }
    }

    #[test]
    fn fileset_walk_root_unescapes_single_byte_bracket_class() {
        let cases = [
            ("/home/u[[]1[]]/x", Some("/home/u[1]/x")),
            (
                "/home/u[[]1[]]/dotfiles/**/*.lua",
                Some("/home/u[1]/dotfiles"),
            ),
            ("/foo/[abc]/bar", Some("/foo")),
        ];
        for (pattern, expected) in cases {
            let fs = FileSet::try_new(pattern).unwrap();
            let expected = expected.map(|p| HostPath::try_new(p).unwrap());
            assert_eq!(fs.walk_root(), expected, "pattern: {pattern}");
        }
    }

    #[test]
    fn attachmentdest_rejects_empty() {
        assert!(matches!(
            AttachmentDest::try_new(""),
            Err(AttachmentError::EmptyDest)
        ));
    }

    #[test]
    fn attachmentdest_rejects_traversal() {
        assert!(matches!(
            AttachmentDest::try_new("foo/../bar"),
            Err(AttachmentError::DestTraversal(_))
        ));
    }

    #[test]
    fn attachmentdest_strips_leading_home_tilde() {
        let cases = [
            ("~/.claude", ".claude"),
            ("~/foo/bar", "foo/bar"),
            ("~/", ""), // empty after strip → EmptyDest below
        ];
        for (input, expected) in cases {
            if expected.is_empty() {
                assert!(
                    matches!(
                        AttachmentDest::try_new(input),
                        Err(AttachmentError::EmptyDest)
                    ),
                    "input {input} should reject as empty after tilde strip",
                );
            } else {
                let dest = AttachmentDest::try_new(input).expect(input);
                assert_eq!(dest.as_sandbox_path().as_str(), expected, "input: {input}");
            }
        }
        assert!(matches!(
            AttachmentDest::try_new("~"),
            Err(AttachmentError::EmptyDest)
        ));
    }

    #[test]
    fn attachmentdest_drops_curdir_and_redundant_slashes() {
        let cases = [
            ("etc/./foo", "etc/foo"),
            ("etc//foo", "etc/foo"),
            ("./etc/foo", "etc/foo"),
            ("etc/foo/.", "etc/foo"),
            ("etc/./foo/./bar", "etc/foo/bar"),
            ("etc//.//foo", "etc/foo"),
        ];
        for (input, expected) in cases {
            let dest = AttachmentDest::try_new(input).expect(input);
            assert_eq!(dest.as_sandbox_path().as_str(), expected, "input: {input}");
        }
    }

    #[test]
    fn attachmentdest_traversal_check_runs_after_normalization_walk() {
        assert!(matches!(
            AttachmentDest::try_new("etc/.././foo"),
            Err(AttachmentError::DestTraversal(_))
        ));
    }

    #[test]
    fn attachment_deserialize_rejects_bad_dest() {
        let err =
            toml::from_str::<Wrap<Attachment>>(r#"x = { dest = "foo/../bar", source = "a" }"#)
                .unwrap_err();
        assert!(err.to_string().contains(".."), "got: {err}");
    }

    #[test]
    fn attachment_with_string_source() {
        let p: Attachment = parse(r#"x = { dest = "etc/foo.conf", source = "./foo.conf" }"#);
        assert_eq!(p.dest().as_sandbox_path().as_str(), "etc/foo.conf");
        assert_eq!(p.source(), "./foo.conf");
    }

    #[test]
    fn attachments_deserialize_from_array() {
        let src = r#"
            x = [
                { dest = "a", source = "a" },
                { dest = "b", source = "b" },
            ]
        "#;
        let ps: Attachments = parse(src);
        assert_eq!(ps.len(), 2);
    }

    #[test]
    fn attachments_fan_out_multi_pattern_source() {
        let src = r#"
            x = [
                { dest = "wallpapers", source = ["a/*.jpg", "a/*.png"] },
            ]
        "#;
        let ps: Attachments = parse(src);
        assert_eq!(ps.len(), 2);
        let dests: Vec<_> = ps
            .iter()
            .map(|p| p.dest().as_sandbox_path().as_str().to_owned())
            .collect();
        assert_eq!(dests, ["wallpapers", "wallpapers"]);
        let sources: Vec<_> = ps.iter().map(|p| p.source().to_owned()).collect();
        assert_eq!(sources, ["a/*.jpg", "a/*.png"]);
    }

    #[test]
    fn attachments_fan_out_propagates_description() {
        let src = r#"
            x = [
                { description = "lovely-fonts", dest = "fonts", source = ["a.ttf", "b.ttf"] },
            ]
        "#;
        let ps: Attachments = parse(src);
        assert_eq!(ps.len(), 2);
        // `description` is private, so read it from the Debug output.
        let dbg = format!("{ps:?}");
        assert_eq!(dbg.matches("lovely-fonts").count(), 2);
    }

    #[test]
    fn attachments_builder_surfaces_compose() {
        let make = |s: &str| Attachment::new(s, AttachmentDest::try_new(s).unwrap());

        let collected: Attachments = ["a", "b"].into_iter().map(make).collect();
        let mut built = Attachments::empty();
        built.push(make("a"));
        built.push(make("b"));
        assert_eq!(collected, built);
        assert_eq!(collected.len(), 2);
    }

    #[test]
    fn attachments_extend_appends_other_collection() {
        let make = |s: &str| Attachment::new(s, AttachmentDest::try_new(s).unwrap());
        let mut ps: Attachments = ["a", "b"].into_iter().map(make).collect();
        let extra: Attachments = ["c", "d"].into_iter().map(make).collect();
        ps.extend(extra);
        let dests: Vec<_> = ps
            .iter()
            .map(|p| p.dest().as_sandbox_path().as_str().to_owned())
            .collect();
        assert_eq!(dests, ["a", "b", "c", "d"]);
    }
}
