//! Finding & reading the `minimal.toml` file.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::hash::{Hash, Hasher};
use std::io::Write as _;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub mod box_types;
pub mod duration;
pub mod entry;
mod error;
pub use error::{EntryNameRule, Error, SpecKeyProblem, TrustedCaProblem};
pub mod expand;
pub mod legacy;
pub mod network;
mod package_composable;
pub mod projection;
pub use package_composable::{PackageComposable, PackageFsMapping, StateWiring};
mod project_composable;
pub use project_composable::ProjectComposable;
pub mod spec;
mod tasks;
pub mod trusted_ca;
use serde::{Deserializer, Serializer};
pub use tasks::{Task, TaskAction};

pub const MFILE_NAME: &str = "minimal.toml";

use box_types::BOX_TYPES_TABLE;

/// Overrides how many seconds an edit of `minimal.toml` waits for another
/// command's lock before it fails.
const MFILE_LOCK_TIMEOUT_ENV: &str = "MINIMAL_MFILE_LOCK_TIMEOUT_SECS";

/// How long [`File::edit_exclusively`] waits for the lock: 60 s, or the
/// whole seconds in [`MFILE_LOCK_TIMEOUT_ENV`]. An edit holds the lock only
/// for a read and a write, so a longer wait means a stuck holder.
fn mfile_lock_timeout() -> Duration {
    lock_timeout_from(env::var(MFILE_LOCK_TIMEOUT_ENV).ok().as_deref())
}

/// Parses a [`MFILE_LOCK_TIMEOUT_ENV`] value. A value that is not a whole
/// number of seconds above zero ("1.5", "60s", "0") warns and waits the
/// default 60 s, since 0 would fail every contended edit at once.
fn lock_timeout_from(value: Option<&str>) -> Duration {
    const DEFAULT: Duration = Duration::from_secs(60);
    let Some(value) = value else {
        return DEFAULT;
    };
    match value.trim().parse::<u64>() {
        Ok(secs) if secs > 0 => Duration::from_secs(secs),
        _ => {
            tracing::warn!(
                "{MFILE_LOCK_TIMEOUT_ENV}={value:?} is not a whole number of seconds above 0; \
                 waiting {}s for the minimal.toml lock",
                DEFAULT.as_secs()
            );
            DEFAULT
        }
    }
}

/// A value from serde that can either be a string, or an array of strings.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum StrOrList {
    Single(String),
    Multiple(Vec<String>),
}

/// Defines a link to an upper layer (repo which contains a minimal file).
///
/// This is typically the `[upstream]` or `[stdlib]` section of [File], describing the upstream or stdlib to use.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq, Hash)]
#[serde(untagged)]
pub enum LinkConfig {
    Git {
        /// The URL passed to git to fetch the repository.
        repo: String,
        /// If set, the branch of the repo to track. `rev` is bumped to the HEAD of this branch on `minimal update`.
        branch: Option<String>,
        /// The pinned git commit hash to use for this link.
        locked_commit: Option<String>,
    },
    Dir {
        dir: String,
    },
}

impl Default for LinkConfig {
    fn default() -> Self {
        LinkConfig::Git {
            repo: String::default(),
            branch: None,
            locked_commit: None,
        }
    }
}

impl LinkConfig {
    /// Represents this [LinkConfig] as a [common::SpecOrigin], if possible.
    ///
    /// This method returns `None` for git links with no `locked_commit` set.
    pub fn as_spec_origin(&self) -> Option<common::SpecOrigin> {
        match self {
            LinkConfig::Git {
                repo,
                branch,
                locked_commit,
            } => locked_commit.as_ref().map(|rev| {
                common::SpecOrigin::Repo(common::repo_spec::Repo::Git {
                    url: repo.clone(),
                    rev: rev.clone(),
                    tracking: branch
                        .as_ref()
                        .map(|b| common::repo_spec::GitRef::Branch(b.clone())),
                })
            }),
            LinkConfig::Dir { dir } => Some(common::SpecOrigin::from_dir(dir)),
        }
    }

    pub fn as_url(&self) -> Option<&String> {
        match self {
            LinkConfig::Dir { .. } => None,
            LinkConfig::Git { repo, .. } => Some(repo),
        }
    }
    pub fn as_branch(&self) -> Option<&String> {
        match self {
            LinkConfig::Git {
                branch: Some(branch),
                ..
            } => Some(branch),
            _ => None,
        }
    }

    fn fixup_relative<P: AsRef<Path>>(&mut self, mfile_path: P) {
        if let (LinkConfig::Dir { dir }, Some(parent_dir)) = (self, mfile_path.as_ref().parent())
            && !dir.starts_with("/")
        {
            let new = parent_dir.join(&dir);
            *dir = new.to_str().unwrap().to_string();
        }
    }
}

/// Describes the upstream, the previous link in the software supply chain.
///
/// The top-most link will not have an upstream, so this may not be set in all layers.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Upstream {
    #[serde(flatten)]
    pub link: LinkConfig,

    #[serde(default, alias = "sideload")]
    sideloads: Vec<Sideload>,
}

impl Upstream {
    pub fn from_link(link: LinkConfig) -> Self {
        Self {
            link,
            sideloads: vec![],
        }
    }

    fn fixup_relative<P: AsRef<Path>>(&mut self, mfile_path: P) {
        self.link.fixup_relative(mfile_path);
    }

    pub fn sideloads(&self) -> &[Sideload] {
        &self.sideloads
    }
}

impl AsRef<LinkConfig> for Upstream {
    fn as_ref(&self) -> &LinkConfig {
        &self.link
    }
}

/// A sideload configured in this repo.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Sideload {
    #[serde(flatten)]
    link: LinkConfig,
    #[serde(default)]
    params: Option<HashMap<String, args::DiskArg>>,
}

impl Sideload {
    pub fn link(&self) -> &LinkConfig {
        &self.link
    }

    pub fn params(&self) -> Option<&HashMap<String, args::DiskArg>> {
        self.params.as_ref()
    }
}

/// The value of a declared environment variable. Either a literal value
/// or the symbolic variant `{ inherit = true }`, meaning to read it from the parent process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvVarValue {
    Value(String),
    Inherit,
}

impl<'de> serde::Deserialize<'de> for EnvVarValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{self, MapAccess, Visitor};
        struct VarVisitor;
        impl<'de> Visitor<'de> for VarVisitor {
            type Value = EnvVarValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "a string or {{ inherit = true }}")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<EnvVarValue, E> {
                Ok(EnvVarValue::Value(v.to_owned()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<EnvVarValue, E> {
                Ok(EnvVarValue::Value(v))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<EnvVarValue, A::Error> {
                let key: String = map
                    .next_key()?
                    .ok_or_else(|| de::Error::custom("empty map"))?;
                if key != "inherit" {
                    return Err(de::Error::unknown_field(&key, &["inherit"]));
                }
                let val: bool = map.next_value()?;
                if !val {
                    return Err(de::Error::custom("`inherit` must be true"));
                }
                if map.next_key::<String>()?.is_some() {
                    return Err(de::Error::custom("unexpected extra fields"));
                }
                Ok(EnvVarValue::Inherit)
            }
        }
        d.deserialize_any(VarVisitor)
    }
}

impl serde::Serialize for EnvVarValue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            EnvVarValue::Value(v) => s.serialize_str(v),
            EnvVarValue::Inherit => {
                use serde::ser::SerializeMap;
                let mut map = s.serialize_map(Some(1))?;
                map.serialize_entry("inherit", &true)?;
                map.end()
            }
        }
    }
}

/// Describes options for how a directory or file is patched into some task environment.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub enum PatchSetting {
    #[default]
    #[serde(alias = "ro", alias = "read-only")]
    ReadOnly,
    #[serde(alias = "rw", alias = "read-write")]
    ReadWrite,
}

/// Describes the set of directories/files patched into a task environment, from the host environment.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct EnvPatches {
    /// The list of directories to be patched into the environment. Keys are expected to be path strings,
    /// either absolute paths are starting with the prefix `~/` to be rooted in the users home directory.
    #[serde(default, alias = "dirs")]
    pub dir: BTreeMap<String, PatchSetting>,
    /// The list of files to be patched into the environment. Keys are expected to be path strings,
    /// either absolute paths are starting with the prefix `~/` to be rooted in the users home directory.
    #[serde(default, alias = "files")]
    pub file: BTreeMap<String, PatchSetting>,
}

/// Why a `~/`-rooted patch path had no home directory to expand against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeUnusable {
    /// No home directory is known at all — `HOME` is unset.
    Unset,
    /// A home is known but is no place to put a patched-in file: a relative
    /// path, one that isn't valid UTF-8, or `/`, which is what a daemon
    /// running as pid 1 inside the guest reports.
    NotAHome(PathBuf),
}

/// A patch path rooted at `~/` whose home could not be resolved.
///
/// Carries the declaration verbatim — still `~/`-rooted — so the caller can
/// name the offending entry, and the package that contributed it, back to
/// the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchHomeError {
    /// The path exactly as it was declared.
    pub declared: String,
    /// What was wrong with the home it would have expanded against.
    pub home: HomeUnusable,
}

impl std::fmt::Display for PatchHomeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot map `{}` into the environment: ", self.declared)?;
        match &self.home {
            HomeUnusable::Unset => write!(
                f,
                "`HOME` is unset, so there is no home directory to expand `~/` against"
            ),
            HomeUnusable::NotAHome(home) => write!(
                f,
                "the home directory is `{}`, which is not somewhere a file can be patched in \
                 (a daemon running as pid 1 sees `HOME=/`)",
                home.display()
            ),
        }
    }
}

impl std::error::Error for PatchHomeError {}

impl EnvPatches {
    /// Combines the given [EnvPatches] into `self`. If keys conflict, `other` takes precedence.
    pub fn union(&mut self, other: &Self) {
        self.dir
            .extend(other.dir.iter().map(|(k, v)| (k.clone(), v.clone())));
        self.file
            .extend(other.file.iter().map(|(k, v)| (k.clone(), v.clone())));
    }

    /// Lowers these patches into sandbox filesystem mappings, expanding
    /// `~/`-rooted paths against `home`.
    ///
    /// `home` is the home directory of the environment being built, which is
    /// not necessarily the running process's: `minimald` is pid 1 inside the
    /// guest with `HOME=/`, and expanding against that put package-declared
    /// files such as `~/.claude.json` at the root of a read-only rootfs,
    /// where creating them fails with `EROFS` (#1204). A `~/` path with no
    /// usable home is an error here rather than a write into `/`.
    ///
    /// Mappings come back in a deterministic order — directories then files,
    /// each sorted by declared path — so the sandbox applies them the same
    /// way every run and a caller reporting the first failure names the same
    /// entry every run.
    pub fn to_fs_mappings(
        &self,
        home: Option<&Path>,
    ) -> Result<Vec<common::FsMapping>, PatchHomeError> {
        let mut mappings = Vec::with_capacity(self.dir.len() + self.file.len());
        for (is_file, entries) in [(false, &self.dir), (true, &self.file)] {
            for (path, settings) in entries {
                mappings.push(common::FsMapping {
                    host_path: Self::expand_home(path, home)?,
                    sandbox_path: None, // use host
                    create_if_missing: matches!(settings, PatchSetting::ReadWrite),
                    is_file,
                    read_only: matches!(settings, PatchSetting::ReadOnly),
                });
            }
        }
        Ok(mappings)
    }

    /// Resolves one declared patch path against `home`: `~/`-rooted paths are
    /// expanded, anything else is returned as-is.
    ///
    /// Exposed alongside [`to_fs_mappings`](Self::to_fs_mappings) so a caller
    /// holding the declarations can map an expanded path back to the entry it
    /// came from — the sandbox only ever sees the expanded form, and an error
    /// about `/home/dev/.claude.json` is only actionable once it can be tied
    /// to the `~/.claude.json` some package declared.
    pub fn expand_home(path: &str, home: Option<&Path>) -> Result<String, PatchHomeError> {
        let Some(stripped) = path.strip_prefix("~/") else {
            return Ok(path.to_string());
        };
        let home = match home {
            None => HomeUnusable::Unset,
            Some(h) => match Self::usable_home(h) {
                // UTF-8 by construction — `usable_home` only returns a path
                // it has already round-tripped through `to_str`.
                Some(h) => return Ok(format!("{}/{stripped}", h.to_str().unwrap())),
                None => HomeUnusable::NotAHome(h.to_path_buf()),
            },
        };
        Err(PatchHomeError {
            declared: path.to_string(),
            home,
        })
    }

    /// Normalizes `home` and hands it back only if it is somewhere a
    /// patched-in file could actually live: absolute, valid UTF-8, and naming
    /// at least one directory below `/`.
    ///
    /// The test is on normalized [`Component`]s rather than the literal
    /// string. `/`, `//` and `/.` all denote the filesystem root, so a
    /// string-exact `home != "/"` check passes the latter two straight
    /// through and reconstitutes the very `/.claude.json` this guard exists
    /// to prevent (#1204). Normalizing also collapses duplicate separators
    /// and trailing `/` and `/.` segments, so `/home/dev/`, `/home//dev` and
    /// `/home/dev/.` all expand identically.
    fn usable_home(home: &Path) -> Option<PathBuf> {
        if !home.is_absolute() {
            return None;
        }
        let normalized: PathBuf = home.components().collect();
        let names_a_directory = normalized
            .components()
            .any(|c| matches!(c, Component::Normal(_)));
        (names_a_directory && normalized.to_str().is_some()).then_some(normalized)
    }
}

/// Default settings applied to minimal's use in the repo and to objects in the mfile.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Defaults {
    /// Removed feature, emits warning if set.
    #[serde(default)]
    pub profile: Option<String>,
    /// The project-wide `state_key` of `[defaults]`: every box that sets
    /// no key of its own, in no more specific layer, takes it (BOX-051).
    #[serde(default)]
    pub state_key: Option<String>,
    /// The `state_key` of `[defaults.task]`, which a task takes over
    /// [`Defaults::state_key`]. Read from the file by the load, never
    /// written.
    #[serde(skip)]
    pub task_state_key: Option<String>,

    /// Any fields which are not understood by this version of minimal.
    #[serde(flatten)]
    pub extra: HashMap<String, toml::Value>,
}

impl Eq for Defaults {}

/// Configuration for the stack applied to this repository.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Stack {
    #[serde(alias = "use")]
    pub name: String,
    /// Additional build_packages needed by this repo.
    #[serde(default)]
    pub build_packages: Vec<String>,
    /// Additional runtime_packages needed by this repo.
    #[serde(default)]
    pub runtime_packages: Vec<String>,

    /// Any fields which are not understood by this version of minimal.
    #[serde(flatten)]
    pub extra: HashMap<String, toml::Value>,
}

impl Eq for Stack {}

/// Per-project session block. Contributes to sessions activated on
/// this project — same primitives as
/// [`boxes::core::loadout::Loadout`] (packages, vars, patches,
/// lifecycle hooks), scoped to the project rather than the user.
///
/// Where a loadout says "what this developer wants everywhere"
/// (their editor, their shell rc, their preferred `EDITOR`), a
/// project session block says "what every session working on this
/// codebase needs" (the toolchain everyone builds with, shared
/// project config, env vars derived from the checkout). Patch
/// sources typically resolve inside the repo, not the user's
/// dotfiles.
///
/// Unlike a loadout, a session block has no name or description:
/// there's at most one per mfile and it's identified by the project
/// path. Contribution semantics (source tagging as
/// [`boxes::core::source::Source::Project`], policy gating) land
/// with the `ProjectComposable` that will consume this in a later
/// step.
///
/// # Example
///
/// ```toml
/// [session]
/// # Toolchain every contributor builds with.
/// packages = ["rustc", "cargo", "postgresql-client"]
///
/// # Config that lives in the repo, patched into the sandbox.
/// patches = [
///     { dest = "~/.cargo/config.toml", source = "config/cargo.toml" },
///     { dest = "~/.psqlrc",            source = "config/psqlrc" },
/// ]
///
/// [session.env_vars]
/// # Applies uniformly to every developer's session.
/// RUST_LOG          = "info"
/// CARGO_TERM_COLOR  = "always"
/// # Inherit if set, fall back to the local-dev default otherwise.
/// DATABASE_URL      = { inherit = true, default = "postgres://localhost/dev" }
///
/// # Warm the incremental compile cache the first time a session
/// # comes up. Best-effort; failures don't tank activation.
/// [[session.lifecycle_hooks]]
/// on_activate = { type = "inline", value = "cargo check --workspace >/dev/null 2>&1 || true" }
/// ```
///
/// The variables are one `env_vars` table (BOX-205). A name in it that is
/// strict POSIX (`[A-Z_][A-Z0-9_]*`) reads into [`Session::vars`], and any
/// other name the kernel accepts into [`Session::vars_lenient`]. The
/// expansion refuses a name that is not POSIX-shaped (BOX-207), so reading
/// one here does not fail the file. A `vars` or `vars_lenient` key stays
/// in [`Session::extra`], where the expansion refuses it (BOX-206).
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(from = "SessionTable", into = "SessionTable")]
pub struct Session {
    /// Packages to bring into the session, alongside the client's
    /// loadout packages.
    pub packages: Vec<String>,
    /// The variables of `env_vars` with strict POSIX names.
    pub vars: BTreeMap<boxes::core::primitives::StrictVarName, boxes::core::primitives::VarValue>,
    /// The variables of `env_vars` with any other name the kernel accepts.
    pub vars_lenient: Vec<boxes::core::primitives::LenientVarEntry>,
    /// Patches contributed by this project.
    pub patches: boxes::core::primitives::Patches,
    /// Scripts run at session-level transition points, in
    /// declaration order (concatenated with any hooks from the
    /// client's loadout).
    pub lifecycle_hooks: Vec<boxes::core::lifecyclehook::LifecycleHook>,
    /// `[session.secrets.<VAR>]`: the credential grants, by the environment
    /// variable each one lands in. A project cannot set
    /// `acknowledge_full_breadth_unenrolled` here: the reader ignores it with
    /// a warning, because only the client configuration accepts full
    /// breadth (BEP-057).
    pub secrets: boxes::core::bep::SecretGrants,

    /// Any fields which are not understood by this version of minimal, and
    /// the box settings that only the expansion reads, such as `network`.
    /// The load checks a `network` table here as the expansion checks an
    /// entry's, and leaves it raw for the expansion to merge.
    pub extra: HashMap<String, toml::Value>,
}

/// [`Session`] as the file writes it: one `env_vars` table, by name.
#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
struct SessionTable {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    packages: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    env_vars: BTreeMap<String, boxes::core::primitives::VarValue>,
    #[serde(
        default,
        skip_serializing_if = "boxes::core::primitives::Patches::is_empty"
    )]
    patches: boxes::core::primitives::Patches,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lifecycle_hooks: Vec<boxes::core::lifecyclehook::LifecycleHook>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "boxes::core::bep::deserialize_project_secrets"
    )]
    secrets: boxes::core::bep::SecretGrants,
    #[serde(flatten)]
    extra: HashMap<String, toml::Value>,
}

impl From<SessionTable> for Session {
    fn from(table: SessionTable) -> Self {
        use boxes::core::primitives::{LenientVarEntry, StrictVarName};
        let mut vars = BTreeMap::new();
        let mut vars_lenient = Vec::new();
        for (name, value) in table.env_vars {
            match StrictVarName::try_new(name.clone()) {
                Ok(strict) => {
                    vars.insert(strict, value);
                }
                Err(_) => match LenientVarEntry::try_new(name.as_str(), value) {
                    Ok(entry) => vars_lenient.push(entry),
                    // The expansion refuses the name (BOX-207). The session
                    // has no place to keep it.
                    Err(_) => tracing::debug!(
                        rule = "BOX-207",
                        variable = %name,
                        "dropped a variable name the kernel does not accept"
                    ),
                },
            }
        }
        Self {
            packages: table.packages,
            vars,
            vars_lenient,
            patches: table.patches,
            lifecycle_hooks: table.lifecycle_hooks,
            secrets: table.secrets,
            extra: table.extra,
        }
    }
}

impl From<Session> for SessionTable {
    fn from(session: Session) -> Self {
        let env_vars = session
            .vars
            .into_iter()
            .map(|(name, value)| (name.into_inner(), value))
            .chain(session.vars_lenient.into_iter().map(|entry| {
                let (name, value) = entry.into_parts();
                (name.into_inner(), value)
            }))
            .collect();
        Self {
            packages: session.packages,
            env_vars,
            patches: session.patches,
            lifecycle_hooks: session.lifecycle_hooks,
            secrets: session.secrets,
            extra: session.extra,
        }
    }
}

// No `impl Eq for Session`: the `extra: HashMap<String, toml::Value>`
// field means we can't honestly promise reflexivity, because
// `toml::Value::Float(NaN)` participates in `PartialEq` but breaks
// `x == x`. `Session` stays `PartialEq` only; no downstream API
// requires `Eq`.

impl Session {
    /// Returns true iff no primitive-carrying field on the session
    /// is populated. Used by downstream callers (e.g. daemon-side
    /// composable construction) to decide whether a synthesized
    /// [`Session`] has anything worth materializing.
    ///
    /// `extra` is ignored — unknown fields don't count as
    /// contributions.
    ///
    /// The exhaustive `let Self { ... } = self` destructure in the
    /// body is what makes this drift-proof: if a sixth primitive
    /// lands on [`Session`], the pattern fails to compile until it's
    /// added here. Naming the method is orthogonal — kept as
    /// `is_empty` because that's the idiomatic Rust name for the
    /// contract.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let Self {
            packages,
            vars,
            vars_lenient,
            patches,
            lifecycle_hooks,
            // Grants are box policy, not composition primitives: the
            // client carries them on the box's policy.
            secrets: _,
            extra: _,
        } = self;
        packages.is_empty()
            && vars.is_empty()
            && vars_lenient.is_empty()
            && patches.is_empty()
            && lifecycle_hooks.is_empty()
    }
}

/// Describes the specific type of output being generated, along with any
/// fields which are only meaningful for that output type.
///
/// Serialized with an internal `type` tag (e.g. `type = "oci-image"`), so
/// fields like `entrypoint`/`cmd`/`vars` can only be set on the `OciImage`
/// variant — setting them with any other `type` is a deserialization error.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum OutputKind {
    /// An output representing a container image.
    OciImage {
        #[serde(default)]
        entrypoint: Option<StrOrList>,
        #[serde(default)]
        cmd: Option<StrOrList>,
        #[serde(default, alias = "env_vars")]
        vars: BTreeMap<String, String>,
    },

    /// An output representing a file extracted from some packages.
    RawFile { path: String },
}

impl Default for OutputKind {
    fn default() -> Self {
        OutputKind::OciImage {
            entrypoint: None,
            cmd: None,
            vars: BTreeMap::new(),
        }
    }
}

/// Flat intermediate used to deserialize [Output]. Combining
/// `#[serde(flatten)]` on a tagged enum with a `#[serde(flatten)]` catch-all
/// `extra` map causes serde to duplicate variant fields into both
/// destinations, so we deserialize into a flat struct and then validate &
/// route fields into the proper [OutputKind] variant in [TryFrom].
#[derive(serde::Deserialize)]
struct OutputRaw {
    #[serde(rename = "type")]
    ty: Option<String>,

    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    arch: Option<String>,

    #[serde(default)]
    entrypoint: Option<StrOrList>,
    #[serde(default)]
    cmd: Option<StrOrList>,
    #[serde(default, alias = "env_vars")]
    vars: BTreeMap<String, String>,

    #[serde(default)]
    path: String,

    #[serde(flatten)]
    extra: HashMap<String, toml::Value>,
}

/// An output, defined in a `[outputs.<output_name>]` section of [File].
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(try_from = "OutputRaw")]
pub struct Output {
    #[serde(flatten)]
    pub kind: OutputKind,

    #[serde(default)]
    pub packages: Vec<String>,

    /// Target architecture for OCI images. Defaults to "amd64".
    /// Common values: "amd64", "arm64"
    #[serde(default)]
    pub arch: Option<String>,

    /// Any fields which are not understood by this version of minimal.
    #[serde(flatten)]
    extra: HashMap<String, toml::Value>,
}

impl Output {
    /// The target to build this output for. Arch precedence: `arch_override` >
    /// the `arch` field > the host. The OS is always Linux.
    pub fn target(
        &self,
        arch_override: Option<&str>,
    ) -> Result<common::Target, common::target::ArchParseError> {
        let arch = match arch_override.or(self.arch.as_deref()) {
            Some(s) => s.parse()?,
            None => common::Target::host().arch().clone(),
        };
        Ok(common::Target::new(arch, common::target::OS::Linux))
    }

    /// The graph top levels for this output; `base` when it names no packages.
    pub fn top_levels(&self) -> Vec<String> {
        if self.packages.is_empty() {
            vec!["base".to_string()]
        } else {
            self.packages.clone()
        }
    }
}

impl TryFrom<OutputRaw> for Output {
    type Error = String;

    fn try_from(raw: OutputRaw) -> Result<Self, Self::Error> {
        let ty = raw.ty.as_deref().unwrap_or("oci-image");
        let kind = match ty {
            "oci-image" => {
                if !raw.path.is_empty() {
                    return Err(
                        "field `path` is not valid for outputs with type = \"oci-image\""
                            .to_string(),
                    );
                }

                OutputKind::OciImage {
                    entrypoint: raw.entrypoint,
                    cmd: raw.cmd,
                    vars: raw.vars,
                }
            }
            "raw-file" => {
                for (field, set) in [
                    ("entrypoint", raw.entrypoint.is_some()),
                    ("cmd", raw.cmd.is_some()),
                    ("vars", !raw.vars.is_empty()),
                ] {
                    if set {
                        return Err(format!(
                            "field `{field}` is not valid for outputs with type = \"raw-file\""
                        ));
                    }
                }
                let path = if raw.path.is_empty() {
                    Err("field `path` is required for outputs with type = \"raw-file\"".to_string())
                } else {
                    Ok(raw.path)
                }?;
                OutputKind::RawFile { path }
            }
            other => {
                return Err(format!(
                    "unknown output type {other:?}, expected \"oci-image\" or \"raw-file\""
                ));
            }
        };
        Ok(Output {
            kind,
            packages: raw.packages,
            arch: raw.arch,
            extra: raw.extra,
        })
    }
}

/// Configuration for the standard library.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Stdlib {
    #[serde(alias = "min_version")]
    pub minimum_version: Option<String>,
}

/// The `[cache]` section: how this project reads the shared remote cache.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CacheSettings {
    /// Which index object the cache reader loads. Defaults to
    /// [`IndexSourceMode::Auto`].
    pub index_source: Option<IndexSourceMode>,
    /// How many times a transient artifact-fetch failure is retried
    /// (exponential backoff). Defaults to the reader's built-in value.
    pub fetch_retries: Option<u32>,
}

/// Selects which remote-cache index object the reader loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IndexSourceMode {
    /// Per pinned chain link (upstream + each pinned sideload), the first
    /// available of: the sealed per-commit *closure* (the curated, bounded
    /// catalog), then the per-commit byte-copy snapshot, then — for the
    /// upstream only — the global root index. Falls back to the root index
    /// outright when there is no git upstream or no locked commit.
    Auto,
    /// The per-commit snapshot only; a missing snapshot is an error.
    Pinned,
    /// The global root index only.
    Root,
    /// The union of the per-commit *closure* snapshots of the pinned chain.
    /// Asymmetric by design: the upstream's closure is required (it is the
    /// signed catalog — missing is an error), while each sideload's closure
    /// is unioned best-effort — a sideload not covered by build
    /// infrastructure publishes no closure, is skipped with a log line, and
    /// its specs resolve locally. Distinct from [`Self::Pinned`] in both the
    /// object read (`<commit>.closure.shisha`, the bounded signed catalog,
    /// vs `<commit>.shisha`, a byte copy of the whole root index) and in
    /// covering sideload closures at their own pins.
    Closure,
}

impl std::str::FromStr for IndexSourceMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "pinned" => Ok(Self::Pinned),
            "root" => Ok(Self::Root),
            "closure" => Ok(Self::Closure),
            other => Err(format!(
                "unknown index source {other:?} (expected \"auto\", \"pinned\", \"root\" or \"closure\")"
            )),
        }
    }
}

/// How the remote-cache reader should locate its index. Resolved centrally
/// from the project file and its upstream pin ([`File::cache_config`]) so the
/// fetch layer follows instructions without policy of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheConfig {
    /// Read the global mutable root index.
    GlobalIndex,
    /// Read the immutable per-commit snapshot `object`; if it doesn't exist,
    /// fall back to the global root index.
    CommitIndex { object: String },
    /// Read the immutable per-commit snapshot `object`; if it doesn't exist,
    /// fail rather than fall back.
    CommitIndexOnly { object: String },
    /// Read and union the immutable per-commit closure snapshots. The
    /// upstream's closure is required (it is the signed catalog); sideload
    /// closures are best-effort — a sideload repo not covered by build
    /// infrastructure publishes no index, and its specs resolve locally.
    CommitClosures {
        upstream: String,
        sideloads: Vec<String>,
    },
    /// The `auto` chain: per pinned link, try the sealed closure first,
    /// then the byte-copy snapshot; the upstream additionally falls back
    /// to the root index (each hop logged — the byte-copy is the
    /// UNCURATED copy of the root at publish time, so reading it should
    /// leave a trace; see the 2026-08-17 dangling-index incident).
    /// Sideload links that resolve nothing are skipped best-effort.
    AutoChain {
        upstream: ChainLink,
        sideloads: Vec<ChainLink>,
    },
}

/// One pinned chain link's candidate index objects, most-curated first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink {
    /// `<repo>/<commit>.closure.shisha` — the sealed, bounded catalog.
    pub closure: String,
    /// `<repo>/<commit>.shisha` — the byte-copy of the root at publish.
    pub snapshot: String,
}

/// Whether a package's `env_state_wiring` prefix names one directory under
/// /state. The prefix is joined onto the state directory, so it must first
/// pass [`File::validate_state_component`], the rule for every state key and
/// state dir name (not empty, `.` or `..`, and no `/` or NUL). It is also sent
/// to the shell helpers on a `set_env:` line, and they print it unquoted in an
/// `export` command for the person to run. So it may hold only ASCII letters,
/// digits, `.`, `_` and `-`: no character a shell reads as syntax, no space,
/// no `:` or `\`, and no control character. The Nickel contract on the
/// attribute (`attr_classes.ncl`) applies the same set.
#[must_use]
pub fn is_state_prefix(prefix: &str) -> bool {
    File::validate_state_component(prefix).is_ok()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The refusal for a package's `env_state_wiring` prefix that fails
/// [`is_state_prefix`]. The package graph and the session composition both
/// refuse such a prefix with this text. The values are escaped, so a newline
/// or an escape sequence in one prints as text and the refusal stays one line.
#[must_use]
pub fn state_prefix_refusal(package: &str, prefix: &str) -> String {
    format!(
        "package `{}` declares `env_state_wiring` with prefix \"{}\". A prefix is one directory \
         name under /state. It may use only ASCII letters, digits, `.`, `_` and `-`, and it \
         cannot be `.` or `..`. Change the prefix in the package's spec.",
        package.escape_debug(),
        prefix.escape_debug(),
    )
}

/// Object key of the per-commit index snapshot for a repo + commit:
/// `<host>/<owner>/<repo>/<commit>.shisha`, matching the publisher's keying.
pub fn commit_index_object(repo_url: &str, commit_sha: &str) -> String {
    format!("{}/{commit_sha}.shisha", repo_slug(repo_url))
}

/// Object key of the per-commit *closure* snapshot (the bounded catalog at a
/// commit): `<host>/<owner>/<repo>/<commit>.closure.shisha`.
pub fn commit_closure_object(repo_url: &str, commit_sha: &str) -> String {
    format!("{}/{commit_sha}.closure.shisha", repo_slug(repo_url))
}

/// Stable `host/owner/repo` slug for a repo URL: query/fragment, scheme,
/// credentials, trailing `/` and any `.git` suffix stripped; scp-like syntax
/// (`git@host:owner/repo`) normalized to `host/owner/repo`.
fn repo_slug(repo_url: &str) -> String {
    let url = match repo_url.find(['?', '#']) {
        Some(idx) => &repo_url[..idx],
        None => repo_url,
    };
    let rest = match url.split_once("://") {
        Some((_, rest)) => {
            // Credentials end at the first `@` in the authority. Path
            // components may legitimately contain `@` and are preserved.
            let authority_end = rest.find('/').unwrap_or(rest.len());
            match rest[..authority_end].find('@') {
                Some(at) => &rest[at + 1..],
                None => rest,
            }
        }
        None => match (url.find('@'), url.find(':')) {
            // scp-like `user@host:path` -> `host/path`
            (Some(at), Some(colon)) if at < colon => {
                return repo_slug(&format!("{}/{}", &url[at + 1..colon], &url[colon + 1..]));
            }
            _ => url,
        },
    };
    let trimmed = rest.trim_end_matches('/');
    trimmed.strip_suffix(".git").unwrap_or(trimmed).to_string()
}

/// Which directory layout this layer/repo used for minimal configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// The 'abridged' layout. The minimal file is located at `./{MFILE_NAME}`.
    ///
    /// If present, the packages directory is at ./packages.
    /// If present, the stacks directory is at ./stacks.
    Root,
    /// The 'full' layout. The minimal file is located at `./.minimal/{MFILE_NAME}`.
    ///
    /// If present, the packages directory is at ./.minimal/packages.
    /// If present, the stacks directory is at ./.minimal/stacks.
    DotMinimal,
}

/// The loaded representation of the `minimal.toml` file.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct File {
    /// The previous link in the software supply chain.
    #[serde(alias = "base")]
    pub upstream: Option<Upstream>,
    /// The schema for any parameters which configure this layer.
    pub params: Option<args::ArgsSpec>,

    /// Default state_key etc.
    #[serde(default, alias = "default")]
    pub defaults: Defaults,
    /// The stack configured on this repository, if any.
    ///
    /// `[harness]`, the pre-v0.5.0 name of this table, no longer parses: it
    /// errors at load, so an old config has to rename the table.
    #[serde(default)]
    pub stack: Option<Stack>,

    /// Task definitions, invoked with `minimal run <task name>`.
    // CodeRabbit flagged this `HashMap` -> `BTreeMap` swap as a breaking API
    // change requiring a compatibility/versioning step. That step would apply
    // only if external consumers construct or depend on the concrete field
    // type. They don't: the workspace sets `package.publish = false` (root
    // `Cargo.toml`), so `mfile` is never published to crates.io — every
    // consumer is an in-workspace path dependency, and all of them compile
    // green on this branch. Declined; nothing to version.
    #[serde(default)]
    pub tasks: BTreeMap<String, Task>,
    /// The task entries the file declares as `[boxes.<name>]`: each entry
    /// whose type's built-in root is `task` (BOX-059, BOX-063), read as a
    /// task. A project Box Type that extends `task` is one such type.
    /// [`File::task`] and [`File::iter_tasks`] read them beside
    /// [`File::tasks`]. They stay out of that map, so a serialized file
    /// writes no `[tasks.<name>]` table that the file did not write.
    #[serde(skip)]
    box_tasks: BTreeMap<String, Task>,
    /// The `[boxes.<name>]` entries whose type's built-in root is `task`
    /// and that do not read as a task, each with why. The load keeps them out of
    /// the tasks and does not fail on them, so the rest of the file still
    /// serves, as `min init <entry> --type task` writes such an entry. A
    /// run of the entry refuses it ([`File::task_entry_refusal`]).
    #[serde(skip)]
    box_task_refusals: BTreeMap<String, BoxTaskRefusal>,
    /// The `[boxes.<name>]` entries of the type `box` that set an action
    /// key, among [`File::box_tasks`] and [`File::box_task_refusals`]. Only
    /// `min box run` runs one ([`File::runs_as_box`]).
    #[serde(skip)]
    box_runs: BTreeSet<String>,
    /// Output definitions.
    #[serde(default)]
    pub outputs: HashMap<String, Output>,
    /// Configuration relevant to the standard library.
    #[serde(default)]
    pub stdlib: Stdlib,
    /// How this project reads the shared remote cache.
    #[serde(default)]
    pub cache: CacheSettings,
    /// Project-level session contribution: packages, vars, patches,
    /// and lifecycle hooks that apply to every session activated on
    /// this project. Consumed by the `ProjectComposable` at
    /// `CreateSession` time.
    pub session: Option<Session>,
    /// The `[project]` table: the name the project gives its boxes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Project>,

    /// Any fields which are not understood by this version of minimal.
    #[serde(flatten)]
    extra: HashMap<String, toml::Value>,

    /// Where the minimal file is located on disk, if it was loaded from disk.
    #[serde(skip)]
    mfile_path: Option<PathBuf>,
    /// Hash of the bytes that produced this `File`, when loaded from disk.
    /// Used to dedup warnings per (path, content) without re-reading the
    /// file, which could have been replaced between parse and validate.
    #[serde(skip)]
    content_hash: Option<u64>,
    /// What layout this repo/layer is using, if loaded from disk.
    #[serde(skip)]
    layout: Option<Layout>,
    /// The lines a load has for the person: the legacy-table hints and the
    /// unknown-field warnings, in the order the load found them. The load
    /// prints none of them, unless a check refuses the file or the loader
    /// is one that owns stderr. The caller reads them with
    /// [`File::diagnostics`] and puts them on its own surface.
    #[serde(skip)]
    diagnostics: Vec<String>,
    /// The tables the file wrote [`File::session`] in, as the warnings
    /// name them. Empty when the file has no session table.
    #[serde(skip)]
    session_tables: &'static str,
}

/// The `[project]` table of a `minimal.toml`.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Project {
    /// `[project] name`: the project name a box with no name of its own is
    /// named from (BOX-214). It must be a DNS label (BOX-216).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Keys of `[project]` that this version does not know, such as a
    /// misspelt `nmae`. The load warns about them, as it does for the
    /// other tables' unknown fields.
    #[serde(flatten)]
    pub extra: HashMap<String, toml::Value>,
}

/// An entry's unknown fields, in key order, less the ones a box spec reads.
///
/// `[session]`, `[defaults.session]` and a task keep every spec key they
/// do not model among their unknown fields, and the expansion reads them
/// (BOX-049, BOX-076), so none is reported as unknown. A key that is not
/// a spec key is.
///
/// An entry's `network` table is read by the minimal crate's task reader.
/// That reader applies the table's `mode`, `egress` and
/// `vpn_network_names` to a task box and refuses the other sub-keys
/// (`quic443`, `bep`, `ingress`, …), which a task box does not apply. The
/// sub-keys are not checked here: which ones a box reads differs per box
/// type, and the minimal crate owns that knowledge. That refusal is
/// interim (#3671): it goes when a task box applies those sub-keys.
fn unknown_entry_keys(extra: &HashMap<String, toml::Value>) -> Vec<&str> {
    let mut keys: Vec<&str> = extra
        .keys()
        .map(String::as_str)
        .filter(|key| !expand::is_spec_key(key))
        // BOX-206: the expansion refuses a retired variable key, so it is
        // not reported as unknown.
        .filter(|key| !expand::RETIRED_VAR_KEYS.contains(key))
        // The expansion refuses `infrastructure_cas` with its own message
        // too, so it is not reported as unknown either.
        .filter(|key| *key != expand::INFRASTRUCTURE_CAS_KEY)
        .collect();
    keys.sort_unstable();
    keys
}

/// Refuses an entry's `timeout` that is not a duration, naming the key and
/// the entry's table as `layer`.
fn check_entry_timeout(layer: &str, extra: &HashMap<String, toml::Value>) -> Result<(), Error> {
    let Some(value) = extra.get("timeout") else {
        return Ok(());
    };
    match duration::spec_timeout(value) {
        Ok(_) => Ok(()),
        Err(found) => Err(Error::InvalidSpecKey {
            key: "timeout".to_owned(),
            layer: layer.to_owned(),
            in_project_file: true,
            problem: SpecKeyProblem::WrongShape {
                expected: duration::TIMEOUT_TAKES,
                found,
            },
        }),
    }
}

/// Maps a key that is unknown at the top level of an mfile to the nesting
/// path where it is actually valid, when there is one. `lifecycle_hooks` is
/// top-level in a loadout but nests under `[session]` in a project mfile, so a
/// user who lifts the documented loadout snippet lands it here; the correct
/// path is more useful than the blanket upgrade advice.
fn misplaced_top_level_key(key: &str) -> Option<&'static str> {
    match key {
        "lifecycle_hooks" => Some("[[session.lifecycle_hooks]]"),
        _ => None,
    }
}

/// Hash the raw bytes of an mfile so warning dedup can key on the content
/// that actually produced the parsed `File`, rather than re-reading the path
/// (which may have been replaced between parse and validate).
fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// Whether this is the first time this process logs the diagnostics of the
/// file at `path` with this content.
///
/// One command parses the same file many times, so without this a single
/// load logs each line once per parse. The key holds the content as well as
/// the path, so the long-lived `minimald` logs the lines again after the file
/// is edited. The hash is of the bytes that produced the `File`, not a
/// re-read: a file replaced between parse and log must not silence the log of
/// the replacement. A file with no path is always due.
fn diagnostics_due(path: Option<&Path>, content_hash: Option<u64>) -> bool {
    /// A file's path and the hash of its content.
    type FileKey = (PathBuf, Option<u64>);
    static LOGGED_FILES: LazyLock<Mutex<HashSet<FileKey>>> =
        LazyLock::new(|| Mutex::new(HashSet::new()));
    let Some(path) = path else {
        return true;
    };
    LOGGED_FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((path.to_path_buf(), content_hash))
}

/// Logs each of `lines`, the diagnostics of the `minimal.toml` at `path`, as
/// a warn-level record, once for each (path, content) in this process. The
/// loaders that only the daemon calls ([`File::from_dir_within`] and the
/// wire path's [`File::validate`]) log the lines. They print nothing, so the
/// record in the daemon's log is where the lines stay.
fn log_diagnostics(path: Option<&Path>, content_hash: Option<u64>, lines: &[String]) {
    if lines.is_empty() || !diagnostics_due(path, content_hash) {
        return;
    }
    let shown = path.map_or_else(|| MFILE_NAME.to_owned(), |p| p.display().to_string());
    for line in lines {
        tracing::warn!(file = %shown, "{line}");
    }
}

/// A load of a `minimal.toml` that failed, with the lines the file has for
/// the person. When the file's checks refuse it, [`Refusal::diagnostics`]
/// holds the legacy-table hints that its parse kept, which often explain the
/// refusal. Any other failure holds no lines.
///
/// The quiet loaders ([`File::from_dir_quiet`],
/// [`File::from_dir_recursive_quiet`]) return it and print nothing, so a
/// caller that owns the screen (the `min dash` TUI) can show the lines with
/// the error. The CLI loaders print the lines on stderr and return the error.
#[derive(Debug)]
pub struct Refusal(Box<RefusalParts>);

#[derive(Debug)]
struct RefusalParts {
    error: Error,
    diagnostics: Vec<String>,
    file: Option<PathBuf>,
    content_hash: Option<u64>,
}

impl Refusal {
    fn new(
        error: Error,
        diagnostics: Vec<String>,
        file: Option<PathBuf>,
        content_hash: Option<u64>,
    ) -> Self {
        Self(Box::new(RefusalParts {
            error,
            diagnostics,
            file,
            content_hash,
        }))
    }

    /// Why the file did not load.
    #[must_use]
    pub fn error(&self) -> &Error {
        &self.0.error
    }

    /// Why the file did not load, without the lines.
    #[must_use]
    pub fn into_error(self) -> Error {
        self.0.error
    }

    /// The lines the refused file has for the person, in the order the
    /// parse found them. Nothing printed them.
    #[must_use]
    pub fn diagnostics(&self) -> &[String] {
        &self.0.diagnostics
    }

    /// The path of the refused file, when the load read one.
    #[must_use]
    pub fn file_path(&self) -> Option<&Path> {
        self.0.file.as_deref()
    }

    /// The hash of the bytes of the refused file. [`print_diagnostics`]
    /// keys on it.
    #[must_use]
    pub fn content_hash(&self) -> Option<u64> {
        self.0.content_hash
    }

    /// Prints [`Refusal::diagnostics`] on stderr, each line on its first
    /// print in this process for this file and content.
    pub fn print_diagnostics(&self) {
        print_diagnostics(self.file_path(), self.0.content_hash, &self.0.diagnostics);
    }

    /// Prints the lines, then gives the error for the caller to print after
    /// them, as a parse printed the hints before the error.
    #[must_use]
    pub fn print_and_into_error(self) -> Error {
        self.print_diagnostics();
        self.into_error()
    }
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::new(error, Vec::new(), None, None)
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.error.fmt(f)
    }
}

/// The line after an unknown key: a newer release may have written it.
pub const NEWER_RELEASE_HELP: &str = "If a newer Minimal wrote this file, check min --version.";

/// The warning for `keys` this release does not read, in `table` of the
/// file `shown`, or at its top level.
fn unknown_keys_line<S: AsRef<str>>(shown: &str, table: Option<&str>, keys: &[S]) -> String {
    let keys: Vec<&str> = keys.iter().map(AsRef::as_ref).collect();
    let word = if keys.len() == 1 { "key" } else { "keys" };
    let place = table.map(|t| format!(" in {t}")).unwrap_or_default();
    format!(
        "{shown}: unknown {word} {}{place} (ignored).",
        keys.join(", ")
    )
}

/// How a command shows each diagnostic line it prints, such as with a
/// status mark and colour. Without one, a line prints as it is.
pub type LineStyle = fn(&str) -> String;

/// The installed [`LineStyle`], if any.
static LINE_STYLE: std::sync::OnceLock<LineStyle> = std::sync::OnceLock::new();

/// Installs `style` over every diagnostic line [`print_diagnostics`]
/// prints, for the rest of the process. The first one installed stays.
pub fn set_line_style(style: LineStyle) {
    if LINE_STYLE.set(style).is_err() {
        tracing::debug!("a line style was already installed");
    }
}

/// Prints each of `lines`, the diagnostics of the `minimal.toml` at `file`,
/// on stderr. `content_hash` is the hash of the bytes the lines came from
/// ([`File::content_hash`]). A line prints on its first print in this
/// process for that file and content only. A command loads its project's
/// file many times, and each load returns the same lines, so this prints
/// each of them once. The key holds the file's path, so two files that give
/// the same line both print it. It holds the content too, so the long-lived
/// `minimald` prints a line again after the file is fixed and then broken
/// the same way. Only a caller that owns stderr calls this: `min dash` puts
/// the lines on its status line instead.
pub fn print_diagnostics(file: Option<&Path>, content_hash: Option<u64>, lines: &[String]) {
    let lines = gated_hints(file, lines);
    write_new_diagnostics(file, content_hash, &lines, &mut std::io::stderr());
}

/// Decides whether one hint line of a file's diagnostics prints: the
/// file's path when known, and the line. A command line installs one with
/// [`set_hint_gate`] to print a deprecation hint once a day for a project,
/// and never twice in one run, even after the file changed under it.
pub type HintGate = fn(file: Option<&Path>, line: &str) -> bool;

/// The installed [`HintGate`], if any. Without one, every hint prints.
static HINT_GATE: std::sync::OnceLock<HintGate> = std::sync::OnceLock::new();

/// The text each hint line of a file's diagnostics starts with.
pub const HINT_PREFIX: &str = "hint: ";

/// Installs `gate` over the hint lines [`print_diagnostics`] prints, for
/// the rest of the process. The first gate installed stays. A line that is
/// not a hint, such as an unknown-field warning, never reaches it.
pub fn set_hint_gate(gate: HintGate) {
    if HINT_GATE.set(gate).is_err() {
        tracing::debug!("a hint gate was already installed");
    }
}

/// `lines` without the hint lines the installed gate holds back.
fn gated_hints(file: Option<&Path>, lines: &[String]) -> Vec<String> {
    match HINT_GATE.get() {
        Some(gate) => lines
            .iter()
            .filter(|line| !line.starts_with(HINT_PREFIX) || gate(file, line))
            .cloned()
            .collect(),
        None => lines.to_vec(),
    }
}

/// Writes to `out` each of `lines` that this process did not write yet for
/// `file` with this content. A line that cannot be written (a closed stderr)
/// is not a reason to fail the command.
fn write_new_diagnostics(
    file: Option<&Path>,
    content_hash: Option<u64>,
    lines: &[String],
    out: &mut dyn std::io::Write,
) {
    /// A file's path, the hash of its content, and one of its lines.
    type PrintedLine = (Option<PathBuf>, Option<u64>, String);
    static PRINTED: LazyLock<Mutex<HashSet<PrintedLine>>> =
        LazyLock::new(|| Mutex::new(HashSet::new()));
    if lines.is_empty() {
        return;
    }
    // One file reached by two routes (`from_dir` and `from_dir_recursive`)
    // keys the same.
    let file = file.map(|path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
    let mut printed = PRINTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for line in lines {
        if printed.insert((file.clone(), content_hash, line.clone())) {
            let shown = LINE_STYLE
                .get()
                .map_or_else(|| line.clone(), |style| style(line));
            if writeln!(out, "{shown}").is_err() {
                tracing::debug!("stderr closed; a diagnostic of minimal.toml was not written");
            }
        }
    }
}

/// Refuses a `state_key` from the project's own file that
/// [`File::validate_state_component`] would refuse when the state directory
/// is composed. An empty key means "no key": the task gets a temporary state
/// directory, and a task can set it to opt out of a `[defaults.task]` key.
fn refuse_state_key(entry: String, key: &str) -> Result<(), Error> {
    if key.is_empty() {
        return Ok(());
    }
    File::validate_state_component(key).map_err(|reason| Error::InvalidStateKey {
        entry,
        value: key.to_owned(),
        reason,
    })
}

/// Whether a load refuses a task that sets `interactive = true` (BOX-054),
/// a `state_key` that is not one directory name, and a task that sets
/// `cmdcmd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskCheck {
    /// Refuse it: the file is the project's own.
    Refuse,
    /// Read it: the package graph reads the file as a layer.
    Skip,
}

/// What a confined access to a box's `minimal.toml` does, for its messages.
#[derive(Debug, Clone, Copy)]
enum Access {
    Edit,
    Read,
}

impl Access {
    /// The operation an error names: `editing` or `reading`.
    fn op(self) -> &'static str {
        match self {
            Self::Edit => "editing",
            Self::Read => "reading",
        }
    }

    /// What a refusal refuses: the `edit` or the `read`.
    fn noun(self) -> &'static str {
        match self {
            Self::Edit => "edit",
            Self::Read => "read",
        }
    }
}

/// How a load reads the files of a project directory.
#[derive(Debug, Clone, Copy)]
enum Reader<'a> {
    /// By path, following links: a directory the caller chose.
    Host,
    /// Beneath this directory: a box's workspace ([`File::from_dir_within`]).
    Within(&'a Path),
}

impl Reader<'_> {
    /// The file's content, `None` if it does not exist.
    fn read(self, path: &Path) -> Result<Option<Vec<u8>>, Error> {
        match self {
            Self::Host => File::read_by_path(path),
            Self::Within(root) => File::read_within(root, path),
        }
    }

    /// Whether the file exists.
    fn exists(self, path: &Path) -> Result<bool, Error> {
        match self {
            Self::Host => {
                std::fs::exists(path).map_err(|e| Error::IO("stat", path.to_path_buf(), e))
            }
            Self::Within(root) => File::exists_within(root, path),
        }
    }
}

/// The task entries of a `minimal.toml` declared as `[boxes.<name>]`: each
/// entry whose type's built-in root is `task` (BOX-059), a project Box Type
/// that extends `task` included, read as a task (BOX-063), and each entry
/// whose root is `box` and that sets an action key (BOX-160). A
/// `[tasks.<name>]` entry is sugar for `type = "task"` (BOX-046), and the
/// file's own [`File::tasks`] holds it.
///
/// Why a `[boxes.<name>]` entry whose type's built-in root is `task` is no
/// task.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BoxTaskRefusal {
    /// The entry sets no action key.
    NoAction,
    /// The entry sets `cmdcmd`, which the task schema no longer has.
    RemovedCmdCmd,
    /// The entry does not read as a task: the reader's error.
    Unreadable(String),
}

/// The refusal of the entry `name` of the table `table` that sets `cmdcmd`,
/// a task action key that the task schema no longer has. Exits 3.
fn removed_cmdcmd(table: &'static str, name: &str) -> Error {
    Error::InvalidSpecKey {
        key: "cmdcmd".to_owned(),
        layer: format!("`{}` in minimal.toml", error::EntryHeader(table, name)),
        problem: SpecKeyProblem::Removed {
            hint: expand::CMDCMD_REMOVED,
        },
        in_project_file: true,
    }
}

/// Refuses a `[tasks.<name>]` table that sets `cmdcmd`, which the task
/// schema no longer has, with the hint that names its replacement. Bytes
/// that are not TOML pass here, so the deserialization reports them.
fn refuse_removed_task_keys(bytes: &[u8]) -> Result<(), Error> {
    let Ok(doc) = toml::from_slice::<toml::Table>(bytes) else {
        return Ok(());
    };
    let tasks = doc
        .get(entry::EntryTable::Tasks.key())
        .and_then(toml::Value::as_table);
    match tasks
        .into_iter()
        .flatten()
        .find(|(_, task)| task.get("cmdcmd").is_some())
    {
        Some((name, _)) => Err(removed_cmdcmd(entry::EntryTable::Tasks.key(), name)),
        None => Ok(()),
    }
}

/// The TOML of `bytes` without each `[tasks.<name>]` table that sets
/// `cmdcmd`, for a graph layer, whose tasks never run. `None` when no task
/// sets it, or when the bytes are not TOML, so the deserialization reports
/// them.
fn without_removed_tasks(bytes: &[u8]) -> Option<String> {
    let mut doc = toml::from_slice::<toml::Table>(bytes).ok()?;
    let tasks = doc
        .get_mut(entry::EntryTable::Tasks.key())
        .and_then(toml::Value::as_table_mut)?;
    let before = tasks.len();
    tasks.retain(|_, task| task.get("cmdcmd").is_none());
    if tasks.len() == before {
        return None;
    }
    toml::to_string(&doc).ok()
}

/// Refuses a project file that declares `[box_types.box]` (BOX-046). `box`
/// is the reserved name of the type of every `[boxes.<name>]` entry that
/// sets no `type`, so the table would change what `type = "box"` means. A
/// file that is not TOML passes here, for the parse to refuse it.
fn refuse_reserved_box_type(bytes: &[u8]) -> Result<(), Error> {
    let Ok(doc) = toml::from_slice::<toml::Table>(bytes) else {
        return Ok(());
    };
    let declared = doc
        .get(box_types::BOX_TYPES_TABLE)
        .and_then(toml::Value::as_table)
        .is_some_and(|types| types.contains_key(boxes::UNTYPED_BOX_TYPE));
    if declared {
        return Err(Error::BoxType(Box::new(
            box_types::BoxTypeError::Redefinition(boxes::UNTYPED_BOX_TYPE.to_owned()),
        )));
    }
    Ok(())
}

/// An entry table that does not read, an entry whose type does not
/// resolve, and a broken `[box_types]` add no task here. The start of such
/// an entry refuses it with the entry reader's error. An entry that does not
/// read as a task comes back in the refusals, with why. A `box`-rooted
/// entry with no action key is no task and no refusal. The box runs name
/// the `box`-rooted entries among the tasks and the refusals.
fn read_box_tasks(bytes: &[u8]) -> BoxTasks {
    let mut read = BoxTasks::default();
    let Ok(entries) = entry::read_entries(bytes) else {
        return read;
    };
    for entry in entries {
        if entry.table != entry::EntryTable::Boxes {
            continue;
        }
        let as_box = match entry.root {
            Some(boxes::TASK_BOX_TYPE) => false,
            Some(boxes::UNTYPED_BOX_TYPE) if entry.sets_run_command() => true,
            _ => continue,
        };
        let mut body = entry.body;
        // The type is the entry's, not a task setting.
        body.remove("type");
        if as_box {
            read.box_runs.insert(entry.name.clone());
        }
        if body.contains_key("cmdcmd") {
            read.refusals
                .insert(entry.name, BoxTaskRefusal::RemovedCmdCmd);
            continue;
        }
        if !TaskAction::KEYS.iter().any(|key| body.contains_key(*key)) {
            read.refusals.insert(entry.name, BoxTaskRefusal::NoAction);
            continue;
        }
        match toml::Value::Table(body).try_into::<Task>() {
            Ok(task) => {
                read.tasks.insert(entry.name, task);
            }
            Err(error) => {
                read.refusals.insert(
                    entry.name,
                    BoxTaskRefusal::Unreadable(error.message().to_owned()),
                );
            }
        }
    }
    read
}

/// What [`read_box_tasks`] reads.
#[derive(Default)]
struct BoxTasks {
    tasks: BTreeMap<String, Task>,
    refusals: BTreeMap<String, BoxTaskRefusal>,
    box_runs: BTreeSet<String>,
}

/// What [`File::resolve_beneath`] found for a name under a workspace.
#[cfg(target_os = "linux")]
enum Beneath {
    /// The open directory that holds the file, the file's name in it, and
    /// the file's real path, for the lock key and the messages.
    Found {
        dir: std::os::fd::OwnedFd,
        name: OsString,
        shown: PathBuf,
    },
    /// The directory that would hold the file does not exist.
    NoDir(std::io::Error),
    /// The kernel has no `openat2`: the caller checks the components.
    NoOpenat2,
}

impl File {
    /// Parses a `minimal.toml` from raw bytes — the pure, filesystem-free core
    /// of [`File::from_dir`], exposed for fuzzing (crates/mfile/fuzz) and tests.
    pub fn from_toml_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::parse(bytes, None, TaskCheck::Refuse)
    }

    /// Deserializes `minimal.toml` bytes, mapping serde's opaque untagged
    /// `LinkConfig` failure to [`Error::LinkConfig`], which names the keys a
    /// link table must set and where the bad table is, instead of quoting
    /// serde's internal enum name.
    ///
    /// It then reads the legacy tables (BOX-050, BOX-052) and
    /// keeps one hint for each on the file's diagnostics. It prints nothing.
    /// With [`TaskCheck::Refuse`] it refuses a `[tasks.<name>]` table that
    /// sets `cmdcmd`. The package graph never runs a layer's tasks, so a
    /// layer that still sets it loads without that task.
    fn parse(bytes: &[u8], path: Option<&Path>, tasks: TaskCheck) -> Result<Self, Error> {
        let kept;
        let bytes = match tasks {
            TaskCheck::Refuse => {
                refuse_removed_task_keys(bytes)?;
                refuse_reserved_box_type(bytes)?;
                bytes
            }
            TaskCheck::Skip => match without_removed_tasks(bytes) {
                Some(rest) => {
                    kept = rest;
                    kept.as_bytes()
                }
                None => bytes,
            },
        };
        let (mut file, mut hints) = Self::deserialize_var_keys(bytes, path)?;
        hints.extend(legacy::settle(&mut file, legacy::this_release(), path)?);
        let read = read_box_tasks(bytes);
        (file.box_tasks, file.box_task_refusals, file.box_runs) =
            (read.tasks, read.refusals, read.box_runs);
        file.diagnostics
            .extend(hints.into_iter().map(|legacy| legacy.to_string()));
        Ok(file)
    }

    /// Deserializes `minimal.toml` bytes with each layer's 0.7 `vars` and
    /// `vars_lenient` read as its `env_vars`, and returns one hint for each
    /// (BOX-206). A file that sets neither deserializes as it is, so its
    /// errors keep their place in the file. A file that sets one and does
    /// not deserialize gets the error of its own bytes, so a bad link table
    /// keeps its line and table ([`Error::LinkConfig`]).
    fn deserialize_var_keys(
        bytes: &[u8],
        path: Option<&Path>,
    ) -> Result<(Self, Vec<legacy::LegacyTable>), Error> {
        Self::deserialize_var_keys_at(bytes, path, legacy::this_release())
    }

    /// [`Self::deserialize_var_keys`] as the release `release` reads the
    /// keys, so a test can read them inside the grace window.
    fn deserialize_var_keys_at(
        bytes: &[u8],
        path: Option<&Path>,
        release: &str,
    ) -> Result<(Self, Vec<legacy::LegacyTable>), Error> {
        let Ok(mut doc) = toml::from_slice::<toml::Table>(bytes) else {
            return Ok((Self::deserialize_bytes(bytes, path)?, Vec::new()));
        };
        // The folded document is read whenever a key was folded, with or
        // without a hint to print: a key that also sets a name no release
        // takes prints no hint, and its valid names still move.
        let legacy::FoldedVarKeys { hints, folded } =
            legacy::fold_var_keys(&mut doc, release, path)?;
        if !folded {
            return Ok((Self::deserialize_bytes(bytes, path)?, hints));
        }
        let file = toml::Value::Table(doc).try_into().map_err(|folded| {
            // The legacy keys do not change whether the rest of the file
            // deserializes, so the original bytes fail the same way, with
            // their places in the file.
            match Self::deserialize_bytes(bytes, path) {
                Err(error) => error,
                Ok(_) => Error::Format(folded),
            }
        })?;
        Ok((file, hints))
    }

    fn deserialize_bytes(bytes: &[u8], path: Option<&Path>) -> Result<Self, Error> {
        toml::from_slice(bytes).map_err(|e| {
            if !e.message().contains("untagged enum LinkConfig") {
                return Error::Format(e);
            }
            let start = e.span().map(|s| s.start.min(bytes.len()));
            let line = start.map(|s| bytes[..s].iter().filter(|b| **b == b'\n').count() + 1);
            // The nearest table header at or above the bad table's line.
            let table = start.and_then(|s| {
                let line_end = bytes[s..]
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(bytes.len(), |p| s + p);
                String::from_utf8_lossy(&bytes[..line_end])
                    .lines()
                    .rev()
                    .map(str::trim)
                    .find(|l| l.starts_with('['))
                    .map(|l| l.split_once('#').map_or(l, |(h, _)| h).trim().to_string())
            });
            Error::LinkConfig {
                path: path.map(Path::to_path_buf),
                line,
                table,
                source: Box::new(e),
            }
        })
    }

    /// Searches from the given directory backwards to load the `minimal.toml` file.
    ///
    /// A file that the load refuses prints its legacy-table hints on stderr,
    /// before the caller prints the error, as [`Self::from_dir`] does. A
    /// caller that owns the screen calls [`Self::from_dir_recursive_quiet`].
    pub fn from_dir_recursive<P: AsRef<Path>>(dir: P) -> Result<Self, Error> {
        Self::from_dir_recursive_quiet(dir).map_err(Refusal::print_and_into_error)
    }

    /// [`Self::from_dir_recursive`], for a caller that owns the screen (the
    /// `min dash` TUI). It prints nothing. A refused file's legacy-table
    /// hints come back on the [`Refusal`].
    pub fn from_dir_recursive_quiet<P: AsRef<Path>>(dir: P) -> Result<Self, Refusal> {
        match Self::from_dir_quiet(&dir) {
            Ok(f) => Ok(f),
            Err(r) if matches!(r.error(), Error::NotFound) => {
                // Not found at this directory, try the parent
                if let Some(parent) = dir.as_ref().parent() {
                    // We don't traverse outside of a users HOME if its set.
                    if let Some(home) = env::home_dir()
                        && home == parent
                    {
                        return Err(Error::NotFound.into());
                    }

                    Self::from_dir_recursive_quiet(parent)
                } else {
                    Err(Error::NotFound.into())
                }
            }
            Err(r) => Err(r),
        }
    }

    /// Helper to finish initialization of the structure after being deserialized.
    ///
    /// It prints nothing. When the checks refuse the file, the legacy-table
    /// hints the parse kept go back on the [`Refusal`], because they often
    /// explain the refusal.
    fn init_toml(
        mut self,
        path: &PathBuf,
        layout: Layout,
        content_hash: u64,
        tasks: TaskCheck,
    ) -> Result<Self, Refusal> {
        self.mfile_path = Some(path.to_path_buf());
        self.layout = Some(layout);
        self.content_hash = Some(content_hash);
        if let Some(u) = self.upstream.as_mut() {
            u.fixup_relative(path);
            for sideload in u.sideloads.iter_mut() {
                sideload.link.fixup_relative(path);
            }
        }
        if let Err(error) = self.check(tasks) {
            return Err(Refusal::new(
                error,
                self.diagnostics,
                self.mfile_path,
                self.content_hash,
            ));
        }
        let warnings = self.unknown_field_warnings();
        self.diagnostics.extend(warnings);
        Ok(self)
    }

    /// The lines this load has for the person, in the order it found them:
    /// a `hint:` line for each legacy table, then each `warning:` about an
    /// unknown field and its `help:` line. Nothing printed them.
    #[must_use]
    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }

    /// The hash of the bytes this file was loaded from, if it was loaded
    /// from disk. [`print_diagnostics`] keys on it.
    #[must_use]
    pub fn content_hash(&self) -> Option<u64> {
        self.content_hash
    }

    /// Prints [`File::diagnostics`] on stderr, each line on its first print
    /// in this process for this file and content. See [`print_diagnostics`].
    pub fn print_diagnostics(&self) {
        print_diagnostics(
            self.mfile_path.as_deref(),
            self.content_hash,
            &self.diagnostics,
        );
    }

    /// Post-deserialize invariants: every declared param has a `default`,
    /// unknown top-level fields are logged. Runs inside [`Self::init_toml`]
    /// for the disk-load path, and is exposed publicly for the wire-load
    /// path — an mfile arriving over the wire has already been through
    /// serde but skipped this pass, and a peer that trusts the mfile
    /// without running these checks would let a `[params.X]` without a
    /// default fall through to graph construction, where the missing
    /// default surfaces as a much later, much less actionable error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingParamDefault`] if any `[params.X]` entry has
    /// no `default` field, [`Error::HarnessTable`] if the file names the
    /// pre-v0.5.0 `harness` key, [`Error::MultipleTaskActions`] if a task
    /// sets more than one action key, [`Error::InteractiveTask`] if a
    /// task sets `interactive = true`, [`Error::InvalidStateKey`] if a task
    /// or `[defaults.task]` sets a non-empty `state_key` that is not one
    /// directory name, or [`Error::InvalidSpecKey`] if `[session]` or a task
    /// sets a `timeout` that is not a duration. The session's `network` is
    /// checked as the load checks it: [`Error::InvalidSpecKey`] for a key that
    /// is not a `[network]` key or a `network` that is not a table, and
    /// [`Error::Format`] for a `quic443` or `bep` value the box cannot read.
    pub fn validate(&self) -> Result<(), Error> {
        self.check(TaskCheck::Refuse)?;
        // The wire path prints nothing: the daemon's log keeps the warnings.
        log_diagnostics(
            self.mfile_path.as_deref(),
            self.content_hash,
            &self.unknown_field_warnings(),
        );
        Ok(())
    }

    /// [`Self::validate`], with the interactive-task and state-key refusals
    /// as `tasks` says.
    fn check(&self, tasks: TaskCheck) -> Result<(), Error> {
        if let Some(params) = &self.params {
            for (n, s) in params.0.iter() {
                if s.default.is_none() {
                    return Err(Error::MissingParamDefault(n.clone()));
                }
            }
        }
        // `[harness]` stopped parsing in v0.5.0 and now lands in `extra`,
        // setting no stack: the toolchain its name promised is silently
        // absent, and the gap only surfaces much later, as a bare
        // `linker 'cc' not found` from a build inside the session. Refuse
        // the load here, at the config, where the fix is still visible.
        if self.extra.contains_key("harness") {
            return Err(Error::HarnessTable(self.mfile_path.clone()));
        }
        self.declared_project_name()?;
        // serde takes one action key as `task.action` and leaves any other in
        // `task.extra`. Refuse the task here, before `unknown_field_warnings`
        // would misreport the extra action key as unknown and suggest an
        // upgrade.
        for (task_name, task) in self.iter_tasks() {
            let table = self.task_table(task_name);
            let extra_actions = TaskAction::KEYS
                .iter()
                .filter(|k| task.extra.contains_key(**k))
                .map(|k| k.to_string());
            let keys: Vec<String> = std::iter::once(task.action.key().to_string())
                .chain(extra_actions)
                .collect();
            if keys.len() > 1 {
                return Err(Error::MultipleTaskActions(task_name.clone(), keys));
            }
            if tasks == TaskCheck::Refuse {
                task.refuse_interactive(table, task_name)?;
                if let Some(key) = &task.state_key {
                    refuse_state_key(error::EntryHeader(table, task_name).to_string(), key)?;
                }
            }
        }
        // A `state_key` names a directory under the project's state base, so
        // it is refused here, by the rule the state directory applies, rather
        // than when a task first runs. An upstream layer's tasks never run, so
        // its keys are never used and are not checked.
        if tasks == TaskCheck::Refuse {
            for (table, key) in [
                ("[defaults]", &self.defaults.state_key),
                ("[defaults.task]", &self.defaults.task_state_key),
            ] {
                if let Some(key) = key {
                    refuse_state_key(table.to_owned(), key)?;
                }
            }
        }
        // BOX-049: an entry's `timeout` takes the duration grammar. A bad
        // value is refused here, before a spec is built from the entry.
        if let Some(session) = &self.session {
            check_entry_timeout("`[defaults.session]` in minimal.toml", &session.extra)?;
            // The load checked the session's `network` in `legacy::settle`. A
            // file that arrives through serde skips `settle`, so the check runs
            // here as well, with the same words. Read directly, this is the
            // legacy `[session]` table, and `session_tables` names it so.
            legacy::check_session_network(session.extra.get("network"), self.session_tables())?;
        }
        // Read directly through serde, `[defaults.session]` stays in
        // `defaults.extra`: `settle` is what moves it into `self.session`.
        if let Some(toml::Value::Table(session)) = self.defaults.extra.get("session") {
            legacy::check_session_network(session.get("network"), "[defaults.session]")?;
        }
        for (task_name, task) in self.iter_tasks() {
            let layer = format!(
                "`{}` in minimal.toml",
                error::EntryHeader(self.task_table(task_name), task_name)
            );
            check_entry_timeout(&layer, &task.extra)?;
        }
        Ok(())
    }

    /// Loads the minimal file from the given directory path. The given
    /// directory must be a repository / minimalfile root.
    ///
    /// A file that the load refuses prints its legacy-table hints on stderr,
    /// before the caller prints the error. A caller that owns the screen
    /// calls [`Self::from_dir_quiet`].
    pub fn from_dir<P: AsRef<Path>>(dir: P) -> Result<Self, Error> {
        Self::from_dir_quiet(dir).map_err(Refusal::print_and_into_error)
    }

    /// [`Self::from_dir`], for a caller that owns the screen (the `min dash`
    /// TUI). It prints nothing. A refused file's legacy-table hints come
    /// back on the [`Refusal`].
    pub fn from_dir_quiet<P: AsRef<Path>>(dir: P) -> Result<Self, Refusal> {
        Self::load_dir(dir.as_ref(), TaskCheck::Refuse)
    }

    /// Loads the minimal file from `dir` as the package graph reads a
    /// layer: [`Self::from_dir`] without the interactive-task refusal
    /// (BOX-054), the refusal of a `state_key` that is not one directory
    /// name, and the refusal of a task that sets `cmdcmd`. The graph reads
    /// only a layer's `[upstream]`, `[params]` and `[stdlib]`, and never runs
    /// its tasks. An upstream package repository can still declare such
    /// tasks or keys, and the user cannot fix that file. The project's own
    /// file gets every refusal when it loads through [`Self::from_dir`].
    ///
    /// Only `mip`'s package graph loads through here, and it owns stderr, so
    /// this prints the file's diagnostics there, each once, and a refused
    /// file's hints before the caller prints the error.
    pub fn from_dir_for_graph<P: AsRef<Path>>(dir: P) -> Result<Self, Error> {
        let file =
            Self::load_dir(dir.as_ref(), TaskCheck::Skip).map_err(Refusal::print_and_into_error)?;
        file.print_diagnostics();
        Ok(file)
    }

    /// [`File::from_dir`] for a directory that someone other than the caller
    /// controls: the workspace of a box, read by the daemon on the box's
    /// behalf. Every name the read resolves stays inside `root`, as
    /// [`File::edit_exclusively_within`] keeps an edit there: a link that
    /// stays inside is followed, and a `minimal.toml` (or `.minimal`) that
    /// leads out of `root`, or that dangles, is refused before anything is
    /// read. The refusal names the file in the workspace and carries nothing
    /// of the file the link points at. `root` itself is trusted.
    pub fn from_dir_within<P: AsRef<Path>>(root: P) -> Result<Self, Error> {
        let root = root.as_ref();
        // Only the daemon reads a box's workspace. Its log keeps the lines,
        // a refused file's hints as well.
        let file = Self::load_dir_by(root, TaskCheck::Refuse, Reader::Within(root)).map_err(
            |refusal| {
                log_diagnostics(
                    refusal.file_path(),
                    refusal.content_hash(),
                    refusal.diagnostics(),
                );
                refusal.into_error()
            },
        )?;
        log_diagnostics(
            file.mfile_path.as_deref(),
            file.content_hash,
            &file.diagnostics,
        );
        Ok(file)
    }

    /// [`File::from_dir_for_graph`] for a layer the daemon loads on a box's
    /// behalf (inbox#1258): `dir` is `root` or a directory beneath it, and
    /// every name the read resolves stays inside `root`, as
    /// [`File::from_dir_within`] keeps it there. A `minimal.toml` (or
    /// `.minimal`) that leads out of `root`, or that dangles, is refused
    /// before anything is read, naming the file and nothing of what the link
    /// points at. `root` itself is trusted. As the graph reads a layer, the
    /// file's tasks are not judged; its diagnostics go to the log.
    pub fn from_dir_within_for_graph<P: AsRef<Path>, Q: AsRef<Path>>(
        root: P,
        dir: Q,
    ) -> Result<Self, Error> {
        let root = root.as_ref();
        let file = Self::load_dir_by(dir.as_ref(), TaskCheck::Skip, Reader::Within(root)).map_err(
            |refusal| {
                log_diagnostics(
                    refusal.file_path(),
                    refusal.content_hash(),
                    refusal.diagnostics(),
                );
                refusal.into_error()
            },
        )?;
        log_diagnostics(
            file.mfile_path.as_deref(),
            file.content_hash,
            &file.diagnostics,
        );
        Ok(file)
    }

    fn load_dir(dir: &Path, tasks: TaskCheck) -> Result<Self, Refusal> {
        Self::load_dir_by(dir, tasks, Reader::Host)
    }

    fn load_dir_by(dir: &Path, tasks: TaskCheck, reader: Reader<'_>) -> Result<Self, Refusal> {
        // Check for the minimal file at the directory root.
        let path = dir.join(MFILE_NAME);
        if let Some(file_data) = reader.read(&path)? {
            let conflicting_path = dir.join(".minimal").join(MFILE_NAME);
            if reader.exists(&conflicting_path)? {
                return Err(Error::ConflictingLayouts(vec![path, conflicting_path]).into());
            }

            return Self::init_toml(
                Self::parse(&file_data, Some(&path), tasks)?,
                &path,
                Layout::Root,
                hash_bytes(&file_data),
                tasks,
            );
        }

        // Check for the minimal file at `./.minimal`.
        let path = dir.join(".minimal").join(MFILE_NAME);
        match reader.read(&path)? {
            Some(file_data) => Self::init_toml(
                Self::parse(&file_data, Some(&path), tasks)?,
                &path,
                Layout::DotMinimal,
                hash_bytes(&file_data),
                tasks,
            ),
            None => Err(Error::NotFound.into()),
        }
    }

    /// Reads `path` by name, following any link: `None` if it does not
    /// exist.
    fn read_by_path(path: &Path) -> Result<Option<Vec<u8>>, Error> {
        match std::fs::read(path) {
            Ok(file_data) => Ok(Some(file_data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::IO("minimal file", path.to_path_buf(), e)),
        }
    }

    /// Reads `path`, a file under `root`, resolving every name beneath
    /// `root` as [`File::edit_exclusively_within`] does: `None` if it does
    /// not exist, an error if it leads out of `root` or dangles.
    fn read_within(root: &Path, path: &Path) -> Result<Option<Vec<u8>>, Error> {
        let rel = Self::rel_within(root, path, Access::Read)?;
        Self::read_confined(root, rel, path)
    }

    #[cfg(not(target_os = "linux"))]
    fn read_confined(root: &Path, rel: &Path, path: &Path) -> Result<Option<Vec<u8>>, Error> {
        Self::read_checking_components(root, rel, path)
    }

    /// [`File::check_components`], then a read of `path` that does not
    /// follow a link at the final name and refuses anything but a regular
    /// file, as the `openat2` read does. The open does not block, so a FIFO
    /// at `path` is refused rather than waited on.
    fn read_checking_components(
        root: &Path,
        rel: &Path,
        path: &Path,
    ) -> Result<Option<Vec<u8>>, Error> {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        Self::check_components(root, rel, Access::Read)?;
        let mut file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            // A link put at `path` after the components were checked.
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(Self::link_not_followed(rel, Access::Read));
            }
            Err(e) => return Err(Error::IO("minimal file", path.to_path_buf(), e)),
        };
        let meta = file
            .metadata()
            .map_err(|e| Error::IO("statting", path.to_path_buf(), e))?;
        if !meta.is_file() {
            let e = std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file, so the read is refused. \
                 Replace it with a regular file",
            );
            return Err(Error::IO("reading", rel.to_path_buf(), e));
        }
        let mut file_data = Vec::new();
        file.read_to_end(&mut file_data)
            .map_err(|e| Error::IO("minimal file", path.to_path_buf(), e))?;
        Ok(Some(file_data))
    }

    /// Resolves `rel` beneath `root` with `openat2(2)`, then reads the file
    /// through the descriptor of the directory that holds it.
    #[cfg(target_os = "linux")]
    fn read_confined(root: &Path, rel: &Path, path: &Path) -> Result<Option<Vec<u8>>, Error> {
        use std::io::Read as _;
        use std::os::fd::AsFd as _;

        let root_fd = match beneath::open_root(root) {
            Ok(fd) => fd,
            // As `from_dir` finds no file in a directory that is not there.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(e) => return Err(Error::IO("opening workspace", root.to_path_buf(), e)),
        };
        let (dir, name, shown) =
            match Self::resolve_beneath(root, root_fd.as_fd(), rel, path, Access::Read)? {
                Beneath::Found { dir, name, shown } => (dir, name, shown),
                Beneath::NoDir(_) => return Ok(None),
                Beneath::NoOpenat2 => return Self::read_checking_components(root, rel, path),
            };
        match beneath::open_at(dir.as_fd(), &name, libc::O_RDONLY) {
            Ok(fd) => {
                let mut file = std::fs::File::from(fd);
                let meta = file
                    .metadata()
                    .map_err(|e| Error::IO("statting", shown.clone(), e))?;
                if !meta.is_file() {
                    let e = std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "not a regular file, so the read is refused. \
                         Replace it with a regular file",
                    );
                    return Err(Error::IO("reading", rel.to_path_buf(), e));
                }
                let mut file_data = Vec::new();
                file.read_to_end(&mut file_data)
                    .map_err(|e| Error::IO("minimal file", shown, e))?;
                Ok(Some(file_data))
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            // A link put at `name` after it was resolved.
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                Err(Self::became_a_link(rel, Access::Read))
            }
            Err(e) => Err(Error::IO("minimal file", shown, e)),
        }
    }

    /// Whether `path`, a file under `root`, exists, resolving every name
    /// beneath `root` as [`File::read_within`] does, so a link that leads
    /// out of `root` or dangles is refused as the read refuses it. The file
    /// itself is not opened or read: whatever is there (a FIFO, a large
    /// file) is only looked up.
    fn exists_within(root: &Path, path: &Path) -> Result<bool, Error> {
        let rel = Self::rel_within(root, path, Access::Read)?;
        Self::exists_confined(root, rel, path)
    }

    #[cfg(not(target_os = "linux"))]
    fn exists_confined(root: &Path, rel: &Path, path: &Path) -> Result<bool, Error> {
        Self::exists_checking_components(root, rel, path)
    }

    /// [`File::check_components`], then a look-up of `path` that does not
    /// follow a link at the final name.
    fn exists_checking_components(root: &Path, rel: &Path, path: &Path) -> Result<bool, Error> {
        Self::check_components(root, rel, Access::Read)?;
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::IO("statting", path.to_path_buf(), e)),
        }
    }

    /// Resolves `rel` beneath `root` with `openat2(2)`, then looks the name
    /// up in the directory that holds it.
    #[cfg(target_os = "linux")]
    fn exists_confined(root: &Path, rel: &Path, path: &Path) -> Result<bool, Error> {
        use std::os::fd::AsFd as _;

        let root_fd = match beneath::open_root(root) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(false),
            Err(e) => return Err(Error::IO("opening workspace", root.to_path_buf(), e)),
        };
        match Self::resolve_beneath(root, root_fd.as_fd(), rel, path, Access::Read)? {
            Beneath::Found { dir, name, shown } => beneath::mode_at(dir.as_fd(), &name)
                .map(|mode| mode.is_some())
                .map_err(|e| Error::IO("statting", shown, e)),
            Beneath::NoDir(_) => Ok(false),
            Beneath::NoOpenat2 => Self::exists_checking_components(root, rel, path),
        }
    }

    /// Read-modify-write `minimal.toml` under an exclusive lock, so
    /// concurrent `min` commands cannot lose each other's edits.
    ///
    /// The lock is an advisory `flock` on the directory that holds the
    /// file's canonical path. Every process that edits the file shares it,
    /// whatever its `HOME`, and every spelling of the path (relative,
    /// absolute, through a symlink) resolves to one directory. Nothing is
    /// written into the project tree. It is held for the whole
    /// read-edit-write sequence; the content is re-read **inside** the
    /// lock, so every serialized writer sees the previous writer's result.
    /// The write itself is atomic (temp file + rename), so a concurrent
    /// reader never sees a torn file and cannot write a partial view back.
    ///
    /// Where the filesystem refuses a `flock` on a directory (NFS), the
    /// lock is a file in the per-user Minimal state directory
    /// (`<state>/minimal/mfile-locks/`), named by a hash of the canonical
    /// path. That lock only excludes processes that share the state
    /// directory. The lock is best-effort. The edit runs unlocked after one
    /// warning, still with the atomic write, when neither lock can be had.
    /// Errors reading or writing `path` itself still fail the edit, and so
    /// does an existing file the caller may not write, as with
    /// `std::fs::write`, although the rename alone would replace it. A wait
    /// for the lock that outlasts 60 s (or `MINIMAL_MFILE_LOCK_TIMEOUT_SECS`)
    /// fails the edit, so a stuck holder cannot block it forever. An edit
    /// made inside a session VM does not exclude one made on the host. The
    /// rename keeps the file's mode, but not its owner, ACLs or extended
    /// attributes: restoring the owner needs a `chown` the caller is usually
    /// not privileged for, and ACLs and xattrs have no portable Rust API, so
    /// the replacement is documented as dropping them rather than half-keeping
    /// them per platform.
    ///
    /// The `edit` closure receives the current content (`None` if the
    /// file does not exist yet) and returns `Ok(Some(new))` to write,
    /// `Ok(None)` to leave the file untouched, or an error to abort
    /// without writing.
    pub fn edit_exclusively<E>(
        path: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, E>,
    ) -> Result<(), E>
    where
        E: From<Error>,
    {
        let lock_dir = paths::try_minimal_state_dir()
            .map(|state| AsRef::<Path>::as_ref(&state).join("mfile-locks"));
        Self::edit_exclusively_in(lock_dir.as_deref(), mfile_lock_timeout(), path, edit)
    }

    /// [`File::edit_exclusively`] with the lock directory passed in, so
    /// tests do not write to the real state directory. `None` means the
    /// state directory could not be resolved, and the edit runs unlocked.
    fn edit_exclusively_in<E>(
        lock_dir: Option<&Path>,
        timeout: Duration,
        path: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, E>,
    ) -> Result<(), E>
    where
        E: From<Error>,
    {
        // Resolve symlinks so the lock key and the atomic replace both
        // target the real file: `persist` would otherwise replace the
        // symlink entry itself. A file that does not exist yet is keyed
        // by its canonical parent, so `min init` shares the lock with the
        // edits that follow it. A dangling symlink is refused: the replace
        // would swap the link entry for a regular file, and following it
        // would create a file wherever the link points.
        let path = match std::fs::canonicalize(path) {
            Ok(p) => p,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) =>
            {
                let target = std::fs::read_link(path).unwrap_or_default();
                let e = std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "symlink to {0}, which does not exist; create {0} or replace the link \
                         with a file",
                        target.display()
                    ),
                );
                return Err(Error::IO("resolving", path.to_path_buf(), e).into());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                match (std::fs::canonicalize(parent), path.file_name()) {
                    (Ok(p), Some(name)) => p.join(name),
                    _ => path.to_path_buf(),
                }
            }
            Err(e) => return Err(Error::IO("resolving", path.to_path_buf(), e).into()),
        };
        let path = path.as_path();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        // Held until this function returns, so across the write below.
        let _lock = Self::lock_for(lock_dir, path, timeout)?;

        let content = match std::fs::read_to_string(path) {
            Ok(s) => Some(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(Error::IO("reading", path.to_path_buf(), e).into()),
        };

        match edit(content.as_deref())? {
            None => Ok(()),
            Some(new) => {
                // The existing file's mode, which the replace keeps.
                let existing = match std::fs::metadata(path) {
                    Ok(meta) => Some(meta.permissions()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(Error::IO("statting", path.to_path_buf(), e).into()),
                };
                // Replacing by rename needs only write access to the parent
                // directory, so open the existing file for writing first: a
                // file the caller may not write (a read-only minimal.toml)
                // fails here with the error std::fs::write gave, and root
                // still passes. Nothing is truncated or written.
                if existing.is_some()
                    && let Err(e) = std::fs::OpenOptions::new().write(true).open(path)
                {
                    return Err(Error::IO("writing", path.to_path_buf(), e).into());
                }
                // Over an existing file, the temp starts owner-only and takes
                // that file's mode just before the rename, so a private file
                // is never exposed through the temp. A new file gets 0o666
                // less the umask (open(2) applies it), as std::fs::write gave.
                let mut builder = tempfile::Builder::new();
                builder.permissions(std::fs::Permissions::from_mode(if existing.is_some() {
                    0o600
                } else {
                    0o666
                }));
                let mut tmp = match builder.tempfile_in(&parent) {
                    Ok(t) => t,
                    Err(e) => return Err(Error::IO("creating temp", path.to_path_buf(), e).into()),
                };
                if let Err(e) = tmp.write_all(new.as_bytes()) {
                    return Err(Error::IO("writing temp", path.to_path_buf(), e).into());
                }
                if let Err(e) = tmp.as_file().sync_all() {
                    return Err(Error::IO("syncing temp", path.to_path_buf(), e).into());
                }
                if let Some(perms) = existing
                    && let Err(e) = std::fs::set_permissions(tmp.path(), perms)
                {
                    return Err(Error::IO("setting permissions", path.to_path_buf(), e).into());
                }
                match tmp.persist(path) {
                    Ok(_) => Ok(()),
                    Err(e) => Err(Error::IO("replacing", path.to_path_buf(), e.error).into()),
                }
            }
        }
    }

    /// [`File::edit_exclusively`] for a `minimal.toml` that someone other
    /// than the caller controls: the workspace of a box, edited by the
    /// daemon on the box's behalf. Every name the edit resolves stays inside
    /// `root`, so a link at `minimal.toml` (or at `.minimal`) cannot carry
    /// the write to a file outside the workspace. A link that stays inside
    /// `root` is followed, as the host editor follows one; a link that leads
    /// out of it, or that dangles, is refused and left as it was. A link
    /// inside `root` must be relative: an absolute target names a path in
    /// the box's view, not the daemon's, and is refused.
    ///
    /// `path` is the file's path as [`File::from_dir`] made it from `root`
    /// (`root/minimal.toml` or `root/.minimal/minimal.toml`). A `path` that
    /// is not under `root` is refused. `root` itself is trusted.
    ///
    /// On Linux the kernel enforces the confinement: every name is resolved
    /// with `openat2(2)` and `RESOLVE_BENEATH` from a descriptor of `root`,
    /// and the lock, read, temp file and rename all happen relative to the
    /// descriptor of the directory that holds the file, so a link swapped in
    /// after the check is not followed either. Elsewhere, and on a kernel
    /// without `openat2` (before 5.6), the check is best-effort: no component
    /// under `root` may be a symlink, checked before the path-based edit.
    /// Boxes run on the native Linux provider, where the check is exact.
    pub fn edit_exclusively_within<E>(
        root: &Path,
        path: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, E>,
    ) -> Result<(), E>
    where
        E: From<Error>,
    {
        let lock_dir = paths::try_minimal_state_dir()
            .map(|state| AsRef::<Path>::as_ref(&state).join("mfile-locks"));
        Self::edit_exclusively_within_in(
            lock_dir.as_deref(),
            mfile_lock_timeout(),
            root,
            path,
            edit,
        )
    }

    /// [`File::edit_exclusively_within`] with the lock directory passed in,
    /// as [`File::edit_exclusively_in`] takes it.
    fn edit_exclusively_within_in<E>(
        lock_dir: Option<&Path>,
        timeout: Duration,
        root: &Path,
        path: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, E>,
    ) -> Result<(), E>
    where
        E: From<Error>,
    {
        let rel = Self::rel_within(root, path, Access::Edit)?;
        Self::edit_confined(lock_dir, timeout, root, rel, path, edit)
    }

    /// `path` relative to `root`, the names [`File::edit_confined`] and
    /// [`File::read_confined`] resolve beneath it. A `path` that is not a
    /// file under `root` is refused.
    fn rel_within<'p>(root: &Path, path: &'p Path, access: Access) -> Result<&'p Path, Error> {
        let rel = path.strip_prefix(root).ok().filter(|rel| {
            rel.file_name().is_some() && rel.components().all(|c| matches!(c, Component::Normal(_)))
        });
        rel.ok_or_else(|| {
            // The caller built `path` from something other than `root`: a
            // daemon bug, not something the box did, so the daemon's paths
            // are the useful ones here.
            let e = std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "not a file under the workspace {}, so the {} is refused. \
                     This is a bug in Minimal. Run `min bug` to report it.",
                    root.display(),
                    access.noun()
                ),
            );
            Error::IO(access.op(), path.to_path_buf(), e)
        })
    }

    // The refusals below name the file by `rel`, its path under the
    // workspace (`minimal.toml` or `.minimal/minimal.toml`). They reach the
    // person in the box (at activation, or on `min add`), who knows the
    // file by that name and not by the daemon's path to the workspace, and
    // each ends with what that person can do about it.

    /// The error for a `minimal.toml` whose name resolves, through a link,
    /// to a file outside the workspace.
    #[cfg(target_os = "linux")]
    fn leads_outside(rel: &Path, access: Access) -> Error {
        let e = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "it leads outside its workspace through a link, so the {} is refused. \
                 Replace the link (`minimal.toml` or `.minimal`) with a regular file or \
                 directory, or with a relative link that stays in the workspace",
                access.noun()
            ),
        );
        Error::IO(access.op(), rel.to_path_buf(), e)
    }

    /// The error for a link at `link` (a name under the workspace) where
    /// links are not followed: the fallback for a kernel without `openat2`,
    /// or a system other than Linux, refuses every link, since it cannot
    /// keep a followed link inside the workspace. It does not say the link
    /// leads outside: it did not look where the link leads.
    fn link_not_followed(link: &Path, access: Access) -> Error {
        let e = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "a link, and this system cannot follow a link here and keep the {0} inside \
                 the workspace, so the {0} is refused. Replace the link with a regular file \
                 or directory",
                access.noun()
            ),
        );
        Error::IO(access.op(), link.to_path_buf(), e)
    }

    /// The error for a `minimal.toml` that became a link after it was
    /// resolved, while the edit or read held it.
    #[cfg(target_os = "linux")]
    fn became_a_link(rel: &Path, access: Access) -> Error {
        let e = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "it was replaced by a link during the {0}, so the {0} is refused. \
                 Run the command again",
                access.noun()
            ),
        );
        Error::IO(access.op(), rel.to_path_buf(), e)
    }

    /// The error for a `minimal.toml` that is a link to nothing.
    #[cfg(target_os = "linux")]
    fn dangling_within(rel: &Path) -> Error {
        let e = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "symlink to a file that does not exist; create it or replace the link with a file",
        );
        Error::IO("resolving", rel.to_path_buf(), e)
    }

    /// The error for a directory on the way to `minimal.toml` (`.minimal`)
    /// that is a link to nothing.
    #[cfg(target_os = "linux")]
    fn dangling_dir_within(link: &Path) -> Error {
        let e = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "symlink to a directory that does not exist; create it or replace the link with a \
             directory",
        );
        Error::IO("resolving", link.to_path_buf(), e)
    }

    /// The best-effort confinement: no component of `rel` under `root` may
    /// be a symlink. A link swapped in between this check and the edit or
    /// read is not caught, which is why Linux resolves the names with
    /// `openat2` instead.
    fn check_components(root: &Path, rel: &Path, access: Access) -> Result<(), Error> {
        let mut at = root.to_path_buf();
        let mut link = PathBuf::new();
        for component in rel.components() {
            at.push(component);
            link.push(component);
            match std::fs::symlink_metadata(&at) {
                Ok(meta) if meta.is_symlink() => {
                    return Err(Self::link_not_followed(&link, access));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(Error::IO("statting", at, e)),
            }
        }
        Ok(())
    }

    /// [`File::check_components`], then the path-based edit.
    fn edit_checking_components<E>(
        lock_dir: Option<&Path>,
        timeout: Duration,
        root: &Path,
        rel: &Path,
        path: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, E>,
    ) -> Result<(), E>
    where
        E: From<Error>,
    {
        Self::check_components(root, rel, Access::Edit)?;
        // No component under `root` is a link, so the path-based editor's
        // canonical path stays under the (trusted) canonical `root`.
        Self::edit_exclusively_in(lock_dir, timeout, path, edit)
    }

    #[cfg(not(target_os = "linux"))]
    fn edit_confined<E>(
        lock_dir: Option<&Path>,
        timeout: Duration,
        root: &Path,
        rel: &Path,
        path: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, E>,
    ) -> Result<(), E>
    where
        E: From<Error>,
    {
        Self::edit_checking_components(lock_dir, timeout, root, rel, path, edit)
    }

    /// Resolves `rel` beneath `root` with `openat2(2)`, then edits the file
    /// through the descriptor of the directory that holds it.
    #[cfg(target_os = "linux")]
    fn edit_confined<E>(
        lock_dir: Option<&Path>,
        timeout: Duration,
        root: &Path,
        rel: &Path,
        path: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, E>,
    ) -> Result<(), E>
    where
        E: From<Error>,
    {
        use std::os::fd::AsFd as _;

        let root_fd = beneath::open_root(root)
            .map_err(|e| Error::IO("opening workspace", root.to_path_buf(), e))?;
        match Self::resolve_beneath(root, root_fd.as_fd(), rel, path, Access::Edit)? {
            Beneath::Found { dir, name, shown } => Self::edit_in_dir(
                lock_dir,
                timeout,
                std::fs::File::from(dir),
                &name,
                &shown,
                rel,
                edit,
            ),
            Beneath::NoDir(e) => Err(Error::IO("opening", path.to_path_buf(), e).into()),
            Beneath::NoOpenat2 => {
                Self::edit_checking_components(lock_dir, timeout, root, rel, path, edit)
            }
        }
    }

    /// After an open of the directory `parent_rel` beneath `root_fd` found
    /// nothing, the first name on `parent_rel` that is a link to nothing
    /// (a `.minimal` that points at a directory that does not exist), as a
    /// name under the workspace. `None` when the missing name is simply not
    /// there, or when the names have changed since.
    #[cfg(target_os = "linux")]
    fn dangling_dir_link(
        root_fd: std::os::fd::BorrowedFd<'_>,
        parent_rel: &Path,
    ) -> Option<PathBuf> {
        use std::os::fd::AsFd as _;

        const LOOKUP: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;
        let mut at = PathBuf::new();
        for component in parent_rel.components() {
            let dir = beneath::open_beneath(root_fd, &at, LOOKUP).ok()?;
            let name = component.as_os_str();
            let link = at.join(name);
            if beneath::is_symlink_at(dir.as_fd(), name).ok()?
                && let Err(e) = beneath::open_beneath(root_fd, &link, LOOKUP)
                && e.raw_os_error() == Some(libc::ENOENT)
            {
                return Some(link);
            }
            at = link;
        }
        None
    }

    /// Resolves `rel` beneath `root` (open as `root_fd`) with `openat2(2)`
    /// to the directory that holds the file and the file's name in it, for
    /// [`File::edit_confined`] and [`File::read_confined`]. A `..` or a link
    /// that leads out of `root` is refused, and so is a link at the final
    /// name that dangles. `path` is `root` joined with `rel`, for messages.
    #[cfg(target_os = "linux")]
    fn resolve_beneath(
        root: &Path,
        root_fd: std::os::fd::BorrowedFd<'_>,
        rel: &Path,
        path: &Path,
        access: Access,
    ) -> Result<Beneath, Error> {
        use std::os::fd::AsFd as _;

        let parent_rel = rel.parent().unwrap_or(Path::new(""));
        let Some(name) = rel.file_name() else {
            return Err(Self::leads_outside(rel, access));
        };

        let dir_fd = match beneath::open_beneath(root_fd, parent_rel, beneath::DIR_FLAGS) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                tracing::warn!(
                    "this kernel has no openat2; checking {} for links before {} it",
                    path.display(),
                    access.op()
                );
                return Ok(Beneath::NoOpenat2);
            }
            Err(e) if beneath::escaped(&e) => return Err(Self::leads_outside(rel, access)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                // A `.minimal` that is a link to nothing is refused, as a
                // `minimal.toml` that is one is: only an absent directory
                // means there is no file.
                if let Some(link) = Self::dangling_dir_link(root_fd, parent_rel) {
                    return Err(Self::dangling_dir_within(&link));
                }
                return Ok(Beneath::NoDir(e));
            }
            Err(e) => return Err(Error::IO("opening", path.to_path_buf(), e)),
        };

        // A link at the final name: resolve it beneath `root` too, and use
        // the file it reaches in the directory that holds that file. The
        // link entry itself is left in place, as the host editor leaves it.
        let is_link = beneath::is_symlink_at(dir_fd.as_fd(), name);
        let (dir_fd, name) = match is_link {
            Ok(false) => (dir_fd, name.to_os_string()),
            Ok(true) => {
                let target = match beneath::open_beneath(root_fd, rel, libc::O_PATH) {
                    Ok(fd) => fd,
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        return Err(Self::dangling_within(rel));
                    }
                    Err(e) if beneath::escaped(&e) => {
                        return Err(Self::leads_outside(rel, access));
                    }
                    Err(e) => return Err(Error::IO("resolving", path.to_path_buf(), e)),
                };
                let resolved = beneath::fd_path(target.as_fd())
                    .map_err(|e| Error::IO("resolving", path.to_path_buf(), e))?;
                let root_real = beneath::fd_path(root_fd)
                    .map_err(|e| Error::IO("resolving", root.to_path_buf(), e))?;
                let Some(real_rel) = resolved.strip_prefix(&root_real).ok() else {
                    return Err(Self::leads_outside(rel, access));
                };
                let Some(real_name) = real_rel.file_name() else {
                    return Err(Self::leads_outside(rel, access));
                };
                // Opened beneath `root` again rather than by the absolute
                // path, so a directory swapped for a link meanwhile is
                // refused instead of followed.
                let real_parent = real_rel.parent().unwrap_or(Path::new(""));
                let dir = match beneath::open_beneath(root_fd, real_parent, beneath::DIR_FLAGS) {
                    Ok(fd) => fd,
                    Err(e) if beneath::escaped(&e) => {
                        return Err(Self::leads_outside(rel, access));
                    }
                    Err(e) => return Err(Error::IO("opening", path.to_path_buf(), e)),
                };
                (dir, real_name.to_os_string())
            }
            Err(e) => return Err(Error::IO("statting", path.to_path_buf(), e)),
        };
        // The real location, for the lock key and the messages.
        let shown = beneath::fd_path(dir_fd.as_fd())
            .map(|dir| dir.join(&name))
            .unwrap_or_else(|_| path.to_path_buf());
        Ok(Beneath::Found {
            dir: dir_fd,
            name,
            shown,
        })
    }

    /// The read-edit-write of [`File::edit_exclusively_in`], done relative
    /// to the open directory `dir` instead of by path, so no name is looked
    /// up again after [`File::edit_confined`] resolved it: the lock is a
    /// `flock` on `dir`, the read refuses a link at `name`
    /// (`O_NOFOLLOW`), the temp file is made in `dir`, and the replace is a
    /// `renameat` within `dir`. A rename never follows a link at its target
    /// name. It duplicates that body rather than sharing it, because the
    /// path-based one must keep following links for the host CLI.
    ///
    /// `shown` is the file's real path, for the lock key and the I/O
    /// errors; `rel` is the name under the workspace the caller asked for,
    /// for the refusals.
    #[cfg(target_os = "linux")]
    fn edit_in_dir<E>(
        lock_dir: Option<&Path>,
        timeout: Duration,
        dir: std::fs::File,
        name: &OsStr,
        shown: &Path,
        rel: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, E>,
    ) -> Result<(), E>
    where
        E: From<Error>,
    {
        use std::io::Read as _;
        use std::os::fd::{AsFd as _, AsRawFd as _};

        // Held until this function returns, so across the write below.
        // `dir` stays open as long, which keeps its own `flock`.
        let _fallback_lock = match Self::wait_for_directory_lock(&dir, shown, timeout) {
            Ok(()) => None,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                return Err(Error::IO("locking", shown.to_path_buf(), e).into());
            }
            Err(e) => {
                tracing::debug!(
                    "cannot lock the directory of {} ({e}); using the state-directory lock",
                    shown.display()
                );
                Self::state_dir_lock(lock_dir, shown, timeout)?
            }
        };

        let existing = match beneath::open_at(dir.as_fd(), name, libc::O_RDONLY) {
            Ok(fd) => {
                let mut file = std::fs::File::from(fd);
                let meta = file
                    .metadata()
                    .map_err(|e| Error::IO("statting", shown.to_path_buf(), e))?;
                if !meta.is_file() {
                    let e = std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "not a regular file, so the edit is refused. \
                         Replace it with a regular file",
                    );
                    return Err(Error::IO("reading", rel.to_path_buf(), e).into());
                }
                let mut content = String::new();
                file.read_to_string(&mut content)
                    .map_err(|e| Error::IO("reading", shown.to_path_buf(), e))?;
                Some((content, meta.permissions()))
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => None,
            // A link put at `name` after it was resolved.
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(Self::became_a_link(rel, Access::Edit).into());
            }
            Err(e) => return Err(Error::IO("reading", shown.to_path_buf(), e).into()),
        };
        let (content, perms) = match existing {
            Some((content, perms)) => (Some(content), Some(perms)),
            None => (None, None),
        };

        let Some(new) = edit(content.as_deref())? else {
            return Ok(());
        };
        // As in `edit_exclusively_in`: a file the caller may not write fails
        // here, before the rename (which needs only the directory) would
        // replace it. Nothing is truncated or written.
        if perms.is_some()
            && let Err(e) = beneath::open_at(dir.as_fd(), name, libc::O_WRONLY)
        {
            return Err(Error::IO("writing", shown.to_path_buf(), e).into());
        }
        // The temp is made through the directory's descriptor, so it lands
        // in `dir` whatever happens to the names above it.
        let dir_by_fd = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        let mut builder = tempfile::Builder::new();
        builder.permissions(std::fs::Permissions::from_mode(if perms.is_some() {
            0o600
        } else {
            0o666
        }));
        let mut tmp = match builder.tempfile_in(&dir_by_fd) {
            Ok(t) => t,
            Err(e) => return Err(Error::IO("creating temp", shown.to_path_buf(), e).into()),
        };
        if let Err(e) = tmp.write_all(new.as_bytes()) {
            return Err(Error::IO("writing temp", shown.to_path_buf(), e).into());
        }
        if let Err(e) = tmp.as_file().sync_all() {
            return Err(Error::IO("syncing temp", shown.to_path_buf(), e).into());
        }
        if let Some(perms) = perms
            && let Err(e) = tmp.as_file().set_permissions(perms)
        {
            return Err(Error::IO("setting permissions", shown.to_path_buf(), e).into());
        }
        let (_file, tmp_path) = tmp.into_parts();
        let Some(tmp_name) = tmp_path.file_name().map(OsStr::to_os_string) else {
            let e = std::io::Error::other("the temp file has no name");
            return Err(Error::IO("creating temp", shown.to_path_buf(), e).into());
        };
        match beneath::rename_at(dir.as_fd(), &tmp_name, name) {
            // The temp's name is now the file's: nothing is left to remove.
            Ok(()) => {
                let _ = tmp_path.keep();
                Ok(())
            }
            // Dropping `tmp_path` removes the temp.
            Err(e) => Err(Error::IO("replacing", shown.to_path_buf(), e).into()),
        }
    }

    /// Takes the exclusive lock for the canonical `path`, saying so on
    /// stderr before it waits for another process to release it.
    ///
    /// The lock is a `flock` on the directory that holds `path`, so every
    /// process that edits the file shares it, whatever its `HOME`. Where
    /// the filesystem refuses a `flock` on a directory (NFS answers
    /// `EBADF`), the lock falls back to a file in `lock_dir`, named by a
    /// hash of `path`. `None` means neither lock can be had: it warns once
    /// and the caller edits unlocked. A wait longer than `timeout` fails,
    /// so a stuck holder cannot block an edit forever.
    fn lock_for(
        lock_dir: Option<&Path>,
        path: &Path,
        timeout: Duration,
    ) -> Result<Option<std::fs::File>, Error> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        match std::fs::File::open(parent) {
            Ok(dir) => match Self::wait_for_directory_lock(&dir, path, timeout) {
                Ok(()) => return Ok(Some(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    return Err(Error::IO("locking", path.to_path_buf(), e));
                }
                Err(e) => tracing::debug!(
                    "cannot lock directory {} ({e}); using the state-directory lock",
                    parent.display()
                ),
            },
            Err(e) => tracing::debug!(
                "cannot open directory {} ({e}); using the state-directory lock",
                parent.display()
            ),
        }
        Self::state_dir_lock(lock_dir, path, timeout)
    }

    /// The fallback lock of [`File::lock_for`]: a file in `lock_dir`, named
    /// by a hash of `path`, for a filesystem that refuses a `flock` on a
    /// directory. `None` means it cannot be had either: it warns once and
    /// the caller edits unlocked.
    fn state_dir_lock(
        lock_dir: Option<&Path>,
        path: &Path,
        timeout: Duration,
    ) -> Result<Option<std::fs::File>, Error> {
        let Some(lock_dir) = lock_dir else {
            tracing::warn!(
                "cannot find the Minimal state directory (is HOME set?); editing {} without \
                 the lock",
                path.display()
            );
            return Ok(None);
        };
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(path.as_os_str().as_bytes());
        let name: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        let lock_path = lock_dir.join(format!("{name}.lock"));

        if let Err(e) = std::fs::create_dir_all(lock_dir) {
            tracing::warn!(
                "cannot create lock directory {} ({e}); editing {} without the lock",
                lock_dir.display(),
                path.display()
            );
            return Ok(None);
        }
        let file = match std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
        {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(
                    "cannot open lock {} ({e}); editing {} without the lock",
                    lock_path.display(),
                    path.display()
                );
                return Ok(None);
            }
        };

        match Self::wait_for_lock(&file, path, timeout) {
            Ok(()) => Ok(Some(file)),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                Err(Error::IO("locking", path.to_path_buf(), e))
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EBADF | libc::ENOLCK | libc::EOPNOTSUPP | libc::ENOSYS)
                ) || e.raw_os_error() == Some(libc::ENOTSUP) =>
            {
                tracing::warn!(
                    "cannot lock {} ({e}); editing {} without the lock",
                    lock_path.display(),
                    path.display()
                );
                Ok(None)
            }
            Err(e) => Err(Error::IO("locking", lock_path, e)),
        }
    }

    /// [`File::wait_for_lock`] on the directory that holds `path`. Tests can
    /// make it fail with `EBADF`, as NFS does, through
    /// `tests::REFUSE_DIRECTORY_FLOCK`, to reach the state-directory lock.
    fn wait_for_directory_lock(
        dir: &std::fs::File,
        path: &Path,
        timeout: Duration,
    ) -> std::io::Result<()> {
        #[cfg(test)]
        if tests::REFUSE_DIRECTORY_FLOCK.get() {
            return Err(std::io::Error::from_raw_os_error(libc::EBADF));
        }
        Self::wait_for_lock(dir, path, timeout)
    }

    /// Takes `file`'s exclusive `flock`, polling with backoff. It says once
    /// on stderr that it waits for `path`, and gives up with
    /// [`std::io::ErrorKind::TimedOut`] after `timeout`.
    fn wait_for_lock(file: &std::fs::File, path: &Path, timeout: Duration) -> std::io::Result<()> {
        let deadline = Instant::now() + timeout;
        let mut backoff = Duration::from_millis(10);
        let mut said = false;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(()),
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(e)) => return Err(e),
            }
            if !said {
                eprintln!(
                    "waiting for another command to finish editing {}",
                    path.display()
                );
                said = true;
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "another command kept this file locked for {}s. It may be run by \
                         another user. Stop that command and run this one again, or set \
                         {MFILE_LOCK_TIMEOUT_ENV} to wait longer",
                        timeout.as_secs()
                    ),
                ));
            }
            std::thread::sleep(backoff.min(deadline - now));
            backoff = (backoff * 2).min(Duration::from_secs(1));
        }
    }

    // Creates a synthetic minimal file not backed on the filesystem.
    //
    // DO NOT USE unless you know what you are doing.
    pub fn synthetic(upstream: LinkConfig) -> Self {
        Self {
            upstream: Some(Upstream {
                link: upstream,
                sideloads: vec![],
            }),
            ..Default::default()
        }
    }

    /// Each `profile` that a table other than a task's own sets, with the
    /// table as a warning names it, in file order of the tables: the
    /// session defaults, a `[sessions.<name>]` entry, a `[boxes.<name>]`
    /// entry that is no task, a `[defaults.<type>]` table and a Box Type's
    /// `defaults`. A task's own `profile` and `[defaults]`'s are warned of
    /// with their own text.
    fn untasked_profiles(&self) -> Vec<(String, String)> {
        let profile = |t: &toml::Table| {
            t.get("profile")
                .and_then(toml::Value::as_str)
                .map(str::to_owned)
        };
        let mut found = Vec::new();
        if let Some(p) = self
            .session
            .as_ref()
            .and_then(|s| s.extra.get("profile"))
            .and_then(toml::Value::as_str)
        {
            found.push(("defaults.session".to_owned(), p.to_owned()));
        }
        for (key, label) in [("sessions", "sessions"), ("boxes", "boxes")] {
            let Some(entries) = self.extra.get(key).and_then(toml::Value::as_table) else {
                continue;
            };
            for (name, body) in entries {
                if key == "boxes"
                    && (self.box_tasks.contains_key(name)
                        || self.box_task_refusals.contains_key(name))
                {
                    continue;
                }
                if let Some(p) = body.as_table().and_then(profile) {
                    found.push((format!("{label}.{name}"), p));
                }
            }
        }
        for (name, body) in &self.defaults.extra {
            if let Some(p) = body.as_table().and_then(profile) {
                found.push((format!("defaults.{name}"), p));
            }
        }
        if let Some(types) = self
            .extra
            .get(BOX_TYPES_TABLE)
            .and_then(toml::Value::as_table)
        {
            for (name, ty) in types {
                if let Some(p) = ty
                    .get("defaults")
                    .and_then(toml::Value::as_table)
                    .and_then(profile)
                {
                    found.push((format!("{BOX_TYPES_TABLE}.{name}.defaults"), p));
                }
            }
        }
        found
    }

    /// The tables the file wrote its session settings in, as a warning
    /// names them: `[defaults.session]`, the legacy `[session]`, or both
    /// when the file writes both.
    fn session_tables(&self) -> &'static str {
        if self.session_tables.is_empty() {
            "[session]"
        } else {
            self.session_tables
        }
    }

    /// The warnings about the fields this version does not read, each as the
    /// line the person sees: `warning: …`, and a last `help:` line when a
    /// field is unknown. It prints nothing, and logs each line at debug.
    fn unknown_field_warnings(&self) -> Vec<String> {
        // A warning names the file it is about. A command can load a file
        // the user did not write (`min init` reads a fetched checkout), so a
        // bare `minimal.toml` would point at the wrong file.
        // One form for every command: the absolute path, whether the
        // command loaded the file by a relative path (`./minimal.toml`) or
        // by its full path.
        let shown = self.mfile_path.as_ref().map_or_else(
            || MFILE_NAME.to_owned(),
            |p| {
                std::path::absolute(p)
                    .unwrap_or_else(|_| p.clone())
                    .display()
                    .to_string()
            },
        );

        let mut lines: Vec<String> = Vec::new();
        let mut warn = |line: String| lines.push(format!("warning: {line}"));
        let mut was_unknown_fields = false;
        if !self.extra.is_empty() {
            // BEP-037: a project cannot set secret-store rules. The table is
            // ignored with its own warning, not the generic unknown-field one.
            if self.extra.contains_key(boxes::core::bep::STORE_RULES_TABLE) {
                warn(boxes::core::bep::PROJECT_STORE_RULES_IGNORED.to_owned());
            }
            // BEP-106: a project cannot approve its own credential. The
            // table is ignored with its own warning.
            if self
                .extra
                .contains_key(boxes::credential_rules::CREDENTIAL_RULES_TABLE)
            {
                warn(boxes::credential_rules::PROJECT_CREDENTIAL_RULES_IGNORED.to_owned());
            }
            // NET-159: a project cannot open host ports to its boxes. The
            // table is ignored with its own warning, as the store rules are.
            if self
                .extra
                .contains_key(boxes::core::egress::HOST_EXPOSURES_TABLE)
            {
                warn(boxes::core::egress::PROJECT_HOST_EXPOSURES_IGNORED.to_owned());
            }
            let mut unknown = Vec::new();
            let mut keys: Vec<&String> = self.extra.keys().collect();
            keys.sort_unstable();
            for key in keys.into_iter().filter(|key| {
                key.as_str() != boxes::core::bep::STORE_RULES_TABLE
                    && key.as_str() != boxes::credential_rules::CREDENTIAL_RULES_TABLE
                    && key.as_str() != boxes::core::egress::HOST_EXPOSURES_TABLE
                    // The entry tables and the project's Box Types are read
                    // by `entry` and `expand`, not by this struct.
                    && !entry::EntryTable::ALL.iter().any(|t| t.key() == key.as_str())
                    && key.as_str() != BOX_TYPES_TABLE
            }) {
                // A key that is valid at another nesting level is not really
                // unknown; point at the correct path instead of the generic
                // upgrade hint, which cannot fix it.
                match misplaced_top_level_key(key) {
                    Some(correct) => warn(format!(
                        "{key} is unknown at the top level of {shown}; did you mean {correct}?"
                    )),
                    None => unknown.push(key.clone()),
                }
            }
            // A key this release does not know at the top level is a typo
            // or a table out of place far more often than a key from a
            // newer release, so it gets no upgrade hint.
            if !unknown.is_empty() {
                warn(unknown_keys_line(&shown, None, &unknown));
            }
        }
        // BOX-048: `[defaults]` also holds box settings for every entry, and
        // a `[defaults.<type>]` table for a built-in or project Box Type.
        // Expansion reads both and refuses a bad one (BOX-066).
        let project_types: HashSet<&str> = self
            .extra
            .get(BOX_TYPES_TABLE)
            .and_then(toml::Value::as_table)
            .map(|t| t.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let mut unknown_defaults: Vec<&str> = self
            .defaults
            .extra
            .iter()
            .filter(|(key, value)| {
                let type_defaults = value.is_table()
                    && (expand::BUILTIN_BOX_TYPES.contains(&key.as_str())
                        || project_types.contains(key.as_str()));
                !type_defaults
                    && !expand::is_spec_key(key)
                    && !expand::RETIRED_VAR_KEYS.contains(&key.as_str())
                    && key.as_str() != expand::INFRASTRUCTURE_CAS_KEY
            })
            .map(|(key, _)| key.as_str())
            .collect();
        unknown_defaults.sort_unstable();
        if !unknown_defaults.is_empty() {
            warn(unknown_keys_line(
                &shown,
                Some("[defaults]"),
                &unknown_defaults,
            ));
            was_unknown_fields = true;
        }
        if let Some(p) = &self.defaults.profile {
            warn(format!(
                "[defaults]profile = \"{p}\" defined, but profiles were removed in 0.5.1; move its packages to each task's [tasks.<name>] packages (or [stack] build_packages / runtime_packages, which apply to every task)"
            ));
        }
        if let Some(stack) = &self.stack
            && !stack.extra.is_empty()
        {
            warn(unknown_keys_line(
                &shown,
                Some("[stack]"),
                &stack.extra.keys().map(String::as_str).collect::<Vec<_>>(),
            ));
            was_unknown_fields = true;
        }
        if let Some(project) = &self.project
            && !project.extra.is_empty()
        {
            let mut keys: Vec<&str> = project.extra.keys().map(String::as_str).collect();
            keys.sort_unstable();
            warn(unknown_keys_line(&shown, Some("[project]"), &keys));
            was_unknown_fields = true;
        }
        if let Some(session) = &self.session
            && !session.extra.is_empty()
        {
            if session
                .extra
                .contains_key(boxes::core::bep::STORE_RULES_TABLE)
            {
                warn(boxes::core::bep::PROJECT_STORE_RULES_IGNORED.to_owned());
            }
            let unknown: Vec<&str> = unknown_entry_keys(&session.extra)
                .into_iter()
                .filter(|key| *key != boxes::core::bep::STORE_RULES_TABLE)
                .collect();
            if !unknown.is_empty() {
                warn(unknown_keys_line(
                    &shown,
                    Some(self.session_tables()),
                    &unknown,
                ));
                was_unknown_fields = true;
            }
        }

        for (task_name, task) in self.iter_tasks() {
            let unknown = unknown_entry_keys(&task.extra);
            if !unknown.is_empty() {
                warn(unknown_keys_line(
                    &shown,
                    Some(&format!("[{}.{task_name}]", self.task_table(task_name))),
                    &unknown,
                ));
                was_unknown_fields = true;
            }
            if let Some(p) = &task.profile {
                warn(format!(
                    "[{table}.{task_name}]profile = \"{p}\" defined, but profiles were removed in 0.5.1; move its packages to [{table}.{task_name}] packages",
                    table = self.task_table(task_name),
                ));
            }
        }
        // #4081: 0.8 starts a box from a table that sets `profile`, and
        // warns of it, wherever the table is.
        for (table, p) in self.untasked_profiles() {
            warn(format!(
                "[{table}]profile = \"{p}\" defined, but profiles were removed in 0.5.1; move its packages to [{table}] packages"
            ));
        }
        for (output_name, output) in &self.outputs {
            if !output.extra.is_empty() {
                warn(unknown_keys_line(
                    &shown,
                    Some(&format!("[outputs.{output_name}]")),
                    &output.extra.keys().map(String::as_str).collect::<Vec<_>>(),
                ));
                was_unknown_fields = true;
            }
        }

        if was_unknown_fields {
            lines.push(format!("help: {NEWER_RELEASE_HELP}"));
        }
        for line in &lines {
            tracing::debug!(file = %shown, "{line}");
        }
        lines
    }

    /// The project name (BOX-214): `[project] name` where the file declares
    /// it, else the name of the project root directory converted as
    /// BOX-215 states, else `box` for a file not loaded from disk.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidProjectName`] when `[project] name` is not a
    /// DNS label (BOX-216). The declared name is never converted.
    pub fn project_name(&self) -> Result<String, Error> {
        if let Some(name) = self.declared_project_name()? {
            return Ok(name.to_string());
        }
        // A root reached through `..` or `.` has no file name of its own, so
        // it is resolved first: from `/work/web/sub`, `..` names `web`.
        let root = self
            .repo_path()
            .map(|path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
        Ok(root.as_deref().and_then(Path::file_name).map_or_else(
            || boxes::box_name::NO_PROJECT_NAME.to_string(),
            |dir| boxes::box_name::project_name_from_dir_bytes(dir.as_encoded_bytes()),
        ))
    }

    /// `[project] name` when the file declares it, refused when it is not a
    /// DNS label (BOX-216).
    fn declared_project_name(&self) -> Result<Option<&str>, Error> {
        let Some(name) = self.project.as_ref().and_then(|p| p.name.as_deref()) else {
            return Ok(None);
        };
        if !boxes::box_name::is_dns_label(name) {
            return Err(Error::InvalidProjectName {
                value: name.to_string(),
            });
        }
        Ok(Some(name))
    }

    /// Returns the path to the directory where the minimal file is located.
    pub fn dir_path(&self) -> Option<&Path> {
        match &self.mfile_path {
            None => None,
            Some(fname) => fname.parent(),
        }
    }
    /// Returns the path to the minimal file.
    pub fn file_path(&self) -> Option<&PathBuf> {
        self.mfile_path.as_ref()
    }
    /// Returns the layout this minimal file was on disk.
    pub fn layout(&self) -> Option<&Layout> {
        self.layout.as_ref()
    }
    /// Returns the path to the 'repo root', based on the detected layout when the minimal file was read from disk.
    pub fn repo_path(&self) -> Option<&Path> {
        match self.layout {
            None => None,
            Some(Layout::Root) => self.dir_path(),
            Some(Layout::DotMinimal) => self.dir_path().and_then(|p| p.parent()),
        }
    }

    /// Returns the task of the given name, if one exists. Default settings for unset fields such as profile have
    /// been applied to the returned object.
    ///
    /// The returned task will not have had any string interpolations applied.
    pub fn task(&self, name: &str) -> Option<Task> {
        self.tasks
            .get(name)
            .or_else(|| self.box_tasks.get(name))
            .map(|t| {
                let mut task = t.clone();
                self.hydrate_task_defaults(&mut task);
                task
            })
    }

    /// Iterates the tasks defined in the minimal file, in name order: the
    /// `[tasks.<name>]` entries and the `[boxes.<name>]` entries whose
    /// type's built-in root is `task`, or `box` with an action key.
    pub fn iter_tasks(&self) -> impl Iterator<Item = (&String, &Task)> {
        let mut tasks: Vec<(&String, &Task)> =
            self.tasks.iter().chain(self.box_tasks.iter()).collect();
        tasks.sort_unstable_by_key(|(name, _)| *name);
        tasks.into_iter()
    }

    /// Why the `[boxes.<name>]` entry `name`, whose type's built-in root is
    /// `task`, or `box` with an action key, is no task: it sets no action
    /// key, sets the removed `cmdcmd`, or does not read as a task. `None`
    /// for any other name.
    #[must_use]
    pub fn task_entry_refusal(&self, name: &str) -> Option<Error> {
        let source = match self.box_task_refusals.get(name)? {
            BoxTaskRefusal::NoAction => None,
            BoxTaskRefusal::RemovedCmdCmd => {
                return Some(removed_cmdcmd(entry::EntryTable::Boxes.key(), name));
            }
            BoxTaskRefusal::Unreadable(error) => Some(error.clone()),
        };
        Some(Error::BoxTaskEntry {
            name: name.to_owned(),
            source,
        })
    }

    /// Whether `name` is a `[boxes.<name>]` entry of the type `box` that
    /// sets an action key. Its box runs through `min box run`, never `min
    /// task run` (BOX-160).
    #[must_use]
    pub fn runs_as_box(&self, name: &str) -> bool {
        self.box_runs.contains(name)
    }

    /// The entry table that declares task `name`: `boxes` for a
    /// `[boxes.<name>]` task entry, else `tasks`.
    fn task_table(&self, name: &str) -> &'static str {
        if self.box_tasks.contains_key(name) {
            entry::EntryTable::Boxes.key()
        } else {
            entry::EntryTable::Tasks.key()
        }
    }

    /// Applies additional settings to hydrate a task, namely:
    ///  - default profile if set (and not set on the task)
    ///  - default state_key if set (and not set on the task): `[defaults.task]`'s,
    ///    else `[defaults]`'s
    ///  - additional build_packages & runtime_packages set on the stack
    ///  - repo-wide `[params]` as args, unless the task declares an arg of the same name
    ///
    /// The returned task will not have had any string interpolations applied.
    pub fn hydrate_task_defaults(&self, task: &mut Task) {
        if let Some(params) = &self.params {
            for (name, spec) in &params.0 {
                task.args
                    .0
                    .entry(name.clone())
                    .or_insert_with(|| spec.clone());
            }
        }
        if let Some(default_profile) = &self.defaults.profile
            && task.profile.is_none()
        {
            task.profile = Some(default_profile.clone());
        }
        if let Some(default_state_key) = self
            .defaults
            .task_state_key
            .as_ref()
            .or(self.defaults.state_key.as_ref())
            && task.state_key.is_none()
        {
            task.state_key = Some(default_state_key.clone());
        }
        if let Some(stack) = &self.stack {
            task.packages.extend(
                stack
                    .build_packages
                    .iter()
                    .chain(stack.runtime_packages.iter())
                    .filter(|p| !task.packages.contains(p))
                    .cloned()
                    .collect::<Vec<_>>(),
            );
        }
    }

    /// Encodes a path component for use in a flat directory name.
    ///
    /// Escapes `-` as `--` so that `-` can be used as a component separator.
    /// Non-UTF8 bytes are preserved as-is.
    fn encode_component(s: &OsStr) -> OsString {
        let mut out = Vec::with_capacity(s.len());
        for &b in s.as_bytes() {
            if b == b'-' {
                out.push(b'-');
            }
            out.push(b);
        }
        OsString::from_vec(out)
    }

    /// Validates a state key or state-dir name for use under the state base.
    ///
    /// The value is joined onto the state base as a single directory
    /// component, so it must be exactly one component: non-empty, free of
    /// `/` and NUL, and neither `.` nor `..`.
    pub fn validate_state_component(component: &str) -> Result<(), String> {
        if component.is_empty() {
            Err("it is empty".to_string())
        } else if component.contains('/') {
            Err("it contains '/'".to_string())
        } else if component.contains('\0') {
            Err("it contains a NUL byte".to_string())
        } else if component == "." {
            Err("it names the current directory".to_string())
        } else if component == ".." {
            Err("it names the parent directory".to_string())
        } else {
            Ok(())
        }
    }

    /// Encodes a path component for [`Self::state_dir_under`]'s flat
    /// directory name, injectively: `-` becomes `%2D` and `%` becomes `%25`,
    /// so a `-` in the result is always a separator. [`Self::encode_component`]
    /// is not injective across separators (`a-`,`b` and `a`,`-b` both give
    /// `a---b`); it stays as it is so native `state_dir` keeps its names.
    /// Non-UTF8 bytes are preserved as-is.
    fn encode_component_escaped(s: &OsStr) -> OsString {
        let mut out = Vec::with_capacity(s.len());
        for &b in s.as_bytes() {
            match b {
                b'-' => out.extend_from_slice(b"%2D"),
                b'%' => out.extend_from_slice(b"%25"),
                _ => out.push(b),
            }
        }
        OsString::from_vec(out)
    }

    /// Helper method for state_dir to simplify unit testing
    fn state_dir_from_path<P: AsRef<Path>>(
        state_key: &str,
        env_base_dir: P,
        home_dir: Option<&Path>,
        mfile_dir: &Path,
    ) -> Result<PathBuf, String> {
        Self::state_dir_encoded(
            state_key,
            env_base_dir,
            home_dir,
            mfile_dir,
            Self::encode_component,
            None,
        )
    }

    /// [`Self::state_dir_from_path`] with the component encoder chosen, and
    /// what a `..` component becomes: `None` drops it, as the native names
    /// always have; `Some(text)` keeps it as `text`, so that two paths that
    /// differ only by a `..` get two directories.
    fn state_dir_encoded<P: AsRef<Path>>(
        state_key: &str,
        env_base_dir: P,
        home_dir: Option<&Path>,
        mfile_dir: &Path,
        encode: fn(&OsStr) -> OsString,
        parent_dir: Option<&str>,
    ) -> Result<PathBuf, String> {
        let (start_marker, components) = home_dir
            .map(|home| mfile_dir.strip_prefix(home))
            .and_then(|r| r.ok())
            .map(|p| ('~', p.components()))
            .unwrap_or_else(|| ('-', mfile_dir.components()));

        let mut tail = OsString::new();
        for (i, c) in components
            .filter_map(|c| match c {
                Component::Normal(s) => Some(encode(s)),
                Component::ParentDir => parent_dir.map(OsString::from),
                _ => None,
            })
            .enumerate()
        {
            if i > 0 {
                tail.push("-");
            }
            tail.push(&c);
        }

        let mut dir_name = OsString::from(start_marker.to_string());
        dir_name.push(&tail);
        Self::validate_state_component(state_key)?;

        let state_base = env_base_dir.as_ref();
        let joined = state_base.join(&dir_name).join(state_key);
        // The state key is one component, so `joined` can only leave the
        // state base through a symlink planted in an existing component.
        // Resolve the deepest existing prefix of `joined` and require its
        // canonical form to stay under the canonical state base, so a
        // symlinked parent cannot redirect a not-yet-created state
        // directory outside the base. A state base that does not exist
        // yet has no entries, so nothing on the path can be a planted
        // symlink and the path is accepted as it stands.
        let canonical_base = match state_base.canonicalize() {
            Ok(canonical) => canonical,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && state_base.symlink_metadata().is_err() =>
            {
                return Ok(joined);
            }
            Err(e) => {
                return Err(format!(
                    "cannot resolve the state base {}: {e}",
                    state_base.display()
                ));
            }
        };
        let mut existing = joined.clone();
        loop {
            match existing.canonicalize() {
                Ok(canonical) => {
                    if !canonical.starts_with(&canonical_base) {
                        return Err(format!(
                            "resolves to {}, which is outside the state base {}",
                            canonical.display(),
                            canonical_base.display()
                        ));
                    }
                    break;
                }
                // An entry that exists but resolves nowhere is a dangling
                // symlink: where it points cannot be checked, so refuse
                // the state key instead of creating a directory through
                // it. Any other resolution error is refused for the same
                // reason.
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        && existing.symlink_metadata().is_err() =>
                {
                    if !existing.pop() {
                        return Err(format!(
                            "cannot resolve {} under the state base {}: {e}",
                            joined.display(),
                            canonical_base.display()
                        ));
                    }
                }
                Err(e) => {
                    return Err(format!(
                        "cannot resolve {} under the state base {}: {e}",
                        joined.display(),
                        canonical_base.display()
                    ));
                }
            }
        }
        Ok(joined)
    }

    /// Returns the path to a durable state directory for this project.
    ///
    /// The directory is derived from the path to the project's `minimal.toml`,
    /// encoded into a single flat directory name under `env_base_dir`:
    ///
    /// - Path components are joined with `-`, with literal `-` escaped as `--`.
    /// - Paths under the user's home directory are prefixed with `~`.
    /// - All other paths are prefixed with `-`.
    ///
    /// For example, `~/src/my-project` with state key `"env"` becomes:
    ///   `<env_base_dir>/~src-my--project/env`
    ///
    /// The state key must be a single path component (see
    /// [`File::validate_state_component`]); the returned path is guaranteed to
    /// stay under `env_base_dir` even when earlier state directories were
    /// replaced with symlinks.
    ///
    /// Returns `Ok(None)` if the location of the minimal file on disk is not
    /// known. Returns the path to the durable state directory for the given
    /// key.
    ///
    /// None is returned if the location of the minimal file on disk is not known.
    pub fn state_dir<P: AsRef<Path>>(
        &self,
        state_key: &str,
        env_base_dir: P,
    ) -> Result<Option<PathBuf>, String> {
        self.dir_path()
            .map(|mfile_dir| {
                Self::state_dir_from_path(
                    state_key,
                    env_base_dir,
                    env::home_dir().as_deref(),
                    mfile_dir,
                )
            })
            .transpose()
    }

    /// Returns the path to the durable state directory for the given key,
    /// keyed on `project_dir` instead of where this minimal file sits on disk.
    ///
    /// For a daemon that reads every box's project from a tree laid out
    /// afresh each session, native or VM, whose path changes every time, so
    /// the caller supplies the stable host path. The `~` prefix is never
    /// used: the host's home is not this machine's. Components are encoded
    /// with [`Self::encode_component_escaped`], so two project paths never
    /// share a directory.
    ///
    /// The state key must be a single path component, and the returned path
    /// stays under `env_base_dir`, as for [`Self::state_dir`].
    pub fn state_dir_under<P: AsRef<Path>>(
        &self,
        state_key: &str,
        env_base_dir: P,
        project_dir: &Path,
    ) -> Result<PathBuf, String> {
        Self::state_dir_encoded(
            state_key,
            env_base_dir,
            None,
            project_dir,
            Self::encode_component_escaped,
            // A `..` the caller did not resolve stays in the key, escaped
            // like a name would be, so `/work/a/../b` and `/work/b` differ.
            Some("%2E%2E"),
        )
    }

    /// Resolves how the remote-cache reader should locate its index:
    /// `[cache] index_source` (or `override_mode`, which wins when set —
    /// typically an environment variable) applied to the upstream pin.
    ///
    /// `auto`, the default, selects the upstream pin's per-commit snapshot
    /// with root fallback, degrading to the root index when there is no git
    /// upstream or no locked commit.
    pub fn cache_config(
        &self,
        override_mode: Option<IndexSourceMode>,
    ) -> Result<CacheConfig, String> {
        let mode = override_mode
            .or(self.cache.index_source)
            .unwrap_or(IndexSourceMode::Auto);

        let snapshot = self.upstream.as_ref().and_then(|u| match &u.link {
            LinkConfig::Git {
                repo,
                locked_commit: Some(commit),
                ..
            } => Some(commit_index_object(repo, commit)),
            _ => None,
        });

        match (mode, snapshot) {
            (IndexSourceMode::Root, _) => Ok(CacheConfig::GlobalIndex),
            (IndexSourceMode::Auto, Some(_)) => {
                // Pinned auto: the full per-link chain. `snapshot` above
                // proves the upstream pin exists; rebuild both objects per
                // link here (closure first — the curated catalog).
                let u = self.upstream.as_ref().expect("pinned auto has an upstream");
                let LinkConfig::Git {
                    repo,
                    locked_commit: Some(commit),
                    ..
                } = &u.link
                else {
                    unreachable!("snapshot presence implies a locked git upstream");
                };
                let sideloads = u
                    .sideloads()
                    .iter()
                    .filter_map(|sl| match sl.link() {
                        LinkConfig::Git {
                            repo,
                            locked_commit: Some(commit),
                            ..
                        } => Some(ChainLink {
                            closure: commit_closure_object(repo, commit),
                            snapshot: commit_index_object(repo, commit),
                        }),
                        _ => None,
                    })
                    .collect();
                Ok(CacheConfig::AutoChain {
                    upstream: ChainLink {
                        closure: commit_closure_object(repo, commit),
                        snapshot: commit_index_object(repo, commit),
                    },
                    sideloads,
                })
            }
            (IndexSourceMode::Auto, None) => Ok(CacheConfig::GlobalIndex),
            (IndexSourceMode::Pinned, Some(object)) => Ok(CacheConfig::CommitIndexOnly { object }),
            (IndexSourceMode::Pinned, None) => Err(
                "index_source \"pinned\" requires a git upstream with a locked_commit".to_string(),
            ),
            (IndexSourceMode::Closure, _) => {
                let Some(u) = self.upstream.as_ref() else {
                    return Err(
                        "index_source \"closure\" requires a git upstream with a locked_commit"
                            .to_string(),
                    );
                };
                let LinkConfig::Git {
                    repo,
                    locked_commit: Some(commit),
                    ..
                } = &u.link
                else {
                    return Err(
                        "index_source \"closure\" requires a git upstream with a locked_commit"
                            .to_string(),
                    );
                };
                // Sideloads in declaration order; links without a locked
                // commit (or backed by a directory) have no remote presence
                // and contribute nothing.
                let sideloads = u
                    .sideloads()
                    .iter()
                    .filter_map(|s| match s.link() {
                        LinkConfig::Git {
                            repo,
                            locked_commit: Some(commit),
                            ..
                        } => Some(commit_closure_object(repo, commit)),
                        _ => None,
                    })
                    .collect();
                Ok(CacheConfig::CommitClosures {
                    upstream: commit_closure_object(repo, commit),
                    sideloads,
                })
            }
        }
    }
}

/// The descriptor-relative calls behind [`File::edit_exclusively_within`].
#[cfg(target_os = "linux")]
mod beneath {
    use std::ffi::{CString, OsStr};
    use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};

    // From <linux/openat2.h>.
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_BENEATH: u64 = 0x08;

    /// `struct open_how` of `openat2(2)`. libc's `open_how` is
    /// `non_exhaustive`, so it cannot be built outside libc.
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    /// The flags a directory is opened with: readable, so it can be
    /// `flock`ed (an `O_PATH` descriptor cannot be).
    pub(super) const DIR_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY;

    fn c_path(path: &OsStr) -> std::io::Result<CString> {
        CString::new(path.as_bytes()).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
    }

    fn owned(fd: libc::c_int) -> std::io::Result<OwnedFd> {
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a descriptor the kernel just returned to us, and
        // nothing else owns it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Opens the trusted directory `root` as an `O_PATH` anchor.
    pub(super) fn open_root(root: &Path) -> std::io::Result<OwnedFd> {
        let c = c_path(root.as_os_str())?;
        // SAFETY: `c` is a NUL-terminated string that outlives the call.
        owned(unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })
    }

    /// Opens `rel` (empty means `dir` itself) beneath `dir` with
    /// `openat2(2)`: the kernel refuses with `EXDEV` a `..` or a symlink
    /// that leaves `dir`, and with `ELOOP` a magic link (`/proc/.../fd/N`).
    pub(super) fn open_beneath(
        dir: BorrowedFd<'_>,
        rel: &Path,
        flags: libc::c_int,
    ) -> std::io::Result<OwnedFd> {
        let rel = if rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            rel
        };
        let c = c_path(rel.as_os_str())?;
        let how = OpenHow {
            flags: u64::from((flags | libc::O_CLOEXEC).cast_unsigned()),
            mode: 0,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
        };
        // The kernel answers EAGAIN when a rename elsewhere raced the
        // lookup; it asks for a retry.
        let mut tries = 0;
        loop {
            // SAFETY: `c` and `how` outlive the call, and the size passed is
            // the size of `how`, the layout of `struct open_how`.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    dir.as_raw_fd(),
                    c.as_ptr(),
                    &raw const how,
                    std::mem::size_of::<OpenHow>(),
                )
            };
            let fd = libc::c_int::try_from(fd).unwrap_or(-1);
            match owned(fd) {
                Err(e) if e.raw_os_error() == Some(libc::EAGAIN) && tries < 16 => tries += 1,
                other => return other,
            }
        }
    }

    /// Whether an [`open_beneath`] error means the name leads out of the
    /// directory, or through a magic link.
    pub(super) fn escaped(e: &std::io::Error) -> bool {
        matches!(e.raw_os_error(), Some(libc::EXDEV | libc::ELOOP))
    }

    /// Whether `name` in `dir` is a symlink, without following it.
    /// A name that does not exist is not one.
    pub(super) fn is_symlink_at(dir: BorrowedFd<'_>, name: &OsStr) -> std::io::Result<bool> {
        Ok(mode_at(dir, name)?.is_some_and(|mode| (mode & libc::S_IFMT) == libc::S_IFLNK))
    }

    /// The `st_mode` of `name` in `dir`, without following a link there and
    /// without opening it: `None` if there is no such name.
    pub(super) fn mode_at(
        dir: BorrowedFd<'_>,
        name: &OsStr,
    ) -> std::io::Result<Option<libc::mode_t>> {
        let c = c_path(name)?;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `c` outlives the call and `st` is a writable `stat`.
        let r = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                c.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r != 0 {
            let e = std::io::Error::last_os_error();
            return if e.raw_os_error() == Some(libc::ENOENT) {
                Ok(None)
            } else {
                Err(e)
            };
        }
        // SAFETY: `fstatat` returned 0, so it filled `st`.
        let st = unsafe { st.assume_init() };
        Ok(Some(st.st_mode))
    }

    /// Opens `name` in `dir` without following a link there (`ELOOP`), and
    /// without blocking on a FIFO.
    pub(super) fn open_at(
        dir: BorrowedFd<'_>,
        name: &OsStr,
        flags: libc::c_int,
    ) -> std::io::Result<OwnedFd> {
        let c = c_path(name)?;
        let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
        // SAFETY: `c` is a NUL-terminated string that outlives the call.
        owned(unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags) })
    }

    /// Renames `from` to `to`, both in `dir`. A link at `to` is replaced,
    /// never followed.
    pub(super) fn rename_at(dir: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> std::io::Result<()> {
        let from = c_path(from)?;
        let to = c_path(to)?;
        // SAFETY: both strings are NUL-terminated and outlive the call.
        let r =
            unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// The path the kernel resolved `fd` to.
    pub(super) fn fd_path(fd: BorrowedFd<'_>) -> std::io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
    }
}

#[cfg(test)]
mod tests {
    use crate::tasks::TaskAction;

    use super::*;

    // #4006 review: a task whose only 0.7 key sets a name no release takes
    // beside a valid one prints no hint, and the load still reads the
    // folded document, so the valid name stays one of its variables.
    #[test]
    fn a_var_key_without_a_hint_still_folds_its_valid_names() {
        // A 0.8 release reads the key; this build's 0.9 refuses it.
        let (file, hints) = File::deserialize_var_keys_at(
            b"[tasks.t]\necho = 'x'\nvars_lenient = [{ name = \"A-B\", value = \"1\" }, \
              { name = \"OK\", value = \"2\" }]\n",
            None,
            "0.8.0",
        )
        .expect("the file loads inside the grace window");
        assert!(hints.is_empty(), "{hints:?}");
        let task = file.tasks.get("t").expect("the task");
        assert!(task.vars.contains_key("OK"), "{:?}", task.vars);
    }
    use indoc::indoc;
    use std::sync::Arc;
    use tempfile::tempdir;

    // BOX-160: a `[boxes.<name>]` entry of the type `box` that sets an
    // action key reads as a task that runs as a box. One with no action
    // key is no task and no refusal.
    #[test]
    fn boxes_typeless_run_entries_read_as_tasks() {
        let file = File::from_toml_bytes(
            b"[boxes.job]\nbash = \"echo hi\"\npty_enabled = false\n\
              [boxes.shell]\npty_enabled = true\n\
              [boxes.check]\ntype = \"task\"\nexec = \"true\"\n",
        )
        .expect("the file reads");
        let names: Vec<&str> = file.iter_tasks().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["check", "job"]);
        assert_eq!(
            file.task("job").expect("a box run entry").action,
            TaskAction::Bash("echo hi".to_owned())
        );
        assert!(file.runs_as_box("job"));
        assert!(!file.runs_as_box("check"));
        assert!(!file.runs_as_box("shell"));
        assert!(file.task("shell").is_none());
        assert!(file.task_entry_refusal("shell").is_none());
    }

    // BOX-046: `box` is a reserved type name, so a project file that
    // declares `[box_types.box]` does not load, with exit 3.
    #[test]
    fn reserved_box_type_name_refused_at_load() {
        let err = File::from_toml_bytes(
            b"[box_types.box]\nextends = \"session\"\n[boxes.web]\ntype = \"box\"\n",
        )
        .expect_err("the reserved name is refused");
        assert_eq!(err.exit_code(), Some(3), "{err}");
        assert_eq!(
            err.to_string(),
            "`[box_types.box]` uses the reserved name `box`. `box` is the type of every \
             `[boxes.<name>]` entry that sets no `type`. Rename `[box_types.box]`. Set `type` \
             to the new name in each entry that has `type = \"box\"`, and `extends` to the new \
             name in each type that has `extends = \"box\"`."
        );
    }

    // BOX-063, BCLI-090: a `[boxes.<name>]` entry whose type's built-in
    // root is `task` is a task, a project Box Type that extends `task`
    // included. A session-rooted entry, an unresolved type and a broken
    // `[box_types]` add none. The file writes no `[tasks]` table for them.
    #[test]
    fn boxes_task_entries_read_as_tasks() {
        let file = File::from_toml_bytes(
            b"[box_types.ci]\nextends = \"task\"\n\
              [box_types.netsess]\nextends = \"session\"\n\
              [boxes.check]\ntype = \"ci\"\nexec = \"make check\"\npackages = [\"make\"]\n\
              [boxes.build]\ntype = \"task\"\nbash = \"true\"\n\
              [boxes.web]\ntype = \"netsess\"\n\
              [boxes.odd]\ntype = \"nope\"\nexec = \"true\"\n\
              [tasks.lint]\necho = \"x\"\n",
        )
        .expect("the file reads");
        let names: Vec<&str> = file.iter_tasks().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["build", "check", "lint"]);
        let check = file.task("check").expect("a task-rooted entry is a task");
        assert_eq!(check.action, TaskAction::exec_from_str("make check"));
        assert_eq!(check.packages, ["make"]);
        assert!(!check.extra.contains_key("type"), "{:?}", check.extra);
        assert!(file.task("web").is_none());
        assert!(file.task("odd").is_none());
        file.validate().expect("the file validates");
        let written = toml::to_string(&file).expect("the file serializes");
        assert!(!written.contains("[tasks.check]"), "{written}");
        assert!(!written.contains("[tasks.build]"), "{written}");

        // A broken `[box_types]` gives a project type's entry no task.
        let file = File::from_toml_bytes(
            b"[box_types.ci]\nextends = \"ci\"\n\
              [boxes.check]\ntype = \"ci\"\nexec = \"true\"\n\
              [boxes.build]\ntype = \"task\"\nexec = \"true\"\n",
        )
        .expect("the file reads");
        assert!(file.task("check").is_none());
        assert!(
            file.task("build").is_some(),
            "a built-in type still resolves"
        );

        // A task entry that does not read as a task is no task, and the
        // file still loads: `min init <entry> --type task` writes one with
        // no action. Its run refuses it, exit 3.
        for (body, text) in [
            (
                "[box_types.ci]\nextends = \"task\"\n[boxes.check]\ntype = \"ci\"\n",
                "`[boxes.check]` in minimal.toml declares a task, and it sets no action. \
                 Set one of `exec`, `bash` or `echo` in `[boxes.check]`.",
            ),
            (
                "[boxes.check]\ntype = \"task\"\ncmdcmd = [\"./list-steps\"]\n",
                "`[boxes.check]` in minimal.toml sets `cmdcmd`, which is not a box setting. \
                 The `cmdcmd` action was removed. Set the task's command in `exec` or `bash` \
                 of the same table.",
            ),
            (
                "[boxes.check]\ntype = \"task\"\nexec = \"true\"\ninteractive = \"yes\"\n",
                "`[boxes.check]` in minimal.toml declares a task, and it does not read as \
                 one: invalid type: string \"yes\", expected a boolean. Fix the entry.",
            ),
        ] {
            let file = File::from_toml_bytes(body.as_bytes()).expect("the file loads");
            assert!(file.task("check").is_none(), "{body}");
            let err = file
                .task_entry_refusal("check")
                .expect("the entry is refused");
            assert_eq!(err.exit_code(), Some(3), "{err}");
            assert_eq!(err.to_string(), text, "{body}");
            assert!(file.task_entry_refusal("other").is_none());
        }

        // The removed-`profile` warning names the entry's own table.
        let file = File::from_toml_bytes(
            b"[boxes.check]\ntype = \"task\"\nexec = \"true\"\nprofile = \"old\"\n",
        )
        .expect("the file reads");
        let warnings = file.unknown_field_warnings();
        assert!(
            warnings.iter().any(|w| w.contains(
                "[boxes.check]profile = \"old\" defined, but profiles were removed in 0.5.1; \
                 move its packages to [boxes.check] packages"
            )),
            "{warnings:?}"
        );

        // A task check names the entry's own table.
        let file = File::from_toml_bytes(
            b"[boxes.check]\ntype = \"task\"\nexec = \"true\"\ninteractive = true\n",
        )
        .expect("the file reads");
        assert_eq!(
            file.validate()
                .expect_err("an interactive task")
                .to_string(),
            "`[boxes.check]` in minimal.toml sets `interactive = true`, and a task cannot be \
             interactive. Declare the entry as `[sessions.check]` instead."
        );
    }

    // A file that arrives through serde skips `legacy::settle`, where the load
    // checks the session's `network`. `validate` checks it again, so the wire
    // path refuses what the load refuses, with the same error and the same
    // table name. Both tables a session's defaults arrive in are read:
    // `[session]` lands in `File::session`, and `[defaults.session]` stays in
    // `defaults.extra`.
    #[test]
    fn validate_checks_session_network_on_the_wire_path() {
        // A value the box cannot read is a TOML error; a key or a shape the
        // schema refuses is a box setting error, exit 3.
        for (network, refusal, exit) in [
            (
                r#"{ quic443 = "sometimes" }"#,
                "sets `network.quic443`: ",
                None,
            ),
            ("5", "sets `network` to ", Some(3)),
            (
                "{ bogus = 1 }",
                "sets `network.bogus`, which is not a box setting",
                Some(3),
            ),
        ] {
            let src = |table: &str| format!("{table}\nnetwork = {network}\n");
            let load = File::from_toml_bytes(src("[defaults.session]").as_bytes())
                .expect_err(&format!("{network}: the load refuses it"));
            for table in ["[session]", "[defaults.session]"] {
                let wire: File = toml::from_str(&src(table))
                    .unwrap_or_else(|e| panic!("{table} {network}: serde reads it: {e}"));
                let err = wire
                    .validate()
                    .expect_err(&format!("{table} {network}: validate refuses it"));
                assert_eq!(err.exit_code(), exit, "{table} {network}: {err}");
                let text = err.to_string();
                assert!(
                    text.contains(&format!("`{table}` in minimal.toml")) && text.contains(refusal),
                    "{table} {network}: {text}"
                );
                // This release refuses the legacy `[session]` outright, so the
                // load's words for it are those of a release that still reads it.
                let mut settled: File = toml::from_str(&src(table)).expect("serde reads it");
                let settle = crate::legacy::settle(&mut settled, "0.8.0", None)
                    .expect_err(&format!("{table} {network}: settle refuses it"));
                assert_eq!(
                    settle.to_string(),
                    text,
                    "{table} {network}: validate and settle give the same error"
                );
                if table == "[defaults.session]" {
                    assert_eq!(load.to_string(), text, "{network}: the load's error");
                }
            }
        }

        let good = r#"{ mode = "none", quic443 = "block", bep = { steering = "dns" } }"#;
        for table in ["[session]", "[defaults.session]"] {
            let wire: File = toml::from_str(&format!("{table}\nnetwork = {good}\n"))
                .unwrap_or_else(|e| panic!("{table}: serde reads a good network: {e}"));
            wire.validate()
                .unwrap_or_else(|e| panic!("{table}: validate takes a good network: {e}"));
        }
        // Read directly, `[defaults.session]` is where `settle` would find it.
        let wire: File =
            toml::from_str("[defaults.session]\nnetwork = 5\n").expect("serde reads it");
        assert!(wire.session.is_none(), "{:?}", wire.session);
        assert!(wire.defaults.extra["session"].get("network").is_some());
    }

    #[test]
    fn deserialize_smoketest() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [upstream]
            repo = "https://github.com/gominimal/pkgs"
            branch = "main"

            [params]
            str = "string"
            some_enum = {type = "[a,b]", default = "b"}

            [tasks.test]
            state_key = "test"
            patch.dir."~/.claude" = "read-write"
            packages = ["base", "go"]
            exec = "go test ./..."

            [outputs.test]
            type = "oci-image"
            packages = ["bash", "go"]
            entrypoint = "/bin/sh"
            "#
        })
        .unwrap();

        assert_eq!(
            mf,
            File {
                upstream: Some(Upstream {
                    link: LinkConfig::Git {
                        repo: "https://github.com/gominimal/pkgs".to_string(),
                        branch: Some("main".to_string()),
                        locked_commit: None,
                    },
                    sideloads: vec![]
                }),
                params: Some(args::ArgsSpec(HashMap::from([
                    (
                        "str".to_string(),
                        args::ArgSpec {
                            spec: args::ArgSchema::Scalar(args::PrimitiveSpec::String),
                            help: None,
                            default: None,
                        }
                    ),
                    (
                        "some_enum".to_string(),
                        args::ArgSpec {
                            spec: args::ArgSchema::Enum(["a".to_string(), "b".to_string()].into()),
                            help: None,
                            default: Some("b".to_string()),
                        }
                    ),
                ]))),
                defaults: Default::default(),
                stack: None,
                tasks: [(
                    "test".to_string(),
                    Task {
                        state_key: Some("test".to_string()),
                        profile: None,
                        description: None,
                        vars: BTreeMap::new(),
                        patch: EnvPatches {
                            dir: [("~/.claude".to_string(), PatchSetting::ReadWrite)].into(),
                            file: BTreeMap::new()
                        },
                        packages: vec!["base".to_string(), "go".to_string()],
                        action: TaskAction::exec_from_str("go test ./..."),
                        inherit_cwd: false,
                        interactive: false,
                        args: Default::default(),
                        extra: HashMap::new(),
                    }
                )]
                .into(),
                outputs: [(
                    "test".to_string(),
                    Output {
                        kind: OutputKind::OciImage {
                            entrypoint: Some(StrOrList::Single("/bin/sh".to_string())),
                            cmd: None,
                            vars: BTreeMap::new(),
                        },
                        packages: vec!["bash".to_string(), "go".to_string()],
                        arch: None,
                        extra: HashMap::new(),
                    }
                )]
                .into(),
                stdlib: Default::default(),
                cache: Default::default(),
                session: None,
                project: None,
                extra: HashMap::new(),
                mfile_path: None,
                content_hash: None,
                layout: None,
                diagnostics: Vec::new(),
                session_tables: "",
                box_tasks: BTreeMap::new(),
                box_task_refusals: BTreeMap::new(),
                box_runs: BTreeSet::new(),
            }
        )
    }

    #[test]
    fn from_dir_abridged() {
        let dir = tempdir().unwrap();

        // write `minimal.toml`.
        std::fs::write(
            dir.path().join(MFILE_NAME),
            indoc! {
                r#"
            [base]
            repo = "https://github.com/gominimal/pkgs"
            branch = "main"
            "#
            },
        )
        .unwrap();

        // test from `./`, also check if `from` is set
        let mfile = File::from_dir_recursive(dir.path());
        assert!(
            matches!(
                mfile,
                Ok(File {
                    mfile_path: Some(_),
                    layout: Some(Layout::Root),
                    ..
                })
            ),
            "unexpected mfile {:?}",
            mfile
        );
        assert_eq!(mfile.unwrap().dir_path().unwrap(), dir.path());

        std::fs::create_dir(dir.path().join("nested")).unwrap();
        assert!(File::from_dir_recursive(dir.path().join("nested")).is_ok()); // test from `./nested`
    }

    #[test]
    fn from_dir_full() {
        let dir = tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".minimal")).unwrap();

        // write `minimal.toml`.
        std::fs::write(
            dir.path().join(".minimal").join(MFILE_NAME),
            indoc! {
                r#"
            [base]
            repo = "https://github.com/gominimal/pkgs"
            branch = "main"
            "#
            },
        )
        .unwrap();

        // test from `./`, also check if `from` is set
        let mfile = File::from_dir_recursive(dir.path());
        assert!(
            matches!(
                mfile,
                Ok(File {
                    mfile_path: Some(_),
                    layout: Some(Layout::DotMinimal),
                    ..
                })
            ),
            "unexpected mfile {:?}",
            mfile
        );
        assert_eq!(
            mfile.unwrap().dir_path().unwrap(),
            dir.path().join(".minimal")
        );

        std::fs::create_dir(dir.path().join("nested")).unwrap();
        assert!(File::from_dir_recursive(dir.path().join("nested")).is_ok()); // test from `./nested`
    }

    #[test]
    fn env_patches_union() {
        let mut slf: EnvPatches = toml::from_str(indoc! {
            r#"
            dir."slf" = "read-write"
            dir."~/.claude" = "read-write"
            "#
        })
        .unwrap();
        let other = EnvPatches {
            dir: BTreeMap::from_iter([
                ("~/.claude".to_string(), PatchSetting::ReadOnly),
                ("other".to_string(), PatchSetting::ReadOnly),
            ]),
            ..Default::default()
        };

        slf.union(&other);

        assert_eq!(
            slf,
            EnvPatches {
                dir: [
                    ("~/.claude".to_string(), PatchSetting::ReadOnly),
                    ("slf".to_string(), PatchSetting::ReadWrite),
                    ("other".to_string(), PatchSetting::ReadOnly),
                ]
                .into(),
                file: BTreeMap::new()
            }
        );
    }

    /// `~/` expands against the home the caller passes, not the ambient
    /// process's, and absolute paths are left alone. Directories come before
    /// files, each sorted by declared path.
    #[test]
    fn to_fs_mappings_expands_against_the_given_home() {
        let patches = EnvPatches {
            dir: [("~/.claude".to_string(), PatchSetting::ReadWrite)].into(),
            file: [
                ("~/.claude.json".to_string(), PatchSetting::ReadOnly),
                ("/etc/hosts".to_string(), PatchSetting::ReadOnly),
            ]
            .into(),
        };

        let mappings = patches
            .to_fs_mappings(Some(Path::new("/home/dev")))
            .expect("a real home expands");

        assert_eq!(
            mappings
                .iter()
                .map(|m| (m.host_path.as_str(), m.is_file, m.read_only))
                .collect::<Vec<_>>(),
            vec![
                ("/home/dev/.claude", false, false),
                ("/etc/hosts", true, true),
                ("/home/dev/.claude.json", true, true),
            ]
        );
    }

    /// Regression guard for #1204: `minimald` runs as pid 1 inside the guest
    /// with `HOME=/`, and expanding a package-declared `~/.claude.json`
    /// against that used to produce `/.claude.json` — a create against the
    /// guest's read-only rootfs, failing with `EROFS`. Refuse it instead, and
    /// name the path as declared so the caller can point at the package.
    #[test]
    fn to_fs_mappings_refuses_a_root_home() {
        let patches = EnvPatches {
            file: [("~/.claude.json".to_string(), PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };

        let err = patches
            .to_fs_mappings(Some(Path::new("/")))
            .expect_err("`/` is not a home directory");

        assert_eq!(
            err,
            PatchHomeError {
                declared: "~/.claude.json".to_string(),
                home: HomeUnusable::NotAHome(PathBuf::from("/")),
            }
        );
        assert!(
            err.to_string().contains("~/.claude.json"),
            "the error must name the unexpanded path, got {err}"
        );
    }

    /// Every spelling of the filesystem root is refused, not just the literal
    /// `"/"`. A string-exact guard let `//` and `/.` through — both are
    /// absolute, both compare unequal to `"/"`, and both then expanded
    /// `~/.claude.json` right back to `/.claude.json`, reproducing #1204 with
    /// a `HOME` a shell or a `WORKDIR /` image could plausibly set.
    #[test]
    fn to_fs_mappings_refuses_every_spelling_of_root() {
        let patches = EnvPatches {
            file: [("~/.claude.json".to_string(), PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };

        for home in ["//", "/.", "///", "/./."] {
            assert_eq!(
                patches
                    .to_fs_mappings(Some(Path::new(home)))
                    .unwrap_err()
                    .home,
                HomeUnusable::NotAHome(PathBuf::from(home)),
                "`HOME={home}` names the filesystem root and must be refused"
            );
        }
    }

    /// A home that does name a directory expands the same however it is
    /// spelled: trailing separators, doubled separators and `.` segments are
    /// normalized away rather than passed into the mapping.
    #[test]
    fn to_fs_mappings_normalizes_the_home_it_expands_against() {
        let patches = EnvPatches {
            file: [("~/.claude.json".to_string(), PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };

        for home in ["/home/dev", "/home/dev/", "/home//dev", "/home/./dev/."] {
            let mappings = patches.to_fs_mappings(Some(Path::new(home))).unwrap();
            assert_eq!(
                mappings[0].host_path, "/home/dev/.claude.json",
                "`HOME={home}` should expand like `/home/dev`"
            );
        }
    }

    /// A relative `HOME` is no home either — expanding against it would make
    /// the mapping depend on whatever directory the daemon happens to be in.
    #[test]
    fn to_fs_mappings_refuses_a_relative_home() {
        let patches = EnvPatches {
            file: [("~/.claude.json".to_string(), PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };

        assert_eq!(
            patches
                .to_fs_mappings(Some(Path::new("home/dev")))
                .unwrap_err()
                .home,
            HomeUnusable::NotAHome(PathBuf::from("home/dev")),
        );
    }

    /// An unset `HOME` is an error too, where it used to panic on
    /// `home_dir().unwrap()`. Paths that never mention `~/` still resolve —
    /// no home is needed for those.
    #[test]
    fn to_fs_mappings_without_a_home() {
        let tilde = EnvPatches {
            dir: [("~/.cache".to_string(), PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };
        assert_eq!(
            tilde.to_fs_mappings(None).unwrap_err(),
            PatchHomeError {
                declared: "~/.cache".to_string(),
                home: HomeUnusable::Unset,
            }
        );

        let absolute = EnvPatches {
            dir: [("/var/cache".to_string(), PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };
        assert_eq!(
            absolute
                .to_fs_mappings(None)
                .expect("absolute paths need no home")
                .len(),
            1
        );
    }

    /// Two [`EnvPatches`] holding the same entries inserted in opposite
    /// orders lower to the same mapping sequence and serialize identically:
    /// the order comes off the sorted map, not off insertion, so the sandbox
    /// setup and any serialized patch table are stable from run to run.
    #[test]
    fn to_fs_mappings_and_serialization_are_insertion_order_independent() {
        let mut forward = EnvPatches::default();
        for k in ["~/a", "~/b", "~/c"] {
            forward.dir.insert(k.to_string(), PatchSetting::ReadOnly);
        }
        for k in ["/x", "/y", "/z"] {
            forward.file.insert(k.to_string(), PatchSetting::ReadWrite);
        }

        let mut reverse = EnvPatches::default();
        for k in ["~/c", "~/b", "~/a"] {
            reverse.dir.insert(k.to_string(), PatchSetting::ReadOnly);
        }
        for k in ["/z", "/y", "/x"] {
            reverse.file.insert(k.to_string(), PatchSetting::ReadWrite);
        }

        let seq = |p: &EnvPatches| {
            p.to_fs_mappings(Some(Path::new("/home/dev")))
                .unwrap()
                .into_iter()
                .map(|m| m.host_path)
                .collect::<Vec<_>>()
        };
        assert_eq!(seq(&forward), seq(&reverse));
        assert_eq!(
            toml::to_string(&forward).unwrap(),
            toml::to_string(&reverse).unwrap()
        );
    }

    /// A read-only mapping consumes a source that must already exist, so it is
    /// never fabricated; only read-write mappings may create a missing path.
    #[test]
    fn to_fs_mappings_derives_create_if_missing_from_the_mode() {
        let patches = EnvPatches {
            dir: [
                ("/ro-dir".to_string(), PatchSetting::ReadOnly),
                ("/rw-dir".to_string(), PatchSetting::ReadWrite),
            ]
            .into(),
            file: [
                ("/ro-file".to_string(), PatchSetting::ReadOnly),
                ("/rw-file".to_string(), PatchSetting::ReadWrite),
            ]
            .into(),
        };

        let mappings = patches.to_fs_mappings(None).unwrap();
        let flags = mappings
            .iter()
            .map(|m| (m.host_path.as_str(), m.create_if_missing))
            .collect::<Vec<_>>();

        assert_eq!(
            flags,
            vec![
                ("/ro-dir", false),
                ("/rw-dir", true),
                ("/ro-file", false),
                ("/rw-file", true),
            ]
        );
    }

    /// Repo-wide `[params]` reach every task as defaulted args, and a task
    /// arg of the same name shadows the repo param.
    #[test]
    fn task_inherits_repo_params_as_args() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [params]
            greeting = { type = "string", default = "hi" }
            name = { type = "string", default = "repo" }

            [tasks.useparam]
            bash = "echo %{greeting} %{name}"
            args.name = { type = "string", default = "task" }
            "#
        })
        .unwrap();

        let task = mf.task("useparam").unwrap();
        assert_eq!(
            task.args.0.get("greeting"),
            Some(&args::ArgSpec {
                spec: args::ArgSchema::Scalar(args::PrimitiveSpec::String),
                help: None,
                default: Some("hi".to_string()),
            })
        );
        assert_eq!(
            task.args.0.get("name").and_then(|a| a.default.as_deref()),
            Some("task"),
            "a task arg must not be replaced by a repo param of the same name"
        );
    }

    #[test]
    fn output_arch_defaults_to_none() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [outputs.image]
            type = "oci-image"
            "#
        })
        .unwrap();
        assert_eq!(mf.outputs["image"].arch, None);
    }

    #[test]
    fn output_arch_parses_arm64() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [outputs.image]
            type = "oci-image"
            arch = "arm64"
            "#
        })
        .unwrap();
        assert_eq!(mf.outputs["image"].arch, Some("arm64".to_string()));
    }

    #[test]
    fn output_arch_parses_amd64() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [outputs.image]
            type = "oci-image"
            arch = "amd64"
            "#
        })
        .unwrap();
        assert_eq!(mf.outputs["image"].arch, Some("amd64".to_string()));
    }

    #[test]
    fn output_target_arch_precedence() {
        let pinned = Output {
            arch: Some("arm64".to_string()),
            ..Default::default()
        };
        assert_eq!(
            pinned.target(Some("amd64")).unwrap().arch(),
            &common::target::Arch::Amd64,
            "the override must beat the output's own arch"
        );
        assert_eq!(
            pinned.target(None).unwrap().arch(),
            &common::target::Arch::Arm64,
            "without an override the output's arch is used"
        );
        assert_eq!(
            Output::default().target(None).unwrap().arch(),
            common::Target::host().arch(),
            "with neither set, the host's arch is used"
        );
    }

    #[test]
    fn output_target_os_is_always_linux() {
        assert_eq!(
            Output::default().target(None).unwrap().os(),
            &common::target::OS::Linux
        );
    }

    #[test]
    fn output_target_rejects_an_unknown_arch() {
        let err = Output::default()
            .target(Some("s390x"))
            .expect_err("s390x is not a supported architecture");
        assert!(
            err.to_string().contains("s390x"),
            "the error should name the offending input, got {err}"
        );
    }

    #[test]
    fn output_top_levels_default_to_base() {
        assert_eq!(Output::default().top_levels(), vec!["base".to_string()]);

        let explicit = Output {
            packages: vec!["openssl".to_string()],
            ..Default::default()
        };
        assert_eq!(explicit.top_levels(), vec!["openssl".to_string()]);
    }

    #[test]
    fn output_with_arch_and_other_fields() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [outputs.app]
            type = "oci-image"
            arch = "arm64"
            packages = ["base", "openssl"]
            entrypoint = "/app/server"
            vars = { PORT = "8080" }
            "#
        })
        .unwrap();
        let output = &mf.outputs["app"];
        assert_eq!(output.arch, Some("arm64".to_string()));
        assert_eq!(output.packages, vec!["base", "openssl"]);
        let OutputKind::OciImage {
            entrypoint, vars, ..
        } = &output.kind
        else {
            panic!("expected OciImage, got {:?}", output.kind);
        };
        assert_eq!(
            entrypoint,
            &Some(StrOrList::Single("/app/server".to_string()))
        );
        assert_eq!(vars["PORT"], "8080");
    }

    /// `OutputKind::OciImage` serializes its `vars` in key order regardless of
    /// insertion order, so the same declaration emits the same bytes run to
    /// run rather than following a `HashMap`'s per-process iteration order.
    #[test]
    fn oci_image_vars_serialize_in_key_order() {
        let serialize = |keys: [&str; 3]| {
            let mut kind = OutputKind::default();
            let OutputKind::OciImage { vars, .. } = &mut kind else {
                unreachable!("default output kind is OciImage");
            };
            for k in keys {
                vars.insert(k.to_string(), "v".to_string());
            }
            toml::to_string(&kind).unwrap()
        };
        assert_eq!(serialize(["A", "B", "C"]), serialize(["C", "B", "A"]));
    }

    #[test]
    fn output_raw_file() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [outputs.bash-bin]
            type = "raw-file"
            arch = "amd64"
            path = "/usr/bin/bash"
            "#
        })
        .unwrap();
        assert_eq!(mf.outputs["bash-bin"].arch, Some("amd64".to_string()));
        assert_eq!(
            mf.outputs["bash-bin"].kind,
            OutputKind::RawFile {
                path: "/usr/bin/bash".to_string()
            }
        );
    }

    #[test]
    fn raw_file_must_configure_path() {
        let toml_str = "[outputs.f]\ntype = \"raw-file\"\n".to_string();
        let err = toml::from_str::<File>(&toml_str).expect_err("expected error");
        assert!(
            err.to_string()
                .contains("field `path` is required for outputs with type = \"raw-file\""),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn raw_file_rejects_oci_image_fields() {
        for field in ["entrypoint = \"/x\"", "cmd = \"/x\"", "vars.X = \"y\""] {
            let toml_str = format!("[outputs.f]\ntype = \"raw-file\"\n{field}\n",);
            let err = toml::from_str::<File>(&toml_str)
                .expect_err(&format!("expected error for `{field}` on raw-file"));
            assert!(
                err.to_string()
                    .contains("not valid for outputs with type = \"raw-file\""),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn unknown_output_type_is_rejected() {
        let err = toml::from_str::<File>(indoc! {
            r#"
            [outputs.f]
            type = "weird"
            "#
        })
        .expect_err("expected error for unknown output type");
        assert!(
            err.to_string().contains("unknown output type"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn encode_component_no_dashes() {
        assert_eq!(File::encode_component(OsStr::new("foo")), "foo");
    }

    #[test]
    fn encode_component_with_dashes() {
        assert_eq!(
            File::encode_component(OsStr::new("my-project")),
            "my--project"
        );
    }

    #[test]
    fn encode_component_all_dashes() {
        assert_eq!(File::encode_component(OsStr::new("---")), "------");
    }

    #[test]
    fn encode_component_empty() {
        assert_eq!(File::encode_component(OsStr::new("")), "");
    }

    #[test]
    fn encode_component_non_utf8_preserved() {
        let input = OsStr::from_bytes(b"hello\x80world");
        assert_eq!(File::encode_component(input).as_bytes(), b"hello\x80world");
    }

    #[test]
    fn encode_component_non_utf8_with_dashes() {
        let input = OsStr::from_bytes(b"he-llo\x80wor-ld");
        assert_eq!(
            File::encode_component(input).as_bytes(),
            b"he--llo\x80wor--ld"
        );
    }

    #[test]
    fn state_dir_under_home() {
        let result = File::state_dir_from_path(
            "env",
            "/tmp/state",
            Some(Path::new("/home/user")),
            Path::new("/home/user/src/my-project"),
        )
        .unwrap();
        assert_eq!(result, Path::new("/tmp/state/~src-my--project/env"));
    }

    #[test]
    fn state_dir_outside_home() {
        let result = File::state_dir_from_path(
            "cache",
            "/tmp/state",
            Some(Path::new("/home/user")),
            Path::new("/opt/builds/foo"),
        )
        .unwrap();
        assert_eq!(result, Path::new("/tmp/state/-opt-builds-foo/cache"));
    }

    #[test]
    fn state_dir_no_home() {
        let result =
            File::state_dir_from_path("env", "/tmp/state", None, Path::new("/opt/builds/foo"))
                .unwrap();
        assert_eq!(result, Path::new("/tmp/state/-opt-builds-foo/env"));
    }

    #[test]
    fn state_dir_nested_dashes() {
        let result = File::state_dir_from_path(
            "env",
            "/tmp/state",
            Some(Path::new("/home/user")),
            Path::new("/home/user/my-org/my-project"),
        )
        .unwrap();
        assert_eq!(result, Path::new("/tmp/state/~my--org-my--project/env"));
    }

    #[test]
    fn state_dir_single_component() {
        let result = File::state_dir_from_path(
            "env",
            "/tmp/state",
            Some(Path::new("/home/user")),
            Path::new("/home/user/project"),
        )
        .unwrap();
        assert_eq!(result, Path::new("/tmp/state/~project/env"));
    }

    #[test]
    fn state_dir_under_ignores_where_the_mfile_sits() {
        let at = |p: &str| File {
            mfile_path: Some(PathBuf::from(p)),
            ..Default::default()
        };
        let project = Path::new("/home/user/src/my-project");
        let a = at("/var/lib/minimal/sessions/aaaa/tree/minimal.toml");
        let b = at("/var/lib/minimal/sessions/bbbb/tree/.minimal/minimal.toml");
        let dir_a = a.state_dir_under("env", "/tmp/state", project).unwrap();
        let dir_b = b.state_dir_under("env", "/tmp/state", project).unwrap();
        assert_eq!(dir_a, dir_b);
        // Never `~`: the project's home is another machine's.
        assert_eq!(
            dir_a,
            Path::new("/tmp/state/-home-user-src-my%2Dproject/env")
        );
    }

    /// `encode_component` aliases `/work/a-/b` and `/work/a/-b` (both
    /// `a---b`); `state_dir_under` must give two projects two directories.
    #[test]
    fn state_dir_under_never_aliases_two_projects() {
        let f = File {
            mfile_path: Some(PathBuf::from("/tree/minimal.toml")),
            ..Default::default()
        };
        let one = f
            .state_dir_under("env", "/tmp/state", Path::new("/work/a-/b"))
            .unwrap();
        let two = f
            .state_dir_under("env", "/tmp/state", Path::new("/work/a/-b"))
            .unwrap();
        assert_ne!(one, two);
        assert_eq!(one, Path::new("/tmp/state/-work-a%2D-b/env"));
        assert_eq!(two, Path::new("/tmp/state/-work-a-%2Db/env"));
        // `%` is escaped too, so a literal `%2D` cannot pose as an escaped `-`.
        let three = f
            .state_dir_under("env", "/tmp/state", Path::new("/work/a%2D/b"))
            .unwrap();
        assert_eq!(three, Path::new("/tmp/state/-work-a%252D-b/env"));
        assert_ne!(three, one);
        // A `..` the caller left in the path is kept, so it cannot pose as
        // the path it would resolve to.
        let up = f
            .state_dir_under("env", "/tmp/state", Path::new("/work/a/../b"))
            .unwrap();
        let flat = f
            .state_dir_under("env", "/tmp/state", Path::new("/work/b"))
            .unwrap();
        assert_ne!(up, flat);
        assert_eq!(up, Path::new("/tmp/state/-work-a-%2E%2E-b/env"));
        // The native names drop it, as they always have: `/work/a/../b` and
        // `/work/a/b` share one directory there, the aliasing this encoder
        // is for.
        assert_eq!(
            File::state_dir_from_path("env", "/tmp/state", None, Path::new("/work/a/../b")),
            File::state_dir_from_path("env", "/tmp/state", None, Path::new("/work/a/b"))
        );
    }

    #[test]
    fn encode_component_escaped_escapes_dash_and_percent() {
        assert_eq!(File::encode_component_escaped(OsStr::new("foo")), "foo");
        assert_eq!(
            File::encode_component_escaped(OsStr::new("my-pro%ject")),
            "my%2Dpro%25ject"
        );
        let input = OsStr::from_bytes(b"a\x80-b");
        assert_eq!(
            File::encode_component_escaped(input).as_bytes(),
            b"a\x80%2Db"
        );
    }

    #[test]
    fn state_dir_home_is_mfile_dir() {
        let result = File::state_dir_from_path(
            "env",
            "/tmp/state",
            Some(Path::new("/home/user")),
            Path::new("/home/user"),
        )
        .unwrap();
        assert_eq!(result, Path::new("/tmp/state/~/env"));
    }

    #[test]
    fn state_dir_absolute_state_key_is_rejected() {
        let err = File::state_dir_from_path(
            "/etc",
            "/tmp/state",
            Some(Path::new("/home/user")),
            Path::new("/home/user/project"),
        )
        .unwrap_err();
        assert_eq!(err, "it contains '/'");
    }

    #[test]
    fn state_dir_parent_component_is_rejected() {
        let err = File::state_dir_from_path(
            "..",
            "/tmp/state",
            Some(Path::new("/home/user")),
            Path::new("/home/user/project"),
        )
        .unwrap_err();
        assert_eq!(err, "it names the parent directory");
    }

    /// A state directory replaced by a symlink pointing outside the state
    /// base must be rejected, not mounted into the sandbox.
    #[test]
    fn state_dir_symlinked_parent_is_rejected() {
        let state_base = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let mfile_dir = tempfile::tempdir_in(home.path()).unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::create_dir(target.path().join("env")).unwrap();

        // `~<mfile-dir-name>` inside the state base is a symlink to a
        // directory holding an `env` entry, so the joined path exists but
        // resolves outside the state base.
        let mfile_name = mfile_dir
            .path()
            .file_name()
            .map(File::encode_component)
            .unwrap();
        let link_name = format!("~{}", mfile_name.to_string_lossy());
        std::os::unix::fs::symlink(target.path(), state_base.path().join(link_name)).unwrap();

        let err = File::state_dir_from_path(
            "env",
            state_base.path(),
            Some(home.path()),
            mfile_dir.path(),
        )
        .unwrap_err();
        assert!(
            err.starts_with("resolves to"),
            "the error must report the escape, got {err}"
        );
    }

    /// A symlinked parent must also be caught when the state key names a
    /// directory that does not exist yet, the usual case for a new state
    /// key, so the escape is refused before anything is created through it.
    #[test]
    fn state_dir_symlinked_parent_with_missing_key_is_rejected() {
        let state_base = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let mfile_dir = tempfile::tempdir_in(home.path()).unwrap();
        let target = tempfile::tempdir().unwrap();
        // The `env` state key does not exist under the symlink target.

        let mfile_name = mfile_dir
            .path()
            .file_name()
            .map(File::encode_component)
            .unwrap();
        let link_name = format!("~{}", mfile_name.to_string_lossy());
        std::os::unix::fs::symlink(target.path(), state_base.path().join(link_name)).unwrap();

        let err = File::state_dir_from_path(
            "env",
            state_base.path(),
            Some(home.path()),
            mfile_dir.path(),
        )
        .unwrap_err();
        assert!(
            err.starts_with("resolves to"),
            "the error must report the escape, got {err}"
        );
    }

    /// A symlink on the path that points nowhere cannot be validated, so
    /// the state key is refused rather than created through it.
    #[test]
    fn state_dir_dangling_symlink_on_path_is_rejected() {
        let state_base = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let mfile_dir = tempfile::tempdir_in(home.path()).unwrap();

        let mfile_name = mfile_dir
            .path()
            .file_name()
            .map(File::encode_component)
            .unwrap();
        let link_name = format!("~{}", mfile_name.to_string_lossy());
        std::os::unix::fs::symlink(
            state_base.path().join("nowhere"),
            state_base.path().join(link_name),
        )
        .unwrap();

        let err = File::state_dir_from_path(
            "env",
            state_base.path(),
            Some(home.path()),
            mfile_dir.path(),
        )
        .unwrap_err();
        assert!(
            err.starts_with("cannot resolve"),
            "the error must name the unresolvable path, got {err}"
        );
    }

    /// A minimal.toml without a `[session]` block deserializes with
    /// `session: None`; the field is opt-in so existing mfiles keep
    /// working unchanged.
    #[test]
    fn session_absent_parses_as_none() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [upstream]
            repo = "https://github.com/gominimal/pkgs"
            "#
        })
        .unwrap();
        assert!(mf.session.is_none());
    }

    /// An empty `[session]` block parses as `Some(Session::default())`
    /// — no primitives contributed, but the block is present. Guards
    /// against a regression where an empty header errors instead of
    /// producing the identity contribution.
    #[test]
    fn session_empty_block_parses_as_default() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [session]
            "#
        })
        .unwrap();
        let session = mf.session.expect("empty block still produces Some");
        assert_eq!(session, Session::default());
    }

    /// `Session::is_empty` returns true for
    /// `Session::default()` and false once any primitive-carrying
    /// field is populated. Guards downstream callers (e.g.
    /// daemon-side composables) that use it to decide whether to
    /// materialize an empty composable.
    #[test]
    fn session_is_empty_returns_true_for_default_and_false_when_populated() {
        let empty = Session::default();
        assert!(empty.is_empty());

        let with_pkg = Session {
            packages: vec!["ripgrep".into()],
            ..Session::default()
        };
        assert!(!with_pkg.is_empty());
    }

    /// A populated `[session]` block round-trips every primitive
    /// domain a loadout carries — packages, strict vars, patches,
    /// lifecycle hooks — through the mfile's schema. The example
    /// content is deliberately project-flavored (build toolchain,
    /// in-repo config paths, uniform build env) to reflect the
    /// intended use, but the assertions only check shape. Vars-
    /// lenient coverage lives in the `boxes` crate's loadout tests
    /// since the wire form is identical.
    #[test]
    fn session_populated_block_parses_every_primitive() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [session]
            packages = ["rustc", "cargo", "postgresql-client"]
            patches = [
                { dest = "~/.cargo/config.toml", source = "config/cargo.toml" },
                { dest = "~/.psqlrc",            source = "config/psqlrc" },
            ]

            [session.env_vars]
            RUST_LOG         = "info"
            CARGO_TERM_COLOR = "always"
            DATABASE_URL     = { inherit = true, default = "postgres://localhost/dev" }

            [[session.lifecycle_hooks]]
            on_activate = { type = "inline", value = "cargo check --workspace >/dev/null 2>&1 || true" }
            "#
        })
        .unwrap();
        let session = mf.session.expect("populated block parses");
        assert_eq!(
            session.packages,
            vec!["rustc", "cargo", "postgresql-client"]
        );
        assert_eq!(session.vars.len(), 3);
        assert_eq!(session.patches.len(), 2);
        assert_eq!(session.lifecycle_hooks.len(), 1);
    }

    /// Unknown fields inside `[session]` land in `extra` for the
    /// `unknown_field_warnings` pass to report at load-time, matching
    /// how `[stack]` and `[defaults]` handle forward-compat.
    #[test]
    fn session_unknown_field_lands_in_extra() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [session]
            packages = ["rustc"]
            weird_new_thing = "future"
            "#
        })
        .unwrap();
        let session = mf.session.expect("populated block parses");
        assert!(session.extra.contains_key("weird_new_thing"));
    }

    /// BEP-057: a project's `[session.secrets]` acknowledgement loads, is
    /// dropped, and leaves the grants beside it intact.
    #[test]
    fn session_secrets_drop_project_acknowledgement() {
        let mf: File = toml::from_str(indoc! {
            r#"
            [session.secrets]
            acknowledge_full_breadth_unenrolled = true

            [session.secrets.GH_TOKEN]
            source = "broker"
            scopes = ["github:repo:read"]
            "#
        })
        .unwrap();
        let secrets = mf.session.expect("session parses").secrets;
        assert_eq!(secrets.keys().collect::<Vec<_>>(), ["GH_TOKEN"]);
    }

    #[test]
    fn top_level_lifecycle_hooks_points_at_the_session_path() {
        assert_eq!(
            misplaced_top_level_key("lifecycle_hooks"),
            Some("[[session.lifecycle_hooks]]")
        );
        assert_eq!(misplaced_top_level_key("genuinely_unknown"), None);
    }

    #[test]
    fn repo_slug_normalizes_common_url_forms() {
        for url in [
            "https://github.com/gominimal/pkgs",
            "https://github.com/gominimal/pkgs.git",
            "https://github.com/gominimal/pkgs/",
            "https://oauth2:tok@github.com/gominimal/pkgs.git",
            "ssh://git@github.com/gominimal/pkgs.git",
            "git@github.com:gominimal/pkgs.git",
            "https://github.com/gominimal/pkgs?ref=x#frag",
        ] {
            assert_eq!(repo_slug(url), "github.com/gominimal/pkgs", "{url}");
        }
    }

    #[test]
    fn cache_config_resolves_modes_against_the_pin() {
        const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
        let pinned: File = toml::from_str(&format!(
            "[upstream]\nrepo = \"https://github.com/gominimal/pkgs\"\nlocked_commit = \"{SHA}\"\n"
        ))
        .unwrap();
        let object = format!("github.com/gominimal/pkgs/{SHA}.shisha");

        // Default is auto: the per-link chain — sealed closure first, then
        // the byte-copy snapshot, then (upstream only) the root.
        assert_eq!(
            pinned.cache_config(None).unwrap(),
            CacheConfig::AutoChain {
                upstream: ChainLink {
                    closure: format!("github.com/gominimal/pkgs/{SHA}.closure.shisha"),
                    snapshot: object.clone(),
                },
                sideloads: vec![],
            }
        );
        // Override wins over the (unset) file setting.
        assert_eq!(
            pinned.cache_config(Some(IndexSourceMode::Root)).unwrap(),
            CacheConfig::GlobalIndex
        );
        assert_eq!(
            pinned.cache_config(Some(IndexSourceMode::Pinned)).unwrap(),
            CacheConfig::CommitIndexOnly { object }
        );

        // No locked commit: auto degrades to the root index, pinned errors.
        let unpinned: File =
            toml::from_str("[upstream]\nrepo = \"https://github.com/gominimal/pkgs\"\n").unwrap();
        assert_eq!(
            unpinned.cache_config(None).unwrap(),
            CacheConfig::GlobalIndex
        );
        assert!(
            unpinned
                .cache_config(Some(IndexSourceMode::Pinned))
                .is_err()
        );
    }

    #[test]
    fn cache_config_reads_the_file_setting_and_override_beats_it() {
        const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
        let mf: File = toml::from_str(&format!(
            r#"
            [upstream]
            repo = "https://github.com/gominimal/pkgs"
            locked_commit = "{SHA}"

            [cache]
            index_source = "root"
            fetch_retries = 5
            "#
        ))
        .unwrap();
        assert_eq!(mf.cache.fetch_retries, Some(5));
        assert_eq!(mf.cache.index_source, Some(IndexSourceMode::Root));
        assert_eq!(mf.cache_config(None).unwrap(), CacheConfig::GlobalIndex);
        assert_eq!(
            mf.cache_config(Some(IndexSourceMode::Pinned)).unwrap(),
            CacheConfig::CommitIndexOnly {
                object: format!("github.com/gominimal/pkgs/{SHA}.shisha")
            }
        );
    }

    #[test]
    fn cache_config_closure_unions_pinned_links_and_skips_the_rest() {
        const UP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const SIDE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mf: File = toml::from_str(&format!(
            r#"
            [upstream]
            repo = "https://github.com/gominimal/pkgs"
            locked_commit = "{UP}"

            [[upstream.sideload]]
            repo = "https://github.com/acme/extra"
            locked_commit = "{SIDE}"

            [[upstream.sideload]]
            dir = "/tmp/local-overlay"

            [[upstream.sideload]]
            repo = "https://github.com/acme/unpinned"
            "#
        ))
        .unwrap();
        // Required upstream, then pinned sideloads in declaration order; the
        // dir and unpinned links have no remote presence.
        assert_eq!(
            mf.cache_config(Some(IndexSourceMode::Closure)).unwrap(),
            CacheConfig::CommitClosures {
                upstream: format!("github.com/gominimal/pkgs/{UP}.closure.shisha"),
                sideloads: vec![format!("github.com/acme/extra/{SIDE}.closure.shisha")],
            }
        );

        // An unpinned upstream is a loud error — even with a pinned sideload:
        // the upstream closure is the required (signed) catalog.
        let unpinned: File = toml::from_str(&format!(
            r#"
            [upstream]
            repo = "https://github.com/gominimal/pkgs"

            [[upstream.sideload]]
            repo = "https://github.com/acme/extra"
            locked_commit = "{SIDE}"
            "#
        ))
        .unwrap();
        assert!(
            unpinned
                .cache_config(Some(IndexSourceMode::Closure))
                .is_err()
        );

        // The env-override spelling parses.
        assert_eq!(
            "closure".parse::<IndexSourceMode>().unwrap(),
            IndexSourceMode::Closure
        );
    }

    /// The demo project under `crates/boxes/example_project` must
    /// stay parseable as a real `File`, hooks and all.
    ///
    /// It is documentation people copy from, and nothing else reads it,
    /// so without this it can rot silently. Lifecycle hooks make that
    /// sharper: `LifecycleHookBuilder` and `HookScriptRepr` both deny
    /// unknown fields, so a misspelled key there is a hard parse error
    /// rather than a quietly-ignored line.
    #[test]
    fn example_project_parses_with_its_lifecycle_hooks() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../boxes/example_project/minimal.toml"
        );
        let src = std::fs::read_to_string(path).expect("example project is readable");
        let file =
            File::from_toml_bytes(src.as_bytes()).expect("example project must parse as an mfile");

        let session = file
            .session
            .expect("the example declares a [defaults.session] block");
        assert_eq!(session.lifecycle_hooks.len(), 1);
        let hook = &session.lifecycle_hooks[0];
        // All four transitions, so each can be exercised from the demo.
        assert!(hook.on_activate().is_some());
        assert!(hook.on_attach().is_some());
        assert!(hook.on_detach().is_some());
        assert!(hook.on_destroy().is_some());
        assert!(hook.description().is_some());
    }

    /// The once-per-path dedup of the warn-level log must key on (path,
    /// content), not path alone: a long-lived process validates the same
    /// file repeatedly, and an edited file must warn again. This test drives
    /// the public `validate` path and counts the warnings it logs.
    #[test]
    fn validate_rewarns_when_file_content_changes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);

        let capture = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let warned = |contents: &str| {
            std::fs::write(&path, contents).unwrap();
            let file = File::from_dir(dir.path()).unwrap();
            file.validate().unwrap();
            capture
                .contents()
                .lines()
                .filter(|line| line.contains("WARN") && line.contains(": unknown key"))
                .count()
        };

        // The first validation of a file with an unknown field warns once.
        assert_eq!(warned("[unknown_top_level]\nkey = \"v\"\n"), 1);

        // A second validation of the unchanged file does not warn again.
        assert_eq!(warned("[unknown_top_level]\nkey = \"v\"\n"), 1);

        // Editing the file (new content) warns again.
        assert_eq!(
            warned("[unknown_top_level]\nkey = \"v\"\nother = \"w\"\n"),
            2
        );
        drop(guard);
    }

    /// The daemon's confined read of a box's workspace prints nothing and
    /// keeps a warn-level log record of the file's diagnostics.
    #[test]
    fn from_dir_within_logs_the_diagnostics_at_warn() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[tasks.lint]\nbash = \"true\"\ncolour = 1\n",
        )
        .unwrap();
        let capture = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        File::from_dir_within(dir.path()).expect("the file reads");
        drop(guard);
        let log = capture.contents();
        assert!(
            log.lines().any(|l| l.contains("WARN")
                && l.contains("unknown key colour in [tasks.lint] (ignored).")),
            "{log}"
        );
    }

    /// The `mip` graph load prints the file's diagnostics, and a load that a
    /// check refuses prints the legacy-table hints before the error. Each
    /// print goes through the shared once-per-line set, so a later write of
    /// the same lines for the same file and content writes nothing.
    #[test]
    fn graph_load_and_refused_load_print_the_hints() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, "[session]\npackages = [\"git\"]\n").unwrap();
        let graph = File::from_dir_for_graph(dir.path()).expect("the file reads");
        let mut printed = Vec::new();
        write_new_diagnostics(
            Some(&path),
            graph.content_hash(),
            graph.diagnostics(),
            &mut printed,
        );
        assert!(printed.is_empty(), "the graph load printed them");

        // `[harness]` fails the check after the parse found the hint.
        let refused = b"[session]\npackages = [\"git\"]\n\n[harness]\nuse = \"rust\"\n";
        std::fs::write(&path, refused).unwrap();
        let err = File::from_dir(dir.path()).unwrap_err();
        assert!(matches!(err, Error::HarnessTable(_)), "{err:?}");
        let hints = File::from_toml_bytes(refused)
            .unwrap()
            .diagnostics()
            .to_vec();
        assert_eq!(hints.len(), 1, "{hints:?}");
        let mut printed = Vec::new();
        write_new_diagnostics(Some(&path), Some(hash_bytes(refused)), &hints, &mut printed);
        assert!(printed.is_empty(), "the refused load printed the hint");
    }

    /// `[harness]` is the pre-v0.5.0 name of `[stack]` and no longer parses:
    /// a file that still uses it is refused at load — before any build runs
    /// and misses its toolchain — and pointed at the rename. The refusal
    /// names the offending file, so a layer pulled from upstream can be
    /// located without re-reading every candidate.
    #[test]
    fn harness_table_no_longer_parses() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(MFILE_NAME), "[harness]\nuse = \"rust\"\n").unwrap();

        let err = File::from_dir(dir.path()).unwrap_err();
        let path = dir.path().join(MFILE_NAME);
        assert!(
            matches!(&err, Error::HarnessTable(Some(p)) if *p == path),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("Replace it with a `[stack]` table"), "{msg}");
        assert!(msg.starts_with(&path.display().to_string()), "{msg}");
    }

    /// The pre-v0.5.0 `harness` key can also arrive as a bare string, not a
    /// table; it lands in `extra` all the same and is refused identically.
    #[test]
    fn harness_scalar_key_is_refused_like_the_table() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(MFILE_NAME), "harness = \"rust\"\n").unwrap();

        let err = File::from_dir(dir.path()).unwrap_err();
        let path = dir.path().join(MFILE_NAME);
        assert!(
            matches!(&err, Error::HarnessTable(Some(p)) if *p == path),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("the `harness` key"), "{msg}");
        assert!(msg.contains("`name = \"x\"` under `[stack]`"), "{msg}");
        assert!(msg.starts_with(&path.display().to_string()), "{msg}");
    }

    /// BOX-214: the project name is `[project] name` where the file declares
    /// it, else the root directory's name converted as BOX-215 states.
    #[test]
    fn project_name_declared_else_root_directory() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("My_Web App");
        std::fs::create_dir(&root).unwrap();
        let mfile = root.join(MFILE_NAME);

        std::fs::write(&mfile, "[project]\nname = \"web\"\n").unwrap();
        let file = File::from_dir(&root).unwrap();
        assert_eq!(file.project_name().unwrap(), "web");
        assert!(file.diagnostics().is_empty(), "{:?}", file.diagnostics());

        std::fs::write(&mfile, "").unwrap();
        let file = File::from_dir(&root).unwrap();
        assert_eq!(file.project_name().unwrap(), "my-web-app");

        // `.minimal/minimal.toml` takes the name of the folder above it.
        let dot = root.join(".minimal");
        std::fs::remove_file(&mfile).unwrap();
        std::fs::create_dir(&dot).unwrap();
        std::fs::write(dot.join(MFILE_NAME), "").unwrap();
        let file = File::from_dir(&root).unwrap();
        assert_eq!(file.project_name().unwrap(), "my-web-app");

        // A file not loaded from disk has no root directory.
        let file = File::from_toml_bytes(b"").unwrap();
        assert_eq!(file.project_name().unwrap(), "box");
    }

    /// An unknown key in `[project]`, such as a misspelt `nmae`, is warned
    /// about, and the project takes the directory's name.
    #[test]
    fn project_unknown_key_warns_and_name_comes_from_directory() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("web");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join(MFILE_NAME), "[project]\nnmae = \"other\"\n").unwrap();
        let file = File::from_dir(&root).unwrap();
        assert_eq!(file.project_name().unwrap(), "web");
        assert!(
            file.diagnostics()
                .iter()
                .any(|line| line.contains("unknown key nmae in [project]")
                    && line.contains("nmae")),
            "{:?}",
            file.diagnostics()
        );
    }

    /// BOX-214: a project root reached through `..` takes the name of the
    /// directory it resolves to, not `box`.
    #[test]
    fn project_name_resolves_a_relative_root() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("web");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(root.join(MFILE_NAME), "").unwrap();
        let file = File::from_dir(sub.join("..")).unwrap();
        assert_eq!(file.project_name().unwrap(), "web");
    }

    /// BOX-215: a directory name's bytes convert to one DNS label, and a
    /// name with nothing left gives `box`.
    #[cfg(unix)]
    #[test]
    fn project_name_from_directory_bytes_is_dns_label() {
        use std::os::unix::ffi::OsStrExt;

        let dir = tempdir().unwrap();
        let long = format!("{}..x", "A".repeat(62));
        let cases: [(&[u8], String); 5] = [
            (b"--Caf\xc3\xa9 Bar--", "caf-bar".to_string()),
            (b"\xffweb\xfe\xfdapp", "web-app".to_string()),
            ("日本".as_bytes(), "box".to_string()),
            (b"___", "box".to_string()),
            (long.as_bytes(), "a".repeat(62)),
        ];
        for (name, want) in cases {
            let root = dir.path().join(std::ffi::OsStr::from_bytes(name));
            std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join(MFILE_NAME), "").unwrap();
            let got = File::from_dir(&root).unwrap().project_name().unwrap();
            assert_eq!(got, want, "{name:?}");
            assert!(boxes::box_name::is_dns_label(&got), "{got}");
        }
    }

    /// BOX-216: a `[project] name` that is not a DNS label refuses the load
    /// with exit 3, names the key, quotes the value and states the rule. It
    /// is never converted into a label.
    #[test]
    fn invalid_project_name_exit3_not_converted() {
        let dir = tempdir().unwrap();
        for bad in ["my_app", "-web", "web-", "", "caf\u{e9}"] {
            let text = format!("[project]\nname = {bad:?}\n");
            std::fs::write(dir.path().join(MFILE_NAME), &text).unwrap();
            let err = File::from_dir(dir.path()).unwrap_err();
            assert!(
                matches!(&err, Error::InvalidProjectName { value } if value == bad),
                "{err:?}"
            );
            assert_eq!(err.exit_code(), Some(3), "{err}");
            let msg = err.to_string();
            assert!(msg.contains("[project] name"), "{msg}");
            assert!(msg.contains(&format!("{bad:?}")), "{msg}");
            assert!(
                msg.contains("1 to 63 ASCII letters, digits and `-`, with no `-` at either end"),
                "{msg}"
            );

            // A file that skipped the load's checks is refused the same way.
            let file = File::from_toml_bytes(text.as_bytes()).unwrap();
            assert!(matches!(
                file.project_name(),
                Err(Error::InvalidProjectName { .. })
            ));
            assert!(file.validate().is_err());
        }
    }

    /// The project's file is refused at load, with exit 3, when a task sets a
    /// `state_key` that is not one directory name. The refusal names the task's
    /// table and the key. A plain name loads, and so does an empty key, which
    /// opts the task out of a default key.
    #[test]
    fn a_task_state_key_that_is_not_one_name_is_refused_at_load() {
        let dir = tempdir().unwrap();
        let load = |key: &str| {
            std::fs::write(
                dir.path().join(MFILE_NAME),
                format!("[tasks.build]\nexec = \"true\"\nstate_key = {key:?}\n"),
            )
            .unwrap();
            File::from_dir(dir.path())
        };
        for bad in ["../../etc", "/home/user", "a/b", "..", "."] {
            let err = load(bad).expect_err(bad);
            assert_eq!(err.exit_code(), Some(3), "{err}");
            let msg = err.to_string();
            assert!(msg.starts_with("`[tasks.build]` in minimal.toml"), "{msg}");
            assert!(msg.contains(&format!("{bad:?}")), "{msg}");
            assert!(msg.contains("one directory name"), "{msg}");
        }
        let file = load("dev").expect("a plain name loads");
        assert_eq!(file.tasks["build"].state_key.as_deref(), Some("dev"));
        load("").expect("an empty key means no key and loads");
    }

    /// A `[defaults]` or `[defaults.task]` `state_key` is checked as a
    /// task's is, and the refusal names the table that sets it.
    #[test]
    fn a_default_state_key_that_is_not_one_name_is_refused_at_load() {
        let dir = tempdir().unwrap();
        for table in ["[defaults]", "[defaults.task]"] {
            let load = |key: &str| {
                std::fs::write(
                    dir.path().join(MFILE_NAME),
                    format!("{table}\nstate_key = {key:?}\n"),
                )
                .unwrap();
                File::from_dir(dir.path())
            };
            let err = load("../up").expect_err("a path-shaped default key is refused");
            assert_eq!(err.exit_code(), Some(3), "{err}");
            let msg = err.to_string();
            assert!(
                msg.starts_with(&format!("`{table}` in minimal.toml")),
                "{msg}"
            );
            assert!(msg.contains("\"../up\""), "{msg}");
            let file = load("dev").expect("a plain default key loads");
            let read = if table == "[defaults]" {
                &file.defaults.state_key
            } else {
                &file.defaults.task_state_key
            };
            assert_eq!(read.as_deref(), Some("dev"), "{table}");
        }
    }

    /// For `.` and `..` the refusal says what the key names, so the value is
    /// not printed a second time as its own reason.
    #[test]
    fn a_dot_state_key_is_refused_with_what_it_names() {
        let dir = tempdir().unwrap();
        for (key, names) in [(".", "the current"), ("..", "the parent")] {
            std::fs::write(
                dir.path().join(MFILE_NAME),
                format!("[tasks.build]\nexec = \"true\"\nstate_key = {key:?}\n"),
            )
            .unwrap();
            let err = File::from_dir(dir.path()).expect_err(key);
            assert_eq!(err.exit_code(), Some(3), "{err}");
            assert_eq!(
                err.to_string(),
                format!(
                    "`[tasks.build]` in minimal.toml sets `state_key` to {key:?}, and it names \
                     {names} directory. A state key is one directory name, such as \"dev\": not \
                     `.` or `..`, and with no `/` or NUL byte."
                )
            );
        }
    }

    /// The package graph reads an upstream layer without the state-key check:
    /// the layer's tasks never run, so its keys are never used, and the user
    /// cannot fix that file.
    #[test]
    fn an_upstream_layer_with_a_bad_state_key_still_loads_for_the_graph() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[defaults.task]\nstate_key = \"../up\"\n\n\
             [tasks.build]\nexec = \"true\"\nstate_key = \"a/b\"\n",
        )
        .unwrap();
        File::from_dir(dir.path()).expect_err("the project's own file is refused");
        let layer = File::from_dir_for_graph(dir.path()).expect("a graph layer loads");
        assert_eq!(layer.tasks["build"].state_key.as_deref(), Some("a/b"));
    }

    /// The package graph reads an upstream layer whose task still sets
    /// `cmdcmd`: the graph never runs the task, and the user cannot fix that
    /// file. The project's own file is refused with exit 3.
    #[test]
    fn an_upstream_layer_with_a_cmdcmd_task_still_loads_for_the_graph() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[tasks.gen]\ncmdcmd = [\"./list-steps\"]\n\n[tasks.build]\nexec = \"true\"\n",
        )
        .unwrap();
        let refusal = File::from_dir_quiet(dir.path()).expect_err("the project's own file");
        assert_eq!(refusal.error().exit_code(), Some(3), "{}", refusal.error());
        let layer = File::from_dir_for_graph(dir.path()).expect("a graph layer loads");
        assert!(layer.task("gen").is_none());
        assert!(layer.task("build").is_some());
    }

    /// A file parsed without a path (the wire/fuzz entry point) is still
    /// refused, with wording that stands on its own without one.
    #[test]
    fn harness_key_without_a_path_names_no_file() {
        let file = File::from_toml_bytes(b"harness = \"rust\"\n").unwrap();
        let err = file.validate().expect_err("`harness` must be refused");

        assert!(matches!(err, Error::HarnessTable(None)), "{err:?}");
        let msg = err.to_string();
        assert!(msg.starts_with("the `harness` key"), "{msg}");
    }

    /// A task with two action keys is refused with an error naming the task
    /// and both keys, instead of running one and calling the other unknown.
    #[test]
    fn task_with_two_actions_is_refused() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[tasks.both]\nexec = [\"echo\", \"from-exec\"]\nbash = \"echo from-bash\"\n",
        )
        .unwrap();

        let err = File::from_dir(dir.path()).expect_err("two actions must be refused");

        assert!(matches!(err, Error::MultipleTaskActions(..)), "{err:?}");
        let msg = err.to_string();
        assert!(
            msg.starts_with("task `both` sets more than one action ("),
            "{msg}"
        );
        assert!(msg.contains("exec") && msg.contains("bash"), "{msg}");
        assert!(msg.ends_with("); set exactly one"), "{msg}");
    }

    /// BOX-049: a `timeout` that is not a duration, in `[session]` or a
    /// task, refuses the load with exit 3, naming the key and the entry.
    #[test]
    fn invalid_timeout_exit3_names_key_and_entry() {
        let takes = "but `timeout` takes a whole number of seconds, or a string of a \
                     whole number followed by s, m or h, such as \"30s\", \"5m\" or \"1h\". \
                     Fix the value.";
        let cases = [
            (
                "[defaults.session]\ntimeout = \"2 days\"\n",
                "`[defaults.session]` in minimal.toml sets `timeout` to a string that is not a duration",
            ),
            (
                "[session]\ntimeout = \"2 days\"\n",
                "`[defaults.session]` in minimal.toml sets `timeout` to a string that is not a duration",
            ),
            (
                "[tasks.lint]\nexec = [\"true\"]\ntimeout = -5\n",
                "`[tasks.lint]` in minimal.toml sets `timeout` to a negative number",
            ),
            (
                "[tasks.lint]\nexec = [\"true\"]\ntimeout = 1.5\n",
                "`[tasks.lint]` in minimal.toml sets `timeout` to a decimal number",
            ),
            (
                "[session]\ntimeout = \"9223372036854775808\"\n",
                "`[defaults.session]` in minimal.toml sets `timeout` to a duration that is too long",
            ),
        ];
        for (file, start) in cases {
            let dir = tempdir().unwrap();
            std::fs::write(dir.path().join(MFILE_NAME), file).unwrap();
            let err = File::from_dir(dir.path()).expect_err("a bad timeout is refused");
            assert!(matches!(&err, Error::InvalidSpecKey { .. }), "{err:?}");
            assert_eq!(err.exit_code(), Some(3), "{err}");
            assert_eq!(err.to_string(), format!("{start}, {takes}"));
        }

        // Every value in the grammar loads, zero included.
        for timeout in ["\"30s\"", "\"5m\"", "\"1h\"", "45", "0", "\"0s\""] {
            let file = format!("[session]\ntimeout = {timeout}\n");
            let parsed: File = toml::from_str(&file).unwrap();
            parsed.validate().expect(&file);
        }
    }

    /// BOX-203: `[[file_exports]]` on a task is a box setting, so the load
    /// does not report it as an unknown field.
    #[test]
    fn file_exports_entry_key_is_not_reported_unknown() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[tasks.build]\nexec = [\"make\"]\n\n[[tasks.build.file_exports]]\npath = \"out.txt\"\n",
        )
        .unwrap();

        let capture = Diags::of(&File::from_dir(dir.path()).expect("file_exports on a task loads"));

        let out = capture.contents();
        assert!(!out.contains("unknown fields"), "{out}");
    }

    /// #3650: a task's `[tasks.<name>.secrets]` table reaches the box's
    /// spec through the entry expansion, so the load does not report it as
    /// an unknown field.
    #[test]
    fn secrets_entry_key_is_not_reported_unknown() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[tasks.ci]\nexec = [\"true\"]\n\n[tasks.ci.secrets.GH_TOKEN]\nsource = \"broker\"\n",
        )
        .unwrap();

        let capture = Diags::of(&File::from_dir(dir.path()).expect("secrets on a task loads"));

        let out = capture.contents();
        assert!(!out.contains("unknown fields"), "{out}");

        // Another unknown key in the same task is still reported, alone.
        let task: Task = toml::from_str(
            "exec = [\"true\"]\ncolour = 1\n[secrets.GH_TOKEN]\nsource = \"broker\"\n",
        )
        .unwrap();
        assert_eq!(unknown_entry_keys(&task.extra), ["colour"]);
    }

    /// BOX-049: `timeout` in `[session]` or a task is a box setting, so the
    /// load does not report it as an unknown field.
    #[test]
    fn timeout_entry_key_is_not_reported_unknown() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[session]\ntimeout = \"8h\"\n\n[tasks.lint]\nexec = [\"true\"]\ntimeout = 90\n",
        )
        .unwrap();

        let capture =
            Diags::of(&File::from_dir(dir.path()).expect("a timeout in the grammar loads"));

        let out = capture.contents();
        assert!(!out.contains("unknown fields"), "{out}");
        assert!(!out.contains("update to a newer version"), "{out}");

        // Another unknown key in the same entry is still reported, alone.
        let task: Task = toml::from_str("exec = [\"true\"]\ntimeout = 90\ncolour = 1\n").unwrap();
        assert_eq!(unknown_entry_keys(&task.extra), ["colour"]);
    }

    /// `infrastructure_cas` is refused by the expansion with its own
    /// message, so the load does not also report it as an unknown field,
    /// in `[defaults]`, `[defaults.session]`, `[session]` or a task.
    #[test]
    fn infrastructure_cas_is_not_reported_unknown() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[defaults]\ninfrastructure_cas = []\n\n\
             [defaults.session]\ninfrastructure_cas = []\n\n\
             [tasks.lint]\nexec = [\"true\"]\ninfrastructure_cas = []\n",
        )
        .unwrap();

        let capture = Diags::of(&File::from_dir(dir.path()).expect("the file loads"));

        let out = capture.contents();
        assert!(!out.contains("unknown fields"), "{out}");

        let task: Task =
            toml::from_str("exec = [\"true\"]\ninfrastructure_cas = []\ncolour = 1\n").unwrap();
        assert_eq!(unknown_entry_keys(&task.extra), ["colour"]);
    }

    /// A task's `network` table is a box setting the spec reads, so the
    /// load does not report it as an unknown field.
    #[test]
    fn task_network_table_is_not_reported_unknown() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[tasks.reach]\nbash = \"curl\"\n\n[tasks.reach.network]\nmode = \"own_ip\"\n",
        )
        .unwrap();

        let capture = Diags::of(&File::from_dir(dir.path()).expect("a task network table loads"));

        let out = capture.contents();
        assert!(!out.contains("unknown fields"), "{out}");
        assert!(!out.contains("update to a newer version"), "{out}");

        // Another unknown key in the same task is still reported, alone.
        let task: Task =
            toml::from_str("bash = \"curl\"\ncolour = 1\n\n[network]\nmode = \"own_ip\"\n")
                .unwrap();
        assert_eq!(unknown_entry_keys(&task.extra), ["colour"]);
    }

    /// `cmdcmd` was removed from the task schema. A `[tasks.<name>]` table
    /// that sets it, alone or beside another action, does not load: exit 3,
    /// with the hint that names its replacement.
    #[test]
    fn task_with_cmdcmd_is_refused_at_load() {
        for body in [
            "[tasks.gen]\ncmdcmd = [\"./list-steps\"]\n",
            "[tasks.gen]\nexec = \"true\"\ncmdcmd = [\"./list-steps\"]\n",
        ] {
            let err = File::from_toml_bytes(body.as_bytes()).expect_err("cmdcmd is refused");
            assert_eq!(err.exit_code(), Some(3), "{body}: {err}");
            assert_eq!(
                err.to_string(),
                "`[tasks.gen]` in minimal.toml sets `cmdcmd`, which is not a box setting. \
                 The `cmdcmd` action was removed. Set the task's command in `exec` or `bash` \
                 of the same table.",
                "{body}"
            );
        }
    }

    #[test]
    fn task_with_one_action_passes_validate() {
        for action in [
            "exec = [\"echo\", \"hi\"]",
            "bash = \"echo hi\"",
            "echo = \"hi\"",
        ] {
            let file: File = toml::from_str(&format!("[tasks.one]\n{action}\n")).unwrap();
            file.validate().unwrap_or_else(|e| panic!("{action}: {e}"));
            assert!(file.tasks["one"].extra.is_empty(), "{action}");
        }
    }

    /// BEP-106: a project's `[credential-rules]` table is ignored with its
    /// own warning, not the generic unknown-field one.
    #[test]
    fn project_credential_rules_ignored_with_warning() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[credential-rules]\nrules = [{ credential = { source = \"client_env\", name = \"X\" }, action = \"ask\" }]\n",
        )
        .unwrap();
        let capture = Diags::of(&File::from_dir(dir.path()).expect("the file still reads"));
        let out = capture.contents();
        assert!(
            out.contains(boxes::credential_rules::PROJECT_CREDENTIAL_RULES_IGNORED),
            "{out}"
        );
        assert_eq!(count_unknown_warnings(&capture), 0, "{out}");
    }

    /// BEP-037: a project's `[secret-store-rules]` table, at the top level
    /// or under `[session]`, is ignored with its own warning, not the
    /// generic unknown-field one.
    #[test]
    fn project_store_rules_are_ignored_with_warning() {
        for body in [
            "[secret-store-rules.claude]\nauthorities = [\"api.anthropic.com\"]\nheader = \"x-api-key\"\n",
            "[session.secret-store-rules.claude]\nauthorities = [\"api.anthropic.com\"]\n",
        ] {
            let dir = tempdir().unwrap();
            std::fs::write(dir.path().join(MFILE_NAME), body).unwrap();
            let capture = Diags::of(&File::from_dir(dir.path()).expect("the file still reads"));
            let out = capture.contents();
            assert!(
                out.contains(boxes::core::bep::PROJECT_STORE_RULES_IGNORED),
                "{body}: {out}"
            );
            assert_eq!(count_unknown_warnings(&capture), 0, "{body}: {out}");
        }
    }

    /// NET-159: a project's top-level `[host-exposures]` table is ignored
    /// with its own warning, once, not the generic unknown-field one.
    #[test]
    fn project_host_exposures_are_ignored_with_warning() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[host-exposures.web]\nport = 8080\n",
        )
        .unwrap();
        let capture = Diags::of(&File::from_dir(dir.path()).expect("the file still reads"));
        let out = capture.contents();
        assert_eq!(
            out.matches(boxes::core::egress::PROJECT_HOST_EXPOSURES_IGNORED)
                .count(),
            1,
            "{out}"
        );
        assert_eq!(count_unknown_warnings(&capture), 0, "{out}");
    }

    /// BOX-028: `hooks_on_resume` under `[session]` or a `[tasks.*]` entry
    /// is read into the spec, and no unknown-field warning names it.
    #[test]
    fn hooks_on_resume_entry_key_is_not_reported_unknown() {
        for body in [
            "[session]\nhooks_on_resume = true\n",
            "[tasks.lint]\nbash = \"true\"\nhooks_on_resume = true\n",
        ] {
            let dir = tempdir().unwrap();
            std::fs::write(dir.path().join(MFILE_NAME), body).unwrap();
            let capture = Diags::of(&File::from_dir(dir.path()).expect("the file reads"));
            let out = capture.contents();
            assert_eq!(count_unknown_warnings(&capture), 0, "{body}: {out}");
        }
        // A key that is not known still warns beside it.
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[session]\nhooks_on_resume = true\nbogus = 1\n",
        )
        .unwrap();
        let capture = Diags::of(&File::from_dir(dir.path()).expect("the file reads"));
        let out = capture.contents();
        assert!(
            out.contains("unknown key bogus in [session] (ignored)."),
            "{out}"
        );
        assert!(!out.contains("hooks_on_resume"), "{out}");
    }

    /// #3427: the spec keys `[defaults.session]` and a task set, which
    /// expansion reads, print no unknown-fields warning, and a key that is
    /// not a spec key is named under the table the file wrote.
    #[test]
    fn spec_keys_in_defaults_session_and_tasks_are_not_reported_unknown() {
        for body in [
            "[defaults.session]\nloadout_mode = \"open\"\nlifetime = \"persistent\"\n\
             box = \"dev\"\n",
            "[tasks.lint]\nbash = \"true\"\nlifetime = \"ephemeral\"\nbox = \"lint\"\n\
             [tasks.lint.network]\nmode = \"none\"\n\
             [tasks.lint.secrets.TOKEN]\nsource = \"broker\"\n",
        ] {
            let dir = tempdir().unwrap();
            std::fs::write(dir.path().join(MFILE_NAME), body).unwrap();
            let capture = Diags::of(&File::from_dir(dir.path()).expect("the file reads"));
            let out = capture.contents();
            assert_eq!(count_unknown_warnings(&capture), 0, "{body}: {out}");
            assert!(!out.contains(NEWER_RELEASE_HELP), "{body}: {out}");
        }
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[defaults.session]\nloadout_mode = \"open\"\nbogus = 1\n",
        )
        .unwrap();
        let capture = Diags::of(&File::from_dir(dir.path()).expect("the file reads"));
        let out = capture.contents();
        assert!(
            out.contains("unknown key bogus in [defaults.session] (ignored)."),
            "{out}"
        );
        assert!(!out.contains("loadout_mode"), "{out}");
        assert!(!out.contains("in [session]"), "{out}");
    }

    /// #3190: a file's diagnostics are handed out on the first ask for a
    /// given (path, content) in this process, not on every ask. An edit
    /// hands them out again, and a file with no path always does.
    #[test]
    fn diagnostics_are_due_once_per_path_and_content() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        let old = Some(hash_bytes(b"[session]\npackages = [\"git\"]\n"));
        let new = Some(hash_bytes(b"[session]\npackages = [\"git\", \"jq\"]\n"));
        assert!(diagnostics_due(Some(&path), old), "first read reports");
        assert!(
            !diagnostics_due(Some(&path), old),
            "second read of the same file is quiet"
        );
        assert!(diagnostics_due(Some(&path), new), "an edit reports again");
        assert!(!diagnostics_due(Some(&path), new), "and only once");
        assert!(diagnostics_due(None, old), "a read with no path reports");
        assert!(diagnostics_due(None, old), "every time");
    }

    /// #3529: a parse keeps the legacy-table hints and the unknown-field
    /// warnings on the `File` and prints nothing, so a caller that owns the
    /// screen (the `min dash` TUI) can put them on its own surface. Every
    /// load returns them. The CLI's print dedups on the file path, its
    /// content and the line.
    #[test]
    fn legacy_hints_are_returned_not_printed() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(MFILE_NAME),
            "[session]\npackages = [\"git\"]\n\n[tasks.lint]\nbash = \"true\"\ncolour = 1\n",
        )
        .unwrap();
        let capture = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let first = File::from_dir(dir.path()).expect("the file reads");
        let second = File::from_dir(dir.path()).expect("the file reads again");
        drop(guard);

        // Nothing reached the log at warn or above.
        assert!(capture.contents().is_empty(), "{}", capture.contents());

        let lines = first.diagnostics();
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("hint: ")).count(),
            1,
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.starts_with("warning: ")
                && l.ends_with(": unknown key colour in [tasks.lint] (ignored).")),
            "{lines:?}"
        );
        assert_eq!(
            lines.last().map(String::as_str),
            Some(format!("help: {NEWER_RELEASE_HELP}").as_str()),
            "{lines:?}"
        );
        assert_eq!(second.diagnostics(), lines, "every load returns them");

        // The CLI's print writes each line once for each file and content.
        // A second file that gives the same lines prints them too.
        let mut printed = Vec::new();
        write_new_diagnostics(
            first.file_path().map(PathBuf::as_path),
            first.content_hash(),
            lines,
            &mut printed,
        );
        write_new_diagnostics(
            second.file_path().map(PathBuf::as_path),
            second.content_hash(),
            lines,
            &mut printed,
        );
        assert_eq!(
            String::from_utf8(printed).unwrap(),
            format!("{}\n", lines.join("\n"))
        );
        let other = tempdir().unwrap();
        std::fs::write(
            other.path().join(MFILE_NAME),
            "[session]\npackages = [\"git\"]\n",
        )
        .unwrap();
        let other = File::from_dir(other.path()).expect("the other file reads");
        let mut printed = Vec::new();
        write_new_diagnostics(
            other.file_path().map(PathBuf::as_path),
            other.content_hash(),
            &lines[..1],
            &mut printed,
        );
        assert_eq!(
            String::from_utf8(printed).unwrap(),
            format!("{}\n", lines[0])
        );

        // The same file with other content prints the same line again: the
        // daemon warns again after a file is fixed and broken the same way.
        let mut printed = Vec::new();
        write_new_diagnostics(
            first.file_path().map(PathBuf::as_path),
            first.content_hash().map(|hash| hash.wrapping_add(1)),
            &lines[..1],
            &mut printed,
        );
        assert_eq!(
            String::from_utf8(printed).unwrap(),
            format!("{}\n", lines[0])
        );

        // A parse with no path keeps the hint too.
        let bare = File::from_toml_bytes(b"[session]\npackages = [\"git\"]\n").unwrap();
        assert_eq!(bare.diagnostics().len(), 1, "{:?}", bare.diagnostics());

        // A file that the checks refuse returns its hint with the error, and
        // the quiet load prints nothing: `min dash` shows both.
        let refused = tempdir().unwrap();
        std::fs::write(
            refused.path().join(MFILE_NAME),
            "[session]\npackages = [\"git\"]\n\n[harness]\nname = \"rust\"\n",
        )
        .unwrap();
        let refusal = File::from_dir_quiet(refused.path()).expect_err("the file is refused");
        assert!(
            matches!(refusal.error(), Error::HarnessTable(_)),
            "{:?}",
            refusal.error()
        );
        assert_eq!(
            refusal.diagnostics().len(),
            1,
            "{:?}",
            refusal.diagnostics()
        );
        assert!(refusal.diagnostics()[0].starts_with("hint: "));
        assert_eq!(
            refusal.file_path(),
            Some(refused.path().join(MFILE_NAME).as_path())
        );
        let nested = refused.path().join("sub");
        std::fs::create_dir(&nested).unwrap();
        let walked = File::from_dir_recursive_quiet(&nested).expect_err("the walk is refused");
        assert_eq!(walked.diagnostics(), refusal.diagnostics());
        // A failure that is not a refusal of the checks has no lines.
        let empty = tempdir().unwrap();
        let missing = File::from_dir_quiet(empty.path()).expect_err("no file");
        assert!(matches!(missing.error(), Error::NotFound));
        assert!(missing.diagnostics().is_empty());
    }

    /// Reads `body` as a project's `minimal.toml` and returns the warnings
    /// it prints and the file's path.
    fn load_warnings(body: &str) -> (String, PathBuf, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, body).unwrap();
        let capture = Diags::of(&File::from_dir(dir.path()).expect("the file reads"));
        (capture.contents(), path, dir)
    }

    /// #4081: on 0.8, a `profile` in any table still loads, and each one
    /// warns, naming the table that sets it and where its packages go.
    #[test]
    fn profile_in_any_table_warns_and_loads() {
        let body = "\
[defaults]
profile = \"old\"

[defaults.session]
profile = \"s\"

[defaults.devbox]
profile = \"d\"

[box_types.devbox]
extends = \"session\"
defaults = { profile = \"t\" }

[sessions.shell]
profile = \"dev\"

[boxes.web]
type = \"devbox\"
profile = \"w\"

[tasks.lint]
bash = \"true\"
profile = \"ci\"
";
        let (out, _path, _dir) = load_warnings(body);
        for line in [
            "warning: [defaults]profile = \"old\" defined, but profiles were removed in 0.5.1; \
             move its packages to each task's [tasks.<name>] packages (or [stack] \
             build_packages / runtime_packages, which apply to every task)",
            "warning: [tasks.lint]profile = \"ci\" defined, but profiles were removed in \
             0.5.1; move its packages to [tasks.lint] packages",
            "warning: [defaults.session]profile = \"s\" defined, but profiles were removed \
             in 0.5.1; move its packages to [defaults.session] packages",
            "warning: [sessions.shell]profile = \"dev\" defined, but profiles were removed \
             in 0.5.1; move its packages to [sessions.shell] packages",
            "warning: [boxes.web]profile = \"w\" defined, but profiles were removed in \
             0.5.1; move its packages to [boxes.web] packages",
            "warning: [defaults.devbox]profile = \"d\" defined, but profiles were removed \
             in 0.5.1; move its packages to [defaults.devbox] packages",
            "warning: [box_types.devbox.defaults]profile = \"t\" defined, but profiles were \
             removed in 0.5.1; move its packages to [box_types.devbox.defaults] packages",
        ] {
            assert!(out.contains(line), "{line}\n{out}");
        }
        assert!(!out.contains("unknown key"), "{out}");
    }

    /// #4006: an unknown key at the top level is a typo or a table out of
    /// place, so it gets no upgrade hint. The warning names the file by its
    /// absolute path, whatever path the command loaded it by.
    #[test]
    fn top_level_unknown_key_has_no_upgrade_hint_and_an_absolute_path() {
        let (out, path, _dir) = load_warnings("bogus = 1\n");
        assert!(
            out.contains(&format!("{}: unknown key bogus (ignored).", path.display())),
            "{out}"
        );
        assert!(!out.contains(NEWER_RELEASE_HELP), "{out}");
        assert!(path.is_absolute());
    }

    /// #3188: the entry tables, `[box_types]`, the box settings in
    /// `[defaults]` and a `[defaults.<type>]` table are read by `entry` and
    /// `expand`, so no unknown-field warning names them.
    #[test]
    fn entry_shape_tables_are_not_reported_unknown() {
        let body = "\
[defaults]
timeout = \"30s\"

[defaults.session]
packages = [\"git\"]

[defaults.devbox]
pty_enabled = true

[box_types.devbox]
extends = \"session\"

[sessions.shell]

[boxes.dev]
type = \"devbox\"

[tasks.lint]
bash = \"true\"
";
        let (out, _path, _dir) = load_warnings(body);
        assert!(!out.contains(": unknown key"), "{out}");
        assert!(!out.contains(NEWER_RELEASE_HELP), "{out}");
    }

    /// #3188: a key nothing reads still warns, and the warning names the
    /// file's path rather than a bare `minimal.toml`.
    #[test]
    fn unknown_keys_still_warn_and_name_the_files_path() {
        let (out, path, _dir) = load_warnings(
            "bogus = 1\n\n[defaults]\nnot_a_setting = 1\n\n[defaults.nosuchtype]\nx = 1\n",
        );
        let shown = path.display();
        assert!(
            out.contains(&format!("{shown}: unknown key bogus (ignored).")),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "{shown}: unknown keys nosuchtype, not_a_setting in [defaults] (ignored)."
            )),
            "{out}"
        );
        assert!(
            out.contains(&format!("help: {NEWER_RELEASE_HELP}")),
            "{out}"
        );
    }

    /// The diagnostics of a load, joined into one text, for the tests that
    /// look for a line in them.
    struct Diags(String);

    impl Diags {
        fn of(file: &File) -> Self {
            Self(file.diagnostics().join("\n"))
        }

        fn contents(&self) -> String {
            self.0.clone()
        }
    }

    fn count_unknown_warnings(capture: &Diags) -> usize {
        capture
            .contents()
            .lines()
            .filter(|line| line.contains(": unknown key"))
            .count()
    }

    /// Minimal `MakeWriter` that records formatted tracing output into a
    /// shared buffer so tests can assert on emitted warnings.
    #[derive(Clone)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl CaptureWriter {
        fn default() -> Self {
            Self(Arc::new(Mutex::new(Vec::new())))
        }

        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureWriter(self.0.clone())
        }
    }

    /// One lock directory for the whole test process, so tests never write
    /// to the real state directory; lock files are keyed by each test's
    /// own temp path, so tests do not contend.
    static TEST_LOCK_DIR: LazyLock<tempfile::TempDir> = LazyLock::new(|| tempdir().unwrap());

    thread_local! {
        /// Makes this thread's directory `flock` fail with `EBADF`, as NFS
        /// answers, so a test reaches the state-directory lock.
        pub(super) static REFUSE_DIRECTORY_FLOCK: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
    }

    /// Runs `f` with this thread's directory `flock` refused.
    fn with_directory_flock_refused<T>(f: impl FnOnce() -> T) -> T {
        REFUSE_DIRECTORY_FLOCK.set(true);
        let out = f();
        REFUSE_DIRECTORY_FLOCK.set(false);
        out
    }

    const TEST_TIMEOUT: Duration = Duration::from_secs(60);

    fn edit_in_test(
        path: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, Error>,
    ) -> Result<(), Error> {
        File::edit_exclusively_in(Some(TEST_LOCK_DIR.path()), TEST_TIMEOUT, path, edit)
    }

    #[test]
    fn edit_exclusively_serializes_writers() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, "[stack]\nname = \"base\"\n").unwrap();

        let writers: Vec<String> = (0..8).map(|i| format!("k{i} = {i}\n")).collect();
        std::thread::scope(|s| {
            for line in &writers {
                let path = &path;
                s.spawn(move || {
                    edit_in_test(path, |content| {
                        let Some(mut content) = content.map(str::to_string) else {
                            panic!("minimal.toml vanished under the lock");
                        };
                        content.push_str(line);
                        Ok(Some(content))
                    })
                    .unwrap();
                });
            }
        });

        let final_content = std::fs::read_to_string(&path).unwrap();
        for line in &writers {
            assert!(
                final_content.contains(line),
                "lost edit `{line:?}`; file:\n{final_content}"
            );
        }
    }

    #[test]
    fn edit_exclusively_never_exposes_a_torn_write() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, "[stack]\nname = \"base\"\n").unwrap();

        std::thread::scope(|s| {
            s.spawn(|| {
                for i in 0..64 {
                    edit_in_test(&path, |content| {
                        let mut content = content
                            .expect("minimal.toml vanished under the lock")
                            .to_string();
                        content.push_str(&format!("k{i} = {i}\n"));
                        Ok(Some(content))
                    })
                    .unwrap();
                }
            });
            s.spawn(|| {
                for _ in 0..512 {
                    // The atomic-replace write means every read observes
                    // either the old or the new file — never a truncated
                    // prefix of one, which `std::fs::write` in place can
                    // produce. A torn write leaves a partial table that
                    // fails to parse as a whole document.
                    let content = std::fs::read_to_string(&path).unwrap();
                    toml::from_str::<toml::Value>(&content).unwrap_or_else(|e| {
                        panic!("torn read: {e}; content: {content:?}");
                    });
                }
            });
        });
    }

    #[test]
    fn link_missing_repo_and_dir_names_the_fields() {
        let err = File::from_toml_bytes(indoc! {b"
            [upstream]
            branch = \"main\"
        "})
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("`repo`"), "message: {msg}");
        assert!(msg.contains("`dir`"), "message: {msg}");
        assert!(msg.contains("[upstream]"), "message: {msg}");
    }

    /// A sideload missing `repo`/`dir` is mapped too, and the message
    /// points at the sideload's table rather than at `[upstream]`. Also
    /// pins the serde wording the mapping matches on.
    #[test]
    fn sideload_missing_repo_and_dir_names_the_table_and_line() {
        let err = File::from_toml_bytes(indoc! {b"
            [upstream]
            repo = \"https://example.com/pkgs.git\"

            [[upstream.sideload]]
            dir = \"../local\"

            [[upstream.sideload]]
            branch = \"main\"
        "})
        .unwrap_err();
        assert!(
            matches!(err, Error::LinkConfig { .. }),
            "not mapped to LinkConfig: {err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("`repo`"), "message: {msg}");
        assert!(msg.contains("[[upstream.sideload]]"), "message: {msg}");
        assert!(msg.contains("line 7"), "message: {msg}");
        assert!(!msg.contains("untagged"), "message: {msg}");
    }

    /// #3971: a file that sets a 0.7 `vars` key and a link table with no
    /// `repo` or `dir` gets the same mapped error, with its line and table,
    /// as the same file without the `vars` key.
    #[test]
    fn link_config_error_keeps_its_place_with_a_legacy_vars_key() {
        let control = indoc! {b"
            [sessions.dev]

            [upstream]
            branch = \"main\"
        "};
        let legacy = indoc! {b"
            [sessions.dev.vars]
            A = \"1\"

            [upstream]
            branch = \"main\"
        "};
        for (what, bytes, table, line) in [
            ("no legacy key", &control[..], "[upstream]", "line 3"),
            ("a legacy vars key", &legacy[..], "[upstream]", "line 4"),
        ] {
            let err = File::from_toml_bytes(bytes).unwrap_err();
            assert!(matches!(err, Error::LinkConfig { .. }), "{what}: {err:?}");
            let msg = err.to_string();
            assert!(msg.contains(table), "{what}: {msg}");
            assert!(msg.contains(line), "{what}: {msg}");
            assert!(msg.contains("`repo`"), "{what}: {msg}");
        }
        let sideload = indoc! {b"
            [sessions.dev.vars]
            A = \"1\"

            [upstream]
            repo = \"https://example.com/pkgs.git\"

            [[upstream.sideload]]
            branch = \"main\"
        "};
        let err = File::from_toml_bytes(sideload).unwrap_err();
        assert!(matches!(err, Error::LinkConfig { .. }), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("[[upstream.sideload]]"), "{msg}");
        assert!(msg.contains("line 7"), "{msg}");
    }

    /// A second editor waits while the lock is held, including one that
    /// names the file through a symlink: both spellings share one lock.
    #[test]
    #[cfg(unix)]
    fn edit_exclusively_waits_for_the_holder_across_spellings() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, "[stack]\nname = \"base\"\n").unwrap();
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&path, &link).unwrap();

        let held = File::lock_for(
            Some(TEST_LOCK_DIR.path()),
            &std::fs::canonicalize(&path).unwrap(),
            TEST_TIMEOUT,
        )
        .unwrap()
        .expect("flock is supported on the test filesystem");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                edit_in_test(&link, |content| Ok(content.map(|c| format!("{c}k = 1\n")))).unwrap();
                tx.send(()).unwrap();
            });
            assert!(
                rx.recv_timeout(std::time::Duration::from_millis(300))
                    .is_err(),
                "the edit ran while another holder had the lock"
            );
            drop(held);
            rx.recv_timeout(std::time::Duration::from_secs(30))
                .expect("the edit runs once the lock is released");
        });
        assert!(std::fs::read_to_string(&path).unwrap().contains("k = 1"));
    }

    #[test]
    fn edit_exclusively_creates_a_missing_file_at_the_requested_path() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);

        edit_in_test(&path, |content| {
            assert!(content.is_none(), "a missing file reads as None");
            Ok(Some("[stack]\nname = \"base\"\n".to_string()))
        })
        .unwrap();

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "[stack]\nname = \"base\"\n"
        );
    }

    #[test]
    #[cfg(unix)]
    fn edit_exclusively_follows_a_symlink_instead_of_replacing_it() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("real.toml");
        std::fs::write(&target, "[stack]\nname = \"base\"\n").unwrap();
        let link = dir.path().join(MFILE_NAME);
        std::os::unix::fs::symlink(&target, &link).unwrap();

        edit_in_test(&link, |content| {
            let mut content = content.expect("target vanished").to_string();
            content.push_str("k = \"v\"\n");
            Ok(Some(content))
        })
        .unwrap();

        assert!(
            std::fs::symlink_metadata(&link)
                .expect("symlink entry vanished")
                .file_type()
                .is_symlink(),
            "the edit replaced the symlink entry itself"
        );
        let content = std::fs::read_to_string(&target).unwrap();
        assert!(content.contains("k = \"v\""), "content: {content}");
    }

    #[test]
    fn edit_exclusively_refuses_a_dangling_symlink() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("missing.toml");
        let link = dir.path().join(MFILE_NAME);
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = edit_in_test(&link, |_| Ok(Some("k = \"v\"\n".to_string()))).unwrap_err();

        assert_eq!(
            err.to_string(),
            format!(
                "resolving I/O error at path {0}: symlink to {1}, which does not exist; \
                 create {1} or replace the link with a file",
                link.display(),
                target.display()
            )
        );
        assert!(
            std::fs::symlink_metadata(&link).unwrap().is_symlink(),
            "the edit replaced the dangling symlink"
        );
        assert!(!target.exists(), "the edit created the link's target");
    }

    fn edit_within_test(
        root: &Path,
        path: &Path,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>, Error>,
    ) -> Result<(), Error> {
        File::edit_exclusively_within_in(Some(TEST_LOCK_DIR.path()), TEST_TIMEOUT, root, path, edit)
    }

    fn append_k(content: Option<&str>) -> Result<Option<String>, Error> {
        let mut content = content.unwrap_or_default().to_string();
        content.push_str("k = \"v\"\n");
        Ok(Some(content))
    }

    const BASE: &str = "[stack]\nname = \"base\"\n";

    /// A workspace `ws` beside a file `outside.toml` that is not in it.
    fn workspace_and_outside() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempdir().unwrap();
        let root = dir.path().join("ws");
        std::fs::create_dir(&root).unwrap();
        let outside = dir.path().join("outside.toml");
        std::fs::write(&outside, BASE).unwrap();
        (dir, root, outside)
    }

    /// Whether the edit or read of a file under `root` refuses every link
    /// rather than following it: the fallback, taken off Linux and on a Linux
    /// kernel without `openat2`.
    fn refuses_every_link(root: &Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            takes_the_no_openat2_fallback(root)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = root;
            true
        }
    }

    /// The edit or read was refused with a refusal that names the file by
    /// its path under the workspace and says what to do: as leading outside the
    /// workspace, or, where every link is refused, as a link. The fallback
    /// does not look where a link leads, so it must not say.
    fn assert_link_refusal(err: &Error, root: &Path) {
        let text = err.to_string();
        if refuses_every_link(root) {
            assert!(
                text.contains("cannot follow a link here") && !text.contains("leads outside"),
                "error: {text}"
            );
            assert!(
                text.contains("Replace the link with a regular file"),
                "error: {text}"
            );
        } else {
            assert!(
                text.contains("leads outside its workspace"),
                "error: {text}"
            );
            assert!(
                text.contains("or with a relative link that stays in the workspace"),
                "error: {text}"
            );
        }
        let Error::IO(_, shown, _) = err else {
            panic!("not an I/O refusal: {err:?}");
        };
        assert!(
            shown.is_relative() && !text.contains(&*root.to_string_lossy()),
            "the refusal shows the daemon's path: {text}"
        );
    }

    /// The edit was refused as leading out of the workspace, `outside` is
    /// unchanged, and `link` is still the link it was.
    fn assert_refused_outside(err: &Error, outside: &Path, link: &Path, target: &Path) {
        assert_link_refusal(err, link.parent().unwrap());
        assert_eq!(std::fs::read_to_string(outside).unwrap(), BASE);
        assert_eq!(
            std::fs::read_link(link).expect("the link entry was replaced"),
            target
        );
    }

    #[test]
    fn edit_within_edits_a_plain_file_in_place() {
        let (_dir, root, _) = workspace_and_outside();
        let path = root.join(MFILE_NAME);
        std::fs::write(&path, BASE).unwrap();

        edit_within_test(&root, &path, append_k).unwrap();

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{BASE}k = \"v\"\n")
        );
        let names: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            vec![OsString::from(MFILE_NAME)],
            "no temp left behind"
        );
    }

    #[test]
    fn edit_within_creates_a_missing_file() {
        let (_dir, root, _) = workspace_and_outside();
        let path = root.join(MFILE_NAME);

        edit_within_test(&root, &path, append_k).unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "k = \"v\"\n");
    }

    #[test]
    fn edit_within_refuses_an_absolute_link_out_of_the_workspace() {
        let (_dir, root, outside) = workspace_and_outside();
        let link = root.join(MFILE_NAME);
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let err = edit_within_test(&root, &link, append_k).unwrap_err();

        assert_refused_outside(&err, &outside, &link, &outside);
    }

    #[test]
    fn edit_within_refuses_a_relative_link_out_of_the_workspace() {
        let (_dir, root, outside) = workspace_and_outside();
        let link = root.join(MFILE_NAME);
        let target = Path::new("../outside.toml");
        std::os::unix::fs::symlink(target, &link).unwrap();

        let err = edit_within_test(&root, &link, append_k).unwrap_err();

        assert_refused_outside(&err, &outside, &link, target);
    }

    #[test]
    fn edit_within_refuses_a_dot_minimal_link_out_of_the_workspace() {
        let (dir, root, _) = workspace_and_outside();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let outside = elsewhere.join(MFILE_NAME);
        std::fs::write(&outside, BASE).unwrap();
        let link = root.join(".minimal");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();

        let path = root.join(".minimal").join(MFILE_NAME);
        let err = edit_within_test(&root, &path, append_k).unwrap_err();

        assert_refused_outside(&err, &outside, &link, &elsewhere);
    }

    #[test]
    fn edit_within_edits_the_dot_minimal_layout() {
        let (_dir, root, _) = workspace_and_outside();
        std::fs::create_dir(root.join(".minimal")).unwrap();
        let path = root.join(".minimal").join(MFILE_NAME);
        std::fs::write(&path, BASE).unwrap();

        edit_within_test(&root, &path, append_k).unwrap();

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{BASE}k = \"v\"\n")
        );
    }

    #[test]
    fn edit_within_refuses_a_path_outside_the_root() {
        let (_dir, root, outside) = workspace_and_outside();

        let err = edit_within_test(&root, &outside, append_k).unwrap_err();

        assert!(
            err.to_string().contains("not a file under the workspace"),
            "error: {err}"
        );
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), BASE);
    }

    /// Whether the edit of a file at `root` takes the fallback for a kernel
    /// without `openat2`. It makes the first call [`File::edit_confined`]
    /// makes and checks the one answer that sends it to the fallback,
    /// `ENOSYS`. An `EPERM` (a seccomp filter) fails the edit there instead.
    #[cfg(target_os = "linux")]
    fn takes_the_no_openat2_fallback(root: &Path) -> bool {
        use std::os::fd::AsFd as _;

        let root_fd = beneath::open_root(root).unwrap();
        match beneath::open_beneath(root_fd.as_fd(), Path::new(""), beneath::DIR_FLAGS) {
            Ok(_) => false,
            Err(e) => e.raw_os_error() == Some(libc::ENOSYS),
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn edit_within_refuses_a_dangling_link() {
        let (_dir, root, _) = workspace_and_outside();
        let link = root.join(MFILE_NAME);
        let target = Path::new("missing.toml");
        std::os::unix::fs::symlink(target, &link).unwrap();

        let err = edit_within_test(&root, &link, append_k).unwrap_err();

        if takes_the_no_openat2_fallback(&root) {
            eprintln!(
                "this kernel has no openat2: checking the fallback's refusal of every link instead"
            );
            assert_link_refusal(&err, &root);
        } else {
            assert!(err.to_string().contains("does not exist"), "error: {err}");
        }
        assert_eq!(std::fs::read_link(&link).unwrap(), target);
        assert!(
            !root.join(target).exists(),
            "the edit created the link's target"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn edit_within_follows_a_relative_link_that_stays_inside() {
        let (_dir, root, _) = workspace_and_outside();
        std::fs::create_dir(root.join("conf")).unwrap();
        let real = root.join("conf").join("real.toml");
        std::fs::write(&real, BASE).unwrap();
        let link = root.join(MFILE_NAME);
        let target = Path::new("conf/real.toml");
        std::os::unix::fs::symlink(target, &link).unwrap();

        if takes_the_no_openat2_fallback(&root) {
            eprintln!(
                "this kernel has no openat2: checking the fallback's refusal of every link instead"
            );
            let err = edit_within_test(&root, &link, append_k).unwrap_err();
            assert_link_refusal(&err, &root);
            assert_eq!(std::fs::read_to_string(&real).unwrap(), BASE);
            assert_eq!(std::fs::read_link(&link).unwrap(), target);
            return;
        }

        edit_within_test(&root, &link, append_k).unwrap();

        assert_eq!(
            std::fs::read_to_string(&real).unwrap(),
            format!("{BASE}k = \"v\"\n")
        );
        assert_eq!(
            std::fs::read_link(&link).expect("the link entry was replaced"),
            target
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn edit_within_keeps_a_private_file_private() {
        let (_dir, root, _) = workspace_and_outside();
        let path = root.join(MFILE_NAME);
        std::fs::write(&path, BASE).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        edit_within_test(&root, &path, append_k).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// A `minimal.toml` that loads: the one the daemon scaffolds.
    const READABLE: &str = "[defaults.session]\npackages = [\"base\", \"vim\"]\n";

    /// Not TOML, so a parse of it would quote it back: a refusal must not.
    const OUTSIDE_SECRET: &str = "outside-secret = = 1\n";

    /// The read was refused as leading out of the workspace (or, where
    /// every link is refused, as a link), nothing of the file outside is in
    /// the error, and `link` is still the link it was.
    fn assert_read_refused(err: &Error, link: &Path, target: &Path) {
        assert_link_refusal(err, link.parent().unwrap());
        let shown = format!("{err} {err:?}");
        assert!(
            !shown.contains("outside-secret"),
            "the refusal carries the content of the file outside: {shown}"
        );
        assert_eq!(
            std::fs::read_link(link).expect("the link entry was replaced"),
            target
        );
    }

    #[test]
    fn from_dir_within_reads_a_plain_file() {
        let (_dir, root, _) = workspace_and_outside();
        let path = root.join(MFILE_NAME);
        std::fs::write(&path, READABLE).unwrap();

        let file = File::from_dir_within(&root).unwrap();

        assert_eq!(file.file_path(), Some(&path));
        assert!(matches!(file.layout(), Some(Layout::Root)));
    }

    #[test]
    fn from_dir_within_reads_the_dot_minimal_layout() {
        let (_dir, root, _) = workspace_and_outside();
        std::fs::create_dir(root.join(".minimal")).unwrap();
        let path = root.join(".minimal").join(MFILE_NAME);
        std::fs::write(&path, READABLE).unwrap();

        let file = File::from_dir_within(&root).unwrap();

        assert_eq!(file.file_path(), Some(&path));
        assert!(matches!(file.layout(), Some(Layout::DotMinimal)));
    }

    /// inbox#1258: a layer beneath the workspace reads as the graph reads
    /// it, through the confined read.
    #[test]
    fn from_dir_within_for_graph_reads_a_layer_beneath_the_root() {
        let (_dir, root, _) = workspace_and_outside();
        std::fs::create_dir_all(root.join("vendor").join("pkgs")).unwrap();
        let path = root.join("vendor").join("pkgs").join(MFILE_NAME);
        std::fs::write(&path, READABLE).unwrap();

        let file =
            File::from_dir_within_for_graph(&root, root.join("vendor").join("pkgs")).unwrap();

        assert_eq!(file.file_path(), Some(&path));
    }

    /// inbox#1258: a layer directory beneath the workspace that is a link
    /// out of it is refused, with nothing of the file it leads to.
    #[test]
    fn from_dir_within_for_graph_refuses_a_layer_directory_that_links_out() {
        let (dir, root, _) = workspace_and_outside();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join(MFILE_NAME), OUTSIDE_SECRET).unwrap();
        let link = root.join("pkgs");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();

        let err = File::from_dir_within_for_graph(&root, &link).unwrap_err();

        assert_read_refused(&err, &link, &elsewhere);
    }

    #[test]
    fn from_dir_within_finds_no_file_in_an_empty_workspace() {
        let (_dir, root, _) = workspace_and_outside();

        let err = File::from_dir_within(&root).unwrap_err();

        assert!(matches!(err, Error::NotFound), "error: {err}");
    }

    #[test]
    fn from_dir_within_refuses_an_absolute_link_out_of_the_workspace() {
        let (_dir, root, outside) = workspace_and_outside();
        std::fs::write(&outside, OUTSIDE_SECRET).unwrap();
        let link = root.join(MFILE_NAME);
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        assert_read_refused(&err, &link, &outside);
    }

    #[test]
    fn from_dir_within_refuses_a_relative_link_out_of_the_workspace() {
        let (_dir, root, outside) = workspace_and_outside();
        std::fs::write(&outside, OUTSIDE_SECRET).unwrap();
        let link = root.join(MFILE_NAME);
        let target = Path::new("../outside.toml");
        std::os::unix::fs::symlink(target, &link).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        assert_read_refused(&err, &link, target);
    }

    #[test]
    fn from_dir_within_refuses_a_dot_minimal_link_out_of_the_workspace() {
        let (dir, root, _) = workspace_and_outside();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join(MFILE_NAME), OUTSIDE_SECRET).unwrap();
        let link = root.join(".minimal");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        assert_read_refused(&err, &link, &elsewhere);
    }

    #[test]
    fn from_dir_within_refuses_a_dangling_link() {
        let (_dir, root, _) = workspace_and_outside();
        let link = root.join(MFILE_NAME);
        let target = Path::new("missing.toml");
        std::os::unix::fs::symlink(target, &link).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        if refuses_every_link(&root) {
            eprintln!("no openat2 here: checking the fallback's refusal of every link instead");
            assert_link_refusal(&err, &root);
        } else {
            assert!(err.to_string().contains("does not exist"), "error: {err}");
        }
        assert_eq!(std::fs::read_link(&link).unwrap(), target);
    }

    #[test]
    fn from_dir_within_refuses_a_dangling_dot_minimal_link() {
        let (_dir, root, _) = workspace_and_outside();
        let link = root.join(".minimal");
        let target = Path::new("missing-dir");
        std::os::unix::fs::symlink(target, &link).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        if refuses_every_link(&root) {
            eprintln!("no openat2 here: checking the fallback's refusal of every link instead");
            assert_link_refusal(&err, &root);
        } else {
            assert!(
                err.to_string()
                    .contains("symlink to a directory that does not exist"),
                "error: {err}"
            );
            let Error::IO(_, shown, _) = &err else {
                panic!("not an I/O refusal: {err:?}");
            };
            assert_eq!(shown, Path::new(".minimal"));
        }
        assert_eq!(std::fs::read_link(&link).unwrap(), target);
        assert!(!root.join(target).exists(), "the read created the target");
    }

    #[test]
    fn from_dir_within_finds_no_file_beside_a_dot_minimal_link_to_an_empty_directory() {
        let (_dir, root, _) = workspace_and_outside();
        std::fs::create_dir(root.join("conf")).unwrap();
        let link = root.join(".minimal");
        std::os::unix::fs::symlink("conf", &link).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        if refuses_every_link(&root) {
            eprintln!("no openat2 here: checking the fallback's refusal of every link instead");
            assert_link_refusal(&err, &root);
            return;
        }
        assert!(matches!(err, Error::NotFound), "error: {err}");
    }

    #[test]
    fn from_dir_within_follows_a_relative_link_that_stays_inside() {
        let (_dir, root, _) = workspace_and_outside();
        std::fs::create_dir(root.join("conf")).unwrap();
        std::fs::write(root.join("conf").join("real.toml"), READABLE).unwrap();
        let link = root.join(MFILE_NAME);
        let target = Path::new("conf/real.toml");
        std::os::unix::fs::symlink(target, &link).unwrap();

        if refuses_every_link(&root) {
            eprintln!("no openat2 here: checking the fallback's refusal of every link instead");
            let err = File::from_dir_within(&root).unwrap_err();
            assert_link_refusal(&err, &root);
            assert_eq!(std::fs::read_link(&link).unwrap(), target);
            return;
        }

        let file = File::from_dir_within(&root).unwrap();

        assert_eq!(file.file_path(), Some(&link));
        assert!(matches!(file.layout(), Some(Layout::Root)));
    }

    /// Makes a FIFO at `path`.
    fn mkfifo(path: &Path) {
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a NUL-terminated string that outlives the call.
        let r = unsafe { libc::mkfifo(c.as_ptr(), 0o644) };
        assert_eq!(r, 0, "mkfifo: {}", std::io::Error::last_os_error());
    }

    /// Runs `read` on a thread and gives its answer, failing the test if
    /// the read is still blocked after a while rather than hanging it.
    fn without_blocking(read: impl FnOnce() -> Result<(), String> + Send + 'static) -> String {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(read()).unwrap());
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => panic!("the read was not refused"),
            Ok(Err(text)) => text,
            Err(_) => panic!("the read blocked"),
        }
    }

    /// The read was refused as not a regular file, naming the file by its
    /// path under the workspace.
    fn assert_not_regular(text: &str) {
        assert!(
            text.contains("minimal.toml")
                && text.contains("not a regular file, so the read is refused")
                && text.contains("Replace it with a regular file"),
            "error: {text}"
        );
    }

    /// The fallback read, taken off Linux and on a kernel without
    /// `openat2`, called directly: on Linux the tests cannot force it.
    fn read_by_fallback(root: &Path) -> Result<Option<Vec<u8>>, Error> {
        File::read_checking_components(root, Path::new(MFILE_NAME), &root.join(MFILE_NAME))
    }

    #[test]
    fn from_dir_within_refuses_a_fifo_without_blocking() {
        let (_dir, root, _) = workspace_and_outside();
        mkfifo(&root.join(MFILE_NAME));

        let text = without_blocking(move || {
            File::from_dir_within(&root)
                .map(|_| ())
                .map_err(|e| e.to_string())
        });

        assert_not_regular(&text);
    }

    #[test]
    fn from_dir_within_refuses_a_directory() {
        let (_dir, root, _) = workspace_and_outside();
        std::fs::create_dir(root.join(MFILE_NAME)).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        assert_not_regular(&err.to_string());
    }

    /// A workspace with both layouts: a readable `minimal.toml` at the
    /// root, and `.minimal/` made, for the caller to put something in.
    fn workspace_with_both_layouts() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (dir, root, _) = workspace_and_outside();
        std::fs::write(root.join(MFILE_NAME), READABLE).unwrap();
        std::fs::create_dir(root.join(".minimal")).unwrap();
        let other = root.join(".minimal").join(MFILE_NAME);
        (dir, root, other)
    }

    /// The load reported both layouts, naming the two files.
    fn assert_conflicting_layouts(err: &Error, root: &Path, other: &Path) {
        let Error::ConflictingLayouts(paths) = err else {
            panic!("not a conflict of layouts: {err:?}");
        };
        assert_eq!(paths, &vec![root.join(MFILE_NAME), other.to_path_buf()]);
    }

    #[test]
    fn from_dir_within_reports_conflicting_layouts() {
        let (_dir, root, other) = workspace_with_both_layouts();
        std::fs::write(&other, READABLE).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        assert_conflicting_layouts(&err, &root, &other);
    }

    #[test]
    fn from_dir_within_reports_conflicting_layouts_without_opening_a_fifo() {
        let (_dir, root, other) = workspace_with_both_layouts();
        mkfifo(&other);

        let (tx, rx) = std::sync::mpsc::channel();
        let read_root = root.clone();
        std::thread::spawn(move || {
            let answer = match File::from_dir_within(&read_root) {
                Err(Error::ConflictingLayouts(paths)) => Ok(paths),
                Err(e) => Err(e.to_string()),
                Ok(_) => Err("the load succeeded".to_string()),
            };
            tx.send(answer).unwrap();
        });
        let paths = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(answer) => answer.expect("not a conflict of layouts"),
            Err(_) => panic!("the load blocked"),
        };

        // Only a look-up of the FIFO reports the conflict: an open of it is
        // refused as not a regular file instead.
        assert_eq!(paths, vec![root.join(MFILE_NAME), other]);
    }

    #[test]
    fn from_dir_within_reports_conflicting_layouts_without_reading_the_other_file() {
        // Root may open a file whatever its mode, so the open would not fail.
        // SAFETY: geteuid reads the caller's effective uid. It has no side
        // effects and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let (_dir, root, other) = workspace_with_both_layouts();
        std::fs::write(&other, READABLE).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o000)).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        // A read of the file fails with permission denied: only a look-up
        // that leaves its content alone reports the conflict.
        assert_conflicting_layouts(&err, &root, &other);
    }

    #[test]
    fn from_dir_within_refuses_a_conflicting_link_out_of_the_workspace() {
        let (_dir, root, other) = workspace_with_both_layouts();
        let outside = root.parent().unwrap().join("outside.toml");
        std::fs::write(&outside, OUTSIDE_SECRET).unwrap();
        std::os::unix::fs::symlink(&outside, &other).unwrap();

        let err = File::from_dir_within(&root).unwrap_err();

        assert_read_refused(&err, &other, &outside);
    }

    #[test]
    fn fallback_read_refuses_a_fifo_without_blocking() {
        let (_dir, root, _) = workspace_and_outside();
        mkfifo(&root.join(MFILE_NAME));

        let text = without_blocking(move || {
            read_by_fallback(&root)
                .map(|_| ())
                .map_err(|e| e.to_string())
        });

        assert_not_regular(&text);
    }

    #[test]
    fn fallback_read_refuses_a_directory() {
        let (_dir, root, _) = workspace_and_outside();
        std::fs::create_dir(root.join(MFILE_NAME)).unwrap();

        let err = read_by_fallback(&root).unwrap_err();

        assert_not_regular(&err.to_string());
        let Error::IO(_, shown, _) = &err else {
            panic!("not an I/O refusal: {err:?}");
        };
        assert_eq!(shown, Path::new(MFILE_NAME));
    }

    #[test]
    fn fallback_read_reads_a_plain_file() {
        let (_dir, root, _) = workspace_and_outside();
        std::fs::write(root.join(MFILE_NAME), READABLE).unwrap();

        let data = read_by_fallback(&root).unwrap();

        assert_eq!(data.as_deref(), Some(READABLE.as_bytes()));
    }

    #[test]
    fn fallback_read_finds_no_missing_file() {
        let (_dir, root, _) = workspace_and_outside();

        assert_eq!(read_by_fallback(&root).unwrap(), None);
    }

    #[test]
    fn fallback_read_refuses_a_link() {
        let (_dir, root, outside) = workspace_and_outside();
        std::fs::write(&outside, OUTSIDE_SECRET).unwrap();
        let link = root.join(MFILE_NAME);
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let err = read_by_fallback(&root).unwrap_err();

        let text = err.to_string();
        assert!(text.contains("cannot follow a link here"), "error: {text}");
        assert!(!text.contains("outside-secret"), "error: {text}");
    }

    #[test]
    fn edit_exclusively_gives_a_new_file_the_mode_fs_write_would() {
        // Compare with a file std::fs::write creates under the same umask;
        // setting the umask here would race the other test threads.
        let dir = tempdir().unwrap();
        let reference = dir.path().join("reference");
        std::fs::write(&reference, "").unwrap();
        let expected = std::fs::metadata(&reference).unwrap().permissions().mode() & 0o777;
        let path = dir.path().join(MFILE_NAME);

        edit_in_test(&path, |_| Ok(Some("k = \"v\"\n".to_string()))).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, expected,
            "mode {mode:o}, std::fs::write gives {expected:o}"
        );
        if expected & 0o022 == 0 {
            assert_eq!(
                mode & 0o022,
                0,
                "a new file is group/world-writable: {mode:o}"
            );
        }
    }

    #[test]
    fn edit_exclusively_keeps_a_private_file_private() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, "k = \"v\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        edit_in_test(&path, |_| Ok(Some("k = \"w\"\n".to_string()))).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode {mode:o}");
    }

    #[test]
    fn edit_exclusively_leaves_no_files_beside_minimal_toml() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, "[stack]\nname = \"base\"\n").unwrap();

        edit_in_test(&path, |content| {
            let mut content = content.expect("minimal.toml vanished").to_string();
            content.push_str("k = \"v\"\n");
            Ok(Some(content))
        })
        .unwrap();

        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![OsString::from(MFILE_NAME)]);
    }

    /// Edits `minimal.toml` in a fresh directory with `lock_dir` as the
    /// lock directory and asserts the write landed.
    fn assert_edit_lands_with_lock_dir(lock_dir: Option<&Path>) {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);

        File::edit_exclusively_in::<Error>(lock_dir, TEST_TIMEOUT, &path, |content| {
            assert!(content.is_none());
            Ok(Some("k = \"v\"\n".to_string()))
        })
        .unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "k = \"v\"\n");
    }

    #[test]
    fn edit_exclusively_lands_when_the_lock_dir_cannot_be_created() {
        // A lock directory beneath a regular file cannot be created, even
        // by root (ENOTDIR), like a state dir on a read-only filesystem.
        let state = tempdir().unwrap();
        let blocker = state.path().join("not-a-dir");
        std::fs::write(&blocker, "").unwrap();
        assert_edit_lands_with_lock_dir(Some(&blocker.join("mfile-locks")));
    }

    #[test]
    fn edit_exclusively_lands_when_the_lock_dir_is_read_only() {
        // An existing read-only lock directory: the lock file cannot be
        // opened (EACCES), unless the test runs as root, which locks.
        let state = tempdir().unwrap();
        let lock_dir = state.path().join("mfile-locks");
        std::fs::create_dir(&lock_dir).unwrap();
        std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_edit_lands_with_lock_dir(Some(&lock_dir));
        std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn edit_exclusively_lands_without_a_state_dir() {
        assert_edit_lands_with_lock_dir(None);
    }

    #[test]
    fn edit_exclusively_excludes_editors_with_different_state_dirs() {
        // minimald and a CLI with another HOME resolve different state
        // directories. The directory lock still makes them exclude.
        let dir = tempdir().unwrap();
        let path = std::fs::canonicalize(dir.path()).unwrap().join(MFILE_NAME);
        let other_state = tempdir().unwrap();
        let _held = File::lock_for(Some(other_state.path()), &path, TEST_TIMEOUT)
            .unwrap()
            .expect("flock is supported on the test filesystem");

        let err = File::edit_exclusively_in::<Error>(
            Some(TEST_LOCK_DIR.path()),
            Duration::from_millis(200),
            &path,
            |_| Ok(Some("k = \"v\"\n".to_string())),
        )
        .unwrap_err();
        assert!(
            !path.exists(),
            "the edit ran while another holder had the lock"
        );
        assert!(
            err.to_string().contains(MFILE_LOCK_TIMEOUT_ENV),
            "error: {err}"
        );
    }

    #[test]
    fn edit_exclusively_gives_up_when_the_holder_never_releases() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, "k = 1\n").unwrap();
        let _held = File::lock_for(
            Some(TEST_LOCK_DIR.path()),
            &std::fs::canonicalize(&path).unwrap(),
            TEST_TIMEOUT,
        )
        .unwrap()
        .expect("flock is supported on the test filesystem");

        let start = Instant::now();
        let err = File::edit_exclusively_in::<Error>(
            Some(TEST_LOCK_DIR.path()),
            Duration::from_millis(200),
            &path,
            |_| Ok(Some("k = 2\n".to_string())),
        )
        .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(matches!(err, Error::IO("locking", ..)), "error: {err:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "k = 1\n");
    }

    #[test]
    fn edit_exclusively_falls_back_to_the_state_dir_lock_when_the_directory_flock_is_refused() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, "k = 1\n").unwrap();
        let state = tempdir().unwrap();
        let lock_dir = state.path().join("mfile-locks");

        // The fallback lock is taken: the edit lands and leaves its lock
        // file, named by the path's hash, in the state directory.
        with_directory_flock_refused(|| {
            File::edit_exclusively_in::<Error>(Some(&lock_dir), TEST_TIMEOUT, &path, |c| {
                assert_eq!(c, Some("k = 1\n"));
                Ok(Some("k = 2\n".to_string()))
            })
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "k = 2\n");
        let locks: Vec<_> = std::fs::read_dir(&lock_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(locks.len(), 1, "lock files: {locks:?}");
        assert_eq!(locks[0].extension(), Some(OsStr::new("lock")));

        // And it excludes: while another holder has that lock file, the
        // edit waits for it and times out without writing.
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&locks[0])
            .unwrap();
        held.lock().unwrap();
        let err = with_directory_flock_refused(|| {
            File::edit_exclusively_in::<Error>(
                Some(&lock_dir),
                Duration::from_millis(200),
                &path,
                |_| Ok(Some("k = 3\n".to_string())),
            )
        })
        .unwrap_err();
        assert!(matches!(err, Error::IO("locking", ..)), "error: {err:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "k = 2\n");
    }

    #[test]
    fn lock_timeout_takes_whole_seconds_and_warns_on_anything_else() {
        let capture = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);

        assert_eq!(lock_timeout_from(None), Duration::from_secs(60));
        assert_eq!(lock_timeout_from(Some("5")), Duration::from_secs(5));
        assert!(capture.contents().is_empty(), "{}", capture.contents());
        for bad in ["1.5", "60s", "0", ""] {
            assert_eq!(lock_timeout_from(Some(bad)), Duration::from_secs(60));
            assert!(
                capture
                    .contents()
                    .contains(&format!("{MFILE_LOCK_TIMEOUT_ENV}={bad:?}")),
                "no warning for {bad:?}: {}",
                capture.contents()
            );
        }
        assert!(capture.contents().contains("waiting 60s"));

        drop(guard);
    }

    #[test]
    fn edit_exclusively_refuses_a_read_only_minimal_toml() {
        // Root may write a 0o444 file, as std::fs::write let it.
        // SAFETY: geteuid reads the caller's effective uid. It has no side
        // effects and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempdir().unwrap();
        let path = dir.path().join(MFILE_NAME);
        std::fs::write(&path, "k = \"old\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();

        let err = File::edit_exclusively_in::<Error>(None, TEST_TIMEOUT, &path, |_| {
            Ok(Some("k = \"new\"\n".to_string()))
        })
        .unwrap_err();

        match err {
            Error::IO("writing", p, e) => {
                assert_eq!(p, std::fs::canonicalize(&path).unwrap());
                assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "k = \"old\"\n");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o444);
    }

    #[test]
    fn edit_exclusively_still_fails_when_the_target_cannot_be_written() {
        let dir = tempdir().unwrap();
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, "").unwrap();
        let path = blocker.join(MFILE_NAME);

        let err = File::edit_exclusively_in::<Error>(None, TEST_TIMEOUT, &path, |_| {
            Ok(Some("k = \"v\"\n".to_string()))
        })
        .unwrap_err();
        assert!(matches!(err, Error::IO(..)), "error: {err:?}");
    }

    /// The toml examples of a reference page, each with the line its
    /// fence opens on. A block whose first line names `user_policy.toml`
    /// is left out: that file's `[vars]` is a policy section, not a layer.
    fn reference_doc_toml_examples(page: &str) -> Vec<(usize, String)> {
        let path = format!("{}/../../docs/reference/{page}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut blocks = Vec::new();
        let mut open: Option<(usize, String)> = None;
        for (index, line) in text.lines().enumerate() {
            let fence = line.trim_start();
            match open.take() {
                None if fence == "```toml" => open = Some((index + 1, String::new())),
                None => {}
                Some(block) if fence.starts_with("```") => blocks.push(block),
                Some((at, mut body)) => {
                    // An example nested in a list item is indented.
                    let indent = line.len() - fence.len();
                    body.push_str(if indent >= 2 {
                        &line[2.min(indent)..]
                    } else {
                        line
                    });
                    body.push('\n');
                    open = Some((at, body));
                }
            }
        }
        assert!(open.is_none(), "{page}: a toml example is not closed");
        blocks
            .into_iter()
            .filter(|(_, body)| !body.trim_start().starts_with("# user_policy.toml"))
            .collect()
    }

    /// The dotted paths of every `vars` or `vars_lenient` key in `value`.
    /// A key inside an `env_vars` table is a variable name, not a table.
    fn retired_var_keys(value: &toml::Value, at: &str, found: &mut Vec<String>) {
        let toml::Value::Table(table) = value else {
            if let toml::Value::Array(items) = value {
                for item in items {
                    retired_var_keys(item, at, found);
                }
            }
            return;
        };
        for (key, child) in table {
            let path = if at.is_empty() {
                key.clone()
            } else {
                format!("{at}.{key}")
            };
            if key == "vars" || key == "vars_lenient" {
                found.push(path.clone());
            }
            if key != "env_vars" {
                retired_var_keys(child, &path, found);
            }
        }
    }

    /// A schema sketch made into toml: each `<placeholder>` becomes its
    /// bare name and each `, ...` list tail goes away. Anything else that
    /// does not parse stays an error.
    fn fill_sketch_placeholders(body: &str) -> String {
        let mut filled = String::new();
        let mut rest = body.replace(", ...", "");
        while let Some(open) = rest.find('<') {
            let Some(len) = rest[open..].find('>') else {
                break;
            };
            let name = &rest[open + 1..open + len];
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == ' ') {
                break;
            }
            filled.push_str(&rest[..open]);
            filled.push_str(&name.replace(' ', "_"));
            rest = rest[open + len + 1..].to_owned();
        }
        filled.push_str(&rest);
        filled
    }

    // BOX-205, BOX-206: the reference pages set variables in `env_vars`
    // only. Every example parses, or is a schema sketch with placeholders.
    #[test]
    fn reference_doc_examples_use_env_vars() {
        let mut checked = 0;
        for page in ["loadouts.md", "minimal-dot-toml.md", "tasks.md"] {
            let examples = reference_doc_toml_examples(page);
            assert!(!examples.is_empty(), "{page}: no toml examples");
            for (line, body) in examples {
                // A schema sketch with `<placeholder>` values is not toml
                // until its placeholders are filled in. It must parse then.
                let value = toml::from_str::<toml::Value>(&body)
                    .or_else(|_| toml::from_str(&fill_sketch_placeholders(&body)))
                    .unwrap_or_else(|e| panic!("{page}:{line}: the example does not parse: {e}"));
                let mut found = Vec::new();
                retired_var_keys(&value, "", &mut found);
                assert!(
                    found.is_empty(),
                    "{page}:{line}: the example sets {found:?}, not env_vars"
                );
                checked += 1;
            }
        }
        assert!(checked > 0);
    }
}
