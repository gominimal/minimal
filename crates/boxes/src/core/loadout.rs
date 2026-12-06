//! User-level loadout: packages, variables, patches, and lifecycle
//! hooks the user wants in their session.
//!
//! # Example: helix + zellij with the user's dotfiles
//!
//! `dest` paths are inside the sandbox; `source` paths are on the
//! host. Leading `~` in `source` expands at gate time against the
//! host home; leading `~` in `dest` expands inside the sandbox at
//! runtime. `$LOADOUT_ROOT` in a `source` expands to this loadout's
//! own directory — `<loadouts dir>/<name>/`, beside the file — for
//! files shipped with the loadout rather than kept in the user's
//! dotfiles (see [`expansion::LOADOUT_ROOT`]).
//!
//! ```toml
//! packages = ["helix", "zellij"]
//!
//! patches = [
//!     # Helix: single config files plus a themes directory.
//!     { dest = "~/.config/helix/config.toml",
//!       source = "~/dotfiles/helix/config.toml" },
//!     { dest = "~/.config/helix/languages.toml",
//!       source = "~/dotfiles/helix/languages.toml" },
//!     { dest = "~/.config/helix/themes/",
//!       source = { base = "~/dotfiles/helix/themes", patterns = ["**/*.toml"] } },
//!
//!     # Zellij: single config file plus a layouts directory.
//!     { dest = "~/.config/zellij/config.kdl",
//!       source = "~/dotfiles/zellij/config.kdl" },
//!     { dest = "~/.config/zellij/layouts/",
//!       source = { base = "~/dotfiles/zellij/layouts", patterns = ["**/*.kdl"] } },
//!
//!     # This loadout's own file, shipped beside it in `<name>/`.
//!     { dest = "~/.config/helix/ignore",
//!       source = "$LOADOUT_ROOT/helix-ignore" },
//! ]
//!
//! [env_vars]
//! EDITOR    = "hx"
//! VISUAL    = "hx"
//! COLORTERM = { inherit = true }
//! # `TERM` is deliberately absent: the daemon sets it from the terminal
//! # each attach arrives on and keeps it current, above anything composed
//! # here (`docs/reference/loadouts.md`, "The attached terminal").
//!
//! # Warm helix's tree-sitter grammar cache the first time the session
//! # comes up. Best-effort; failures don't tank activation.
//! [[lifecycle_hooks]]
//! on_activate = { type = "inline", value = "hx --grammar fetch >/dev/null 2>&1 || true" }
//! ```
//!
//! [`expansion::LOADOUT_ROOT`]: crate::core::expansion::LOADOUT_ROOT

use std::collections::BTreeMap;

use nutype::nutype;

use crate::core::lifecyclehook::LifecycleHook;
use crate::core::primitives::{LenientVarEntry, Patch, Patches, StrictVarName, VarName, VarValue};

/// A loadout's identifier — trimmed, and usable as a single path
/// component that stays put: non-empty, free of path separators and
/// NUL bytes, and neither `.` nor `..`.
///
/// Names appear in user-facing contexts (selection menus, error
/// messages) and name the file or directory the loader reads a loadout
/// from, so they're constrained at construction time rather than at
/// point of use. The rule is [`safe_path_component`] itself, so the
/// two cannot drift: a name that reaches
/// [`Layout::path_for`](crate::client::disk::Layout::path_for) is
/// joined into a path that is then read from, and the `.`/`..` forms
/// contain no separator yet still move the join somewhere else.
///
/// [`safe_path_component`]: crate::core::lifecyclehook::safe_path_component
#[nutype(
    sanitize(trim),
    validate(not_empty, predicate = |s: &str| crate::core::lifecyclehook::safe_path_component(s)),
    derive(
        Clone, Debug, Display, AsRef, PartialEq, Eq, Hash, PartialOrd, Ord,
        Serialize, Deserialize,
    ),
)]
pub struct LoadoutName(String);

/// A loadout file's contents, with its identity not yet resolved.
///
/// A loadout is named after the file it lives in, never after
/// anything written inside it: [`read_loadout_file`] pairs the parsed
/// contents with the filename stem via [`LoadoutFile::into_loadout`].
///
/// The `name` key is still accepted so files written when it *was* the
/// identifier keep parsing. It is exposed through
/// [`LoadoutFile::declared_name`] only so the loader can warn that the
/// field is no longer required; it never becomes the identifier, and a
/// declared name that disagrees with the filename is discarded.
///
/// [`read_loadout_file`]: crate::client::disk::read_loadout_file
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct LoadoutFile {
    /// The vestigial `name` field. See the type docs: read for
    /// warnings, never for identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<LoadoutName>,
    /// Free-form description, shown alongside the name in user-facing
    /// contexts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    /// Packages to bring into the session.
    // TODO: Newtype for `Package`?
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    packages: Vec<String>,
    /// The `[env_vars]` table: every variable the loadout sets.
    #[serde(default, skip_serializing_if = "EnvVars::is_empty")]
    env_vars: EnvVars,
    /// Patches contributed by this loadout.
    #[serde(default, skip_serializing_if = "Patches::is_empty")]
    patches: Patches,
    /// Scripts run at session-level transition points.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lifecycle_hooks: Vec<LifecycleHook>,
    /// Override the composer's default follow-symlinks behavior for
    /// this loadout's patches. `None` falls through to
    /// `ComposeOptions::follow_symlinks`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    follow_symlinks: Option<bool>,
    /// The raw `loadout_mode` key, kept so the expansion can refuse it: a
    /// loadout cannot set the mode that decides whether it applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    loadout_mode: Option<toml::Value>,
    /// The `trusted_cas` items, as written: each a table with one of
    /// `keychain`, `file` or `pem`. The expansion reads and checks them,
    /// and applies them only to a box whose `loadout_mode` is `open`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    trusted_cas: Vec<toml::Value>,
    /// The raw `infrastructure_cas` key, kept so the expansion can refuse
    /// it: only the box's provider adds those CAs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    infrastructure_cas: Option<toml::Value>,
    /// The `[vars]` table of a 0.7 loadout file, read as 0.7 read it. 0.8
    /// reads it as `env_vars`, with a hint, through
    /// [`Loadout::read_legacy_var_keys`]. 0.9 refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vars: Option<BTreeMap<StrictVarName, VarValue>>,
    /// The `[[vars_lenient]]` array of a 0.7 loadout file, read as 0.7 read
    /// it. It is read as `vars` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vars_lenient: Option<Vec<LenientVarEntry>>,
    /// The raw `[network]` table (BOX-239): the services the loadout's tool
    /// uses and two egress lists. Kept raw so the expansion can check its
    /// keys and name the loadout in a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network: Option<toml::Value>,
}

/// A variable key of a 0.7 loadout file that this release reads as
/// `env_vars` (gominimal/minimal#3971).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyVarKey {
    /// The `[vars]` table.
    Vars,
    /// The `[[vars_lenient]]` array.
    VarsLenient,
}

impl LegacyVarKey {
    /// The key as the file writes it.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Vars => "vars",
            Self::VarsLenient => "vars_lenient",
        }
    }
}

/// A loadout file that sets one variable name in two of its variable
/// tables with two different values. [`Loadout::read_legacy_var_keys`]
/// refuses it rather than pick one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyVarSetTwice {
    /// The variable.
    pub name: String,
    /// The legacy table that set it first, or `None` for `env_vars`.
    pub first: Option<LegacyVarKey>,
    /// The legacy table that set it again with another value.
    pub second: LegacyVarKey,
}

/// A loadout's `[env_vars]` table: the one table of its variables.
///
/// The file writes one table of name to value (BOX-205). A POSIX name
/// (`[A-Za-z_][A-Za-z0-9_]*`) reads into `strict`. Any other name is kept
/// in `unusable`, so the table writes back whole and the expansion
/// refuses it (BOX-207). Such a name never reaches a box.
#[derive(Clone, Debug, Default, PartialEq)]
struct EnvVars {
    strict: BTreeMap<StrictVarName, VarValue>,
    unusable: BTreeMap<String, VarValue>,
}

impl EnvVars {
    fn is_empty(&self) -> bool {
        self.strict.is_empty() && self.unusable.is_empty()
    }

    /// The value of `name`, in either map.
    fn get(&self, name: &str) -> Option<&VarValue> {
        match StrictVarName::try_new(name) {
            Ok(strict) => self.strict.get(&strict),
            Err(_) => self.unusable.get(name),
        }
    }

    /// Sets `name` to `value`, in the map its shape picks.
    fn insert(&mut self, name: String, value: VarValue) {
        match StrictVarName::try_new(name.clone()) {
            Ok(strict) => {
                self.strict.insert(strict, value);
            }
            Err(_) => {
                self.unusable.insert(name, value);
            }
        }
    }
}

impl serde::Serialize for EnvVars {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.strict.len() + self.unusable.len()))?;
        for (name, value) in &self.strict {
            map.serialize_entry(name.as_ref(), value)?;
        }
        for (name, value) in &self.unusable {
            map.serialize_entry(name, value)?;
        }
        map.end()
    }
}

impl<'de> serde::Deserialize<'de> for EnvVars {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let table = BTreeMap::<String, VarValue>::deserialize(deserializer)?;
        let mut vars = Self::default();
        for (name, value) in table {
            vars.insert(name, value);
        }
        Ok(vars)
    }
}

impl LoadoutFile {
    /// The `name` field declared inside the file, if it still carries
    /// one. Not the loadout's identity — see the type docs.
    #[must_use]
    pub fn declared_name(&self) -> Option<&LoadoutName> {
        self.name.as_ref()
    }

    /// Resolve identity: pair these contents with `name`, the stem of
    /// the file they were read from. Any declared `name` is discarded.
    #[must_use]
    pub fn into_loadout(self, name: LoadoutName) -> Loadout {
        Loadout {
            name,
            file: self,
            path: None,
        }
    }
}

/// A loadout: a file's contents plus the identity taken from its
/// filename.
#[derive(Clone, Debug)]
pub struct Loadout {
    /// Identifier — user-facing, used in selection and error messages.
    /// Assigned by the loader from the filename stem, so it is
    /// authoritative over any `name` the file itself declared.
    name: LoadoutName,
    /// Everything the file declared.
    file: LoadoutFile,
    /// The file the loadout was read from, when one holds it.
    path: Option<std::path::PathBuf>,
}

/// Serializing a [`Loadout`] emits the resolved name in the `name`
/// field, so the output round-trips back through [`Loadout`]'s own
/// [`Deserialize`](serde::Deserialize) impl.
impl serde::Serialize for Loadout {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut file = self.file.clone();
        file.name = Some(self.name.clone());
        file.serialize(serializer)
    }
}

/// Deserializing a [`Loadout`] *does* require a `name` field: this is
/// the path for loadouts defined in-repo (the `min` CLI's built-in
/// `default`) and in tests, where there is no file to take a name
/// from. Loadouts read from disk go through [`LoadoutFile`] instead
/// and are named after their file.
impl<'de> serde::Deserialize<'de> for Loadout {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let file = LoadoutFile::deserialize(deserializer)?;
        let name = file
            .name
            .clone()
            .ok_or_else(|| serde::de::Error::missing_field("name"))?;
        Ok(file.into_loadout(name))
    }
}

impl Loadout {
    /// Construct a loadout with a pre-validated name. Build it up via
    /// the additive `with_*` methods:
    ///
    /// ```
    /// use boxes::core::loadout::{Loadout, LoadoutName};
    /// use boxes::core::primitives::{StrictVarName, VarValue};
    ///
    /// let l = Loadout::new(LoadoutName::try_new("dev").unwrap())
    ///     .with_package("helix")
    ///     .with_var(StrictVarName::try_new("EDITOR").unwrap(), VarValue::specified("hx"));
    /// assert_eq!(l.packages(), &["helix"]);
    /// assert_eq!(l.vars().len(), 1);
    /// ```
    #[must_use]
    pub fn new(name: LoadoutName) -> Self {
        LoadoutFile::default().into_loadout(name)
    }

    /// Set a free-form description.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.file.description = Some(description.into());
        self
    }

    /// The loadout's identifier.
    #[must_use]
    pub fn name(&self) -> &LoadoutName {
        &self.name
    }

    /// The loadout's free-form description, if any.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.file.description.as_deref()
    }

    /// Append a package dependency.
    #[must_use]
    pub fn with_package(self, package: impl Into<String>) -> Self {
        let mut new = self;
        new.file.packages.push(package.into());
        new
    }

    /// Insert a strict-name variable. Replaces any existing entry with
    /// the same name (consistent with [`std::collections::BTreeMap`]
    /// semantics).
    #[must_use]
    pub fn with_var(self, name: StrictVarName, value: VarValue) -> Self {
        let mut new = self;
        new.file.env_vars.strict.insert(name, value);
        new
    }

    /// Append a patch.
    #[must_use]
    pub fn with_patch(mut self, patch: Patch) -> Self {
        self.file.patches.push(patch);
        self
    }

    /// Append a lifecycle hook.
    #[must_use]
    pub fn with_lifecycle_hook(self, hook: LifecycleHook) -> Self {
        let mut new = self;
        new.file.lifecycle_hooks.push(hook);
        new
    }

    /// Drop every lifecycle hook from this loadout, returning the
    /// hookless loadout.
    ///
    /// Backs `min session activate --no-hooks`: the client applies this
    /// before composing, so a hook the user opted out of never reaches
    /// the composer, never rides the wire, and has no script staged for
    /// it. The session record carries the same flag, because the
    /// attach, detach, and destroy transitions fire from processes that
    /// never saw the original command line.
    #[must_use]
    pub fn without_lifecycle_hooks(mut self) -> Self {
        self.file.lifecycle_hooks.clear();
        self
    }

    /// Override the composer's default follow-symlinks behavior for
    /// this loadout's patches.
    #[must_use]
    pub fn with_follow_symlinks(mut self, v: bool) -> Self {
        self.file.follow_symlinks = Some(v);
        self
    }

    /// The per-loadout `follow_symlinks` override, if any. Consumed
    /// by [`UserComposer`](crate::client::composer::UserComposer);
    /// falls through to [`ComposeOptions::follow_symlinks`] when `None`.
    ///
    /// [`ComposeOptions::follow_symlinks`]: crate::core::compose::ComposeOptions::follow_symlinks
    #[must_use]
    pub fn follow_symlinks(&self) -> Option<bool> {
        self.file.follow_symlinks
    }

    /// Whether the file sets `loadout_mode`. Only the box's own layers can
    /// set it, so the expansion refuses a loadout that does.
    #[must_use]
    pub fn sets_loadout_mode(&self) -> bool {
        self.file.loadout_mode.is_some()
    }

    /// The `trusted_cas` items, as the file writes them.
    #[must_use]
    pub fn trusted_cas(&self) -> &[toml::Value] {
        &self.file.trusted_cas
    }

    /// Append a `trusted_cas` item, a table with one of `keychain`, `file`
    /// or `pem`.
    #[must_use]
    pub fn with_trusted_ca(mut self, item: toml::Value) -> Self {
        self.file.trusted_cas.push(item);
        self
    }

    /// The file's `infrastructure_cas` value, which no loadout may set.
    #[must_use]
    pub fn infrastructure_cas(&self) -> Option<&toml::Value> {
        self.file.infrastructure_cas.as_ref()
    }

    /// Packages this loadout requires.
    #[must_use]
    pub fn packages(&self) -> &[String] {
        &self.file.packages
    }

    /// The variables of `[env_vars]`, each once. A name that is not
    /// POSIX-shaped is not among them: the expansion refuses it.
    #[must_use]
    pub fn vars(&self) -> &BTreeMap<StrictVarName, VarValue> {
        &self.file.env_vars.strict
    }

    /// The variable keys of a 0.7 loadout file, `vars` and `vars_lenient`,
    /// that the file still sets and that are not read as `env_vars` yet.
    pub fn retired_var_keys(&self) -> impl Iterator<Item = &'static str> {
        self.legacy_var_keys().into_iter().map(LegacyVarKey::key)
    }

    /// [`Self::retired_var_keys`], as [`LegacyVarKey`]s.
    #[must_use]
    pub fn legacy_var_keys(&self) -> Vec<LegacyVarKey> {
        [
            (LegacyVarKey::Vars, self.file.vars.is_some()),
            (LegacyVarKey::VarsLenient, self.file.vars_lenient.is_some()),
        ]
        .into_iter()
        .filter_map(|(key, set)| set.then_some(key))
        .collect()
    }

    /// Reads the `[vars]` table and the `[[vars_lenient]]` array of a 0.7
    /// loadout file into its `env_vars`, and returns the keys it read, in
    /// that order. A name that `env_vars` or an earlier key already sets
    /// to the same value is read once. A name that is not POSIX-shaped is
    /// kept as `env_vars` keeps one, so the expansion refuses it (BOX-207).
    ///
    /// # Errors
    ///
    /// [`LegacyVarSetTwice`] when two of the tables set one name to two
    /// different values. The loadout is left as it was.
    pub fn read_legacy_var_keys(&mut self) -> Result<Vec<LegacyVarKey>, LegacyVarSetTwice> {
        let keys = self.legacy_var_keys();
        if keys.is_empty() {
            return Ok(keys);
        }
        let mut env_vars = self.file.env_vars.clone();
        let mut set_by: BTreeMap<String, Option<LegacyVarKey>> = env_vars
            .strict
            .keys()
            .map(|n| n.as_ref().to_owned())
            .chain(env_vars.unusable.keys().cloned())
            .map(|n| (n, None))
            .collect();
        let vars = self
            .file
            .vars
            .iter()
            .flatten()
            .map(|(n, v)| (LegacyVarKey::Vars, n.as_ref().to_owned(), v.clone()));
        let lenient = self.file.vars_lenient.iter().flatten().map(|e| {
            (
                LegacyVarKey::VarsLenient,
                e.name().as_ref().to_owned(),
                e.value().clone(),
            )
        });
        for (key, name, value) in vars.chain(lenient) {
            if let Some(first) = set_by.get(&name) {
                if env_vars.get(&name) == Some(&value) {
                    continue;
                }
                return Err(LegacyVarSetTwice {
                    name,
                    first: *first,
                    second: key,
                });
            }
            set_by.insert(name.clone(), Some(key));
            env_vars.insert(name, value);
        }
        self.file.env_vars = env_vars;
        self.file.vars = None;
        self.file.vars_lenient = None;
        Ok(keys)
    }

    /// The file this loadout was read from. `None` for a loadout that no
    /// file holds, such as one built in code.
    #[must_use]
    pub fn path(&self) -> Option<&std::path::Path> {
        self.path.as_deref()
    }

    /// Record the file this loadout was read from.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Iterate over every variable of `[env_vars]` as
    /// `(`[`VarName`]`, &`[`VarValue`]`)` pairs, in [`StrictVarName`]
    /// order. The same variables as [`Self::vars`].
    pub fn all_vars(&self) -> impl Iterator<Item = (VarName, &VarValue)> {
        self.file
            .env_vars
            .strict
            .iter()
            .map(|(n, v)| (VarName::Strict(n.clone()), v))
    }

    /// Patches contributed by this loadout.
    #[must_use]
    pub fn patches(&self) -> &Patches {
        &self.file.patches
    }

    /// Lifecycle hooks attached to this loadout.
    #[must_use]
    pub fn lifecycle_hooks(&self) -> &[LifecycleHook] {
        &self.file.lifecycle_hooks
    }
}

impl crate::core::compose::Composable for Loadout {
    /// Materialize the loadout as a [`Contribution`](crate::core::compose::Contribution),
    /// tagging every primitive with [`Source::UserLoadout`].
    ///
    /// Inherited / default-bearing var values are resolved via the
    /// `env` closure at this point. A pure `Inherit` var whose name
    /// isn't defined in `env` is *not* an error: the var is dropped
    /// from the contribution and a `tracing::warn!` is emitted, so a
    /// loadout that opportunistically inherits things like `TERM` or
    /// `COLORTERM` doesn't fail the whole activation when the host
    /// happens not to have them set. `InheritWithDefault` already
    /// handles absence gracefully via its `default`; only bare
    /// `Inherit` gets this treatment.
    ///
    /// [`Source::UserLoadout`]: crate::core::source::Source::UserLoadout
    fn contribute(
        self,
        env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
    ) -> Result<crate::core::compose::Contribution, crate::core::compose::Error> {
        let loadout_name = self.name.as_ref().to_string();
        let source = crate::core::source::Source::UserLoadout {
            name: self.name.into_inner(),
        };

        // Vars: resolve each declaration directly into a
        // `ResolvedVar` that carries the correct
        // [`ResolvedVar::carries_user_data`] bit. We can't route
        // through `contribute_primitives` for vars because that
        // path re-uses `ResolvedVar::resolve_with`, which loses the
        // "this was originally Inherit" bit if a preceding pass
        // rewrote it into `Specified` (the flattening approach
        // resolve_inherit used to do). See
        // [`resolve_var_declaration`] for the per-variant logic.
        //
        // Loadout-specific relaxation: bare `Inherit` that isn't in
        // the host env is a **warn + drop**, not an error. A
        // loadout that opportunistically inherits `TERM`/`COLORTERM`
        // shouldn't fail activation just because the host doesn't
        // set them.
        let mut contribution = crate::core::compose::Contribution::new();
        // A name in `unusable` never reaches a box: the expansion refuses
        // it (BOX-207).
        for (name, value) in self.file.env_vars.strict {
            if let Some(resolved) =
                resolve_var_declaration(&loadout_name, name.as_ref(), value, env)?
            {
                let name_str = name.into_inner();
                contribution.push_var(crate::core::source::ProvenancedVar::new(
                    crate::core::primitives::ResolvedVar::from_env_value_or_literal(
                        name_str,
                        resolved.value,
                        resolved.carries_user_data,
                    ),
                    source.clone(),
                ));
            }
        }

        // Packages / patches / hooks go through the shared
        // `contribute_primitives` helper — it doesn't touch vars
        // when the input is empty. Pass an empty vars map so the
        // helper's var loop is a no-op.
        let mut rest = crate::core::compose::contribute_primitives(
            &source,
            self.file.packages,
            std::collections::BTreeMap::new(),
            Vec::new(),
            self.file.patches,
            self.file.lifecycle_hooks,
            env,
        )?;
        contribution.merge(std::mem::take(&mut rest)).ok();

        // Stamp the loadout's per-source `follow_symlinks` override
        // onto every patch it contributes. `None` is a no-op — patches
        // inherit `ComposeOptions::follow_symlinks` at expand time.
        // `Some(v)` overrides the default for this loadout's patches
        // specifically.
        if let Some(follow) = self.file.follow_symlinks {
            contribution.set_follow_symlinks_on_patches(Some(follow));
        }
        Ok(contribution)
    }
}

/// A resolved var declaration + the `carries_user_data` bit that
/// tells downstream whether the value came from the user's env or
/// a source-side literal. Small helper struct to keep the shape of
/// [`resolve_var_declaration`]'s return value obvious at the call
/// site.
struct ResolvedDeclaration {
    value: String,
    carries_user_data: bool,
}

/// Resolve one loadout var declaration into its final `(value,
/// carries_user_data)` shape. Handles the three `VarValue` variants:
///
/// - [`VarValue::Specified`] → literal value, `carries_user_data = false`.
/// - [`VarValue::Inherit`] → env lookup:
///     - `Ok(v)` → `carries_user_data = true`.
///     - `NotPresent` → warn + drop (returns `Ok(None)`). A loadout
///       opportunistically inheriting `TERM`/`COLORTERM` shouldn't
///       fail activation when the host doesn't set them.
///     - `NotUnicode` → `Err(VarError::ResolutionFailure)`.
/// - [`VarValue::InheritWithDefault`] → env lookup:
///     - `Ok(v)` → `carries_user_data = true`.
///     - `NotPresent` → default, `carries_user_data = false` (no user
///       data touched, the fallback isn't a leak vector).
///     - `NotUnicode` → `Err(VarError::ResolutionFailure)`.
///
/// The `carries_user_data` bit is the key contract this function
/// upholds — the policy gate uses it to skip vars that don't move
/// user data into the sandbox.
fn resolve_var_declaration(
    loadout: &str,
    name: &str,
    value: VarValue,
    env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<ResolvedDeclaration>, crate::core::primitives::VarError> {
    match value {
        VarValue::Specified { value } => Ok(Some(ResolvedDeclaration {
            value,
            carries_user_data: false,
        })),
        VarValue::Inherit => match env(name) {
            Ok(value) => Ok(Some(ResolvedDeclaration {
                value,
                carries_user_data: true,
            })),
            Err(std::env::VarError::NotPresent) => {
                tracing::warn!(
                    loadout = %loadout,
                    var = %name,
                    "loadout inherits `{name}` but it isn't set in the host env; dropping"
                );
                Ok(None)
            }
            Err(source) => Err(crate::core::primitives::VarError::ResolutionFailure {
                name: name.to_string(),
                source,
            }),
        },
        VarValue::InheritWithDefault { default } => match env(name) {
            Ok(value) => Ok(Some(ResolvedDeclaration {
                value,
                carries_user_data: true,
            })),
            Err(std::env::VarError::NotPresent) => Ok(Some(ResolvedDeclaration {
                value: default,
                carries_user_data: false,
            })),
            Err(source) => Err(crate::core::primitives::VarError::ResolutionFailure {
                name: name.to_string(),
                source,
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lifecyclehook::HookScript;
    use crate::core::primitives::PatchDest;

    // BOX-172: the loader keeps a `loadout_mode` key, whatever its value,
    // so the expansion can refuse it rather than drop it.
    #[test]
    fn loader_keeps_the_raw_loadout_mode_key() {
        let bare = toml::from_str::<Loadout>(r#"name = "d""#).unwrap();
        assert!(!bare.sets_loadout_mode());
        for value in ["\"open\"", "\"merge\"", "true"] {
            let l: Loadout =
                toml::from_str(&format!("name = \"d\"\nloadout_mode = {value}\n")).unwrap();
            assert!(l.sets_loadout_mode(), "{value}");
        }
    }

    // A loadout's `trusted_cas` items are kept as written, and reach the
    // table the expansion reads. `infrastructure_cas` is kept too, so the
    // expansion refuses it rather than drop it.
    #[test]
    fn loader_keeps_trusted_cas_and_infrastructure_cas() {
        let bare = toml::from_str::<Loadout>(r#"name = "d""#).unwrap();
        assert!(bare.trusted_cas().is_empty());
        assert!(bare.infrastructure_cas().is_none());
        let table = toml::Table::try_from(&bare).unwrap();
        assert!(!table.contains_key("trusted_cas"), "{table:?}");
        assert!(!table.contains_key("infrastructure_cas"), "{table:?}");

        let l: Loadout = toml::from_str(indoc::indoc! {r#"
            name = "d"
            trusted_cas = [{ keychain = "Corp Root" }, { file = "ca.pem" }]
            infrastructure_cas = [{ pem = "x" }]
        "#})
        .unwrap();
        assert_eq!(l.trusted_cas().len(), 2);
        assert_eq!(
            l.trusted_cas()[0]
                .get("keychain")
                .and_then(toml::Value::as_str),
            Some("Corp Root")
        );
        assert!(l.infrastructure_cas().is_some());
        let table = toml::Table::try_from(&l).unwrap();
        assert_eq!(
            table.get("trusted_cas"),
            Some(&toml::Value::Array(l.trusted_cas().to_vec()))
        );
        assert!(table.contains_key("infrastructure_cas"));

        let built = Loadout::new(LoadoutName::try_new("e").unwrap())
            .with_trusted_ca(l.trusted_cas()[1].clone());
        assert_eq!(built.trusted_cas(), &l.trusted_cas()[1..]);
    }

    /// `follow_symlinks` is optional: omitted → `None`, explicit
    /// bool → `Some(bool)`. Round-trip verifies the field is
    /// exposed to the composer without leaking into the wire form
    /// when unset.
    #[test]
    fn follow_symlinks_round_trips_from_toml() {
        let bare = toml::from_str::<Loadout>(r#"name = "d""#).unwrap();
        assert_eq!(bare.follow_symlinks(), None);

        let opted_in: Loadout = toml::from_str("name = \"d\"\nfollow_symlinks = true\n").unwrap();
        assert_eq!(opted_in.follow_symlinks(), Some(true));

        let opted_out: Loadout = toml::from_str("name = \"d\"\nfollow_symlinks = false\n").unwrap();
        assert_eq!(opted_out.follow_symlinks(), Some(false));

        // Serializing a bare loadout omits the field via
        // `skip_serializing_if`, so we don't broadcast a `false`
        // that was actually "unset".
        let serialized = toml::to_string(&bare).unwrap();
        assert!(!serialized.contains("follow_symlinks"), "got: {serialized}");

        // `Some(false)` is not the same as `None` — serializing an
        // explicit opt-out must retain the field so a subsequent
        // deserialize round-trips back to `Some(false)`. Guards
        // against a future `skip_serializing_if` predicate that
        // accidentally treats a falsy `Some(false)` as unset.
        let opt_out_toml = toml::to_string(&opted_out).unwrap();
        assert!(
            opt_out_toml.contains("follow_symlinks"),
            "got: {opt_out_toml}"
        );
        let reparsed: Loadout = toml::from_str(&opt_out_toml).unwrap();
        assert_eq!(reparsed.follow_symlinks(), Some(false));
    }

    /// `with_follow_symlinks` sets the field via the builder.
    #[test]
    fn with_follow_symlinks_builder_sets_the_field() {
        let l = Loadout::new(LoadoutName::try_new("d").unwrap()).with_follow_symlinks(true);
        assert_eq!(l.follow_symlinks(), Some(true));
    }

    // T136: a loadout holds one variable table. `env_vars` names that
    // are POSIX-shaped, lower-case included, are its variables, each
    // once, and `all_vars` yields the same set as `vars`.
    #[test]
    fn loadout_env_vars_hold_one_table() {
        let src = r#"
            name = "dev"

            [env_vars]
            EDITOR = "vim"
            LANG = { inherit = true, default = "C" }
            http_proxy = "http://proxy:3128"
        "#;
        let l: Loadout = toml::from_str(src).unwrap();
        let names: Vec<&str> = l.vars().keys().map(AsRef::as_ref).collect();
        assert_eq!(names, ["EDITOR", "LANG", "http_proxy"]);
        let collected: Vec<_> = l
            .all_vars()
            .map(|(n, v)| (n.as_str().to_owned(), v.clone()))
            .collect();
        assert_eq!(collected.len(), 3, "each variable once");
        assert!(collected.iter().all(|(n, _)| names.contains(&n.as_str())));
        assert!(matches!(collected[0].1, VarValue::Specified { .. }));
        assert!(matches!(
            collected[1].1,
            VarValue::InheritWithDefault { .. }
        ));
        assert!(l.all_vars().all(|(n, _)| matches!(n, VarName::Strict(_))));

        // The table writes back as one table, with nothing else beside it.
        let table = toml::Table::try_from(&l).unwrap();
        let written: Vec<&String> = table["env_vars"].as_table().unwrap().keys().collect();
        assert_eq!(written, ["EDITOR", "LANG", "http_proxy"]);
    }

    // BOX-205, BOX-206, BOX-207: a loadout file sets its variables in one
    // `[env_vars]` table. A name that is not POSIX-shaped is kept for the
    // expansion to refuse, and a raw `vars` or `vars_lenient` key is kept
    // for the expansion to refuse too.
    #[test]
    fn loadout_file_reads_env_vars() {
        let src = r#"
            [env_vars]
            EDITOR = "hx"
            my_var = "1"
            "my.var" = "2"
            "A=B" = "3"
            vars = "a variable"
        "#;
        let file: LoadoutFile = toml::from_str(src).unwrap();
        let l = file.into_loadout(LoadoutName::try_new("ed").unwrap());
        let strict: Vec<&str> = l.vars().keys().map(AsRef::as_ref).collect();
        assert_eq!(strict, ["EDITOR", "my_var", "vars"]);
        assert_eq!(l.retired_var_keys().count(), 0, "a variable named vars");
        // The table writes back whole, so the expansion sees every name.
        let table = toml::Table::try_from(&l).unwrap();
        let names: Vec<&String> = table["env_vars"].as_table().unwrap().keys().collect();
        assert_eq!(names, ["A=B", "EDITOR", "my.var", "my_var", "vars"]);
        assert!(!table.contains_key("vars"));

        // A file that still sets `vars` or `vars_lenient` parses, and keeps
        // both keys until they are read as `env_vars` (#3971).
        let retired: LoadoutFile = toml::from_str(
            "[vars]\nEDITOR = \"vi\"\n[[vars_lenient]]\nname = \"my.var\"\nvalue = \"1\"\n",
        )
        .unwrap();
        let l = retired.into_loadout(LoadoutName::try_new("old").unwrap());
        assert_eq!(
            l.retired_var_keys().collect::<Vec<_>>(),
            ["vars", "vars_lenient"]
        );
        assert_eq!(l.all_vars().count(), 0, "a retired key sets no variable");
        let table = toml::Table::try_from(&l).unwrap();
        assert!(table.contains_key("vars") && table.contains_key("vars_lenient"));

        // A loadout keeps the file it was read from.
        assert_eq!(l.path(), None);
        let l = l.with_path("/loadouts/old.toml");
        assert_eq!(l.path(), Some(std::path::Path::new("/loadouts/old.toml")));
    }

    // #3971: a 0.7 loadout file's `[vars]` and `[[vars_lenient]]`, written
    // as 0.7 wrote them, read into `env_vars`. A name set twice to one
    // value reads once. Two values for one name are refused, and the
    // loadout is left as it was.
    #[test]
    fn legacy_var_keys_read_as_env_vars() {
        let src = indoc::indoc! {r#"
            packages = ["helix"]

            [vars]
            EDITOR = "hx"
            LANG = { inherit = true, default = "C" }

            [[vars_lenient]]
            name = "my.var"
            value = "1"

            [[vars_lenient]]
            name = "PAGER"
            value = "less"
        "#};
        let file: LoadoutFile = toml::from_str(src).unwrap();
        let mut l = file.into_loadout(LoadoutName::try_new("dev").unwrap());
        assert_eq!(
            l.read_legacy_var_keys().unwrap(),
            [LegacyVarKey::Vars, LegacyVarKey::VarsLenient]
        );
        let names: Vec<&str> = l.vars().keys().map(AsRef::as_ref).collect();
        assert_eq!(names, ["EDITOR", "LANG", "PAGER"]);
        assert_eq!(
            l.vars()[&StrictVarName::try_new("LANG").unwrap()],
            VarValue::inherit_with_default("C")
        );
        assert_eq!(l.retired_var_keys().count(), 0, "read once");
        let table = toml::Table::try_from(&l).unwrap();
        assert!(!table.contains_key("vars") && !table.contains_key("vars_lenient"));
        // The name that is not POSIX-shaped stays for the expansion to
        // refuse (BOX-207).
        let written: Vec<&String> = table["env_vars"].as_table().unwrap().keys().collect();
        assert_eq!(written, ["EDITOR", "LANG", "PAGER", "my.var"]);
        assert_eq!(l.read_legacy_var_keys().unwrap(), [], "nothing left");

        // One name in `env_vars` and in `vars`, with one value.
        let same = "[env_vars]\nEDITOR = \"hx\"\n[vars]\nEDITOR = \"hx\"\n";
        let mut l = toml::from_str::<LoadoutFile>(same)
            .unwrap()
            .into_loadout(LoadoutName::try_new("dev").unwrap());
        assert_eq!(l.read_legacy_var_keys().unwrap(), [LegacyVarKey::Vars]);
        assert_eq!(l.vars().len(), 1);

        // Two values for one name.
        for (src, first, second) in [
            (
                "[env_vars]\nEDITOR = \"hx\"\n[vars]\nEDITOR = \"vi\"\n",
                None,
                LegacyVarKey::Vars,
            ),
            (
                "[vars]\nEDITOR = \"hx\"\n[[vars_lenient]]\nname = \"EDITOR\"\nvalue = \"vi\"\n",
                Some(LegacyVarKey::Vars),
                LegacyVarKey::VarsLenient,
            ),
        ] {
            let mut l = toml::from_str::<LoadoutFile>(src)
                .unwrap()
                .into_loadout(LoadoutName::try_new("dev").unwrap());
            assert_eq!(
                l.read_legacy_var_keys().unwrap_err(),
                LegacyVarSetTwice {
                    name: "EDITOR".to_owned(),
                    first,
                    second,
                }
            );
            assert!(l.retired_var_keys().count() > 0, "left as it was");
        }

        // A `[vars]` name that 0.7 refused is refused as 0.7 refused it.
        let refused: Result<LoadoutFile, _> = toml::from_str("[vars]\n\"my.var\" = \"1\"\n");
        refused.expect_err("0.7 refused a name that is not POSIX-shaped in `[vars]`");
    }

    /// A loadout file carries no identity of its own: it parses
    /// without a `name` field, and takes the name it is given.
    #[test]
    fn loadout_file_takes_the_name_it_is_given() {
        let file: LoadoutFile = toml::from_str(r#"packages = ["helix"]"#).unwrap();
        assert_eq!(file.declared_name(), None);
        let l = file.into_loadout(LoadoutName::try_new("dev").unwrap());
        assert_eq!(l.name().as_ref(), "dev");
        assert_eq!(l.packages(), &["helix"]);
    }

    /// A file that still declares a `name` parses — the field is
    /// readable so the loader can warn about it — but the name it
    /// declares loses to the one `into_loadout` assigns.
    #[test]
    fn declared_name_is_readable_but_never_wins() {
        let file: LoadoutFile = toml::from_str(r#"name = "stale""#).unwrap();
        assert_eq!(file.declared_name().unwrap().as_ref(), "stale");
        let l = file.into_loadout(LoadoutName::try_new("dev").unwrap());
        assert_eq!(l.name().as_ref(), "dev");
    }

    /// `Loadout`'s own `Deserialize` — the in-repo path, with no file
    /// to be named after — still requires the `name` field.
    #[test]
    fn loadout_deserialize_requires_a_name() {
        let err = toml::from_str::<Loadout>(r#"packages = ["helix"]"#)
            .expect_err("a nameless Loadout has no identity");
        assert!(err.to_string().contains("name"), "got: {err}");
    }

    #[test]
    fn loadout_name_rejects_empty_and_path_chars() {
        assert!(LoadoutName::try_new("").is_err());
        assert!(LoadoutName::try_new("   ").is_err()); // trimmed → empty
        assert!(LoadoutName::try_new("a/b").is_err());
        assert!(LoadoutName::try_new("a\\b").is_err());
        assert!(LoadoutName::try_new("a\0b").is_err());
        let n = LoadoutName::try_new("  dev  ").unwrap();
        assert_eq!(n.as_ref(), "dev");
    }

    /// The relative-directory names are refused too. They carry no
    /// separator, so the check above them does not catch them, yet a
    /// name is joined into a path that is then read from: `..` would
    /// send `<loadouts>/<name>/loadout.toml` up out of the loadouts
    /// directory, and `.` would alias the flat loadout named
    /// `loadout` while taking its name from the parent directory.
    ///
    /// Trimming applies first, so the padded forms are refused as
    /// well.
    #[test]
    fn loadout_name_rejects_relative_directory_names() {
        for bad in [".", "..", "  .  ", "  ..  "] {
            assert!(
                LoadoutName::try_new(bad).is_err(),
                "`{bad}` must not be a loadout name",
            );
        }
        // Dots are only special as the whole name; they stay legal
        // inside one.
        assert_eq!(LoadoutName::try_new("..dev").unwrap().as_ref(), "..dev");
        assert_eq!(LoadoutName::try_new("dev.v2").unwrap().as_ref(), "dev.v2");
    }

    #[test]
    fn name_and_description_accessors_round_trip_through_builder() {
        let l = Loadout::new(LoadoutName::try_new("dev").unwrap())
            .with_description("primary dev session");
        assert_eq!(l.name().as_ref(), "dev");
        assert_eq!(l.description(), Some("primary dev session"));
    }

    #[test]
    fn default_loadout_is_empty() {
        let l = Loadout::new(LoadoutName::try_new("Test").unwrap());
        assert!(
            l.packages().is_empty(),
            "expected empty, got {:?}",
            l.packages()
        );
        assert_eq!(l.all_vars().count(), 0);
        assert!(l.patches().is_empty());
        assert!(
            l.lifecycle_hooks().is_empty(),
            "expected empty, got {:?}",
            l.lifecycle_hooks()
        );
    }

    #[test]
    fn builder_surface_assembles_every_field() {
        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::inline("echo hi"))
            .build()
            .unwrap();
        let patch = Patch::new("a", PatchDest::try_new("a").unwrap());

        let l = Loadout::new(LoadoutName::try_new("Test").unwrap())
            .with_package("helix")
            .with_package("zellij")
            .with_var(
                StrictVarName::try_new("EDITOR").unwrap(),
                VarValue::specified("hx"),
            )
            .with_patch(patch)
            .with_lifecycle_hook(hook);

        assert_eq!(l.packages(), &["helix", "zellij"]);
        assert_eq!(l.vars().len(), 1);
        assert_eq!(l.patches().len(), 1);
        assert_eq!(l.lifecycle_hooks().len(), 1);
    }

    #[test]
    fn with_var_replaces_existing_strict_entry() {
        let name = StrictVarName::try_new("EDITOR").unwrap();
        let l = Loadout::new(LoadoutName::try_new("Test").unwrap())
            .with_var(name.clone(), VarValue::specified("hx"))
            .with_var(name.clone(), VarValue::specified("vim"));
        assert_eq!(l.vars().len(), 1);
        assert_eq!(l.vars().get(&name), Some(&VarValue::specified("vim")));
    }

    #[test]
    fn full_loadout_round_trips_through_toml() {
        // Exercise every field at once: packages, upper- and lower-case
        // vars, patches with multiple source shapes, and a lifecycle hook.
        let src = r#"
            name        = "dev"
            description = "Editor + terminal multiplexer"
            packages    = ["helix", "zellij"]

            patches = [
                { dest = "etc/foo", source = "./foo" },
                { dest = "etc/bar", source = ["b1", "b2"] },
                { dest = "themes/", source = "./themes/**/*.toml" },
            ]

            [env_vars]
            EDITOR      = "hx"
            LANG        = { inherit = true, default = "C" }
            http_proxy  = "x"

            [[lifecycle_hooks]]
            on_activate = { type = "inline", value = "echo hi" }
        "#;
        let original: Loadout = toml::from_str(src).unwrap();
        let serialized = toml::to_string(&original).unwrap();
        let parsed: Loadout = toml::from_str(&serialized).unwrap();

        assert_eq!(parsed.name().as_ref(), "dev");
        assert_eq!(parsed.description(), Some("Editor + terminal multiplexer"));
        assert_eq!(parsed.packages(), &["helix", "zellij"]);
        // Row 2 (`source = ["b1", "b2"]`) fans out into two patches, so the
        // three rows yield four Patch entries.
        assert_eq!(parsed.patches().len(), 4);
        assert_eq!(parsed.vars().len(), 3);
        assert_eq!(parsed.lifecycle_hooks().len(), 1);

        // The original-vs-parsed equality check would require Loadout: Eq,
        // which it isn't (Patches / VarValue / LifecycleHook all skip it).
        // Re-serialize and compare strings instead — same effect, no derive
        // creep.
        let reserialized = toml::to_string(&parsed).unwrap();
        assert_eq!(serialized, reserialized);
    }

    /// A bare `Inherit` var whose name is missing from the env is
    /// dropped from the contribution instead of aborting the whole
    /// `contribute` call — user loadouts opportunistically inherit
    /// things like `TERM`, and a host that doesn't set them
    /// shouldn't be a fatal error.
    #[test]
    fn inherit_var_missing_from_env_is_dropped_not_error() {
        use crate::core::compose::Composable;
        let loadout = Loadout::new(LoadoutName::try_new("test").unwrap())
            .with_var(
                StrictVarName::try_new("PRESENT").unwrap(),
                VarValue::Inherit,
            )
            .with_var(
                StrictVarName::try_new("MISSING").unwrap(),
                VarValue::Inherit,
            );

        // Env has PRESENT but not MISSING.
        let env: &dyn Fn(&str) -> Result<String, std::env::VarError> = &|k: &str| match k {
            "PRESENT" => Ok("hello".to_string()),
            _ => Err(std::env::VarError::NotPresent),
        };

        let contribution = loadout
            .contribute(env)
            .expect("missing inherit var should not error");
        let names: Vec<&str> = contribution
            .vars()
            .iter()
            .map(|pv| pv.var().name())
            .collect();
        assert_eq!(
            names,
            vec!["PRESENT"],
            "MISSING should be silently dropped, PRESENT preserved"
        );
    }

    /// An `InheritWithDefault` var whose name is missing from the
    /// env falls back to its `default` (existing behavior, not
    /// affected by the bare-Inherit skip).
    #[test]
    fn inherit_with_default_still_uses_default_on_missing() {
        use crate::core::compose::Composable;
        let loadout = Loadout::new(LoadoutName::try_new("test").unwrap()).with_var(
            StrictVarName::try_new("TERM").unwrap(),
            VarValue::inherit_with_default("xterm-256color"),
        );

        let env: &dyn Fn(&str) -> Result<String, std::env::VarError> =
            &|_| Err(std::env::VarError::NotPresent);
        let contribution = loadout.contribute(env).unwrap();
        assert_eq!(contribution.vars().len(), 1);
        assert_eq!(contribution.vars()[0].var().value(), "xterm-256color");
    }
}
