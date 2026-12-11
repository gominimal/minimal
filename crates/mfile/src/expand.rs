//! Expansion: the fold of a box entry's layers into one expanded spec.
//!
//! An entry expands in the order of [`Layer::ORDER`] (BOX-064): the
//! `[upstream]` layer of minimal.toml, the defaults of the entry's Box Type
//! chain (root first), `[defaults]`, `[defaults.<type>]`, the entry, the
//! selected loadouts, then the command-line overrides. The merge rule is
//! the same between every pair of layers (BOX-048): a list unions with the
//! list before it in layer order, each value once, and any other value
//! (a scalar or a table) replaces the earlier one wholesale.
//!
//! `env_vars` is the exception (BOX-180). Every layer sets its variables
//! in one `env_vars` table (BOX-205), and the tables merge by variable
//! name: a name keeps the value of the most specific layer that sets it.
//! A selected loadout only adds names. A loadout that gives a set name
//! another resolved value fails the expansion (BOX-183). An `inherit`
//! value resolves against [`Layers::host_vars`].
//!
//! Before the fold, a layer that still sets `vars` or `vars_lenient` as
//! one of its own keys fails the expansion (BOX-206), and so does an
//! `env_vars` name that is not POSIX-shaped (BOX-207).
//!
//! The fold is a pure function. Its spec is a `toml::Table`, and
//! [`Expansion::spec_bytes`] writes it with every table in key order, so
//! one set of layers gives the same bytes on every run (BOX-065).
//!
//! The [`ExpansionReport`] says, for every value of the spec, the layer
//! that set it, and for a type's defaults the type (BOX-161). It is kept
//! beside the spec and is never part of the spec's bytes.
//!
//! After the fold, every key of the spec is checked against the box
//! settings and the shape each one takes. A bad key fails with
//! [`Error::InvalidSpecKey`], which exits 3 and names the key and the
//! layer that set it (BOX-066).
//!
//! The type's constraints come last. [`check_constraints`] reads the
//! finished expansion, after the command-line override layer, and fails
//! with [`BoxTypeError::ConstraintBroken`] when a value of the spec is one
//! the type's constraints exclude (BOX-061). It names the type, the key
//! and the layer that set the value. It reads the spec and never changes
//! it, so a constraint never adds a package, a port or an egress entry
//! (BOX-062).

use std::collections::{BTreeMap, BTreeSet};

use crate::Error;
use crate::box_types::{
    BoxTypeError, BoxTypes, ResolvedType, allowed_words, canonical_constraints, excluded, inline,
};
use crate::entry::{BoxEntry, EntryTable};
use crate::error::{EntryHeader, SpecKeyProblem};
use crate::spec::{DECLARED_BY, HookDeclarer};
use crate::trusted_ca::TrustedCaSource;

/// The built-in Box Types. A `[defaults.<name>]` table for one of these,
/// or for a project type, is that type's defaults, not a `[defaults]` key.
pub use crate::box_types::BUILTIN_BOX_TYPES;

/// The built-in roots whose entries this release expands (BOX-063).
pub const EXPANDABLE_ROOTS: [&str; 3] = ["session", "task", "box"];

/// Whether this release creates a box of the built-in root `root`
/// (BOX-063). It is the one decision: [`unsupported_entry`], `min init` and
/// `min type show` all ask it.
#[must_use]
pub fn is_expandable_root(root: &str) -> bool {
    EXPANDABLE_ROOTS.contains(&root)
}

/// The refusal of an entry that this release does not expand (BOX-063): an
/// `[agents.*]` or `[services.*]` entry, or one whose built-in root, as
/// [`BoxEntry::root`] resolved it, is not in [`EXPANDABLE_ROOTS`]. `None`
/// for an entry it expands, and for one whose type does not resolve, which
/// [`BoxTypes::resolve_entry`] refuses instead.
///
/// Every expansion of an entry refuses through it: [`expand`] and
/// [`expandable_type`] call it, so `min box spec` and `min box start` refuse
/// alike. The root check is [`is_expandable_root`].
#[must_use]
pub fn unsupported_entry(entry: &BoxEntry) -> Option<BoxTypeError> {
    let refuse = |box_type: &str, root: &'static str| BoxTypeError::Unsupported {
        table: entry.table.key(),
        entry: entry.name.clone(),
        box_type: box_type.to_owned(),
        root,
    };
    // A sugar table for a refused type is refused whatever its `type`.
    match entry.table {
        EntryTable::Agents => return Some(refuse("agent", "agent")),
        EntryTable::Services => return Some(refuse("service", "service")),
        EntryTable::Boxes | EntryTable::Sessions | EntryTable::Tasks => {}
    }
    let root = entry.root?;
    (!is_expandable_root(root)).then(|| refuse(entry.box_type.as_deref().unwrap_or(root), root))
}

/// Resolves the type of `entry` and checks that this release expands it:
/// its type, or its type's built-in root, is `session`, `task` or `box`, and it
/// does not come from `[agents.*]` or `[services.*]` (BOX-063).
///
/// The check is per entry, so a refused entry leaves the file's other
/// entries usable. The resolved type's
/// [`defaults`](crate::box_types::ResolvedType::defaults) are the entry's
/// [`Layers::type_defaults`].
///
/// # Errors
///
/// [`BoxTypeError::Unsupported`] for an entry of another root, and the
/// errors of [`BoxTypes::resolve_entry`] for an entry whose type does not
/// resolve. Each exits 3.
pub fn expandable_type(entry: &BoxEntry, types: &BoxTypes) -> Result<ResolvedType, BoxTypeError> {
    if let Some(refused) = unsupported_entry(entry) {
        return Err(refused);
    }
    let resolved = types.resolve_entry(entry)?;
    if !is_expandable_root(resolved.root) {
        // `entry.root` came from the same file, so this matches what
        // `unsupported_entry` saw; it is kept for an entry built by hand.
        return Err(BoxTypeError::Unsupported {
            table: entry.table.key(),
            entry: entry.name.clone(),
            box_type: resolved.name.clone(),
            root: resolved.root,
        });
    }
    Ok(resolved)
}

/// One layer of an entry's expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// The `[upstream]` table of minimal.toml: the registry pin.
    Upstream,
    /// The `defaults` of a Box Type in the entry's type chain.
    TypeDefaults,
    /// The project's `[defaults]` table, without its type tables.
    Defaults,
    /// The project's `[defaults.<type>]` table for the entry's type.
    DefaultsType,
    /// The entry's own table.
    Entry,
    /// The loadouts that the creating command selected.
    Loadouts,
    /// The creating command's command-line overrides.
    Overrides,
    /// The client configuration (config.toml): its `trusted_cas`, which
    /// joins every box whatever its `loadout_mode`.
    ClientConfig,
}

impl Layer {
    /// Every layer, in the order the fold applies them (BOX-064).
    pub const ORDER: [Layer; 8] = [
        Layer::Upstream,
        Layer::TypeDefaults,
        Layer::Defaults,
        Layer::DefaultsType,
        Layer::Entry,
        Layer::Loadouts,
        Layer::Overrides,
        Layer::ClientConfig,
    ];
}

/// Where one value of an expanded spec came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The layer that set the value.
    pub layer: Layer,
    /// For [`Layer::TypeDefaults`], the type whose defaults set the value.
    /// `None` for every other layer.
    pub box_type: Option<String>,
    /// For [`Layer::Loadouts`], the name of the loadout that set the value.
    /// `None` for every other layer.
    pub loadout: Option<String>,
}

impl Origin {
    /// The origin of a value set by `layer`, which is not a type's defaults.
    #[must_use]
    pub fn of(layer: Layer) -> Self {
        Self {
            layer,
            box_type: None,
            loadout: None,
        }
    }

    /// The origin of a value set by the selected loadout `name`.
    #[must_use]
    pub fn loadout(name: &str) -> Self {
        Self {
            layer: Layer::Loadouts,
            box_type: None,
            loadout: Some(name.to_owned()),
        }
    }

    /// The origin of a value set by the defaults of `box_type`.
    #[must_use]
    pub fn type_defaults(box_type: &str) -> Self {
        Self {
            layer: Layer::TypeDefaults,
            box_type: Some(box_type.to_owned()),
            loadout: None,
        }
    }
}

/// Who set a value (BOX-238): the project, by its root path, or the loadout,
/// by its name. It is host-specific, so it is reported beside the spec and
/// never in the spec's bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Principal {
    /// The project whose `minimal.toml` set the value, by its root.
    Project(std::path::PathBuf),
    /// The selected loadout that set the value.
    Loadout(String),
}

impl Origin {
    /// The principal that set a value of this origin in the project at
    /// `root` (BOX-238). A value from `[upstream]` or from the defaults of a
    /// built-in Box Type has none: neither layer has a project or a loadout.
    /// A value from the command line has none either.
    #[must_use]
    pub fn principal(&self, root: &std::path::Path) -> Option<Principal> {
        match self.layer {
            // The client configuration is neither a project nor a loadout.
            Layer::Upstream | Layer::Overrides | Layer::ClientConfig => None,
            Layer::TypeDefaults => {
                let builtin = self
                    .box_type
                    .as_deref()
                    .is_some_and(|name| BUILTIN_BOX_TYPES.contains(&name));
                (!builtin).then(|| Principal::Project(root.to_path_buf()))
            }
            Layer::Defaults | Layer::DefaultsType | Layer::Entry => {
                Some(Principal::Project(root.to_path_buf()))
            }
            Layer::Loadouts => self.loadout.clone().map(Principal::Loadout),
        }
    }
}

impl ExpansionReport {
    /// The principal of each value of the expansion, by the key the report
    /// names it with: a top-level key of the spec, `env_vars.<NAME>`, or
    /// `network.<key>` (BOX-238). A list of origins gives each one once. A
    /// value with no principal has an empty list. The report is not in the
    /// spec's bytes, and neither is this.
    #[must_use]
    pub fn principals(
        &self,
        root: &std::path::Path,
    ) -> std::collections::BTreeMap<String, Vec<Principal>> {
        let mut out: std::collections::BTreeMap<String, Vec<Principal>> =
            std::collections::BTreeMap::new();
        fn add(
            out: &mut std::collections::BTreeMap<String, Vec<Principal>>,
            root: &std::path::Path,
            key: String,
            origin: &Origin,
        ) {
            let list = out.entry(key).or_default();
            if let Some(principal) = origin.principal(root)
                && !list.contains(&principal)
            {
                list.push(principal);
            }
        }
        for (key, value) in &self.values {
            match value {
                ValueOrigin::Value(origin) => add(&mut out, root, key.clone(), origin),
                ValueOrigin::List(origins) => {
                    out.entry(key.clone()).or_default();
                    for origin in origins {
                        add(&mut out, root, key.clone(), origin);
                    }
                }
            }
        }
        for (name, origin) in &self.env_vars {
            add(&mut out, root, format!("{ENV_VARS_KEY}.{name}"), origin);
        }
        for (key, origin) in &self.network {
            add(&mut out, root, format!("network.{key}"), origin);
        }
        out
    }
}

/// Where the value of one top-level key came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueOrigin {
    /// A scalar or a table: the one layer that set it.
    Value(Origin),
    /// A list: the layer that set each item, in the list's order.
    List(Vec<Origin>),
}

impl ValueOrigin {
    /// The origin of the whole value, or of a list's first item. `None`
    /// only for an empty list.
    #[must_use]
    pub fn first(&self) -> Option<&Origin> {
        match self {
            ValueOrigin::Value(o) => Some(o),
            ValueOrigin::List(items) => items.first(),
        }
    }
}

/// The sources of an expanded spec's values, kept beside the spec
/// (BOX-161). It has one item for each top-level key of the spec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpansionReport {
    /// The origin of each top-level key's value, by key.
    pub values: BTreeMap<String, ValueOrigin>,
    /// The layer that set each variable of `env_vars`, by variable name
    /// (BOX-180).
    pub env_vars: BTreeMap<String, Origin>,
    /// The layer that set each key of the `network` table, by the key's
    /// name below `network`: `mode`, `egress`, `ingress`, `bep`. The
    /// `network` table merges by these keys, so each one can come from its
    /// own layer (gominimal/arch#188). `values["network"]` names the last
    /// layer that set any of them.
    pub network: BTreeMap<String, Origin>,
    /// One warning for each variable of the spec's `env_vars` whose name
    /// looks like a secret's, in name order (BOX-231). The expansion goes
    /// on, and the spec keeps the value as written (BOX-230).
    pub secret_name_warnings: Vec<SecretNameWarning>,
    /// Whether the expanded entry is the implicit default session entry,
    /// which the file does not declare (BOX-165).
    pub implicit: bool,
    /// The canonical PEM of each certificate the client configuration's
    /// `trusted_cas` names, in its order, whether or not an earlier layer
    /// names it too. Only these may reach the trust store of the machine
    /// around the box, which every box on that machine shares.
    pub client_config_cas: Vec<String>,
}

/// The parts of a variable name that make it look like a secret's, upper
/// case. A name that contains one, in any case, gets a warning (BOX-231).
pub const SECRET_NAME_PARTS: [&str; 8] = [
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
];

/// Whether a variable name contains one of [`SECRET_NAME_PARTS`], without
/// regard to ASCII case.
#[must_use]
pub fn looks_like_secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SECRET_NAME_PARTS.iter().any(|part| upper.contains(part))
}

/// A variable of the expanded `env_vars` whose name looks like a secret's
/// (BOX-231). Its value is in the spec as written (BOX-230), so the
/// caller tells the person that only `[secrets]` keeps a value out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretNameWarning {
    /// The variable name.
    pub name: String,
    /// The layer whose value survives the merge (BOX-180).
    pub origin: Origin,
    /// The layer as a message names it, such as "`[sessions.dev]` in
    /// minimal.toml" or "the loadout `gh`".
    pub layer: String,
    /// The file that holds the layer: minimal.toml for a project layer,
    /// the loadout's file for a loadout. `None` for a layer that no file
    /// holds, such as a built-in type or a command-line flag.
    pub file: Option<std::path::PathBuf>,
    /// What the spec stores for the variable.
    pub stored: StoredVar,
}

/// What the expanded spec stores for a variable of `env_vars`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredVar {
    /// A value, as written.
    Literal,
    /// `{ inherit = true }` with no `default`: no value.
    Inherit,
    /// `{ inherit = true, default = ... }`: the default, as written.
    InheritWithDefault,
}

impl StoredVar {
    /// The shape of `value`, a variable of `env_vars` as a layer writes it.
    #[must_use]
    pub fn of(value: &toml::Value) -> Self {
        match value {
            toml::Value::Table(t)
                if t.get("inherit").and_then(toml::Value::as_bool) == Some(true) =>
            {
                if t.contains_key("default") {
                    Self::InheritWithDefault
                } else {
                    Self::Inherit
                }
            }
            _ => Self::Literal,
        }
    }
}

impl std::fmt::Display for SecretNameWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the variable {} in `env_vars` has a name that looks like a secret's. ",
            self.name
        )?;
        // The label starts a sentence here. Other messages use the same
        // label mid-sentence, so the label builders keep it lower case.
        let layer = crate::error::sentence_start(&self.layer);
        match (&self.origin.layer, &self.file) {
            (Layer::Loadouts, Some(file)) => {
                write!(f, "{layer} sets it, in {}. ", file.display())?;
            }
            _ => write!(f, "{layer} sets it. ")?,
        }
        // BOX-230 stores the value as written. An inherit with no default
        // has no value in the spec, so the text says what the spec holds.
        match self.stored {
            StoredVar::Literal => write!(
                f,
                "A box from this entry stores its value as written in the box's spec. "
            )?,
            StoredVar::Inherit => write!(
                f,
                "The box's spec stores `{{ inherit = true }}` for it, not a value. "
            )?,
            StoredVar::InheritWithDefault => write!(
                f,
                "A box from this entry stores its `default` as written in the box's spec. "
            )?,
        }
        write!(
            f,
            "Put a secret value in a `[secrets]` entry to keep it out of the spec."
        )
    }
}

/// The layers of one entry that are not in the entry's own table. Each
/// layer is a table of spec keys. An empty table is a layer that sets
/// nothing.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Layers {
    /// The `[upstream]` table of minimal.toml, as the file writes it: the
    /// registry pin (`repo_url`, `branch`, `commit`, `build_cache_url`).
    /// [`expand`] folds it as the one spec key `upstream`. It holds no
    /// box settings.
    pub upstream: toml::Table,
    /// The defaults of each type in the entry's type chain, the built-in
    /// root first and the entry's own type last, each with its type name.
    pub type_defaults: Vec<(String, toml::Table)>,
    /// `[defaults]`, without its type tables.
    pub defaults: toml::Table,
    /// `[defaults.<type>]` for the entry's type.
    pub defaults_type: toml::Table,
    /// The layer of each selected loadout, with the loadout's name and
    /// file, in selection order. Each one is a layer of its own, so the
    /// report and each hook's `declared_by` name the loadout (BOX-179).
    pub loadouts: Vec<LoadoutLayer>,
    /// The constraints of each type in the entry's type chain, the built-in
    /// root first and the entry's own type last, each with its type name.
    /// The order of [`crate::box_types::ResolvedType::constraints`].
    /// [`loadout_gate`] reads their `loadout_mode` (BOX-181).
    pub type_constraints: Vec<(String, toml::Table)>,
    /// The loadouts a `--loadout` flag names, in flag order. Empty when the
    /// client config's `default_loadouts` select the loadouts. A sealed box
    /// refuses a named loadout (BOX-173).
    pub named_loadouts: Vec<String>,
    /// The name of each selected loadout whose file sets `loadout_mode`, in
    /// selection order. An open box refuses the first (BOX-172).
    pub loadouts_setting_mode: Vec<String>,
    /// The command-line overrides.
    pub overrides: toml::Table,
    /// The host's value for each variable that a layer sets to
    /// `{ inherit = true }`, by name. A name the host does not set is not
    /// here. The merge of `env_vars` compares resolved values (BOX-183),
    /// so the client fills this from its environment, for the names
    /// [`inherited_var_names`] gives.
    pub host_vars: BTreeMap<String, String>,
    /// The client's `[secret-store-rules]`, by item identifier. Expansion
    /// writes a rule's `authorities` and `inject` into each `source =
    /// "store"` reference to its item (BOX-071). The client fills this
    /// from its own configuration, never from the project file.
    pub store_rules: BTreeMap<String, StoreRule>,
    /// The `trusted_cas` items of the client configuration, the
    /// organization's file and the user's together, as written: each a
    /// table with one of `keychain`, `file` or `pem`. They form the
    /// [`Layer::ClientConfig`] layer, which applies whatever the box's
    /// `loadout_mode`. The client writes a relative `file` against the
    /// directory of the config.toml that names it before it fills this.
    pub client_trusted_cas: Vec<toml::Value>,
    /// Reads the `keychain` and `file` items of `trusted_cas`. `None`
    /// reads only `pem` items, and refuses any other.
    pub trusted_ca_resolver: Option<CaResolver>,
    /// What the client knows of the host and the command, which decides
    /// whether a loadout's service fits the box (BOX-241).
    pub service_facts: ServiceFacts,
}

/// Reads the certificates that a `keychain` or `file` item of a layer's
/// `trusted_cas` names. The client implements it with the host's files and
/// native store, so the fold does no I/O of its own.
pub trait TrustedCaResolver: Send + Sync {
    /// The bytes of each source `item` names: PEM text with one or more
    /// certificates, or one DER certificate. `origin` is the layer that
    /// names the item, which a relative `file` is relative to. Expansion
    /// checks and rewrites what this returns.
    ///
    /// # Errors
    ///
    /// Why the item cannot be read, in the user's words.
    fn resolve(&self, origin: &Origin, item: &TrustedCaSource) -> Result<Vec<Vec<u8>>, String>;
}

/// A shared [`TrustedCaResolver`], as [`Layers`] holds one. Two are equal
/// when they are the same resolver.
#[derive(Clone)]
pub struct CaResolver(pub std::sync::Arc<dyn TrustedCaResolver>);

impl std::fmt::Debug for CaResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CaResolver")
    }
}

impl PartialEq for CaResolver {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

/// What decides whether a service that a loadout names fits the box
/// (BOX-241). The client fills it from the command line and the host. The
/// default takes a service everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceFacts {
    /// The command carries `--deny-all-egress`.
    pub deny_all_egress: bool,
    /// A proxy serves the box, so it can carry a grant.
    pub proxy_serves: bool,
    /// The host's native secret store can be used.
    pub native_store_usable: bool,
    /// The box's lookups go through a resolver that steers a credentialed
    /// name to the proxy, which `dns` and `both` steering need.
    pub box_zone_resolver: bool,
    /// The network of the box is `none` once the command line is applied, as
    /// `--network none` makes it over a project's own mode.
    pub network_none: bool,
    /// The box can hold the GitHub sign-in as a grant: the user holds a
    /// GitHub sign-in, the box is of a kind that takes a brokered grant, and
    /// the host can register the box with the proxy.
    /// With this false, or with no proxy, a service that gives the GitHub
    /// sign-in, in the box's own `network.uses` or a loadout's, derives no
    /// grant and still adds its hosts (BEP-104).
    pub github_grant: bool,
    /// A loadout's service that gives the GitHub sign-in may derive its
    /// grant. False when the creation cannot ask and no rule decides the
    /// sign-in for the project (BEP-108): the service then adds its hosts
    /// and no grant, and the box's own `uses` is not affected.
    pub loadout_github_grant: bool,
}

impl Default for ServiceFacts {
    fn default() -> Self {
        Self {
            deny_all_egress: false,
            proxy_serves: true,
            native_store_usable: true,
            box_zone_resolver: true,
            network_none: false,
            github_grant: true,
            loadout_github_grant: true,
        }
    }
}

/// The layer of one selected loadout.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LoadoutLayer {
    /// The loadout's name.
    pub name: String,
    /// The file the loadout was read from. `None` for a loadout that no
    /// file holds, such as the client's built-in `default`.
    pub path: Option<std::path::PathBuf>,
    /// The keys of the loadout that the layer applies.
    pub table: toml::Table,
}

impl LoadoutLayer {
    /// The layer of the loadout `name`, which no file holds.
    #[must_use]
    pub fn new(name: impl Into<String>, table: toml::Table) -> Self {
        Self {
            name: name.into(),
            path: None,
            table,
        }
    }
}

/// One rule of the client's `[secret-store-rules]`, as expansion writes
/// it into a store reference.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StoreRule {
    /// The authorities the item's value is sent to, each `host` or
    /// `host:port`. Written as the reference's `authorities` list.
    pub authorities: Vec<String>,
    /// How the value is injected: the rule's `header`, `prefix` and
    /// `basic_auth`, as the rule sets them. Written as the reference's
    /// `inject`.
    pub inject: toml::Table,
}

/// Writes each store reference's authorities into the spec (BOX-071). A
/// `[secrets]` entry with `source = "store"` takes the `authorities` and
/// `inject` of the rule for its `id`. [`refuse_store_authorities`] already
/// refused a layer that sets either, so only the client's rules set them.
/// A reference with no rule for its item has neither.
fn write_store_authorities(spec: &mut toml::Table, rules: &BTreeMap<String, StoreRule>) {
    let Some(secrets) = spec.get_mut("secrets").and_then(toml::Value::as_table_mut) else {
        return;
    };
    for grant in secrets.iter_mut().filter_map(|(_, v)| v.as_table_mut()) {
        if grant.get("source").and_then(toml::Value::as_str) != Some("store") {
            continue;
        }
        let rule = grant
            .get("id")
            .and_then(toml::Value::as_str)
            .and_then(|id| rules.get(id.trim()));
        let Some(rule) = rule else {
            continue;
        };
        let authorities = rule
            .authorities
            .iter()
            .cloned()
            .map(toml::Value::String)
            .collect();
        grant.insert("authorities".to_owned(), toml::Value::Array(authorities));
        grant.insert("inject".to_owned(), toml::Value::Table(rule.inject.clone()));
    }
}

impl Layers {
    /// Sets [`Layers::defaults`] and [`Layers::defaults_type`] from the
    /// file's top-level `[defaults]` table (BOX-048).
    ///
    /// A key of `[defaults]` whose name is a built-in type or one of
    /// `project_types`, and whose value is a table, is that type's
    /// defaults. Only the one for `box_type` goes into
    /// [`Layers::defaults_type`]. Every other key is in
    /// [`Layers::defaults`], which applies to every entry.
    #[must_use]
    pub fn with_file_defaults(
        mut self,
        defaults: &toml::Table,
        box_type: Option<&str>,
        project_types: &BTreeSet<String>,
    ) -> Self {
        let is_type = |k: &str| BUILTIN_BOX_TYPES.contains(&k) || project_types.contains(k);
        self.defaults = toml::Table::new();
        self.defaults_type = toml::Table::new();
        for (key, value) in defaults {
            match value {
                toml::Value::Table(t) if is_type(key) => {
                    if box_type == Some(key.as_str()) {
                        self.defaults_type = t.clone();
                    }
                }
                _ => {
                    self.defaults.insert(key.clone(), value.clone());
                }
            }
        }
        self
    }
}

/// An expanded spec and its report.
#[derive(Debug, Clone, PartialEq)]
pub struct Expansion {
    /// The expanded spec.
    pub spec: toml::Table,
    /// Where each of the spec's values came from. Never in the spec bytes.
    pub report: ExpansionReport,
    /// Each project section that the fold left out ([`IGNORED_SECTIONS`]),
    /// with the layer that carried it, in layer order. The caller warns
    /// about each one. Never in the spec bytes or the report.
    pub ignored_sections: Vec<(String, Origin)>,
    /// The sealed grants that a service in `network.uses` derived (BEP-103),
    /// in service order, and each one that a declared grant of the same
    /// variable beat.
    pub derived_grants: Vec<DerivedGrant>,
    /// The `[network]` of each selected loadout that BOX-064's gate admits,
    /// checked and set aside (BOX-239). The spec holds none of it: the client
    /// joins the egress lists after the last layer (BOX-240).
    pub loadout_network: Vec<LoadoutNetwork>,
    /// Each service that a selected loadout names, once, with whether the
    /// box took it or left it out whole (BOX-241).
    pub loadout_services: Vec<LoadoutService>,
}

/// A loadout's `[network]` table (BOX-239).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadoutNetwork {
    /// The loadout's name.
    pub loadout: String,
    /// The hosts of `egress.allow_dns_hosts`.
    pub allow_dns_hosts: Vec<String>,
    /// The subnets of `egress.allow_subnets`.
    pub allow_subnets: Vec<String>,
}

/// A service that a loadout names and what the box did with it (BOX-241).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadoutService {
    /// The loadout that named it first.
    pub loadout: String,
    /// The service.
    pub service: String,
    /// The variable of the grant it derived, when the box took it and it has
    /// a secret form.
    pub grant: Option<String>,
    /// Why the box left it out, with its hosts and its grant. `None` when the
    /// box took it.
    pub left_out: Option<String>,
}

/// A `[secrets]` grant that a service of `network.uses` derived (BEP-103).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedGrant {
    /// The variable the grant is delivered under.
    pub variable: String,
    /// The service that derived it.
    pub service: String,
    /// Whether a declared `broker` or `store` entry of the same variable beat
    /// the derived grant, so none was added (BEP-103, BOX-243).
    pub declared_instead: bool,
}

impl Expansion {
    /// The spec's bytes: TOML with every table, at every depth, in key
    /// order. The report is not in them.
    ///
    /// # Errors
    ///
    /// The TOML writer's error. A spec of TOML values does not cause one.
    pub fn spec_bytes(&self) -> Result<String, toml::ser::Error> {
        toml::to_string(&canonical_table(&self.spec))
    }

    /// The Gatehouse §6.3.2 projection of the spec, for a box of the type
    /// `box_type` (BOX-071). Its [`digest`](crate::projection::Projection::digest)
    /// is the one the client sends with the spec.
    #[must_use]
    pub fn projection(&self, box_type: &ResolvedType) -> crate::projection::Projection {
        crate::projection::project(
            &self.spec,
            &crate::projection::TypeFacts::of_resolved(box_type),
        )
    }
}

/// Expands `entry` over `layers` in the order of [`Layer::ORDER`], then
/// checks every key of the result.
///
/// # Errors
///
/// [`Error::InvalidSpecKey`] for the first key, in key order, that is not
/// a box setting or has a value of the wrong shape. It names the layer
/// that set the bad value. Before any loadout applies, the errors of
/// [`loadout_gate`]. On an open box, [`Error::LoadoutSetsLoadoutMode`]
/// for a selected loadout that sets `loadout_mode`. For a `source =
/// "store"` reference that a layer gives an `upstream` or `inject`,
/// [`Error::InvalidSpecKey`] that names `secrets.<name>.<key>`.
pub fn expand(entry: &BoxEntry, layers: &Layers) -> Result<Expansion, Error> {
    // BOX-063: an entry of a type this release does not expand is refused
    // here, so every command that expands an entry refuses it alike.
    if let Some(refused) = unsupported_entry(entry) {
        return Err(Error::BoxType(Box::new(refused)));
    }
    let upstream = upstream_layer(layers);
    let mut ordered = layers_to_entry(entry, layers, &upstream);
    // BOX-166, BOX-167, BOX-170: the layers up to and including the entry
    // set `loadout_mode`, and the mode alone decides whether the selected
    // loadouts apply. A loadout cannot open the gate that admits it.
    let loadouts = match gate(entry, layers, &ordered)? {
        LoadoutMode::Open => {
            // BOX-172: a loadout cannot set the mode. The gate read it
            // before this layer, so the loadout's value would do nothing.
            let in_table = layers.loadouts.iter().find(|l| {
                l.table.contains_key("loadout_mode")
                    || l.table
                        .get("box")
                        .and_then(toml::Value::as_table)
                        .is_some_and(|b| b.contains_key("loadout_mode"))
            });
            if let Some(name) = layers.loadouts_setting_mode.first() {
                return Err(Error::LoadoutSetsLoadoutMode {
                    loadout: Some(name.clone()),
                });
            }
            if let Some(l) = in_table {
                return Err(Error::LoadoutSetsLoadoutMode {
                    loadout: Some(l.name.clone()),
                });
            }
            layers.loadouts.as_slice()
        }
        LoadoutMode::Sealed => &[],
    };
    // BOX-179: one layer for each loadout, so each hook it declares, and
    // each value it sets, carries its name.
    // BOX-239: a loadout's `[network]` is checked and set aside. It is no key
    // of the layer, so BOX-048's rule for `network` does not apply to it.
    let mut loadout_network = Vec::new();
    let mut loadout_uses: Vec<(String, Vec<String>)> = Vec::new();
    let mut stripped: Vec<toml::Table> = Vec::with_capacity(loadouts.len());
    for l in loadouts {
        let mut table = l.table.clone();
        if let Some(network) = table.remove("network") {
            let (listed, uses) = read_loadout_network(l, &network)?;
            loadout_network.push(listed);
            loadout_uses.push((l.name.clone(), uses));
        }
        stripped.push(table);
    }
    for (l, table) in loadouts.iter().zip(&stripped) {
        ordered.push((Origin::loadout(&l.name), table));
    }
    ordered.push((Origin::of(Layer::Overrides), &layers.overrides));
    let client = client_config_layer(layers);
    ordered.push((Origin::of(Layer::ClientConfig), &client));
    check_project_declarers(entry, &ordered)?;
    // BOX-206, BOX-207: every layer sets its variables in one `env_vars`
    // table, under a POSIX-shaped name. Both are checked before the fold.
    check_var_tables(entry, &ordered, loadouts)?;
    // Each layer's `trusted_cas` sources become one `pem` item per
    // certificate before the fold, so the union is by certificate and each
    // item keeps the layer that named it.
    refuse_infrastructure_cas(entry, &ordered)?;
    let resolved = resolve_trusted_cas(entry, &ordered, layers, unix_now())?;
    // Found by its layer, not its position, so no layer added after it can
    // reach the store every box on the host shares.
    let client_config_cas = ordered
        .iter()
        .zip(&resolved)
        .find(|((origin, _), _)| origin.layer == Layer::ClientConfig)
        .and_then(|(_, own)| own.as_ref())
        .and_then(trusted_ca_pems)
        .unwrap_or_default();
    let ordered: Vec<(Origin, &toml::Table)> = ordered
        .iter()
        .zip(&resolved)
        .map(|((origin, table), own)| (origin.clone(), own.as_ref().unwrap_or(*table)))
        .collect();
    refuse_unapplied_keys(entry, &ordered)?;
    check_terminal(entry, &ordered)?;
    let mut expansion = fold(&ordered);
    merge_vars(entry, &ordered, &layers.host_vars, &mut expansion)?;
    secret_name_warnings(entry, loadouts, &mut expansion);
    // BEP-103: each service of `network.uses` that has a secret form derives
    // one grant, before the store references take the client's authorities.
    derive_service_grants(&mut expansion, layers.service_facts)?;
    expansion.loadout_network = loadout_network;
    // BOX-241, BOX-243: the services that the loadouts name.
    take_loadout_services(
        entry,
        &ordered,
        loadouts,
        &loadout_uses,
        layers.service_facts,
        &mut expansion,
    )?;
    // BOX-071: the store references carry the client's authorities, so
    // the daemon projects the same `secret_grants` from the spec it
    // receives. The omitted values the digest binds are filled by the
    // projection itself (`projection::fill_effective`), in the client and
    // the daemon alike, so the spec bytes keep only what a layer set.
    refuse_store_authorities(entry, &ordered, &expansion.spec)?;
    refuse_github_grant_without_mode(entry, &ordered, &expansion.spec)?;
    write_store_authorities(&mut expansion.spec, &layers.store_rules);
    expansion.report.implicit = entry.implicit;
    expansion.report.client_config_cas = client_config_cas;
    check_keys(entry, &expansion)?;
    fold_flat_name(entry, &mut expansion)?;
    check_file_exports(entry, &expansion)?;
    Ok(expansion)
}

/// Moves an entry's flat `name` to `box.name`, the box's written name, as
/// the architecture's example writes it (#4067). A spec that sets both
/// keys to one value keeps it. Two different values are refused with exit
/// 3, naming each key and the layer that set it. [`check_keys`] has
/// already checked that each is a string.
fn fold_flat_name(entry: &BoxEntry, expansion: &mut Expansion) -> Result<(), Error> {
    let Some(name) = expansion.spec.remove("name") else {
        return Ok(());
    };
    let name_origin = expansion.report.values.remove("name");
    let nested = expansion
        .spec
        .get("box")
        .and_then(|b| b.get("name"))
        .cloned();
    match nested {
        Some(nested) if nested != name => {
            let flat_at = name_origin.as_ref().and_then(ValueOrigin::first);
            let nested_at = expansion
                .report
                .values
                .get("box")
                .and_then(ValueOrigin::first);
            Err(Error::NameSetTwice {
                flat_layer: layer_words(entry, flat_at),
                nested_layer: layer_words(entry, nested_at),
                flat: name.as_str().unwrap_or_default().to_owned(),
                nested: nested.as_str().unwrap_or_default().to_owned(),
                in_project_file: in_project_file(flat_at),
            })
        }
        Some(_) => Ok(()),
        None => {
            let table = expansion
                .spec
                .entry("box")
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            if let Some(table) = table.as_table_mut() {
                table.insert("name".to_owned(), name);
            }
            if let Some(origin) = name_origin {
                expansion
                    .report
                    .values
                    .entry("box".to_owned())
                    .or_insert(origin);
            }
            Ok(())
        }
    }
}

/// Refuses a `pty_enabled`, flat or under `[io]`, that the entry's built-in
/// root excludes (BOX-160, #4044): `false` for a `session`-rooted entry,
/// which always has a terminal, and `true` for a `task`-rooted one, which
/// never has one. A value equal to the root's passes. The check runs in the
/// expansion, so `min box spec` refuses what a start refuses.
///
/// It reads `ordered`, the layers before the fold, so a value that a later
/// layer's `io` table drops by replacing the table is still checked. For
/// each spelling, the last layer that sets it to true or false decides: a
/// later layer that sets the root's own value overrides an earlier one.
fn check_terminal(entry: &BoxEntry, ordered: &[(Origin, &toml::Table)]) -> Result<(), Error> {
    let (root, terminal) = match entry.root {
        Some(root @ "session") => (root, true),
        Some(root @ "task") => (root, false),
        _ => return Ok(()),
    };
    for (key, section) in [("pty_enabled", None), ("io.pty_enabled", Some("io"))] {
        let last = ordered.iter().rev().find_map(|(origin, table)| {
            let table = match section {
                Some(section) => table.get(section)?.as_table()?,
                None => *table,
            };
            // Only a true or false value supersedes a lower one, so a
            // malformed value cannot hide an excluded one. `check_keys`
            // refuses a malformed value that the fold keeps.
            table
                .get("pty_enabled")
                .and_then(toml::Value::as_bool)
                .map(|value| (origin, value))
        });
        let Some((origin, value)) = last else {
            continue;
        };
        if value == terminal {
            continue;
        }
        return Err(Error::TerminalExcluded {
            key: key.to_owned(),
            layer: layer_words(entry, Some(origin)),
            root,
            in_project_file: in_project_file(Some(origin)),
        });
    }
    Ok(())
}

/// The keys that another key replaces or duplicates, top-level and under
/// their section (#4038). They are not box settings: [`check_keys`]
/// refuses them in the expanded spec, and [`refuse_unapplied_keys`] in
/// each layer before the fold, with [`unknown_key`]'s hint where one
/// exists.
const REPLACED_KEYS: &[&str] = &[
    "box.type",
    "execution.exec",
    "install.packages",
    "loadouts",
    "profile",
];

/// The keys that the architecture's `box.toml` specifies and this release
/// does not implement yet, top-level or under their section. Each stays a
/// key of the schema ([`SPEC_KEYS`], [`crate::spec`]'s sections), so the
/// projection and a stored spec are unchanged, and any layer that sets one
/// is refused with exit 3 as not supported yet ([`refuse_unapplied_keys`],
/// #4038). Until a key ships and leaves this list, the user documentation
/// must not describe it as usable.
///
/// Each key's owner issue is the condition for taking it off this list:
/// `volumes` docs/specs/27-spec-box-volumes; `nesting` gominimal/inbox#568;
/// `file_imports` gominimal/arch#163 and gominimal/inbox#678;
/// `github_imports` #4072; `github_token_mode` #4073; `otel`
/// gominimal/inbox#515; `machine` and `on_oom` gominimal/inbox#698;
/// `restart` gominimal/inbox#678; the `io.*_mimetype` keys #4074;
/// `install.raw_packages` #4075; an entry's `params` gominimal/arch#100.
pub const NOT_SUPPORTED_YET: &[&str] = &[
    "box.volumes",
    "execution.on_oom",
    "execution.restart",
    "file_imports",
    "github_imports",
    "github_token_mode",
    "install.raw_packages",
    "io.stderr_mimetype",
    "io.stdin_mimetype",
    "io.stdout_mimetype",
    "machine",
    "nesting",
    "on_oom",
    "otel",
    "params",
    "restart",
    "volumes",
];

/// Refuses a key of [`NOT_SUPPORTED_YET`] or [`REPLACED_KEYS`], or an
/// `upstream` from any layer but the top-level `[upstream]` table, in any
/// layer of `ordered`, before the fold, naming the layer that set it. The fold replaces a table whole with
/// a more specific layer's, so `[defaults.execution] restart` under an
/// entry's own `[execution]` table never reaches the expanded spec, and
/// [`check_keys`] alone would not see it (#4038).
fn refuse_unapplied_keys(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
) -> Result<(), Error> {
    for (origin, table) in ordered {
        let mut keys: Vec<String> = Vec::new();
        for (key, value) in table.iter() {
            keys.push(key.clone());
            if let Some(inner) = value.as_table() {
                keys.extend(inner.keys().map(|sub| format!("{key}.{sub}")));
            }
        }
        keys.sort();
        let refused = keys.into_iter().find_map(|key| {
            let problem = if NOT_SUPPORTED_YET.contains(&key.as_str()) {
                SpecKeyProblem::NotSupportedYet
            } else if REPLACED_KEYS.contains(&key.as_str()) {
                unknown_key(&key)
            } else if key == "upstream" && origin.layer != Layer::Upstream {
                SpecKeyProblem::Unknown
            } else {
                return None;
            };
            Some((key, problem))
        });
        if let Some((key, problem)) = refused {
            return Err(Error::InvalidSpecKey {
                key,
                layer: layer_words(entry, Some(origin)),
                problem,
                in_project_file: in_project_file(Some(origin)),
            });
        }
    }
    Ok(())
}

/// Why a service of the Service Library does not fit a box (BOX-241). One
/// answer to "can this box take it", for the box's own `uses` and for a
/// loadout's services. Each caller decides what to do with a misfit: a loadout
/// leaves the service out whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceMisfit {
    /// A layer below delivers the variable of the service's grant as a plain
    /// value.
    PlainValue {
        /// The layer, as a message names it.
        layer: String,
        /// The variable.
        variable: String,
    },
    /// A layer below delivers the variable as a `client_env` entry or a
    /// sealed grant, declared or derived.
    GrantDelivered {
        /// Who delivers it, as a message names it.
        by: String,
        /// How: it copies the value, or gives a sealed grant.
        how: &'static str,
        /// The variable.
        variable: String,
    },
    /// The mode is `none`, or the command carries `--deny-all-egress`.
    NoNetwork,
    /// The box is `host_ip` with an egress section, so it can declare no name
    /// rule and the service's hosts cannot join its egress.
    NoNameRules,
    /// No proxy serves the box, so it cannot carry a grant.
    NoProxy,
    /// The grant needs the host's native secret store, and it is unusable.
    NoNativeStore,
    /// The steering is `dns` or `both`, and the host has no box DNS resolver.
    NoResolver,
}

impl std::fmt::Display for ServiceMisfit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PlainValue { layer, variable } => write!(
                f,
                "{layer} delivers {variable} as a plain value. Remove it there to take the \
                 service from the loadout"
            ),
            Self::GrantDelivered { by, how, variable } => write!(f, "{by} {how} as {variable}"),
            Self::NoNetwork => {
                f.write_str("the box has no network, or the command carries --deny-all-egress")
            }
            Self::NoNameRules => f.write_str(
                "a host_ip box can declare no name rule, so the service's hosts cannot join \
                 its egress",
            ),
            Self::NoProxy => f.write_str("no proxy serves the box, so it cannot carry the grant"),
            Self::NoNativeStore => f.write_str("this host cannot use its native secret store"),
            Self::NoResolver => f.write_str(
                "the steering is dns or both and this host has no box DNS resolver. Set \
                 steering = \"proxy_env\" in a project layer to take the service",
            ),
        }
    }
}

/// What [`service_fits`] reads beyond the expansion's spec.
pub struct ServiceContext<'a> {
    /// The expansion so far: its spec and the grants it derived.
    pub expansion: &'a Expansion,
    /// The variables that layers below the loadouts set as plain values, each
    /// with the layer, as a message names it.
    pub plain: &'a [(String, String)],
    /// The layer that sets `[secrets]`, as a message names it.
    pub secrets_layer: &'a str,
    /// What the client knows of the host and the command.
    pub facts: ServiceFacts,
    /// The box's own `uses` already derived this service's grant, so no layer
    /// delivering the variable is a conflict.
    pub already_held: bool,
}

/// The variable and the `[secrets]` grant that `service` derives, or `None`
/// for a service with no secret form (BEP-103). A stored secret is a store
/// reference to the item named for the service, in the host's store. A
/// module's secret is the module's broker grant at the breadth of the
/// sign-in, `github:user-token`, with the token mode the service gives it.
#[must_use]
pub fn service_grant(
    service: &boxes::core::services::Service,
) -> Option<(&'static str, toml::Table)> {
    use boxes::core::services::ServiceSecret;
    let variable = service.env?;
    let mut grant = toml::Table::new();
    match service.secret {
        ServiceSecret::Store { .. } => {
            grant.insert("source".to_owned(), "store".into());
            grant.insert("store".to_owned(), boxes::core::bep::NATIVE_STORE.into());
            grant.insert("id".to_owned(), service.name.into());
        }
        ServiceSecret::Module {
            module: "github",
            mode,
        } => {
            grant.insert("source".to_owned(), "broker".into());
            grant.insert(
                "scopes".to_owned(),
                toml::Value::Array(vec!["github:user-token".into()]),
            );
            grant.insert("mode".to_owned(), mode.into());
        }
        ServiceSecret::Module { .. } | ServiceSecret::None => return None,
    }
    Some((variable, grant))
}

/// Whether the box can take `service`: add its hosts and give it its secret
/// (BOX-241). The one answer for the box's own `uses` and a loadout's
/// services, in this order:
///
/// 1. a layer below delivers the variable of its grant;
/// 2. the mode is `none`, or the command carries `--deny-all-egress`;
/// 3. it would add a name to a box that can declare no name rule;
/// 4. the host cannot carry the grant: no proxy, an unusable native store
///    that it needs, or `dns` or `both` steering with no box resolver.
///
/// # Errors
///
/// The first [`ServiceMisfit`] that applies.
pub fn service_fits(
    service: &boxes::core::services::Service,
    ctx: &ServiceContext<'_>,
) -> Result<(), ServiceMisfit> {
    use boxes::core::services::ServiceSecret;
    let spec = &ctx.expansion.spec;
    let has_grant = !matches!(service.secret, ServiceSecret::None) && service.env.is_some();
    let variable = service.env.filter(|_| has_grant);
    if let Some(variable) = variable.filter(|_| !ctx.already_held) {
        if let Some((_, layer)) = ctx.plain.iter().find(|(var, _)| var == variable) {
            return Err(ServiceMisfit::PlainValue {
                layer: layer.clone(),
                variable: variable.to_owned(),
            });
        }
        if let Some(grant) = spec
            .get("secrets")
            .and_then(toml::Value::as_table)
            .and_then(|secrets| secrets.get(variable))
        {
            let derived = ctx
                .expansion
                .derived_grants
                .iter()
                .any(|d| d.variable == variable && !d.declared_instead);
            return Err(ServiceMisfit::GrantDelivered {
                by: if derived {
                    "a service in network.uses".to_owned()
                } else {
                    ctx.secrets_layer.to_owned()
                },
                how: match grant.get("source").and_then(toml::Value::as_str) {
                    Some("client_env") => "copies it from your environment",
                    _ => "gives it as a sealed grant",
                },
                variable: variable.to_owned(),
            });
        }
    }
    let network = spec.get("network");
    // The spec still holds a legacy spelling here, since `canonicalize` runs
    // after the expansion: read the mode, and the egress keys, as it will.
    let mode = network
        .and_then(|network| network.get("mode"))
        .and_then(toml::Value::as_str)
        .and_then(crate::network::canonical_mode);
    if mode == Some("none") || ctx.facts.network_none || ctx.facts.deny_all_egress {
        return Err(ServiceMisfit::NoNetwork);
    }
    let has_egress = network.is_some_and(|network| {
        network.get("egress").is_some()
            || crate::network::FLAT_EGRESS_KEYS
                .iter()
                .any(|(flat, _)| network.get(*flat).is_some())
    });
    if mode == Some("host_ip") && has_egress {
        return Err(ServiceMisfit::NoNameRules);
    }
    if variable.is_some() {
        if !ctx.facts.proxy_serves {
            return Err(ServiceMisfit::NoProxy);
        }
        if matches!(service.secret, ServiceSecret::Store { .. }) && !ctx.facts.native_store_usable {
            return Err(ServiceMisfit::NoNativeStore);
        }
        // An unset steering is `dns` (BEP-016).
        let steering = network
            .and_then(|network| network.get("bep"))
            .and_then(|bep| bep.get("steering"))
            .and_then(toml::Value::as_str);
        if matches!(steering, None | Some("dns" | "both")) && !ctx.facts.box_zone_resolver {
            return Err(ServiceMisfit::NoResolver);
        }
    }
    Ok(())
}

/// Derives one `[secrets]` grant for each service of `network.uses` that has
/// a secret form, under the variable of its library entry (BEP-103). A
/// derived grant is a requirement as a declared one is. For a stored secret
/// it is a store reference to the item named for the service, in the host's
/// store. For a module's secret it is the module's broker grant at the
/// breadth of the sign-in, `github:user-token`, with the token mode the
/// service gives it, whatever the box's type.
///
/// - A `broker` or `store` entry of the same variable is declared, and beats
///   the derived grant: none is derived, and the service still adds its hosts.
/// - A `client_env` entry of the variable is refused.
/// - A variable that `env_vars` also sets is refused (BOX-243).
/// - The GitHub sign-in derives no grant where `facts` say the box cannot
///   hold it: no proxy serves the box, or no sign-in is held (BEP-104). The
///   service still adds its hosts, and the box starts without the token.
///
/// # Errors
///
/// [`Error::DerivedGrantConflictsWithClientEnv`] and
/// [`Error::OneNameTwoDeliveries`]. Both exit 3.
fn derive_service_grants(expansion: &mut Expansion, facts: ServiceFacts) -> Result<(), Error> {
    use boxes::core::services::service;
    let uses: Vec<String> = expansion
        .spec
        .get("network")
        .and_then(toml::Value::as_table)
        .and_then(|network| network.get("uses"))
        .and_then(toml::Value::as_array)
        .map(|names| {
            names
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let plain_names: Vec<String> = expansion
        .spec
        .get(ENV_VARS_KEY)
        .and_then(toml::Value::as_table)
        .map(|vars| vars.keys().cloned().collect())
        .unwrap_or_default();
    // BOX-243: one name, one delivery, for the grants the layers declare.
    if let Some(secrets) = expansion
        .spec
        .get("secrets")
        .and_then(toml::Value::as_table)
    {
        for (name, grant) in secrets {
            if plain_names.contains(name) {
                return Err(Error::OneNameTwoDeliveries {
                    name: name.clone(),
                    plain: "[env_vars]".to_owned(),
                    sealed: format!(
                        "a `{}` entry of [secrets]",
                        grant
                            .get("source")
                            .and_then(toml::Value::as_str)
                            .unwrap_or("secrets")
                    ),
                });
            }
        }
    }
    for name in uses {
        let Some(entry) = service(&name) else {
            continue;
        };
        let Some((variable, grant)) = service_grant(entry) else {
            continue;
        };
        let github_sign_in = matches!(
            entry.secret,
            boxes::core::services::ServiceSecret::Module {
                module: "github",
                ..
            }
        );
        let declared = expansion
            .spec
            .get("secrets")
            .and_then(toml::Value::as_table)
            .and_then(|secrets| secrets.get(variable))
            .and_then(|grant| grant.get("source"))
            .and_then(toml::Value::as_str)
            .map(str::to_owned);
        match declared.as_deref() {
            Some("client_env") => {
                return Err(Error::DerivedGrantConflictsWithClientEnv {
                    variable: variable.to_owned(),
                    service: name,
                });
            }
            Some(_) => {
                expansion.derived_grants.push(DerivedGrant {
                    variable: variable.to_owned(),
                    service: name,
                    declared_instead: true,
                });
                continue;
            }
            None => {}
        }
        if plain_names.iter().any(|plain| plain == variable) {
            return Err(Error::OneNameTwoDeliveries {
                name: variable.to_owned(),
                plain: "[env_vars]".to_owned(),
                sealed: format!("the service {name} in network.uses"),
            });
        }
        if github_sign_in && !(facts.proxy_serves && facts.github_grant) {
            tracing::debug!(
                service = %name,
                variable,
                proxy_serves = facts.proxy_serves,
                github_grant = facts.github_grant,
                "the box cannot hold the GitHub sign-in, so the service adds its hosts and no grant"
            );
            continue;
        }
        if let Some(secrets) = expansion
            .spec
            .entry("secrets".to_owned())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
        {
            secrets.insert(variable.to_owned(), toml::Value::Table(grant));
        }
        // A `[secrets]` that only a service made has the origin of the `uses`
        // that named it, so the report names who set it (BOX-238).
        let uses_origin = expansion
            .report
            .network
            .get("uses")
            .cloned()
            .unwrap_or_else(|| Origin::of(Layer::Entry));
        expansion
            .report
            .values
            .entry("secrets".to_owned())
            .or_insert(ValueOrigin::Value(uses_origin));
        expansion.derived_grants.push(DerivedGrant {
            variable: variable.to_owned(),
            service: name,
            declared_instead: false,
        });
    }
    Ok(())
}

/// Reads and checks a loadout's `[network]` table (BOX-239): `uses`, and
/// `egress` with `allow_dns_hosts` and `allow_subnets`, and no other key.
///
/// # Errors
///
/// [`Error::LoadoutNetworkKey`] and [`Error::LoadoutUnknownService`]. Both
/// exit 3 and name the loadout.
fn read_loadout_network(
    loadout: &LoadoutLayer,
    network: &toml::Value,
) -> Result<(LoadoutNetwork, Vec<String>), Error> {
    let file = loadout_file(&loadout.name, loadout.path.as_deref());
    let key_error = |key: &str| Error::LoadoutNetworkKey {
        loadout_file: file.clone(),
        key: format!("`{key}`"),
    };
    let Some(network) = network.as_table() else {
        return Err(key_error("network"));
    };
    let mut listed = LoadoutNetwork {
        loadout: loadout.name.clone(),
        ..LoadoutNetwork::default()
    };
    let mut uses = Vec::new();
    for (key, value) in network {
        match key.as_str() {
            "uses" => {
                let names = value
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .map(toml::Value::as_str)
                            .collect::<Option<Vec<_>>>()
                    })
                    .and_then(|names| names)
                    .ok_or_else(|| key_error("network.uses"))?;
                for name in names {
                    if boxes::core::services::service(name).is_none() {
                        return Err(Error::LoadoutUnknownService {
                            loadout_file: file.clone(),
                            name: name.to_owned(),
                            known: boxes::core::services::service_names().join(", "),
                        });
                    }
                    uses.push(name.to_owned());
                }
            }
            "egress" => {
                let Some(egress) = value.as_table() else {
                    return Err(key_error("network.egress"));
                };
                for (key, value) in egress {
                    let list = match key.as_str() {
                        "allow_dns_hosts" => &mut listed.allow_dns_hosts,
                        "allow_subnets" => &mut listed.allow_subnets,
                        other => return Err(key_error(&format!("network.egress.{other}"))),
                    };
                    let items = value
                        .as_array()
                        .map(|items| {
                            items
                                .iter()
                                .map(|item| item.as_str().map(str::to_owned))
                                .collect::<Option<Vec<_>>>()
                        })
                        .and_then(|items| items)
                        .ok_or_else(|| key_error(&format!("network.egress.{key}")))?;
                    list.extend(items);
                }
            }
            other => return Err(key_error(&format!("network.{other}"))),
        }
    }
    Ok((listed, uses))
}

/// Decides, for each service that a selected loadout names, whether the box
/// takes it or leaves it out whole, with its hosts and its grant (BOX-241).
/// A service the box takes derives its grant as the box's own `uses` does
/// (BEP-103). Two loadouts that name one service give one decision.
///
/// A service is left out where:
/// 1. a layer below the loadouts delivers the variable name of its grant, as a
///    plain value, a `client_env` entry, or a declared or derived sealed grant;
/// 2. the mode is `none`, or the command carries `--deny-all-egress`;
/// 3. it would add a name to a box that can declare no name rule;
/// 4. the host cannot carry the grant: no proxy serves the box, a native store
///    is needed and unusable, or the steering is `dns` or `both` with no box
///    resolver.
///
/// A variable of a loadout that has the name of a grant of a layer or of any
/// loadout's service is refused first (BOX-243).
///
/// # Errors
///
/// [`Error::OneNameTwoDeliveries`] and [`Error::DerivedGrantConflictsWithClientEnv`].
fn take_loadout_services(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
    loadouts: &[LoadoutLayer],
    loadout_uses: &[(String, Vec<String>)],
    facts: ServiceFacts,
    expansion: &mut Expansion,
) -> Result<(), Error> {
    use boxes::core::services::{ServiceSecret, service};
    if loadout_uses.iter().all(|(_, uses)| uses.is_empty()) {
        return Ok(());
    }
    let grant_variable = |name: &str| {
        service(name)
            .filter(|entry| !matches!(entry.secret, ServiceSecret::None))
            .and_then(|entry| entry.env)
    };
    // BOX-243: a variable of a loadout never has the name of a grant, even
    // one that BOX-241 then leaves out.
    let layer_grants: Vec<String> = expansion
        .spec
        .get("secrets")
        .and_then(toml::Value::as_table)
        .map(|secrets| secrets.keys().cloned().collect())
        .unwrap_or_default();
    let loadout_grants: Vec<(&str, &str)> = loadout_uses
        .iter()
        .flat_map(|(_, uses)| uses.iter())
        .filter_map(|name| grant_variable(name).map(|variable| (variable, name.as_str())))
        .collect();
    for (origin, layer) in ordered.iter().filter(|(o, _)| o.layer == Layer::Loadouts) {
        let Some(vars) = layer.get(ENV_VARS_KEY).and_then(toml::Value::as_table) else {
            continue;
        };
        let name_of = origin.loadout.as_deref().unwrap_or_default();
        let file = loadouts.iter().find(|l| l.name == name_of).map_or_else(
            || loadout_file(name_of, None),
            |l| loadout_file(&l.name, l.path.as_deref()),
        );
        for var in vars.keys() {
            let sealed = if layer_grants.contains(var) {
                Some(format!("a grant in [secrets] named {var}"))
            } else {
                loadout_grants
                    .iter()
                    .find(|(variable, _)| variable == var)
                    .map(|(_, service)| format!("the service {service} that a loadout names"))
            };
            if let Some(sealed) = sealed {
                return Err(Error::OneNameTwoDeliveries {
                    name: var.clone(),
                    plain: file.clone(),
                    sealed,
                });
            }
        }
    }
    // What the layers below the loadouts deliver, by variable and by layer.
    let layer_words = |origin: &Origin| {
        let (table, file) = var_place(entry, origin, loadouts);
        table.map_or(file.clone(), |table| format!("{table} in {file}"))
    };
    let mut plain: Vec<(String, String)> = Vec::new();
    for (origin, layer) in ordered.iter().filter(|(o, _)| o.layer != Layer::Loadouts) {
        if let Some(vars) = layer.get(ENV_VARS_KEY).and_then(toml::Value::as_table) {
            plain.extend(vars.keys().map(|var| (var.clone(), layer_words(origin))));
        }
    }
    let secrets_layer = match expansion.report.values.get("secrets") {
        Some(ValueOrigin::Value(origin)) => layer_words(origin),
        _ => "a layer's [secrets]".to_owned(),
    };
    let mut seen: Vec<String> = Vec::new();
    for (loadout, uses) in loadout_uses {
        for name in uses {
            if seen.contains(name) {
                continue;
            }
            seen.push(name.clone());
            let Some(entry_service) = service(name) else {
                continue;
            };
            let variable = grant_variable(name);
            // The box's own `uses` already derived this service's grant.
            let already = variable.is_some_and(|variable| {
                expansion
                    .derived_grants
                    .iter()
                    .any(|d| d.variable == variable && d.service == *name && !d.declared_instead)
            });
            let fits = service_fits(
                entry_service,
                &ServiceContext {
                    expansion,
                    plain: &plain,
                    secrets_layer: &secrets_layer,
                    facts,
                    already_held: already,
                },
            );
            let left_out = fits.as_ref().err().map(ToString::to_string);
            // BEP-104: a box that cannot hold the GitHub sign-in takes the
            // service's hosts and no grant, as for the box's own `uses`.
            let github_sign_in = matches!(
                entry_service.secret,
                ServiceSecret::Module {
                    module: "github",
                    ..
                }
            );
            let holds_grant = !github_sign_in
                || (facts.proxy_serves && facts.github_grant && facts.loadout_github_grant);
            let mut grant_variable_taken = None;
            if fits.is_ok()
                && !already
                && holds_grant
                && let Some((variable, grant)) = service_grant(entry_service)
                && let Some(secrets) = expansion
                    .spec
                    .entry("secrets".to_owned())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                    .as_table_mut()
            {
                secrets.insert(variable.to_owned(), toml::Value::Table(grant));
                grant_variable_taken = Some(variable.to_owned());
                expansion
                    .report
                    .values
                    .entry("secrets".to_owned())
                    .or_insert(ValueOrigin::Value(Origin::loadout(loadout)));
            }
            expansion.loadout_services.push(LoadoutService {
                loadout: loadout.clone(),
                service: name.clone(),
                grant: grant_variable_taken,
                left_out,
            });
        }
    }
    Ok(())
}

/// The path of one `[[file_exports]]` item: its `path` key, or the item
/// itself when it is a bare string. `None` for an item that names no
/// path.
#[must_use]
pub fn file_export_path(item: &toml::Value) -> Option<&str> {
    match item {
        toml::Value::String(path) => Some(path),
        toml::Value::Table(table) => table.get("path").and_then(toml::Value::as_str),
        _ => None,
    }
}

/// The paths that an expanded spec's `[[file_exports]]` declares, in
/// list order. Each one is relative to the project root (BOX-185).
#[must_use]
pub fn file_export_paths(spec: &toml::Table) -> Vec<String> {
    spec.get("file_exports")
        .and_then(toml::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(file_export_path)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// The `[[file_exports]]` items of an expanded spec or an entry table, as
/// a stored spec keeps them (BOX-203). `None` when the table has no
/// `file_exports` list.
#[must_use]
pub fn stored_file_exports(spec: &toml::Table) -> Option<Vec<crate::spec::StoredExport>> {
    spec.get("file_exports")
        .and_then(toml::Value::as_array)
        .map(|items| {
            items
                .iter()
                .cloned()
                .map(crate::spec::StoredExport)
                .collect()
        })
}

/// Whether an export path stays inside the project root and names
/// something below it: not absolute, no `..` component, and not the root
/// itself (BOX-189).
#[must_use]
pub fn export_path_in_project(path: &str) -> bool {
    use std::path::{Component, Path};
    let mut below_root = false;
    for component in Path::new(path).components() {
        match component {
            Component::Normal(_) => below_root = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    below_root
}

/// Whether `name` is `.git` as a client's filesystem may read it: in any
/// letter case, and with the code points that macOS HFS+ ignores in a
/// name taken out (BOX-234). An export never writes into such a folder.
#[must_use]
pub fn is_git_dir_name(name: &str) -> bool {
    let folded: String = name.chars().filter(|c| !is_hfs_ignorable(*c)).collect();
    folded.eq_ignore_ascii_case(".git")
}

/// The code points that HFS+ leaves out when it compares two names, as git
/// lists them for the same check (`is_hfs_dotgit`).
fn is_hfs_ignorable(c: char) -> bool {
    matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}')
}

/// Whether an export path has a component named `.git`, in any letter
/// case (BOX-234).
#[must_use]
pub fn export_path_has_git_dir(path: &str) -> bool {
    std::path::Path::new(path).components().any(|component| {
        matches!(component, std::path::Component::Normal(name)
            if name.to_str().is_some_and(is_git_dir_name))
    })
}

/// Refuses a `[[file_exports]]` path that is absolute, has a `..`
/// component, or names the project root itself (BOX-189), or that has a
/// `.git` component (BOX-234), so the box is never created. Exits 3.
fn check_file_exports(entry: &BoxEntry, expansion: &Expansion) -> Result<(), Error> {
    let Some(items) = expansion
        .spec
        .get("file_exports")
        .and_then(toml::Value::as_array)
    else {
        return Ok(());
    };
    let origins = match expansion.report.values.get("file_exports") {
        Some(ValueOrigin::List(origins)) => Some(origins),
        _ => None,
    };
    for (i, item) in items.iter().enumerate() {
        let Some(path) = file_export_path(item) else {
            continue;
        };
        let outside = !export_path_in_project(path);
        if outside || export_path_has_git_dir(path) {
            let origin = origins.and_then(|o| o.get(i)).or_else(|| {
                expansion
                    .report
                    .values
                    .get("file_exports")
                    .and_then(ValueOrigin::first)
            });
            let path = path.to_owned();
            let layer = layer_words(entry, origin);
            return Err(if outside {
                Error::ExportOutsideProject { path, layer }
            } else {
                Error::ExportIntoGitDir { path, layer }
            });
        }
    }
    Ok(())
}

/// Refuses a `source = "store"` reference that a layer gives
/// `authorities` or `inject` (BOX-071), or the retired name `upstream`,
/// which nothing reads any more. Only the client's
/// `[secret-store-rules]` set them. The error names the secret, the key
/// and the first layer, in layer order, that sets it. Exits 3.
fn refuse_store_authorities(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
    spec: &toml::Table,
) -> Result<(), Error> {
    let Some(secrets) = spec.get("secrets").and_then(toml::Value::as_table) else {
        return Ok(());
    };
    for (name, grant) in secrets {
        if grant.get("source").and_then(toml::Value::as_str) != Some("store") {
            continue;
        }
        for key in ["authorities", "inject", "upstream"] {
            let setter = ordered.iter().find(|(_, layer)| {
                layer
                    .get("secrets")
                    .and_then(|s| s.get(name.as_str()))
                    .and_then(|g| g.get(key))
                    .is_some()
            });
            if let Some((origin, _)) = setter {
                return Err(Error::InvalidSpecKey {
                    key: format!("secrets.{name}.{key}"),
                    layer: layer_words(entry, Some(origin)),
                    problem: SpecKeyProblem::Unknown,
                    in_project_file: in_project_file(Some(origin)),
                });
            }
        }
    }
    Ok(())
}

/// Refuses a `github:*` grant with no `mode` on an entry whose built-in
/// root is `box` (BOX-071): that root has no token mode to fill it with.
/// The error names the grant and the last layer, in layer order, that
/// declares it. A grant that `network.uses` derives takes its `mode` from
/// the service. Exits 3.
fn refuse_github_grant_without_mode(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
    spec: &toml::Table,
) -> Result<(), Error> {
    if entry.root != Some(boxes::UNTYPED_BOX_TYPE) {
        return Ok(());
    }
    let Some(secrets) = spec.get("secrets").and_then(toml::Value::as_table) else {
        return Ok(());
    };
    for (name, grant) in secrets {
        let Some(grant) = grant.as_table() else {
            continue;
        };
        if grant.contains_key("mode") || !crate::projection::is_github_grant(grant) {
            continue;
        }
        let declarer = ordered.iter().rev().find(|(_, layer)| {
            layer
                .get("secrets")
                .and_then(|s| s.get(name.as_str()))
                .is_some()
        });
        if let Some((origin, _)) = declarer {
            return Err(Error::GitHubGrantWithoutMode {
                grant: format!("secrets.{name}"),
                layer: layer_words(entry, Some(origin)),
                in_project_file: in_project_file(Some(origin)),
            });
        }
    }
    Ok(())
}

/// The key of the CAs a box trusts.
pub const TRUSTED_CAS_KEY: &str = "trusted_cas";

/// The key of the CAs the box's provider adds. No layer sets it.
pub const INFRASTRUCTURE_CAS_KEY: &str = "infrastructure_cas";

/// The [`Layer::ClientConfig`] layer: the client configuration's
/// `trusted_cas`, and nothing else. Empty when it lists none.
fn client_config_layer(layers: &Layers) -> toml::Table {
    let mut table = toml::Table::new();
    if !layers.client_trusted_cas.is_empty() {
        table.insert(
            TRUSTED_CAS_KEY.to_owned(),
            toml::Value::Array(layers.client_trusted_cas.clone()),
        );
    }
    table
}

/// The time now, in seconds since the Unix epoch, that each trusted CA's
/// validity is checked against.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Refuses a layer that sets `infrastructure_cas`, which only the box's
/// provider adds: the first in layer order. Exits 3.
fn refuse_infrastructure_cas(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
) -> Result<(), Error> {
    match ordered
        .iter()
        .find(|(_, layer)| layer.contains_key(INFRASTRUCTURE_CAS_KEY))
    {
        Some((origin, _)) => Err(Error::InfrastructureCasSet {
            layer: layer_words(entry, Some(origin)),
            in_project_file: in_project_file(Some(origin)),
        }),
        None => Ok(()),
    }
}

/// Whether `layer` may add to `trusted_cas`: the project's layers, a
/// selected loadout and the client configuration. A Box Type's defaults
/// and the command line may not.
fn may_trust_cas(layer: Layer) -> bool {
    !matches!(layer, Layer::TypeDefaults | Layer::Overrides)
}

/// Each layer of `ordered` with its `trusted_cas` read: one `{ pem = ... }`
/// item for each certificate its sources hold, each once, in the order of
/// the sources and then of the certificates in each. `None` for a layer
/// that sets no `trusted_cas`, which the fold reads as it is.
///
/// A `pem` item is read as it is. A `keychain` or `file` item is read by
/// [`Layers::trusted_ca_resolver`]. Each certificate must be a CA within its
/// validity at `now`, and is written in canonical PEM.
fn resolve_trusted_cas(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
    layers: &Layers,
    now: i64,
) -> Result<Vec<Option<toml::Table>>, Error> {
    let mut out = Vec::with_capacity(ordered.len());
    for (origin, layer) in ordered {
        let Some(value) = layer.get(TRUSTED_CAS_KEY) else {
            out.push(None);
            continue;
        };
        let words = || layer_words(entry, Some(origin));
        if !may_trust_cas(origin.layer) {
            return Err(Error::TrustedCasNotHere {
                layer: words(),
                in_project_file: in_project_file(Some(origin)),
            });
        }
        let toml::Value::Array(items) = value else {
            return Err(Error::InvalidSpecKey {
                key: TRUSTED_CAS_KEY.to_owned(),
                layer: words(),
                problem: SpecKeyProblem::WrongShape {
                    expected: Shape::List.words(),
                    found: value_words(value),
                },
                in_project_file: in_project_file(Some(origin)),
            });
        };
        let mut pems: Vec<String> = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let refused = |problem: crate::TrustedCaProblem| Error::TrustedCaRefused {
                layer: words(),
                item: index + 1,
                problem: Box::new(problem),
                in_project_file: in_project_file(Some(origin)),
            };
            let source = TrustedCaSource::from_value(item)
                .map_err(|why| refused(crate::TrustedCaProblem::Item(why)))?;
            let texts = match (&source, &layers.trusted_ca_resolver) {
                (TrustedCaSource::Pem(text), _) => vec![text.as_bytes().to_vec()],
                (_, Some(resolver)) => resolver.0.resolve(origin, &source).map_err(|why| {
                    refused(crate::TrustedCaProblem::Unread {
                        source: source.words(),
                        why,
                    })
                })?,
                (_, None) => {
                    return Err(refused(crate::TrustedCaProblem::Unread {
                        source: source.words(),
                        why: "this command reads only `pem` items".to_owned(),
                    }));
                }
            };
            for text in texts {
                let canonical =
                    crate::trusted_ca::canonical_cas(&text, now).map_err(|problem| {
                        refused(crate::TrustedCaProblem::Invalid {
                            source: source.words(),
                            problem,
                        })
                    })?;
                for pem in canonical {
                    if !pems.contains(&pem) {
                        pems.push(pem);
                    }
                }
            }
        }
        let mut table = (*layer).clone();
        let items = pems
            .into_iter()
            .map(|pem| {
                let mut item = toml::Table::new();
                item.insert("pem".to_owned(), toml::Value::String(pem));
                toml::Value::Table(item)
            })
            .collect();
        table.insert(TRUSTED_CAS_KEY.to_owned(), toml::Value::Array(items));
        out.push(Some(table));
    }
    Ok(out)
}

/// The `pem` of each `trusted_cas` item of an expanded spec, in list
/// order. `None` when the spec has no `trusted_cas` list.
#[must_use]
pub fn trusted_ca_pems(spec: &toml::Table) -> Option<Vec<String>> {
    spec.get(TRUSTED_CAS_KEY)
        .and_then(toml::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("pem").and_then(toml::Value::as_str))
                .map(str::to_owned)
                .collect()
        })
}

/// The one spec key `upstream` that the `[upstream]` table sets. It is the
/// registry pin, so it sets nothing else. An empty table sets nothing.
fn upstream_layer(layers: &Layers) -> toml::Table {
    let mut upstream = toml::Table::new();
    if !layers.upstream.is_empty() {
        upstream.insert(
            "upstream".to_owned(),
            toml::Value::Table(layers.upstream.clone()),
        );
    }
    upstream
}

/// The layers of [`Layer::ORDER`] up to and including the entry.
fn layers_to_entry<'a>(
    entry: &'a BoxEntry,
    layers: &'a Layers,
    upstream: &'a toml::Table,
) -> Vec<(Origin, &'a toml::Table)> {
    let mut ordered: Vec<(Origin, &toml::Table)> = vec![(Origin::of(Layer::Upstream), upstream)];
    for (box_type, table) in &layers.type_defaults {
        ordered.push((Origin::type_defaults(box_type), table));
    }
    ordered.push((Origin::of(Layer::Defaults), &layers.defaults));
    ordered.push((Origin::of(Layer::DefaultsType), &layers.defaults_type));
    ordered.push((Origin::of(Layer::Entry), &entry.body));
    ordered
}

/// The loadout gate of `entry`: whether the box takes its selected
/// loadouts. It reads only the layers up to and including the entry, the
/// type chain's constraints and [`Layers::named_loadouts`], so a client
/// can call it before it reads any loadout file (BOX-175, BOX-181). An
/// entry whose layers set no `loadout_mode` is sealed.
///
/// # Errors
///
/// In this order, each with exit 3:
///
/// - [`Error::InvalidSpecKey`] for a `loadout_mode` other than `sealed` or
///   `open` (BOX-174).
/// - [`Error::ConstraintViolated`] when a type of the chain constrains
///   `loadout_mode` to another value (BOX-181).
/// - [`Error::NamedLoadoutOnSealedBox`] when the box is sealed and a
///   `--loadout` flag names a loadout (BOX-173).
pub fn loadout_gate(entry: &BoxEntry, layers: &Layers) -> Result<LoadoutMode, Error> {
    let upstream = upstream_layer(layers);
    let ordered = layers_to_entry(entry, layers, &upstream);
    gate(entry, layers, &ordered)
}

/// The layers up to and including `entry` in the `minimal.toml` whose
/// bytes are `bytes`: the file's defaults, the type chain's defaults and
/// constraints, and `named`.
///
/// # Errors
///
/// A legacy table this release no longer reads, and an entry whose type
/// name is not built in and does not resolve, each with exit 3.
pub fn entry_layers(
    bytes: Option<&[u8]>,
    entry: &BoxEntry,
    named: &[String],
) -> Result<Layers, Error> {
    let mut doc = match bytes {
        Some(bytes) => toml::from_slice::<toml::Table>(bytes).map_err(Error::Format)?,
        None => toml::Table::new(),
    };
    // The hint for a legacy table prints when the file loads, so the hints
    // this rewrite returns do not print again.
    crate::legacy::canonicalize(&mut doc, crate::legacy::this_release())?;
    let defaults = doc
        .get("defaults")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let types = crate::box_types::BoxTypes::from_file(&doc);
    let project_types = types
        .as_ref()
        .map(|types| types.project().keys().cloned().collect())
        .unwrap_or_default();
    let resolved = match types {
        Ok(types) => expandable_type(entry, &types),
        Err(error) => Err(error),
    };
    let (type_defaults, type_constraints) = match resolved {
        Ok(resolved) => (resolved.defaults, resolved.constraints),
        // A built-in type name keeps its built-in defaults and its built-in
        // constraints, so a `build` entry that sets `open` is refused. Any
        // other name has constraints the gate cannot read, so the gate
        // refuses the entry rather than decide the mode without them.
        Err(error) => match builtin_type_layer(entry) {
            Some(layer) => {
                tracing::debug!(%error, "the loadout gate reads the entry with its built-in type");
                layer
            }
            None => return Err(Error::BoxType(Box::new(error))),
        },
    };
    let layers = Layers {
        type_defaults,
        type_constraints,
        named_loadouts: named.to_vec(),
        ..Layers::default()
    }
    .with_file_defaults(&defaults, entry.box_type.as_deref(), &project_types);
    Ok(layers)
}

/// A type chain's layers: its defaults and its constraints, each by type.
type TypeLayer = (Vec<(String, toml::Table)>, Vec<(String, toml::Table)>);

/// The type layer of an entry whose type does not resolve: the built-in
/// defaults and the built-in constraints of its type name, when the name
/// is built in.
fn builtin_type_layer(entry: &BoxEntry) -> Option<TypeLayer> {
    entry
        .box_type
        .as_deref()
        .and_then(crate::box_types::builtin)
        .map(|root| {
            (
                vec![(root.to_owned(), crate::box_types::builtin_defaults(root))],
                vec![(root.to_owned(), crate::box_types::builtin_constraints(root))],
            )
        })
}

/// Where an entry's `pty_enabled` comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtySource {
    /// A layer sets it: the layer as a message names it.
    Layer(String),
    /// A type of the chain admits one value only: the type's name.
    Type(String),
    /// Nothing sets it, so the entry has no terminal.
    Unset,
}

/// The attributes of an entry that a start or a run admits (BOX-160),
/// with where each comes from, for a refusal to name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryVerbFacts {
    /// The entry's attributes. `pty_enabled` is always stated: `false`
    /// when nothing sets it.
    pub attributes: crate::spec::VerbAttributes,
    /// Where `pty_enabled` comes from.
    pub pty: PtySource,
    /// The most specific type of the chain that admits one `pty_enabled`
    /// value only. A layer cannot set the other value.
    pub pty_type: Option<String>,
    /// The action key of the entry's run command.
    pub run_key: Option<&'static str>,
    /// The layer that sets `lifetime`, as a message names it.
    pub lifetime_layer: Option<String>,
}

/// The attributes of `entry` that a start or a run admits (BOX-160), read
/// from the layers up to and including the entry and the type chain's
/// constraints, before any loadout is read.
///
/// `pty_enabled` is the value the fold of those layers keeps, flat or
/// under `[io]`, else the one value a type of the chain admits, else
/// `false`. The `lifetime` is the value the fold keeps, flat or under
/// `[box]`, else `until_complete`. A later layer's `[io]` or `[box]` table
/// replaces an earlier one whole, so a key it lacks is unset. The entry runs
/// a command when its own table sets an action key
/// ([`BoxEntry::sets_run_command`]).
///
/// # Errors
///
/// [`Error::TerminalExcluded`], exit 3, for a `pty_enabled` that the
/// entry's built-in root excludes, and [`Error::InvalidSpecKey`], exit 3,
/// for a `pty_enabled` that is not a bool.
pub fn verb_facts(entry: &BoxEntry, layers: &Layers) -> Result<EntryVerbFacts, Error> {
    let upstream = upstream_layer(layers);
    let ordered = layers_to_entry(entry, layers, &upstream);
    check_terminal(entry, &ordered)?;
    // The value of `key` that the fold keeps, flat or under its section,
    // with the key as the layer that set it writes it. A later layer's
    // table replaces an earlier one whole, so a key that the later table
    // lacks is gone. Of the two forms, the one a later layer set wins, the
    // flat key on a tie, as the stored spec reads them.
    let folded = fold(&ordered);
    let last = |key: &str| {
        let rank = |top: &str| {
            let origin = folded.report.values.get(top)?.first()?;
            let at = ordered.iter().position(|(o, _)| o == origin)?;
            Some((at, origin))
        };
        let flat = folded
            .spec
            .get(key)
            .and_then(|value| Some((key.to_owned(), value, rank(key)?)));
        let nested = crate::spec::flat_key_section(key).and_then(|section| {
            let value = folded.spec.get(section)?.as_table()?.get(key)?;
            Some((format!("{section}.{key}"), value, rank(section)?))
        });
        match (flat, nested) {
            (Some((_, _, (f, _))), Some(n)) if n.2.0 > f => Some(n),
            (Some(f), _) => Some(f),
            (None, n) => n,
        }
        .map(|(written, value, (_, origin))| (origin, written, value))
    };
    let fixed = only_bool(layers, "pty_enabled");
    let (pty_enabled, pty) = match last("pty_enabled") {
        Some((origin, written, value)) => match value.as_bool() {
            Some(set) => (set, PtySource::Layer(layer_words(entry, Some(origin)))),
            // A value that is not a bool is the expansion's shape error,
            // not an unset terminal.
            None => {
                return Err(Error::InvalidSpecKey {
                    key: written,
                    layer: layer_words(entry, Some(origin)),
                    problem: SpecKeyProblem::WrongShape {
                        expected: Shape::Bool.words(),
                        found: Shape::Bool.mismatch(value).unwrap_or("another value"),
                    },
                    in_project_file: in_project_file(Some(origin)),
                });
            }
        },
        None => match &fixed {
            Some((box_type, value)) => (*value, PtySource::Type(box_type.clone())),
            None => (false, PtySource::Unset),
        },
    };
    let (lifetime, lifetime_layer) = match last("lifetime") {
        Some((origin, _, value)) if value.as_str() == Some("until_stopped") => (
            crate::spec::Lifetime::UntilStopped,
            Some(layer_words(entry, Some(origin))),
        ),
        Some((origin, _, _)) => (
            crate::spec::Lifetime::UntilComplete,
            Some(layer_words(entry, Some(origin))),
        ),
        None => (crate::spec::Lifetime::UntilComplete, None),
    };
    Ok(EntryVerbFacts {
        attributes: crate::spec::VerbAttributes {
            pty_enabled: Some(pty_enabled),
            runs_command: entry.sets_run_command(),
            lifetime,
        },
        pty,
        pty_type: fixed.map(|(box_type, _)| box_type),
        run_key: entry.run_command_key(),
        lifetime_layer,
    })
}

/// The most specific type of the chain whose constraints admit one bool
/// only for the flat setting `key`, with that bool.
fn only_bool(layers: &Layers, key: &str) -> Option<(String, bool)> {
    layers.type_constraints.iter().rev().find_map(|(name, c)| {
        canonical_constraints(c)
            .into_iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, value)| match value {
                toml::Value::Boolean(b) => Some(b),
                toml::Value::Array(items) => match items.as_slice() {
                    [toml::Value::Boolean(b)] => Some(*b),
                    _ => None,
                },
                _ => None,
            })
            .map(|b| (name.clone(), b))
    })
}

/// [`loadout_gate`] over `ordered`, the layers up to and including the
/// entry.
fn gate(
    entry: &BoxEntry,
    layers: &Layers,
    ordered: &[(Origin, &toml::Table)],
) -> Result<LoadoutMode, Error> {
    let set = loadout_mode(entry, ordered)?;
    let held = holding_constraint(layers);
    if let (Some(set), Some((box_type, admitted))) = (&set, &held)
        && let Some(found) = &set.found
        && !admitted.iter().any(|a| a == found)
    {
        return Err(Error::ConstraintViolated {
            key: set.key.to_owned(),
            layer: set.layer.clone(),
            found: found.clone(),
            box_type: box_type.clone(),
            admitted: admitted.clone(),
        });
    }
    let mode = set.as_ref().map_or(LoadoutMode::Sealed, |s| s.mode);
    if mode == LoadoutMode::Sealed && !layers.named_loadouts.is_empty() {
        return Err(Error::NamedLoadoutOnSealedBox {
            loadouts: layers.named_loadouts.clone(),
            layer: set.as_ref().map(|s| s.layer.clone()),
            entry: EntryHeader(entry.table.key(), &entry.name).to_string(),
            // A constraint holds the box sealed only when it does not
            // admit `open`. One that admits `open` leaves the remedy open.
            held_by: held
                .filter(|(_, admitted)| !admitted.iter().any(|a| a == "open"))
                .map(|(box_type, _)| box_type),
        });
    }
    // The client's record of the decision. `minimald` does not log the
    // box's loadout mode.
    tracing::debug!(entry = %entry.name, loadout_mode = ?mode, "loadout gate");
    Ok(mode)
}

/// The most specific type of the chain whose constraints hold
/// `loadout_mode`, as a message names it, with the values the constraint
/// admits. A constraint is one value or a list of values.
fn holding_constraint(layers: &Layers) -> Option<(String, Vec<String>)> {
    layers.type_constraints.iter().rev().find_map(|(name, c)| {
        let value = c.get("loadout_mode").or_else(|| {
            c.get("box")
                .and_then(toml::Value::as_table)
                .and_then(|b| b.get("loadout_mode"))
        })?;
        let admitted: Vec<String> = match value {
            toml::Value::String(s) => vec![s.clone()],
            toml::Value::Array(items) => items
                .iter()
                .filter_map(|i| i.as_str().map(str::to_owned))
                .collect(),
            _ => return None,
        };
        let words = if BUILTIN_BOX_TYPES.contains(&name.as_str()) {
            format!("the built-in `{name}` box type")
        } else {
            format!("`[box_types.{name}]`")
        };
        Some((words, admitted))
    })
}

/// Checks a finished expansion of `entry` against the constraints of its
/// type, `box_type`: the final step of expansion, after the command-line
/// override layer (BOX-061). Every type of the chain is checked, the
/// entry's own type first, each key in key order. A type only narrows the
/// type it extends (BOX-156), so the first failing constraint is the
/// tightest one that holds the key.
///
/// The check reads the expansion and never changes it (BOX-062).
///
/// No product path calls this function yet. gominimal/minimal#3295 adds
/// the call after each `expand` in `crates/minimal/src/cmd/boxes/create.rs`.
///
/// # Errors
///
/// [`BoxTypeError::ConstraintBroken`] for the first value that a
/// constraint excludes. It names the type of the chain whose
/// `constraints` table holds that constraint, the key and the layer that
/// set the value, and exits 3.
pub fn check_constraints(
    entry: &BoxEntry,
    expansion: &Expansion,
    box_type: &ResolvedType,
) -> Result<(), BoxTypeError> {
    for (type_name, constraints) in box_type.constraints.iter().rev() {
        for (key, constraint) in canonical_constraints(constraints) {
            // A flat setting is checked where the spec carries it: at its
            // flat key and at the same key under its section.
            let mut places = vec![(key.clone(), key.clone(), expansion.spec.get(&key))];
            if let Some(section) = crate::spec::flat_key_section(&key) {
                let nested = expansion
                    .spec
                    .get(section)
                    .and_then(toml::Value::as_table)
                    .and_then(|t| t.get(&key));
                places.push((format!("{section}.{key}"), section.to_owned(), nested));
            }
            for (path, top, value) in places {
                let Some(value) = value else {
                    continue;
                };
                let Some(bad) = excluded(&path, &constraint, value) else {
                    continue;
                };
                let origin = expansion.report.values.get(&top);
                let origin = match (origin, bad.item) {
                    // Only a top-level list has an origin for each item.
                    (Some(ValueOrigin::List(origins)), Some(i)) if bad.key == top => origins.get(i),
                    (origin, _) => origin.and_then(ValueOrigin::first),
                };
                return Err(BoxTypeError::ConstraintBroken {
                    box_type: type_name.clone(),
                    key: bad.key,
                    value: inline(&bad.value),
                    allowed: allowed_words(&bad.constraint),
                    layer: layer_words(entry, origin),
                    item: bad.item.is_some(),
                });
            }
        }
    }
    Ok(())
}

/// Whether an entry takes its selected loadouts: the `loadout_mode` box
/// setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadoutMode {
    /// The entry takes no loadout (BOX-166).
    Sealed,
    /// The entry takes each selected loadout whole (BOX-167).
    Open,
}

impl LoadoutMode {
    /// The values `loadout_mode` accepts, as the file writes them.
    pub const ACCEPTED: &'static [&'static str] = &["sealed", "open"];

    /// The mode a file writes as `value`, or `None` for any other value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "sealed" => Some(Self::Sealed),
            "open" => Some(Self::Open),
            _ => None,
        }
    }
}

/// The `loadout_mode` that the layers up to and including the entry set:
/// the mode, the key that set it, the layer as a message names it, and the
/// string the layer wrote.
struct SetMode {
    mode: LoadoutMode,
    key: &'static str,
    layer: String,
    /// `None` for a value that is not a string.
    found: Option<String>,
}

/// The `loadout_mode` that `ordered`, the layers up to and including the
/// entry, set. It is the flat key or the `[box]` section's key, whichever
/// a later layer set. `None` when no layer sets it, and the gate treats
/// `None` as sealed, so the entry takes no loadout.
///
/// A value that is not a string reads as [`LoadoutMode::Sealed`], so no
/// loadout applies, and [`check_keys`] then refuses its shape.
///
/// # Errors
///
/// [`Error::InvalidSpecKey`] with [`SpecKeyProblem::UnknownValue`] for a
/// string other than `sealed` or `open`, naming the layer that set it
/// (BOX-174).
fn loadout_mode(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
) -> Result<Option<SetMode>, Error> {
    let before = fold(ordered);
    let rank = |key: &str| -> Option<(usize, &Origin)> {
        let origin = before.report.values.get(key)?.first()?;
        let at = ordered.iter().position(|(o, _)| o == origin)?;
        Some((at, origin))
    };
    let flat = before
        .spec
        .get("loadout_mode")
        .and_then(|v| Some((v, rank("loadout_mode")?)));
    let nested = before
        .spec
        .get("box")
        .and_then(toml::Value::as_table)
        .and_then(|b| b.get("loadout_mode"))
        .and_then(|v| Some((v, rank("box")?)));
    let (key, value, origin) = match (flat, nested) {
        (Some((_, (f, _))), Some((v, (n, o)))) if n > f => ("box.loadout_mode", v, o),
        (Some((v, (_, o))), _) => ("loadout_mode", v, o),
        (None, Some((v, (_, o)))) => ("box.loadout_mode", v, o),
        (None, None) => return Ok(None),
    };
    let layer = layer_words(entry, Some(origin));
    let Some(found) = value.as_str() else {
        return Ok(Some(SetMode {
            mode: LoadoutMode::Sealed,
            key,
            layer,
            found: None,
        }));
    };
    match LoadoutMode::parse(found) {
        Some(mode) => Ok(Some(SetMode {
            mode,
            key,
            layer,
            found: Some(found.to_owned()),
        })),
        None => Err(Error::InvalidSpecKey {
            key: key.to_owned(),
            layer,
            in_project_file: in_project_file(Some(origin)),
            problem: SpecKeyProblem::UnknownValue {
                found: found.to_owned(),
                accepted: LoadoutMode::ACCEPTED,
            },
        }),
    }
}

/// The client sections that a project file can carry but never sets. The
/// fold leaves each one out of the spec and lists it in
/// [`Expansion::ignored_sections`], so the caller can warn (BOX-065).
pub const IGNORED_SECTIONS: [&str; 4] = [
    "credential-rules",
    "loadout-file-rules",
    "package-file-rules",
    "secret-store-rules",
];

/// Folds the layers, in the order given, under the merge rule.
fn fold(ordered: &[(Origin, &toml::Table)]) -> Expansion {
    let mut spec = toml::Table::new();
    let mut report = ExpansionReport::default();
    let mut ignored_sections = Vec::new();
    for (origin, layer) in ordered {
        for (key, value) in layer.iter() {
            if key == ENV_VARS_KEY {
                continue;
            }
            if IGNORED_SECTIONS.contains(&key.as_str()) {
                ignored_sections.push((key.clone(), origin.clone()));
                continue;
            }
            if key == HOOKS_KEY {
                let declared = declared_hooks(value, origin);
                merge_value(&mut spec, &mut report, key, &declared, origin);
                continue;
            }
            merge_value(&mut spec, &mut report, key, value, origin);
        }
    }
    Expansion {
        spec,
        report,
        ignored_sections,
        derived_grants: Vec::new(),
        loadout_network: Vec::new(),
        loadout_services: Vec::new(),
    }
}

/// The key of the spec's lifecycle hooks.
const HOOKS_KEY: &str = "lifecycle_hooks";

/// `value`, a layer's `lifecycle_hooks`, with a `declared_by` table written
/// into each hook table (BOX-179): the loadout's name for a selected
/// loadout's hook, and the project for a hook of any other layer. The
/// expansion writes it, so a `declared_by` that a loadout sets is replaced.
/// [`check_project_declarers`] refuses one that a project layer sets.
/// Two declarers of one hook give two tables, so the union keeps both. A
/// value that is not a list, or an item that is not a table, stays as it
/// is, for [`check_keys`] and the client to refuse.
fn declared_hooks(value: &toml::Value, origin: &Origin) -> toml::Value {
    let toml::Value::Array(items) = value else {
        return value.clone();
    };
    let declarer = match (origin.layer, &origin.loadout) {
        (Layer::Loadouts, Some(name)) => HookDeclarer::Loadout { name: name.clone() },
        _ => HookDeclarer::Project,
    };
    let items = items
        .iter()
        .map(|item| match item {
            toml::Value::Table(hook) => {
                let mut hook = hook.clone();
                hook.insert(DECLARED_BY.to_owned(), declarer.to_value());
                toml::Value::Table(hook)
            }
            other => other.clone(),
        })
        .collect();
    toml::Value::Array(items)
}

/// Refuses a `declared_by` key that a project layer writes in one of its
/// own lifecycle hooks (BOX-179). Only the expansion writes the declarer.
/// A loadout's `declared_by` is replaced by [`declared_hooks`].
fn check_project_declarers(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
) -> Result<(), Error> {
    for (origin, layer) in ordered {
        if origin.layer == Layer::Loadouts {
            continue;
        }
        let Some(toml::Value::Array(hooks)) = layer.get(HOOKS_KEY) else {
            continue;
        };
        for (index, hook) in hooks.iter().enumerate() {
            let Some(hook) = hook.as_table() else {
                continue;
            };
            if !hook.contains_key(DECLARED_BY) {
                continue;
            }
            let events: Vec<String> = hook
                .keys()
                .filter(|k| k.as_str() != DECLARED_BY)
                .map(|k| format!("`{k}`"))
                .collect();
            let hook = match events.as_slice() {
                [] => format!("lifecycle hook {} of `{HOOKS_KEY}`", index + 1),
                events => format!(
                    "the {} hook at position {} of `{HOOKS_KEY}`",
                    events.join(" and "),
                    index + 1
                ),
            };
            return Err(Error::InvalidSpecKey {
                key: DECLARED_BY.to_owned(),
                layer: layer_words(entry, Some(origin)),
                problem: SpecKeyProblem::DeclarerSet { hook },
                in_project_file: in_project_file(Some(origin)),
            });
        }
    }
    Ok(())
}

/// The key of the table that holds a layer's variables (BOX-205). [`fold`]
/// leaves it out, and [`merge_vars`] merges it by variable name (BOX-180).
pub const ENV_VARS_KEY: &str = "env_vars";

/// The keys that held a layer's variables before `env_vars`. The read of a
/// file or a loadout moves them to `env_vars` first
/// ([`crate::legacy::fold_var_keys`]), so a layer that still sets one as
/// its own key has a shape that 0.7 did not read either, or never passed
/// through that read. It fails the expansion (BOX-206).
pub const RETIRED_VAR_KEYS: [&str; 2] = ["vars", "vars_lenient"];

/// One variable as the merge holds it.
#[derive(Debug, Clone)]
struct MergedVar {
    /// The value as the layer writes it.
    value: toml::Value,
    /// The value, resolved against the host. `None` for an `inherit` that
    /// the host does not set.
    resolved: Option<String>,
    origin: Origin,
}

/// The names that some layer sets to `{ inherit = true }` in `env_vars`.
/// The client looks each one up in its environment and puts the values it
/// finds in [`Layers::host_vars`].
#[must_use]
pub fn inherited_var_names(entry: &BoxEntry, layers: &Layers) -> BTreeSet<String> {
    let tables = layers
        .type_defaults
        .iter()
        .map(|(_, t)| t)
        .chain([&layers.defaults, &layers.defaults_type, &entry.body])
        .chain(layers.loadouts.iter().map(|l| &l.table))
        .chain([&layers.overrides]);
    let mut names = BTreeSet::new();
    for table in tables {
        for (name, value) in layer_vars(table) {
            if value.get("inherit").and_then(toml::Value::as_bool) == Some(true) {
                names.insert(name.to_owned());
            }
        }
    }
    names
}

/// The variables one layer sets in its `env_vars`, in key order. An
/// `env_vars` that is not a table sets none here: [`merge_vars`] keeps it
/// whole, so [`check_keys`] refuses it.
fn layer_vars(layer: &toml::Table) -> impl Iterator<Item = (&str, &toml::Value)> {
    layer
        .get(ENV_VARS_KEY)
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .map(|(name, value)| (name.as_str(), value))
}

/// Whether `name` is POSIX-shaped (BOX-207): not empty, only ASCII
/// letters, digits and `_`, and not starting with a digit.
#[must_use]
pub fn is_posix_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Where a layer's keys are, as a refusal of its variables names them: the
/// table, and the file that holds it. The table is `None` for the top level
/// of a loadout file.
fn var_place(
    entry: &BoxEntry,
    origin: &Origin,
    loadouts: &[LoadoutLayer],
) -> (Option<String>, String) {
    let project = |table: String| (Some(table), crate::MFILE_NAME.to_owned());
    match origin.layer {
        Layer::Upstream => project("`[upstream]`".to_owned()),
        Layer::TypeDefaults => {
            let name = origin.box_type.as_deref().unwrap_or_default();
            if BUILTIN_BOX_TYPES.contains(&name) {
                (None, format!("the built-in `{name}` box type"))
            } else {
                project(format!("the `defaults` table of `[box_types.{name}]`"))
            }
        }
        Layer::Defaults => project("`[defaults]`".to_owned()),
        Layer::DefaultsType => project(format!(
            "`[defaults.{}]`",
            entry.box_type.as_deref().unwrap_or_default()
        )),
        Layer::Entry => project(format!("`{}`", EntryHeader(entry.table.key(), &entry.name))),
        Layer::Loadouts => {
            let name = origin.loadout.as_deref().unwrap_or_default();
            let path = loadouts
                .iter()
                .find(|l| l.name == name)
                .and_then(|l| l.path.as_deref());
            (None, loadout_file(name, path))
        }
        Layer::Overrides => (None, "a command-line flag".to_owned()),
        Layer::ClientConfig => (None, "config.toml".to_owned()),
    }
}

/// A loadout's file, as a refusal names it: its path, or its name when no
/// file holds it.
fn loadout_file(name: &str, path: Option<&std::path::Path>) -> String {
    match path {
        Some(path) => format!("the loadout file {}", path.display()),
        None => format!("the loadout `{name}`"),
    }
}

/// Refuses, in layer order, a layer that sets `vars` or `vars_lenient` as
/// one of its own keys (BOX-206), and an `env_vars` name that is not
/// POSIX-shaped (BOX-207).
///
/// # Errors
///
/// [`Error::RetiredVarKey`] and [`Error::InvalidVarName`], each naming the
/// file and the table. Both exit 3.
fn check_var_tables(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
    loadouts: &[LoadoutLayer],
) -> Result<(), Error> {
    for (origin, layer) in ordered {
        check_layer_vars(origin, layer, || var_place(entry, origin, loadouts))?;
    }
    Ok(())
}

/// Refuses the layer of one selected loadout as [`expand`] does (BOX-206,
/// BOX-207), for a caller that applies the loadout with no entry to
/// expand, such as a start in a folder with no minimal.toml.
///
/// # Errors
///
/// [`Error::RetiredVarKey`] and [`Error::InvalidVarName`], each naming the
/// loadout's file. Both exit 3.
pub fn check_loadout_vars(loadout: &LoadoutLayer) -> Result<(), Error> {
    check_layer_vars(&Origin::loadout(&loadout.name), &loadout.table, || {
        (None, loadout_file(&loadout.name, loadout.path.as_deref()))
    })
}

/// The checks of [`check_var_tables`] for one layer. `place` gives the
/// table and the file that a refusal names.
fn check_layer_vars(
    origin: &Origin,
    layer: &toml::Table,
    place: impl Fn() -> (Option<String>, String),
) -> Result<(), Error> {
    // N186: a 0.7 key that a release in the grace window folds keeps the
    // names it cannot move, and the refusal names that key, where the
    // person wrote the name ([`crate::legacy::fold_var_keys`]).
    if let Some((key, name)) = crate::legacy::invalid_legacy_var(layer) {
        let (table, file) = place();
        tracing::debug!(
            rule = "BOX-207",
            variable = name,
            key = key,
            file = %file,
            "a 0.7 variable key sets a name that is not POSIX-shaped"
        );
        return Err(Error::InvalidVarName {
            name,
            table,
            file,
            key,
            in_project_file: in_project_file(Some(origin)),
        });
    }
    if let Some(key) = RETIRED_VAR_KEYS.iter().find(|k| layer.contains_key(**k)) {
        let (table, file) = place();
        tracing::debug!(
            rule = "BOX-206",
            key = *key,
            layer = ?origin.layer,
            loadout = ?origin.loadout,
            file = %file,
            "a layer sets a retired variable key"
        );
        return Err(Error::RetiredVarKey {
            key: (*key).to_owned(),
            table,
            file,
            in_project_file: in_project_file(Some(origin)),
        });
    }
    if let Some((name, _)) = layer_vars(layer).find(|(name, _)| !is_posix_var_name(name)) {
        let (table, file) = place();
        tracing::debug!(
            rule = "BOX-207",
            variable = name,
            layer = ?origin.layer,
            loadout = ?origin.loadout,
            file = %file,
            "a variable name is not POSIX-shaped"
        );
        return Err(Error::InvalidVarName {
            name: name.to_owned(),
            table,
            file,
            key: ENV_VARS_KEY,
            in_project_file: in_project_file(Some(origin)),
        });
    }
    Ok(())
}

/// The value of a variable after the host resolves it: a string as it is,
/// an `inherit` as the host's value or else its `default`. `None` for an
/// `inherit` with no host value and no default. Any other shape resolves
/// to its TOML text, so two such values compare as they are written.
fn resolve_var(name: &str, value: &toml::Value, host: &BTreeMap<String, String>) -> Option<String> {
    match value {
        toml::Value::String(s) => Some(s.clone()),
        toml::Value::Table(t) if t.get("inherit").and_then(toml::Value::as_bool) == Some(true) => {
            host.get(name).cloned().or_else(|| {
                t.get("default")
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned)
            })
        }
        other => Some(other.to_string()),
    }
}

/// Merges the `env_vars` of `ordered` by variable name, into `expansion`
/// (BOX-180).
///
/// A name keeps the value of the latest layer that sets it. The selected
/// loadouts' layer is the exception: it only adds names. A loadout value
/// that resolves to the value already set adds nothing, and a loadout
/// `inherit` that the host does not set is not compared.
///
/// A layer's `env_vars` that is not a table replaces the spec's value
/// whole, so [`check_keys`] refuses it and names the layer.
///
/// # Errors
///
/// [`Error::LoadoutVarConflict`] when a loadout gives a set name another
/// resolved value, or two loadouts disagree (BOX-183).
fn merge_vars(
    entry: &BoxEntry,
    ordered: &[(Origin, &toml::Table)],
    host: &BTreeMap<String, String>,
    expansion: &mut Expansion,
) -> Result<(), Error> {
    let mut merged: Vec<(String, MergedVar)> = Vec::new();
    // The layer that last set the key, and a value of the wrong shape,
    // which the spec then carries whole.
    let mut key_origin: Option<Origin> = None;
    let mut bad_shape: Option<(toml::Value, Origin)> = None;
    for (origin, layer) in ordered {
        let loadouts = origin.layer == Layer::Loadouts;
        if let Some(value) = layer.get(ENV_VARS_KEY) {
            bad_shape = (!value.is_table()).then(|| (value.clone(), origin.clone()));
            key_origin = Some(origin.clone());
        }
        for (name, value) in layer_vars(layer) {
            let new = MergedVar {
                value: value.clone(),
                resolved: resolve_var(name, value, host),
                origin: origin.clone(),
            };
            let Some(at) = merged.iter().position(|(n, _)| n == name) else {
                merged.push((name.to_owned(), new));
                continue;
            };
            if !loadouts {
                merged[at].1 = new;
                continue;
            }
            // BOX-183: a loadout adds names, and never changes one.
            let have = &merged[at].1;
            match (&have.resolved, &new.resolved) {
                (Some(a), Some(b)) if a != b => {
                    let first = layer_words(entry, Some(&have.origin));
                    tracing::debug!(
                        rule = "BOX-183",
                        variable = name,
                        set_by = %first,
                        "a selected loadout sets a variable to another value"
                    );
                    return Err(Error::LoadoutVarConflict {
                        name: name.to_owned(),
                        first,
                        second: layer_words(entry, Some(origin)),
                    });
                }
                _ => {}
            }
        }
    }
    let Some(origin) = key_origin else {
        return Ok(());
    };
    let report = &mut expansion.report;
    let mut vars = toml::Table::new();
    for (name, var) in merged {
        vars.insert(name.clone(), var.value);
        report.env_vars.insert(name, var.origin);
    }
    // The names come from several layers, so the key's origin is the layer
    // of each name, in key order. A value of the wrong shape, or an empty
    // one, has no names to give a layer, so it keeps the layer that set
    // the key.
    let (value, value_origin) = match bad_shape {
        Some((bad, origin)) => (bad, ValueOrigin::Value(origin)),
        None => {
            let origins: Vec<Origin> = vars
                .keys()
                .filter_map(|name| report.env_vars.get(name).cloned())
                .collect();
            let value_origin = if origins.is_empty() {
                ValueOrigin::Value(origin)
            } else {
                ValueOrigin::List(origins)
            };
            (toml::Value::Table(vars), value_origin)
        }
    };
    expansion.spec.insert(ENV_VARS_KEY.to_owned(), value);
    report.values.insert(ENV_VARS_KEY.to_owned(), value_origin);
    Ok(())
}

/// Fills the report's [`SecretNameWarning`]s: one for each variable of the
/// spec's `env_vars` whose name looks like a secret's, with the layer whose
/// value the merge kept (BOX-231). The value stays as written (BOX-230).
fn secret_name_warnings(entry: &BoxEntry, loadouts: &[LoadoutLayer], expansion: &mut Expansion) {
    let Some(vars) = expansion
        .spec
        .get(ENV_VARS_KEY)
        .and_then(toml::Value::as_table)
    else {
        return;
    };
    let report = &mut expansion.report;
    for name in vars.keys().filter(|name| looks_like_secret_name(name)) {
        let Some(origin) = report.env_vars.get(name) else {
            continue;
        };
        let file = match origin.layer {
            Layer::Loadouts => loadouts
                .iter()
                .find(|l| origin.loadout.as_deref() == Some(l.name.as_str()))
                .and_then(|l| l.path.clone()),
            Layer::Overrides | Layer::ClientConfig => None,
            Layer::TypeDefaults
                if BUILTIN_BOX_TYPES.contains(&origin.box_type.as_deref().unwrap_or_default()) =>
            {
                None
            }
            _ => Some(std::path::PathBuf::from(crate::MFILE_NAME)),
        };
        let layer = layer_words(entry, Some(origin));
        let stored = StoredVar::of(&vars[name]);
        tracing::debug!(
            rule = "BOX-231",
            variable = %name,
            set_by = %layer,
            "an env_vars name looks like a secret's; its value is stored as written"
        );
        report.secret_name_warnings.push(SecretNameWarning {
            name: name.clone(),
            origin: origin.clone(),
            layer,
            file,
            stored,
        });
    }
}

/// The keys whose list is an argument vector. Order and repeats are part of
/// the command, so a layer replaces such a list whole and keeps every item.
const ARGV_KEYS: &[&str] = &["exec"];

/// The key of the spec's network settings, which merges by key.
const NETWORK_KEY: &str = "network";

/// Merges one key of a layer into the spec: a list onto a list unions,
/// each item once, and any other value replaces the spec's. An argument
/// vector (`ARGV_KEYS`) always replaces, item for item. A `network` table
/// merges onto a `network` table by key, as [`merge_network`] says.
fn merge_value(
    spec: &mut toml::Table,
    report: &mut ExpansionReport,
    key: &str,
    value: &toml::Value,
    origin: &Origin,
) {
    if key == NETWORK_KEY {
        merge_network(spec, report, value, origin);
        return;
    }
    if ARGV_KEYS.contains(&key) {
        let value_origin = match value {
            toml::Value::Array(items) => ValueOrigin::List(vec![origin.clone(); items.len()]),
            _ => ValueOrigin::Value(origin.clone()),
        };
        spec.insert(key.to_owned(), value.clone());
        report.values.insert(key.to_owned(), value_origin);
        return;
    }
    if let (Some(toml::Value::Array(have)), toml::Value::Array(add)) = (spec.get_mut(key), value) {
        let origins = match report.values.get_mut(key) {
            Some(ValueOrigin::List(origins)) => origins,
            _ => unreachable!("a list in the spec has a list origin"),
        };
        for item in add {
            if !have.contains(item) {
                have.push(item.clone());
                origins.push(origin.clone());
            }
        }
        return;
    }
    let (value, value_origin) = match value {
        toml::Value::Array(items) => {
            let mut unique: Vec<toml::Value> = Vec::with_capacity(items.len());
            for item in items {
                if !unique.contains(item) {
                    unique.push(item.clone());
                }
            }
            let origins = vec![origin.clone(); unique.len()];
            (toml::Value::Array(unique), ValueOrigin::List(origins))
        }
        other => (other.clone(), ValueOrigin::Value(origin.clone())),
    };
    spec.insert(key.to_owned(), value);
    report.values.insert(key.to_owned(), value_origin);
}

/// Merges a layer's `network` value into the spec (BOX-048,
/// gominimal/arch#188). A table onto a table merges by key: each key the
/// layer sets below `network`, such as `mode`, `egress`, `ingress` or
/// `bep`, replaces the spec's key whole, and the keys the layer does not
/// set stay. Inside a sub-table nothing merges, so a later `egress`
/// replaces an earlier one whole (NET-060). The flat `egress_*` keys and
/// `egress` spell one setting, so a layer that sets any of them replaces
/// all of them. A layer whose `mode` is `none` clears the egress and the
/// ingress it inherits. Its own egress or ingress stays, for
/// [`crate::network::canonicalize`] to refuse. Any other value replaces the
/// whole `network` value. The report keeps the layer of each key below
/// `network`.
fn merge_network(
    spec: &mut toml::Table,
    report: &mut ExpansionReport,
    value: &toml::Value,
    origin: &Origin,
) {
    report
        .values
        .insert(NETWORK_KEY.to_owned(), ValueOrigin::Value(origin.clone()));
    let (Some(toml::Value::Table(have)), toml::Value::Table(add)) =
        (spec.get_mut(NETWORK_KEY), value)
    else {
        spec.insert(NETWORK_KEY.to_owned(), value.clone());
        report.network.clear();
        if let toml::Value::Table(add) = value {
            for sub in add.keys() {
                report.network.insert(sub.clone(), origin.clone());
            }
        }
        return;
    };
    let egress_keys = || {
        std::iter::once("egress").chain(crate::network::FLAT_EGRESS_KEYS.iter().map(|(f, _)| *f))
    };
    let mode_none = add
        .get("mode")
        .and_then(toml::Value::as_str)
        .and_then(crate::network::canonical_mode)
        == Some("none");
    let mut cleared: Vec<&str> = Vec::new();
    if mode_none || egress_keys().any(|key| add.contains_key(key)) {
        cleared.extend(egress_keys());
    }
    if mode_none {
        cleared.push("ingress");
    }
    for key in cleared {
        if have.remove(key).is_some() && mode_none && !add.contains_key(key) {
            tracing::debug!(
                key = %format!("network.{key}"),
                layer = ?origin.layer,
                "mode = \"none\" clears the inherited key"
            );
        }
        report.network.remove(key);
    }
    for (sub, item) in add {
        have.insert(sub.clone(), item.clone());
        report.network.insert(sub.clone(), origin.clone());
    }
}

/// A copy of `table` with every table, at every depth, in key order.
fn canonical_table(table: &toml::Table) -> toml::Table {
    let sorted: BTreeMap<&String, &toml::Value> = table.iter().collect();
    sorted
        .into_iter()
        .map(|(k, v)| (k.clone(), canonical_value(v)))
        .collect()
}

fn canonical_value(value: &toml::Value) -> toml::Value {
    match value {
        toml::Value::Table(t) => toml::Value::Table(canonical_table(t)),
        toml::Value::Array(items) => {
            toml::Value::Array(items.iter().map(canonical_value).collect())
        }
        other => other.clone(),
    }
}

/// The shape of value a box setting takes.
#[derive(Debug, Clone, Copy)]
enum Shape {
    Str,
    Bool,
    Duration,
    StrList,
    StrOrStrList,
    Table,
    List,
    TableOrList,
}

impl Shape {
    /// The shape as the error message names it.
    const fn words(self) -> &'static str {
        match self {
            Shape::Str => "a string",
            Shape::Bool => "true or false",
            Shape::Duration => crate::duration::TIMEOUT_TAKES,
            Shape::StrList => "a list of strings",
            Shape::StrOrStrList => "a string or a list of strings",
            Shape::Table => "a table",
            Shape::List => "a list",
            Shape::TableOrList => "a table or a list",
        }
    }

    /// `None` when `value` has this shape, else what the value is, as the
    /// error message names it.
    fn mismatch(self, value: &toml::Value) -> Option<&'static str> {
        if let Shape::Duration = self {
            return crate::duration::spec_timeout(value).err();
        }
        let all_strings = |items: &[toml::Value]| items.iter().all(toml::Value::is_str);
        let fits = match (self, value) {
            (Shape::Str, toml::Value::String(_))
            | (Shape::Bool, toml::Value::Boolean(_))
            | (Shape::StrOrStrList, toml::Value::String(_))
            | (Shape::Table | Shape::TableOrList, toml::Value::Table(_))
            | (Shape::List | Shape::TableOrList, toml::Value::Array(_)) => true,
            (Shape::StrList | Shape::StrOrStrList, toml::Value::Array(items)) => {
                if !all_strings(items) {
                    return Some("a list with an item that is not a string");
                }
                true
            }
            _ => false,
        };
        (!fits).then(|| value_words(value))
    }
}

/// What a value is, as the error message names it.
pub(crate) const fn value_words(value: &toml::Value) -> &'static str {
    match value {
        toml::Value::String(_) => "a string",
        toml::Value::Integer(_) => "a whole number",
        toml::Value::Float(_) => "a decimal number",
        toml::Value::Boolean(_) => "a true or false value",
        toml::Value::Datetime(_) => "a date or time",
        toml::Value::Array(_) => "a list",
        toml::Value::Table(_) => "a table",
    }
}

/// The top-level box settings an expanded spec can carry, and the shape of
/// each: the entry keys this crate reads today, the flat per-entry keys of
/// BOX-049, the top-level sections of a Box Spec, and the keys a type's
/// defaults set.
///
/// The keys of [`NOT_SUPPORTED_YET`] are here, as the architecture's
/// `box.toml` defines them, and [`refuse_unapplied_keys`] refuses each one
/// in every layer. A key that only duplicates or replaces another, such as
/// a flat `name`, is not here (#4038). `upstream` is here for the
/// top-level `[upstream]` table alone: [`check_keys`] refuses it from any
/// other layer.
///
/// This table is an interim. The interim table goes when
/// <https://github.com/gominimal/minimal/issues/3096> lands: BOX-076
/// replaces it with the full Box Spec schema. Two more residuals of this
/// fold are filed:
/// - <https://github.com/gominimal/minimal/issues/3097>: the client passes
///   its `[secret-store-rules]` as [`Layers::store_rules`] (BOX-065).
/// - <https://github.com/gominimal/minimal/issues/3098>: [`Expansion`]
///   marks an implicit `default` entry (BOX-161 with BOX-165).
const SPEC_KEYS: &[(&str, Shape)] = &[
    ("args", Shape::Table),
    ("bash", Shape::Str),
    ("box", Shape::Table),
    ("description", Shape::Str),
    ("echo", Shape::Str),
    ("env_vars", Shape::Table),
    ("exec", Shape::StrOrStrList),
    ("exec_enabled", Shape::Bool),
    ("execution", Shape::Table),
    ("file_exports", Shape::List),
    ("file_imports", Shape::List),
    ("github_imports", Shape::List),
    ("github_token_mode", Shape::Str),
    ("hooks_on_resume", Shape::Bool),
    ("inherit_cwd", Shape::Bool),
    ("install", Shape::Table),
    ("interactive", Shape::Bool),
    ("io", Shape::Table),
    ("lifecycle_hooks", Shape::List),
    ("lifetime", Shape::Str),
    ("loadout_mode", Shape::Str),
    ("machine", Shape::Table),
    ("name", Shape::Str),
    ("nesting", Shape::Table),
    ("network", Shape::Table),
    ("on_oom", Shape::Str),
    ("otel", Shape::Table),
    ("packages", Shape::StrList),
    ("params", Shape::Table),
    ("patch", Shape::Table),
    ("patches", Shape::TableOrList),
    ("pty_enabled", Shape::Bool),
    ("restart", Shape::Str),
    ("secrets", Shape::Table),
    ("state_key", Shape::Str),
    ("timeout", Shape::Duration),
    ("trusted_cas", Shape::List),
    ("type", Shape::Str),
    ("upstream", Shape::Table),
    ("volumes", Shape::StrList),
];

/// Whether `key` is a box setting an expanded spec can carry, so a
/// `[defaults]` table that sets it is read by expansion (BOX-048).
pub(crate) fn is_spec_key(key: &str) -> bool {
    SPEC_KEYS.iter().any(|(k, _)| *k == key)
}

/// Checks every key of the expanded spec, in key order.
fn check_keys(entry: &BoxEntry, expansion: &Expansion) -> Result<(), Error> {
    let keys: BTreeSet<&String> = expansion.spec.keys().collect();
    for key in keys {
        let value = &expansion.spec[key.as_str()];
        let origin = expansion.report.values.get(key.as_str());
        let from_upstream = origin
            .and_then(ValueOrigin::first)
            .is_some_and(|o| o.layer == Layer::Upstream);
        let problem = match SPEC_KEYS.iter().find(|(k, _)| k == key) {
            None => unknown_key(key),
            // Only the top-level `[upstream]` table sets the registry pin.
            Some(_) if key.as_str() == "upstream" && !from_upstream => SpecKeyProblem::Unknown,
            Some((_, shape)) => match shape.mismatch(value) {
                None if key.as_str() == "upstream" => {
                    check_upstream(entry, value, origin)?;
                    continue;
                }
                // BOX-076: a section's own keys follow the Box Spec schema.
                None => match crate::spec::check_section(key, value) {
                    Ok(()) => continue,
                    Err(bad) => {
                        // The `network` table merges by its own keys, so a
                        // bad subkey is named by the layer that set that
                        // subkey, not by the last layer of the table.
                        let at = bad
                            .key
                            .strip_prefix("network.")
                            .filter(|_| key.as_str() == "network")
                            .and_then(|rest| rest.split('.').next())
                            .and_then(|sub| expansion.report.network.get(sub))
                            .or_else(|| origin.and_then(ValueOrigin::first));
                        let problem = match bad.problem {
                            SpecKeyProblem::Unknown => unknown_key(&bad.key),
                            other => other,
                        };
                        return Err(Error::InvalidSpecKey {
                            key: bad.key,
                            layer: layer_words(entry, at),
                            problem,
                            in_project_file: in_project_file(at),
                        });
                    }
                },
                Some(found) => SpecKeyProblem::WrongShape {
                    expected: shape.words(),
                    found,
                },
            },
        };
        let origin = bad_value_origin(origin, value);
        return Err(Error::InvalidSpecKey {
            key: key.clone(),
            layer: layer_words(entry, origin),
            problem,
            in_project_file: in_project_file(origin),
        });
    }
    Ok(())
}

/// The hint for `cmdcmd`, a task action key that the task schema no
/// longer has. The load of a `[tasks.<name>]` table and of a
/// `[boxes.<name>]` task entry refuses the key with it, and so does the
/// expansion of any other layer that sets it.
pub const CMDCMD_REMOVED: &str = "The `cmdcmd` action was removed. Set the task's command in \
                                  `exec` or `bash` of the same table.";

/// The problem with `key`, a dotted path that is not a box setting: a hint
/// that names the key's replacement, for a key that a release or a
/// committed `minimal.toml` used (#4038), else [`SpecKeyProblem::Unknown`].
pub(crate) fn unknown_key(key: &str) -> SpecKeyProblem {
    let hint = match key {
        "cmdcmd" => CMDCMD_REMOVED,
        "profile" => {
            "Profiles were removed. Remove `profile`, and list the packages \
             the box needs in `packages` of the same table."
        }
        "install.packages" => {
            "An entry's packages are its `packages` key. Move the list to \
             `packages` in the same table."
        }
        "execution.exec" => {
            "A task entry's command is its `exec` key. Move the value to \
             `exec` in the same table."
        }
        "box.type" => {
            "An entry's Box Type is its `type` key. Move the value to `type` \
             in the same table."
        }
        _ => return SpecKeyProblem::Unknown,
    };
    SpecKeyProblem::Removed { hint }
}

/// The keys of an `[upstream]` table, the registry pin. Each takes a
/// string.
const UPSTREAM_KEYS: &[&str] = &["branch", "build_cache_url", "commit", "repo_url"];

/// Checks every key inside the spec's `upstream` table, in key order. The
/// error names a key of minimal.toml's `[upstream]` by its own name, and
/// the same key from any other layer as `upstream.<key>`.
fn check_upstream(
    entry: &BoxEntry,
    value: &toml::Value,
    origin: Option<&ValueOrigin>,
) -> Result<(), Error> {
    let Some(pin) = value.as_table() else {
        return Ok(());
    };
    let origin = origin.and_then(ValueOrigin::first);
    let keys: BTreeSet<&String> = pin.keys().collect();
    for key in keys {
        let problem = if !UPSTREAM_KEYS.contains(&key.as_str()) {
            SpecKeyProblem::UnknownUpstream
        } else if let Some(found) = Shape::Str.mismatch(&pin[key.as_str()]) {
            SpecKeyProblem::WrongShape {
                expected: Shape::Str.words(),
                found,
            }
        } else {
            continue;
        };
        let key = match origin {
            Some(o) if o.layer == Layer::Upstream => key.clone(),
            _ => format!("upstream.{key}"),
        };
        return Err(Error::InvalidSpecKey {
            key,
            layer: layer_words(entry, origin),
            problem,
            in_project_file: in_project_file(origin),
        });
    }
    Ok(())
}

/// The origin of the bad part of a value: a list's first item that is not
/// a string, else the value's own origin.
fn bad_value_origin<'a>(
    origin: Option<&'a ValueOrigin>,
    value: &toml::Value,
) -> Option<&'a Origin> {
    if let (Some(ValueOrigin::List(origins)), toml::Value::Array(items)) = (origin, value)
        && let Some(i) = items.iter().position(|item| !item.is_str())
    {
        return origins.get(i);
    }
    origin.and_then(ValueOrigin::first)
}

/// Whether the layer that [`layer_words`] names for `origin` is a table of
/// the project's `minimal.toml`. A selected loadout, a command-line flag
/// and a built-in box type are not, so a refusal of their keys does not
/// say that the project's file does not load ([`Error::is_in_project_file`]).
fn in_project_file(origin: Option<&Origin>) -> bool {
    let Some(origin) = origin else {
        return true;
    };
    match origin.layer {
        Layer::Upstream | Layer::Defaults | Layer::DefaultsType | Layer::Entry => true,
        Layer::Loadouts | Layer::Overrides | Layer::ClientConfig => false,
        Layer::TypeDefaults => {
            !BUILTIN_BOX_TYPES.contains(&origin.box_type.as_deref().unwrap_or_default())
        }
    }
}

/// A layer as the error message names it.
fn layer_words(entry: &BoxEntry, origin: Option<&Origin>) -> String {
    let Some(origin) = origin else {
        return format!(
            "`{}` in minimal.toml",
            EntryHeader(entry.table.key(), &entry.name)
        );
    };
    match origin.layer {
        Layer::Upstream => "`[upstream]` in minimal.toml".to_owned(),
        Layer::TypeDefaults => {
            let name = origin.box_type.as_deref().unwrap_or_default();
            if BUILTIN_BOX_TYPES.contains(&name) {
                format!("the built-in `{name}` box type")
            } else {
                format!("the `defaults` table of `[box_types.{name}]`")
            }
        }
        Layer::Defaults => "`[defaults]` in minimal.toml".to_owned(),
        Layer::DefaultsType => format!(
            "`[defaults.{}]` in minimal.toml",
            entry.box_type.as_deref().unwrap_or_default()
        ),
        Layer::Entry => format!(
            "`{}` in minimal.toml",
            EntryHeader(entry.table.key(), &entry.name)
        ),
        Layer::Loadouts => match &origin.loadout {
            Some(name) => format!("the loadout `{name}`"),
            None => "a selected loadout".to_owned(),
        },
        Layer::Overrides => "a command-line flag".to_owned(),
        Layer::ClientConfig => "config.toml".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{DEFAULT_ENTRY_NAME, EntryTable, implicit_default_entry, read_entries};
    use proptest::prelude::*;

    fn table(src: &str) -> toml::Table {
        toml::from_str(src).expect("test TOML parses")
    }

    /// The selected loadouts of a test: `t` as the one loadout `l`, or no
    /// loadout when `t` is empty.
    fn one(t: toml::Table) -> Vec<LoadoutLayer> {
        if t.is_empty() {
            Vec::new()
        } else {
            vec![LoadoutLayer::new("l", t)]
        }
    }

    /// Expands the entry `name` of `file`, with the file's `[defaults]` and
    /// the other layers that `layers` sets.
    fn expand_in(file: &str, name: &str, layers: Layers) -> Result<Expansion, Error> {
        let entries = read_entries(file.as_bytes()).expect("entries read");
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("entry {name} read"));
        let doc = table(file);
        let defaults = doc
            .get("defaults")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        let layers =
            layers.with_file_defaults(&defaults, entry.box_type.as_deref(), &BTreeSet::new());
        expand(entry, &layers)
    }

    fn strings(value: Option<&toml::Value>) -> Vec<&str> {
        value
            .and_then(toml::Value::as_array)
            .expect("a list")
            .iter()
            .map(|v| v.as_str().expect("a string"))
            .collect()
    }

    // BOX-048: `[defaults]` merges into every entry, `[defaults.<type>]`
    // into entries of that type. Lists union, scalars and tables replace.
    #[test]
    fn defaults_merge_lists_union_scalars_replace() {
        let file = r#"
            [defaults]
            packages = ["git", "ripgrep"]
            timeout = "2h"
            execution = { timeout = 2, hooks_on_resume = true }

            [defaults.session]
            packages = ["helix", "git"]
            timeout = "8h"
            execution = { timeout = 4 }

            [sessions.dev]
            packages = ["fish"]

            [tasks.lint]
            exec = ["cargo", "clippy"]
        "#;

        let dev = expand_in(file, "dev", Layers::default()).expect("dev expands");
        assert_eq!(
            strings(dev.spec.get("packages")),
            ["git", "ripgrep", "helix", "fish"]
        );
        assert_eq!(dev.spec["timeout"].as_str(), Some("8h"));
        // The more specific table replaces the whole table: no `hooks_on_resume`.
        assert_eq!(
            dev.spec["execution"],
            toml::Value::Table(table("timeout = 4"))
        );
        assert_eq!(dev.spec["type"].as_str(), Some("session"));

        // A task gets `[defaults]` but not `[defaults.session]`.
        let lint = expand_in(file, "lint", Layers::default()).expect("lint expands");
        assert_eq!(strings(lint.spec.get("packages")), ["git", "ripgrep"]);
        assert_eq!(lint.spec["timeout"].as_str(), Some("2h"));
        assert_eq!(
            lint.spec["execution"],
            toml::Value::Table(table("timeout = 2\nhooks_on_resume = true"))
        );
        assert!(!lint.spec.contains_key("session"), "{:?}", lint.spec);
        assert_eq!(strings(lint.spec.get("exec")), ["cargo", "clippy"]);

        // An argument vector replaces whole and keeps its repeats.
        let argv = r#"
            [defaults.task]
            exec = ["cargo", "clippy"]

            [tasks.test]
            exec = ["cargo", "test", "test"]
        "#;
        let test = expand_in(argv, "test", Layers::default()).expect("test expands");
        assert_eq!(strings(test.spec.get("exec")), ["cargo", "test", "test"]);

        // `cmdcmd` was removed from the task schema: a layer that still sets
        // it is refused with the hint that names its replacement.
        let removed = "[defaults.task]\ncmdcmd = [\"sh\", \"-c\", \"x\"]\n\n\
                       [tasks.test]\nexec = [\"cargo\", \"test\"]\n";
        let err = expand_in(removed, "test", Layers::default()).expect_err("cmdcmd is refused");
        assert_eq!(err.exit_code(), Some(3), "{err}");
        assert_eq!(
            err.to_string(),
            "`[defaults.task]` in minimal.toml sets `cmdcmd`, which is not a box setting. \
             The `cmdcmd` action was removed. Set the task's command in `exec` or `bash` of \
             the same table."
        );

        // `[defaults.<project type>]` is a type table too.
        let types: BTreeSet<String> = ["rust-dev".to_owned()].into();
        let defaults = table("timeout = \"1h\"\n[rust-dev]\ntimeout = \"3h\"\n");
        let rust = Layers::default().with_file_defaults(&defaults, Some("rust-dev"), &types);
        assert_eq!(rust.defaults, table("timeout = \"1h\""));
        assert_eq!(rust.defaults_type, table("timeout = \"3h\""));
        let other = Layers::default().with_file_defaults(&defaults, Some("task"), &types);
        assert_eq!(other.defaults, table("timeout = \"1h\""));
        assert!(other.defaults_type.is_empty());
    }

    proptest! {
        // BOX-048 property: for every run of layers, merging unions list
        // values in layer order and replaces scalars and tables with the
        // more specific layer's. The `network` table merges by key
        // (gominimal/arch#188), as `expected_network` works it out.
        #[test]
        fn defaults_merge_lists_union_scalars_replace_property(
            layers in proptest::collection::vec(layer_with_network_strategy(), 2..=4),
        ) {
            let ordered: Vec<(Origin, &toml::Table)> = Layer::ORDER
                .iter()
                .zip(&layers)
                .map(|(layer, t)| (Origin::of(*layer), t))
                .collect();
            let merged = fold(&ordered);
            let keys: BTreeSet<&String> = layers.iter().flat_map(toml::Table::keys).collect();
            prop_assert_eq!(merged.spec.len(), keys.len());
            for key in keys {
                if key == NETWORK_KEY {
                    continue;
                }
                prop_assert_eq!(
                    merged.spec.get(key.as_str()).cloned(),
                    expected_value(&layers, key)
                );
            }

            let last_network = layers.iter().rposition(|l| l.contains_key(NETWORK_KEY));
            prop_assert_eq!(
                merged.report.values.get(NETWORK_KEY).and_then(ValueOrigin::first),
                last_network.map(|i| &ordered[i].0)
            );
            let want = expected_network(&layers);
            let got = merged.spec.get(NETWORK_KEY).and_then(toml::Value::as_table);
            prop_assert_eq!(got.is_some(), last_network.is_some());
            let got_keys: BTreeSet<&String> = got.map(|t| t.keys().collect()).unwrap_or_default();
            let want_keys: BTreeSet<&String> = want.keys().collect();
            prop_assert_eq!(&got_keys, &want_keys);
            let report_keys: BTreeSet<&String> = merged.report.network.keys().collect();
            prop_assert_eq!(&report_keys, &want_keys);
            for (key, (at, value)) in &want {
                // Each key comes whole from the most specific layer that
                // sets it, and the report names that layer.
                prop_assert_eq!(got.and_then(|t| t.get(key.as_str())), Some(*value));
                prop_assert_eq!(merged.report.network.get(key.as_str()), Some(&ordered[*at].0));
            }
        }
    }

    /// The egress keys below `network`: `egress` and its flat spellings.
    /// A layer that sets one of them replaces all of them.
    fn is_egress_key(key: &str) -> bool {
        key == "egress"
            || crate::network::FLAT_EGRESS_KEYS
                .iter()
                .any(|(f, _)| *f == key)
    }

    /// The expected `network` keys over `layers`, each with the index of
    /// the layer it comes from, worked out per key and not by a fold. The
    /// last layer that sets a key decides its value. A later layer drops
    /// the key when it sets `mode = "none"` and the key is an egress key
    /// or `ingress`, or when it sets any egress key and the key is one.
    fn expected_network(layers: &[toml::Table]) -> BTreeMap<String, (usize, &toml::Value)> {
        let network = |l: &toml::Table| l.get(NETWORK_KEY).and_then(toml::Value::as_table).cloned();
        let tables: Vec<Option<toml::Table>> = layers.iter().map(network).collect();
        let mut want = BTreeMap::new();
        let keys: BTreeSet<&String> = tables
            .iter()
            .flatten()
            .flat_map(toml::Table::keys)
            .collect();
        for key in keys {
            let Some(at) = tables
                .iter()
                .rposition(|t| t.as_ref().is_some_and(|t| t.contains_key(key)))
            else {
                continue;
            };
            let dropped = tables[at + 1..].iter().flatten().any(|later| {
                let mode_none = later
                    .get("mode")
                    .and_then(toml::Value::as_str)
                    .and_then(crate::network::canonical_mode)
                    == Some("none");
                let clears_egress = mode_none || later.keys().any(|k| is_egress_key(k));
                (is_egress_key(key) && clears_egress) || (key == "ingress" && mode_none)
            });
            if !dropped {
                let value = layers[at][NETWORK_KEY]
                    .as_table()
                    .and_then(|t| t.get(key.as_str()));
                want.insert(key.clone(), (at, value.expect("the layer sets the key")));
            }
        }
        want
    }

    /// A `network` table with any of `mode`, `egress`, `ingress`, `bep`
    /// and the flat `egress_*` keys.
    fn network_strategy() -> impl Strategy<Value = toml::Value> {
        let mode = prop_oneof![
            Just("none"),
            Just("no-net"),
            Just("host_ip"),
            Just("own_ip"),
        ]
        .prop_map(|m| toml::Value::String(m.to_owned()));
        let hosts = proptest::collection::vec("[a-c]".prop_map(toml::Value::String), 0..3)
            .prop_map(toml::Value::Array);
        let egress = hosts.clone().prop_map(|h| {
            let mut t = toml::Table::new();
            t.insert("allow_dns_hosts".to_owned(), h);
            toml::Value::Table(t)
        });
        let ingress = (1..4i64).prop_map(|port| {
            let mut t = toml::Table::new();
            t.insert("proto".to_owned(), toml::Value::String("tcp".to_owned()));
            t.insert("port".to_owned(), toml::Value::Integer(port));
            toml::Value::Array(vec![toml::Value::Table(t)])
        });
        let bep = any::<bool>().prop_map(|b| {
            let mut t = toml::Table::new();
            t.insert("enabled".to_owned(), toml::Value::Boolean(b));
            toml::Value::Table(t)
        });
        let flat = (0..crate::network::FLAT_EGRESS_KEYS.len(), hosts)
            .prop_map(|(i, h)| (crate::network::FLAT_EGRESS_KEYS[i].0.to_owned(), h));
        (
            proptest::option::of(mode),
            proptest::option::of(egress),
            proptest::option::of(ingress),
            proptest::option::of(bep),
            proptest::option::of(flat),
        )
            .prop_map(|(mode, egress, ingress, bep, flat)| {
                let mut t = toml::Table::new();
                let named = [
                    ("mode", mode),
                    ("egress", egress),
                    ("ingress", ingress),
                    ("bep", bep),
                ];
                for (key, value) in named {
                    if let Some(value) = value {
                        t.insert(key.to_owned(), value);
                    }
                }
                if let Some((key, value)) = flat {
                    t.insert(key, value);
                }
                toml::Value::Table(t)
            })
    }

    /// A layer from [`layer_strategy`] that can also carry a `network`
    /// table.
    fn layer_with_network_strategy() -> impl Strategy<Value = toml::Table> {
        (layer_strategy(), proptest::option::of(network_strategy())).prop_map(|(mut l, n)| {
            if let Some(n) = n {
                l.insert(NETWORK_KEY.to_owned(), n);
            }
            l
        })
    }

    /// A layer of a few keys, each a scalar, a list of strings or a table.
    fn layer_strategy() -> impl Strategy<Value = toml::Table> {
        let value = prop_oneof![
            any::<i64>().prop_map(toml::Value::Integer),
            "[a-c]{1,2}".prop_map(toml::Value::String),
            proptest::collection::vec("[a-d]".prop_map(toml::Value::String), 0..4)
                .prop_map(toml::Value::Array),
            (any::<bool>(), "[a-c]").prop_map(|(b, k)| {
                let mut t = toml::Table::new();
                t.insert(k, toml::Value::Boolean(b));
                toml::Value::Table(t)
            }),
        ];
        proptest::collection::btree_map("[k-n]", value, 0..4).prop_map(|m| m.into_iter().collect())
    }

    /// The expected value of `key` over `layers`, worked out per key and
    /// not by a fold: the last layer that sets the key decides, and when
    /// it sets a list, the list unions every list of the unbroken run of
    /// list-setting layers that ends there.
    fn expected_value(layers: &[toml::Table], key: &str) -> Option<toml::Value> {
        let setting: Vec<&toml::Value> = layers.iter().filter_map(|l| l.get(key)).collect();
        let last = *setting.last()?;
        if !last.is_array() {
            return Some(last.clone());
        }
        let run_start = setting
            .iter()
            .rposition(|v| !v.is_array())
            .map_or(0, |i| i + 1);
        let mut items: Vec<toml::Value> = Vec::new();
        for v in &setting[run_start..] {
            for item in v.as_array().into_iter().flatten() {
                if !items.contains(item) {
                    items.push(item.clone());
                }
            }
        }
        Some(toml::Value::Array(items))
    }

    // BOX-064: the layers apply in the stated order, lists union in that
    // order, and scalars and tables replace wholesale.
    #[test]
    fn expansion_order_and_merge_rules() {
        assert_eq!(
            Layer::ORDER,
            [
                Layer::Upstream,
                Layer::TypeDefaults,
                Layer::Defaults,
                Layer::DefaultsType,
                Layer::Entry,
                Layer::Loadouts,
                Layer::Overrides,
                Layer::ClientConfig,
            ]
        );
        let file = r#"
            [defaults]
            packages = ["d"]
            timeout = "1s"
            execution = { timeout = 3 }

            [defaults.session]
            packages = ["ds"]
            timeout = "2s"

            [sessions.dev]
            packages = ["e"]
            timeout = "3s"
        "#;
        let layers = || Layers {
            upstream: table(
                "repo_url = \"https://github.com/gominimal/pkgs\"\ncommit = \"abc123\"",
            ),
            type_defaults: vec![
                (
                    "session".to_owned(),
                    crate::box_types::builtin_defaults("session"),
                ),
                (
                    "session".to_owned(),
                    table("packages = [\"u\"]\ntimeout = \"4s\"\nexec_enabled = false"),
                ),
                (
                    "rust-dev".to_owned(),
                    table("packages = [\"t1\"]\ntimeout = \"5s\""),
                ),
                (
                    "rust-dev-plus".to_owned(),
                    table("packages = [\"t2\"]\ntimeout = \"6s\""),
                ),
            ],
            loadouts: one(table("packages = [\"l\", \"u\"]\ntimeout = \"7s\"")),
            overrides: table("timeout = \"8s\"\nexecution = { hooks_on_resume = true }"),
            ..Layers::default()
        };
        let all = expand_in(file, "dev", layers()).expect("expands");
        assert_eq!(
            strings(all.spec.get("packages")),
            ["u", "t1", "t2", "d", "ds", "e", "l"]
        );
        assert_eq!(all.spec["timeout"].as_str(), Some("8s"));
        assert_eq!(
            all.spec["execution"],
            toml::Value::Table(table("hooks_on_resume = true"))
        );
        assert_eq!(all.spec["exec_enabled"].as_bool(), Some(false));
        // The `[upstream]` layer is the registry pin: the spec's one
        // `upstream` table, as minimal.toml writes it.
        assert_eq!(
            all.spec["upstream"],
            toml::Value::Table(table(
                "repo_url = \"https://github.com/gominimal/pkgs\"\ncommit = \"abc123\""
            ))
        );
        assert_eq!(
            all.report.values["upstream"],
            ValueOrigin::Value(Origin::of(Layer::Upstream))
        );

        // Take the layers away from the top: the next one down decides.
        let mut l = layers();
        l.overrides = toml::Table::new();
        let e = expand_in(file, "dev", l.clone()).expect("expands");
        assert_eq!(e.spec["timeout"].as_str(), Some("7s"));
        assert_eq!(
            e.spec["execution"],
            toml::Value::Table(table("timeout = 3"))
        );
        l.loadouts = one(toml::Table::new());
        let e = expand_in(file, "dev", l.clone()).expect("expands");
        assert_eq!(e.spec["timeout"].as_str(), Some("3s"));
        let file_no_entry_timeout = file.replace("timeout = \"3s\"", "");
        let e = expand_in(&file_no_entry_timeout, "dev", l.clone()).expect("expands");
        assert_eq!(e.spec["timeout"].as_str(), Some("2s"));
        let only_upstream_and_types = "[sessions.dev]\n";
        let e = expand_in(only_upstream_and_types, "dev", l.clone()).expect("expands");
        assert_eq!(e.spec["timeout"].as_str(), Some("6s"));
        l.type_defaults.pop();
        let e = expand_in(only_upstream_and_types, "dev", l.clone()).expect("expands");
        assert_eq!(e.spec["timeout"].as_str(), Some("5s"));
        l.type_defaults.pop();
        let e = expand_in(only_upstream_and_types, "dev", l.clone()).expect("expands");
        assert_eq!(e.spec["timeout"].as_str(), Some("4s"));
        l.type_defaults.clear();
        let e = expand_in(only_upstream_and_types, "dev", l).expect("expands");
        assert_eq!(e.spec.get("timeout"), None);
        assert!(e.spec.contains_key("upstream"));

        // A scalar in a later layer replaces an earlier list, and a list
        // after it starts the union again.
        let mixed = fold(&[
            (Origin::of(Layer::Upstream), &table("packages = [\"a\"]")),
            (Origin::of(Layer::Defaults), &table("packages = \"x\"")),
            (
                Origin::of(Layer::Entry),
                &table("packages = [\"b\", \"b\"]"),
            ),
            (
                Origin::of(Layer::Overrides),
                &table("packages = [\"c\", \"b\"]"),
            ),
        ]);
        assert_eq!(strings(mixed.spec.get("packages")), ["b", "c"]);
    }

    proptest! {
        // BOX-064 property: for every set of layers, expansion equals the
        // fold of the merge rule over the layers in the stated order.
        #[test]
        fn expansion_order_and_merge_rules_property(
            layers in proptest::collection::vec(layer_strategy(), Layer::ORDER.len()),
        ) {
            let ordered: Vec<(Origin, &toml::Table)> = Layer::ORDER
                .iter()
                .zip(&layers)
                .map(|(layer, t)| (Origin::of(*layer), t))
                .collect();
            let got = fold(&ordered);
            let keys: BTreeSet<&String> = layers.iter().flat_map(toml::Table::keys).collect();
            prop_assert_eq!(got.spec.len(), keys.len());
            for key in keys {
                prop_assert_eq!(got.spec.get(key.as_str()).cloned(), expected_value(&layers, key));
            }
        }
    }

    const EXAMPLE: &str = r#"
        [defaults]
        packages = ["git", "ripgrep"]
        timeout = "2h"

        [defaults.session]
        packages = ["helix"]
        execution = { hooks_on_resume = true, timeout = 2 }

        [sessions.dev]
        packages = ["fish", "git"]
        pty_enabled = true
        network = { mode = "own_ip", egress = { allow_dns_hosts = ["b.example", "a.example"] } }
    "#;

    // #3894 review: the `network` table merges by its keys, so a bad
    // subkey that `minimal.toml` sets is named by its own layer, with the
    // project-file lead, even when a command-line flag sets another subkey.
    #[test]
    fn bad_network_subkey_is_named_by_the_layer_that_set_it() {
        let file = "[sessions.dev]\nnetwork = { bogus = 1 }\n";
        let layers = Layers {
            overrides: table("network = { mode = \"none\" }"),
            ..Layers::default()
        };
        let err = expand_in(file, "dev", layers).expect_err("a bad network key");
        assert!(
            matches!(&err, Error::InvalidSpecKey { key, layer, .. }
                if key == "network.bogus" && layer.contains("minimal.toml")),
            "{err:?}"
        );
        assert!(err.is_in_project_file(), "{err:?}");
    }

    fn example_layers() -> Layers {
        Layers {
            type_defaults: vec![(
                "session".to_owned(),
                crate::box_types::builtin_defaults("session"),
            )],
            loadouts: one(table("packages = [\"zellij\"]")),
            overrides: table("timeout = \"30m\""),
            ..Layers::default()
        }
    }

    // BOX-048, gominimal/arch#188, #3597: a later layer that sets one key
    // of `network` keeps the other keys of an earlier layer. A key that two
    // layers set comes whole from the later one. The report names the
    // layer of each key below `network`.
    #[test]
    fn network_merges_by_sub_table() {
        let file = r#"
            [defaults.network.egress]
            allow_dns_hosts = ["a.example"]
            deny_subnets = ["10.0.0.0/8"]

            [defaults.session.network.bep]
            proxy_env = true

            [sessions.dev]
            network = { mode = "own_ip", egress = { deny_subnets = ["192.168.0.0/16"] } }
        "#;
        let e = expand_in(file, "dev", Layers::default()).expect("expands");
        // The entry's `egress` replaces the defaults' `egress` whole: its
        // `allow_dns_hosts` does not carry over (NET-060).
        assert_eq!(
            e.spec["network"],
            toml::Value::Table(table(indoc::indoc! {r#"
                mode = "own_ip"
                bep = { proxy_env = true }
                egress = { deny_subnets = ["192.168.0.0/16"] }
            "#}))
        );
        let layer_of = |key: &str| e.report.network.get(key).map(|o| o.layer);
        assert_eq!(layer_of("bep"), Some(Layer::DefaultsType));
        assert_eq!(layer_of("egress"), Some(Layer::Entry));
        assert_eq!(layer_of("mode"), Some(Layer::Entry));
        assert_eq!(
            e.report.values["network"],
            ValueOrigin::Value(Origin::of(Layer::Entry))
        );

        // Without the entry's `network`, each sub-table keeps its own layer.
        let file = file.split("[sessions.dev]").next().unwrap_or_default();
        let file = format!("{file}[sessions.dev]\n");
        let e = expand_in(&file, "dev", Layers::default()).expect("expands");
        let network = e.spec["network"].as_table().expect("a table");
        assert_eq!(
            network["egress"],
            toml::Value::Table(table(
                "allow_dns_hosts = [\"a.example\"]\ndeny_subnets = [\"10.0.0.0/8\"]"
            ))
        );
        assert_eq!(
            network["bep"],
            toml::Value::Table(table("proxy_env = true"))
        );
        assert_eq!(
            e.report.network.get("egress").map(|o| o.layer),
            Some(Layer::Defaults)
        );
        assert_eq!(
            e.report.network.get("bep").map(|o| o.layer),
            Some(Layer::DefaultsType)
        );

        // A value that is not a table replaces the whole `network` value.
        let replaced = fold(&[
            (
                Origin::of(Layer::Defaults),
                &table("network = { mode = \"host_ip\" }"),
            ),
            (Origin::of(Layer::Entry), &table("network = \"x\"")),
        ]);
        assert_eq!(replaced.spec["network"].as_str(), Some("x"));
        assert!(replaced.report.network.is_empty());

        // A flat egress key in a later layer replaces an earlier `egress`
        // table, and the other way round.
        let flat = fold(&[
            (
                Origin::of(Layer::Defaults),
                &table("network = { egress = { allow_dns_hosts = [\"a\"] } }"),
            ),
            (
                Origin::of(Layer::Entry),
                &table("network = { egress_allow_dns = [\"b\"] }"),
            ),
        ]);
        assert_eq!(
            flat.spec["network"],
            toml::Value::Table(table("egress_allow_dns = [\"b\"]"))
        );
        let nested = fold(&[
            (
                Origin::of(Layer::Defaults),
                &table("network = { egress_allow_dns = [\"b\"] }"),
            ),
            (
                Origin::of(Layer::Entry),
                &table("network = { egress = { allow_dns_hosts = [\"a\"] } }"),
            ),
        ]);
        assert_eq!(
            nested.spec["network"],
            toml::Value::Table(table("egress = { allow_dns_hosts = [\"a\"] }"))
        );
        assert!(!nested.report.network.contains_key("egress_allow_dns"));

        // A command-line flag layer merges the same way: it sets `mode` and
        // keeps the file's `egress`.
        let flagged = fold(&[
            (
                Origin::of(Layer::Defaults),
                &table("network = { egress = { allow_dns_hosts = [\"a\"] } }"),
            ),
            (
                Origin::of(Layer::Overrides),
                &table("network = { mode = \"own_ip\" }"),
            ),
        ]);
        let network = flagged.spec["network"].as_table().expect("a table");
        assert!(network.contains_key("egress"));
        assert_eq!(
            flagged.report.network.get("mode").map(|o| o.layer),
            Some(Layer::Overrides)
        );
    }

    // gominimal/arch#188: a later layer's `mode = "none"` clears the
    // `egress` and the `ingress` it inherits, and keeps the other keys. The
    // canonical read then takes the entry without a refusal.
    #[test]
    fn network_merges_by_sub_table_mode_none_clears_inherited_egress_and_ingress() {
        let file = r#"
            [defaults.network]
            mode = "own_ip"
            egress = { allow_dns_hosts = ["a.example"] }
            egress_deny_subnets = ["10.0.0.0/8"]
            ingress = [{ proto = "tcp", port = 8080 }]
            bep = { proxy_env = true }

            [tasks.offline]
            network = { mode = "none" }
        "#;
        let mut e = expand_in(file, "offline", Layers::default()).expect("expands");
        assert_eq!(
            e.spec["network"],
            toml::Value::Table(table("mode = \"none\"\nbep = { proxy_env = true }"))
        );
        for key in ["egress", "egress_deny_subnets", "ingress"] {
            assert!(!e.report.network.contains_key(key), "{key}");
        }
        assert_eq!(
            e.report.network.get("bep").map(|o| o.layer),
            Some(Layer::Defaults)
        );
        assert_eq!(
            e.report.network.get("mode").map(|o| o.layer),
            Some(Layer::Entry)
        );
        crate::network::canonicalize(&mut e.spec).expect("mode none without egress is valid");

        // The legacy spelling clears the same keys.
        let legacy = fold(&[
            (
                Origin::of(Layer::Defaults),
                &table("network = { egress = { allow_dns_hosts = [\"a\"] } }"),
            ),
            (
                Origin::of(Layer::Entry),
                &table("network = { mode = \"no-net\" }"),
            ),
        ]);
        assert_eq!(
            legacy.spec["network"],
            toml::Value::Table(table("mode = \"no-net\""))
        );
    }

    // gominimal/arch#188, BOX-080: `mode = "none"` with an `egress` that
    // the same layer sets is still refused. `min` exits 3 on the refusal.
    #[test]
    fn network_merges_by_sub_table_mode_none_with_own_egress_is_refused() {
        let file = r#"
            [defaults.network.egress]
            allow_dns_hosts = ["a.example"]

            [tasks.offline.network]
            mode = "none"
            egress = { deny_subnets = ["10.0.0.0/8"] }
        "#;
        let mut e = expand_in(file, "offline", Layers::default()).expect("expands");
        assert_eq!(
            e.spec["network"]["egress"],
            toml::Value::Table(table("deny_subnets = [\"10.0.0.0/8\"]"))
        );
        let err = crate::network::canonicalize(&mut e.spec).expect_err("refused");
        assert_eq!(
            err,
            crate::network::NetworkError::ModeNoneWithEgress {
                key: "network.egress.deny_subnets".to_owned()
            }
        );
    }

    // BOX-065: one file and one set of overrides expand to the same bytes
    // on every run.
    #[test]
    fn expansion_is_byte_identical_across_runs() {
        let first = expand_in(EXAMPLE, "dev", example_layers()).expect("expands");
        let second = expand_in(EXAMPLE, "dev", example_layers()).expect("expands");
        let bytes = first.spec_bytes().expect("writes");
        assert_eq!(bytes, second.spec_bytes().expect("writes"));
        assert_eq!(
            bytes,
            indoc::indoc! {r#"
                loadout_mode = "open"
                packages = ["git", "ripgrep", "helix", "fish", "zellij"]
                pty_enabled = true
                timeout = "30m"
                type = "session"

                [execution]
                hooks_on_resume = true
                timeout = 2

                [network]
                mode = "own_ip"

                [network.egress]
                allow_dns_hosts = ["b.example", "a.example"]
            "#}
        );

        // The same spec built with its keys in another order writes the
        // same bytes.
        let mut reversed = toml::Table::new();
        for (k, v) in first.spec.iter().rev() {
            reversed.insert(k.clone(), v.clone());
        }
        let reversed = Expansion {
            spec: reversed,
            report: first.report.clone(),
            ignored_sections: Vec::new(),
            derived_grants: Vec::new(),
            loadout_network: Vec::new(),
            loadout_services: Vec::new(),
        };
        assert_eq!(reversed.spec_bytes().expect("writes"), bytes);
    }

    /// A `minimal.toml` of one session entry and a `[defaults]` table, from
    /// a few valid keys.
    fn file_strategy() -> impl Strategy<Value = String> {
        let packages = proptest::collection::vec("[a-e]{1,3}", 0..5);
        (
            packages.clone(),
            packages.clone(),
            proptest::option::of("[0-9]{1,2}h"),
            // A session always has a terminal (BOX-160).
            proptest::option::of(Just(true)),
            proptest::option::of(1u8..16),
        )
            .prop_map(|(defaults, entry, timeout, pty, cpus)| {
                let list = |p: &[String]| format!("{p:?}");
                let mut file = format!("[defaults]\npackages = {}\n", list(&defaults));
                if let Some(cpus) = cpus {
                    file.push_str(&format!(
                        "execution = {{ timeout = {cpus}, hooks_on_resume = true }}\n"
                    ));
                }
                file.push_str(&format!("[sessions.dev]\npackages = {}\n", list(&entry)));
                if let Some(t) = timeout {
                    file.push_str(&format!("timeout = \"{t}\"\n"));
                }
                if let Some(pty) = pty {
                    file.push_str(&format!("pty_enabled = {pty}\n"));
                }
                file
            })
    }

    proptest! {
        // BOX-065 property: for every minimal.toml and every set of
        // command-line overrides, expanding twice yields identical bytes.
        #[test]
        fn expansion_is_byte_identical_across_runs_property(
            file in file_strategy(),
            overrides in proptest::option::of("[0-9]{1,2}m"),
        ) {
            let layers = || Layers {
                overrides: overrides
                    .as_ref()
                    .map(|t| table(&format!("timeout = \"{t}\"")))
                    .unwrap_or_default(),
                ..Layers::default()
            };
            let a = expand_in(&file, "dev", layers()).expect("expands");
            let b = expand_in(&file, "dev", layers()).expect("expands");
            prop_assert_eq!(a.spec_bytes().expect("writes"), b.spec_bytes().expect("writes"));
        }
    }

    // BOX-066: a key that is not a box setting, or a value of the wrong
    // shape, exits 3 and names the key and the layer that set it.
    #[test]
    fn invalid_key_exit3_names_key_and_layer() {
        let cases: [(&str, Layers, &str); 10] = [
            (
                "[sessions.dev]\ntimeout = \"2 days\"\n",
                Layers::default(),
                "`[sessions.dev]` in minimal.toml sets `timeout` to a string that is \
                 not a duration, but `timeout` takes a whole number of seconds, or a \
                 string of a whole number followed by s, m or h, such as \"30s\", \
                 \"5m\" or \"1h\". Fix the value.",
            ),
            (
                "[defaults]\ntimeot = \"2h\"\n[sessions.dev]\n",
                Layers::default(),
                "`[defaults]` in minimal.toml sets `timeot`, which is not a box \
                 setting. Remove the key or correct its name.",
            ),
            (
                "[defaults.session]\npty_enabled = \"yes\"\n[sessions.dev]\n",
                Layers::default(),
                "`[defaults.session]` in minimal.toml sets `pty_enabled` to a \
                 string, but `pty_enabled` takes true or false. Fix the value.",
            ),
            (
                "[sessions.dev]\npackages = [\"git\", 5]\n",
                Layers::default(),
                "`[sessions.dev]` in minimal.toml sets `packages` to a list with \
                 an item that is not a string, but `packages` takes a list of \
                 strings. Fix the value.",
            ),
            (
                "[defaults]\npackages = [\"git\"]\n[sessions.dev]\npackages = [true]\n",
                Layers::default(),
                "`[sessions.dev]` in minimal.toml sets `packages` to a list with \
                 an item that is not a string, but `packages` takes a list of \
                 strings. Fix the value.",
            ),
            (
                "[sessions.dev]\n",
                Layers {
                    type_defaults: vec![("rust-dev".to_owned(), table("timeout = 1.5"))],
                    ..Layers::default()
                },
                "the `defaults` table of `[box_types.rust-dev]` sets `timeout` to a \
                 decimal number, but `timeout` takes a whole number of seconds, or a \
                 string of a whole number followed by s, m or h, such as \"30s\", \
                 \"5m\" or \"1h\". Fix the value.",
            ),
            (
                "[sessions.dev]\n",
                Layers {
                    upstream: table("colour = \"red\""),
                    ..Layers::default()
                },
                "`[upstream]` in minimal.toml sets `colour`, which is not an \
                 `[upstream]` setting. The `[upstream]` settings are `repo_url`, \
                 `branch`, `commit` and `build_cache_url`. Remove the key or \
                 correct its name.",
            ),
            (
                "[sessions.dev]\n",
                Layers {
                    upstream: table("commit = 5"),
                    ..Layers::default()
                },
                "`[upstream]` in minimal.toml sets `commit` to a whole number, but \
                 `commit` takes a string. Fix the value.",
            ),
            (
                "[sessions.dev]\nupstream = { colour = \"red\" }\n",
                Layers::default(),
                "`[sessions.dev]` in minimal.toml sets `upstream`, which is not a \
                 box setting. Remove the key or correct its name.",
            ),
            (
                "[tasks.lint]\nexec = \"cargo clippy\"\n",
                Layers {
                    overrides: table("execution = 4"),
                    ..Layers::default()
                },
                "a command-line flag sets `execution` to a whole number, but \
                 `execution` takes a table. Fix the value.",
            ),
        ];
        for (file, layers, message) in cases {
            let name = if file.contains("lint") { "lint" } else { "dev" };
            let err = expand_in(file, name, layers).expect_err("the spec is invalid");
            assert_eq!(err.exit_code(), Some(3), "{err}");
            assert!(matches!(&err, Error::InvalidSpecKey { .. }), "{err:?}");
            assert_eq!(err.to_string(), message);
        }

        // A bad value that a later layer replaces is not in the expanded
        // spec, so the spec is valid.
        let ok = expand_in(
            "[defaults]\npty_enabled = \"yes\"\n[sessions.dev]\npty_enabled = true\n",
            "dev",
            Layers::default(),
        )
        .expect("the expanded spec is valid");
        assert_eq!(ok.spec["pty_enabled"].as_bool(), Some(true));

        // The registry pin's keys expand without error.
        let ok = expand_in(
            "[sessions.dev]\n",
            "dev",
            Layers {
                upstream: table(
                    "repo_url = \"https://github.com/gominimal/pkgs\"\n\
                     commit = \"abc123\"",
                ),
                ..Layers::default()
            },
        )
        .expect("the registry pin is valid");
        assert_eq!(ok.spec["upstream"]["commit"].as_str(), Some("abc123"));

        // Every key a built-in type's defaults set, and the Box Spec
        // sections an entry can set, are box settings.
        let ok = expand_in(
            "[sessions.dev]\nio = { exec_enabled = true }\n\
             box = { name = \"web\", lifetime = \"until_stopped\" }\n\
             execution = { hooks_on_resume = true, timeout = \"1h\" }\n\
             [sessions.dev.env_vars]\nmy_var = \"1\"\n",
            "dev",
            Layers {
                type_defaults: vec![(
                    "session".to_owned(),
                    table("loadout_mode = \"open\"\nexec_enabled = true"),
                )],
                ..Layers::default()
            },
        );
        assert!(ok.is_ok(), "{ok:?}");
    }

    // #4067: an entry's flat `name` is the box's written name, as the
    // architecture's example writes it. The expansion moves it to
    // `box.name`. The same value in both keys is kept, and two different
    // values are refused with exit 3, naming each key and its layer.
    #[test]
    fn flat_name_folds_into_box_name() {
        let e = expand_in(
            "[sessions.dev]\nname = \"docs-preview\"\n",
            "dev",
            Layers::default(),
        )
        .expect("a flat name expands");
        assert!(!e.spec.contains_key("name"), "{:?}", e.spec);
        assert_eq!(e.spec["box"]["name"].as_str(), Some("docs-preview"));
        assert_eq!(
            e.report.values["box"],
            ValueOrigin::Value(Origin::of(Layer::Entry))
        );
        let bytes = e.spec_bytes().expect("writes");
        assert!(bytes.contains("[box]\nname = \"docs-preview\""), "{bytes}");

        // With other `[box]` keys, and the same value in both keys.
        let e = expand_in(
            "[defaults]\nname = \"web\"\n\
             [sessions.dev]\nbox = { name = \"web\", lifetime = \"until_stopped\" }\n",
            "dev",
            Layers::default(),
        )
        .expect("one value in both keys expands");
        assert_eq!(e.spec["box"]["name"].as_str(), Some("web"));
        assert_eq!(e.spec["box"]["lifetime"].as_str(), Some("until_stopped"));
        assert!(!e.spec.contains_key("name"));

        let err = expand_in(
            "[defaults]\nname = \"web\"\n[sessions.dev]\nbox = { name = \"api\" }\n",
            "dev",
            Layers::default(),
        )
        .expect_err("two names are refused");
        assert_eq!(err.exit_code(), Some(3));
        assert!(err.is_in_project_file());
        assert_eq!(
            err.to_string(),
            "`[defaults]` in minimal.toml sets `name` to \"web\", and `[sessions.dev]` \
             in minimal.toml sets `box.name` to \"api\". Both set the box's name. Remove \
             one of them, or give them the same value."
        );

        // A name that is not a string is refused by its shape.
        let err = expand_in("[sessions.dev]\nname = 5\n", "dev", Layers::default())
            .expect_err("not a string");
        assert_eq!(
            err.to_string(),
            "`[sessions.dev]` in minimal.toml sets `name` to a whole number, but \
             `name` takes a string. Fix the value."
        );
    }

    // BOX-160, #4044: `pty_enabled`, flat or under `[io]`, follows the
    // entry's built-in root. A session-rooted entry that sets `false`, or a
    // task-rooted one that sets `true`, is refused with exit 3, naming the
    // key, the layer that set it and the root. The root's own value passes.
    #[test]
    fn pty_enabled_against_built_in_root_exit3() {
        const TYPES: &str = "[box_types.dev]\nextends = \"session\"\n\
                             [box_types.ci]\nextends = \"task\"\n";
        let session = "A session always has a terminal. Remove";
        let task = "A task never has a terminal. Remove";
        for (setting, key) in [
            ("pty_enabled = {v}", "pty_enabled"),
            ("io = {{ pty_enabled = {v} }}", "io.pty_enabled"),
        ] {
            let set = |v: bool| {
                setting
                    .replace("{v}", &v.to_string())
                    .replace("{{", "{")
                    .replace("}}", "}")
            };
            // (file, entry, layer, root, refused value)
            let cases = [
                (
                    format!("[sessions.dev]\n{}\n", set(false)),
                    "dev",
                    "`[sessions.dev]`",
                    "session",
                    false,
                ),
                (
                    format!("[defaults.session]\n{}\n[sessions.dev]\n", set(false)),
                    "dev",
                    "`[defaults.session]`",
                    "session",
                    false,
                ),
                (
                    format!("{TYPES}[boxes.web]\ntype = \"dev\"\n{}\n", set(false)),
                    "web",
                    "`[boxes.web]`",
                    "session",
                    false,
                ),
                (
                    format!("[tasks.lint]\nexec = \"x\"\n{}\n", set(true)),
                    "lint",
                    "`[tasks.lint]`",
                    "task",
                    true,
                ),
                (
                    format!("[defaults]\n{}\n[tasks.lint]\nexec = \"x\"\n", set(true)),
                    "lint",
                    "`[defaults]`",
                    "task",
                    true,
                ),
                (
                    format!(
                        "{TYPES}[boxes.check]\ntype = \"ci\"\nexec = \"x\"\n{}\n",
                        set(true)
                    ),
                    "check",
                    "`[boxes.check]`",
                    "task",
                    true,
                ),
            ];
            for (file, name, layer, root, value) in cases {
                let err = expand_in(&file, name, Layers::default()).expect_err(&file);
                assert_eq!(err.exit_code(), Some(3), "{err}");
                assert!(err.is_in_project_file(), "{err}");
                let (has, fix) = if root == "task" {
                    (task, "false")
                } else {
                    (session, "true")
                };
                assert_eq!(
                    err.to_string(),
                    format!(
                        "{layer} in minimal.toml sets `{key}` to `{value}`, but the entry's \
                         built-in type is `{root}`. {has} `{key}`, or set it to `{fix}`."
                    ),
                    "{file}"
                );
                // The root's own value is accepted.
                let ok = file.replace(&set(value), &set(!value));
                expand_in(&ok, name, Layers::default()).unwrap_or_else(|e| panic!("{ok}: {e}"));
            }
        }
        // A more specific layer's `io` table replaces the lower one whole,
        // so the lower `io.pty_enabled` is not in the expanded spec. It is
        // refused in the layer that set it all the same.
        for (file, name, layer, root, value) in [
            (
                "[defaults.io]\npty_enabled = false\n[sessions.dev.io]\nexec_enabled = true\n",
                "dev",
                "`[defaults]`",
                "session",
                false,
            ),
            (
                "[defaults.task.io]\npty_enabled = true\n\
                 [tasks.lint]\nexec = \"x\"\nio = { exec_enabled = true }\n",
                "lint",
                "`[defaults.task]`",
                "task",
                true,
            ),
        ] {
            let err = expand_in(file, name, Layers::default()).expect_err(file);
            assert!(matches!(err, Error::TerminalExcluded { .. }), "{err:?}");
            let (has, fix) = if root == "task" {
                (task, "false")
            } else {
                (session, "true")
            };
            assert_eq!(
                err.to_string(),
                format!(
                    "{layer} in minimal.toml sets `io.pty_enabled` to `{value}`, but the \
                     entry's built-in type is `{root}`. {has} `io.pty_enabled`, or set it \
                     to `{fix}`."
                ),
                "{file}"
            );
        }
        // A malformed value does not hide a lower excluded one (CodeRabbit
        // on #4067).
        let err = expand_in(
            "[defaults.io]\npty_enabled = false\n\
             [defaults.session.io]\npty_enabled = \"yes\"\n\
             [sessions.dev.io]\nexec_enabled = true\n",
            "dev",
            Layers::default(),
        )
        .expect_err("the lower false is refused");
        assert_eq!(
            err.to_string(),
            format!(
                "`[defaults]` in minimal.toml sets `io.pty_enabled` to `false`, but the \
                 entry's built-in type is `session`. {session} `io.pty_enabled`, or set it \
                 to `true`."
            )
        );
        // A malformed value the fold keeps is refused by its shape.
        let err = expand_in(
            "[sessions.dev.io]\npty_enabled = \"yes\"\n",
            "dev",
            Layers::default(),
        )
        .expect_err("a malformed value is refused");
        assert!(
            matches!(&err, Error::InvalidSpecKey { key, .. } if key == "io.pty_enabled"),
            "{err:?}"
        );
        // A later layer that sets the root's own value overrides.
        expand_in(
            "[defaults.io]\npty_enabled = false\n[sessions.dev.io]\npty_enabled = true\n",
            "dev",
            Layers::default(),
        )
        .expect("the entry's own value overrides");

        // A type's defaults are named as their layer.
        let err = expand_in(
            "[sessions.dev]\n",
            "dev",
            Layers {
                type_defaults: vec![("dev".to_owned(), table("pty_enabled = false"))],
                ..Layers::default()
            },
        )
        .expect_err("a session type's default cannot drop the terminal");
        assert_eq!(
            err.to_string(),
            "the `defaults` table of `[box_types.dev]` sets `pty_enabled` to `false`, but the entry's \
             built-in type is `session`. A session always has a terminal. Remove \
             `pty_enabled`, or set it to `true`."
        );
    }

    // #4038: a key that the architecture's `box.toml` specifies and this
    // release does not implement yet is refused as not supported yet, flat
    // or under its section, in every layer and for every root. A key that
    // another key replaces is not a box setting, with a hint where one
    // exists. A more specific layer's table that replaces a lower one whole
    // does not hide a refused key: it is refused in the layer that set it.
    #[test]
    fn unimplemented_keys_exit3_not_a_box_setting() {
        let not_yet = |key: &str| {
            format!("which this release does not support yet. Remove `{key}` to start the box.")
        };
        let replaced = |hint: &str| format!("which is not a box setting. {hint}");
        let generic = "Remove the key or correct its name.";
        let cases: Vec<(&str, &str, String)> = vec![
            ("volumes = [\"dev\"]", "volumes", not_yet("volumes")),
            (
                "box = { volumes = [\"dev\"] }",
                "box.volumes",
                not_yet("box.volumes"),
            ),
            (
                "file_imports = [{ path = \"a\" }]",
                "file_imports",
                not_yet("file_imports"),
            ),
            (
                "github_imports = [{ repo = \"r\" }]",
                "github_imports",
                not_yet("github_imports"),
            ),
            (
                "nesting = { allowed = true }",
                "nesting",
                not_yet("nesting"),
            ),
            (
                "github_token_mode = \"user\"",
                "github_token_mode",
                not_yet("github_token_mode"),
            ),
            ("otel = { enabled = true }", "otel", not_yet("otel")),
            ("machine = { cpus = 2 }", "machine", not_yet("machine")),
            ("on_oom = \"kill\"", "on_oom", not_yet("on_oom")),
            (
                "execution = { on_oom = \"kill\" }",
                "execution.on_oom",
                not_yet("execution.on_oom"),
            ),
            ("restart = \"never\"", "restart", not_yet("restart")),
            (
                "execution = { restart = \"never\" }",
                "execution.restart",
                not_yet("execution.restart"),
            ),
            (
                "params = { mode = { default = \"x\" } }",
                "params",
                not_yet("params"),
            ),
            (
                "install = { raw_packages = [\"a\"] }",
                "install.raw_packages",
                not_yet("install.raw_packages"),
            ),
            (
                "io = { stdin_mimetype = \"text/plain\" }",
                "io.stdin_mimetype",
                not_yet("io.stdin_mimetype"),
            ),
            (
                "io = { stdout_mimetype = \"text/plain\" }",
                "io.stdout_mimetype",
                not_yet("io.stdout_mimetype"),
            ),
            (
                "io = { stderr_mimetype = \"text/plain\" }",
                "io.stderr_mimetype",
                not_yet("io.stderr_mimetype"),
            ),
            (
                "profile = \"dev\"",
                "profile",
                replaced(
                    "Profiles were removed. Remove `profile`, and list the packages \
                     the box needs in `packages` of the same table.",
                ),
            ),
            (
                "install = { packages = [\"git\"] }",
                "install.packages",
                replaced(
                    "An entry's packages are its `packages` key. Move the list to \
                     `packages` in the same table.",
                ),
            ),
            (
                "box = { type = \"session\" }",
                "box.type",
                replaced(
                    "An entry's Box Type is its `type` key. Move the value to `type` \
                     in the same table.",
                ),
            ),
            ("loadouts = [\"ed\"]", "loadouts", replaced(generic)),
            (
                "execution = { exec = \"x\" }",
                "execution.exec",
                replaced(
                    "A task entry's command is its `exec` key. Move the value to \
                     `exec` in the same table.",
                ),
            ),
        ];
        for (setting, key, tail) in &cases {
            for (file, name, layer) in [
                (
                    format!("[sessions.dev]\n{setting}\n"),
                    "dev",
                    "[sessions.dev]",
                ),
                (
                    format!("[tasks.lint]\nexec = \"x\"\n{setting}\n"),
                    "lint",
                    "[tasks.lint]",
                ),
                (
                    format!("[defaults]\n{setting}\n[sessions.dev]\n"),
                    "dev",
                    "[defaults]",
                ),
                (
                    format!("[defaults.task]\n{setting}\n[tasks.lint]\nexec = \"x\"\n"),
                    "lint",
                    "[defaults.task]",
                ),
            ] {
                let err = expand_in(&file, name, Layers::default()).expect_err(&file);
                assert_eq!(err.exit_code(), Some(3), "{err}");
                assert_eq!(
                    err.to_string(),
                    format!("`{layer}` in minimal.toml sets `{key}`, {tail}"),
                    "{file}"
                );
            }
        }
        for (file, name, layer, key, tail) in [
            (
                "[defaults.execution]\nrestart = \"always\"\n\
                 [sessions.dev.execution]\ntimeout = \"1h\"\n",
                "dev",
                "[defaults]",
                "execution.restart",
                not_yet("execution.restart"),
            ),
            (
                "[defaults.session.box]\nloadout_mode = \"open\"\nvolumes = [\"dev\"]\n\
                 [sessions.dev.box]\nname = \"web\"\n",
                "dev",
                "[defaults.session]",
                "box.volumes",
                not_yet("box.volumes"),
            ),
            (
                "[defaults.task.io]\nstdin_mimetype = \"text/plain\"\n\
                 [tasks.lint]\nexec = \"x\"\nio = { exec_enabled = true }\n",
                "lint",
                "[defaults.task]",
                "io.stdin_mimetype",
                not_yet("io.stdin_mimetype"),
            ),
            (
                "[defaults.execution]\nexec = \"x\"\n\
                 [tasks.lint]\nexec = \"x\"\nexecution = { timeout = 5 }\n",
                "lint",
                "[defaults]",
                "execution.exec",
                replaced(
                    "A task entry's command is its `exec` key. Move the value to \
                     `exec` in the same table.",
                ),
            ),
        ] {
            let err = expand_in(file, name, Layers::default()).expect_err(file);
            assert_eq!(err.exit_code(), Some(3), "{err}");
            assert_eq!(
                err.to_string(),
                format!("`{layer}` in minimal.toml sets `{key}`, {tail}"),
                "{file}"
            );
        }
        // A supported key that a more specific table replaces still does.
        let e = expand_in(
            "[defaults.execution]\ntimeout = \"2h\"\n\
             [sessions.dev.execution]\nhooks_on_resume = true\n",
            "dev",
            Layers::default(),
        )
        .expect("a replaced supported key expands");
        assert_eq!(
            e.spec["execution"],
            toml::Value::Table(table("hooks_on_resume = true"))
        );
        // `upstream` is the top-level `[upstream]` table's alone.
        let err = expand_in(
            "[defaults]\nupstream = { commit = \"abc\" }\n[sessions.dev]\n",
            "dev",
            Layers::default(),
        )
        .expect_err("a layer cannot set the registry pin");
        assert_eq!(
            err.to_string(),
            "`[defaults]` in minimal.toml sets `upstream`, which is not a box \
             setting. Remove the key or correct its name."
        );
    }

    // BOX-065: a project's client sections are left out of the spec and
    // listed for the caller to warn, never refused.
    #[test]
    fn invalid_key_exit3_names_key_and_layer_ignores_client_sections() {
        let e = expand_in(
            "[sessions.dev]\npackages = [\"git\"]\n\
             [sessions.dev.secret-store-rules]\ngithub = { upstream = \"x\" }\n",
            "dev",
            Layers::default(),
        )
        .expect("a client section is ignored, not refused");
        let bytes = e.spec_bytes().expect("writes");
        assert!(!bytes.contains("secret-store-rules"), "{bytes}");
        assert!(!e.report.values.contains_key("secret-store-rules"));
        assert_eq!(
            e.ignored_sections,
            vec![("secret-store-rules".to_owned(), Origin::of(Layer::Entry))]
        );
    }

    // BOX-161: the report names the layer of every value, and the type for
    // a type's defaults. The spec bytes carry none of it.
    #[test]
    fn expansion_reports_layer_and_type_per_value_outside_spec_bytes() {
        let layers = Layers {
            upstream: table("commit = \"abc123\""),
            type_defaults: vec![
                (
                    "session".to_owned(),
                    crate::box_types::builtin_defaults("session"),
                ),
                ("session".to_owned(), table("lifetime = \"until_complete\"")),
                (
                    "rust-dev".to_owned(),
                    table("packages = [\"rust\"]\ntimeout = \"9h\""),
                ),
            ],
            ..example_layers()
        };
        let e = expand_in(EXAMPLE, "dev", layers).expect("expands");
        let report = &e.report.values;

        let spec_keys: BTreeSet<&String> = e.spec.keys().collect();
        let report_keys: BTreeSet<&String> = report.keys().collect();
        assert_eq!(spec_keys, report_keys);

        let value = |k: &str| match &report[k] {
            ValueOrigin::Value(o) => o.clone(),
            other => panic!("{k} is a list: {other:?}"),
        };
        assert_eq!(value("upstream"), Origin::of(Layer::Upstream));
        assert_eq!(value("lifetime"), Origin::type_defaults("session"));
        assert_eq!(value("execution"), Origin::of(Layer::DefaultsType));
        assert_eq!(value("network"), Origin::of(Layer::Entry));
        assert_eq!(value("pty_enabled"), Origin::of(Layer::Entry));
        assert_eq!(value("timeout"), Origin::of(Layer::Overrides));
        assert_eq!(value("type"), Origin::of(Layer::Entry));

        // A list has one origin per item, in the list's order.
        assert_eq!(
            strings(e.spec.get("packages")),
            ["rust", "git", "ripgrep", "helix", "fish", "zellij"]
        );
        assert_eq!(
            report["packages"],
            ValueOrigin::List(vec![
                Origin::type_defaults("rust-dev"),
                Origin::of(Layer::Defaults),
                Origin::of(Layer::Defaults),
                Origin::of(Layer::DefaultsType),
                Origin::of(Layer::Entry),
                Origin::loadout("l"),
            ])
        );

        // The bytes are the spec alone: nothing of the report is in them.
        let bytes = e.spec_bytes().expect("writes");
        let only_spec = Expansion {
            spec: e.spec.clone(),
            report: ExpansionReport::default(),
            ignored_sections: Vec::new(),
            derived_grants: Vec::new(),
            loadout_network: Vec::new(),
            loadout_services: Vec::new(),
        };
        assert_eq!(bytes, only_spec.spec_bytes().expect("writes"));
        for word in [
            "rust-dev",
            "Upstream",
            "TypeDefaults",
            "Loadouts",
            "Overrides",
            "layer",
        ] {
            assert!(!bytes.contains(word), "{word} in {bytes}");
        }
    }

    /// The built-in root of a type, for the implicit default tests: each
    /// built-in type is its own root, and `rust-dev` has the root `session`.
    fn test_root(t: &str) -> Option<&'static str> {
        BUILTIN_BOX_TYPES
            .into_iter()
            .find(|b| *b == t)
            .or((t == "rust-dev").then_some("session"))
    }

    /// The implicit default entry of `file`, if the file needs one.
    fn implicit_in(file: &str) -> Option<BoxEntry> {
        let entries = read_entries(file.as_bytes()).expect("entries read");
        implicit_default_entry(&entries, test_root)
    }

    // BOX-165: a project with no session entry expands an implicit
    // `[sessions.default]` from its other layers, with no entry layer.
    #[test]
    fn no_session_entry_expands_implicit_default_session() {
        let file = r#"
            [defaults]
            packages = ["git"]
            timeout = "2h"

            [defaults.session]
            packages = ["fish"]
            pty_enabled = true

            [defaults.task]
            timeout = "5m"

            [tasks.test]
            exec = ["cargo", "test"]

            [boxes.ci]
            type = "build"
        "#;
        let entry = implicit_in(file).expect("an implicit default entry");
        assert_eq!(entry.name, DEFAULT_ENTRY_NAME);
        assert_eq!(entry.table, EntryTable::Sessions);
        assert_eq!(entry.box_type.as_deref(), Some("session"));
        assert!(entry.body.is_empty(), "{:?}", entry.body);
        assert!(entry.implicit);

        let doc = table(file);
        let defaults = doc["defaults"].as_table().expect("a table");
        let layers = Layers {
            upstream: table("commit = \"abc123\""),
            type_defaults: vec![("session".to_owned(), table("lifetime = \"until_complete\""))],
            ..Layers::default()
        }
        .with_file_defaults(defaults, entry.box_type.as_deref(), &BTreeSet::new());
        let e = expand(&entry, &layers).expect("expands");

        assert_eq!(strings(e.spec.get("packages")), ["git", "fish"]);
        assert_eq!(e.spec["timeout"].as_str(), Some("2h"));
        assert_eq!(e.spec["pty_enabled"].as_bool(), Some(true));
        assert_eq!(e.spec["lifetime"].as_str(), Some("until_complete"));
        assert!(e.spec.contains_key("upstream"));
        assert!(!e.spec.contains_key("exec"), "{:?}", e.spec);
        // No value comes from an entry layer.
        for (key, origin) in &e.report.values {
            let origins = match origin {
                ValueOrigin::Value(o) => vec![o],
                ValueOrigin::List(items) => items.iter().collect(),
            };
            assert!(
                origins.iter().all(|o| o.layer != Layer::Entry),
                "{key}: {origin:?}"
            );
        }

        // A project with no minimal.toml has no entries, and gets one too.
        let none = implicit_default_entry(&[], test_root).expect("an implicit entry");
        assert_eq!(none, entry);
        let e = expand(&none, &Layers::default()).expect("expands");
        assert!(e.spec.is_empty(), "{:?}", e.spec);
        assert!(e.report.implicit);

        // A session entry, direct or through a type rooted at `session`,
        // means no implicit entry.
        for file in [
            "[sessions.dev]\n",
            "[boxes.dev]\ntype = \"session\"\n",
            "[boxes.dev]\ntype = \"rust-dev\"\n",
            "[sessions.default]\n",
        ] {
            assert_eq!(implicit_in(file), None, "{file}");
        }
    }

    // BOX-165: an entry named `default` whose type is not rooted at
    // `session` blocks the implicit default.
    #[test]
    fn non_session_default_entry_blocks_implicit_default() {
        for file in [
            "[tasks.default]\nexec = [\"true\"]\n",
            "[boxes.default]\ntype = \"build\"\n",
            "[boxes.default]\ntype = \"unknown-type\"\n",
            "[boxes.default]\n",
            "[agents.default]\n",
        ] {
            assert_eq!(implicit_in(file), None, "{file}");
        }
        // Another name with the same type does not block it.
        assert!(implicit_in("[tasks.other]\n").is_some());
    }

    // BOX-161: the report of the implicit default entry marks it implicit,
    // and the report of a declared entry does not.
    #[test]
    fn implicit_default_entry_reported_as_implicit() {
        let file = "[defaults.session]\npty_enabled = true\n";
        let entry = implicit_in(file).expect("an implicit default entry");
        let layers = Layers::default().with_file_defaults(
            table(file)["defaults"].as_table().expect("a table"),
            Some("session"),
            &BTreeSet::new(),
        );
        let implicit = expand(&entry, &layers).expect("expands");
        assert!(implicit.report.implicit);
        assert_eq!(
            implicit.report.values["pty_enabled"],
            ValueOrigin::Value(Origin::of(Layer::DefaultsType))
        );

        // The mark is beside the spec, never in its bytes.
        let bytes = implicit.spec_bytes().expect("writes");
        assert!(!bytes.contains("implicit"), "{bytes}");

        let declared = expand_in(
            "[sessions.default]\n[defaults.session]\npty_enabled = true\n",
            "default",
            Layers::default(),
        )
        .expect("expands");
        assert!(!declared.report.implicit);
    }

    /// Expands entry `name` of `file` as a client does: resolves its type
    /// against the file's `[box_types]`, then folds the type chain's
    /// defaults and the file's `[defaults]` under the entry.
    fn expand_typed(file: &str, name: &str) -> Result<Result<Expansion, Error>, BoxTypeError> {
        expand_typed_with(file, name, toml::Table::new())
    }

    /// [`expand_typed`], with `loadouts` as the selected loadouts' layer.
    fn expand_typed_with(
        file: &str,
        name: &str,
        loadouts: toml::Table,
    ) -> Result<Result<Expansion, Error>, BoxTypeError> {
        let doc = table(file);
        let types = BoxTypes::from_file(&doc)?;
        let entries = read_entries(file.as_bytes()).expect("entries read");
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("entry {name} read"));
        let resolved = expandable_type(entry, &types)?;
        let project_types = types.project().keys().cloned().collect();
        let defaults = doc
            .get("defaults")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        let layers = Layers {
            type_defaults: resolved.defaults,
            type_constraints: resolved.constraints,
            loadouts: one(loadouts),
            ..Layers::default()
        }
        .with_file_defaults(&defaults, entry.box_type.as_deref(), &project_types);
        Ok(expand(entry, &layers))
    }

    /// The entry `name` of `file` and its layers, as [`expand_typed_with`]
    /// builds them, with the type chain's constraints. `with` then sets
    /// the loadout fields a test needs.
    fn typed_layers(file: &str, name: &str, with: impl FnOnce(&mut Layers)) -> (BoxEntry, Layers) {
        let doc = table(file);
        let types = BoxTypes::from_file(&doc).expect("the types resolve");
        let entry = read_entries(file.as_bytes())
            .expect("entries read")
            .into_iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("entry {name} read"));
        let resolved = expandable_type(&entry, &types).expect("the type resolves");
        let project_types = types.project().keys().cloned().collect();
        let defaults = doc
            .get("defaults")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        let mut layers = Layers {
            type_defaults: resolved.defaults,
            type_constraints: resolved.constraints,
            ..Layers::default()
        }
        .with_file_defaults(&defaults, entry.box_type.as_deref(), &project_types);
        with(&mut layers);
        (entry, layers)
    }

    const TYPED_FILE: &str = r#"
        [defaults]
        packages = ["git"]

        [box_types.ci]
        extends = "task"
        defaults = { timeout = "10m", packages = ["make"] }

        [box_types.ci-rust]
        extends = "ci"
        defaults = { packages = ["rust"] }

        [box_types.helper]
        extends = "agent"

        [box_types.web]
        extends = "service"

        [defaults.ci-rust]
        pty_enabled = false

        [sessions.dev]
        pty_enabled = true

        [tasks.lint]
        timeout = "1m"

        [boxes.check]
        type = "ci-rust"

        [boxes.bad]
        type = "ci"
        not_a_setting = 1

        [agents.bot]

        [services.api]

        [boxes.builder]
        type = "build"

        [boxes.image]
        type = "container-build"

        [boxes.assistant]
        type = "helper"

        [boxes.frontend]
        type = "web"

        [boxes.plain-agent]
        type = "agent"
    "#;

    // BOX-063: entries whose type, or whose type's built-in root, is
    // `session` or `task` expand, and their keys are validated.
    #[test]
    fn session_and_task_entries_expand_and_validate() {
        let dev = expand_typed(TYPED_FILE, "dev")
            .expect("resolves")
            .expect("expands");
        assert_eq!(dev.spec["type"].as_str(), Some("session"));
        assert_eq!(dev.spec["pty_enabled"].as_bool(), Some(true));
        assert_eq!(strings(dev.spec.get("packages")), ["git"]);

        let lint = expand_typed(TYPED_FILE, "lint")
            .expect("resolves")
            .expect("expands");
        assert_eq!(lint.spec["timeout"].as_str(), Some("1m"));

        // A type that extends `task` through `ci`: the chain's defaults,
        // root first, then `[defaults]`, `[defaults.ci-rust]` and the entry.
        let check = expand_typed(TYPED_FILE, "check")
            .expect("resolves")
            .expect("expands");
        assert_eq!(check.spec["type"].as_str(), Some("ci-rust"));
        assert_eq!(check.spec["timeout"].as_str(), Some("10m"));
        assert_eq!(check.spec["pty_enabled"].as_bool(), Some(false));
        assert_eq!(strings(check.spec.get("packages")), ["make", "rust", "git"]);
        assert_eq!(
            check.report.values["timeout"],
            ValueOrigin::Value(Origin::type_defaults("ci"))
        );

        // Validation still runs on an entry of a type rooted at `task`.
        let err = expand_typed(TYPED_FILE, "bad")
            .expect("resolves")
            .expect_err("an unknown key fails");
        assert_eq!(err.exit_code(), Some(3), "{err}");
        assert!(err.to_string().contains("not_a_setting"), "{err}");

        // An entry type that no table defines fails with exit 3.
        let err = expand_typed("[boxes.x]\ntype = \"nope\"\n", "x").expect_err("fails");
        assert_eq!(err.exit_code(), 3);
        assert_eq!(
            err.to_string(),
            "`[boxes.x]` has the type `nope`, which is not a built-in type and not in `[box_types]`."
        );
        // An entry with no type has the built-in type `box`, which adds no
        // constraints and the one default `loadout_mode = "open"` (BOX-046,
        // BOX-063, BOX-168).
        let bare = expand_typed("[boxes.x]\nbash = \"true\"\n", "x")
            .expect("resolves")
            .expect("expands");
        assert_eq!(bare.spec["type"].as_str(), Some("box"));
        assert_eq!(bare.spec.get("pty_enabled"), None);
        assert_eq!(bare.spec["loadout_mode"].as_str(), Some("open"));
    }

    // BOX-160: the facts a start or a run admits come from the last layer
    // that sets each one, else a type's one admitted value, else no
    // terminal; the run command is the entry's own action key.
    #[test]
    fn verb_facts_reads_layers_constraint_and_run_key() {
        use crate::spec::{Lifetime, VerbAttributes};
        let facts = |file: &str, name: &str| {
            let doc = table(file);
            let types = BoxTypes::from_file(&doc).expect("types");
            let entries = read_entries(file.as_bytes()).expect("entries read");
            let entry = entries.iter().find(|e| e.name == name).expect("entry");
            let resolved = expandable_type(entry, &types).expect("resolves");
            let defaults = doc
                .get("defaults")
                .and_then(toml::Value::as_table)
                .cloned()
                .unwrap_or_default();
            let layers = Layers {
                type_defaults: resolved.defaults,
                type_constraints: resolved.constraints,
                defaults,
                ..Layers::default()
            };
            verb_facts(entry, &layers)
        };

        let shell = facts(
            "[boxes.shell]\npty_enabled = true\nlifetime = \"until_stopped\"\n",
            "shell",
        )
        .expect("facts");
        assert_eq!(
            shell.attributes,
            VerbAttributes {
                pty_enabled: Some(true),
                runs_command: false,
                lifetime: Lifetime::UntilStopped,
            }
        );
        assert_eq!(
            shell.pty,
            PtySource::Layer("`[boxes.shell]` in minimal.toml".to_owned())
        );
        assert_eq!(
            shell.lifetime_layer.as_deref(),
            Some("`[boxes.shell]` in minimal.toml")
        );

        let job = facts(
            "[defaults]\nio = { pty_enabled = false }\n[boxes.job]\nbash = \"echo hi\"\n",
            "job",
        )
        .expect("facts");
        assert_eq!(job.run_key, Some("bash"));
        assert!(job.attributes.runs_command);
        assert_eq!(job.attributes.pty_enabled, Some(false));
        assert_eq!(
            job.pty,
            PtySource::Layer("`[defaults]` in minimal.toml".to_owned())
        );
        assert_eq!(job.lifetime_layer, None);
        assert_eq!(job.attributes.lifetime, Lifetime::UntilComplete);

        let dev = facts("[sessions.dev]\n", "dev").expect("facts");
        assert_eq!(dev.attributes.pty_enabled, Some(true));
        assert_eq!(dev.pty, PtySource::Type("session".to_owned()));
        assert_eq!(dev.pty_type.as_deref(), Some("session"));

        let bare = facts("[boxes.bare]\n", "bare").expect("facts");
        assert_eq!(bare.attributes.pty_enabled, Some(false));
        assert_eq!(bare.pty, PtySource::Unset);
        assert_eq!(bare.pty_type, None);
        assert_eq!(bare.run_key, None);

        // A root's own constraint refuses first, exit 3.
        let err = facts("[sessions.dev]\npty_enabled = false\n", "dev").expect_err("excluded");
        assert_eq!(err.exit_code(), Some(3), "{err}");

        // A later layer's `[box]` or `[io]` table replaces an earlier one
        // whole, so a key it lacks is unset, as in the expanded spec.
        let job = facts(
            "[defaults]\nbox = { lifetime = \"until_stopped\" }\n\
             [boxes.job]\nbash = \"true\"\nbox = { name = \"worker\" }\n",
            "job",
        )
        .expect("facts");
        assert_eq!(job.attributes.lifetime, Lifetime::UntilComplete);
        assert_eq!(job.lifetime_layer, None);
        let shell = facts(
            "[defaults]\nio = { pty_enabled = true }\n\
             [boxes.shell]\nio = { exec_enabled = true }\n",
            "shell",
        )
        .expect("facts");
        assert_eq!(shell.attributes.pty_enabled, Some(false));
        assert_eq!(shell.pty, PtySource::Unset);
        // A lifetime the fold keeps still counts, from the layer that set it.
        let kept = facts(
            "[defaults]\nbox = { lifetime = \"until_stopped\" }\n[boxes.job]\nbash = \"true\"\n",
            "job",
        )
        .expect("facts");
        assert_eq!(kept.attributes.lifetime, Lifetime::UntilStopped);
        assert_eq!(
            kept.lifetime_layer.as_deref(),
            Some("`[defaults]` in minimal.toml")
        );
        // Of the two forms, the one a later layer set wins.
        let later = facts(
            "[defaults]\nlifetime = \"until_stopped\"\n\
             [boxes.job]\nbash = \"true\"\nbox = { lifetime = \"until_complete\" }\n",
            "job",
        )
        .expect("facts");
        assert_eq!(later.attributes.lifetime, Lifetime::UntilComplete);
    }

    // A `pty_enabled` that is not a bool is the expansion's shape error,
    // exit 3, naming the key as the layer writes it, not an unset terminal.
    #[test]
    fn verb_facts_refuses_a_pty_enabled_that_is_not_a_bool() {
        let facts = |file: &str| {
            let entries = read_entries(file.as_bytes()).expect("entries read");
            let entry = entries.iter().find(|e| e.name == "dev").expect("entry");
            let defaults = table(file)
                .get("defaults")
                .and_then(toml::Value::as_table)
                .cloned()
                .unwrap_or_default();
            verb_facts(
                entry,
                &Layers {
                    defaults,
                    ..Layers::default()
                },
            )
        };
        let err = facts("[boxes.dev]\npty_enabled = \"true\"\n").expect_err("a string");
        assert_eq!(err.exit_code(), Some(3), "{err}");
        assert_eq!(
            err.to_string(),
            "`[boxes.dev]` in minimal.toml sets `pty_enabled` to a string, but `pty_enabled` \
             takes true or false. Fix the value."
        );
        let err =
            facts("[defaults]\nio = { pty_enabled = 1 }\n[boxes.dev]\n").expect_err("an integer");
        assert!(
            matches!(&err, Error::InvalidSpecKey { key, .. } if key == "io.pty_enabled"),
            "{err:?}"
        );
        // A later layer's bool supersedes a malformed lower one.
        let ok = facts("[defaults]\npty_enabled = \"yes\"\n[boxes.dev]\npty_enabled = true\n")
            .expect("the entry's own bool wins");
        assert_eq!(ok.attributes.pty_enabled, Some(true));
    }

    // BOX-063: an entry of `agent`, `service`, `build` or `container-build`,
    // directly or as the built-in root of its type, or from `[agents.*]` or
    // `[services.*]`, is refused with exit 3 naming the type and the epic.
    // The file's other entries stay usable.
    #[test]
    fn other_builtin_type_entry_refused_exit3_other_entries_usable() {
        for (name, header, box_type, root) in [
            ("bot", "[agents.bot]", "agent", "agent"),
            ("api", "[services.api]", "service", "service"),
            ("builder", "[boxes.builder]", "build", "build"),
            (
                "image",
                "[boxes.image]",
                "container-build",
                "container-build",
            ),
            ("assistant", "[boxes.assistant]", "helper", "agent"),
            ("frontend", "[boxes.frontend]", "web", "service"),
            ("plain-agent", "[boxes.plain-agent]", "agent", "agent"),
        ] {
            let err = expand_typed(TYPED_FILE, name).expect_err(name);
            assert_eq!(err.exit_code(), 3, "{name}");
            assert!(
                matches!(&err, BoxTypeError::Unsupported { root: r, .. } if *r == root),
                "{name}: {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.starts_with(&format!("`{header}` has the type `{box_type}`")),
                "{msg}"
            );
            assert!(
                msg.to_lowercase()
                    .contains(&format!("a box of type `{root}`")),
                "{msg}"
            );
            // A build box is min's to make. Every other root is not
            // supported yet, and the text names no tracker a user cannot
            // act on.
            assert_eq!(
                msg.contains("is not supported yet"),
                root != "build",
                "{msg}"
            );
            assert!(!msg.contains("gominimal/inbox"), "{msg}");
        }
        assert_eq!(
            expand_typed(TYPED_FILE, "builder")
                .expect_err("refused")
                .to_string(),
            "`[boxes.builder]` has the type `build`. \
             min makes a box of type `build` for each package build, \
             and never from an entry in minimal.toml. \
             The other entries of minimal.toml are not affected."
        );
        assert_eq!(
            expand_typed(TYPED_FILE, "assistant")
                .expect_err("refused")
                .to_string(),
            "`[boxes.assistant]` has the type `helper`, which extends `agent`. \
             A box of type `agent` is not supported yet. \
             The other entries of minimal.toml are not affected."
        );

        // The refused entries leave the session and task entries usable.
        for name in ["dev", "lint", "check"] {
            expand_typed(TYPED_FILE, name)
                .unwrap_or_else(|e| panic!("{name}: {e}"))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    /// Expands entry `name` of `file` as a client does, with `overrides` and
    /// `loadouts` as the last two layers, then checks the type's
    /// constraints last (BOX-061). Returns the expansion with and without
    /// the check.
    fn expand_checked(
        file: &str,
        name: &str,
        loadouts: &str,
        overrides: &str,
    ) -> (Expansion, Result<(), BoxTypeError>) {
        let doc = table(file);
        let types = BoxTypes::from_file(&doc).expect("the types resolve");
        let entries = read_entries(file.as_bytes()).expect("entries read");
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("entry {name} read"));
        let resolved = expandable_type(entry, &types).expect("expandable");
        let project_types = types.project().keys().cloned().collect();
        let defaults = doc
            .get("defaults")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        let layers = Layers {
            type_defaults: resolved.defaults.clone(),
            loadouts: one(table(loadouts)),
            overrides: table(overrides),
            ..Layers::default()
        }
        .with_file_defaults(&defaults, entry.box_type.as_deref(), &project_types);
        let expansion = expand(entry, &layers).expect("expands");
        let checked = check_constraints(entry, &expansion, &resolved);
        (expansion, checked)
    }

    const CONSTRAINED_FILE: &str = r#"
        [box_types.ci]
        extends = "task"
        defaults = { packages = ["git"] }
        constraints = { exec_enabled = false, state_key = ["never", "on-failure"], network = { mode = "none" } }

        [box_types.ci-small]
        extends = "ci"
        constraints = { packages = ["git", "make"], state_key = "never", lifetime = "until_complete" }

        [defaults.ci]
        state_key = "always"

        [boxes.ok]
        type = "ci-small"
        packages = ["make"]
        state_key = "never"
        network = { mode = "none" }

        [boxes.pty]
        type = "ci"
        exec_enabled = true

        [boxes.from-defaults]
        type = "ci"

        [boxes.extra]
        type = "ci-small"
        state_key = "never"
        packages = ["curl"]

        [boxes.small-always]
        type = "ci-small"
        state_key = "always"
    "#;

    // BOX-061: the expanded spec is checked against the type's constraints
    // after the override layer. A value outside them fails with exit 3
    // naming the type, the key and the layer that set it.
    #[test]
    fn expanded_spec_violating_constraint_exit3_names_type_and_layer() {
        let (_, checked) = expand_checked(CONSTRAINED_FILE, "ok", "", "");
        checked.expect("a spec inside every constraint is accepted");

        // The entry's own table.
        let (_, checked) = expand_checked(CONSTRAINED_FILE, "pty", "", "");
        let err = checked.expect_err("exec_enabled = true is outside the type");
        assert_eq!(err.exit_code(), 3);
        assert_eq!(
            err.to_string(),
            "`[boxes.pty]` in minimal.toml sets `exec_enabled` to `true`. \
             `[box_types.ci]` allows only `false` for `exec_enabled`. Change the value."
        );

        // `[defaults.<type>]`.
        let (_, checked) = expand_checked(CONSTRAINED_FILE, "from-defaults", "", "");
        assert_eq!(
            checked.expect_err("state_key = always").to_string(),
            "`[defaults.ci]` in minimal.toml sets `state_key` to `\"always\"`. \
             `[box_types.ci]` allows only `\"never\"` or `\"on-failure\"` for `state_key`. \
             Change the value."
        );

        // A list item: the layer that added it, here the entry.
        let (_, checked) = expand_checked(CONSTRAINED_FILE, "extra", "", "");
        assert_eq!(
            checked.expect_err("curl is outside the list").to_string(),
            "`[boxes.extra]` in minimal.toml adds `\"curl\"` to `packages`. \
             `[box_types.ci-small]` allows only `\"git\"` or `\"make\"` in `packages`. \
             Change the value."
        );

        // The error names the type whose table holds the failing
        // constraint. A derived type narrows its parent, so its own
        // constraint is checked first.
        let (_, checked) = expand_checked(CONSTRAINED_FILE, "small-always", "", "");
        assert_eq!(
            checked.expect_err("state_key = always").to_string(),
            "`[boxes.small-always]` in minimal.toml sets `state_key` to `\"always\"`. \
             `[box_types.ci-small]` allows only `\"never\"` for `state_key`. \
             Change the value."
        );

        // A nested key names its path, and the parent type that constrains it.
        let (_, checked) =
            expand_checked(CONSTRAINED_FILE, "ok", "", "network = { mode = \"open\" }");
        let err = checked.expect_err("network.mode = open");
        assert_eq!(
            err.to_string(),
            "a command-line flag sets `network.mode` to `\"open\"`. \
             `[box_types.ci]` allows only `\"none\"` for `network.mode`. \
             Change the value."
        );

        // The check runs after the override layer: an override can break a
        // constraint, and an override can repair a value an earlier layer
        // set.
        let (_, checked) = expand_checked(CONSTRAINED_FILE, "ok", "", "exec_enabled = true");
        let msg = checked.expect_err("override breaks").to_string();
        assert!(
            msg.starts_with("a command-line flag sets `exec_enabled`"),
            "{msg}"
        );
        let (_, checked) = expand_checked(
            CONSTRAINED_FILE,
            "from-defaults",
            "",
            "state_key = \"never\"",
        );
        checked.expect("the override sets an allowed value last");

        // A selected loadout is named as its layer. A `task`-rooted entry
        // is sealed, so this one opens itself to its loadouts.
        let open = format!(
            "{CONSTRAINED_FILE}\n[boxes.ok-open]\ntype = \"ci-small\"\nloadout_mode = \"open\"\n"
        );
        let (_, checked) = expand_checked(&open, "ok-open", "packages = [\"jq\"]", "");
        let msg = checked.expect_err("loadout adds jq").to_string();
        assert!(
            msg.starts_with("the loadout `l` adds `\"jq\"` to `packages`"),
            "{msg}"
        );

        // A setting under its section is checked as the flat key is.
        for (setting, key, value, allowed) in [
            (
                "box = { lifetime = \"until_stopped\" }",
                "box.lifetime",
                "\"until_stopped\"",
                "`[box_types.ci-small]` allows only `\"until_complete\"`",
            ),
            (
                "io = { exec_enabled = true }",
                "io.exec_enabled",
                "true",
                "`[box_types.ci]` allows only `false`",
            ),
        ] {
            let file = format!("{CONSTRAINED_FILE}\n[boxes.x]\ntype = \"ci-small\"\n{setting}\n");
            let (_, checked) = expand_checked(&file, "x", "", "");
            let err = checked.expect_err(setting);
            assert!(
                matches!(err, BoxTypeError::ConstraintBroken { .. }),
                "{err:?}"
            );
            assert_eq!(
                err.to_string(),
                format!(
                    "`[boxes.x]` in minimal.toml sets `{key}` to `{value}`. \
                     {allowed} for `{key}`. Change the value."
                )
            );
        }

        // A constraint written under its section checks the flat key too.
        let file = r#"
            [box_types.ci-io]
            extends = "task"
            constraints = { io = { exec_enabled = false }, box = { lifetime = "until_complete" } }

            [boxes.x]
            type = "ci-io"
            exec_enabled = true
        "#;
        let (_, checked) = expand_checked(file, "x", "", "");
        assert_eq!(
            checked.expect_err("flat exec_enabled").to_string(),
            "`[boxes.x]` in minimal.toml sets `exec_enabled` to `true`. \
             `[box_types.ci-io]` allows only `false` for `exec_enabled`. Change the value."
        );
        let (_, checked) = expand_checked(
            file,
            "x",
            "",
            "exec_enabled = false\nlifetime = \"until_stopped\"",
        );
        assert_eq!(
            checked.expect_err("flat lifetime").to_string(),
            "a command-line flag sets `lifetime` to `\"until_stopped\"`. \
             `[box_types.ci-io]` allows only `\"until_complete\"` for `lifetime`. \
             Change the value."
        );
    }

    /// A value for one constrained key, from a small domain.
    fn small_value() -> impl Strategy<Value = toml::Value> {
        prop::sample::select(vec!["a", "b", "c"]).prop_map(|s| toml::Value::String(s.to_owned()))
    }

    /// A constraint: one value, or a list of values.
    fn small_constraint() -> impl Strategy<Value = toml::Value> {
        prop_oneof![
            small_value(),
            prop::collection::vec(small_value(), 0..3).prop_map(toml::Value::Array),
        ]
    }

    proptest! {
        // BOX-061 property: whichever layer sets the value, an expanded
        // spec outside the type's constraint is rejected, and one inside
        // every constraint is accepted.
        #[test]
        fn expanded_spec_violating_constraint_exit3_names_type_and_layer_property(
            constraint in small_constraint(),
            outer in small_constraint(),
            layer_values in prop::collection::vec(prop::option::of(small_value()), 4),
        ) {
            let mut file = format!(
                "[box_types.outer]\nextends = \"session\"\nconstraints = {{ state_key = {outer} }}\n\
                 [box_types.inner]\nextends = \"outer\"\nconstraints = {{ state_key = {constraint} }}\n"
            );
            let set = |v: &Option<toml::Value>| {
                v.as_ref().map(|v| format!("state_key = {v}\n")).unwrap_or_default()
            };
            file.push_str(&format!("[defaults.inner]\n{}", set(&layer_values[0])));
            file.push_str(&format!("[boxes.dev]\ntype = \"inner\"\n{}", set(&layer_values[1])));
            // A derived type that loosens fails to resolve; that is BOX-156.
            let doc = table(&file);
            prop_assume!(BoxTypes::from_file(&doc).is_ok());
            let (expansion, checked) =
                expand_checked(&file, "dev", &set(&layer_values[2]), &set(&layer_values[3]));
            let inside = expansion.spec.get("state_key").is_none_or(|v| {
                crate::box_types::admitted(&constraint).contains(v)
                    && crate::box_types::admitted(&outer).contains(v)
            });
            prop_assert_eq!(checked.is_ok(), inside);
            if let Err(err) = checked {
                prop_assert_eq!(err.exit_code(), 3);
                let msg = err.to_string();
                let layer = layer_values.iter().rposition(Option::is_some).expect("set");
                let words = [
                    "`[defaults.inner]` in minimal.toml",
                    "`[boxes.dev]` in minimal.toml",
                    "the loadout `l`",
                    "a command-line flag",
                ][layer];
                prop_assert!(msg.starts_with(&format!("{words} sets `state_key`")), "{}", msg);
                prop_assert!(msg.contains("`[box_types.inner]`"), "{}", msg);
            }
        }
    }

    // BOX-062: a type constraint never adds a package, a port or an egress
    // entry. The check reads the spec and leaves it as the layers set it.
    #[test]
    fn constraint_never_adds_package_port_or_egress() {
        let file = r#"
            [box_types.ci]
            extends = "task"
            constraints = { packages = ["git", "make", "rust"], network = { ingress = [{ proto = "tcp", port = 8080 }, { proto = "tcp", port = 9090 }], egress = { allow_dns_hosts = ["example.com", "example.org"] } } }

            [boxes.dev]
            type = "ci"
            packages = ["git"]
            network = { ingress = [{ proto = "tcp", port = 8080 }], egress = { allow_dns_hosts = ["example.com"] } }

            [boxes.bare]
            type = "ci"
        "#;
        let unconstrained = file.replace("constraints = ", "#");
        for name in ["dev", "bare"] {
            let (constrained, checked) = expand_checked(file, name, "", "");
            checked.expect("the spec is inside the constraint");
            let (plain, checked) = expand_checked(&unconstrained, name, "", "");
            checked.expect("no constraint");
            assert_eq!(constrained.spec, plain.spec, "{name}");
            assert_eq!(constrained.report, plain.report, "{name}");
        }
        let (bare, _) = expand_checked(file, "bare", "", "");
        assert!(bare.spec.get("packages").is_none());
        assert!(bare.spec.get("network").is_none());
        let (dev, _) = expand_checked(file, "dev", "", "");
        assert_eq!(strings(dev.spec.get("packages")), ["git"]);
        let network = dev.spec["network"].as_table().expect("network");
        assert_eq!(network["ingress"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            strings(network["egress"].get("allow_dns_hosts")),
            ["example.com"]
        );
    }

    proptest! {
        // BOX-062 property: for every constraint and spec, the constrained
        // spec's package, port and egress lists are subsets of the
        // unconstrained spec's.
        #[test]
        fn constraint_never_adds_package_port_or_egress_property(
            allowed in prop::collection::vec(small_value(), 0..4),
            set in prop::collection::vec(small_value(), 0..3),
        ) {
            let list = |v: &[toml::Value]| toml::Value::Array(v.to_vec()).to_string();
            let entry = format!(
                "[boxes.dev]\ntype = \"ci\"\npackages = {}\n\
                 network = {{ egress = {{ allow_dns_hosts = {} }} }}\n",
                list(&set),
                list(&set)
            );
            let file = format!(
                "[box_types.ci]\nextends = \"task\"\n\
                 constraints = {{ packages = {a}, network = {{ ingress = {a}, egress = {{ allow_dns_hosts = {a} }} }} }}\n{entry}",
                a = list(&allowed)
            );
            let plain = format!("[box_types.ci]\nextends = \"task\"\n{entry}");
            let (constrained, checked) = expand_checked(&file, "dev", "", "");
            let (unconstrained, _) = expand_checked(&plain, "dev", "", "");
            prop_assert_eq!(&constrained.spec, &unconstrained.spec);
            prop_assert_eq!(
                checked.is_ok(),
                set.iter().all(|v| allowed.contains(v))
            );
        }
    }

    /// A selected-loadouts layer that sets each part a loadout carries.
    fn whole_loadout() -> toml::Table {
        let mut t = table(
            "packages = [\"zellij\"]\n\
             patches = { \"~/.bashrc\" = \"alias l=ls\" }\n\
             env_vars = { EDITOR = \"hx\" }\n\
             lifecycle_hooks = [{ on = \"start\", run = \"echo hi\" }]\n",
        );
        t.insert(
            TRUSTED_CAS_KEY.to_owned(),
            toml::Value::Array(vec![pem_item(&LOADOUT_CA)]),
        );
        t
    }

    /// The CA that [`whole_loadout`] trusts, as PEM.
    static LOADOUT_CA: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| crate::trusted_ca::test_certs::root("Loadout CA").pem);

    /// A `trusted_cas` item `{ pem = <pem> }`.
    fn pem_item(pem: &str) -> toml::Value {
        toml::Value::Table(toml::Table::from_iter([(
            "pem".to_owned(),
            toml::Value::String(pem.to_owned()),
        )]))
    }

    /// The keys of [`whole_loadout`].
    const LOADOUT_KEYS: [&str; 5] = [
        "packages",
        "patches",
        "env_vars",
        "lifecycle_hooks",
        TRUSTED_CAS_KEY,
    ];

    /// Asserts that `expansion` carries no part of [`whole_loadout`].
    fn assert_no_loadout(expansion: &Expansion, what: &str) {
        for key in LOADOUT_KEYS {
            let from_loadout = match expansion.report.values.get(key) {
                Some(ValueOrigin::Value(o)) => o.layer == Layer::Loadouts,
                Some(ValueOrigin::List(items)) => items.iter().any(|o| o.layer == Layer::Loadouts),
                None => false,
            };
            assert!(!from_loadout, "{what}: {key} came from a loadout");
        }
        let packages = expansion.spec.get("packages");
        assert!(
            packages.is_none_or(|p| !strings(Some(p)).contains(&"zellij")),
            "{what}: {:?}",
            expansion.spec.get("packages")
        );
    }

    /// Asserts that `expansion` carries every part of [`whole_loadout`].
    fn assert_whole_loadout(expansion: &Expansion, what: &str) {
        assert!(
            strings(expansion.spec.get("packages")).contains(&"zellij"),
            "{what}: {:?}",
            expansion.spec.get("packages")
        );
        assert_eq!(
            expansion.spec["env_vars"]["EDITOR"].as_str(),
            Some("hx"),
            "{what}"
        );
        for key in LOADOUT_KEYS {
            assert!(expansion.spec.contains_key(key), "{what}: {key} is missing");
        }
    }

    // BOX-048, BOX-059: `[defaults.box]` is the spec's `[box]` table for
    // every entry, not the defaults of the type `box`.
    #[test]
    fn defaults_box_is_the_box_table_for_every_entry() {
        let defaults = table("[box]\nloadout_mode = \"open\"\n");
        for box_type in ["box", "session"] {
            let layers =
                Layers::default().with_file_defaults(&defaults, Some(box_type), &BTreeSet::new());
            assert_eq!(
                layers.defaults["box"]["loadout_mode"].as_str(),
                Some("open"),
                "{box_type}"
            );
            assert!(layers.defaults_type.is_empty(), "{box_type}");
        }
    }

    // BOX-046, BOX-168, BOX-170: the type `box` supplies
    // `loadout_mode = "open"`, as `session` does, so an entry with no type
    // whose layers set none takes the selected loadout. One that sets
    // `sealed` takes none.
    #[test]
    fn box_entry_without_loadout_mode_is_open() {
        let file = "[boxes.bare]\npty_enabled = true\n\
                    [boxes.closed]\npty_enabled = true\nloadout_mode = \"sealed\"\n";
        let (entry, layers) = typed_layers(file, "bare", |l| l.loadouts = one(whole_loadout()));
        assert!(matches!(
            loadout_gate(&entry, &layers),
            Ok(LoadoutMode::Open)
        ));
        assert_whole_loadout(&expand(&entry, &layers).expect("expands"), "bare");
        let (entry, layers) = typed_layers(file, "closed", |l| l.loadouts = one(whole_loadout()));
        assert!(matches!(
            loadout_gate(&entry, &layers),
            Ok(LoadoutMode::Sealed)
        ));
        assert_no_loadout(&expand(&entry, &layers).expect("expands"), "closed");
    }

    // BOX-166: a sealed entry takes no loadout at the selected-loadouts
    // layer, whatever that layer carries.
    #[test]
    fn sealed_spec_applies_no_loadout() {
        let file = "[tasks.lint]\n\n[sessions.locked]\nloadout_mode = \"sealed\"\n";
        for name in ["lint", "locked"] {
            let e = expand_typed_with(file, name, whole_loadout())
                .expect("the type resolves")
                .expect("expands");
            assert_eq!(e.spec["loadout_mode"].as_str(), Some("sealed"), "{name}");
            assert_no_loadout(&e, name);
        }
    }

    // BOX-167: an open entry takes the selected loadout whole: packages,
    // config-file patches, env_vars and lifecycle hooks.
    #[test]
    fn open_spec_applies_whole_loadout() {
        let file = "[sessions.dev]\n\n[tasks.lint]\nloadout_mode = \"open\"\n";
        for name in ["dev", "lint"] {
            let e = expand_typed_with(file, name, whole_loadout())
                .expect("the type resolves")
                .expect("expands");
            assert_eq!(e.spec["loadout_mode"].as_str(), Some("open"), "{name}");
            assert_whole_loadout(&e, name);
        }
    }

    // BOX-170: the gate reads `loadout_mode` from the layers up to and
    // including the entry, never the type name. A session set to sealed
    // takes nothing, a type that extends task and sets open takes the
    // loadout, and each layer before the entry can set the mode.
    #[test]
    fn loadout_gate_follows_setting_not_type_name() {
        let file = r#"
            [box_types.ci-open]
            extends = "task"
            defaults = { loadout_mode = "open" }

            [box_types.dev-sealed]
            extends = "session"
            defaults = { loadout_mode = "sealed" }

            [defaults.task]
            loadout_mode = "open"

            [sessions.locked]
            loadout_mode = "sealed"

            [sessions.boxed]
            box = { loadout_mode = "sealed" }

            [boxes.ci]
            type = "ci-open"

            [boxes.dev]
            type = "dev-sealed"

            [boxes.reopened]
            type = "dev-sealed"
            loadout_mode = "open"

            [tasks.lint]

            [agents.helper]
        "#;
        for name in ["locked", "boxed", "dev"] {
            let e = expand_typed_with(file, name, whole_loadout())
                .expect("the type resolves")
                .expect("expands");
            assert_no_loadout(&e, name);
        }
        // `[agents.*]` is refused by the expansion itself (BOX-063), so
        // its loadout mode is never decided.
        let helper = Layers {
            type_defaults: vec![(
                "agent".to_owned(),
                crate::box_types::builtin_defaults("agent"),
            )],
            loadouts: one(whole_loadout()),
            ..Layers::default()
        };
        let refused = expand_in(file, "helper", helper).expect_err("refused");
        assert!(
            matches!(&refused, Error::BoxType(e) if matches!(**e, BoxTypeError::Unsupported { .. })),
            "{refused:?}"
        );
        for name in ["ci", "reopened", "lint"] {
            let e = expand_typed_with(file, name, whole_loadout())
                .expect("the type resolves")
                .expect("expands");
            assert_whole_loadout(&e, name);
        }

        // A loadout that sets `loadout_mode` cannot open a sealed entry.
        let mut opening = whole_loadout();
        opening.insert("loadout_mode".to_owned(), "open".into());
        let e = expand_typed_with(file, "locked", opening)
            .expect("the type resolves")
            .expect("expands");
        assert_no_loadout(&e, "locked, with a loadout that sets open");

        // The report carries the mode and the layer that set it.
        let e = expand_typed_with(file, "dev", toml::Table::new())
            .expect("the type resolves")
            .expect("expands");
        assert_eq!(
            e.report.values["loadout_mode"],
            ValueOrigin::Value(Origin::type_defaults("dev-sealed"))
        );
    }

    // BOX-174: a `loadout_mode` other than `sealed` or `open` fails the
    // expansion with exit 3 before any loadout applies. The error names
    // the key, the value, the layer that set it and the accepted values.
    #[test]
    fn unknown_loadout_mode_refused_exit3() {
        let file = r#"
            [box_types.ci]
            extends = "task"
            defaults = { loadout_mode = "merge" }

            [defaults.session]
            loadout_mode = "Open"

            [sessions.dev]

            [sessions.mine]
            loadout_mode = "everything"

            [sessions.boxed]
            box = { loadout_mode = "merge" }

            [boxes.ci]
            type = "ci"
        "#;
        let cases = [
            (
                "dev",
                "`[defaults.session]` in minimal.toml sets `loadout_mode` to \"Open\". \
                 `loadout_mode` accepts only `sealed` or `open`. Fix the value.",
            ),
            (
                "mine",
                "`[sessions.mine]` in minimal.toml sets `loadout_mode` to \"everything\". \
                 `loadout_mode` accepts only `sealed` or `open`. Fix the value.",
            ),
            (
                "boxed",
                "`[sessions.boxed]` in minimal.toml sets `box.loadout_mode` to \"merge\". \
                 `box.loadout_mode` accepts only `sealed` or `open`. Fix the value.",
            ),
            (
                "ci",
                "the `defaults` table of `[box_types.ci]` sets `loadout_mode` to \"merge\". \
                 `loadout_mode` accepts only `sealed` or `open`. Fix the value.",
            ),
        ];
        for (name, msg) in cases {
            let err = expand_typed_with(file, name, whole_loadout())
                .expect("the type resolves")
                .expect_err("an unknown mode is refused");
            assert!(
                matches!(
                    &err,
                    Error::InvalidSpecKey {
                        problem: SpecKeyProblem::UnknownValue { .. },
                        ..
                    }
                ),
                "{name}: {err:?}"
            );
            assert_eq!(err.exit_code(), Some(3), "{name}");
            assert_eq!(err.to_string(), msg, "{name}");
        }
    }

    // BOX-172: a loadout that an open box applies cannot set
    // `loadout_mode`. The expansion fails with exit 3, names the loadout
    // and the key, and tells the person to remove the key.
    #[test]
    fn loadout_setting_loadout_mode_refused_exit3() {
        let file = "[sessions.dev]\n\n[tasks.lint]\n";
        let mut setting = whole_loadout();
        setting.insert("loadout_mode".to_owned(), "sealed".into());
        let (entry, layers) = typed_layers(file, "dev", |l| {
            l.loadouts = one(setting.clone());
            l.loadouts_setting_mode = vec!["mine".to_owned()];
        });
        assert!(matches!(
            loadout_gate(&entry, &layers),
            Ok(LoadoutMode::Open)
        ));
        let err = expand(&entry, &layers).expect_err("a loadout cannot set the mode");
        assert!(
            matches!(&err, Error::LoadoutSetsLoadoutMode { loadout: Some(l) } if l == "mine"),
            "{err:?}"
        );
        assert_eq!(err.exit_code(), Some(3));
        assert_eq!(
            err.to_string(),
            "loadout `mine` sets `loadout_mode`, but a loadout cannot set \
             `loadout_mode`. Remove `loadout_mode` from loadout `mine`."
        );

        // The `[box]` spelling in a loadout's layer names that loadout.
        let mut nested = whole_loadout();
        nested.insert(
            "box".to_owned(),
            toml::Value::Table(table("loadout_mode = \"open\"")),
        );
        let (entry, layers) = typed_layers(file, "dev", |l| l.loadouts = one(nested));
        let err = expand(&entry, &layers).expect_err("a loadout cannot set the mode");
        assert_eq!(err.exit_code(), Some(3));
        assert_eq!(
            err.to_string(),
            "loadout `l` sets `loadout_mode`, but a loadout cannot set \
             `loadout_mode`. Remove `loadout_mode` from loadout `l`."
        );

        // A sealed box reads no loadout, so the check does not run.
        let (entry, layers) = typed_layers(file, "lint", |l| {
            l.loadouts = one(setting);
            l.loadouts_setting_mode = vec!["mine".to_owned()];
        });
        let e = expand(&entry, &layers).expect("a sealed box takes no loadout");
        assert_no_loadout(&e, "lint");
    }

    // BOX-173: a loadout that a flag names, for a sealed box, fails the
    // expansion with exit 3. The error names the loadout, the sealed mode
    // and the layer that set it, and the remedies: run without
    // `--loadout`, and open the entry unless a type constraint holds the
    // mode, in which case it names that type.
    #[test]
    fn named_loadout_on_sealed_box_refused_exit3() {
        let file = r#"
            [box_types.ci]
            extends = "task"
            constraints = { loadout_mode = "sealed" }

            [sessions.locked]
            loadout_mode = "sealed"

            [sessions.dev]

            [tasks.lint]

            [boxes.ci]
            type = "ci"

            [box_types.either]
            extends = "task"
            constraints = { loadout_mode = ["sealed", "open"] }

            [boxes.either]
            type = "either"
        "#;
        let cases: [(&str, &[&str], &str); 4] = [
            (
                "lint",
                &["dev"],
                "`--loadout` names loadout `dev`, but this box takes no loadout. \
                 The built-in `task` box type sets `loadout_mode` to `sealed`. \
                 Run the command without `--loadout`, or set \
                 `loadout_mode = \"open\"` in `[tasks.lint]`.",
            ),
            (
                "locked",
                &["dev", "rust"],
                "`--loadout` names loadouts `dev`, `rust`, but this box takes no \
                 loadout. `[sessions.locked]` in minimal.toml sets `loadout_mode` \
                 to `sealed`. Run the command without `--loadout`, or set \
                 `loadout_mode = \"open\"` in `[sessions.locked]`.",
            ),
            (
                "ci",
                &["dev"],
                "`--loadout` names loadout `dev`, but this box takes no loadout. \
                 The built-in `task` box type sets `loadout_mode` to `sealed`. \
                 Run the command without `--loadout`. `[box_types.ci]` constrains \
                 `loadout_mode` to `sealed`, so `[boxes.ci]` cannot set it to \
                 `open`.",
            ),
            // A constraint that admits `open` does not hold the box sealed,
            // so the message keeps the remedy.
            (
                "either",
                &["dev"],
                "`--loadout` names loadout `dev`, but this box takes no loadout. \
                 The built-in `task` box type sets `loadout_mode` to `sealed`. \
                 Run the command without `--loadout`, or set \
                 `loadout_mode = \"open\"` in `[boxes.either]`.",
            ),
        ];
        for (name, named, msg) in cases {
            let (entry, layers) = typed_layers(file, name, |l| {
                l.loadouts = one(whole_loadout());
                l.named_loadouts = named.iter().map(|n| (*n).to_owned()).collect();
            });
            // The creation and `min box spec <entry>` both expand, and the
            // client's gate refuses the same way before it reads a loadout.
            let gate = loadout_gate(&entry, &layers).expect_err("a sealed box refuses");
            let err = expand(&entry, &layers).expect_err("a sealed box refuses");
            assert_eq!(gate.to_string(), err.to_string(), "{name}");
            assert!(
                matches!(err, Error::NamedLoadoutOnSealedBox { .. }),
                "{name}: {err:?}"
            );
            assert_eq!(err.exit_code(), Some(3), "{name}");
            assert_eq!(err.to_string(), msg, "{name}");
        }

        // An open box takes the loadout a flag names.
        let (entry, layers) = typed_layers(file, "dev", |l| {
            l.loadouts = one(whole_loadout());
            l.named_loadouts = vec!["dev".to_owned()];
        });
        let e = expand(&entry, &layers).expect("an open box takes a named loadout");
        assert_whole_loadout(&e, "dev");
    }

    // BOX-181: a type constraint that holds `loadout_mode` at another value
    // than the layers set fails with exit 3, as BOX-061 does, before the
    // selected-loadouts layer. The loadout layer here would fail BOX-172
    // and the flag BOX-173, so the constraint's error proves the order.
    #[test]
    fn constrained_loadout_mode_refused_before_loadouts() {
        let file = r#"
            [box_types.ci]
            extends = "task"
            constraints = { loadout_mode = "sealed" }

            [box_types.dev]
            extends = "session"
            constraints = { loadout_mode = ["open"] }

            [boxes.ci]
            type = "ci"
            loadout_mode = "open"

            [boxes.dev]
            type = "dev"
            box = { loadout_mode = "sealed" }

            [boxes.ok]
            type = "ci"
        "#;
        let cases = [
            (
                "ci",
                "`[boxes.ci]` in minimal.toml sets `loadout_mode` to \"open\", but \
                 `[box_types.ci]` constrains `loadout_mode` to `sealed`. Fix the value.",
            ),
            (
                "dev",
                "`[boxes.dev]` in minimal.toml sets `box.loadout_mode` to \"sealed\", \
                 but `[box_types.dev]` constrains `box.loadout_mode` to `open`. \
                 Fix the value.",
            ),
        ];
        for (name, msg) in cases {
            let (entry, layers) = typed_layers(file, name, |l| {
                let mut setting = whole_loadout();
                setting.insert("loadout_mode".to_owned(), "open".into());
                l.loadouts = one(setting);
                l.loadouts_setting_mode = vec!["mine".to_owned()];
                l.named_loadouts = vec!["mine".to_owned()];
            });
            let gate = loadout_gate(&entry, &layers).expect_err("the constraint refuses");
            let err = expand(&entry, &layers).expect_err("the constraint refuses");
            assert_eq!(gate.to_string(), err.to_string(), "{name}");
            assert!(
                matches!(err, Error::ConstraintViolated { .. }),
                "{name}: {err:?}"
            );
            assert_eq!(err.exit_code(), Some(3), "{name}");
            assert_eq!(err.to_string(), msg, "{name}");
        }

        // A value the constraint admits expands.
        let (entry, layers) = typed_layers(file, "ok", |l| l.loadouts = one(whole_loadout()));
        assert!(matches!(
            loadout_gate(&entry, &layers),
            Ok(LoadoutMode::Sealed)
        ));
        let e = expand(&entry, &layers).expect("the constraint admits sealed");
        assert_no_loadout(&e, "ok");
    }

    /// Layers whose selected loadouts' layer is `loadouts` and whose host
    /// sets `host`.
    fn vars_layers(loadouts: &str, host: &[(&str, &str)]) -> Layers {
        Layers {
            loadouts: one(table(loadouts)),
            host_vars: host
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            ..Layers::default()
        }
    }

    // BOX-231: a kept variable whose name contains a secret-like part, in
    // any case, gets one warning that names it, the layer whose value the
    // merge kept and that layer's file. The expansion goes on.
    #[test]
    fn credential_like_env_var_name_warns() {
        for part in SECRET_NAME_PARTS {
            assert!(looks_like_secret_name(part), "{part}");
            assert!(looks_like_secret_name(&format!(
                "my_{}_x",
                part.to_ascii_lowercase()
            )));
        }
        assert!(!looks_like_secret_name("EDITOR"));
        assert!(!looks_like_secret_name("API_KE"));
        let file = r#"
            [defaults]
            env_vars = { db_password = "defaults", EDITOR = "hx", Api_Key = "defaults" }
            [sessions.dev]
            loadout_mode = "open"
            env_vars = { Api_Key = "entry" }
        "#;
        let path = std::path::PathBuf::from("/home/u/.config/minimal/loadouts/gh.toml");
        let layers = Layers {
            loadouts: vec![LoadoutLayer {
                name: "gh".to_owned(),
                path: Some(path.clone()),
                table: table("env_vars = { GITHUB_TOKEN = \"x\", PAGER = \"less\" }"),
            }],
            ..Layers::default()
        };
        let e = expand_in(file, "dev", layers).expect("a warning does not stop the expansion");
        let warned: Vec<(&str, Layer, Option<&std::path::Path>)> = e
            .report
            .secret_name_warnings
            .iter()
            .map(|w| (w.name.as_str(), w.origin.layer, w.file.as_deref()))
            .collect();
        let mfile = std::path::Path::new(crate::MFILE_NAME);
        assert_eq!(
            warned,
            [
                ("Api_Key", Layer::Entry, Some(mfile)),
                ("GITHUB_TOKEN", Layer::Loadouts, Some(path.as_path())),
                ("db_password", Layer::Defaults, Some(mfile)),
            ]
        );
        let text: Vec<String> = e
            .report
            .secret_name_warnings
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            text[0],
            "the variable Api_Key in `env_vars` has a name that looks like a secret's. \
             `[sessions.dev]` in minimal.toml sets it. A box from this entry stores its \
             value as written in the box's spec. Put a secret value in a `[secrets]` \
             entry to keep it out of the spec."
        );
        assert!(
            text[1].contains(&format!(
                "The loadout `gh` sets it, in {}. ",
                path.display()
            )),
            "{}",
            text[1]
        );
        // A loadout with no file names no file.
        let builtin = Layers {
            loadouts: one(table("env_vars = { MY_SECRET = \"x\" }")),
            ..Layers::default()
        };
        let e = expand_in(file, "dev", builtin).unwrap();
        let w = &e.report.secret_name_warnings[1];
        assert_eq!((w.name.as_str(), w.file.as_ref()), ("MY_SECRET", None));
        assert!(w.to_string().contains("The loadout `l` sets it. "), "{w}");
        // A type default's label starts its sentence upper case too.
        let typed = Layers {
            type_defaults: vec![(
                "session".to_owned(),
                table("env_vars = { TYPE_TOKEN = \"x\" }"),
            )],
            ..Layers::default()
        };
        let e = expand_in(file, "dev", typed).unwrap();
        let w = e
            .report
            .secret_name_warnings
            .iter()
            .find(|w| w.name == "TYPE_TOKEN")
            .expect("a warning for the type default's variable");
        assert_eq!(w.origin.layer, Layer::TypeDefaults);
        assert!(
            w.to_string()
                .contains("The built-in `session` box type sets it. "),
            "{w}"
        );
        // An inherit stores no value, so the text does not say "as written".
        let inherit = expand_in(
            "[sessions.dev]\nenv_vars = { GH_TOKEN = { inherit = true }, \
             NPM_TOKEN = { inherit = true, default = \"d\" } }\n",
            "dev",
            Layers::default(),
        )
        .unwrap();
        let text: Vec<(StoredVar, String)> = inherit
            .report
            .secret_name_warnings
            .iter()
            .map(|w| (w.stored, w.to_string()))
            .collect();
        assert_eq!(
            text,
            [
                (
                    StoredVar::Inherit,
                    "the variable GH_TOKEN in `env_vars` has a name that looks like a \
                     secret's. `[sessions.dev]` in minimal.toml sets it. The box's spec \
                     stores `{ inherit = true }` for it, not a value. Put a secret \
                     value in a `[secrets]` entry to keep it out of the spec."
                        .to_owned()
                ),
                (
                    StoredVar::InheritWithDefault,
                    "the variable NPM_TOKEN in `env_vars` has a name that looks like a \
                     secret's. `[sessions.dev]` in minimal.toml sets it. A box from this \
                     entry stores its `default` as written in the box's spec. Put a secret \
                     value in a `[secrets]` entry to keep it out of the spec."
                        .to_owned()
                ),
            ]
        );
        // No secret-like name, no warning.
        let plain = expand_in(
            "[sessions.dev]\nenv_vars = { EDITOR = \"hx\" }\n",
            "dev",
            Layers::default(),
        )
        .unwrap();
        assert!(plain.report.secret_name_warnings.is_empty());
    }

    // BOX-230: a loadout's literal value survives the merge and is stored
    // in the expanded spec as written, a secret-like name included.
    #[test]
    fn loadout_env_var_literal_stored_as_written() {
        let file = "[sessions.dev]\nloadout_mode = \"open\"\n";
        let loadouts = r#"env_vars = { GITHUB_TOKEN = "ghp_x y", PLAIN = "1" }"#;
        let e = expand_in(file, "dev", vars_layers(loadouts, &[])).expect("the entry expands");
        assert_eq!(e.spec["env_vars"]["GITHUB_TOKEN"].as_str(), Some("ghp_x y"));
        assert_eq!(e.spec["env_vars"]["PLAIN"].as_str(), Some("1"));
        assert_eq!(e.report.env_vars["GITHUB_TOKEN"], Origin::loadout("l"));
        let bytes = e.spec_bytes().unwrap();
        assert!(bytes.contains("GITHUB_TOKEN = \"ghp_x y\""), "{bytes}");
    }

    // BOX-180: `env_vars` merges by name across the layers. A name keeps
    // the value of the most specific layer up to the entry, and a loadout
    // adds the names it sets.
    #[test]
    fn env_vars_merge_by_name_across_layers() {
        let file = r#"
            [defaults]
            env_vars = { A = "defaults", B = "defaults", KEEP = "defaults" }
            [defaults.session]
            env_vars = { my_var = "1", B = "type" }
            [sessions.dev]
            loadout_mode = "open"
            env_vars = { A = "entry" }
        "#;
        let loadouts = r#"
            env_vars = { A = "entry", C = "loadout", H = { inherit = true }, GONE = { inherit = true } }
        "#;
        let e = expand_in(file, "dev", vars_layers(loadouts, &[("H", "host")]))
            .expect("the entry expands");
        let vars = e.spec["env_vars"].as_table().expect("a table");
        let names: Vec<&str> = vars.keys().map(String::as_str).collect();
        assert_eq!(names, ["A", "B", "C", "GONE", "H", "KEEP", "my_var"]);
        assert_eq!(vars["A"].as_str(), Some("entry"), "the entry wins");
        assert_eq!(vars["B"].as_str(), Some("type"), "the type table wins");
        assert_eq!(vars["KEEP"].as_str(), Some("defaults"), "defaults kept");
        assert_eq!(vars["C"].as_str(), Some("loadout"), "a loadout adds");
        // The report keeps the layer of each name.
        let at = |name: &str| e.report.env_vars[name].layer;
        assert_eq!(
            at("A"),
            Layer::Entry,
            "a loadout's equal value adds nothing"
        );
        assert_eq!(at("B"), Layer::DefaultsType);
        assert_eq!(at("KEEP"), Layer::Defaults);
        assert_eq!(at("my_var"), Layer::DefaultsType);
        assert_eq!(at("C"), Layer::Loadouts);
        assert_eq!(at("H"), Layer::Loadouts);
        // The key's origin names the layer of each name, in key order, so a
        // render can label every layer that the names came from.
        match &e.report.values["env_vars"] {
            ValueOrigin::List(origins) => assert_eq!(
                origins.iter().map(|o| o.layer).collect::<Vec<_>>(),
                [
                    Layer::Entry,
                    Layer::DefaultsType,
                    Layer::Loadouts,
                    Layer::Loadouts,
                    Layer::Loadouts,
                    Layer::Defaults,
                    Layer::DefaultsType,
                ]
            ),
            other => panic!("{other:?}"),
        }
        // The merge is the same on every run.
        let again = expand_in(file, "dev", vars_layers(loadouts, &[("H", "host")])).unwrap();
        assert_eq!(e.spec_bytes().unwrap(), again.spec_bytes().unwrap());
        // A sealed entry takes no loadout name.
        let sealed = file.replace("\"open\"", "\"sealed\"");
        let e = expand_in(&sealed, "dev", vars_layers(loadouts, &[])).unwrap();
        let names: Vec<&String> = e.spec["env_vars"].as_table().unwrap().keys().collect();
        assert_eq!(names, ["A", "B", "KEEP", "my_var"]);
        // A loadout's `inherit` that matches the set value, or that the host
        // does not set, is not a conflict.
        let loadouts = "env_vars = { A = { inherit = true }, KEEP = { inherit = true } }";
        let e = expand_in(file, "dev", vars_layers(loadouts, &[("A", "entry")])).unwrap();
        assert_eq!(e.spec["env_vars"]["A"].as_str(), Some("entry"));
        assert_eq!(e.spec["env_vars"]["KEEP"].as_str(), Some("defaults"));
        // A name that the entry has only from a type's defaults: the entry
        // still wins over the built-in layer.
        let layers = Layers {
            type_defaults: vec![(
                "session".to_owned(),
                table("env_vars = { T = \"type\", A = \"type\" }"),
            )],
            ..Layers::default()
        };
        let e = expand_in(file, "dev", layers).unwrap();
        assert_eq!(e.spec["env_vars"]["T"].as_str(), Some("type"));
        assert_eq!(e.spec["env_vars"]["A"].as_str(), Some("entry"));
        assert_eq!(e.report.env_vars["T"], Origin::type_defaults("session"));
        // A task entry merges the same way: its own table no longer
        // replaces the layers before it.
        let task = r#"
            [defaults]
            env_vars = { D = "defaults", E = "defaults" }
            [defaults.task]
            env_vars = { T = "task" }
            [tasks.lint]
            exec = "true"
            env_vars = { E = "entry" }
        "#;
        let e = expand_in(task, "lint", Layers::default()).expect("the task expands");
        let vars = e.spec["env_vars"].as_table().expect("a table");
        assert_eq!(vars["D"].as_str(), Some("defaults"));
        assert_eq!(vars["E"].as_str(), Some("entry"));
        assert_eq!(vars["T"].as_str(), Some("task"));
    }

    // BOX-205: every layer that minimal.toml or a loadout file supplies
    // sets its variables in one `env_vars` table: a project Box Type's
    // defaults, `[defaults]`, `[defaults.<type>]`, the entry, the task
    // entry included, and each selected loadout.
    #[test]
    fn env_vars_read_from_every_layer() {
        let file = r#"
            [box_types.web]
            extends = "session"
            defaults = { loadout_mode = "open", env_vars = { FROM_TYPE = "1" } }
            [defaults]
            env_vars = { FROM_DEFAULTS = "1" }
            [defaults.web]
            env_vars = { FROM_DEFAULTS_TYPE = "1" }
            [boxes.site]
            type = "web"
            env_vars = { FROM_ENTRY = "1" }
        "#;
        let e = expand_typed_with(file, "site", table("env_vars = { FROM_LOADOUT = \"1\" }"))
            .expect("the type resolves")
            .expect("the entry expands");
        let at = |name: &str| e.report.env_vars[name].clone();
        assert_eq!(at("FROM_TYPE"), Origin::type_defaults("web"));
        assert_eq!(at("FROM_DEFAULTS"), Origin::of(Layer::Defaults));
        assert_eq!(at("FROM_DEFAULTS_TYPE"), Origin::of(Layer::DefaultsType));
        assert_eq!(at("FROM_ENTRY"), Origin::of(Layer::Entry));
        assert_eq!(at("FROM_LOADOUT"), Origin::loadout("l"));
        assert_eq!(e.spec["env_vars"].as_table().map(toml::Table::len), Some(5));

        // The file's own readers take `env_vars` too: the session defaults,
        // with a name of any case, and a task.
        let read = crate::File::from_toml_bytes(
            b"[defaults.session.env_vars]\nA = \"1\"\nmy_var = \"2\"\n\
              [tasks.lint]\nexec = \"true\"\nenv_vars = { T = \"t\" }\n",
        )
        .expect("the file reads");
        let session = read.session.expect("the session defaults read");
        // A lower-case POSIX name is a strict name, so both land in `vars`.
        let strict: Vec<&str> = session.vars.keys().map(AsRef::as_ref).collect();
        assert_eq!(strict, ["A", "my_var"]);
        assert!(session.vars_lenient.is_empty());
        assert!(read.tasks["lint"].vars.contains_key("T"));
        // A session writes its variables back as one `env_vars` table.
        let written = toml::Table::try_from(&session).expect("the session writes");
        let names: Vec<&String> = written["env_vars"].as_table().unwrap().keys().collect();
        assert_eq!(names, ["A", "my_var"]);
        assert!(!written.contains_key("vars") && !written.contains_key("vars_lenient"));
    }

    /// Reads `file` as a load reads it, with its legacy spellings in their
    /// new places, and expands its entry `name`. Returns the expansion and
    /// the hints the read gave.
    fn expand_read(file: &str, name: &str) -> (Expansion, Vec<String>) {
        let mut doc = table(file);
        let hints = crate::legacy::canonicalize(&mut doc, "0.8.0-dev.412.gd9915d40")
            .expect("inside the grace window")
            .iter()
            .map(ToString::to_string)
            .collect();
        let bytes = toml::to_string(&doc).expect("writes");
        let types = BoxTypes::from_file(&doc).expect("the types resolve");
        let entries = read_entries(bytes.as_bytes()).expect("entries read");
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("entry {name} read"));
        let resolved = expandable_type(entry, &types).expect("the type resolves");
        let project_types = types.project().keys().cloned().collect();
        let defaults = doc
            .get("defaults")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        let layers = Layers {
            type_defaults: resolved.defaults,
            type_constraints: resolved.constraints,
            ..Layers::default()
        }
        .with_file_defaults(&defaults, entry.box_type.as_deref(), &project_types);
        (expand(entry, &layers).expect("the entry expands"), hints)
    }

    // BOX-206, owner ruling 2026-12-03 (#3971): a layer of minimal.toml that
    // sets `vars` or `vars_lenient` as its own key reads it as its
    // `env_vars` on 0.8, with a hint that names the table and the change.
    // A loadout layer that still carries one when it reaches the expansion
    // is refused: the loadout's read moves it first.
    #[test]
    fn retired_var_keys_read_as_env_vars_with_hint() {
        let hint = |table: &str, key: &str| match key {
            "vars" => format!(
                "hint: Rename `vars` to `env_vars` in {table} in minimal.toml. \
                 Release 0.9.0 and later refuse `vars`."
            ),
            _ => format!(
                "hint: Move each `vars_lenient` entry to `env_vars` as \
                 `<name> = <value>` in {table} in minimal.toml. Release 0.9.0 \
                 and later refuse `vars_lenient`."
            ),
        };
        let cases = [
            (
                "[sessions.dev]\nvars = { A = \"1\" }\n",
                "dev",
                hint("`[sessions.dev]`", "vars"),
            ),
            (
                "[defaults]\nvars_lenient = [{ name = \"A\", value = \"1\" }]\n[sessions.dev]\n",
                "dev",
                hint("`[defaults]`", "vars_lenient"),
            ),
            (
                "[defaults.task]\nvars = { A = \"1\" }\n[tasks.lint]\nexec = \"true\"\n",
                "lint",
                hint("`[defaults.task]`", "vars"),
            ),
            (
                "[tasks.lint]\nexec = \"true\"\nvars = { A = \"1\" }\n",
                "lint",
                hint("`[tasks.lint]`", "vars"),
            ),
            (
                "[tasks.lint]\nexec = \"true\"\n[tasks.lint.vars]\nA = \"1\"\n",
                "lint",
                hint("`[tasks.lint]`", "vars"),
            ),
            (
                "[box_types.web]\nextends = \"session\"\ndefaults = { vars = { A = \"1\" } }\n\
                 [boxes.site]\ntype = \"web\"\n",
                "site",
                hint("the `defaults` table of `[box_types.web]`", "vars"),
            ),
        ];
        for (file, name, want) in cases {
            let (e, hints) = expand_read(file, name);
            assert_eq!(hints, [want], "{file}");
            assert_eq!(e.spec["env_vars"]["A"].as_str(), Some("1"), "{file}");
            assert!(!e.spec.contains_key("vars"), "{file}");
        }

        // A legacy `[session]` reads its `vars` before it moves.
        let mut doc = table("[session]\nvars = { A = \"1\" }\n");
        let hints = crate::legacy::canonicalize(&mut doc, "0.8.0-dev.412.gd9915d40")
            .expect("inside the grace window");
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[1].to_string(), hint("`[session]`", "vars"));
        assert_eq!(
            doc["defaults"]["session"]["env_vars"]["A"].as_str(),
            Some("1")
        );

        // A loadout layer that still carries `vars` is refused, named by its
        // path.
        let open = "[sessions.dev]\nloadout_mode = \"open\"\n";
        let path = std::path::PathBuf::from("/home/u/.config/minimal/loadouts/ed.toml");
        let layers = Layers {
            loadouts: vec![LoadoutLayer {
                name: "ed".to_owned(),
                path: Some(path.clone()),
                table: table("vars = { EDITOR = \"vi\" }"),
            }],
            ..Layers::default()
        };
        let err = expand_in(open, "dev", layers.clone()).expect_err("the loadout sets vars");
        assert!(matches!(err, Error::RetiredVarKey { .. }), "{err:?}");
        assert!(!err.is_in_project_file(), "{err:?}");
        assert_eq!(err.exit_code(), Some(3));
        assert_eq!(
            err.to_string(),
            format!(
                "the loadout file {} sets `vars` at its top level. This key is no \
                 longer read. Move its variables to an `[env_vars]` table in that file.",
                path.display()
            )
        );
        // A sealed entry applies no loadout, so it has nothing to refuse.
        let sealed = open.replace("\"open\"", "\"sealed\"");
        expand_in(&sealed, "dev", layers).expect("a sealed entry takes no loadout");

        // A variable named `vars` inside `env_vars` is a variable.
        let e = expand_in(
            "[sessions.dev]\nenv_vars = { vars = \"1\", vars_lenient = \"2\" }\n",
            "dev",
            Layers::default(),
        )
        .expect("the names are variables");
        assert_eq!(e.spec["env_vars"]["vars"].as_str(), Some("1"));
    }

    // BOX-207: an `env_vars` name that is empty, holds a character other
    // than an ASCII letter, a digit or `_`, or starts with a digit fails
    // with exit 3, naming the variable and the file.
    #[test]
    fn non_posix_env_var_name_refused_exit3() {
        let rule = "A variable name can hold only ASCII letters, digits and `_`, and \
                    cannot start with a digit. Rename the variable.";
        for name in ["my.var", "1A", "A-B", "", "É", "A B"] {
            let file = format!("[sessions.dev]\nenv_vars = {{ {name:?} = \"1\" }}\n");
            let err = expand_in(&file, "dev", Layers::default()).expect_err(name);
            assert!(
                matches!(err, Error::InvalidVarName { .. }),
                "{name}: {err:?}"
            );
            assert!(err.is_in_project_file(), "{name}: {err:?}");
            assert_eq!(err.exit_code(), Some(3), "{name}");
            let variable = if name.is_empty() {
                "a variable with an empty name".to_owned()
            } else {
                format!("the variable `{name}`")
            };
            assert_eq!(
                err.to_string(),
                format!("`[sessions.dev]` in minimal.toml sets {variable} in `env_vars`. {rule}"),
                "{name}"
            );
        }
        for name in ["A", "my_var", "_X", "a1", "PATH_2"] {
            assert!(is_posix_var_name(name), "{name}");
            let file = format!("[defaults]\nenv_vars = {{ {name} = \"1\" }}\n[sessions.dev]\n");
            expand_in(&file, "dev", Layers::default()).expect(name);
        }
        // A loadout's bad name names the loadout file.
        let path = std::path::PathBuf::from("/l/ai.toml");
        let layers = Layers {
            loadouts: vec![LoadoutLayer {
                name: "ai".to_owned(),
                path: Some(path.clone()),
                table: table("env_vars = { \"my.var\" = \"1\" }"),
            }],
            ..Layers::default()
        };
        let err = expand_in("[sessions.dev]\nloadout_mode = \"open\"\n", "dev", layers)
            .expect_err("the loadout's name");
        assert_eq!(
            err.to_string(),
            format!(
                "the loadout file {} sets the variable `my.var` in `env_vars`. {rule}",
                path.display()
            )
        );
    }

    // BOX-183: a loadout that gives a set name another resolved value fails
    // the expansion with exit 3, naming the variable, both sources and the
    // policy remedy.
    #[test]
    fn conflicting_loadout_var_refused_exit3() {
        let file = r#"
            [defaults]
            env_vars = { D = "defaults" }
            [sessions.dev]
            loadout_mode = "open"
            env_vars = { A = "entry", I = { inherit = true } }
        "#;
        let conflict = |name: &str, first: &str, second: &str| {
            format!(
                "The variable `{name}` has two different values. {first} sets one \
                 value, and {second} sets the other. A loadout cannot change a \
                 variable that is already set. Remove `{name}` from one of them, \
                 or add `{name}` to the `ignore` list under `[vars]` in \
                 user_policy.toml to drop every value of `{name}`."
            )
        };
        let cases = [
            (
                "a literal against the entry",
                "env_vars = { A = \"loadout\" }",
                vec![],
                conflict("A", "`[sessions.dev]` in minimal.toml", "the loadout `l`"),
            ),
            (
                "a literal against [defaults]",
                "env_vars = { D = \"loadout\" }",
                vec![],
                conflict("D", "`[defaults]` in minimal.toml", "the loadout `l`"),
            ),
            (
                "a literal against the entry's resolved inherit",
                "env_vars = { I = \"loadout\" }",
                vec![("I", "host")],
                conflict("I", "`[sessions.dev]` in minimal.toml", "the loadout `l`"),
            ),
            (
                "an inherit that resolves to another value",
                "env_vars = { A = { inherit = true } }",
                vec![("A", "host")],
                conflict("A", "`[sessions.dev]` in minimal.toml", "the loadout `l`"),
            ),
        ];
        for (what, loadouts, host, msg) in cases {
            let err = expand_in(file, "dev", vars_layers(loadouts, &host)).expect_err(what);
            assert!(
                matches!(err, Error::LoadoutVarConflict { .. }),
                "{what}: {err:?}"
            );
            assert_eq!(err.exit_code(), Some(3), "{what}");
            assert_eq!(err.to_string(), msg, "{what}");
        }
        // Two loadouts that disagree name both loadouts.
        let mut two = vars_layers("", &[]);
        two.loadouts = vec![
            LoadoutLayer::new("rust", table("env_vars = { N = \"one\" }")),
            LoadoutLayer::new("ai", table("env_vars = { N = \"two\" }")),
        ];
        let err = expand_in(file, "dev", two).expect_err("two loadouts disagree");
        assert_eq!(err.exit_code(), Some(3));
        assert_eq!(
            err.to_string(),
            conflict("N", "The loadout `rust`", "the loadout `ai`")
        );
        // A first layer that is a type default starts its sentence upper case.
        let mut typed = vars_layers("env_vars = { T = \"loadout\" }", &[]);
        typed.type_defaults = vec![("session".to_owned(), table("env_vars = { T = \"type\" }"))];
        let err = expand_in(file, "dev", typed).expect_err("a loadout against a type default");
        assert!(matches!(err, Error::LoadoutVarConflict { .. }), "{err:?}");
        assert_eq!(
            err.to_string(),
            conflict("T", "The built-in `session` box type", "the loadout `l`")
        );
        // The same values pass, and a sealed entry checks nothing.
        expand_in(
            file,
            "dev",
            vars_layers("env_vars = { I = \"host\" }", &[("I", "host")]),
        )
        .expect("the same resolved value is one variable");
        let sealed = file.replace("\"open\"", "\"sealed\"");
        expand_in(
            &sealed,
            "dev",
            vars_layers("env_vars = { A = \"loadout\" }", &[]),
        )
        .expect("a sealed entry takes no loadout");
    }

    // BOX-179: each hook of the expanded spec carries a `declared_by`
    // table. A project hook of any layer names the project and no path. A
    // loadout hook names its loadout. A hook that the project and a loadout
    // both declare appears once for each, and the report keeps the layer
    // of each hook.
    #[test]
    fn expanded_lifecycle_hooks_carry_declared_by() {
        let file = r#"
            [defaults]
            lifecycle_hooks = [{ on_activate = { type = "inline", value = "echo shared" } }]
            [sessions.dev]
            loadout_mode = "open"
            lifecycle_hooks = [{ on_activate = { type = "inline", value = "echo entry" } }]
        "#;
        let hook = |run: &str| {
            format!(
                "lifecycle_hooks = [{{ on_activate = {{ type = \"inline\", value = \"{run}\" }} }}]"
            )
        };
        let layers = Layers {
            loadouts: vec![
                LoadoutLayer::new("rust", table(&hook("echo rust"))),
                LoadoutLayer::new("ai", table(&hook("echo entry"))),
            ],
            ..Layers::default()
        };
        let e = expand_in(file, "dev", layers).expect("the entry expands");
        let hooks = e.spec["lifecycle_hooks"].as_array().expect("a list");
        let declared: Vec<(String, Option<crate::spec::HookDeclarer>)> = hooks
            .iter()
            .map(|h| {
                let script = h
                    .get("on_activate")
                    .or_else(|| h.get("on_attach"))
                    .and_then(|s| s.get("value"))
                    .and_then(toml::Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                (script, crate::spec::HookDeclarer::of(h))
            })
            .collect();
        let project = Some(crate::spec::HookDeclarer::Project);
        let loadout = |name: &str| {
            Some(crate::spec::HookDeclarer::Loadout {
                name: name.to_owned(),
            })
        };
        assert_eq!(
            declared,
            [
                ("echo shared".to_owned(), project.clone()),
                ("echo entry".to_owned(), project.clone()),
                ("echo rust".to_owned(), loadout("rust")),
                ("echo entry".to_owned(), loadout("ai")),
            ]
        );
        // The project's table is `{ kind = "project" }`, with no path.
        assert_eq!(hooks[0]["declared_by"], table("kind = \"project\"").into());
        assert_eq!(
            hooks[2]["declared_by"],
            table("kind = \"loadout\"\nname = \"rust\"").into()
        );
        // The hook as written comes back without its declarer.
        assert_eq!(
            crate::spec::hook_without_declarer(&hooks[3]),
            table(&hook("echo entry"))["lifecycle_hooks"][0]
        );
        // The report records the layer, and the loadout, of each hook.
        let Some(ValueOrigin::List(origins)) = e.report.values.get("lifecycle_hooks") else {
            panic!(
                "a list origin: {:?}",
                e.report.values.get("lifecycle_hooks")
            );
        };
        assert_eq!(
            origins,
            &[
                Origin::of(Layer::Defaults),
                Origin::of(Layer::Entry),
                Origin::loadout("rust"),
                Origin::loadout("ai"),
            ]
        );
        // The spec's bytes carry each declarer, so `min box spec` shows it.
        let bytes = e.spec_bytes().expect("the spec writes");
        assert!(bytes.contains("kind = \"loadout\""), "{bytes}");
        assert!(bytes.contains("name = \"ai\""), "{bytes}");
    }

    // BOX-179: only the expansion writes a hook's declarer. A project hook
    // that sets `declared_by` fails with exit 3, naming the hook and the
    // key. A loadout's `declared_by` is replaced, as the test above shows
    // for the loadout layers.
    #[test]
    fn project_hook_declared_by_refused_exit3() {
        let file = r#"
            [sessions.dev]
            lifecycle_hooks = [
                { on_activate = { type = "inline", value = "echo entry" } },
                { declared_by = { kind = "loadout", name = "forged" }, on_attach = { type = "inline", value = "echo forged" } },
            ]
        "#;
        let err = expand_in(file, "dev", Layers::default()).expect_err("a forged declarer");
        assert!(matches!(err, Error::InvalidSpecKey { .. }), "{err:?}");
        assert_eq!(err.exit_code(), Some(3));
        assert_eq!(
            err.to_string(),
            "`[sessions.dev]` in minimal.toml sets `declared_by` in the `on_attach` \
             hook at position 2 of `lifecycle_hooks`. A project cannot set the declarer \
             of its own hook. Remove `declared_by` from that hook."
        );

        let defaults = r#"
            [defaults]
            lifecycle_hooks = [{ declared_by = { kind = "project" }, on_activate = { type = "inline", value = "echo shared" } }]
            [sessions.dev]
        "#;
        let err = expand_in(defaults, "dev", Layers::default()).expect_err("a project declarer");
        assert_eq!(err.exit_code(), Some(3));
        assert!(
            err.to_string()
                .starts_with("`[defaults]` in minimal.toml sets `declared_by`"),
            "{err}"
        );

        let loadout = Layers {
            loadouts: vec![LoadoutLayer::new(
                "rust",
                table(
                    "lifecycle_hooks = [{ declared_by = { kind = \"project\" }, on_activate = { type = \"inline\", value = \"echo rust\" } }]",
                ),
            )],
            ..Layers::default()
        };
        let open = "[sessions.dev]\nloadout_mode = \"open\"\n";
        let e = expand_in(open, "dev", loadout).expect("a loadout's declarer is replaced");
        assert_eq!(
            crate::spec::HookDeclarer::of(&e.spec["lifecycle_hooks"][0]),
            Some(crate::spec::HookDeclarer::Loadout {
                name: "rust".to_owned()
            })
        );
    }

    /// Expands the entry `name` of `file` over its type chain, with the
    /// client's `store_rules` and the command-line `overrides`, and gives
    /// the expansion and its projection digest.
    fn expand_projected(
        file: &str,
        name: &str,
        overrides: &str,
        store_rules: BTreeMap<String, StoreRule>,
    ) -> (Expansion, String) {
        let doc = table(file);
        let types = BoxTypes::from_file(&doc).expect("the types resolve");
        let entries = read_entries(file.as_bytes()).expect("entries read");
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("entry {name} read"));
        let resolved = expandable_type(entry, &types).expect("expandable");
        let project_types = types.project().keys().cloned().collect();
        let defaults = doc
            .get("defaults")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        let layers = Layers {
            type_defaults: resolved.defaults.clone(),
            overrides: table(overrides),
            store_rules,
            ..Layers::default()
        }
        .with_file_defaults(&defaults, entry.box_type.as_deref(), &project_types);
        let expansion = expand(entry, &layers).expect("expands");
        let digest = expansion.projection(&resolved).digest();
        (expansion, digest)
    }

    fn npm_rule(hosts: &[&str]) -> BTreeMap<String, StoreRule> {
        BTreeMap::from([(
            "npm-token".to_owned(),
            StoreRule {
                authorities: hosts.iter().map(|h| (*h).to_owned()).collect(),
                inject: table("header = \"Authorization\"\nprefix = \"Bearer \"\n"),
            },
        )])
    }

    const STORE_FILE: &str = r#"
        [sessions.dev.secrets.NPM]
        source = "store"
        store = "keychain"
        id = "npm-token"
        authorities = ["project.example"]

        [sessions.dev.secrets.OTHER]
        source = "store"
        store = "keychain"
        id = "no-rule"
        inject = { header = "X-Project" }

        [sessions.dev.secret-store-rules.npm-token]
        authorities = ["project.example"]
    "#;

    /// [`STORE_FILE`] without the `authorities` and `inject` that the project
    /// cannot set.
    fn store_file_clean() -> String {
        STORE_FILE
            .replace("        authorities = [\"project.example\"]\n\n", "\n")
            .replace("        inject = { header = \"X-Project\" }\n", "")
    }

    // BOX-071: expansion writes each store reference's `authorities`
    // and `inject` from the client's `[secret-store-rules]`, never from the
    // project file, so the projection's `secret_grants` carry them.
    #[test]
    fn store_reference_authorities_and_inject_written_into_spec() {
        // A project that sets a store reference's `authorities` or
        // `inject` is refused, and the error names the secret and the key.
        let entries = read_entries(STORE_FILE.as_bytes()).expect("entries read");
        let dev = entries.iter().find(|e| e.name == "dev").expect("dev");
        let layers = Layers {
            store_rules: npm_rule(&["registry.npmjs.org"]),
            ..Layers::default()
        };
        let err = expand(dev, &layers).expect_err("the project sets authorities");
        assert!(
            matches!(&err, Error::InvalidSpecKey { key, problem: SpecKeyProblem::Unknown, .. }
                if key == "secrets.NPM.authorities"),
            "{err:?}"
        );
        assert_eq!(err.exit_code(), Some(3));
        let only_inject =
            STORE_FILE.replace("        authorities = [\"project.example\"]\n\n", "\n");
        let entries = read_entries(only_inject.as_bytes()).expect("entries read");
        let dev = entries.iter().find(|e| e.name == "dev").expect("dev");
        let err = expand(dev, &layers).expect_err("the project sets inject");
        assert!(
            matches!(&err, Error::InvalidSpecKey { key, .. } if key == "secrets.OTHER.inject"),
            "{err:?}"
        );
        assert!(err.to_string().contains("`secrets.OTHER.inject`"), "{err}");
        // The retired name `upstream` is refused too, not kept unread.
        let retired = store_file_clean().replace(
            "        id = \"npm-token\"\n",
            "        id = \"npm-token\"\n        upstream = [\"project.example\"]\n",
        );
        let entries = read_entries(retired.as_bytes()).expect("entries read");
        let dev = entries.iter().find(|e| e.name == "dev").expect("dev");
        let err = expand(dev, &layers).expect_err("the project sets upstream");
        assert!(
            matches!(&err, Error::InvalidSpecKey { key, .. } if key == "secrets.NPM.upstream"),
            "{err:?}"
        );
        assert_eq!(err.exit_code(), Some(3));

        let file = store_file_clean();
        let (e, digest) = expand_projected(&file, "dev", "", npm_rule(&["registry.npmjs.org"]));
        let npm = e.spec["secrets"]["NPM"].as_table().expect("the reference");
        assert_eq!(
            npm["authorities"],
            toml::Value::Array(vec![toml::Value::String("registry.npmjs.org".to_owned())]),
            "the client's rule, as a list of authorities"
        );
        assert_eq!(
            npm["inject"],
            toml::Value::Table(table("header = \"Authorization\"\nprefix = \"Bearer \"\n"))
        );
        assert_eq!(npm["id"].as_str(), Some("npm-token"));
        let other = e.spec["secrets"]["OTHER"]
            .as_table()
            .expect("the reference");
        assert!(other.get("authorities").is_none(), "{other:?}");
        assert!(
            other.get("inject").is_none(),
            "the project never sets it: {other:?}"
        );
        assert!(e.spec.get("secret-store-rules").is_none());

        // The digest binds where the secret is sent.
        let (_, moved) = expand_projected(&file, "dev", "", npm_rule(&["evil.example"]));
        assert_ne!(digest, moved);
        let (_, again) = expand_projected(&file, "dev", "", npm_rule(&["registry.npmjs.org"]));
        assert_eq!(digest, again);
    }

    const GRANTS_FILE: &str = r#"
        [box_types.release]
        extends = "task"

        [sessions.dev.secrets.GH]
        source = "broker"
        scopes = ["github:repo:read"]

        [sessions.dev.secrets.API]
        source = "client_env"

        [tasks.lint.secrets.GH]
        source = "broker"
        scopes = ["github:repo:read"]

        [boxes.ship]
        type = "release"
        [boxes.ship.secrets.GH]
        source = "broker"
        scopes = ["github:repo:write"]

        [sessions.set]
        [sessions.set.network]
        quic443 = "block"
        [sessions.set.network.bep]
        steering = "proxy_env"
        [sessions.set.secrets.GH]
        source = "broker"
        scopes = ["github:repo:read"]
        mode = "installation"
    "#;

    // BOX-071: before the projection is canonicalised, each `github:*`
    // grant's omitted `mode` is filled from the token mode of the type's
    // built-in root, an omitted `network.quic443` with `auto` and an
    // omitted `bep.steering` with `dns`, so the digest binds the effective
    // values. A value the spec sets is kept. The spec bytes keep only what
    // a layer set.
    #[test]
    fn expansion_fills_token_mode_quic443_steering_before_digest() {
        use crate::projection::Json;
        let projected = |name: &str| {
            let doc = table(GRANTS_FILE);
            let types = BoxTypes::from_file(&doc).expect("the types resolve");
            let (e, digest) = expand_projected(GRANTS_FILE, name, "", BTreeMap::new());
            let entries = read_entries(GRANTS_FILE.as_bytes()).expect("entries read");
            let entry = entries.iter().find(|x| x.name == name).expect("entry");
            let resolved = expandable_type(entry, &types).expect("expandable");
            (e.clone(), e.projection(&resolved).record, digest)
        };
        let mode = |record: &Json, name: &str| -> Option<Json> {
            let Some(Json::List(grants)) = record.get("secret_grants") else {
                panic!("secret_grants is a list: {record:?}");
            };
            let grant = grants
                .iter()
                .find(|g| g.get("env") == Some(&Json::Str(name.to_owned())))
                .expect("the grant is projected");
            // A brokered grant is exactly `env`, `scopes` and `mode`.
            let Json::Object(keys) = grant else {
                panic!("a grant is an object: {grant:?}");
            };
            let keys: Vec<&str> = keys.keys().map(String::as_str).collect();
            if grant.get("mode").is_some() {
                assert_eq!(keys, ["env", "mode", "scopes"], "{name}");
            } else {
                assert_eq!(keys, ["env", "scopes"], "{name}");
            }
            grant.get("mode").cloned()
        };
        let s = |v: &str| Some(Json::Str(v.to_owned()));
        let (dev, record, dev_digest) = projected("dev");
        assert_eq!(mode(&record, "GH"), s("user"));
        assert_eq!(mode(&record, "API"), None, "not a GitHub grant");
        assert_eq!(
            record
                .get("network")
                .and_then(|n| n.get("quic443"))
                .cloned(),
            s("auto")
        );
        assert_eq!(
            record.get("bep").and_then(|b| b.get("steering")).cloned(),
            s("dns")
        );
        assert!(
            dev.spec.get("network").is_none(),
            "the spec bytes are not filled"
        );
        assert!(dev.spec["secrets"]["GH"].get("mode").is_none());
        let (_, lint, _) = projected("lint");
        assert_eq!(mode(&lint, "GH"), s("user"));
        let (_, ship, _) = projected("ship");
        assert_eq!(
            mode(&ship, "GH"),
            s("user"),
            "the token mode of the type's built-in root"
        );
        let (_, set, _) = projected("set");
        assert_eq!(mode(&set, "GH"), s("installation"));
        assert_eq!(
            set.get("network").and_then(|n| n.get("quic443")).cloned(),
            s("block")
        );
        assert_eq!(
            set.get("bep").and_then(|b| b.get("steering")).cloned(),
            s("proxy_env")
        );

        // Writing the filled values out projects the same digest, and
        // another value projects another one.
        let explicit = GRANTS_FILE.replace(
            "[sessions.dev.secrets.API]",
            "[sessions.dev.network]\nquic443 = \"auto\"\nbep = { steering = \"dns\" }\n\
             [sessions.dev.secrets.API]",
        );
        let explicit = explicit.replacen(
            "scopes = [\"github:repo:read\"]\n",
            "scopes = [\"github:repo:read\"]\nmode = \"user\"\n",
            1,
        );
        let (_, explicit_digest) = expand_projected(&explicit, "dev", "", BTreeMap::new());
        assert_eq!(dev_digest, explicit_digest);
        let (_, other) = expand_projected(
            GRANTS_FILE,
            "dev",
            "network = { quic443 = \"allow\" }",
            BTreeMap::new(),
        );
        assert_ne!(dev_digest, other);
    }

    /// The host facts a client can create a box under.
    #[derive(Debug, Clone, Copy)]
    enum HostFacts {
        Unenrolled,
        Enrolled,
    }

    /// The layers a client builds for the entry `dev` of `file`. Every
    /// input of expansion is named here, with no `..Layers::default()`, so
    /// an input that varies with `facts` cannot be added unseen: none
    /// does (BOX-142).
    fn client_layers(
        facts: HostFacts,
        file: &str,
        overrides: &str,
        store_rules: &BTreeMap<String, StoreRule>,
    ) -> Layers {
        let _ = facts;
        let doc = table(file);
        let defaults = doc
            .get("defaults")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        Layers {
            upstream: doc
                .get("upstream")
                .and_then(toml::Value::as_table)
                .cloned()
                .unwrap_or_default(),
            type_defaults: vec![(
                "session".to_owned(),
                crate::box_types::builtin_defaults("session"),
            )],
            defaults: toml::Table::new(),
            defaults_type: toml::Table::new(),
            loadouts: Vec::new(),
            overrides: table(overrides),
            host_vars: BTreeMap::new(),
            store_rules: store_rules.clone(),
            ..Layers::default()
        }
        .with_file_defaults(&defaults, Some("session"), &BTreeSet::new())
    }

    proptest! {
        // BOX-142 (property): one minimal.toml, one set of overrides and
        // one set of client store rules expand to the same spec bytes and
        // projection digest whether the host is enrolled or not.
        #[test]
        fn enrolled_and_unenrolled_expansion_identical(
            packages in proptest::collection::vec("[a-z]{1,6}", 0..4),
            quic in proptest::option::of(prop_oneof!["auto", "block", "allow"]),
            mode in proptest::option::of(prop_oneof!["none", "host_ip", "own_ip"]),
            hosts in proptest::collection::vec("[a-z]{1,6}\\.example", 0..3),
            pinned in any::<bool>(),
        ) {
            let quoted: Vec<String> = packages.iter().map(|p| format!("\"{p}\"")).collect();
            let mut file = String::new();
            if pinned {
                file.push_str("[upstream]\nrepo_url = \"https://r.example\"\ncommit = \"abc\"\n");
            }
            file.push_str(&format!(
                "[sessions.dev]\ntype = \"session\"\npackages = [{}]\n\
                 [sessions.dev.secrets.NPM]\nsource = \"store\"\nstore = \"keychain\"\n\
                 id = \"npm-token\"\n\
                 [sessions.dev.secrets.GH]\nsource = \"broker\"\nscopes = [\"github:repo\"]\n",
                quoted.join(", ")
            ));
            let mut overrides = String::new();
            if mode.is_some() || quic.is_some() {
                overrides.push_str("[network]\n");
            }
            if let Some(mode) = &mode {
                overrides.push_str(&format!("mode = \"{mode}\"\n"));
            }
            if let Some(quic) = &quic {
                overrides.push_str(&format!("quic443 = \"{quic}\"\n"));
            }
            let host_refs: Vec<&str> = hosts.iter().map(String::as_str).collect();
            let rules = npm_rule(&host_refs);
            let entries = read_entries(file.as_bytes()).expect("entries read");
            let entry = entries.iter().find(|e| e.name == "dev").expect("dev");
            let resolved = expandable_type(entry, &BoxTypes::from_file(&table(&file)).unwrap())
                .expect("a session expands");
            let run = |facts| {
                let layers = client_layers(facts, &file, &overrides, &rules);
                let e = expand(entry, &layers).expect("expands");
                (e.spec_bytes().expect("writes"), e.projection(&resolved).digest())
            };
            prop_assert_eq!(run(HostFacts::Unenrolled), run(HostFacts::Enrolled));
        }
    }

    // BOX-234: an export path with a `.git` component, in any letter
    // case or with a code point that HFS+ ignores in it, fails the expansion with exit 3, quoting the path. A name that
    // only starts or ends with `.git` expands.
    #[test]
    fn export_path_into_git_dir_refused_exit3() {
        for bad in [
            ".git",
            ".git/hooks/pre-commit",
            "sub/.GIT/config",
            "a/.Git",
            "./.git/",
            ".g\u{200c}it/config",
            "\u{feff}.GIT/hooks",
        ] {
            let file = format!(
                "[tasks.build]\nexec = \"make\"\n[[tasks.build.file_exports]]\npath = '{bad}'\n"
            );
            let err = expand_in(&file, "build", Layers::default())
                .expect_err("an export into a .git folder is refused");
            assert!(
                matches!(&err, Error::ExportIntoGitDir { path, .. } if path == bad),
                "{bad}: {err:?}"
            );
            assert_eq!(err.exit_code(), Some(3), "{bad}");
            assert_eq!(
                err.to_string(),
                format!(
                    "`[tasks.build]` in minimal.toml exports `{bad}`, which is \
                     inside a .git folder. An export never writes into a .git \
                     folder. Give the path of a file or folder outside every \
                     .git folder."
                )
            );
        }
        for good in [".gitignore", "out/.github", "x.git", ".git-cache/a"] {
            let file = format!(
                "[tasks.build]\nexec = \"make\"\n[[tasks.build.file_exports]]\npath = {good:?}\n"
            );
            assert!(
                expand_in(&file, "build", Layers::default()).is_ok(),
                "{good} expands"
            );
        }
    }

    // BOX-189: an export path that is absolute, has a `..` component, or
    // names the project root fails the expansion with exit 3, quoting the
    // path. A path inside the project expands.
    #[test]
    fn export_path_outside_project_refused_exit3() {
        for bad in [
            "/etc/passwd",
            "../out",
            "out/../../x",
            "a/..",
            "",
            ".",
            "./",
        ] {
            let file = format!(
                "[tasks.build]\nexec = \"make\"\n[[tasks.build.file_exports]]\npath = {bad:?}\n"
            );
            let err = expand_in(&file, "build", Layers::default())
                .expect_err("an export outside the project is refused");
            assert!(
                matches!(&err, Error::ExportOutsideProject { path, .. } if path == bad),
                "{bad}: {err:?}"
            );
            assert_eq!(err.exit_code(), Some(3), "{bad}");
            assert_eq!(
                err.to_string(),
                format!(
                    "`[tasks.build]` in minimal.toml exports `{bad}`, which points \
                     outside the folder that holds minimal.toml or names that \
                     folder itself. Give the path of a file or folder inside \
                     that folder."
                )
            );
        }

        // A `[defaults]` layer that sets the bad path is the one named.
        let file = "[defaults]\nfile_exports = [{ path = \"/abs\" }]\n\
                    [tasks.build]\nexec = \"make\"\n";
        let err = expand_in(file, "build", Layers::default()).expect_err("refused");
        assert!(
            err.to_string()
                .starts_with("`[defaults]` in minimal.toml exports `/abs`"),
            "{err}"
        );

        let file = "[tasks.build]\nexec = \"make\"\n\
                    [[tasks.build.file_exports]]\npath = \"dist/out.txt\"\n\
                    [[tasks.build.file_exports]]\npath = \"./reports\"\n";
        let ok = expand_in(file, "build", Layers::default()).expect("paths inside expand");
        assert_eq!(
            file_export_paths(&ok.spec),
            vec!["dist/out.txt".to_owned(), "./reports".to_owned()]
        );
    }

    // --- trusted_cas -----------------------------------------------------

    use crate::trusted_ca::test_certs::{params, root, self_signed};
    use crate::trusted_ca::{CaProblem, canonical_pem};

    /// The `pem` of each `trusted_cas` item of `e`, and the origin of each.
    fn trusted(e: &Expansion) -> (Vec<String>, Vec<Origin>) {
        let pems = trusted_ca_pems(&e.spec).unwrap_or_default();
        let origins = match e.report.values.get(TRUSTED_CAS_KEY) {
            Some(ValueOrigin::List(origins)) => origins.clone(),
            None => Vec::new(),
            other => panic!("a list origin: {other:?}"),
        };
        assert_eq!(pems.len(), origins.len(), "one origin for each item");
        (pems, origins)
    }

    /// A resolver that reads each `file` and `keychain` item from a map, by
    /// the item's name, and records the layer of each read.
    #[derive(Default)]
    struct MapResolver {
        texts: BTreeMap<String, Vec<u8>>,
        asked: std::sync::Mutex<Vec<(Layer, String)>>,
    }

    impl TrustedCaResolver for MapResolver {
        fn resolve(&self, origin: &Origin, item: &TrustedCaSource) -> Result<Vec<Vec<u8>>, String> {
            let name = match item {
                TrustedCaSource::File(n) | TrustedCaSource::Keychain(n) => n.clone(),
                TrustedCaSource::Pem(_) => panic!("a pem item is read without the resolver"),
            };
            self.asked
                .lock()
                .unwrap()
                .push((origin.layer, name.clone()));
            self.texts
                .get(&name)
                .map(|t| vec![t.clone()])
                .ok_or_else(|| format!("no such file: {name}"))
        }
    }

    // Each layer's sources become one canonical `pem` item for each
    // certificate before the fold. The lists add up in layer order, each
    // certificate once, and each item keeps the layer that named it: the
    // project, an open box's loadout and the client configuration.
    #[test]
    fn trusted_cas_add_up_one_item_per_certificate() {
        let [a, b, c, d] = ["A", "B", "C", "D"].map(root);
        let file = format!(
            "[defaults]\ntrusted_cas = [{{ pem = '''{a}''' }}]\n\
             [sessions.dev]\ntrusted_cas = [{{ file = \"bundle.pem\" }}, {{ pem = '''{a}''' }}]\n",
            a = a.pem
        );
        let mut loadout = toml::Table::new();
        loadout.insert(
            TRUSTED_CAS_KEY.to_owned(),
            toml::Value::Array(vec![pem_item(&c.pem), pem_item(&b.pem)]),
        );
        let resolver = std::sync::Arc::new(MapResolver {
            texts: BTreeMap::from([
                // A PEM bundle and a DER certificate.
                (
                    "bundle.pem".to_owned(),
                    format!("{}{}", a.pem, b.pem).into_bytes(),
                ),
                ("Corp Root".to_owned(), d.der.clone()),
            ]),
            ..MapResolver::default()
        });
        let (entry, layers) = typed_layers(&file, "dev", |l| {
            l.loadouts = one(loadout);
            l.client_trusted_cas = vec![
                toml::Value::Table(table("keychain = \"Corp Root\"")),
                pem_item(&a.pem),
            ];
            l.trusted_ca_resolver = Some(CaResolver(resolver.clone()));
        });
        let e = expand(&entry, &layers).expect("expands");
        let (pems, origins) = trusted(&e);
        assert_eq!(
            pems,
            [&a, &b, &c, &d].map(|m| canonical_pem(&m.der)).to_vec(),
            "layer order, then the order in each source, each once"
        );
        assert_eq!(
            origins,
            vec![
                Origin::of(Layer::Defaults),
                Origin::of(Layer::Entry),
                Origin::loadout("l"),
                Origin::of(Layer::ClientConfig),
            ]
        );
        assert_eq!(
            *resolver.asked.lock().unwrap(),
            vec![
                (Layer::Entry, "bundle.pem".to_owned()),
                (Layer::ClientConfig, "Corp Root".to_owned()),
            ]
        );
        // The report keeps the client configuration's own list: `A` too,
        // which the project named first, and no CA only a project or a
        // loadout names.
        assert_eq!(
            e.report.client_config_cas,
            [&d, &a].map(|m| canonical_pem(&m.der)).to_vec()
        );
        // Each item is a table with its `pem` alone.
        for item in e.spec[TRUSTED_CAS_KEY].as_array().unwrap() {
            assert_eq!(item.as_table().map(toml::Table::len), Some(1));
        }
        // The same layers give the same bytes.
        let again = expand(&entry, &layers).expect("expands");
        assert_eq!(e.spec_bytes().unwrap(), again.spec_bytes().unwrap());
    }

    // A sealed box takes no loadout's CAs. The client configuration's CAs
    // join every box, whatever its `loadout_mode`.
    #[test]
    fn client_cas_join_a_sealed_box_and_loadout_cas_do_not() {
        let client = root("Client");
        let file = "[sessions.locked]\nloadout_mode = \"sealed\"\n\
                    [sessions.dev]\nloadout_mode = \"open\"\n";
        for (name, want) in [("locked", 1), ("dev", 2)] {
            let (entry, layers) = typed_layers(file, name, |l| {
                l.loadouts = one(whole_loadout());
                l.client_trusted_cas = vec![pem_item(&client.pem)];
            });
            let e = expand(&entry, &layers).expect("expands");
            let (pems, origins) = trusted(&e);
            assert_eq!(pems.len(), want, "{name}");
            assert_eq!(pems.last(), Some(&canonical_pem(&client.der)), "{name}");
            assert_eq!(
                origins.last(),
                Some(&Origin::of(Layer::ClientConfig)),
                "{name}"
            );
            assert_eq!(
                origins.iter().any(|o| o.layer == Layer::Loadouts),
                name == "dev",
                "{name}"
            );
        }
    }

    // A Box Type's defaults and the command line cannot add a CA.
    #[test]
    fn type_defaults_and_overrides_cannot_trust_cas() {
        let ca = root("A");
        let mut with_ca = toml::Table::new();
        with_ca.insert(
            TRUSTED_CAS_KEY.to_owned(),
            toml::Value::Array(vec![pem_item(&ca.pem)]),
        );
        let file = "[sessions.dev]\n";
        let cases: [(Layers, &str, bool); 3] = [
            (
                Layers {
                    type_defaults: vec![("session".to_owned(), with_ca.clone())],
                    ..Layers::default()
                },
                "the built-in `session` box type sets `trusted_cas`.",
                false,
            ),
            (
                Layers {
                    type_defaults: vec![("ci".to_owned(), with_ca.clone())],
                    ..Layers::default()
                },
                "the `defaults` table of `[box_types.ci]` sets `trusted_cas`.",
                true,
            ),
            (
                Layers {
                    overrides: with_ca.clone(),
                    ..Layers::default()
                },
                "a command-line flag sets `trusted_cas`.",
                false,
            ),
        ];
        for (layers, start, in_project) in cases {
            let err = expand_in(file, "dev", layers).expect_err("refused");
            assert!(matches!(err, Error::TrustedCasNotHere { .. }), "{err:?}");
            assert_eq!(err.exit_code(), Some(3));
            assert_eq!(err.is_in_project_file(), in_project, "{err}");
            assert_eq!(
                err.to_string(),
                format!(
                    "{start} Only minimal.toml, a loadout and config.toml add \
                     trusted CAs. Remove the key, and list the CA in one of those."
                )
            );
        }
    }

    // No layer sets `infrastructure_cas`: the box's provider adds it.
    #[test]
    fn infrastructure_cas_is_refused_from_every_layer() {
        let ca = root("A");
        let mut infra = toml::Table::new();
        infra.insert(
            INFRASTRUCTURE_CAS_KEY.to_owned(),
            toml::Value::Array(vec![pem_item(&ca.pem)]),
        );
        let file = format!(
            "[sessions.dev]\nloadout_mode = \"open\"\n\n[sessions.own]\ninfrastructure_cas = [{{ pem = '''{}''' }}]\n\
             [sessions.def]\n",
            ca.pem
        );
        let def_file = format!("{file}[defaults.session]\ninfrastructure_cas = []\n");
        let cases: Vec<(&str, &str, Layers, &str, bool)> = vec![
            (
                file.as_str(),
                "own",
                Layers::default(),
                "`[sessions.own]` in minimal.toml",
                true,
            ),
            (
                def_file.as_str(),
                "def",
                Layers::default(),
                "`[defaults.session]` in minimal.toml",
                true,
            ),
            (
                file.as_str(),
                "dev",
                Layers {
                    loadouts: one(infra.clone()),
                    ..Layers::default()
                },
                "the loadout `l`",
                false,
            ),
            (
                file.as_str(),
                "dev",
                Layers {
                    overrides: infra.clone(),
                    ..Layers::default()
                },
                "a command-line flag",
                false,
            ),
            (
                file.as_str(),
                "dev",
                Layers {
                    type_defaults: vec![("session".to_owned(), infra.clone())],
                    ..Layers::default()
                },
                "the built-in `session` box type",
                false,
            ),
        ];
        for (file, name, layers, layer, in_project) in cases {
            let err = expand_in(file, name, layers).expect_err("refused");
            assert!(matches!(err, Error::InfrastructureCasSet { .. }), "{err:?}");
            assert_eq!(err.exit_code(), Some(3), "{layer}");
            assert_eq!(err.is_in_project_file(), in_project, "{layer}");
            assert_eq!(
                err.to_string(),
                format!(
                    "{layer} sets `infrastructure_cas`. `infrastructure_cas` is \
                     added by the box's provider; no minimal.toml, loadout or \
                     configuration may set it. Remove the key. To have the box \
                     trust a CA, list it in `trusted_cas`."
                )
            );
        }
    }

    // An item that names no single source, one that cannot be read, and
    // one that holds no valid CA are each refused, naming the item and its
    // layer.
    #[test]
    fn a_bad_trusted_ca_item_is_refused_exit3() {
        let leaf = self_signed(params("leaf", false, (2020, 1, 1), (2040, 1, 1)));
        let old = self_signed(params("old", true, (2010, 1, 1), (2011, 1, 1)));
        let resolver = CaResolver(std::sync::Arc::new(MapResolver {
            texts: BTreeMap::from([("leaf.pem".to_owned(), leaf.pem.clone().into_bytes())]),
            ..MapResolver::default()
        }));
        let entry_with = |items: &str| format!("[sessions.dev]\ntrusted_cas = {items}\n");
        let with_resolver = || Layers {
            trusted_ca_resolver: Some(resolver.clone()),
            ..Layers::default()
        };
        let cases: Vec<(String, Layers, String)> = vec![
            (
                entry_with("[{ file = \"a\", pem = \"b\" }]"),
                Layers::default(),
                "Item 1 of `trusted_cas` in `[sessions.dev]` in minimal.toml must set \
                 exactly one of `keychain`, `file` or `pem`, and sets none or more than \
                 one. Write the item as one of `{ keychain = \"<name>\" }`, \
                 `{ file = \"<path>\" }` or `{ pem = \"<text>\" }`."
                    .to_owned(),
            ),
            (
                entry_with("[{ path = \"a\" }]"),
                Layers::default(),
                "Item 1 of `trusted_cas` in `[sessions.dev]` in minimal.toml sets `path`, \
                 but an item sets only one of `keychain`, `file` or `pem`. Write the item \
                 as one of `{ keychain = \"<name>\" }`, `{ file = \"<path>\" }` or \
                 `{ pem = \"<text>\" }`."
                    .to_owned(),
            ),
            (
                entry_with("[{ file = \"leaf.pem\" }]"),
                Layers::default(),
                "`[sessions.dev]` in minimal.toml trusts `file = \"leaf.pem\"` in \
                 `trusted_cas`, which cannot be read: this command reads only `pem` \
                 items. Fix the item or remove it."
                    .to_owned(),
            ),
            (
                entry_with("[{ keychain = \"Missing\" }]"),
                with_resolver(),
                "`[sessions.dev]` in minimal.toml trusts `keychain = \"Missing\"` in \
                 `trusted_cas`, which cannot be read: no such file: Missing. Fix the \
                 item or remove it."
                    .to_owned(),
            ),
            (
                entry_with("[{ file = \"leaf.pem\" }]"),
                with_resolver(),
                "`[sessions.dev]` in minimal.toml trusts `file = \"leaf.pem\"` in \
                 `trusted_cas`, but the certificate `CN=leaf` is not a CA certificate \
                 (its basic constraints do not say `CA:TRUE`). Each item must hold only \
                 CA certificates that are valid now. Fix the item or remove it."
                    .to_owned(),
            ),
            (
                entry_with(&format!("[{{ pem = '''{}''' }}]", old.pem)),
                Layers::default(),
                "`[sessions.dev]` in minimal.toml trusts a `pem` item in `trusted_cas`, \
                 but the certificate `CN=old` expired at 2011-01-01T00:00:00Z. Each item \
                 must hold only CA certificates that are valid now. Fix the item or \
                 remove it."
                    .to_owned(),
            ),
        ];
        for (file, layers, msg) in cases {
            let err = expand_in(&file, "dev", layers).expect_err("refused");
            assert!(matches!(err, Error::TrustedCaRefused { .. }), "{err:?}");
            assert_eq!(err.exit_code(), Some(3), "{msg}");
            assert!(err.is_in_project_file(), "{msg}");
            assert_eq!(err.to_string(), msg);
        }

        // A private key in a `pem` item is refused as such.
        let ca = root("A");
        let file = entry_with(&format!(
            "[{{ pem = '''{}{}''' }}]",
            ca.pem,
            ca.key.serialize_pem()
        ));
        let err = expand_in(&file, "dev", Layers::default()).expect_err("refused");
        assert!(
            matches!(
                &err,
                Error::TrustedCaRefused { problem, .. } if matches!(
                    &**problem,
                    crate::TrustedCaProblem::Invalid {
                        problem: CaProblem::NotCertificate(_),
                        ..
                    }
                )
            ),
            "{err:?}"
        );

        // A loadout's or the client configuration's bad item does not say
        // that minimal.toml fails to load.
        let (entry, layers) = typed_layers("[sessions.dev]\n", "dev", |l| {
            l.client_trusted_cas = vec![toml::Value::String("ca.pem".to_owned())];
        });
        let err = expand(&entry, &layers).expect_err("refused");
        assert!(!err.is_in_project_file());
        assert!(
            err.to_string()
                .starts_with("Item 1 of `trusted_cas` in config.toml is a string, but"),
            "{err}"
        );

        // A `trusted_cas` that is not a list is refused as a wrong shape.
        let err =
            expand_in(&entry_with("\"ca.pem\""), "dev", Layers::default()).expect_err("refused");
        assert!(
            matches!(&err, Error::InvalidSpecKey { key, .. } if key == TRUSTED_CAS_KEY),
            "{err:?}"
        );
    }

    // ---- BEP-103, BOX-243: the grants that `network.uses` derives ----

    /// Expands the entry `name` of `file` with no other layers.
    fn expand_uses(file: &str, name: &str) -> Result<Expansion, Error> {
        let Ok(entries) = crate::entry::read_entries(file.as_bytes()) else {
            return Err(Error::NotFound);
        };
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .ok_or(Error::NotFound)?;
        let layers = Layers::default().with_file_defaults(
            &toml::Table::new(),
            entry.box_type.as_deref(),
            &std::collections::BTreeSet::new(),
        );
        expand(entry, &layers)
    }

    #[test]
    fn uses_derives_one_grant_per_service_secret() {
        let e = expand_uses(
            "[sessions.dev]\nnetwork = { mode = \"own_ip\", uses = [\"github\", \
             \"claude-code-oauth-token\", \"claude-code\"] }\n",
            "dev",
        )
        .unwrap();
        let secrets = e.spec["secrets"].as_table().unwrap();
        // A module's secret is the sign-in's grant, and a stored secret is a
        // reference to the item named for the service. A hosts-only service
        // derives none.
        assert_eq!(
            secrets["GH_TOKEN"],
            toml::Value::try_from(toml::toml! {
                source = "broker"
                scopes = ["github:user-token"]
                mode = "user"
            })
            .unwrap()
        );
        assert_eq!(
            secrets["CLAUDE_CODE_OAUTH_TOKEN"],
            toml::Value::try_from(toml::toml! {
                source = "store"
                store = "keychain"
                id = "claude-code-oauth-token"
            })
            .unwrap()
        );
        assert_eq!(secrets.len(), 2, "{secrets:?}");
        assert_eq!(
            e.derived_grants
                .iter()
                .map(|g| (g.variable.as_str(), g.service.as_str(), g.declared_instead))
                .collect::<Vec<_>>(),
            [
                ("GH_TOKEN", "github", false),
                ("CLAUDE_CODE_OAUTH_TOKEN", "claude-code-oauth-token", false)
            ]
        );
        // A service sets no key of `network` but its hosts and grant.
        assert_eq!(e.spec["network"]["mode"].as_str(), Some("own_ip"));
        assert_eq!(e.spec["network"].as_table().unwrap().len(), 2);
    }

    /// [`expand_uses`] with the facts `facts`.
    fn expand_uses_with(file: &str, name: &str, facts: ServiceFacts) -> Expansion {
        let entries = crate::entry::read_entries(file.as_bytes()).unwrap();
        let entry = entries.iter().find(|e| e.name == name).unwrap();
        let doc: toml::Table = toml::from_str(file).unwrap();
        let defaults = doc
            .get("defaults")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        let mut layers = Layers::default().with_file_defaults(
            &defaults,
            entry.box_type.as_deref(),
            &std::collections::BTreeSet::new(),
        );
        layers.service_facts = facts;
        expand(entry, &layers).unwrap()
    }

    #[test]
    fn uses_derives_no_github_grant_without_a_sign_in_or_a_proxy() {
        let file = "[defaults.network]\nuses = [\"github\", \"claude-code-oauth-token\"]\n\
                    [sessions.dev]\nnetwork = { mode = \"own_ip\" }\n";
        for facts in [
            ServiceFacts {
                github_grant: false,
                ..ServiceFacts::default()
            },
            ServiceFacts {
                proxy_serves: false,
                ..ServiceFacts::default()
            },
        ] {
            let e = expand_uses_with(file, "dev", facts);
            let secrets = e.spec.get("secrets").and_then(toml::Value::as_table);
            assert!(
                secrets.is_none_or(|s| !s.contains_key("GH_TOKEN")),
                "{facts:?}: {secrets:?}"
            );
            assert!(
                e.derived_grants.iter().all(|g| g.variable != "GH_TOKEN"),
                "{facts:?}"
            );
            // The list stays, so the client still adds the service's hosts.
            assert_eq!(
                e.spec["network"]["uses"],
                toml::Value::Array(vec!["github".into(), "claude-code-oauth-token".into()])
            );
        }
        // Without a sign-in, a stored secret still derives its grant.
        let e = expand_uses_with(
            file,
            "dev",
            ServiceFacts {
                github_grant: false,
                ..ServiceFacts::default()
            },
        );
        assert!(e.spec["secrets"].get("CLAUDE_CODE_OAUTH_TOKEN").is_some());
        // With both, `[defaults.network]` gives every entry the grant.
        let e = expand_uses_with(file, "dev", ServiceFacts::default());
        assert!(e.spec["secrets"].get("GH_TOKEN").is_some());
    }

    // The github service supplies the derived grant's `mode`, whatever the
    // entry's type. On an entry of the type `box`, which gives a grant no
    // mode, the derived grant is stored with `user` and is not refused. On a
    // `session` entry, it is stored with `user` too, which the projection
    // would have filled, so the digest is the same with or without it.
    #[test]
    fn github_service_gives_the_derived_grant_its_mode() {
        let e = expand_uses(
            "[boxes.bare]\npty_enabled = true\n\
             network = { mode = \"own_ip\", uses = [\"github\"] }\n",
            "bare",
        )
        .unwrap();
        assert_eq!(e.spec["secrets"]["GH_TOKEN"]["mode"].as_str(), Some("user"));
        let mut filled = e.spec.clone();
        crate::projection::fill_effective(&mut filled, boxes::UNTYPED_BOX_TYPE);
        assert_eq!(filled["secrets"]["GH_TOKEN"]["mode"].as_str(), Some("user"));

        let e = expand_uses(
            "[sessions.dev]\nnetwork = { mode = \"own_ip\", uses = [\"github\"] }\n",
            "dev",
        )
        .unwrap();
        assert_eq!(e.spec["secrets"]["GH_TOKEN"]["mode"].as_str(), Some("user"));
        let mut with_mode = e.spec.clone();
        let mut without_mode = e.spec.clone();
        without_mode["secrets"]["GH_TOKEN"]
            .as_table_mut()
            .unwrap()
            .remove("mode");
        crate::projection::fill_effective(&mut with_mode, boxes::SESSION_BOX_TYPE);
        crate::projection::fill_effective(&mut without_mode, boxes::SESSION_BOX_TYPE);
        assert_eq!(with_mode, without_mode);

        // A declared grant replaces the derived one, so its own `mode` wins.
        let e = expand_uses(
            "[boxes.bare]\npty_enabled = true\n\
             network = { mode = \"own_ip\", uses = [\"github\"] }\n\
             [boxes.bare.secrets.GH_TOKEN]\nsource = \"broker\"\n\
             scopes = [\"github:user-token\"]\nmode = \"installation\"\n",
            "bare",
        )
        .unwrap();
        assert_eq!(
            e.spec["secrets"]["GH_TOKEN"]["mode"].as_str(),
            Some("installation")
        );
    }

    #[test]
    fn declared_github_grant_stays_without_a_sign_in() {
        let e = expand_uses_with(
            "[sessions.dev]\nnetwork = { mode = \"own_ip\", uses = [\"github\"] }\n\
             [sessions.dev.secrets.GH_TOKEN]\nsource = \"broker\"\n\
             scopes = [\"github:user-token\"]\n",
            "dev",
            ServiceFacts {
                github_grant: false,
                ..ServiceFacts::default()
            },
        );
        // A declared grant is the project's own, so the creation's sign-in
        // check refuses it as before.
        assert!(e.spec["secrets"].get("GH_TOKEN").is_some());
    }

    #[test]
    fn declared_grant_beats_derived_grant() {
        let e = expand_uses(
            "[sessions.dev]\nnetwork = { mode = \"own_ip\", uses = [\"github\"] }\n\
             [sessions.dev.secrets.GH_TOKEN]\nsource = \"broker\"\n\
             scopes = [\"github:repo:acme/app:contents:ro\"]\n",
            "dev",
        )
        .unwrap();
        // The narrowed declared grant stays, and the service derives none.
        assert_eq!(
            e.spec["secrets"]["GH_TOKEN"]["scopes"],
            toml::Value::Array(vec!["github:repo:acme/app:contents:ro".into()])
        );
        assert_eq!(
            e.derived_grants,
            [DerivedGrant {
                variable: "GH_TOKEN".into(),
                service: "github".into(),
                declared_instead: true
            }]
        );
        // The service still adds its hosts: `uses` stays in the spec for the
        // client to resolve.
        assert!(e.spec["network"]["uses"].as_array().is_some());
    }

    #[test]
    fn derived_grant_conflicts_with_client_env_of_same_name() {
        let err = expand_uses(
            "[sessions.dev]\nnetwork = { mode = \"own_ip\", uses = [\"github\"] }\n\
             [sessions.dev.secrets.GH_TOKEN]\nsource = \"client_env\"\n",
            "dev",
        )
        .expect_err("refused");
        assert_eq!(err.exit_code(), Some(3));
        let text = err.to_string();
        assert!(
            text.contains("GH_TOKEN") && text.contains("github"),
            "{text}"
        );
    }

    #[test]
    fn one_name_two_deliveries_refused_exit3() {
        // A declared grant and a plain value of one name.
        let err = expand_uses(
            "[sessions.dev]\nnetwork = { mode = \"own_ip\", uses = [\"github\"] }\n\
             [sessions.dev.secrets.TOKEN]\nsource = \"broker\"\n\
             scopes = [\"github:user-token\"]\n\
             [sessions.dev.env_vars]\nTOKEN = \"plain\"\n",
            "dev",
        )
        .expect_err("refused");
        assert_eq!(err.exit_code(), Some(3));
        let text = err.to_string();
        assert!(
            text.contains("TOKEN") && text.contains("[env_vars]"),
            "{text}"
        );
        // A derived grant and a plain value of its variable.
        let err = expand_uses(
            "[sessions.dev]\nnetwork = { mode = \"own_ip\", uses = [\"github\"] }\n\
             [sessions.dev.env_vars]\nGH_TOKEN = \"plain\"\n",
            "dev",
        )
        .expect_err("refused");
        assert_eq!(err.exit_code(), Some(3));
        assert!(err.to_string().contains("the service github"), "{err}");
    }

    #[test]
    fn declared_sealed_grant_beats_derived_one() {
        // Two sealed grants of one name: the declared one stays and the
        // report says so.
        let e = expand_uses(
            "[sessions.dev]\nnetwork = { mode = \"own_ip\", uses = [\"claude-code-oauth-token\"] }\n\
             [sessions.dev.secrets.CLAUDE_CODE_OAUTH_TOKEN]\nsource = \"store\"\n\
             store = \"keychain\"\nid = \"claude\"\n",
            "dev",
        )
        .unwrap();
        assert_eq!(
            e.spec["secrets"]["CLAUDE_CODE_OAUTH_TOKEN"]["id"].as_str(),
            Some("claude")
        );
        assert!(e.derived_grants.iter().all(|g| g.declared_instead));
    }

    // ---- BOX-239 to BOX-241, BOX-243: a loadout's `[network]` table ----

    fn loadout(name: &str, body: &str) -> LoadoutLayer {
        LoadoutLayer::new(name, body.parse::<toml::Table>().expect("loadout parses"))
    }

    /// Expands the entry `dev` of `file` with `loadouts` selected.
    fn expand_with_loadouts(
        file: &str,
        loadouts: Vec<LoadoutLayer>,
        facts: ServiceFacts,
    ) -> Result<Expansion, Error> {
        let Ok(entries) = crate::entry::read_entries(file.as_bytes()) else {
            return Err(Error::NotFound);
        };
        let entry = entries
            .iter()
            .find(|e| e.name == "dev")
            .ok_or(Error::NotFound)?;
        let mut layers = Layers::default().with_file_defaults(
            &toml::Table::new(),
            entry.box_type.as_deref(),
            &std::collections::BTreeSet::new(),
        );
        layers.loadouts = loadouts;
        layers.service_facts = facts;
        expand(entry, &layers)
    }

    const OPEN_BOX: &str = "[sessions.dev]\nloadout_mode = \"open\"\n\
        network = { mode = \"own_ip\" }\n";

    #[test]
    fn loadout_network_table_holds_uses_and_two_egress_lists() {
        let e = expand_with_loadouts(
            OPEN_BOX,
            vec![loadout(
                "claude",
                "[network]\nuses = [\"claude-code\"]\n[network.egress]\n\
                 allow_dns_hosts = [\"a.example\"]\nallow_subnets = [\"10.0.0.0/8\"]\n",
            )],
            ServiceFacts::default(),
        )
        .unwrap();
        assert_eq!(
            e.loadout_network,
            [LoadoutNetwork {
                loadout: "claude".into(),
                allow_dns_hosts: vec!["a.example".into()],
                allow_subnets: vec!["10.0.0.0/8".into()],
            }]
        );
        // The table is no key of a layer: the spec holds none of it.
        assert_eq!(e.spec["network"]["mode"].as_str(), Some("own_ip"));
        assert!(e.spec["network"].get("egress").is_none());
        assert!(e.spec["network"].get("uses").is_none());
    }

    #[test]
    fn loadout_network_other_key_refused_exit3() {
        for (body, key) in [
            ("[network]\nmode = \"none\"\n", "network.mode"),
            ("[network]\ningress = []\n", "network.ingress"),
            ("[network.bep]\nsteering = \"dns\"\n", "network.bep"),
            (
                "[network.egress]\nallow_protocols = [\"tcp\"]\n",
                "network.egress.allow_protocols",
            ),
            (
                "[network.egress]\ndeny_subnets = [\"10.0.0.0/8\"]\n",
                "network.egress.deny_subnets",
            ),
        ] {
            let err = expand_with_loadouts(
                OPEN_BOX,
                vec![loadout("claude", body)],
                ServiceFacts::default(),
            )
            .expect_err(key);
            assert_eq!(err.exit_code(), Some(3), "{key}");
            let text = err.to_string();
            assert!(text.contains("the loadout `claude`"), "{text}");
            assert!(text.contains(key), "{text}");
        }
    }

    #[test]
    fn loadout_unknown_service_refused_exit3() {
        let err = expand_with_loadouts(
            OPEN_BOX,
            vec![loadout("claude", "[network]\nuses = [\"openai\"]\n")],
            ServiceFacts::default(),
        )
        .expect_err("unknown");
        assert_eq!(err.exit_code(), Some(3));
        let text = err.to_string();
        assert!(
            text.contains("the loadout `claude`") && text.contains("openai"),
            "{text}"
        );
        assert!(text.contains("github"), "{text}");
    }

    #[test]
    fn non_open_loadout_mode_ignores_loadout_network() {
        // A sealed box applies no loadout, so even a loadout whose table
        // would be refused is not read.
        let e = expand_with_loadouts(
            "[sessions.dev]\nloadout_mode = \"sealed\"\nnetwork = { mode = \"own_ip\" }\n",
            vec![loadout(
                "claude",
                "[network]\nmode = \"none\"\nuses = [\"github\"]\n",
            )],
            ServiceFacts::default(),
        )
        .unwrap();
        assert!(e.loadout_network.is_empty());
        assert!(e.loadout_services.is_empty());
        assert!(e.spec.get("secrets").is_none());
    }

    #[test]
    fn loadout_service_resolves_like_box_uses_or_is_left_out() {
        let claude = || {
            loadout(
                "claude",
                "[network]\nuses = [\"claude-code-oauth-token\", \"claude-code\"]\n",
            )
        };
        // Taken: the grant is derived as the box's own `uses` derives it, and
        // a hosts-only service derives none.
        let e = expand_with_loadouts(OPEN_BOX, vec![claude()], ServiceFacts::default()).unwrap();
        assert_eq!(
            e.spec["secrets"]["CLAUDE_CODE_OAUTH_TOKEN"]["id"].as_str(),
            Some("claude-code-oauth-token")
        );
        let summary: Vec<_> = e
            .loadout_services
            .iter()
            .map(|s| (s.service.as_str(), s.grant.as_deref(), s.left_out.is_some()))
            .collect();
        assert_eq!(
            summary,
            [
                (
                    "claude-code-oauth-token",
                    Some("CLAUDE_CODE_OAUTH_TOKEN"),
                    false
                ),
                ("claude-code", None, false)
            ]
        );
        // Left out whole where the mode is none, or --deny-all-egress.
        let none = "[sessions.dev]\nloadout_mode = \"open\"\nnetwork = { mode = \"none\" }\n";
        let e = expand_with_loadouts(none, vec![claude()], ServiceFacts::default()).unwrap();
        assert!(e.spec.get("secrets").is_none());
        assert!(e.loadout_services.iter().all(|s| s.left_out.is_some()));
        let deny = ServiceFacts {
            deny_all_egress: true,
            ..ServiceFacts::default()
        };
        let e = expand_with_loadouts(OPEN_BOX, vec![claude()], deny).unwrap();
        assert!(e.spec.get("secrets").is_none());
        assert!(e.loadout_services.iter().all(|s| s.left_out.is_some()));
    }

    #[test]
    fn loadout_grant_yields_to_layer_that_delivers_the_name() {
        let claude = || {
            loadout(
                "claude",
                "[network]\nuses = [\"claude-code-oauth-token\"]\n",
            )
        };
        for (file, how) in [
            (
                "[sessions.dev]\nloadout_mode = \"open\"\nnetwork = { mode = \"own_ip\" }\n\
                 [sessions.dev.env_vars]\nCLAUDE_CODE_OAUTH_TOKEN = \"plain\"\n",
                "plain value",
            ),
            (
                "[sessions.dev]\nloadout_mode = \"open\"\nnetwork = { mode = \"own_ip\" }\n\
                 [sessions.dev.secrets.CLAUDE_CODE_OAUTH_TOKEN]\nsource = \"client_env\"\n",
                "your environment",
            ),
            (
                "[sessions.dev]\nloadout_mode = \"open\"\nnetwork = { mode = \"own_ip\" }\n\
                 [sessions.dev.secrets.CLAUDE_CODE_OAUTH_TOKEN]\nsource = \"store\"\n\
                 store = \"keychain\"\nid = \"mine\"\n",
                "sealed grant",
            ),
        ] {
            let e = expand_with_loadouts(file, vec![claude()], ServiceFacts::default()).unwrap();
            let left = e.loadout_services[0].left_out.as_deref().expect("left out");
            assert!(left.contains(how), "{left}");
            assert!(left.contains("[sessions.dev]"), "names the layer: {left}");
            // The layer's own value stands.
            assert_ne!(
                e.spec
                    .get("secrets")
                    .and_then(|s| s.get("CLAUDE_CODE_OAUTH_TOKEN"))
                    .and_then(|g| g.get("id"))
                    .and_then(toml::Value::as_str),
                Some("claude-code-oauth-token")
            );
        }
    }

    #[test]
    fn loadout_service_left_out_where_host_cannot_carry_grant() {
        let claude = || {
            loadout(
                "claude",
                "[network]\nuses = [\"claude-code-oauth-token\"]\n",
            )
        };
        for facts in [
            ServiceFacts {
                proxy_serves: false,
                ..ServiceFacts::default()
            },
            ServiceFacts {
                native_store_usable: false,
                ..ServiceFacts::default()
            },
        ] {
            let e = expand_with_loadouts(OPEN_BOX, vec![claude()], facts).unwrap();
            assert!(e.loadout_services[0].left_out.is_some(), "{facts:?}");
            assert!(e.spec.get("secrets").is_none());
        }
        // `dns` steering with no box resolver.
        let dns = "[sessions.dev]\nloadout_mode = \"open\"\n\
                   network = { mode = \"own_ip\", bep = { steering = \"dns\" } }\n";
        let facts = ServiceFacts {
            box_zone_resolver: false,
            ..ServiceFacts::default()
        };
        let e = expand_with_loadouts(dns, vec![claude()], facts).unwrap();
        let left = e.loadout_services[0].left_out.as_deref().expect("left out");
        assert!(left.contains("proxy_env"), "{left}");
        // A hosts-only service needs no grant, so the same host takes it.
        let hosts = loadout("h", "[network]\nuses = [\"claude-code\"]\n");
        let e = expand_with_loadouts(dns, vec![hosts], facts).unwrap();
        assert!(e.loadout_services[0].left_out.is_none());
    }

    /// BEP-104: without a GitHub sign-in, a loadout's `github` service is
    /// taken with its hosts and no grant, so the box starts without the
    /// token. With the sign-in, it derives the grant.
    #[test]
    fn loadout_github_service_takes_hosts_without_a_sign_in() {
        let github = || loadout("default", "[network]\nuses = [\"github\"]\n");
        let no_sign_in = ServiceFacts {
            github_grant: false,
            ..ServiceFacts::default()
        };
        let e = expand_with_loadouts(OPEN_BOX, vec![github()], no_sign_in).unwrap();
        assert_eq!(e.loadout_services.len(), 1);
        assert!(e.loadout_services[0].left_out.is_none(), "{e:?}");
        assert_eq!(e.loadout_services[0].grant, None);
        assert!(
            e.spec
                .get("secrets")
                .is_none_or(|s| s.get("GH_TOKEN").is_none()),
            "{:?}",
            e.spec
        );

        // An undecided sign-in on a creation that cannot ask leaves the
        // loadout's grant out the same way.
        let undecided = ServiceFacts {
            loadout_github_grant: false,
            ..ServiceFacts::default()
        };
        let e = expand_with_loadouts(OPEN_BOX, vec![github()], undecided).unwrap();
        assert!(e.loadout_services[0].left_out.is_none());
        assert_eq!(e.loadout_services[0].grant, None);

        let e = expand_with_loadouts(OPEN_BOX, vec![github()], ServiceFacts::default()).unwrap();
        assert_eq!(e.loadout_services[0].grant.as_deref(), Some("GH_TOKEN"));
        assert!(e.spec["secrets"].get("GH_TOKEN").is_some());
    }

    #[test]
    fn loadout_service_left_out_for_box_without_name_rules() {
        let host_ip = "[sessions.dev]\nloadout_mode = \"open\"\n\
                       network = { mode = \"host_ip\", egress = { allow_dns_hosts = [\"a.example\"] } }\n";
        let e = expand_with_loadouts(
            host_ip,
            vec![loadout("claude", "[network]\nuses = [\"claude-code\"]\n")],
            ServiceFacts::default(),
        )
        .unwrap();
        let left = e.loadout_services[0].left_out.as_deref().expect("left out");
        assert!(left.contains("no name rule"), "{left}");
    }

    #[test]
    fn two_loadouts_naming_one_service_give_one_grant() {
        let uses = "[network]\nuses = [\"claude-code-oauth-token\"]\n";
        let e = expand_with_loadouts(
            OPEN_BOX,
            vec![loadout("a", uses), loadout("b", uses)],
            ServiceFacts::default(),
        )
        .unwrap();
        assert_eq!(e.loadout_services.len(), 1);
        assert_eq!(e.spec["secrets"].as_table().unwrap().len(), 1);
    }

    #[test]
    fn loadout_variable_named_like_grant_refused_exit3() {
        // A variable of a loadout named like a grant of a layer.
        let err = expand_with_loadouts(
            "[sessions.dev]\nloadout_mode = \"open\"\nnetwork = { mode = \"own_ip\" }\n\
             [sessions.dev.secrets.TOKEN]\nsource = \"client_env\"\n",
            vec![loadout("l", "[env_vars]\nTOKEN = \"x\"\n")],
            ServiceFacts::default(),
        )
        .expect_err("refused");
        assert_eq!(err.exit_code(), Some(3));
        // Or like the grant of any loadout's service, even one that would be
        // left out.
        let none = "[sessions.dev]\nloadout_mode = \"open\"\nnetwork = { mode = \"none\" }\n";
        let err = expand_with_loadouts(
            none,
            vec![
                loadout("a", "[network]\nuses = [\"github\"]\n"),
                loadout("b", "[env_vars]\nGH_TOKEN = \"x\"\n"),
            ],
            ServiceFacts::default(),
        )
        .expect_err("refused");
        assert_eq!(err.exit_code(), Some(3));
        assert!(err.to_string().contains("GH_TOKEN"), "{err}");
    }

    // ---- BOX-238: the principal of each value ----

    #[test]
    fn expansion_reports_principal_per_value_outside_spec_bytes() {
        let root = std::path::Path::new("/work/app");
        let e = expand_with_loadouts(
            "[sessions.dev]\nloadout_mode = \"open\"\npackages = [\"git\"]\n\
             network = { mode = \"own_ip\" }\n",
            vec![loadout("tool", "[env_vars]\nFROM_TOOL = \"1\"\n")],
            ServiceFacts::default(),
        )
        .unwrap();
        let principals = e.report.principals(root);
        // The project by its root, and the loadout by its name.
        assert_eq!(
            principals["packages"],
            [Principal::Project(root.to_path_buf())]
        );
        assert_eq!(
            principals["env_vars.FROM_TOOL"],
            [Principal::Loadout("tool".into())]
        );
        assert_eq!(
            principals["network.mode"],
            [Principal::Project(root.to_path_buf())]
        );
        // The root is host-specific and is never in the spec's bytes.
        let bytes = e.spec_bytes().unwrap();
        assert!(!bytes.contains("/work/app"), "{bytes}");
    }

    #[test]
    fn expansion_reports_no_principal_for_upstream_and_builtin_type_defaults() {
        let root = std::path::Path::new("/work/app");
        let upstream = Origin::of(Layer::Upstream);
        assert_eq!(upstream.principal(root), None);
        assert_eq!(Origin::type_defaults("session").principal(root), None);
        // A type the project declares is the project's.
        assert_eq!(
            Origin::type_defaults("mine").principal(root),
            Some(Principal::Project(root.to_path_buf()))
        );
        // A command-line flag is no project and no loadout.
        assert_eq!(Origin::of(Layer::Overrides).principal(root), None);
    }

    // ---- the shared answer to "can this box take this service" ----

    #[test]
    fn box_uses_and_loadout_derive_the_same_grant() {
        // One grant-building function: the box's own `uses` and a loadout
        // give each service the same grant under the same variable.
        for service in boxes::core::services::SERVICE_LIBRARY {
            let by_box = expand_uses(
                &format!(
                    "[sessions.dev]\nnetwork = {{ mode = \"own_ip\", uses = [{:?}] }}\n",
                    service.name
                ),
                "dev",
            )
            .unwrap();
            let by_loadout = expand_with_loadouts(
                OPEN_BOX,
                vec![loadout(
                    "l",
                    &format!("[network]\nuses = [{:?}]\n", service.name),
                )],
                ServiceFacts::default(),
            )
            .unwrap();
            assert_eq!(
                by_box.spec.get("secrets"),
                by_loadout.spec.get("secrets"),
                "{}",
                service.name
            );
            assert_eq!(
                service_grant(service),
                by_box
                    .spec
                    .get("secrets")
                    .and_then(toml::Value::as_table)
                    .and_then(|secrets| secrets.iter().next())
                    .and_then(|(variable, grant)| {
                        let variable = service.env.filter(|env| env == variable)?;
                        Some((variable, grant.as_table()?.clone()))
                    }),
                "{}",
                service.name
            );
        }
    }

    #[test]
    fn service_fits_names_the_first_reason_that_applies() {
        let spec = |mode: &str| {
            let mut e = expand_uses(
                &format!("[sessions.dev]\nnetwork = {{ mode = {mode:?} }}\n"),
                "dev",
            )
            .unwrap();
            e.spec.entry("x").or_insert(toml::Value::Boolean(true));
            e
        };
        let fits = |e: &Expansion, name: &str, facts: ServiceFacts| {
            service_fits(
                boxes::core::services::service(name).unwrap(),
                &ServiceContext {
                    expansion: e,
                    plain: &[],
                    secrets_layer: "[sessions.dev]",
                    facts,
                    already_held: false,
                },
            )
        };
        let own_ip = spec("own_ip");
        assert_eq!(
            fits(&own_ip, "claude-code-oauth-token", ServiceFacts::default()),
            Ok(())
        );
        assert_eq!(
            fits(&spec("none"), "claude-code", ServiceFacts::default()),
            Err(ServiceMisfit::NoNetwork)
        );
        let no_proxy = ServiceFacts {
            proxy_serves: false,
            ..ServiceFacts::default()
        };
        assert_eq!(
            fits(&own_ip, "claude-code-oauth-token", no_proxy),
            Err(ServiceMisfit::NoProxy)
        );
        // A service with no grant needs no proxy.
        assert_eq!(fits(&own_ip, "claude-code", no_proxy), Ok(()));
        // The mode comes before the host's facts.
        assert_eq!(
            fits(&spec("none"), "claude-code-oauth-token", no_proxy),
            Err(ServiceMisfit::NoNetwork)
        );
    }

    // BOX-241: the legacy spellings of a mode and of the egress keys, and a
    // command-line `--network none`, are the same boxes as their current forms.
    #[test]
    fn service_fits_reads_legacy_spellings_and_the_network_flag() {
        let claude = || loadout("claude", "[network]\nuses = [\"claude-code\"]\n");
        let left = |file: &str, facts: ServiceFacts| {
            expand_with_loadouts(file, vec![claude()], facts)
                .unwrap()
                .loadout_services[0]
                .left_out
                .clone()
        };
        // `no-net` is `none`.
        let no_net = "[sessions.dev]\nloadout_mode = \"open\"\nnetwork = { mode = \"no-net\" }\n";
        assert!(left(no_net, ServiceFacts::default()).is_some());
        // A flat egress key is an egress section, so a host_ip box has no name rule.
        let flat = "[sessions.dev]\nloadout_mode = \"open\"\n\
                    network = { mode = \"host-net\", egress_allow_dns = [\"a.example\"] }\n";
        let reason = left(flat, ServiceFacts::default()).expect("left out");
        assert!(reason.contains("no name rule"), "{reason}");
        // `--network none` over a project that declares `own_ip`.
        let flagged = ServiceFacts {
            network_none: true,
            ..ServiceFacts::default()
        };
        assert!(left(OPEN_BOX, flagged).is_some());
        assert!(left(OPEN_BOX, ServiceFacts::default()).is_none());
    }

    #[test]
    fn generated_grants_have_an_origin_in_the_report() {
        let root = std::path::Path::new("/work/app");
        // A `[secrets]` that only the box's own `uses` made is the project's.
        let e = expand_uses(
            "[sessions.dev]\nnetwork = { mode = \"own_ip\", uses = [\"github\"] }\n",
            "dev",
        )
        .unwrap();
        assert_eq!(
            e.report.principals(root)["secrets"],
            [Principal::Project(root.to_path_buf())]
        );
        // One that only a loadout's service made is the loadout's.
        let e = expand_with_loadouts(
            OPEN_BOX,
            vec![loadout(
                "tool",
                "[network]\nuses = [\"claude-code-oauth-token\"]\n",
            )],
            ServiceFacts::default(),
        )
        .unwrap();
        assert_eq!(
            e.report.principals(root)["secrets"],
            [Principal::Loadout("tool".into())]
        );
    }

    // BOX-071: on an entry of the built-in type `box`, a `github:*` grant
    // that sets no `mode` is refused with exit 3, naming the grant and the
    // table that declares it. A grant that sets `mode`, a grant with no
    // GitHub scope, and the same grant on a `session` entry expand.
    #[test]
    fn box_root_refuses_github_grant_without_mode() {
        let grant = "source = \"broker\"\nscopes = [\"github:repo:read\"]\n";
        for (file, name, layer) in [
            (
                format!("[boxes.bare]\npty_enabled = true\n[boxes.bare.secrets.GH]\n{grant}"),
                "bare",
                "`[boxes.bare]` in minimal.toml",
            ),
            (
                format!("[defaults.secrets.GH]\n{grant}[boxes.bare]\npty_enabled = true\n"),
                "bare",
                "`[defaults]` in minimal.toml",
            ),
        ] {
            let err = expand_in(&file, name, Layers::default()).expect_err(&file);
            assert!(
                matches!(err, Error::GitHubGrantWithoutMode { .. }),
                "{err:?}"
            );
            assert_eq!(err.exit_code(), Some(3));
            assert!(err.is_in_project_file());
            assert_eq!(
                err.to_string(),
                format!(
                    "{layer} declares the grant `secrets.GH` with a GitHub scope and no \
                     `mode`. The entry's built-in type is `box`, which gives a GitHub grant \
                     no `mode`. Set `mode` on `secrets.GH` in {layer}."
                ),
                "{file}"
            );
        }
        for file in [
            format!(
                "[boxes.bare]\npty_enabled = true\n[boxes.bare.secrets.GH]\n{grant}mode = \"user\"\n"
            ),
            "[boxes.bare]\npty_enabled = true\n[boxes.bare.secrets.API]\nsource = \"broker\"\n\
             scopes = [\"api:read\"]\n"
                .to_owned(),
            format!("[sessions.bare.secrets.GH]\n{grant}"),
        ] {
            expand_in(&file, "bare", Layers::default()).unwrap_or_else(|e| panic!("{file}: {e}"));
        }
    }
}
