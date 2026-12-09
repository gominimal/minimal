//! User-level configuration for the minimal client, read from
//! `<config>/minimal/config.toml`.
//!
//! Small on purpose: today it carries the default loadouts the
//! client applies when the user activates a session without naming
//! any explicit ones, and the configurable session leader/subcommand
//! keys (`[session-keys]`). Additional keys can be added as sections
//! grow, but every new field should start with a
//! `#[serde(default)]` so an old config keeps parsing after an
//! upgrade.

use std::path::{Path, PathBuf};

use crate::keys;
use crate::store_rules::{
    StoreAction, StoreDenySet, StoreRuleConfig, StoreRuleRefused, StoreRules, check_store_rules,
};

/// Root of the minimal client config.
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Config {
    /// `provider`: the box host `min` uses on Linux when a command has no
    /// `--provider` and `MIN_PROVIDER` is unset, as `--provider` names
    /// it (`local` or `local-minvmd`). The client checks the value. A top-level
    /// key, so it goes before the first table in the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// `[loadouts]` section: preferences that apply across the
    /// loadout subsystem.
    #[serde(default)]
    pub loadouts: LoadoutsConfig,
    /// `[session-keys]` section: the configurable session leader chord
    /// and its command-mode subcommand keys. Negotiated with the
    /// daemon per attach channel; see [`keys`] and
    /// [`SessionKeysConfig::to_session_keys`]. Renamed to the kebab
    /// table form (`[session-keys]`) the on-disk config uses; fields
    /// within stay `snake_case` to match the rest of the config.
    #[serde(default, rename = "session-keys")]
    pub session_keys: SessionKeysConfig,
    /// `[secrets]` section: the operator's choices about broker
    /// secrets.
    #[serde(default)]
    pub secrets: SecretsConfig,
    /// `[secret-store-rules]` section: the operator's store rules, by item
    /// identifier. A reader that does not use them still parses the file.
    /// The client checks them against the deny set (BEP-034) before use.
    #[serde(
        default,
        rename = "secret-store-rules",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub secret_store_rules: StoreRules,
    /// `[credential-rules]` section: the approval of a credential for a
    /// project (BEP-106). Only the organization configuration's table is
    /// read from here. A user's is in the user policy file.
    #[serde(
        default,
        rename = "credential-rules",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_rules: Option<crate::credential_rules::CredentialRules>,
    /// `[telemetry]` section: the daily update check's switch
    /// (gominimal/inbox#589), `enabled` alone. The export keys of spec 25
    /// get a typed table when gominimal/arch#101 defines them; until then
    /// any other key is refused, as everywhere in this file. Read from the
    /// user file and from the organization's, either turning the check off.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    /// `[host-exposures]` section: the host ports `minvmd` opens at
    /// `host.min.internal`. `minvmd` reads and checks the entries. The
    /// client keeps them as written, so a file that has the table parses.
    #[serde(
        default,
        rename = "host-exposures",
        skip_serializing_if = "HostExposuresTable::is_empty"
    )]
    pub host_exposures: HostExposuresTable,
    /// `trusted_cas`: the CAs every box this client creates trusts beside
    /// the roots its packages install, whatever the box's `loadout_mode`.
    /// A top-level list, so it goes before the first table in the file, or
    /// is written as `[[trusted_cas]]` tables. Kept here as written:
    /// [`read_trusted_cas`] alone reads and checks it, so a fault in it
    /// fails only a create, with the exit code for invalid configuration,
    /// and never a command that does not use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_cas: Option<toml::Value>,
}

/// One item of `trusted_cas`: exactly one of `keychain`, `file` or `pem`.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TrustedCaItem {
    /// The name of a certificate in the host's native store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain: Option<String>,
    /// A PEM file or one DER certificate. A relative path is relative to
    /// the directory of the `config.toml` that names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The certificates themselves, as PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
}

impl TrustedCaItem {
    /// How many of `keychain`, `file` and `pem` the item sets. A valid item
    /// sets exactly one.
    #[must_use]
    pub fn sources(&self) -> usize {
        [&self.keychain, &self.file, &self.pem]
            .into_iter()
            .filter(|s| s.is_some())
            .count()
    }

    /// The item as a TOML table, as the expansion reads it.
    #[must_use]
    pub fn to_value(&self) -> toml::Value {
        let mut table = toml::Table::new();
        for (key, value) in [
            ("keychain", &self.keychain),
            ("file", &self.file),
            ("pem", &self.pem),
        ] {
            if let Some(value) = value {
                table.insert(key.to_owned(), toml::Value::String(value.clone()));
            }
        }
        toml::Value::Table(table)
    }
}

/// Why a parsed `config.toml` is not valid.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// A `[session-keys]` binding is unsafe or shadows another.
    #[error(transparent)]
    Keys(#[from] keys::KeyError),
    /// An item of `trusted_cas` does not set exactly one source. Carries
    /// the item's 1-based position.
    #[error("item {item} of `trusted_cas` must set exactly one of `keychain`, `file` or `pem`")]
    TrustedCaSources { item: usize },
}

/// The `[telemetry]` section.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// The daily update check and the install count it carries. On by
    /// default until 1.0; `false` makes no request and prints no notice.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// The `[host-exposures]` table as written, one entry per name. `minvmd`
/// owns its form and skips an entry it does not accept.
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct HostExposuresTable(pub toml::Table);

// A TOML value compares by value. A NaN float is the one value not equal to
// itself, and no exposure entry holds one.
impl Eq for HostExposuresTable {}

impl HostExposuresTable {
    /// Whether the table has no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The `[secrets]` section.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SecretsConfig {
    /// When true, a GitHub grant that declares scopes narrower than
    /// `full` is accepted on an un-enrolled host, which mints it
    /// `full` (BEP-057). Read from the user and organization
    /// configuration only, never from a project.
    #[serde(default)]
    pub acknowledge_full_breadth_unenrolled: bool,
}

/// The `[loadouts]` section.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct LoadoutsConfig {
    /// Loadouts (by filename stem) automatically applied to each
    /// new session unless the client overrides them.
    #[serde(default)]
    pub default_loadouts: Vec<String>,
    /// When true, the patch walker follows symlinks while
    /// enumerating loadout patch sources. Off by default — most
    /// walks want the on-disk file, not a symlink target. Turn on
    /// when your dotfile tree is a symlink farm (stow / chezmoi /
    /// hand-linked) and you actually want the walk to descend
    /// through the links.
    #[serde(default)]
    pub follow_symlinks: bool,
    /// When true, `min` writes the shipped `default` loadout to the
    /// loadouts directory when that directory holds no loadout. On by
    /// default.
    #[serde(default = "write_default_on")]
    pub write_default: bool,
}

impl Default for LoadoutsConfig {
    fn default() -> Self {
        Self {
            default_loadouts: Vec::new(),
            follow_symlinks: false,
            write_default: true,
        }
    }
}

fn write_default_on() -> bool {
    true
}

/// The `[session-keys]` section: the configurable session leader
/// chord, its command-mode subcommand keys, and the bell flag. Every
/// field defaults (omitted means the shipped default), so an old
/// config keeps parsing; [`SessionKeysConfig::to_session_keys`]
/// resolves the defaults and validates the leader loudly at load.
///
/// See the [`keys`] module for why the leader must not be
/// termios-special, and how the daemon re-runs the same check as a
/// silent backstop.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SessionKeysConfig {
    /// The chord that enters command mode, as a logical key name
    /// (e.g. `"ctrl-]"`). Omitted means the default `ctrl-]`.
    /// Validated loudly at load against the termios-special and
    /// wrapping-ambiguous reject sets.
    #[serde(default)]
    pub leader: Option<keys::Key>,
    /// The command-mode subcommand keys (`[session-keys.subcommands]`).
    #[serde(default)]
    pub subcommands: SubcommandsConfig,
    /// Whether entering command mode rings the terminal bell
    /// (BEL `0x07`). Off by default.
    #[serde(default)]
    pub bell_on_leader: bool,
}

/// The `[session-keys.subcommands]` table: the keys bound in command
/// mode. Named fields (not a free-form map) so a typo fails loudly via
/// `deny_unknown_fields`, and so each key is typed as a [`keys::Key`].
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SubcommandsConfig {
    /// The command-mode key that detaches the channel. Omitted means `d`.
    #[serde(default)]
    pub detach: Option<keys::Key>,
    /// The command-mode key that verbatim-forwards a leader byte down
    /// the PTY (for nested sessions). Omitted means the resolved
    /// leader, so a double-press forwards.
    #[serde(default)]
    pub forward: Option<keys::Key>,
}

/// Failure loading the config file.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The file couldn't be read.
    #[error("read `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The file wasn't valid TOML or didn't match the [`Config`]
    /// schema.
    #[error("parse `{path}`: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    /// The file parsed but a section failed validation — e.g. an
    /// unsafe session-key leader (termios-special or
    /// wrapping-ambiguous). Surfaced loudly at load rather than
    /// acting on the chord later.
    #[error("invalid config `{path}`: {source}")]
    Validation {
        path: PathBuf,
        #[source]
        source: ValidationError,
    },
    /// A rule in the user configuration sets `action`, which only the
    /// organization configuration supports (BEP-094).
    #[error("{}", user_action_text(.path, .item, *.action))]
    UserAction {
        /// The user configuration file.
        path: PathBuf,
        /// The item whose rule sets the key.
        item: String,
        /// The consent the rule sets.
        action: StoreAction,
    },
}

/// Parse and validate the config at `path`.
///
/// # Errors
///
/// See [`ConfigError`]. A missing file returns [`ConfigError::Io`] —
/// use [`read_config_or_default`] if you want the default config in
/// that case. A file that parses but fails section validation (e.g.
/// an unsafe session-key leader) returns [`ConfigError::Validation`].
pub fn read_config_file(path: &Path) -> Result<Config, ConfigError> {
    let contents = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let cfg: Config = toml::from_str(&contents).map_err(|source| ConfigError::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    cfg.validate().map_err(|source| ConfigError::Validation {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(cfg)
}

/// What the refusal of `action` in a user rule tells the person. An `allow`
/// asks nothing and no project-less `allow` rule exists, so its only remedy
/// is to remove the key. An `ask` or a `deny` moves to the user policy file,
/// where it applies when a box is created (BEP-094).
fn user_action_text(path: &Path, item: &str, action: StoreAction) -> String {
    let path = path.display();
    match action {
        StoreAction::Allow => format!(
            "`{path}` sets `action = \"allow\"` in [secret-store-rules.{item}]. The user \
             configuration does not support the key, and an allow asks nothing, so remove the \
             key from `{path}`."
        ),
        StoreAction::Ask | StoreAction::Deny => format!(
            "`{path}` sets `action` in [secret-store-rules.{item}]. The user configuration does \
             not support the key. Set the consent for {item} in the user policy file first, as a \
             [credential-rules] rule that names the item and no project, and then remove the \
             key from `{path}`. A project-less `ask` or `deny` rule applies when a box is \
             created, and so does an `ask` or `deny` in the organization configuration."
        ),
    }
}

/// Parse the user configuration at `path`, or return [`Config::default`] when
/// the file doesn't exist. Any other read or parse failure
/// propagates as [`ConfigError`]. A rule that sets `action` is refused
/// (BEP-094): a user's consent is a `[credential-rules]` rule in the user
/// policy file, and only the organization configuration keeps `action`.
///
/// # Errors
///
/// See [`ConfigError`]. `NotFound` is folded into `Ok(default)`;
/// permission or parse failures still surface.
pub fn read_config_or_default(path: &Path) -> Result<Config, ConfigError> {
    let config = read_config_lenient(path)?;
    if let Some((item, action)) = config
        .secret_store_rules
        .iter()
        .find_map(|(item, rule)| rule.action.map(|action| (item, action)))
    {
        return Err(ConfigError::UserAction {
            path: path.to_path_buf(),
            item: item.clone(),
            action,
        });
    }
    Ok(config)
}

/// [`read_config_or_default`] with no check of `action`, for the
/// organization configuration.
fn read_config_lenient(path: &Path) -> Result<Config, ConfigError> {
    match read_config_file(path) {
        Ok(cfg) => Ok(cfg),
        Err(ConfigError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(Config::default())
        }
        Err(e) => Err(e),
    }
}

/// Read only the `trusted_cas` of the client config at `path`. Every other
/// section is left unread, so a fault in one of them cannot stop a create
/// that the file names no CA for. A missing file names none.
///
/// # Errors
///
/// A file that exists but is not read or does not parse as TOML, or whose
/// `trusted_cas` is not a list of items that each set exactly one of
/// `keychain`, `file` or `pem`.
pub fn read_trusted_cas(path: &Path) -> Result<Vec<TrustedCaItem>, ConfigError> {
    #[derive(serde::Deserialize)]
    struct TrustedCasOnly {
        #[serde(default)]
        trusted_cas: Vec<TrustedCaItem>,
    }
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let read: TrustedCasOnly = toml::from_str(&contents).map_err(|source| ConfigError::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    check_trusted_cas(&read.trusted_cas).map_err(|source| ConfigError::Validation {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(read.trusted_cas)
}

/// The organization-level client configuration. An administrator writes it,
/// and it applies to every user of this machine.
pub const ORGANIZATION_CONFIG_PATH: &str = "/etc/minimal/config.toml";

/// Read the user configuration at `path` and take its
/// `[secret-store-rules]` out of it. A missing file is the default config
/// with no rules.
///
/// # Errors
///
/// See [`ConfigError`]: a file that exists but is not read, does not parse
/// or is not valid, or a rule that sets `action` (BEP-094).
pub fn read_config_parts(path: &Path) -> Result<(Config, StoreRules), ConfigError> {
    let mut config = read_config_or_default(path)?;
    let rules = std::mem::take(&mut config.secret_store_rules);
    Ok((config, rules))
}

/// [`read_config_parts`] for the organization configuration, which keeps
/// `action`.
///
/// # Errors
///
/// See [`ConfigError`].
pub fn read_organization_config_parts(path: &Path) -> Result<(Config, StoreRules), ConfigError> {
    let mut config = read_config_lenient(path)?;
    let rules = std::mem::take(&mut config.secret_store_rules);
    Ok((config, rules))
}

/// What [`read_client_store_rules`] read.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct ClientStoreRules {
    /// The user configuration, with its `[secret-store-rules]` taken out.
    pub config: Config,
    /// The merged store rules that the client mints under and the proxy
    /// redeems under.
    pub rules: StoreRules,
    /// Each rule the deny set refused, organization file first. Each names
    /// its file.
    pub refused: Vec<StoreRuleRefused>,
    /// Why the organization file was not used, when it exists and is not
    /// read, does not parse or is not valid. Its rules are then left out of
    /// [`Self::rules`], so a caller that enforces store rules refuses on it.
    pub organization_error: Option<ConfigError>,
}

/// Read the `[secret-store-rules]` of the `user` and the `organization`
/// client configuration, and merge them into the one set that `min` mints
/// under and `bep` redeems under.
///
/// Each file's rules are checked against `deny` (BEP-034). A user rule
/// replaces the fields of an organization rule for the same item, but keeps
/// the stricter of the two actions, as [`merge_store_rules`] says. A rule
/// that the deny set refuses still sets that floor. An item that has only
/// refused rules gets a `deny` rule with no authorities, so a store reference
/// to it is denied.
///
/// # Errors
///
/// A user file that exists and is not read, does not parse or is not valid.
/// The same failure in the organization file is
/// [`ClientStoreRules::organization_error`].
pub fn read_client_store_rules(
    user: &Path,
    organization: &Path,
    deny: StoreDenySet<'_>,
) -> Result<ClientStoreRules, ConfigError> {
    let (config, user_read) = read_config_parts(user)?;
    let (org_read, organization_error) = match read_organization_config_parts(organization) {
        Ok((_, rules)) => (rules, None),
        Err(e) => (StoreRules::new(), Some(e)),
    };
    let (org_rules, mut refused) =
        check_store_rules(org_read.clone(), &organization.display().to_string(), deny);
    let (user_rules, user_refused) =
        check_store_rules(user_read.clone(), &user.display().to_string(), deny);
    refused.extend(user_refused);
    let merged = merge_store_rules(org_rules, user_rules);
    let merged = keep_read_actions(&org_read, merged);
    let merged = keep_read_actions(&user_read, merged);
    let rules = deny_refused_items(&[&org_read, &user_read], merged);
    Ok(ClientStoreRules {
        config,
        rules,
        refused,
        organization_error,
    })
}

/// How strict a rule's consent is: no action and `allow` ask for nothing,
/// `ask` asks the person, and `deny` never redeems.
fn action_rank(action: Option<StoreAction>) -> u8 {
    match action {
        None | Some(StoreAction::Allow) => 0,
        Some(StoreAction::Ask) => 1,
        Some(StoreAction::Deny) => 2,
    }
}

/// Merge the user's rules over the organization's. A user rule replaces
/// the fields of an organization rule for the same item. It keeps the
/// organization rule's action when that action is stricter, so a user
/// file can never loosen an organization `deny` or `ask`.
#[must_use]
pub fn merge_store_rules(org: StoreRules, user: StoreRules) -> StoreRules {
    let mut rules = org;
    for (item, mut rule) in user {
        if let Some(org_rule) = rules.get(&item)
            && action_rank(org_rule.action) > action_rank(rule.action)
        {
            rule.action = org_rule.action;
        }
        rules.insert(item, rule);
    }
    rules
}

/// Raise the action of each rule in `merged` to the action of the rule for
/// the same item in `read`, when that action is stricter. `read` holds the
/// rules of one file as read, before the deny set refuses any of them. So a
/// rule that is refused still keeps the rule that applies to its item from
/// loosening its `deny` or `ask`.
fn keep_read_actions(read: &StoreRules, mut merged: StoreRules) -> StoreRules {
    for (item, rule) in &mut merged {
        if let Some(read_rule) = read.get(item)
            && action_rank(read_rule.action) > action_rank(rule.action)
        {
            rule.action = read_rule.action;
        }
    }
    merged
}

/// Add a `deny` rule to `merged` for each item that a file in `reads` has a
/// rule for and `merged` has none. Such an item has only refused rules. Its
/// `deny` rule registers no authority and no header, so a store reference to
/// the item is denied, and is never redeemed with no rule to check.
fn deny_refused_items(reads: &[&StoreRules], mut merged: StoreRules) -> StoreRules {
    for read in reads {
        for (item, rule) in *read {
            merged
                .entry(item.clone())
                .or_insert_with(|| StoreRuleConfig {
                    store: rule.store.clone(),
                    authorities: Vec::new(),
                    header: None,
                    prefix: None,
                    basic_auth: None,
                    action: Some(StoreAction::Deny),
                });
        }
    }
    merged
}

impl Config {
    /// Validate every section, failing loudly. Validates the session-key
    /// leader against the termios-special and wrapping-ambiguous reject
    /// sets (the UX gate; the daemon re-runs the same check as a silent
    /// backstop). `trusted_cas` is checked by [`read_trusted_cas`].
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when a section is invalid.
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.session_keys.to_session_keys()?;
        Ok(())
    }
}

/// Checks that each item of `items` sets exactly one source.
fn check_trusted_cas(items: &[TrustedCaItem]) -> Result<(), ValidationError> {
    match items.iter().position(|i| i.sources() != 1) {
        Some(index) => Err(ValidationError::TrustedCaSources { item: index + 1 }),
        None => Ok(()),
    }
}

impl SessionKeysConfig {
    /// Resolve this config into the negotiated [`keys::SessionKeys`],
    /// filling omitted fields with the shipped defaults (`forward`
    /// falls back to the resolved leader, so a double-press
    /// forwards), rejecting an unsafe leader or a detach key that
    /// shadows another binding loudly.
    ///
    /// # Errors
    ///
    /// Returns [`keys::KeyError`] when the resolved leader is
    /// termios-special or wrapping-ambiguous, or the detach key
    /// aliases the leader or forward key (shadowing a binding).
    pub fn to_session_keys(&self) -> Result<keys::SessionKeys, keys::KeyError> {
        let default = keys::SessionKeys::default();
        let leader = self.leader.unwrap_or(default.leader);
        keys::validate_leader(&leader)?;
        let detach_key = self.subcommands.detach.unwrap_or(default.detach_key);
        let forward_key = self.subcommands.forward.unwrap_or(leader);
        let keys = keys::SessionKeys {
            leader,
            detach_key,
            forward_key,
            bell_on_leader: self.bell_on_leader,
        };
        keys::validate_detach_unaliased(&keys)?;
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn write_file(dir: &Path, name: &str, contents: &str) -> PathBuf {
        let path = dir.join(name);
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(contents.as_bytes()).unwrap();
        path
    }

    /// `[telemetry]` is on by default and switches off with `enabled = false`;
    /// a key it does not know is refused like any other (the export settings
    /// of spec 25 get their typed section when gominimal/arch#101 defines them).
    #[test]
    fn telemetry_section_defaults_on_and_switches_off() {
        let dir = TempDir::new().unwrap();
        let path = write_file(dir.path(), "config.toml", "[loadouts]\n");
        assert!(read_config_file(&path).unwrap().telemetry.enabled);
        let path = write_file(dir.path(), "off.toml", "[telemetry]\nenabled = false\n");
        assert!(!read_config_file(&path).unwrap().telemetry.enabled);
        let path = write_file(dir.path(), "bad.toml", "[telemetry]\nenabld = false\n");
        assert!(
            read_config_file(&path).is_err(),
            "a misspelt key is refused, as everywhere in this file"
        );
    }

    /// A well-formed config with a populated `default_loadouts`
    /// list round-trips through the parser.
    #[test]
    fn read_config_file_ok() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [loadouts]
                default_loadouts = ["helix", "fish"]
            "#},
        );
        let cfg = read_config_file(&path).unwrap();
        assert_eq!(cfg.loadouts.default_loadouts, vec!["helix", "fish"]);
        // `follow_symlinks` defaults to false when omitted.
        assert!(!cfg.loadouts.follow_symlinks);
    }

    /// `write_default` is on when omitted, and off when set false.
    #[test]
    fn read_config_file_write_default() {
        let on: Config = toml::from_str("[loadouts]\n").unwrap();
        assert!(on.loadouts.write_default);
        assert!(Config::default().loadouts.write_default);
        let off: Config = toml::from_str("[loadouts]\nwrite_default = false\n").unwrap();
        assert!(!off.loadouts.write_default);
    }

    /// `follow_symlinks` round-trips when explicitly set.
    #[test]
    fn read_config_file_follow_symlinks_opt_in() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r"
                [loadouts]
                follow_symlinks = true
            "},
        );
        let cfg = read_config_file(&path).unwrap();
        assert!(cfg.loadouts.follow_symlinks);
    }

    /// A top-level `provider` key reads as written, and a file without it
    /// names no provider.
    #[test]
    fn read_config_file_keeps_provider() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            "provider = \"local\"\n\n[telemetry]\nenabled = true\n",
        );
        let config = read_config_file(&path).unwrap();
        assert_eq!(config.provider.as_deref(), Some("local"));
        let empty = write_file(dir.path(), "empty.toml", "");
        assert_eq!(read_config_file(&empty).unwrap().provider, None);
    }

    /// An empty config file parses to `Config::default()`.
    #[test]
    fn read_config_file_empty_is_default() {
        let dir = TempDir::new().unwrap();
        let path = write_file(dir.path(), "config.toml", "");
        let cfg = read_config_file(&path).unwrap();
        assert_eq!(cfg, Config::default());
    }

    /// A `[host-exposures]` table parses, so the client still reads a file
    /// that opens a host port for `minvmd`. The client keeps an entry it
    /// does not accept as well, because `minvmd` decides each entry.
    #[test]
    fn read_config_file_keeps_host_exposures() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [host-exposures]
                postgres = { proto = "tcp", port = 5432 }
                legacy = 8080
            "#},
        );
        let cfg = read_config_file(&path).unwrap();
        assert_eq!(cfg.host_exposures.0.len(), 2);
        assert!(cfg.host_exposures.0.contains_key("postgres"));
    }

    /// A missing `[loadouts]` section deserializes to the default
    /// `LoadoutsConfig` (empty default list) — every subsection is
    /// optional.
    #[test]
    fn read_config_file_missing_section_uses_default() {
        let dir = TempDir::new().unwrap();
        let path = write_file(dir.path(), "config.toml", "# empty");
        let cfg = read_config_file(&path).unwrap();
        assert!(
            cfg.loadouts.default_loadouts.is_empty(),
            "expected empty, got {:?}",
            cfg.loadouts.default_loadouts
        );
    }

    /// Unknown top-level keys are rejected so a typo (`loadout`
    /// vs `loadouts`) fails loudly instead of silently doing
    /// nothing.
    #[test]
    fn read_config_file_unknown_key_errors() {
        let dir = TempDir::new().unwrap();
        let path = write_file(dir.path(), "config.toml", "[loadout]\n");
        let err = read_config_file(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    /// A missing config file folds into `Config::default()` via
    /// `read_config_or_default`.
    #[test]
    fn read_config_or_default_missing_returns_default() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("does-not-exist.toml");
        let cfg = read_config_or_default(&missing).unwrap();
        assert_eq!(cfg, Config::default());
    }

    /// A malformed config file still errors under
    /// `read_config_or_default` — only `NotFound` is silenced.
    #[test]
    fn read_config_or_default_malformed_still_errors() {
        let dir = TempDir::new().unwrap();
        let path = write_file(dir.path(), "config.toml", "= not = toml =");
        let err = read_config_or_default(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    /// A file with both `[loadouts]` and `[secrets]` parses, and the
    /// full-breadth acknowledgement round-trips (BEP-057).
    #[test]
    fn read_config_file_loadouts_and_secrets() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [loadouts]
                default_loadouts = ["helix"]

                [secrets]
                acknowledge_full_breadth_unenrolled = true
            "#},
        );
        let cfg = read_config_file(&path).unwrap();
        assert_eq!(cfg.loadouts.default_loadouts, vec!["helix"]);
        assert!(cfg.secrets.acknowledge_full_breadth_unenrolled);
        // Omitted, the acknowledgement is off.
        assert!(
            !Config::default()
                .secrets
                .acknowledge_full_breadth_unenrolled
        );
    }

    /// An unknown key in `[secrets]` is a parse error.
    #[test]
    fn secrets_unknown_field_errors() {
        let dir = TempDir::new().unwrap();
        let path = write_file(dir.path(), "config.toml", "[secrets]\nacknowledge = true\n");
        assert!(matches!(
            read_config_file(&path).unwrap_err(),
            ConfigError::Parse { .. }
        ));
    }

    // --- trusted_cas -----------------------------------------------------

    /// The `trusted_cas` read leaves every other section unread: a file
    /// whose `[session-keys]` fails validation still gives its CAs, and a
    /// file with an item that sets two sources is refused.
    #[test]
    fn trusted_cas_read_ignores_other_sections() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "trusted_cas = [{ pem = \"x\" }]\n\n[session-keys]\nleader = \"ctrl-c\"\n",
        )
        .unwrap();
        assert!(matches!(
            read_config_parts(&path),
            Err(ConfigError::Validation { .. })
        ));
        let items = read_trusted_cas(&path).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].pem.as_deref(), Some("x"));

        std::fs::write(&path, "trusted_cas = [{ pem = \"x\", file = \"y\" }]\n").unwrap();
        assert!(matches!(
            read_trusted_cas(&path),
            Err(ConfigError::Validation {
                source: ValidationError::TrustedCaSources { item: 1 },
                ..
            })
        ));
        assert_eq!(
            read_trusted_cas(&dir.path().join("absent.toml")).unwrap(),
            Vec::new()
        );
    }

    /// `trusted_cas` reads as a top-level list or as `[[trusted_cas]]`
    /// tables, each item with its one source, and writes back the same.
    #[test]
    fn trusted_cas_read_in_both_forms_and_round_trip() {
        let dir = TempDir::new().unwrap();
        let inline = write_file(
            dir.path(),
            "inline.toml",
            indoc::indoc! {r#"
                trusted_cas = [{ keychain = "Corp Root" }, { file = "ca.pem" }]

                [loadouts]
            "#},
        );
        let tables = write_file(
            dir.path(),
            "tables.toml",
            indoc::indoc! {r#"
                [[trusted_cas]]
                keychain = "Corp Root"

                [[trusted_cas]]
                file = "ca.pem"
            "#},
        );
        let a = read_trusted_cas(&inline).unwrap();
        let b = read_trusted_cas(&tables).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].keychain.as_deref(), Some("Corp Root"));
        assert_eq!(a[1].file.as_deref(), Some("ca.pem"));
        assert_eq!(
            a[1].to_value(),
            toml::Value::Table(toml::from_str("file = \"ca.pem\"").unwrap())
        );
        // The whole config keeps the key as written, and writes it back.
        let whole = read_config_file(&inline).unwrap();
        let written = toml::to_string(&whole).unwrap();
        let back: Config = toml::from_str(&written).unwrap();
        assert_eq!(back.trusted_cas, whole.trusted_cas);
        // A config with none writes no key.
        assert!(
            !toml::to_string(&Config::default())
                .unwrap()
                .contains("trusted_cas")
        );
    }

    /// An item with two sources, with none, or with a key that is not a
    /// source is refused by the `trusted_cas` read. The whole config's read
    /// takes the file, since only a create uses the list.
    #[test]
    fn trusted_cas_item_must_set_exactly_one_known_source() {
        let dir = TempDir::new().unwrap();
        for (name, body) in [
            (
                "two.toml",
                "trusted_cas = [{ file = \"a\", pem = \"b\" }]\n",
            ),
            ("none.toml", "trusted_cas = [{ pem = \"b\" }, {}]\n"),
        ] {
            let path = write_file(dir.path(), name, body);
            read_config_file(&path).expect("the whole config does not read trusted_cas");
            let err = read_trusted_cas(&path).unwrap_err();
            assert!(
                matches!(
                    &err,
                    ConfigError::Validation {
                        source: ValidationError::TrustedCaSources { .. },
                        ..
                    }
                ),
                "{name}: {err:?}"
            );
        }
        let path = write_file(
            dir.path(),
            "none2.toml",
            "trusted_cas = [{ pem = \"b\" }, {}]\n",
        );
        assert!(
            read_trusted_cas(&path)
                .unwrap_err()
                .to_string()
                .contains("invalid config")
        );
        let err = check_trusted_cas(&[TrustedCaItem::default()]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "item 1 of `trusted_cas` must set exactly one of `keychain`, `file` or `pem`"
        );
        for (name, body) in [
            ("unknown.toml", "trusted_cas = [{ path = \"a\" }]\n"),
            ("number.toml", "trusted_cas = [{ file = 1 }]\n"),
        ] {
            let path = write_file(dir.path(), name, body);
            read_config_file(&path).expect("the whole config does not read trusted_cas");
            assert!(
                matches!(
                    read_trusted_cas(&path).unwrap_err(),
                    ConfigError::Parse { .. }
                ),
                "{name}"
            );
        }
    }

    // --- [session-keys] ------------------------------------------------

    /// A populated `[session-keys]` section round-trips through the
    /// parser and resolves to the configured keys.
    #[test]
    fn session_keys_round_trip() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [session-keys]
                leader = "ctrl-]"
                bell_on_leader = true

                [session-keys.subcommands]
                detach = "d"
                forward = "ctrl-]"
            "#},
        );
        let cfg = read_config_file(&path).unwrap();
        let keys = cfg.session_keys.to_session_keys().unwrap();
        assert_eq!(keys.leader, keys::Key::parse("ctrl-]").unwrap());
        assert_eq!(keys.detach_key, keys::Key::parse("d").unwrap());
        assert_eq!(keys.forward_key, keys::Key::parse("ctrl-]").unwrap());
        assert!(keys.bell_on_leader);
    }

    /// An omitted `[session-keys]` section resolves to the shipped
    /// defaults.
    #[test]
    fn session_keys_omitted_resolves_to_default() {
        let dir = TempDir::new().unwrap();
        let path = write_file(dir.path(), "config.toml", "# empty");
        let cfg = read_config_file(&path).unwrap();
        assert_eq!(
            cfg.session_keys.to_session_keys().unwrap(),
            keys::SessionKeys::default()
        );
    }

    /// `forward` omitted falls back to the *resolved* leader, not a
    /// hardcoded key: a custom leader with no forward gets forward =
    /// leader.
    #[test]
    fn session_keys_forward_defaults_to_leader() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [session-keys]
                leader = "ctrl-^"
            "#},
        );
        let cfg = read_config_file(&path).unwrap();
        let keys = cfg.session_keys.to_session_keys().unwrap();
        assert_eq!(keys.leader, keys::Key::parse("ctrl-^").unwrap());
        assert_eq!(keys.forward_key, keys.leader);
        // detach still defaults to `d`.
        assert_eq!(keys.detach_key, keys::Key::parse("d").unwrap());
    }

    /// A termios-special leader is rejected loudly at load.
    #[test]
    fn session_keys_rejects_termios_special_leader() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [session-keys]
                leader = "ctrl-c"
            "#},
        );
        let err = read_config_file(&path).unwrap_err();
        assert!(
            matches!(err, ConfigError::Validation { .. }),
            "expected Validation, got {err:?}"
        );
    }

    /// A wrapping-ambiguous leader is rejected loudly at load.
    #[test]
    fn session_keys_rejects_ambiguous_leader() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [session-keys]
                leader = "ctrl-i"
            "#},
        );
        assert!(matches!(
            read_config_file(&path).unwrap_err(),
            ConfigError::Validation { .. }
        ));
    }

    /// The old default `ctrl-w` (`VWERASE`) is now rejected — the
    /// hard-cut retires it as a latent termios footgun.
    #[test]
    fn session_keys_rejects_old_ctrl_w_default() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [session-keys]
                leader = "ctrl-w"
            "#},
        );
        assert!(matches!(
            read_config_file(&path).unwrap_err(),
            ConfigError::Validation { .. }
        ));
    }

    /// A safe custom leader parses and validates.
    #[test]
    fn session_keys_accepts_safe_custom_leader() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [session-keys]
                leader = "ctrl-^"
            "#},
        );
        let cfg = read_config_file(&path).unwrap();
        assert!(cfg.validate().is_ok());
    }

    /// An unknown key in `[session-keys]` is a parse error
    /// (`deny_unknown_fields`), not a silent no-op.
    #[test]
    fn session_keys_unknown_field_errors() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [session-keys]
                laeder = "ctrl-]"
            "#},
        );
        assert!(matches!(
            read_config_file(&path).unwrap_err(),
            ConfigError::Parse { .. }
        ));
    }

    /// An unknown subcommand name is a parse error, not silently
    /// ignored.
    #[test]
    fn session_keys_unknown_subcommand_errors() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [session-keys.subcommands]
                detach = "d"
                detatch = "x"
            "#},
        );
        assert!(matches!(
            read_config_file(&path).unwrap_err(),
            ConfigError::Parse { .. }
        ));
    }

    /// Validation also surfaces through `read_config_or_default` (the
    /// path `min` uses): only `NotFound` is silenced, not a bad leader.
    #[test]
    fn read_config_or_default_surfaces_validation_error() {
        let dir = TempDir::new().unwrap();
        let path = write_file(
            dir.path(),
            "config.toml",
            indoc::indoc! {r#"
                [session-keys]
                leader = "ctrl-z"
            "#},
        );
        assert!(matches!(
            read_config_or_default(&path).unwrap_err(),
            ConfigError::Validation { .. }
        ));
    }

    fn rule(action: Option<StoreAction>) -> StoreRuleConfig {
        StoreRuleConfig {
            store: None,
            authorities: vec!["api.example.com".to_owned()],
            header: Some("Authorization".to_owned()),
            prefix: None,
            basic_auth: None,
            action,
        }
    }

    /// A deny set that refuses a rule on `api.github.com`.
    fn deny() -> StoreDenySet<'static> {
        StoreDenySet {
            module_hosts: &["api.github.com"],
            infrastructure: &[],
            sign_in_items: &[],
        }
    }

    /// The rules of `rules` that [`deny`] accepts.
    fn accepted(rules: StoreRules) -> StoreRules {
        check_store_rules(rules, "config.toml", deny()).0
    }

    /// A user rule replaces an organization rule's fields, but never
    /// loosens the organization's `deny` or `ask`.
    #[test]
    fn user_store_rule_keeps_stricter_org_action() {
        let org: StoreRules = [
            ("denied".to_owned(), rule(Some(StoreAction::Deny))),
            ("asked".to_owned(), rule(Some(StoreAction::Ask))),
            ("loose".to_owned(), rule(None)),
            ("org-only".to_owned(), rule(Some(StoreAction::Ask))),
        ]
        .into();
        let mut user_denied = rule(None);
        user_denied.authorities = vec!["other.example.com".to_owned()];
        let user: StoreRules = [
            ("denied".to_owned(), user_denied),
            ("asked".to_owned(), rule(Some(StoreAction::Allow))),
            ("loose".to_owned(), rule(Some(StoreAction::Deny))),
            ("user-only".to_owned(), rule(None)),
        ]
        .into();
        let merged = merge_store_rules(org, user);
        assert_eq!(merged["denied"].action, Some(StoreAction::Deny));
        assert_eq!(merged["denied"].authorities, ["other.example.com"]);
        assert_eq!(merged["asked"].action, Some(StoreAction::Ask));
        assert_eq!(merged["loose"].action, Some(StoreAction::Deny));
        assert_eq!(merged["org-only"].action, Some(StoreAction::Ask));
        assert_eq!(merged["user-only"].action, None);
    }

    /// An organization `deny` rule that the deny set refuses still keeps a
    /// user rule for the same item from loosening it.
    #[test]
    fn refused_org_rule_keeps_its_action_over_user_rule() {
        let mut refused = rule(Some(StoreAction::Deny));
        refused.authorities = vec!["api.github.com".to_owned()];
        let org_read: StoreRules = [("item".to_owned(), refused)].into();
        let org = accepted(org_read.clone());
        assert_eq!(org, StoreRules::new());
        let user: StoreRules = [("item".to_owned(), rule(Some(StoreAction::Allow)))].into();
        let merged = keep_read_actions(&org_read, merge_store_rules(org, user));
        assert_eq!(merged["item"].action, Some(StoreAction::Deny));
        assert_eq!(merged["item"].authorities, ["api.example.com"]);
    }

    /// An item whose only rules the deny set refuses gets a `deny` rule with
    /// no authorities, so a store reference to it is denied. A refused user
    /// `deny` rule also keeps its action over an organization rule.
    #[test]
    fn refused_only_item_is_denied() {
        let mut refused = rule(None);
        refused.authorities = vec!["api.github.com".to_owned()];
        let mut refused_deny = refused.clone();
        refused_deny.action = Some(StoreAction::Deny);
        let org_read: StoreRules = [
            ("org-refused".to_owned(), refused.clone()),
            ("shared".to_owned(), rule(Some(StoreAction::Allow))),
        ]
        .into();
        let user_read: StoreRules = [
            ("user-refused".to_owned(), refused_deny.clone()),
            ("shared".to_owned(), refused_deny),
        ]
        .into();
        let org = accepted(org_read.clone());
        let user = accepted(user_read.clone());
        let merged = merge_store_rules(org, user);
        let merged = keep_read_actions(&org_read, merged);
        let merged = keep_read_actions(&user_read, merged);
        let merged = deny_refused_items(&[&org_read, &user_read], merged);
        for item in ["org-refused", "user-refused"] {
            assert_eq!(merged[item].action, Some(StoreAction::Deny), "{item}");
            assert_eq!(merged[item].authorities, Vec::<String>::new(), "{item}");
            assert_eq!(merged[item].header, None, "{item}");
        }
        assert_eq!(merged["shared"].action, Some(StoreAction::Deny));
        assert_eq!(merged["shared"].authorities, ["api.example.com"]);
        let rule = &merged["org-refused"];
        assert_eq!(
            crate::store_rules::store_consent(rule, true),
            crate::store_rules::StoreConsent::Deny
        );
    }

    /// The one reader merges both files: an organization `deny` holds
    /// against a user `allow`, refusals name their file, and an
    /// organization file that does not parse is reported, with its rules
    /// left out.
    #[test]
    fn read_client_store_rules_keeps_the_organization_deny() {
        let dir = TempDir::new().unwrap();
        let org = write_file(
            dir.path(),
            "org.toml",
            "[secret-store-rules.item]\nauthorities = [\"api.example.com\"]\n\
             header = \"x-key\"\naction = \"deny\"\n",
        );
        let user = write_file(
            dir.path(),
            "user.toml",
            "[secret-store-rules.item]\nauthorities = [\"api.example.com\"]\n\
             header = \"x-key\"\n\
             [secret-store-rules.leak]\nauthorities = [\"api.github.com\"]\n\
             header = \"x-key\"\n",
        );
        let read = read_client_store_rules(&user, &org, deny()).unwrap();
        assert!(read.organization_error.is_none());
        assert_eq!(read.rules["item"].action, Some(StoreAction::Deny));
        assert_eq!(read.rules["leak"].action, Some(StoreAction::Deny));
        assert_eq!(read.rules["leak"].authorities, Vec::<String>::new());
        assert_eq!(read.refused.len(), 1);
        assert_eq!(read.refused[0].file, user.display().to_string());

        let broken = write_file(dir.path(), "broken.toml", "not toml [");
        let read = read_client_store_rules(&user, &broken, deny()).unwrap();
        assert!(matches!(
            read.organization_error,
            Some(ConfigError::Parse { .. })
        ));
        assert_eq!(read.rules["item"].action, None);
        assert!(read_client_store_rules(&broken, &org, deny()).is_err());
    }

    #[test]
    fn user_config_action_key_is_refused() {
        let dir = TempDir::new().unwrap();
        let user = write_file(
            dir.path(),
            "config.toml",
            "[secret-store-rules.item]\nauthorities = [\"api.example.com\"]\n\
             header = \"x-key\"\naction = \"allow\"\n",
        );
        let text = read_config_or_default(&user).unwrap_err().to_string();
        assert!(text.contains(&user.display().to_string()), "{text}");
        assert!(text.contains("`action = \"allow\"`"), "{text}");
        assert!(text.contains("does not support the key"), "{text}");
        // An allow has one remedy, and it is not a rule that would be refused.
        assert!(text.contains("remove the key"), "{text}");
        assert!(!text.contains("[credential-rules]"), "{text}");
        // An ask or a deny moves to the user policy file, and applies at creation.
        let ask = write_file(
            dir.path(),
            "ask.toml",
            "[secret-store-rules.item]\nauthorities = [\"api.example.com\"]\n\
             header = \"x-key\"\naction = \"ask\"\n",
        );
        let text = read_config_or_default(&ask).unwrap_err().to_string();
        assert!(text.contains("user policy file first"), "{text}");
        assert!(text.contains("then remove the key"), "{text}");
        assert!(text.contains("applies when a box is created"), "{text}");
        // Every reader of the user configuration refuses it.
        read_config_parts(&user).unwrap_err();
        read_client_store_rules(&user, &dir.path().join("none.toml"), deny()).unwrap_err();
        // The organization configuration keeps the key.
        let (_, rules) = read_organization_config_parts(&user).unwrap();
        assert_eq!(rules["item"].action, Some(StoreAction::Allow));
    }
}
