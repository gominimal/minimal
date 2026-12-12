//! The Box Egress Proxy's box spec settings and the checks a box spec must
//! pass before a box with a credential grant is created.
//!
//! The settings are the `[network.bep]` table (`steering`, `proxy_env`,
//! `no_proxy`) and the `[secrets]` grants. The UDP 443 stance, [`Quic443`],
//! is a `[network]` setting, not a `[network.bep]` one. A project declares
//! them under its `[session]` table as `[session.network.bep]` and
//! `[session.secrets.<VAR>]`. They ride the box's policy inside
//! [`crate::CredentialedUpstream`].
//!
//! [`check_activation`] is pure apart from one debug log line per refusal.
//! It takes the module host set as an argument, so this crate does not
//! depend on the `bep` crate that owns the set.
//!
//! A grant is a GitHub grant when its `source` is `broker` and one of its
//! scopes starts with `github:` (for example `github:user-token`), as
//! [`SecretGrant::is_github`] decides. The grant's key is the environment
//! variable the sealed value lands in, and it is the name a message uses for
//! the grant.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use client_config::store_rules::normalize_host;
// The store rules live in `client-config` so `bep` reads them without
// linking this crate. These paths stay for every caller.
pub use client_config::store_rules::{
    DENIED_HEADERS, StoreAction, StoreConsent, StoreDenySet, StoreRuleConfig, StoreRuleRefusal,
    StoreRuleRefused, StoreRules, check_store_rules, store_consent,
};

use crate::{EgressPolicy, NetworkMode};

/// The exit code of a box spec that the activation refuses.
pub const REFUSAL_EXIT_CODE: u8 = 3;

/// The defined error of a box with a GitHub grant that is created while no
/// GitHub sign-in is held (BEP-003).
pub const GITHUB_SIGN_IN_REQUIRED: &str = "github_sign_in_required";

/// The defined error of a box with a GitHub grant that is created where no
/// node-local Box Egress Proxy serves boxes (Gatehouse §6.2).
pub const GATEHOUSE_UNENROLLED_NODE: &str = "gatehouse_unenrolled_node";

/// The exit code of a creation refused with [`GATEHOUSE_UNENROLLED_NODE`]
/// (spec 29 BOX-081).
pub const UNENROLLED_NODE_EXIT_CODE: u8 = 5;

/// How a box's credentialed traffic reaches the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Steering {
    /// The box-zone resolver answers a credentialed name with the proxy's
    /// address. The default (BEP-016).
    #[default]
    Dns,
    /// The box's `HTTPS_PROXY` and `HTTP_PROXY` point at the proxy.
    ProxyEnv,
    /// Both of the above.
    Both,
    /// Nothing is steered, and the box gets no interception CA.
    Off,
}

impl Steering {
    /// The word the box spec spells this mode with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Steering::Dns => "dns",
            Steering::ProxyEnv => "proxy_env",
            Steering::Both => "both",
            Steering::Off => "off",
        }
    }

    /// Whether this mode needs the box-zone resolver.
    #[must_use]
    pub fn needs_resolver(self) -> bool {
        matches!(self, Steering::Dns | Steering::Both)
    }
}

/// The box's stance on UDP to port 443.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Quic443 {
    /// Blocked when the box has a credentialed upstream under `dns` or
    /// `both` steering, and allowed otherwise.
    #[default]
    Auto,
    /// Always blocked.
    Block,
    /// Always allowed.
    Allow,
}

impl Quic443 {
    /// Whether the stance in effect blocks UDP to port 443. `block` always
    /// blocks and `allow` never does. `auto` blocks exactly when the box
    /// has a credentialed upstream and `steering` is `dns` or `both`
    /// (BEP-018).
    #[must_use]
    pub fn blocks(self, credentialed_upstream: bool, steering: Steering) -> bool {
        match self {
            Quic443::Block => true,
            Quic443::Allow => false,
            Quic443::Auto => credentialed_upstream && steering.needs_resolver(),
        }
    }
}

/// The `[network.bep]` table. Every field is optional, so an absent table
/// and an empty one read the same.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BepSettings {
    /// The declared steering mode. `None` resolves to [`Steering::Dns`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steering: Option<Steering>,
    /// Point the box's proxy environment at the proxy, whatever the
    /// steering mode.
    #[serde(default, skip_serializing_if = "is_false")]
    pub proxy_env: bool,
    /// Extra `NO_PROXY` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_proxy: Vec<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_false(value: &bool) -> bool {
    !*value
}

impl BepSettings {
    /// The steering mode in effect: the declared one, or `dns` (BEP-016).
    #[must_use]
    pub fn resolved_steering(&self) -> Steering {
        self.steering.unwrap_or_default()
    }

    /// Whether a box with these settings points its environment at the
    /// proxy (BEP-012): its steering is `proxy_env` or `both`, or it sets
    /// `proxy_env`.
    #[must_use]
    pub fn steers_proxy_env(&self) -> bool {
        matches!(
            self.resolved_steering(),
            Steering::ProxyEnv | Steering::Both
        ) || self.proxy_env
    }

    /// Whether nothing is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// Who a GitHub member acts as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantMode {
    /// The signed-in GitHub account.
    #[default]
    User,
    /// A GitHub App installation. It needs the App's private key, which an
    /// un-enrolled host does not have.
    Installation,
}

/// Where a grant's value comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantSource {
    /// The credential broker. A broker grant makes a credentialed upstream.
    Broker,
    /// A copy of a variable from the client's environment. It makes no
    /// credentialed upstream.
    ClientEnv,
    /// A store reference: the item `id` in the secret store `store`,
    /// written `source = "store"` with `store` and `id` (BEP-032). It makes
    /// a credentialed upstream.
    Store {
        /// The store that holds the item, for example `keychain`.
        store: String,
        /// The item's identifier in the store.
        id: String,
    },
}

/// One `[secrets.<VAR>]` grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "GrantFields", into = "GrantFields")]
pub struct SecretGrant {
    /// Where the value comes from. Required: a grant with no source, or an
    /// unknown one, does not parse.
    pub source: GrantSource,
    /// The scopes the grant asks for, for example `github:user-token`.
    pub scopes: Vec<String>,
    /// The member's mode. `None` reads as [`GrantMode::User`].
    pub mode: Option<GrantMode>,
}

/// The `source` word of a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SourceWord {
    Broker,
    ClientEnv,
    Store,
}

/// A grant's fields as a file writes them. [`SecretGrant`] reads and
/// writes through this form, so `store` and `id` exist only on a
/// `source = "store"` grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantFields {
    source: SourceWord,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<GrantMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    store: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
}

impl TryFrom<GrantFields> for SecretGrant {
    type Error = String;

    fn try_from(fields: GrantFields) -> Result<Self, String> {
        let source = match fields.source {
            SourceWord::Store => {
                let mut extra = Vec::new();
                if !fields.scopes.is_empty() {
                    extra.push("scopes");
                }
                if fields.mode.is_some() {
                    extra.push("mode");
                }
                if !extra.is_empty() {
                    return Err(format!(
                        "A grant with source = \"store\" takes no {}. Remove {}.",
                        extra.join(" or "),
                        extra.join(" and ")
                    ));
                }
                // Padding never names part of an item, so the kept value is
                // trimmed. An empty or blank value names nothing, so it reads
                // as absent.
                let present =
                    |v: Option<String>| v.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
                match (present(fields.store), present(fields.id)) {
                    (Some(store), Some(id)) => GrantSource::Store { store, id },
                    (store, id) => {
                        const STORE: &str = "store = \"keychain\"";
                        const ID: &str =
                            "id = \"<id>\", the identifier you passed to `min secret set`";
                        let (absent, add) = match (store.is_none(), id.is_none()) {
                            (true, true) => {
                                ("store field and no id field", format!("{STORE} and {ID}"))
                            }
                            (true, false) => ("store field", STORE.to_owned()),
                            _ => ("id field", ID.to_owned()),
                        };
                        return Err(format!(
                            "A grant with source = \"store\" has no {absent}. Add {add}."
                        ));
                    }
                }
            }
            word => {
                if fields.store.is_some() || fields.id.is_some() {
                    return Err(
                        "store and id apply only to a grant with source = \"store\". Remove \
                         them, or set source = \"store\"."
                            .to_owned(),
                    );
                }
                if word == SourceWord::Broker {
                    // The old store-reference spelling (a broker scope that
                    // names a store item) still parses here, because a box
                    // record saved before BEP-032 carries it. Box creation
                    // refuses it in `refusals`.
                    GrantSource::Broker
                } else {
                    GrantSource::ClientEnv
                }
            }
        };
        Ok(Self {
            source,
            scopes: fields.scopes,
            mode: fields.mode,
        })
    }
}

impl From<SecretGrant> for GrantFields {
    fn from(grant: SecretGrant) -> Self {
        let (source, store, id) = match grant.source {
            GrantSource::Broker => (SourceWord::Broker, None, None),
            GrantSource::ClientEnv => (SourceWord::ClientEnv, None, None),
            GrantSource::Store { store, id } => (SourceWord::Store, Some(store), Some(id)),
        };
        Self {
            source,
            scopes: grant.scopes,
            mode: grant.mode,
            store,
            id,
        }
    }
}

impl SecretGrant {
    /// Whether this grant makes a credentialed upstream: its source is the
    /// broker or a store.
    #[must_use]
    pub fn is_credentialed(&self) -> bool {
        matches!(self.source, GrantSource::Broker | GrantSource::Store { .. })
    }

    /// Whether this grant is a GitHub grant: a broker grant with a
    /// `github:` scope.
    #[must_use]
    pub fn is_github(&self) -> bool {
        self.source == GrantSource::Broker
            && self.scopes.iter().any(|scope| scope.starts_with("github:"))
    }

    /// The `github:repo:*` scopes narrower than `full`: every one but
    /// `github:repo:full`. An un-enrolled host cannot narrow a member, so
    /// it mints such a grant `full` (BEP-057).
    #[must_use]
    pub fn narrow_scopes(&self) -> Vec<&str> {
        self.scopes
            .iter()
            .map(String::as_str)
            .filter(|scope| {
                scope
                    .strip_prefix("github:repo:")
                    .is_some_and(|rest| rest != "full")
            })
            .collect()
    }

    /// Whether this is a GitHub grant that declares a scope narrower than
    /// `full`.
    #[must_use]
    pub fn is_narrower_than_full(&self) -> bool {
        self.is_github() && !self.narrow_scopes().is_empty()
    }
}

/// The client configuration key that accepts a `full` member for a grant
/// that declares narrower scopes on an un-enrolled host (BEP-057). It is
/// read from the user and organization `config.toml` `[secrets]` table,
/// never from a project.
pub const FULL_BREADTH_ACKNOWLEDGEMENT: &str = "acknowledge_full_breadth_unenrolled";

/// A project's `[session.secrets]` table as a project file declares it.
/// A project cannot set [`FULL_BREADTH_ACKNOWLEDGEMENT`]: the reader drops
/// that key and records that it did, so the caller can warn.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectSecrets {
    /// The grants, by the environment variable each one lands in.
    pub grants: SecretGrants,
    /// Whether the table set the acknowledgement, which was ignored.
    pub acknowledgement_ignored: bool,
}

/// The warning for a project that sets the acknowledgement.
pub const PROJECT_ACKNOWLEDGEMENT_IGNORED: &str = "minimal.toml sets \
     acknowledge_full_breadth_unenrolled in [defaults.session.secrets]. A project cannot set it, \
     so it is ignored. Set it in [secrets] in your own config.toml instead. \
     Run `min dirs` to find that file.";

impl<'de> Deserialize<'de> for ProjectSecrets {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ProjectSecrets;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a table of secret grants")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = ProjectSecrets::default();
                while let Some(key) = map.next_key::<String>()? {
                    if key == FULL_BREADTH_ACKNOWLEDGEMENT {
                        map.next_value::<serde::de::IgnoredAny>()?;
                        out.acknowledgement_ignored = true;
                    } else {
                        let grant = map.next_value::<SecretGrant>()?;
                        out.grants.insert(key, grant);
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

/// Reads a project's `[session.secrets]` table for `serde(deserialize_with)`.
/// It ignores the full-breadth acknowledgement with a warning, because only
/// the client configuration can set it (BEP-057).
///
/// # Errors
///
/// The deserializer's error when a grant does not parse.
pub fn deserialize_project_secrets<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<SecretGrants, D::Error> {
    let secrets = ProjectSecrets::deserialize(deserializer)?;
    if secrets.acknowledgement_ignored {
        tracing::warn!("{PROJECT_ACKNOWLEDGEMENT_IGNORED}");
    }
    Ok(secrets.grants)
}

/// The `[secrets]` table: grants by the environment variable that carries
/// each one in the box.
pub type SecretGrants = BTreeMap<String, SecretGrant>;

/// What the activation knows about this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostFacts {
    /// Whether the host is enrolled with a Gatehouse.
    pub enrolled: bool,
    /// Whether the box's lookups go through a switch whose DNS gate steers
    /// the credential module's names to the proxy. The CLI sets it at
    /// creation and at `min box spec`, from the host kind and the network
    /// mode. It is true for an own-address box on the VM host, whose switch
    /// asks the VM host whether the proxy's listener is live. It is false on
    /// a native host, where a steered name always fails closed, and for a
    /// box with no own address. While it is false, `dns` and `both` steering
    /// with a credentialed upstream is refused (BEP-017). The steering does
    /// not change this fact.
    pub box_zone_resolver: bool,
    /// Whether the client configuration sets
    /// [`FULL_BREADTH_ACKNOWLEDGEMENT`]. It matters only un-enrolled.
    pub full_breadth_acknowledged: bool,
}

impl HostFacts {
    /// An un-enrolled host with no box-zone resolver and no acknowledgement:
    /// a native host. A caller on the VM host sets
    /// [`Self::box_zone_resolver`] over it, from the host kind and the
    /// box's network mode.
    pub const LOCAL: Self = Self {
        enrolled: false,
        box_zone_resolver: false,
        full_breadth_acknowledged: false,
    };
}

/// The parts of a box spec the checks read.
#[derive(Debug, Clone, Copy)]
pub struct ActivationSpec<'a> {
    /// The box's network mode.
    pub network: NetworkMode,
    /// The box's declared egress, if any. `None` admits no name, except on
    /// a box that [`egress_admits_every_name`] says reaches them all.
    pub egress: Option<&'a EgressPolicy>,
    /// The proxy settings.
    pub bep: &'a BepSettings,
    /// The grants.
    pub secrets: &'a SecretGrants,
    /// The minimal.toml tables that set `secrets` and the proxy settings,
    /// for the refusal text.
    pub tables: BepTables<'a>,
}

/// The minimal.toml tables that a refusal tells the person to edit: the
/// table that set the box's grants, and the table that set its proxy
/// settings. `min box start` reads both from `[defaults.session]`, and
/// `min box spec <entry>` names the layer that set each (BCLI-021). A box
/// whose entry applies no `network.bep` has no proxy settings table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BepTables<'a> {
    /// The table that holds the grants, such as `[defaults.session.secrets]`.
    pub secrets: &'a str,
    /// The table that holds the proxy settings, such as
    /// `[defaults.session.network.bep]`. `None` when the box's entry
    /// applies no `network.bep`, so a refusal names no remedy that sets it.
    pub network_bep: Option<&'a str>,
}

/// The table that `min box start` reads the grants from.
pub const SESSION_SECRETS_TABLE: &str = "[defaults.session.secrets]";

impl BepTables<'static> {
    /// The tables `min box start` reads: `[defaults.session.secrets]` and
    /// `[defaults.session.network.bep]`.
    pub const SESSION: Self = Self {
        secrets: SESSION_SECRETS_TABLE,
        network_bep: Some("[defaults.session.network.bep]"),
    };
}

/// Whether a box's egress admits every name without listing any: a
/// `host_ip` box with no `egress` section. That box shares its host's
/// address, so the absent section stays allow-all in every phase
/// ([`crate::effective_egress`]). It can also declare no list, because the
/// classifier decides addresses and refuses a name rule (NET-079). An
/// `egress` section of any shape decides by what it lists.
#[must_use]
pub fn egress_admits_every_name(network: NetworkMode, egress: Option<&EgressPolicy>) -> bool {
    network == NetworkMode::HostNet && egress.is_none()
}

impl ActivationSpec<'_> {
    /// Whether the spec declares a credentialed upstream: at least one
    /// broker grant. A `client_env` grant makes none.
    #[must_use]
    pub fn has_credentialed_upstream(&self) -> bool {
        self.secrets.values().any(SecretGrant::is_credentialed)
    }

    fn github_grants(&self) -> impl Iterator<Item = &str> {
        self.secrets
            .iter()
            .filter(|(_, grant)| grant.is_github())
            .map(|(name, _)| name.as_str())
    }
}

/// Why no node-local proxy serves boxes, for the
/// [`BepRefusal::UnenrolledNode`] text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyAbsence {
    /// The proxy program `bep` does not exist. `path` is where it was
    /// looked for, or `None` when no path was resolved.
    NotInstalled {
        /// The proxy program's path.
        path: Option<std::path::PathBuf>,
    },
    /// The proxy program's path comes from `MINVMD_BEP_BIN`, which holds
    /// this relative path, so no proxy program is looked up.
    RelativePath {
        /// The relative path the variable holds.
        path: std::path::PathBuf,
    },
    /// The proxy program exists at `path`, and no proxy published its
    /// identity and control socket. `log` is the file the host daemon
    /// writes the proxy's output to, when it is known.
    NotAnswering {
        /// The proxy program's path.
        path: std::path::PathBuf,
        /// The proxy's log file.
        log: Option<std::path::PathBuf>,
        /// The last error line in the proxy's log, when the log has one.
        last_error: Option<String>,
    },
    /// The host gives the box no box id or no address stance, so no proxy
    /// serves it.
    NotServed,
}

impl fmt::Display for ProxyAbsence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyAbsence::NotInstalled { path: Some(path) } => write!(
                f,
                "`bep`, the Box Egress Proxy, is not installed at {}, so no proxy \
                 serves boxes on this machine.",
                path.display()
            )?,
            ProxyAbsence::NotInstalled { path: None } => write!(
                f,
                "`bep`, the Box Egress Proxy, is not installed, so no proxy serves \
                 boxes on this machine."
            )?,
            ProxyAbsence::RelativePath { path } => write!(
                f,
                "MINVMD_BEP_BIN sets `bep`, the Box Egress Proxy, to the relative path \
                 {}, and no proxy serves boxes on this machine. Set MINVMD_BEP_BIN to \
                 an absolute path.",
                path.display()
            )?,
            ProxyAbsence::NotAnswering {
                path,
                log,
                last_error,
            } => {
                write!(
                    f,
                    "`bep`, the Box Egress Proxy, is installed at {}, but it does not \
                     answer, so no proxy serves boxes on this machine.",
                    path.display()
                )?;
                if let Some(log) = log {
                    write!(f, " The proxy's log is at {}.", log.display())?;
                }
                write_restart_step(f, last_error.as_deref())?;
            }
            ProxyAbsence::NotServed => {
                write!(f, "no Box Egress Proxy serves boxes on this machine.")?;
            }
        }
        Ok(())
    }
}

/// Writes the proxy's last error, when there is one, and the step that
/// starts the proxy again: `minvmd` starts `bep serve` when it starts.
/// The mint's own refusal writes the same sentences.
///
/// # Errors
///
/// The error of the formatter `f`.
pub fn write_restart_step(f: &mut fmt::Formatter<'_>, last_error: Option<&str>) -> fmt::Result {
    match last_error {
        Some(line) => {
            let stop = if line.ends_with('.') { "" } else { "." };
            write!(
                f,
                " The proxy's last error is: {line}{stop} Fix that error, then restart \
                 minvmd, which starts the proxy again."
            )
        }
        None => write!(f, " Restart minvmd, which starts the proxy again."),
    }
}

/// One reason the activation refuses a box spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BepRefusal {
    /// BEP-008: the egress does not admit these hosts of the GitHub set.
    HostsOutsideEgress {
        /// The absent hosts, in the module's order.
        missing: Vec<String>,
    },
    /// BEP-009: network mode `none` with a grant.
    NoNetworkWithGrant {
        /// The grants, in name order.
        grants: Vec<String>,
        /// The minimal.toml table that holds the setting, as the text names it.
        table: String,
    },
    /// BEP-010: `steering = "off"` with `proxy_env = true`.
    SteeringOffWithProxyEnv {
        /// The minimal.toml table that holds the setting, as the text names
        /// it. `None` when the box's entry applies no `network.bep`: the text
        /// then names no table and no remedy.
        table: Option<String>,
    },
    /// BEP-017: `dns` or `both` steering with no box-zone resolver.
    NoResolver {
        /// The resolved steering mode.
        steering: Steering,
        /// The minimal.toml table that holds the setting, as the text names
        /// it. `None` when the box's entry applies no `network.bep`: the text
        /// then names no remedy.
        table: Option<String>,
    },
    /// BEP-056: an `installation` grant on an un-enrolled host.
    InstallationUnenrolled {
        /// The grant's name.
        grant: String,
        /// The minimal.toml table that holds the setting, as the text names it.
        table: String,
    },
    /// BEP-057: a grant narrower than `full` on an un-enrolled host with no
    /// acknowledgement.
    NarrowScopesUnenrolled {
        /// The grant's name.
        grant: String,
        /// The narrower scopes it declares.
        scopes: Vec<String>,
    },
    /// BEP-003: a GitHub grant while no GitHub sign-in is held. Its defined
    /// error is [`GITHUB_SIGN_IN_REQUIRED`].
    SignInRequired {
        /// The GitHub grants, in name order.
        grants: Vec<String>,
    },
    /// Gatehouse §6.2: a GitHub grant where no node-local proxy serves
    /// boxes. Its defined error is [`GATEHOUSE_UNENROLLED_NODE`].
    UnenrolledNode {
        /// The grants the proxy serves, in name order.
        grants: Vec<String>,
        /// Whether any of `grants` is a `source = "store"` reference. The
        /// text then names them as secrets, not as GitHub grants.
        stored: bool,
        /// Why no proxy serves boxes, as far as the creator can tell.
        cause: ProxyAbsence,
        /// The minimal.toml table that set the grants, as the text names it.
        /// `None` when the refuser cannot know which table set them, as the
        /// host daemon cannot. The text then names the box's entry.
        table: Option<String>,
    },
    /// BEP-034: a store reference names the GitHub sign-in item.
    StoreReferenceToSignIn {
        /// The grant's name.
        grant: String,
        /// The minimal.toml table that holds the setting, as the text names it.
        table: String,
    },
    /// BEP-036: the egress does not admit these hosts that the store rule
    /// for a reference registers.
    StoreHostsOutsideEgress {
        /// The grant's name.
        grant: String,
        /// The absent hosts, in the rule's order.
        missing: Vec<String>,
    },
    /// BEP-032: a broker grant with a scope that is not a `github:` scope,
    /// the old store-reference spelling. It would skip the store rules.
    BrokerScopeNotGithub {
        /// The grant's name.
        grant: String,
        /// The first such scope.
        scope: String,
        /// The minimal.toml table that holds the setting, as the text names it.
        table: String,
    },
}

impl BepRefusal {
    /// The requirement the refusal enforces, for the log line only.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        match self {
            Self::HostsOutsideEgress { .. } => "BEP-008",
            Self::NoNetworkWithGrant { .. } => "BEP-009",
            Self::SteeringOffWithProxyEnv { .. } => "BEP-010",
            Self::NoResolver { .. } => "BEP-017",
            Self::InstallationUnenrolled { .. } => "BEP-056",
            Self::NarrowScopesUnenrolled { .. } => "BEP-057",
            Self::SignInRequired { .. } | Self::UnenrolledNode { .. } => "BEP-003",
            Self::StoreReferenceToSignIn { .. } => "BEP-034",
            Self::StoreHostsOutsideEgress { .. } => "BEP-036",
            Self::BrokerScopeNotGithub { .. } => "BEP-032",
        }
    }

    /// The refusal's defined error, for a refusal that has one.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::SignInRequired { .. } => Some(GITHUB_SIGN_IN_REQUIRED),
            Self::UnenrolledNode { .. } => Some(GATEHOUSE_UNENROLLED_NODE),
            _ => None,
        }
    }

    /// The one next step for a refusal that has a defined error, for the
    /// `-o json` hint.
    #[must_use]
    pub fn next_step(&self) -> Option<String> {
        match self {
            Self::SignInRequired { .. } => {
                Some("run `min auth login`, then create the box again".to_owned())
            }
            Self::UnenrolledNode { grants, table, .. } => Some(format!(
                "to create the box without the grant, remove {} from {}",
                grants.join(", "),
                UnenrolledPlace(table.as_deref())
            )),
            _ => None,
        }
    }

    /// The spec fields the refusal is about, for the log line only.
    #[must_use]
    pub fn fields(&self) -> &'static str {
        match self {
            Self::HostsOutsideEgress { .. } => "secrets, egress.allow_dns_hosts",
            Self::NoNetworkWithGrant { .. } => "secrets, network.mode",
            Self::SteeringOffWithProxyEnv { .. } => "network.bep.steering, network.bep.proxy_env",
            Self::NoResolver { .. } => "secrets, network.bep.steering",
            Self::InstallationUnenrolled { .. } => "secrets.mode",
            Self::NarrowScopesUnenrolled { .. } => {
                "secrets.scopes, config [secrets] acknowledge_full_breadth_unenrolled"
            }
            Self::SignInRequired { .. } | Self::UnenrolledNode { .. } => "secrets",
            Self::StoreReferenceToSignIn { .. } => "secrets.id",
            Self::StoreHostsOutsideEgress { .. } => {
                "secrets.store, secrets.id, egress.allow_dns_hosts, config [secret-store-rules] authorities"
            }
            Self::BrokerScopeNotGithub { .. } => "secrets.source, secrets.scopes",
        }
    }
}

/// Where a refusal tells the person to edit a value. A minimal.toml table,
/// such as `[defaults.session.secrets]`, reads "<table> in minimal.toml".
/// Any other source, such as "the command line" or "the loadout `ci`",
/// reads as it is.
struct Place<'a>(&'a str);

impl fmt::Display for Place<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.starts_with('[') {
            write!(f, "{} in minimal.toml", self.0)
        } else {
            f.write_str(self.0)
        }
    }
}

/// Where the [`BepRefusal::UnenrolledNode`] text tells the person to
/// remove the grants: the table that set them, or the box's entry when the
/// refuser cannot know that table.
struct UnenrolledPlace<'a>(Option<&'a str>);

impl fmt::Display for UnenrolledPlace<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(table) => write!(f, "{}", Place(table)),
            None => f.write_str("the secrets of this box's entry in minimal.toml"),
        }
    }
}

/// The [`BepRefusal::SteeringOffWithProxyEnv`] text. With no table the
/// box's entry applies no `network.bep`, so the text names no remedy.
fn write_steering_off(f: &mut fmt::Formatter<'_>, table: Option<&str>) -> fmt::Result {
    match table {
        Some(table) => write!(
            f,
            "This box sets steering = \"off\" and proxy_env = true in \
             {}. \
             With steering off the box does not trust the proxy, so every HTTPS \
             request through the proxy fails. Remove proxy_env, or set \
             steering = \"proxy_env\".",
            Place(table)
        ),
        None => f.write_str(
            "This box sets steering = \"off\" and proxy_env = true. \
             With steering off the box does not trust the proxy, so every HTTPS \
             request through the proxy fails.",
        ),
    }
}

/// The [`BepRefusal::NoResolver`] text. With no table the box's entry
/// applies no `network.bep`, so the text names no remedy.
fn write_no_resolver(
    f: &mut fmt::Formatter<'_>,
    steering: Steering,
    table: Option<&str>,
) -> fmt::Result {
    write!(
        f,
        "This box declares a secret with steering = \"{}\", but this host has no \
         box DNS resolver.",
        steering.word(),
    )?;
    match table {
        Some(table) => write!(f, " Set steering = \"proxy_env\" in {}.", Place(table)),
        None => Ok(()),
    }
}

impl fmt::Display for BepRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The task fixes this wording.
            Self::HostsOutsideEgress { missing } => write!(
                f,
                "This box declares a GitHub grant, but its egress does not allow: {}. \
                 Add them to egress.allow_dns_hosts.",
                missing.join(", ")
            ),
            Self::NoNetworkWithGrant { grants, table } => write!(
                f,
                "This box declares the secret {} but has no network, so the secret \
                 cannot reach anything. Use --network own_ip, or remove {} from {}.",
                grants.join(", "),
                grants.join(", "),
                Place(table)
            ),
            Self::SteeringOffWithProxyEnv { table } => write_steering_off(f, table.as_deref()),
            Self::NoResolver { steering, table } => {
                write_no_resolver(f, *steering, table.as_deref())
            }
            Self::InstallationUnenrolled { grant, table } => write!(
                f,
                "The GitHub secret {grant} sets mode = \"installation\", but this host is \
                 not enrolled, so it cannot act as a GitHub App installation. \
                 Set mode = \"user\" for {grant} in {}.",
                Place(table)
            ),
            Self::NarrowScopesUnenrolled { grant, scopes } => write!(
                f,
                "The GitHub secret {grant} asks for {}, but this host is not enrolled, \
                 so it cannot limit the secret to those scopes. The secret will reach every \
                 repository your GitHub sign-in reaches. To accept this, set \
                 acknowledge_full_breadth_unenrolled = true in [secrets] in your \
                 config.toml. Run `min dirs` to find that file.",
                scopes.join(", ")
            ),
            // The task fixes this wording.
            Self::SignInRequired { .. } => write!(
                f,
                "This box declares a GitHub grant, and no GitHub sign-in is held on this \
                 machine. Run `min auth login`, then create the box again."
            ),
            Self::UnenrolledNode {
                grants,
                stored,
                cause,
                table,
            } => {
                let grants = grants.join(", ");
                let kind = if *stored { "secret" } else { "GitHub grant" };
                write!(
                    f,
                    "Cannot create the box: it declares the {kind} {grants}, and "
                )?;
                write!(f, "{cause}")?;
                write!(
                    f,
                    " To create the box without the grant, remove {grants} from {}.",
                    UnenrolledPlace(table.as_deref())
                )
            }
            Self::StoreReferenceToSignIn { grant, table } => write!(
                f,
                "The secret {grant} names the item that holds your GitHub sign-in. Only \
                 GitHub grants can use that item. To use your GitHub sign-in, go to {grant} in \
                 {}. Set source = \"broker\" and \
                 scopes = [\"github:user-token\"], and remove its store and id.",
                Place(table)
            ),
            Self::StoreHostsOutsideEgress { grant, missing } => write!(
                f,
                "The secret {grant} is sent to hosts that this box's egress does not allow: \
                 {}. Add them to egress.allow_dns_hosts.",
                missing.join(", ")
            ),
            Self::BrokerScopeNotGithub {
                grant,
                scope,
                table,
            } => write!(
                f,
                "The secret {grant} sets source = \"broker\" with the scope \"{scope}\". \
                 A grant with source = \"broker\" takes only github: scopes. For a secret \
                 you stored with `min secret set`, go to {grant} in {}. \
                 Write source = \"store\", store = \"keychain\" and \
                 id = \"<id>\" in place of source and scopes.",
                Place(table)
            ),
        }
    }
}

/// The activation refused the box spec. It carries every reason, so one
/// run names everything to fix. It exits [`REFUSAL_EXIT_CODE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationRefused {
    /// The reasons, in a fixed order. Never empty.
    pub refusals: Vec<BepRefusal>,
}

impl ActivationRefused {
    /// The exit code the run ends with.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self
            .refusals
            .iter()
            .any(|refusal| matches!(refusal, BepRefusal::UnenrolledNode { .. }))
        {
            UNENROLLED_NODE_EXIT_CODE
        } else {
            REFUSAL_EXIT_CODE
        }
    }
}

impl fmt::Display for ActivationRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, refusal) in self.refusals.iter().enumerate() {
            if i > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{refusal}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ActivationRefused {}

/// A box spec the activation accepts but warns about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BepWarning {
    /// BEP-010: `steering = "off"` with a GitHub grant.
    SteeringOffWithGrant {
        /// The GitHub grants, in name order.
        grants: Vec<String>,
    },
    /// BEP-011: the box spec's environment sets a trust variable that the
    /// box would get from its trust store, so the spec's value stays.
    TrustEnvSetBySpec {
        /// The variable the spec sets.
        variable: String,
    },
    /// BEP-011: the box spec's environment sets a trust variable that a
    /// box with its own `trusted_cas` gets from its trust store, so the
    /// spec's value stays and tools that read it do not trust those CAs.
    TrustEnvShadowsTrustedCas {
        /// The variable the spec sets.
        variable: String,
        /// Whether the box also gets the proxy's root.
        proxy: bool,
    },
}

/// The trust variables a box with the proxy's root gets (BEP-011): the
/// first two at the box's CA bundle, the last at the root alone.
pub const TRUST_ENV_VARIABLES: [&str; 3] =
    ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"];

/// The proxy variables a box whose environment points at the proxy gets
/// (BEP-012), in the order its launch sets them.
pub const PROXY_ENV_VARIABLES: [&str; 4] = [
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "NODE_USE_ENV_PROXY",
];

/// Whether a box with a credentialed upstream may set `name` itself for its
/// connection: one of [`PROXY_ENV_VARIABLES`] (BEP-012), or the git
/// credential helper's `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>` or
/// `GIT_CONFIG_VALUE_<n>` (BEP-015).
#[must_use]
pub fn is_connection_var(name: &str) -> bool {
    let numbered = |prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    PROXY_ENV_VARIABLES.contains(&name)
        || name == "GIT_CONFIG_COUNT"
        || numbered("GIT_CONFIG_KEY_")
        || numbered("GIT_CONFIG_VALUE_")
}

impl fmt::Display for BepWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SteeringOffWithGrant { grants } => write!(
                f,
                "steering is \"off\", so this box does not trust the proxy. \
                 The GitHub secret {} will not work in it.",
                grants.join(", ")
            ),
            Self::TrustEnvSetBySpec { variable } => write!(
                f,
                "This box sets {variable} itself, so tools that read it will not \
                 trust the proxy's certificate."
            ),
            Self::TrustEnvShadowsTrustedCas { variable, proxy } => write!(
                f,
                "This box sets {variable} itself, so tools that read it will not \
                 trust the CAs in its trusted_cas{}.",
                if *proxy {
                    " or the proxy's certificate"
                } else {
                    ""
                }
            ),
        }
    }
}

/// What the activation does for an accepted box spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationPlan {
    /// The steering mode in effect.
    pub steering: Steering,
    /// Whether the box gets the interception CA in its trust store.
    pub inject_ca: bool,
    /// The warnings to print.
    pub warnings: Vec<BepWarning>,
}

/// Every reason to refuse `spec` on a host with `host` facts, in a fixed
/// order. `module_hosts` is the GitHub module's host set. Empty when the
/// spec passes.
#[must_use]
pub fn refusals(
    spec: &ActivationSpec<'_>,
    host: HostFacts,
    module_hosts: &[&str],
) -> Vec<BepRefusal> {
    let mut out = Vec::new();
    let steering = spec.bep.resolved_steering();
    let github: Vec<&str> = spec.github_grants().collect();

    // BEP-032: the old store-reference spelling, a broker scope that names
    // a store item, would skip the store rules. The grant parse accepts it
    // so that saved box records still load, and creation refuses it here.
    for (name, grant) in spec.secrets {
        if grant.source != GrantSource::Broker {
            continue;
        }
        if let Some(scope) = grant.scopes.iter().find(|s| !s.starts_with("github:")) {
            out.push(BepRefusal::BrokerScopeNotGithub {
                grant: name.clone(),
                scope: scope.clone(),
                table: spec.tables.secrets.to_owned(),
            });
        }
    }

    // BEP-009: a grant in a box with no network reaches nothing.
    if spec.network == NetworkMode::NoNet && spec.has_credentialed_upstream() {
        out.push(BepRefusal::NoNetworkWithGrant {
            grants: spec
                .secrets
                .iter()
                .filter(|(_, grant)| grant.is_credentialed())
                .map(|(name, _)| name.clone())
                .collect(),
            table: spec.tables.secrets.to_owned(),
        });
    }

    // BEP-008: every host of the GitHub set must be reachable: an egress
    // name, or a box whose egress admits every name.
    if !github.is_empty() && !egress_admits_every_name(spec.network, spec.egress) {
        let allowed: Vec<String> = spec
            .egress
            .and_then(|egress| egress.allow_dns_hosts.as_ref())
            .map(|hosts| hosts.iter().map(|h| normalize_host(h)).collect())
            .unwrap_or_default();
        let missing: Vec<String> = module_hosts
            .iter()
            .filter(|host| !allowed.contains(&normalize_host(host)))
            .map(|host| (*host).to_string())
            .collect();
        if !missing.is_empty() {
            out.push(BepRefusal::HostsOutsideEgress { missing });
        }
    }

    // BEP-010: `off` injects no CA, so a proxy environment cannot work.
    if steering == Steering::Off && spec.bep.proxy_env {
        out.push(BepRefusal::SteeringOffWithProxyEnv {
            table: spec.tables.network_bep.map(str::to_owned),
        });
    }

    // BEP-017: `dns` and `both` need the box-zone resolver.
    if !host.box_zone_resolver && steering.needs_resolver() && spec.has_credentialed_upstream() {
        out.push(BepRefusal::NoResolver {
            steering,
            table: spec.tables.network_bep.map(str::to_owned),
        });
    }

    // BEP-056: an un-enrolled host has no GitHub App key.
    if !host.enrolled {
        for (name, grant) in spec.secrets {
            if grant.is_github() && grant.mode == Some(GrantMode::Installation) {
                out.push(BepRefusal::InstallationUnenrolled {
                    grant: name.clone(),
                    table: spec.tables.secrets.to_owned(),
                });
            }
        }
    }

    // BEP-057: un-enrolled, a narrower grant is minted `full`, which the
    // client configuration must accept.
    if !host.enrolled && !host.full_breadth_acknowledged {
        for (name, grant) in spec.secrets {
            if grant.is_narrower_than_full() {
                out.push(BepRefusal::NarrowScopesUnenrolled {
                    grant: name.clone(),
                    scopes: grant
                        .narrow_scopes()
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                });
            }
        }
    }
    out
}

/// Checks `spec` before the box is created. Returns the plan for an
/// accepted spec, or every reason to refuse it. Logs one debug line per
/// refusal, naming the rule and the fields.
///
/// # Errors
///
/// [`ActivationRefused`] when any check refuses the spec.
pub fn check_activation(
    spec: &ActivationSpec<'_>,
    host: HostFacts,
    module_hosts: &[&str],
) -> Result<ActivationPlan, ActivationRefused> {
    let refusals = refusals(spec, host, module_hosts);
    if !refusals.is_empty() {
        for refusal in &refusals {
            tracing::debug!(
                rule = refusal.rule(),
                fields = refusal.fields(),
                box_zone_resolver = host.box_zone_resolver,
                reason = %refusal,
                "box spec refused at activation"
            );
        }
        return Err(ActivationRefused { refusals });
    }
    let steering = spec.bep.resolved_steering();
    let github: Vec<String> = spec.github_grants().map(str::to_string).collect();
    let mut warnings = Vec::new();
    if steering == Steering::Off && !github.is_empty() {
        warnings.push(BepWarning::SteeringOffWithGrant { grants: github });
    }
    Ok(ActivationPlan {
        steering,
        inject_ca: spec.has_credentialed_upstream() && steering != Steering::Off,
        warnings,
    })
}

impl ActivationPlan {
    /// Adds a warning for each trust variable (BEP-011) that the box spec's
    /// environment sets, in [`TRUST_ENV_VARIABLES`] order, when the box gets
    /// the proxy's root or trusts CAs of its own (`trusted_cas`). The spec's
    /// value stays, so a tool that reads that variable does not trust the
    /// proxy or those CAs. `spec_env` is the names of the variables the spec
    /// sets. A box with neither gets no warning.
    pub fn warn_spec_trust_env<'a>(
        &mut self,
        spec_env: impl IntoIterator<Item = &'a str>,
        trusted_cas: bool,
    ) {
        if !self.inject_ca && !trusted_cas {
            return;
        }
        let set: std::collections::BTreeSet<&str> = spec_env.into_iter().collect();
        for variable in TRUST_ENV_VARIABLES {
            if set.contains(variable) {
                tracing::debug!(
                    rule = "BEP-011",
                    variable,
                    "box spec sets a trust variable, so its value stays"
                );
                let variable = variable.to_string();
                self.warnings.push(if trusted_cas {
                    BepWarning::TrustEnvShadowsTrustedCas {
                        variable,
                        proxy: self.inject_ca,
                    }
                } else {
                    BepWarning::TrustEnvSetBySpec { variable }
                });
            }
        }
    }
}

/// Refuses a box spec with a GitHub grant when no GitHub sign-in is held
/// (BEP-003). `signed_in` says whether the host holds a sign-in. The caller
/// reads it from the sign-in item's metadata, and nothing here asks for a
/// sign-in. Logs one debug line when it refuses.
///
/// # Errors
///
/// [`ActivationRefused`] with one [`BepRefusal::SignInRequired`] when
/// `secrets` holds a GitHub grant and `signed_in` is false.
pub fn require_sign_in(secrets: &SecretGrants, signed_in: bool) -> Result<(), ActivationRefused> {
    let grants: Vec<String> = secrets
        .iter()
        .filter(|(_, grant)| grant.is_github())
        .map(|(name, _)| name.clone())
        .collect();
    if signed_in || grants.is_empty() {
        return Ok(());
    }
    let refusal = BepRefusal::SignInRequired { grants };
    tracing::debug!(
        rule = refusal.rule(),
        fields = refusal.fields(),
        code = GITHUB_SIGN_IN_REQUIRED,
        "box spec refused at creation: no GitHub sign-in is held"
    );
    Err(ActivationRefused {
        refusals: vec![refusal],
    })
}

/// Refuses a box spec with a GitHub grant where no node-local proxy serves
/// boxes (Gatehouse §6.2). `absence` is `None` when one does, and else
/// says why none does. `table` is the minimal.toml table that set
/// `secrets`, or `None` when the caller cannot know it. Logs one debug
/// line when it refuses.
///
/// # Errors
///
/// [`ActivationRefused`] with one [`BepRefusal::UnenrolledNode`] when
/// `secrets` holds a GitHub grant and `absence` is `Some`.
pub fn require_proxy(
    secrets: &SecretGrants,
    absence: Option<ProxyAbsence>,
    table: Option<&str>,
) -> Result<(), ActivationRefused> {
    let grants: Vec<String> = secrets
        .iter()
        .filter(|(_, grant)| grant.is_github())
        .map(|(name, _)| name.clone())
        .collect();
    match absence {
        Some(cause) if !grants.is_empty() => Err(unenrolled_node(
            grants,
            false,
            cause,
            table.map(str::to_owned),
        )),
        _ => Ok(()),
    }
}

/// The [`GATEHOUSE_UNENROLLED_NODE`] refusal of the grants `grants`, for
/// the cause `cause`. `stored` says whether any of them is a store
/// reference. `table` is the minimal.toml table that set the grants. A
/// caller that cannot know that table passes `None`: the host daemon gets
/// a spec from any entry and not the layer that set its `secrets`. The
/// text then names the secrets of the box's entry. Logs one debug line.
#[must_use]
pub fn unenrolled_node(
    grants: Vec<String>,
    stored: bool,
    cause: ProxyAbsence,
    table: Option<String>,
) -> ActivationRefused {
    let refusal = BepRefusal::UnenrolledNode {
        grants,
        stored,
        cause,
        table,
    };
    tracing::debug!(
        rule = refusal.rule(),
        fields = refusal.fields(),
        code = GATEHOUSE_UNENROLLED_NODE,
        "box spec refused at creation: no node-local proxy serves boxes"
    );
    ActivationRefused {
        refusals: vec![refusal],
    }
}

// ---------------------------------------------------------------------------
// Store rules: the client's `[secret-store-rules]` (BEP-034 to BEP-037).
// ---------------------------------------------------------------------------

/// The client configuration table that holds the store rules. Only the
/// user-level client configuration sets it. A project cannot (BEP-037).
pub const STORE_RULES_TABLE: &str = "secret-store-rules";

/// The warning for a project `minimal.toml` with a `[secret-store-rules]`
/// table (BEP-037).
pub const PROJECT_STORE_RULES_IGNORED: &str = "minimal.toml has a [secret-store-rules] \
     table. A project cannot set secret-store rules, so the table is ignored. Put the rules \
     in your own config.toml instead. Run `min dirs` to find that file.";

/// Whether a project file's unknown keys hold a `[secret-store-rules]`
/// table, which the reader ignores with [`PROJECT_STORE_RULES_IGNORED`]
/// (BEP-037). Logs that warning once when they do.
pub fn warn_project_store_rules<'a>(keys: impl IntoIterator<Item = &'a str>) -> bool {
    let found = keys.into_iter().any(|key| key == STORE_RULES_TABLE);
    if found {
        tracing::warn!("{PROJECT_STORE_RULES_IGNORED}");
    }
    found
}

/// The name of the host's native secret store. A rule with no `store`
/// names this store. It is the same name as `bep::store::NATIVE_STORE`,
/// which this crate does not link.
pub const NATIVE_STORE: &str = "keychain";

/// One store reference a box spec declares: a grant written
/// `source = "store"` with `store` and `id` (BEP-032).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreReference<'a> {
    /// The grant's name: the variable the value lands in.
    pub grant: &'a str,
    /// The store, for example [`NATIVE_STORE`].
    pub store: &'a str,
    /// The item's identifier in the store.
    pub id: &'a str,
}

impl StoreReference<'_> {
    /// The rule in `rules` for this reference: the same identifier and the
    /// same store. A rule with no `store` is a rule for [`NATIVE_STORE`].
    #[must_use]
    pub fn rule<'r>(&self, rules: &'r StoreRules) -> Option<&'r StoreRuleConfig> {
        rules
            .get(self.id)
            .filter(|rule| rule.store.as_deref().unwrap_or(NATIVE_STORE) == self.store)
    }

    /// The item as a message names it: its identifier in the native store,
    /// and `<store>:<id>` in any other store.
    #[must_use]
    pub fn item(&self) -> String {
        if self.store == NATIVE_STORE {
            self.id.to_owned()
        } else {
            format!("{}:{}", self.store, self.id)
        }
    }
}

/// Every store reference the `source = "store"` grants in `secrets`
/// declare, in grant name order.
pub fn store_references(secrets: &SecretGrants) -> impl Iterator<Item = StoreReference<'_>> {
    secrets
        .iter()
        .filter_map(|(name, grant)| match &grant.source {
            GrantSource::Store { store, id } => Some(StoreReference {
                grant: name,
                store,
                id,
            }),
            GrantSource::Broker | GrantSource::ClientEnv => None,
        })
}

/// Every reason to refuse the store references in `secrets`, in grant name
/// order (BEP-034, BEP-036). A reference to the GitHub sign-in item is
/// refused. So is a reference whose rule registers an authority whose host
/// `egress` does not admit. A box that [`egress_admits_every_name`] says
/// reaches every name admits every host, as the GitHub check does.
#[must_use]
pub fn store_refusals(
    secrets: &SecretGrants,
    network: NetworkMode,
    egress: Option<&EgressPolicy>,
    rules: &StoreRules,
    deny: StoreDenySet<'_>,
) -> Vec<BepRefusal> {
    let allowed: Vec<String> = egress
        .and_then(|egress| egress.allow_dns_hosts.as_ref())
        .map(|hosts| hosts.iter().map(|h| normalize_host(h)).collect())
        .unwrap_or_default();
    let admits_every_name = egress_admits_every_name(network, egress);
    let mut out = Vec::new();
    for reference in store_references(secrets) {
        if deny.is_sign_in_item(reference.id) {
            // Only `min box start` checks store references, and it reads
            // the grants from `[defaults.session.secrets]`.
            out.push(BepRefusal::StoreReferenceToSignIn {
                grant: reference.grant.to_string(),
                table: SESSION_SECRETS_TABLE.to_owned(),
            });
            continue;
        }
        if admits_every_name {
            continue;
        }
        let Some(rule) = reference.rule(rules) else {
            continue;
        };
        let mut missing: Vec<String> = Vec::new();
        for host in rule.authority_hosts() {
            if !allowed.contains(&host) && !missing.contains(&host) {
                missing.push(host);
            }
        }
        if !missing.is_empty() {
            out.push(BepRefusal::StoreHostsOutsideEgress {
                grant: reference.grant.to_string(),
                missing,
            });
        }
    }
    out
}

/// Checks the store references in `secrets` when the box spec is expanded.
/// Logs one debug line per refusal.
///
/// # Errors
///
/// [`ActivationRefused`], exit [`REFUSAL_EXIT_CODE`], with every reason from
/// [`store_refusals`].
pub fn check_store_references(
    secrets: &SecretGrants,
    network: NetworkMode,
    egress: Option<&EgressPolicy>,
    rules: &StoreRules,
    deny: StoreDenySet<'_>,
) -> Result<(), ActivationRefused> {
    let refusals = store_refusals(secrets, network, egress, rules, deny);
    if refusals.is_empty() {
        return Ok(());
    }
    for refusal in &refusals {
        tracing::debug!(
            rule = refusal.rule(),
            fields = refusal.fields(),
            reason = %refusal,
            "box spec refused at expansion"
        );
    }
    Err(ActivationRefused { refusals })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn connection_vars_are_the_proxy_names_and_the_git_helper_pairs() {
        for name in [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "NO_PROXY",
            "NODE_USE_ENV_PROXY",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_12",
        ] {
            assert!(is_connection_var(name), "{name}");
        }
        for name in [
            "https_proxy",
            "GH_TOKEN",
            "GIT_CONFIG_KEY_",
            "GIT_CONFIG_KEY_X",
            "GIT_CONFIG_VALUE_1A",
            "PATH",
        ] {
            assert!(!is_connection_var(name), "{name}");
        }
    }

    // A proxy that does not answer: the text names its log, its last error
    // line, and the restart step. With no error line, it still names the
    // restart.
    #[test]
    fn not_answering_names_the_proxy_reason_and_restart() {
        let absence = |last_error: Option<&str>| ProxyAbsence::NotAnswering {
            path: "/usr/local/bin/bep".into(),
            log: Some("/state/minimal/providers/local-minvmd0/bep.log".into()),
            last_error: last_error.map(str::to_owned),
        };
        assert_eq!(
            absence(Some("bep serve: the address is already in use")).to_string(),
            "`bep`, the Box Egress Proxy, is installed at /usr/local/bin/bep, but it does \
             not answer, so no proxy serves boxes on this machine. The proxy's log is at \
             /state/minimal/providers/local-minvmd0/bep.log. The proxy's last error is: \
             bep serve: the address is already in use. Fix that error, then restart \
             minvmd, which starts the proxy again."
        );
        assert_eq!(
            absence(None).to_string(),
            "`bep`, the Box Egress Proxy, is installed at /usr/local/bin/bep, but it does \
             not answer, so no proxy serves boxes on this machine. The proxy's log is at \
             /state/minimal/providers/local-minvmd0/bep.log. Restart minvmd, which starts \
             the proxy again."
        );
        let refused = BepRefusal::UnenrolledNode {
            grants: vec!["GH_TOKEN".to_owned()],
            stored: false,
            cause: absence(Some("no key.")),
            table: None,
        }
        .to_string();
        assert!(
            refused.contains(
                "The proxy's last error is: no key. Fix that error, then restart minvmd, \
                 which starts the proxy again. To create the box without the grant"
            ),
            "{refused}"
        );
    }

    const GITHUB_HOSTS: &[&str] = &[
        "github.com",
        "api.github.com",
        "uploads.github.com",
        "codeload.github.com",
    ];

    const RESOLVER_HOST: HostFacts = HostFacts {
        enrolled: false,
        box_zone_resolver: true,
        full_breadth_acknowledged: false,
    };

    fn github_grant(mode: Option<GrantMode>) -> SecretGrant {
        SecretGrant {
            source: GrantSource::Broker,
            scopes: vec!["github:user-token".into()],
            mode,
        }
    }

    fn grants(grant: SecretGrant) -> SecretGrants {
        BTreeMap::from([("GH_TOKEN".to_string(), grant)])
    }

    // BCLI-021, BCLI-078: each refusal and hint that tells the person to edit
    // the project names the table in minimal.toml that set the refused
    // value: `[defaults.session.*]` for `min box start`, and the layer that
    // set it for `min box spec <entry>`.
    #[test]
    fn bep_refusals_name_the_minimal_toml_table() {
        let grant = || "GH_TOKEN".to_owned();
        for (secrets, network_bep) in [
            (
                "[defaults.session.secrets]",
                "[defaults.session.network.bep]",
            ),
            ("[tasks.ci.secrets]", "[boxes.dev.network.bep]"),
        ] {
            let s = || secrets.to_owned();
            let n = || Some(network_bep.to_owned());
            let cases = [
                (
                    BepRefusal::NoNetworkWithGrant {
                        grants: vec![grant()],
                        table: s(),
                    },
                    format!(
                        "This box declares the secret GH_TOKEN but has no network, so the \
                         secret cannot reach anything. Use --network own_ip, or remove \
                         GH_TOKEN from {secrets} in minimal.toml."
                    ),
                ),
                (
                    BepRefusal::SteeringOffWithProxyEnv { table: n() },
                    format!(
                        "This box sets steering = \"off\" and proxy_env = true in \
                         {network_bep} in minimal.toml. With steering off the box does not \
                         trust the proxy, so every HTTPS request through the proxy fails. \
                         Remove proxy_env, or set steering = \"proxy_env\"."
                    ),
                ),
                (
                    BepRefusal::NoResolver {
                        steering: Steering::Dns,
                        table: n(),
                    },
                    format!(
                        "This box declares a secret with steering = \"dns\", but this host \
                         has no box DNS resolver. Set steering = \"proxy_env\" in \
                         {network_bep} in minimal.toml."
                    ),
                ),
                (
                    BepRefusal::InstallationUnenrolled {
                        grant: grant(),
                        table: s(),
                    },
                    format!(
                        "The GitHub secret GH_TOKEN sets mode = \"installation\", but this \
                         host is not enrolled, so it cannot act as a GitHub App \
                         installation. Set mode = \"user\" for GH_TOKEN in {secrets} in \
                         minimal.toml."
                    ),
                ),
                (
                    BepRefusal::UnenrolledNode {
                        grants: vec![grant()],
                        stored: false,
                        cause: ProxyAbsence::NotInstalled { path: None },
                        table: Some(s()),
                    },
                    format!(
                        "Cannot create the box: it declares the GitHub grant GH_TOKEN, and \
                         `bep`, the Box Egress Proxy, is not installed, so no proxy serves \
                         boxes on this machine. To create the box without the grant, remove \
                         GH_TOKEN from {secrets} in minimal.toml."
                    ),
                ),
                (
                    BepRefusal::StoreReferenceToSignIn {
                        grant: grant(),
                        table: s(),
                    },
                    format!(
                        "The secret GH_TOKEN names the item that holds your GitHub sign-in. \
                         Only GitHub grants can use that item. To use your GitHub sign-in, go \
                         to GH_TOKEN in {secrets} in minimal.toml. Set source = \"broker\" \
                         and scopes = [\"github:user-token\"], and remove its store and id."
                    ),
                ),
                (
                    BepRefusal::BrokerScopeNotGithub {
                        grant: grant(),
                        scope: "repo".into(),
                        table: s(),
                    },
                    format!(
                        "The secret GH_TOKEN sets source = \"broker\" with the scope \
                         \"repo\". A grant with source = \"broker\" takes only github: \
                         scopes. For a secret you stored with `min secret set`, go to \
                         GH_TOKEN in {secrets} in minimal.toml. Write source = \"store\", \
                         store = \"keychain\" and id = \"<id>\" in place of source and \
                         scopes."
                    ),
                ),
            ];
            for (refusal, text) in cases {
                assert_eq!(refusal.to_string(), text);
            }
        }
    }

    // BCLI-021, BCLI-078: a refuser that cannot know the table, as the host
    // daemon cannot, names the secrets of the box's entry and no table. A
    // value from outside the file names its source as it is.
    #[test]
    fn bep_refusals_name_the_minimal_toml_table_or_the_source() {
        // A refuser that cannot know the table, as the host daemon cannot,
        // names the secrets of the box's entry and no table.
        let unnamed = unenrolled_node(
            vec!["GH_TOKEN".into()],
            false,
            ProxyAbsence::NotServed,
            None,
        );
        let text = unnamed.to_string();
        assert!(
            text.ends_with(
                "To create the box without the grant, remove GH_TOKEN from the secrets of \
                 this box's entry in minimal.toml."
            ),
            "{text}"
        );
        assert!(!text.contains("[defaults."), "{text}");
        assert_eq!(
            unnamed.refusals[0].next_step().as_deref(),
            Some(
                "to create the box without the grant, remove GH_TOKEN from the secrets of \
                 this box's entry in minimal.toml"
            )
        );

        // A value set outside a minimal.toml table names its source as it is.
        let overridden = BepRefusal::NoResolver {
            steering: Steering::Dns,
            table: Some("the command line".into()),
        };
        assert!(
            overridden
                .to_string()
                .ends_with("Set steering = \"proxy_env\" in the command line."),
            "{overridden}"
        );
    }

    // An entry that applies no `network.bep` gets no table, so the text
    // names no step that sets the steering or proxy_env.
    #[test]
    fn bep_refusals_without_a_network_bep_table_name_no_remedy() {
        for (steering, word) in [(Steering::Dns, "dns"), (Steering::Both, "both")] {
            let refusal = BepRefusal::NoResolver {
                steering,
                table: None,
            };
            assert_eq!(
                refusal.to_string(),
                format!(
                    "This box declares a secret with steering = \"{word}\", but this host \
                     has no box DNS resolver."
                )
            );
        }
        assert_eq!(
            BepRefusal::SteeringOffWithProxyEnv { table: None }.to_string(),
            "This box sets steering = \"off\" and proxy_env = true. With steering off the \
             box does not trust the proxy, so every HTTPS request through the proxy fails."
        );

        let secrets = grants(github_grant(None));
        let bep = BepSettings::default();
        let spec = ActivationSpec {
            network: NetworkMode::HostNet,
            egress: None,
            bep: &bep,
            secrets: &secrets,
            tables: BepTables {
                secrets: "[tasks.ci.secrets]",
                network_bep: None,
            },
        };
        let refused = check_activation(&spec, HostFacts::LOCAL, GITHUB_HOSTS).expect_err("BEP-017");
        assert_eq!(
            refused.refusals,
            vec![BepRefusal::NoResolver {
                steering: Steering::Dns,
                table: None,
            }]
        );
        assert_eq!(refused.exit_code(), 3);
    }

    // BCLI-021, BCLI-078: the checks fill the table from the spec's tables,
    // and the checks that only `min box start` runs fill
    // `[defaults.session.secrets]`.
    #[test]
    fn bep_refusals_name_the_minimal_toml_table_the_checks_fill() {
        // The `-o json` hint of the un-enrolled refusal names its table.
        for secrets in ["[defaults.session.secrets]", "[tasks.ci.secrets]"] {
            let unenrolled = BepRefusal::UnenrolledNode {
                grants: vec!["GH_TOKEN".into()],
                stored: true,
                cause: ProxyAbsence::NotServed,
                table: Some(secrets.into()),
            };
            assert_eq!(
                unenrolled.next_step(),
                Some(format!(
                    "to create the box without the grant, remove GH_TOKEN from {secrets} \
                     in minimal.toml"
                ))
            );
        }

        let secrets = SecretGrants::from([(
            "OLD".to_owned(),
            SecretGrant {
                scopes: vec!["claude".into()],
                ..github_grant(None)
            },
        )]);
        let bep = BepSettings::default();
        let spec = ActivationSpec {
            network: NetworkMode::NoNet,
            egress: None,
            bep: &bep,
            secrets: &secrets,
            tables: BepTables {
                secrets: "[tasks.ci.secrets]",
                network_bep: Some("[tasks.ci.network.bep]"),
            },
        };
        let found = refusals(&spec, HostFacts::LOCAL, &[]);
        let tables: Vec<(&str, &str)> = found
            .iter()
            .map(|refusal| match refusal {
                BepRefusal::BrokerScopeNotGithub { table, .. } => ("BEP-032", table.as_str()),
                BepRefusal::NoNetworkWithGrant { table, .. } => ("BEP-009", table.as_str()),
                BepRefusal::NoResolver { table, .. } => {
                    ("BEP-017", table.as_deref().expect("a table"))
                }
                other => panic!("unexpected refusal {other:?}"),
            })
            .collect();
        assert_eq!(
            tables,
            [
                ("BEP-032", "[tasks.ci.secrets]"),
                ("BEP-009", "[tasks.ci.secrets]"),
                ("BEP-017", "[tasks.ci.network.bep]"),
            ]
        );
        let unenrolled = unenrolled_node(
            vec!["GH_TOKEN".into()],
            false,
            ProxyAbsence::NotServed,
            Some(SESSION_SECRETS_TABLE.into()),
        );
        assert!(
            unenrolled
                .to_string()
                .contains("[defaults.session.secrets]"),
            "{unenrolled}"
        );

        assert!(PROJECT_ACKNOWLEDGEMENT_IGNORED.contains("in [defaults.session.secrets]."));
        // No refusal names a legacy table.
        for text in [
            unenrolled.to_string(),
            PROJECT_ACKNOWLEDGEMENT_IGNORED.to_owned(),
        ] {
            assert!(!text.contains("[session."), "{text}");
            assert!(!text.contains(" [network.bep]"), "{text}");
        }
    }

    // BEP-003: a GitHub grant with no sign-in held fails with the defined
    // error and the fixed text, and exits as a refused box spec.
    #[test]
    fn creation_without_sign_in_fails_with_defined_error() {
        let secrets = grants(github_grant(None));
        let refused = require_sign_in(&secrets, false).unwrap_err();
        assert_eq!(
            refused.refusals,
            [BepRefusal::SignInRequired {
                grants: vec!["GH_TOKEN".into()]
            }]
        );
        assert_eq!(refused.refusals[0].code(), Some(GITHUB_SIGN_IN_REQUIRED));
        assert_eq!(GITHUB_SIGN_IN_REQUIRED, "github_sign_in_required");
        assert_eq!(refused.exit_code(), REFUSAL_EXIT_CODE);
        assert_eq!(
            refused.to_string(),
            "This box declares a GitHub grant, and no GitHub sign-in is held on this machine. \
             Run `min auth login`, then create the box again."
        );
        // The `-o json` hint is the same next step.
        assert_eq!(
            refused.refusals[0].next_step().as_deref(),
            Some("run `min auth login`, then create the box again")
        );

        // A held sign-in, or a box with no GitHub grant, is not refused.
        assert!(require_sign_in(&secrets, true).is_ok());
        let client_env = grants(SecretGrant {
            source: GrantSource::ClientEnv,
            scopes: vec!["github:user-token".into()],
            mode: None,
        });
        assert!(require_sign_in(&client_env, false).is_ok());
        assert!(require_sign_in(&SecretGrants::new(), false).is_ok());
        // Another refusal has no defined error, and no `-o json` hint.
        let steering_off = BepRefusal::SteeringOffWithProxyEnv {
            table: BepTables::SESSION.network_bep.map(str::to_owned),
        };
        assert_eq!(steering_off.code(), None);
        assert_eq!(steering_off.next_step(), None);
    }

    fn egress_with(hosts: &[&str]) -> EgressPolicy {
        EgressPolicy {
            allow_dns_hosts: Some(hosts.iter().map(|h| (*h).to_string()).collect()),
            ..EgressPolicy::default()
        }
    }

    fn proxy_env() -> BepSettings {
        BepSettings {
            steering: Some(Steering::ProxyEnv),
            ..BepSettings::default()
        }
    }

    fn any_network() -> impl Strategy<Value = NetworkMode> {
        prop_oneof![
            Just(NetworkMode::NoNet),
            Just(NetworkMode::HostNet),
            Just(NetworkMode::OwnIp),
        ]
    }

    fn any_steering() -> impl Strategy<Value = Option<Steering>> {
        prop_oneof![
            Just(None),
            Just(Some(Steering::Dns)),
            Just(Some(Steering::ProxyEnv)),
            Just(Some(Steering::Both)),
            Just(Some(Steering::Off)),
        ]
    }

    fn any_mode() -> impl Strategy<Value = Option<GrantMode>> {
        prop_oneof![
            Just(None),
            Just(Some(GrantMode::User)),
            Just(Some(GrantMode::Installation)),
        ]
    }

    fn any_source() -> impl Strategy<Value = GrantSource> {
        prop_oneof![
            Just(GrantSource::Broker),
            Just(GrantSource::ClientEnv),
            Just(GrantSource::Store {
                store: "keychain".into(),
                id: "npm".into(),
            }),
        ]
    }

    /// Grants that all copy a client variable: no credentialed upstream.
    fn client_env_grants() -> impl Strategy<Value = SecretGrants> {
        prop::collection::btree_map(
            "[A-Z]{1,6}",
            any_grant().prop_map(|grant| SecretGrant {
                source: GrantSource::ClientEnv,
                ..grant
            }),
            1..3,
        )
    }

    fn any_grant() -> impl Strategy<Value = SecretGrant> {
        (
            prop::collection::vec(
                prop_oneof![
                    Just("github:user-token".to_string()),
                    Just("github:repo:read".to_string()),
                ],
                0..3,
            ),
            any_mode(),
            any_source(),
        )
            // A store grant takes no scopes and no mode, as the parse
            // requires.
            .prop_map(|(scopes, mode, source)| match source {
                GrantSource::Store { .. } => SecretGrant {
                    source,
                    scopes: Vec::new(),
                    mode: None,
                },
                _ => SecretGrant {
                    source,
                    scopes,
                    mode,
                },
            })
    }

    fn any_grants() -> impl Strategy<Value = SecretGrants> {
        prop::collection::btree_map("[A-Z]{1,6}", any_grant(), 0..3)
    }

    fn any_bep() -> impl Strategy<Value = BepSettings> {
        (any_steering(), any::<bool>()).prop_map(|(steering, proxy_env)| BepSettings {
            steering,
            proxy_env,
            ..BepSettings::default()
        })
    }

    /// A host list drawn from the GitHub set plus a stranger, with case and
    /// trailing-dot variants.
    fn any_egress() -> impl Strategy<Value = Option<EgressPolicy>> {
        let host = prop_oneof![
            Just("github.com".to_string()),
            Just("api.github.com".to_string()),
            Just("uploads.github.com".to_string()),
            Just("codeload.github.com".to_string()),
            Just("API.GitHub.com.".to_string()),
            Just("example.com".to_string()),
        ];
        prop_oneof![
            Just(None),
            Just(Some(EgressPolicy::default())),
            prop::collection::vec(host, 0..7).prop_map(|hosts| Some(EgressPolicy {
                allow_dns_hosts: Some(hosts),
                ..EgressPolicy::default()
            })),
        ]
    }

    fn any_module_hosts() -> impl Strategy<Value = Vec<&'static str>> {
        prop::sample::subsequence(GITHUB_HOSTS.to_vec(), 0..=GITHUB_HOSTS.len())
    }

    fn any_host() -> impl Strategy<Value = HostFacts> {
        (any::<bool>(), any::<bool>()).prop_map(|(enrolled, box_zone_resolver)| HostFacts {
            enrolled,
            box_zone_resolver,
            full_breadth_acknowledged: false,
        })
    }

    proptest! {
        /// BEP-008: the refusal fires iff a GitHub grant is declared and a
        /// host of the set is absent from the egress names, it names
        /// exactly the absent hosts, and it ends the run with exit 3.
        #[test]
        fn prop_grant_host_set_outside_egress_is_exit_3(
            network in any_network(),
            egress in any_egress(),
            bep in any_bep(),
            secrets in any_grants(),
            host in any_host(),
            module in any_module_hosts(),
        ) {
            let spec = ActivationSpec { network, egress: egress.as_ref(), bep: &bep, secrets: &secrets, tables: BepTables::SESSION };
            let allowed: Vec<String> = egress
                .as_ref()
                .and_then(|e| e.allow_dns_hosts.clone())
                .unwrap_or_default()
                .iter()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
                .collect();
            let absent: Vec<String> = module
                .iter()
                .filter(|h| !allowed.contains(&(**h).to_string()))
                .map(|h| (*h).to_string())
                .collect();
            let expected = secrets.values().any(SecretGrant::is_github)
                && !absent.is_empty()
                && !(network == NetworkMode::HostNet && egress.is_none());
            let named = refusals(&spec, host, &module).into_iter().find_map(|r| match r {
                BepRefusal::HostsOutsideEgress { missing } => Some(missing),
                _ => None,
            });
            prop_assert_eq!(named.is_some(), expected);
            if let Some(missing) = named {
                prop_assert_eq!(missing, absent);
            }
            if expected {
                let refused = check_activation(&spec, host, &module).expect_err("refused");
                prop_assert_eq!(refused.exit_code(), 3);
            }
        }

        /// BEP-009: the refusal fires iff the network mode is `none` and at
        /// least one broker or store grant is declared. It names those
        /// grants only.
        #[test]
        fn prop_none_mode_with_grant_is_exit_3(
            network in any_network(),
            egress in any_egress(),
            bep in any_bep(),
            secrets in any_grants(),
            client in client_env_grants(),
            host in any_host(),
        ) {
            // A `client_env` grant in a `none` box is legal.
            let client_spec = ActivationSpec { network, egress: egress.as_ref(), bep: &bep, secrets: &client, tables: BepTables::SESSION };
            let client_fired = refusals(&client_spec, host, GITHUB_HOSTS)
                .iter()
                .any(|r| matches!(r, BepRefusal::NoNetworkWithGrant { .. }));
            prop_assert!(!client_fired);

            let spec = ActivationSpec { network, egress: egress.as_ref(), bep: &bep, secrets: &secrets, tables: BepTables::SESSION };
            let credentialed: Vec<String> = secrets
                .iter()
                .filter(|(_, g)| g.is_credentialed())
                .map(|(name, _)| name.clone())
                .collect();
            let expected = network == NetworkMode::NoNet && !credentialed.is_empty();
            let named = refusals(&spec, host, GITHUB_HOSTS).into_iter().find_map(|r| match r {
                BepRefusal::NoNetworkWithGrant { grants, .. } => Some(grants),
                _ => None,
            });
            prop_assert_eq!(named.is_some(), expected);
            if let Some(grants) = named {
                prop_assert_eq!(grants, credentialed);
            }
            if expected {
                let refused = check_activation(&spec, host, GITHUB_HOSTS).expect_err("refused");
                prop_assert_eq!(refused.exit_code(), 3);
            }
        }

        /// BEP-017: with no box-zone resolver, the refusal fires iff a
        /// broker or store grant is declared and the resolved steering is `dns` or
        /// `both`. Grants that are all `client_env` never fire it.
        #[test]
        fn prop_dns_steering_without_resolver_is_exit_3(
            network in any_network(),
            egress in any_egress(),
            bep in any_bep(),
            secrets in any_grants(),
            client in client_env_grants(),
            enrolled in any::<bool>(),
        ) {
            let host = HostFacts { enrolled, box_zone_resolver: false, full_breadth_acknowledged: false };

            let client_spec = ActivationSpec { network, egress: egress.as_ref(), bep: &bep, secrets: &client, tables: BepTables::SESSION };
            let client_fired = refusals(&client_spec, host, GITHUB_HOSTS)
                .iter()
                .any(|r| matches!(r, BepRefusal::NoResolver { .. }));
            prop_assert!(!client_fired);
            if !(bep.steering == Some(Steering::Off) && bep.proxy_env) {
                let plan = check_activation(&client_spec, host, GITHUB_HOSTS);
                prop_assert!(plan.is_ok_and(|plan| !plan.inject_ca));
            }

            let spec = ActivationSpec { network, egress: egress.as_ref(), bep: &bep, secrets: &secrets, tables: BepTables::SESSION };
            let resolved = bep.steering.unwrap_or(Steering::Dns);
            let expected = secrets.values().any(SecretGrant::is_credentialed)
                && matches!(resolved, Steering::Dns | Steering::Both);
            let fired = refusals(&spec, host, GITHUB_HOSTS)
                .iter()
                .any(|r| matches!(r, BepRefusal::NoResolver { .. }));
            prop_assert_eq!(fired, expected);
            if expected {
                let refused = check_activation(&spec, host, GITHUB_HOSTS).expect_err("refused");
                prop_assert_eq!(refused.exit_code(), 3);
                prop_assert!(refused.to_string().contains("no box DNS resolver"));
            }

            // With the resolver, BEP-017 never fires, and the steering mode
            // adds no refusal of its own (BEP-080).
            let without = refusals(&spec, host, GITHUB_HOSTS);
            let host = HostFacts { box_zone_resolver: true, ..host };
            let found = refusals(&spec, host, GITHUB_HOSTS);
            let no_resolver = found.iter().any(|r| matches!(r, BepRefusal::NoResolver { .. }));
            prop_assert!(!no_resolver);
            let rest: Vec<_> = without
                .into_iter()
                .filter(|r| !matches!(r, BepRefusal::NoResolver { .. }))
                .collect();
            prop_assert_eq!(found, rest);
        }

        /// BEP-056: on an un-enrolled host the refusal fires iff a GitHub
        /// grant sets `mode = "installation"`, once per such grant, naming
        /// it.
        #[test]
        fn prop_installation_mode_unenrolled_is_exit_3(
            network in any_network(),
            egress in any_egress(),
            bep in any_bep(),
            secrets in any_grants(),
            box_zone_resolver in any::<bool>(),
        ) {
            let host = HostFacts { enrolled: false, box_zone_resolver, full_breadth_acknowledged: false };
            let spec = ActivationSpec { network, egress: egress.as_ref(), bep: &bep, secrets: &secrets, tables: BepTables::SESSION };
            let expected: Vec<String> = secrets
                .iter()
                .filter(|(_, g)| g.is_github() && g.mode == Some(GrantMode::Installation))
                .map(|(name, _)| name.clone())
                .collect();
            let named: Vec<String> = refusals(&spec, host, GITHUB_HOSTS)
                .into_iter()
                .filter_map(|r| match r {
                    BepRefusal::InstallationUnenrolled { grant, .. } => Some(grant),
                    _ => None,
                })
                .collect();
            prop_assert_eq!(&named, &expected);
            if let Some(first) = expected.first() {
                let refused = check_activation(&spec, host, GITHUB_HOSTS).expect_err("refused");
                prop_assert_eq!(refused.exit_code(), 3);
                prop_assert!(refused.to_string().contains(first.as_str()));
            }
        }
    }

    proptest! {
        /// BEP-057: on an un-enrolled host the refusal fires iff a GitHub
        /// grant declares a `github:repo:*` scope narrower than `full` and
        /// the client configuration does not acknowledge full breadth. It
        /// names the grant and the acknowledgement.
        #[test]
        fn prop_narrow_scopes_unenrolled_need_acknowledgement(
            network in any_network(),
            egress in any_egress(),
            bep in any_bep(),
            secrets in any_grants(),
            box_zone_resolver in any::<bool>(),
            enrolled in any::<bool>(),
            acknowledged in any::<bool>(),
        ) {
            let host = HostFacts { enrolled, box_zone_resolver, full_breadth_acknowledged: acknowledged };
            let spec = ActivationSpec { network, egress: egress.as_ref(), bep: &bep, secrets: &secrets, tables: BepTables::SESSION };
            let expected: Vec<String> = if enrolled || acknowledged {
                Vec::new()
            } else {
                secrets
                    .iter()
                    .filter(|(_, g)| {
                        g.is_github()
                            && g.scopes.iter().any(|s| s.starts_with("github:repo:") && s != "github:repo:full")
                    })
                    .map(|(name, _)| name.clone())
                    .collect()
            };
            let named: Vec<String> = refusals(&spec, host, GITHUB_HOSTS)
                .into_iter()
                .filter_map(|r| match r {
                    BepRefusal::NarrowScopesUnenrolled { grant, .. } => Some(grant),
                    _ => None,
                })
                .collect();
            prop_assert_eq!(&named, &expected);
            if let Some(first) = expected.first() {
                let refused = check_activation(&spec, host, GITHUB_HOSTS).expect_err("refused");
                prop_assert_eq!(refused.exit_code(), 3);
                let text = refused.to_string();
                prop_assert!(text.contains(first.as_str()), "{}", text);
                prop_assert!(text.contains(FULL_BREADTH_ACKNOWLEDGEMENT), "{}", text);
            }
        }
    }

    /// `github:repo:full` is not narrower, and `github:user-token` is the
    /// `full` member's own spelling.
    #[test]
    fn full_scopes_are_not_narrow() {
        let mut grant = github_grant(None);
        assert!(!grant.is_narrower_than_full());
        grant.scopes = vec!["github:repo:full".into()];
        assert!(!grant.is_narrower_than_full());
        grant.scopes = vec!["github:repo:contents:read".into()];
        assert!(grant.is_narrower_than_full());
    }

    /// BEP-057: a project's `[session.secrets]` acknowledgement is dropped
    /// with a warning, and the grants beside it still load.
    #[test]
    fn project_acknowledgement_is_ignored_with_warning() {
        let table = "acknowledge_full_breadth_unenrolled = true\n\
                     [GH_TOKEN]\nsource = \"broker\"\nscopes = [\"github:repo:read\"]\n";
        let secrets: ProjectSecrets = toml::from_str(table).expect("parses");
        assert!(secrets.acknowledgement_ignored);
        assert_eq!(secrets.grants.len(), 1);
        assert!(secrets.grants["GH_TOKEN"].is_narrower_than_full());
        assert!(PROJECT_ACKNOWLEDGEMENT_IGNORED.contains(FULL_BREADTH_ACKNOWLEDGEMENT));
        assert!(PROJECT_ACKNOWLEDGEMENT_IGNORED.contains("ignored"));

        // The ignored acknowledgement does not reach the activation: the
        // narrower grant is still refused on this host.
        let bep = proxy_env();
        let egress = egress_with(GITHUB_HOSTS);
        let spec = ActivationSpec {
            network: NetworkMode::OwnIp,
            egress: Some(&egress),
            bep: &bep,
            secrets: &secrets.grants,
            tables: BepTables::SESSION,
        };
        let refused = check_activation(&spec, HostFacts::LOCAL, GITHUB_HOSTS).expect_err("refused");
        assert_eq!(refused.exit_code(), 3);

        // A table without the key records nothing to warn about, and a
        // grant that does not parse is still an error.
        let quiet: ProjectSecrets =
            toml::from_str("[GH_TOKEN]\nsource = \"broker\"\n").expect("parses");
        assert!(!quiet.acknowledgement_ignored);
        assert!(toml::from_str::<ProjectSecrets>("[GH_TOKEN]\nsource = \"vault\"\n").is_err());
    }

    /// The resolved `quic443` stance (BEP-018).
    #[test]
    fn quic443_auto_blocks_only_on_credentialed_resolver_steering() {
        assert!(Quic443::Block.blocks(false, Steering::Off));
        assert!(!Quic443::Allow.blocks(true, Steering::Dns));
        assert!(Quic443::Auto.blocks(true, Steering::Dns));
        assert!(Quic443::Auto.blocks(true, Steering::Both));
        assert!(!Quic443::Auto.blocks(true, Steering::ProxyEnv));
        assert!(!Quic443::Auto.blocks(false, Steering::Dns));
    }

    fn any_quic443() -> impl Strategy<Value = Option<Quic443>> {
        prop_oneof![
            Just(None),
            Just(Some(Quic443::Auto)),
            Just(Some(Quic443::Block)),
            Just(Some(Quic443::Allow)),
        ]
    }

    proptest! {
        /// BEP-018: for every `quic443` value, grant set and steering
        /// mode, the resolved stance is blocked iff the value is `block`,
        /// or it is `auto` (declared or absent), the spec declares a
        /// credentialed upstream and the steering resolves to `dns` or
        /// `both`.
        #[test]
        fn prop_quic443_auto_resolves_on_grants_and_steering(
            quic443 in any_quic443(),
            network in any_network(),
            egress in any_egress(),
            bep in any_bep(),
            secrets in any_grants(),
        ) {
            let spec = ActivationSpec { network, egress: egress.as_ref(), bep: &bep, secrets: &secrets, tables: BepTables::SESSION };
            let credentialed = secrets.values().any(SecretGrant::is_credentialed);
            prop_assert_eq!(spec.has_credentialed_upstream(), credentialed);
            let resolved = bep.steering.unwrap_or(Steering::Dns);
            let expected = match quic443.unwrap_or(Quic443::Auto) {
                Quic443::Block => true,
                Quic443::Allow => false,
                Quic443::Auto => {
                    credentialed && matches!(resolved, Steering::Dns | Steering::Both)
                }
            };
            let blocked = quic443
                .unwrap_or_default()
                .blocks(spec.has_credentialed_upstream(), bep.resolved_steering());
            prop_assert_eq!(blocked, expected);
        }
    }

    /// The diagnostic text the task fixes for BEP-008.
    #[test]
    fn missing_hosts_message_names_each_host() {
        let secrets = grants(github_grant(None));
        let egress = egress_with(&["github.com", "api.github.com"]);
        let bep = proxy_env();
        let spec = ActivationSpec {
            network: NetworkMode::OwnIp,
            egress: Some(&egress),
            bep: &bep,
            secrets: &secrets,
            tables: BepTables::SESSION,
        };
        let refused = check_activation(&spec, HostFacts::LOCAL, GITHUB_HOSTS).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "This box declares a GitHub grant, but its egress does not allow: \
             uploads.github.com, codeload.github.com. Add them to egress.allow_dns_hosts."
        );
    }

    /// BEP-010: `off` with a GitHub grant is accepted, injects no CA, and
    /// warns naming the grant.
    #[test]
    fn steering_off_with_grant_warns_and_injects_no_ca() {
        let secrets = grants(github_grant(None));
        let egress = egress_with(GITHUB_HOSTS);
        let bep = BepSettings {
            steering: Some(Steering::Off),
            ..BepSettings::default()
        };
        let spec = ActivationSpec {
            network: NetworkMode::OwnIp,
            egress: Some(&egress),
            bep: &bep,
            secrets: &secrets,
            tables: BepTables::SESSION,
        };
        let plan = check_activation(&spec, HostFacts::LOCAL, GITHUB_HOSTS).expect("accepted");
        assert_eq!(plan.steering, Steering::Off);
        assert!(!plan.inject_ca, "steering off injects no interception CA");
        assert_eq!(
            plan.warnings,
            vec![BepWarning::SteeringOffWithGrant {
                grants: vec!["GH_TOKEN".into()]
            }]
        );
        assert!(plan.warnings[0].to_string().contains("GH_TOKEN"));

        // The same box under `proxy_env` gets the CA and no warning.
        let bep = proxy_env();
        let spec = ActivationSpec { bep: &bep, ..spec };
        let plan = check_activation(&spec, HostFacts::LOCAL, GITHUB_HOSTS).expect("accepted");
        assert!(plan.inject_ca);
        assert!(
            plan.warnings.is_empty(),
            "expected empty, got {:?}",
            plan.warnings
        );
    }

    /// BEP-011: a box spec that sets a trust variable keeps its value, and
    /// the activation warns naming the variable. A box without the root
    /// gets no warning.
    #[test]
    fn spec_trust_env_shadows_platform_with_warning() {
        let secrets = grants(github_grant(None));
        let egress = egress_with(GITHUB_HOSTS);
        let bep = proxy_env();
        let spec = ActivationSpec {
            network: NetworkMode::OwnIp,
            egress: Some(&egress),
            bep: &bep,
            secrets: &secrets,
            tables: BepTables::SESSION,
        };
        let mut plan = check_activation(&spec, HostFacts::LOCAL, GITHUB_HOSTS).expect("accepted");
        assert!(plan.inject_ca);
        plan.warn_spec_trust_env(["PATH", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"], false);
        assert_eq!(
            plan.warnings,
            vec![
                BepWarning::TrustEnvSetBySpec {
                    variable: "SSL_CERT_FILE".into()
                },
                BepWarning::TrustEnvSetBySpec {
                    variable: "NODE_EXTRA_CA_CERTS".into()
                },
            ]
        );
        assert_eq!(
            plan.warnings[0].to_string(),
            "This box sets SSL_CERT_FILE itself, so tools that read it will not \
             trust the proxy's certificate."
        );

        // Steering `off` injects no root, so the spec's value shadows nothing.
        let bep = BepSettings {
            steering: Some(Steering::Off),
            ..BepSettings::default()
        };
        let spec = ActivationSpec { bep: &bep, ..spec };
        let mut plan = check_activation(&spec, HostFacts::LOCAL, GITHUB_HOSTS).expect("accepted");
        let before = plan.warnings.clone();
        plan.warn_spec_trust_env(["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"], false);
        assert_eq!(plan.warnings, before);

        // A box with `trusted_cas` of its own gets them from its trust
        // store, so the spec's value shadows them, with no proxy root too.
        let mut plan = check_activation(&spec, HostFacts::LOCAL, GITHUB_HOSTS).expect("accepted");
        assert!(!plan.inject_ca);
        let before = plan.warnings.len();
        plan.warn_spec_trust_env(["REQUESTS_CA_BUNDLE"], true);
        assert_eq!(
            plan.warnings[before..],
            [BepWarning::TrustEnvShadowsTrustedCas {
                variable: "REQUESTS_CA_BUNDLE".into(),
                proxy: false,
            }]
        );
        assert_eq!(
            plan.warnings[before].to_string(),
            "This box sets REQUESTS_CA_BUNDLE itself, so tools that read it will not \
             trust the CAs in its trusted_cas."
        );
        let both = BepWarning::TrustEnvShadowsTrustedCas {
            variable: "SSL_CERT_FILE".into(),
            proxy: true,
        };
        assert_eq!(
            both.to_string(),
            "This box sets SSL_CERT_FILE itself, so tools that read it will not \
             trust the CAs in its trusted_cas or the proxy's certificate."
        );
    }

    /// BEP-010: `off` with `proxy_env = true` is refused with exit 3,
    /// naming both fields.
    #[test]
    fn steering_off_with_proxy_env_is_refused() {
        let secrets = SecretGrants::new();
        let bep = BepSettings {
            steering: Some(Steering::Off),
            proxy_env: true,
            ..BepSettings::default()
        };
        let spec = ActivationSpec {
            network: NetworkMode::OwnIp,
            egress: None,
            bep: &bep,
            secrets: &secrets,
            tables: BepTables::SESSION,
        };
        let refused = check_activation(&spec, HostFacts::LOCAL, GITHUB_HOSTS).expect_err("refused");
        assert_eq!(
            refused.refusals,
            vec![BepRefusal::SteeringOffWithProxyEnv {
                table: Some("[defaults.session.network.bep]".into())
            }]
        );
        assert_eq!(refused.exit_code(), 3);
        let text = refused.to_string();
        assert!(text.contains("steering = \"off\""), "{text}");
        assert!(text.contains("proxy_env = true"), "{text}");
    }

    /// BEP-016: a spec with a grant and no `steering` resolves to `dns`,
    /// from TOML and from the default alike, and an empty table reads as
    /// empty.
    #[test]
    fn steering_defaults_to_dns() {
        assert_eq!(BepSettings::default().resolved_steering(), Steering::Dns);
        let parsed: BepSettings = toml::from_str("proxy_env = false").expect("parses");
        assert_eq!(parsed.steering, None);
        assert_eq!(parsed.resolved_steering(), Steering::Dns);
        assert!(parsed.is_empty());

        let secrets = grants(github_grant(None));
        let egress = egress_with(GITHUB_HOSTS);
        let bep = BepSettings::default();
        let spec = ActivationSpec {
            network: NetworkMode::OwnIp,
            egress: Some(&egress),
            bep: &bep,
            secrets: &secrets,
            tables: BepTables::SESSION,
        };
        // Where the host resolves box names, the default `dns` is admitted.
        let plan = check_activation(&spec, RESOLVER_HOST, GITHUB_HOSTS).expect("admitted");
        assert_eq!(plan.steering, Steering::Dns);
    }

    /// BEP-080: the proxy takes a `dns`-steered box's direct TLS, so `dns`
    /// is admitted wherever the host has the box-zone resolver, and BEP-017
    /// still refuses it where the host has none.
    #[test]
    fn dns_steering_is_admitted_with_the_resolver_and_no_interim_refusal() {
        let secrets = grants(github_grant(None));
        let egress = egress_with(GITHUB_HOSTS);
        let no_resolver = HostFacts {
            box_zone_resolver: false,
            ..RESOLVER_HOST
        };
        for steering in [None, Some(Steering::Dns), Some(Steering::Both)] {
            let bep = BepSettings {
                steering,
                ..BepSettings::default()
            };
            for network in [NetworkMode::OwnIp, NetworkMode::HostNet] {
                let spec = ActivationSpec {
                    network,
                    egress: Some(&egress),
                    bep: &bep,
                    secrets: &secrets,
                    tables: BepTables::SESSION,
                };
                let case = format!("{steering:?} {network:?}");
                assert_eq!(refusals(&spec, RESOLVER_HOST, GITHUB_HOSTS), [], "{case}");
                let plan = check_activation(&spec, RESOLVER_HOST, GITHUB_HOSTS)
                    .unwrap_or_else(|err| panic!("{case}: {err}"));
                assert_eq!(plan.steering, bep.resolved_steering(), "{case}");
                assert!(plan.inject_ca, "{case}");

                let refused = check_activation(&spec, no_resolver, GITHUB_HOSTS)
                    .expect_err("BEP-017 still holds without a resolver");
                assert_eq!(refused.exit_code(), 3, "{case}");
                assert_eq!(
                    refused.refusals,
                    vec![BepRefusal::NoResolver {
                        steering: bep.resolved_steering(),
                        table: Some("[defaults.session.network.bep]".into()),
                    }],
                    "{case}"
                );
            }
        }
    }

    /// A misspelt field is refused, never ignored: an ignored `mode` would
    /// skip BEP-056.
    #[test]
    fn unknown_grant_field_is_refused() {
        let err = toml::from_str::<SecretGrant>(
            "source = \"broker\"\nscopes = [\"github:user-token\"]\nmdoe = \"installation\"",
        );
        assert!(err.is_err());
    }

    /// The source is required and closed: a grant with no source, or an
    /// unknown one, does not parse.
    #[test]
    fn grant_source_is_required_and_known() {
        assert!(toml::from_str::<SecretGrant>("scopes = [\"github:user-token\"]").is_err());
        assert!(toml::from_str::<SecretGrant>("source = \"vault\"").is_err());
        let grant: SecretGrant = toml::from_str("source = \"client_env\"").expect("parses");
        assert_eq!(grant.source, GrantSource::ClientEnv);
        let grant: SecretGrant =
            toml::from_str("source = \"broker\"\nscopes = [\"github:user-token\"]")
                .expect("parses");
        assert!(grant.is_credentialed() && grant.is_github());
    }

    /// BEP-032: padding around `store` or `id` is trimmed, so a padded
    /// reference still matches its rule.
    #[test]
    fn a_store_grant_parses_store_and_id_trimmed() {
        let padded: SecretGrant =
            toml::from_str("source = \"store\"\nstore = \" keychain \"\nid = \" claude \"")
                .expect("parses");
        assert_eq!(
            padded.source,
            GrantSource::Store {
                store: "keychain".into(),
                id: "claude".into()
            }
        );
    }

    /// BEP-032: a store reference is `source = "store"` with `store` and
    /// `id`. The grant reads as one store reference, and a broker scope is
    /// never one. A grant that lacks `store` or `id` is refused with text
    /// that names the missing field.
    /// A box record saved before BEP-032 can carry the old store spelling,
    /// a broker grant with a `keychain:` scope. It still loads, so the box
    /// stays listed and can be destroyed.
    #[test]
    fn a_store_grant_parses_store_and_id_in_a_saved_record() {
        let json = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "name": null,
            "username": null,
            "project_path": "/p",
            "policy": {
                "egress": null,
                "credentialed_upstream": {
                    "secrets": {
                        "NPM_TOKEN": {"source": "broker", "scopes": ["keychain:npm"]}
                    }
                }
            },
            "attrs": {}
        }"#;
        let record: crate::Record =
            serde_json_lenient::from_str(json).expect("a saved record with the old spelling loads");
        let secrets = &record
            .policy
            .credentialed_upstream
            .expect("the lane is kept")
            .secrets;
        assert_eq!(secrets["NPM_TOKEN"].source, GrantSource::Broker);
        assert_eq!(secrets["NPM_TOKEN"].scopes, ["keychain:npm"]);
    }

    /// The old spelling, a broker scope that names the item, still parses,
    /// and box creation refuses it, so it cannot skip the store rules.
    #[test]
    fn a_store_grant_parses_store_and_id_not_a_broker_scope() {
        for scope in ["claude", "keychain:claude"] {
            let old: SecretGrant = toml::from_str(&format!(
                "source = \"broker\"\nscopes = [\"github:user-token\", \"{scope}\"]"
            ))
            .expect("the old spelling parses");
            assert_eq!(old.source, GrantSource::Broker);
            let secrets = grants(old);
            assert_eq!(store_references(&secrets).count(), 0);
            let egress = egress_with(GITHUB_HOSTS);
            let bep = BepSettings {
                steering: Some(Steering::Both),
                ..BepSettings::default()
            };
            let spec = ActivationSpec {
                network: NetworkMode::OwnIp,
                egress: Some(&egress),
                bep: &bep,
                secrets: &secrets,
                tables: BepTables::SESSION,
            };
            let refused =
                check_activation(&spec, RESOLVER_HOST, GITHUB_HOSTS).expect_err("refused");
            assert_eq!(refused.exit_code(), 3);
            assert_eq!(
                refused.refusals,
                vec![BepRefusal::BrokerScopeNotGithub {
                    grant: "GH_TOKEN".into(),
                    scope: scope.into(),
                    table: "[defaults.session.secrets]".into(),
                }]
            );
            let text = refused.to_string();
            assert!(text.contains(&format!("the scope \"{scope}\"")), "{text}");
            assert!(text.contains("source = \"store\""), "{text}");
        }
    }

    #[test]
    fn a_store_grant_parses_store_and_id() {
        let grant: SecretGrant =
            toml::from_str("source = \"store\"\nstore = \"keychain\"\nid = \"claude\"")
                .expect("parses");
        assert_eq!(
            grant.source,
            GrantSource::Store {
                store: "keychain".into(),
                id: "claude".into()
            }
        );
        assert!(grant.is_credentialed() && !grant.is_github());
        let text = toml::to_string(&grant).expect("writes");
        assert_eq!(
            toml::from_str::<SecretGrant>(&text).expect("reads back"),
            grant
        );

        let secrets = SecretGrants::from([("CLAUDE".to_string(), grant)]);
        let references: Vec<StoreReference<'_>> = store_references(&secrets).collect();
        assert_eq!(
            references,
            [StoreReference {
                grant: "CLAUDE",
                store: "keychain",
                id: "claude"
            }]
        );
        let reference = references[0];
        assert_eq!(reference.item(), "claude");
        // A rule with no store is a rule for the native store.
        let mut native = rule(&["api.anthropic.com"]);
        native.store = None;
        let mut vault = native.clone();
        vault.store = Some("vault".into());
        for (store, matches) in [
            (None, true),
            (Some("keychain"), true),
            (Some("vault"), false),
        ] {
            let mut r = native.clone();
            r.store = store.map(Into::into);
            let rules = StoreRules::from([("claude".to_string(), r)]);
            assert_eq!(reference.rule(&rules).is_some(), matches, "{store:?}");
        }
        let in_vault = StoreReference {
            store: "vault",
            ..reference
        };
        assert_eq!(in_vault.item(), "vault:claude");
        let rules = StoreRules::from([("claude".to_string(), vault)]);
        assert!(in_vault.rule(&rules).is_some());

        for (text, absent) in [
            ("source = \"store\"\nid = \"claude\"", "has no store field."),
            (
                "source = \"store\"\nstore = \"keychain\"",
                "has no id field.",
            ),
            ("source = \"store\"", "has no store field and no id field."),
            (
                "source = \"store\"\nstore = \"\"\nid = \"claude\"",
                "has no store field.",
            ),
            (
                "source = \"store\"\nstore = \"keychain\"\nid = \"  \"",
                "has no id field.",
            ),
        ] {
            let err = toml::from_str::<SecretGrant>(text)
                .expect_err("a store grant needs store and id")
                .to_string();
            assert!(err.contains(absent), "{err}");
        }
        for text in [
            "source = \"broker\"\nscopes = [\"github:user-token\"]\nid = \"claude\"",
            "source = \"client_env\"\nstore = \"keychain\"",
        ] {
            let err = toml::from_str::<SecretGrant>(text)
                .expect_err("store and id need source = \"store\"")
                .to_string();
            assert!(
                err.contains("only to a grant with source = \"store\""),
                "{err}"
            );
        }
        let err = toml::from_str::<SecretGrant>(
            "source = \"store\"\nstore = \"keychain\"\nid = \"claude\"\nscopes = [\"x\"]",
        )
        .expect_err("a store grant takes no scopes")
        .to_string();
        assert!(err.contains("takes no scopes"), "{err}");

        // The native store has the name `bep` gives it.
        assert!(include_str!("../../../bep/src/store.rs").contains(&format!(
            "pub const NATIVE_STORE: &str = \"{NATIVE_STORE}\";"
        )));
    }

    /// BEP-008: a `host_ip` box with no `egress` section reaches the GitHub
    /// set, and a declared section of any shape still has to list it.
    #[test]
    fn host_ip_grant_box_with_no_egress_section_reaches_the_github_hosts() {
        let bep = BepSettings::default();
        let secrets = grants(github_grant(None));
        let outside = |network, egress: Option<&EgressPolicy>| {
            let spec = ActivationSpec {
                network,
                egress,
                bep: &bep,
                secrets: &secrets,
                tables: BepTables::SESSION,
            };
            refusals(&spec, RESOLVER_HOST, GITHUB_HOSTS)
                .iter()
                .any(|refusal| matches!(refusal, BepRefusal::HostsOutsideEgress { .. }))
        };
        let deny_all = EgressPolicy {
            allow_dns_hosts: Some(Vec::new()),
            ..EgressPolicy::default()
        };

        assert!(!outside(NetworkMode::HostNet, None));
        assert!(outside(NetworkMode::HostNet, Some(&deny_all)));
        assert!(outside(NetworkMode::OwnIp, None));
    }

    // --- store rules (BEP-034 to BEP-037) ---------------------------------

    const SIGN_IN_ITEMS: &[&str] = &[
        "dev.minimal.github-sign-in",
        "dev.minimal.github-sign-in.meta",
    ];

    fn deny() -> StoreDenySet<'static> {
        StoreDenySet {
            module_hosts: GITHUB_HOSTS,
            // The names of `bep::ca::DENY_SET`, which the client passes.
            infrastructure: infrastructure_deny_set(),
            sign_in_items: SIGN_IN_ITEMS,
        }
    }

    /// The names of `bep::ca::DENY_SET`, read from its source text. This
    /// crate does not depend on `bep`, so the tests read the one definition
    /// of the set where it lives, and a change to it reaches them.
    fn infrastructure_deny_set() -> &'static [&'static str] {
        static SET: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
        SET.get_or_init(|| {
            let source = include_str!("../../../bep/src/ca.rs");
            let start = source
                .find("pub const DENY_SET: &[&str] = &[")
                .expect("bep::ca defines DENY_SET");
            let body = &source[start..];
            let body = &body[..body.find("\n];").expect("DENY_SET ends")];
            let names: Vec<&'static str> = body
                .lines()
                .skip(1)
                .map(str::trim)
                .filter(|line| !line.starts_with("//"))
                .filter_map(|line| line.strip_prefix('"')?.strip_suffix("\","))
                .collect();
            assert!(!names.is_empty(), "DENY_SET holds no name");
            names
        })
    }

    fn rules_from(text: &str) -> StoreRules {
        #[derive(Deserialize)]
        struct File {
            #[serde(rename = "secret-store-rules")]
            rules: StoreRules,
        }
        toml::from_str::<File>(text).expect("rules parse").rules
    }

    fn rule(upstream: &[&str]) -> StoreRuleConfig {
        StoreRuleConfig {
            store: Some("keychain".into()),
            authorities: upstream.iter().map(ToString::to_string).collect(),
            header: Some("Authorization".into()),
            prefix: Some("Bearer ".into()),
            basic_auth: None,
            action: None,
        }
    }

    fn store_grant(store: &str, id: &str) -> SecretGrant {
        SecretGrant {
            source: GrantSource::Store {
                store: store.into(),
                id: id.into(),
            },
            scopes: Vec::new(),
            mode: None,
        }
    }

    /// BEP-034: a rule aimed at a GitHub host, Minimal's own
    /// infrastructure or a denied header is refused by name, and the rest
    /// pass.
    #[test]
    fn store_rule_in_deny_set_is_refused() {
        let rules = rules_from(indoc::indoc! {r#"
            [secret-store-rules.anthropic]
            authorities = ["api.anthropic.com"]
            header = "Authorization"
            prefix = "Bearer "

            [secret-store-rules.gh]
            authorities = ["API.GitHub.com.:443"]
            header = "Authorization"

            [secret-store-rules.cache]
            authorities = ["cache.minimal.dev"]
            header = "Authorization"

            [secret-store-rules.host]
            authorities = ["example.com"]
            header = "Host"

            [secret-store-rules.proxy]
            authorities = ["example.com"]
            header = "proxy-authorization"

            [secret-store-rules.cookie]
            authorities = ["example.com"]
            header = "Cookie"

            [secret-store-rules.both]
            authorities = ["example.com"]
            header = "x-api-key"
            basic_auth = "password"
        "#});
        let (accepted, refused) =
            check_store_rules(rules, "/home/me/.config/minimal/config.toml", deny());
        assert_eq!(accepted.keys().collect::<Vec<_>>(), ["anthropic"]);
        let reasons: BTreeMap<&str, &StoreRuleRefusal> = refused
            .iter()
            .map(|r| (r.rule.as_str(), &r.reason))
            .collect();
        assert_eq!(
            reasons["gh"],
            &StoreRuleRefusal::ModuleHost {
                host: "API.GitHub.com.:443".into()
            }
        );
        assert_eq!(
            reasons["cache"],
            &StoreRuleRefusal::MinimalInfrastructure {
                host: "cache.minimal.dev".into(),
                entry: "minimal.dev".into(),
            }
        );
        for (name, header) in [
            ("host", "Host"),
            ("proxy", "proxy-authorization"),
            ("cookie", "Cookie"),
        ] {
            assert_eq!(
                reasons[name],
                &StoreRuleRefusal::DeniedHeader {
                    header: header.into()
                }
            );
        }
        assert_eq!(reasons["both"], &StoreRuleRefusal::Incomplete);
        // The box-internal names are infrastructure too.
        let (_, internal) = check_store_rules(
            StoreRules::from([("internal".into(), rule(&["host.min.internal"]))]),
            "c",
            deny(),
        );
        assert_eq!(
            internal.first().map(|r| &r.reason),
            Some(&StoreRuleRefusal::MinimalInfrastructure {
                host: "host.min.internal".into(),
                entry: "min.internal".into(),
            })
        );
        let gh = refused.iter().find(|r| r.rule == "gh").expect("gh refused");
        assert_eq!(
            gh.to_string(),
            "The secret-store rule gh in /home/me/.config/minimal/config.toml names \
             API.GitHub.com.:443, which a secret can never be sent to. Remove or change the rule."
        );
        let host = refused
            .iter()
            .find(|r| r.rule == "host")
            .expect("host refused");
        assert!(
            host.to_string().contains("names the header Host,"),
            "{host}"
        );
        for header in [
            ":authority",
            "Transfer-Encoding",
            "Connection",
            "Upgrade",
            "Proxy-X",
        ] {
            let mut r = rule(&["example.com"]);
            r.header = Some(header.into());
            let (_, refused) = check_store_rules(StoreRules::from([("x".into(), r)]), "c", deny());
            assert_eq!(refused.len(), 1, "{header} must be refused");
        }
    }

    /// BEP-034 (#2441): a store rule that names any entry of the decided
    /// deny set, or a name under one, is refused, and the refusal names the
    /// entry. The names the ruling leaves allowed pass.
    #[test]
    fn every_deny_set_name_is_refused_as_a_store_rule() {
        let set = infrastructure_deny_set();
        assert_eq!(
            set,
            [
                "min.internal",
                "minimal.dev",
                "cache.gominimal.dev",
                "minimal.farm"
            ]
        );
        for entry in set {
            let upper = entry.to_ascii_uppercase();
            for host in [
                (*entry).to_owned(),
                format!("{entry}:443"),
                format!("{upper}."),
                format!("api.{entry}"),
                format!("x.y.{entry}:8443"),
            ] {
                let (accepted, refused) = check_store_rules(
                    StoreRules::from([("x".into(), rule(&["example.com", &host]))]),
                    "c",
                    deny(),
                );
                assert!(accepted.is_empty(), "{host} was accepted");
                assert_eq!(
                    refused.first().map(|r| &r.reason),
                    Some(&StoreRuleRefusal::MinimalInfrastructure {
                        host: host.clone(),
                        entry: (*entry).to_owned(),
                    }),
                    "{host}"
                );
                let text = refused[0].to_string();
                assert!(text.to_ascii_lowercase().contains(entry), "{text}");
            }
        }
        let (_, refused) = check_store_rules(
            StoreRules::from([("cache".into(), rule(&["cache.minimal.farm"]))]),
            "c",
            deny(),
        );
        assert_eq!(
            refused[0].to_string(),
            "The secret-store rule cache in c names cache.minimal.farm, which is under \
             minimal.farm. A secret can never be sent to minimal.farm or a name under it. \
             Remove or change the rule."
        );
        for host in [
            "localhost:8080",
            "printer.local",
            "nas.home.arpa",
            "svc.corp.internal",
            "notminimal.dev",
        ] {
            let (accepted, refused) =
                check_store_rules(StoreRules::from([("x".into(), rule(&[host]))]), "c", deny());
            assert!(refused.is_empty(), "{host} was refused: {refused:?}");
            assert_eq!(accepted.len(), 1, "{host}");
        }
    }

    /// BEP-034: a name under a module host is refused as the module host.
    #[test]
    fn store_rule_in_deny_set_is_refused_under_module_host() {
        for host in ["gist.github.com", "www.GitHub.com", "x.api.github.com:443"] {
            let (_, refused) =
                check_store_rules(StoreRules::from([("x".into(), rule(&[host]))]), "c", deny());
            assert_eq!(
                refused.first().map(|r| &r.reason),
                Some(&StoreRuleRefusal::ModuleHost { host: host.into() }),
                "{host}"
            );
        }
    }

    /// BEP-034: a field the deny set cannot judge is refused: an upstream
    /// that is not a plain host or host:port, a header that is not an HTTP
    /// token, and a prefix with a control character.
    #[test]
    fn store_rule_in_deny_set_is_refused_when_malformed() {
        // An upstream that is not a plain host or host:port cannot slip past
        // the deny set (review finding on authority_host).
        for upstream in [
            "x@api.github.com",
            "*.github.com",
            "[::1]",
            "api.github.com/x",
            "api.github.com :443",
            "api.github.com:",
            "",
            // An IP address escapes a deny set of names.
            "140.82.112.5",
            "140.82.112.5:443",
            "2354212869",
            "0x8c527005",
            "a..github.com",
            "example.com:0",
            "example.com:65536",
        ] {
            let (_, refused) = check_store_rules(
                StoreRules::from([("x".into(), rule(&[upstream]))]),
                "c",
                deny(),
            );
            assert_eq!(
                refused.first().map(|r| &r.reason),
                Some(&StoreRuleRefusal::Malformed {
                    field: "authorities",
                    value: upstream.into()
                }),
                "{upstream:?} must be refused"
            );
        }
        // A header that is not an HTTP token, or a prefix with a control
        // character, cannot inject a second header line.
        for header in ["X-A\r\nHost: evil", "Host:", "X A"] {
            let mut r = rule(&["example.com"]);
            r.header = Some(header.into());
            let (_, refused) = check_store_rules(StoreRules::from([("x".into(), r)]), "c", deny());
            assert_eq!(
                refused.first().map(|r| &r.reason),
                Some(&StoreRuleRefusal::Malformed {
                    field: "header",
                    value: header.into()
                }),
                "{header:?} must be refused"
            );
        }
        let mut r = rule(&["example.com"]);
        r.prefix = Some("Bearer \r\nHost: evil ".into());
        let (_, refused) = check_store_rules(StoreRules::from([("crlf".into(), r)]), "c", deny());
        assert_eq!(
            refused[0].to_string(),
            "The secret-store rule crlf in c has the prefix \"Bearer \\r\\nHost: evil \", which is \
             not text without control characters. Change the rule."
        );
        // A basic_auth field other than user or password fills nothing
        // (review finding on store_rule_refusal).
        for field in ["anything", "User", ""] {
            let mut r = rule(&["example.com"]);
            r.header = None;
            r.basic_auth = Some(field.into());
            let (_, refused) = check_store_rules(StoreRules::from([("ba".into(), r)]), "c", deny());
            assert_eq!(
                refused.first().map(|r| &r.reason),
                Some(&StoreRuleRefusal::Malformed {
                    field: "basic_auth",
                    value: field.into()
                }),
                "{field:?} must be refused"
            );
        }
        let mut r = rule(&["example.com"]);
        r.header = None;
        r.basic_auth = Some("anything".into());
        let (_, refused) = check_store_rules(StoreRules::from([("ba".into(), r)]), "c", deny());
        assert_eq!(
            refused[0].to_string(),
            "The secret-store rule ba in c has the basic_auth \"anything\", which is not user \
             or password. Change the rule."
        );
        for field in ["user", "password"] {
            let mut r = rule(&["example.com"]);
            r.header = None;
            r.prefix = None;
            r.basic_auth = Some(field.into());
            let (_, refused) = check_store_rules(StoreRules::from([("ba".into(), r)]), "c", deny());
            assert!(refused.is_empty(), "{field} must pass");
        }
    }

    /// BEP-034: a rule or a store reference that names the GitHub sign-in
    /// item is refused, and the message says GitHub grants own the item.
    #[test]
    fn store_rule_naming_sign_in_item_is_refused() {
        for id in SIGN_IN_ITEMS {
            let rules = StoreRules::from([((*id).to_string(), rule(&["example.com"]))]);
            let (accepted, refused) = check_store_rules(rules, "config.toml", deny());
            assert!(accepted.is_empty());
            assert_eq!(refused[0].reason, StoreRuleRefusal::SignInItem);
            let text = refused[0].to_string();
            assert!(
                text.contains(&format!("rule {id} in config.toml")),
                "{text}"
            );
            assert!(
                text.contains("Only GitHub grants can use that item"),
                "{text}"
            );
        }
        let secrets = SecretGrants::from([(
            "TOKEN".to_string(),
            store_grant("keychain", "dev.minimal.github-sign-in"),
        )]);
        let err = check_store_references(
            &secrets,
            NetworkMode::OwnIp,
            None,
            &StoreRules::new(),
            deny(),
        )
        .expect_err("a reference to the sign-in item is refused");
        assert_eq!(err.exit_code(), REFUSAL_EXIT_CODE);
        assert_eq!(
            err.refusals,
            vec![BepRefusal::StoreReferenceToSignIn {
                grant: "TOKEN".into(),
                table: "[defaults.session.secrets]".into(),
            }]
        );
        assert!(
            err.to_string()
                .contains("The secret TOKEN names the item that holds your GitHub sign-in")
        );
    }

    /// BEP-035: with no terminal an `ask` rule denies, and with one it asks.
    #[test]
    fn ask_rule_without_tty_denies() {
        let mut r = rule(&["api.anthropic.com"]);
        r.action = Some(StoreAction::Ask);
        assert_eq!(store_consent(&r, false), StoreConsent::Deny);
        assert_eq!(store_consent(&r, true), StoreConsent::Ask);
        r.action = None;
        assert_eq!(store_consent(&r, false), StoreConsent::Allow);
        r.action = Some(StoreAction::Deny);
        assert_eq!(store_consent(&r, true), StoreConsent::Deny);
        let parsed = rules_from(
            "[secret-store-rules.a]\nauthorities = [\"x.example\"]\nheader = \"x-api-key\"\naction = \"ask\"\n",
        );
        assert_eq!(store_consent(&parsed["a"], false), StoreConsent::Deny);
    }

    /// BEP-037: a project's `[secret-store-rules]` table is found among the
    /// project's unknown keys, and the warning says it is ignored.
    #[test]
    fn project_store_rules_are_ignored_with_warning() {
        assert!(warn_project_store_rules(["session", STORE_RULES_TABLE]));
        assert!(!warn_project_store_rules(["session", "secret-store-rule"]));
        assert!(PROJECT_STORE_RULES_IGNORED.contains("[secret-store-rules]"));
        assert!(PROJECT_STORE_RULES_IGNORED.contains("is ignored"));
        assert!(PROJECT_STORE_RULES_IGNORED.contains("config.toml"));
    }

    /// BEP-036: with no egress section, a `host_ip` box admits every
    /// registered upstream host, as the GitHub check does (BEP-008). A box
    /// in any other mode admits none of them. The sign-in item is refused
    /// in every mode.
    #[test]
    fn store_reference_with_rule_and_no_egress() {
        let rules = StoreRules::from([("claude".to_string(), rule(&["api.example.com"]))]);
        let secrets =
            SecretGrants::from([("CLAUDE".to_string(), store_grant("keychain", "claude"))]);
        assert!(
            check_store_references(&secrets, NetworkMode::HostNet, None, &rules, deny()).is_ok()
        );
        for network in [NetworkMode::OwnIp, NetworkMode::NoNet] {
            let err = check_store_references(&secrets, network, None, &rules, deny())
                .expect_err("a box with no egress section admits no name");
            assert_eq!(err.exit_code(), REFUSAL_EXIT_CODE);
            assert_eq!(
                err.refusals,
                vec![BepRefusal::StoreHostsOutsideEgress {
                    grant: "CLAUDE".into(),
                    missing: vec!["api.example.com".into()],
                }],
                "{network:?}"
            );
        }
        let sign_in = SecretGrants::from([(
            "TOKEN".to_string(),
            store_grant("keychain", "dev.minimal.github-sign-in"),
        )]);
        for network in [NetworkMode::HostNet, NetworkMode::OwnIp, NetworkMode::NoNet] {
            let refusals = store_refusals(&sign_in, network, None, &rules, deny());
            assert!(
                matches!(
                    refusals.as_slice(),
                    [BepRefusal::StoreReferenceToSignIn { .. }]
                ),
                "{network:?}: {refusals:?}"
            );
        }
    }

    const STORE_HOSTS: &[&str] = &["api.anthropic.com", "mcp.linear.app", "mcp.sentry.dev"];

    proptest! {
        /// BEP-036: expansion refuses with exit 3 exactly when a registered
        /// upstream host is absent from the egress, naming exactly those.
        #[test]
        fn prop_store_upstream_outside_egress_is_exit_3(
            upstream in prop::sample::subsequence(STORE_HOSTS.to_vec(), 1..=STORE_HOSTS.len()),
            allowed in prop::sample::subsequence(STORE_HOSTS.to_vec(), 0..=STORE_HOSTS.len()),
            with_port in any::<bool>(),
            upper in any::<bool>(),
        ) {
            let written: Vec<String> = upstream
                .iter()
                .map(|h| if with_port { format!("{h}:443") } else { (*h).to_string() })
                .collect();
            let written: Vec<&str> = written.iter().map(String::as_str).collect();
            let rules = StoreRules::from([("claude".to_string(), rule(&written))]);
            let egress = EgressPolicy {
                allow_dns_hosts: Some(
                    allowed
                        .iter()
                        .map(|h| if upper { h.to_ascii_uppercase() } else { (*h).to_string() })
                        .collect(),
                ),
                ..EgressPolicy::default()
            };
            let secrets = SecretGrants::from([("CLAUDE".to_string(), store_grant("keychain", "claude"))]);
            let missing: Vec<String> = upstream
                .iter()
                .filter(|h| !allowed.contains(h))
                .map(|h| (*h).to_string())
                .collect();
            // An egress section decides by what it lists, on a host_ip box too.
            match check_store_references(&secrets, NetworkMode::HostNet, Some(&egress), &rules, deny()) {
                Ok(()) => prop_assert!(missing.is_empty()),
                Err(err) => {
                    prop_assert_eq!(err.exit_code(), REFUSAL_EXIT_CODE);
                    prop_assert_eq!(
                        err.refusals,
                        vec![BepRefusal::StoreHostsOutsideEgress {
                            grant: "CLAUDE".into(),
                            missing,
                        }]
                    );
                }
            }
            // A reference with no rule registers nothing to check.
            let other = SecretGrants::from([("X".to_string(), store_grant("keychain", "other"))]);
            prop_assert!(
                check_store_references(&other, NetworkMode::OwnIp, None, &rules, deny()).is_ok()
            );
        }
    }
}
