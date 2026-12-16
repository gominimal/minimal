//! Box record, id, name and networking policy types, plus the modules for the store, wire, daemon
//! and client sides.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use paths::HostAbsPath;

pub mod client;
pub mod core;
pub mod daemon;
pub use client_config::credential_rules;
pub use client_config::keys;
pub mod events;
pub mod store;
pub mod terminal;
pub mod wire;

/// The network isolation mode for a `PTask` (session).
///
/// Defaults to [`NetworkMode::HostNet`], so a record without this field loads as host-network.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// No network namespace; all network syscalls fail or see no interfaces.
    NoNet,
    /// Share the host (or VM) network namespace.
    #[default]
    HostNet,
    /// Own IP via the gvproxy switch: new netns + tap + switch attachment.
    OwnIp,
}

impl NetworkMode {
    /// The word for this mode in the CLI's `--network` values and the spec: `none`, `host_ip`,
    /// `own_ip`. It differs from the serde form (`no_net`, `host_net`, `own_ip`) for
    /// [`NetworkMode::NoNet`] and [`NetworkMode::HostNet`]. Policy refusals and the daemon's
    /// `network_mode` log field use this word. It is not `Display`, so a format string cannot pick
    /// one spelling by accident.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            NetworkMode::NoNet => "none",
            NetworkMode::HostNet => "host_ip",
            NetworkMode::OwnIp => "own_ip",
        }
    }
}

/// An IP transport protocol, used in egress/ingress policy rules.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IpProto {
    Tcp,
    Udp,
    Icmp,
}

impl fmt::Display for IpProto {
    /// Matches the `snake_case` serde form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        })
    }
}

// The policy types below are built by struct literal in other crates, so they are not
// `#[non_exhaustive]`.

/// A single static ingress port mapping for an `OwnIp` `PTask`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortMapping {
    /// Host-side port that forwards inbound connections into the `PTask`.
    pub external_port: u16,
    /// `PTask`-side port that receives forwarded connections.
    pub internal_port: u16,
    /// Transport protocol for this mapping.
    pub proto: IpProto,
}

/// Egress hosts the toolchain integration test needs, shared by the `minimald` unit fixture and the
/// `minvmd` integration test so the lists cannot drift.
///
/// Docker Hub redirects image blobs to its CDNs, `production.cloudflare.docker.com` and
/// `production.cloudfront.docker.com`, or to the bucket behind them,
/// `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com`, chosen per request. A pull needs all
/// three, because a pull sent to the bucket fails at the name lookup when only the CDNs are listed.
#[doc(hidden)]
pub const NET068_TOOLCHAIN_EGRESS_HOSTS: &[&str] = &[
    "github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "registry-1.docker.io",
    "auth.docker.io",
    "production.cloudflare.docker.com",
    "production.cloudfront.docker.com",
    "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com",
];

/// Egress policy for a session: the `egress` section as declared, before [`effective_egress`]
/// resolves it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EgressPolicy {
    /// Allowed destination CIDR prefixes. `None` grants no destination once
    /// the spec is expanded; allow-all is written out as `0.0.0.0/0` (and
    /// `::/0`, which grants nothing until an IPv6 path exists).
    pub allow_subnets: Option<Vec<String>>,
    /// Allowed destination DNS hostnames. `None` grants no name once the
    /// spec is expanded.
    pub allow_dns_hosts: Option<Vec<String>>,
    /// Allowed IP protocols, a filter over the reach the destination lists
    /// grant; `None` lets every protocol through.
    pub allow_protocols: Option<Vec<IpProto>>,
    /// Denied destination CIDR prefixes, subtracted from the allowed set;
    /// `None` denies nothing.
    pub deny_subnets: Option<Vec<String>>,
}

impl EgressPolicy {
    /// Returns the first `allow_subnets` entry that is not a syntactically valid CIDR prefix, or
    /// `None` when every entry parses (or none are configured).
    #[must_use]
    pub fn first_invalid_subnet(&self) -> Option<&str> {
        first_invalid_cidr(self.allow_subnets.as_ref())
    }

    /// [`Self::first_invalid_subnet`] for `deny_subnets`.
    #[must_use]
    pub fn first_invalid_deny_subnet(&self) -> Option<&str> {
        first_invalid_cidr(self.deny_subnets.as_ref())
    }

    /// Returns the first `allow_dns_hosts` entry that is not a valid DNS hostname, or `None` when
    /// every entry is valid (or none are configured).
    #[must_use]
    pub fn first_invalid_dns_host(&self) -> Option<&str> {
        self.allow_dns_hosts
            .as_ref()
            .into_iter()
            .flatten()
            .map(String::as_str)
            .find(|host| !is_valid_dns_host(host))
    }

    /// The deny-all section: `Some(vec![])` on every `allow_*` dimension and nothing denied.
    /// [`EffectiveEgress::DenyAll`] materializes to it.
    ///
    /// The resolver Minimal owns for a box is not in the section. The verdict admits it at DNS's
    /// port whatever the rules say.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(Vec::new()),
            allow_protocols: Some(Vec::new()),
            deny_subnets: None,
        }
    }

    /// Whether both destination lists, `allow_subnets` and `allow_dns_hosts`, are present and
    /// empty. `allow_protocols` and `deny_subnets` are not read, because the first only filters
    /// what the lists grant and the second only subtracts from it. The in-VM classifier, the
    /// host-side registry and `min session policy` share this predicate.
    #[must_use]
    pub fn admits_nothing(&self) -> bool {
        self.allow_subnets.as_ref().is_some_and(Vec::is_empty)
            && self.allow_dns_hosts.as_ref().is_some_and(Vec::is_empty)
    }
}

fn first_invalid_cidr(entries: Option<&Vec<String>>) -> Option<&str> {
    entries
        .into_iter()
        .flatten()
        .map(String::as_str)
        .find(|cidr| !is_valid_cidr(cidr))
}

/// How dynamic ingress requests from inside a box are decided.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DynamicIngress {
    /// Dynamic ingress requests are published without prompting.
    Allow,
    /// Dynamic ingress requests are refused (the default when no setting is
    /// declared).
    #[default]
    Deny,
    /// Dynamic ingress requests prompt the attached human. If nobody is
    /// attached, the request is refused.
    Ask,
}

impl fmt::Display for DynamicIngress {
    /// Matches the `snake_case` serde form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Ask => "ask",
        })
    }
}

/// Effective ingress policy for an `OwnIp` `PTask`.
///
/// Default (empty `port_mappings`, no `dynamic_allowed_range`, no
/// `dynamic_ingress`) is deny-all-external.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct IngressPolicy {
    /// Static port mappings applied at `PTask` launch.
    pub port_mappings: Vec<PortMapping>,
    /// Inclusive port range within which dynamic port-mapping requests are accepted; `None` means
    /// dynamic mapping is disallowed.
    ///
    /// Under [`DynamicIngress::Allow`], a port a process in the box listens on is published while
    /// it falls in this range and withdrawn when the listener closes. [`core::egress::IngressRules`]
    /// makes that decision.
    pub dynamic_allowed_range: Option<(u16, u16)>,
    /// How dynamic port-mapping requests from inside the box are decided. `None` means the default
    /// deny-all applies.
    ///
    /// Only `allow` publishes a port because a process listens on it. `ask` routes the request to
    /// the attached human, and `deny`, like an absent setting, keeps every listening port
    /// unpublished.
    pub dynamic_ingress: Option<DynamicIngress>,
}

impl IngressPolicy {
    /// Whether this ingress policy configures any forwarding at all (a static
    /// mapping, a dynamic range, or a non-default dynamic-ingress setting). An
    /// empty policy is the deny-all default.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.port_mappings.is_empty()
            && self.dynamic_allowed_range.is_none()
            && self
                .dynamic_ingress
                .is_none_or(|d| d == DynamicIngress::Deny)
    }
}

/// A box's declaration of a credentialed upstream: the Box Egress Proxy's listener is this box's
/// infrastructure, reachable at the proxy's address on the switch whatever the box's egress rules
/// say. A policy that carries `None` instead has its box's frames to that address refused under the
/// box-to-host default-deny.
///
/// Both settings default to empty and are skipped when empty, so an empty declaration serializes as
/// `{}`. The `quic443` stance is not here: it is a setting of every box, in [`BoxPolicy::quic443`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct CredentialedUpstream {
    /// The `[network.bep]` settings: steering, `proxy_env` and `no_proxy`.
    #[serde(default, skip_serializing_if = "core::bep::BepSettings::is_empty")]
    pub bep: core::bep::BepSettings,
    /// The `[secrets]` grants, by the environment variable each lands in.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: core::bep::SecretGrants,
    /// The upstream authorities, each `host` or `host:port`, of the
    /// `[secret-store-rules]` rules the creation accepted for this box's
    /// store references. A `dns` or `both` box's lookups of their hosts are
    /// steered to the proxy. Skipped when empty, so a daemon that predates the field still reads
    /// the policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub store_upstreams: Vec<String>,
}

impl CredentialedUpstream {
    /// The host part of each of [`Self::store_upstreams`], with any port removed.
    pub fn store_upstream_hosts(&self) -> impl Iterator<Item = &str> + '_ {
        self.store_upstreams
            .iter()
            .map(|authority| match authority.rsplit_once(':') {
                Some((host, port))
                    if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    host
                }
                _ => authority.as_str(),
            })
    }

    /// Whether a declared lane takes effect in a box of this network mode on a host of this kind.
    /// An own-address box reaches the proxy through the switch's gate on every host. A host-address
    /// box does so only on a VM host, where the host-side gate admits the box's cohort to the
    /// proxy's listener. On a native host it shares the host's network and no gate admits it. A
    /// `none` box has no network.
    #[must_use]
    pub fn in_effect(network: NetworkMode, host: paths::HostKind) -> bool {
        match network {
            NetworkMode::OwnIp => true,
            NetworkMode::HostNet => host == paths::HostKind::Minvmd,
            NetworkMode::NoNet => false,
        }
    }

    /// The policy row that states a declared lane, without indentation. A box whose mode leaves the
    /// lane without effect on its host gets a `(not in effect: <mode> box)` mark, the mode named by
    /// its CLI word.
    #[must_use]
    pub fn policy_row(network: NetworkMode, host: paths::HostKind) -> String {
        if Self::in_effect(network, host) {
            Self::POLICY_ROW.to_string()
        } else {
            format!(
                "{} (not in effect: {} box)",
                Self::POLICY_ROW,
                network.word()
            )
        }
    }

    /// The row text with no mode mark, as [`Self::policy_row`] prints it for an own-address box.
    pub const POLICY_ROW: &'static str =
        "credentialed upstream  allowed to reach the Box Egress Proxy";
}

/// The networking policy for a session: its egress and ingress configuration.
///
/// `None` for a dimension means it was not configured. [`effective_egress`] resolves an absent
/// egress section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
// Every field is an `Option`, so without `deny_unknown_fields` an unrelated JSON object would
// decode as an all-`None` policy. `GetSessionPolicy`'s response is an untagged
// `Errorable<BoxPolicy>`, and the daemon's `{"error": ...}` reply must fall through to the `Err`
// arm instead of passing as a valid empty policy.
#[serde(deny_unknown_fields)]
pub struct BoxPolicy {
    /// Egress policy; `None` when no explicit egress config is present.
    pub egress: Option<EgressPolicy>,
    /// Ingress policy; `None` when no explicit ingress config is present.
    pub ingress: Option<IngressPolicy>,
    /// The box's declaration of a credentialed upstream. `Some` marks the Box Egress Proxy's
    /// listener as this box's infrastructure, the one destination its egress rules never decide.
    /// `None` is no lane: the proxy's address stays refused under the box-to-host default-deny.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentialed_upstream: Option<CredentialedUpstream>,
    /// The `[session.network] quic443` stance, `None` when the project declares none, which reads
    /// as `auto`. `block` and `allow` override the `auto` resolution on the lane's grants and
    /// steering. It is a setting of every box, so a declared `block` reaches the gate of a box with
    /// no credentialed upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic443: Option<core::bep::Quic443>,
}

impl BoxPolicy {
    /// Builds a policy from its egress and ingress halves, with no credentialed-upstream
    /// declaration.
    #[must_use]
    pub fn new(egress: Option<EgressPolicy>, ingress: Option<IngressPolicy>) -> Self {
        Self {
            egress,
            ingress,
            credentialed_upstream: None,
            quic443: None,
        }
    }
}

/// Which release the deny-all egress default is in. It is a build-time fact, so readers use
/// [`EGRESS_DEFAULT_PHASE`] instead of a flag.
///
/// Not `#[non_exhaustive]`, so a new phase breaks every exhaustive match over this enum instead of
/// falling into a wildcard arm.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum EgressDefaultPhase {
    /// The coming default is announced at activate, and an absent `egress` section still allows
    /// all. No build ships this phase now. It stays so the cutover's arms are named and tested.
    Announced,
    /// The default binds: an own-address box created with no `egress`
    /// section reaches nothing outside itself and shows
    /// `deny all` in `min session policy`, the opt-out excepted.
    InForce,
}

/// The phase this build ships. Every reader of it follows, and minvmd's own phase must match: a
/// build-time assertion there refuses a split.
pub const EGRESS_DEFAULT_PHASE: EgressDefaultPhase = EgressDefaultPhase::InForce;

/// The egress a box's traffic is held to: its declared section, or the default
/// [`effective_egress`] resolves for an absent one. The gate enforces it and `min session policy`
/// shows it. The declaration on the record is untouched.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveEgress {
    /// An absent `egress` section under the in-force default:
    /// nothing outside the box is reachable, the resolver Minimal owns for
    /// it excepted.
    DenyAll,
    /// Every dimension allows all. What an absent section keeps behind the daemon's opt-out, on any
    /// box without an address of its own, and under the announced phase.
    #[default]
    AllowAll,
    /// The box declared its own egress section, carried as declared except
    /// that under the in-force default (without the opt-out) a
    /// destination list the section leaves absent is resolved to present
    /// and empty, on a box of any network mode: an absent list in the
    /// expanded spec grants nothing.
    Declared(EgressPolicy),
}

impl EffectiveEgress {
    /// The one-line verdict the egress block prints in place of its rows, or `None` when the
    /// section has rule rows to list. A default is marked as one (`deny-all (default)`,
    /// `allow-all (default)`). A declared deny-all ([`EgressPolicy::admits_nothing`]) prints
    /// unmarked.
    #[must_use]
    pub fn summary_label(&self) -> Option<&'static str> {
        match self {
            Self::DenyAll => Some("deny-all (default)"),
            Self::AllowAll => Some("allow-all (default)"),
            Self::Declared(egress) if egress.admits_nothing() => Some("deny-all"),
            Self::Declared(_) => None,
        }
    }
}

/// The answer `GetEffectiveSessionPolicy` serves and `min session policy` renders. It carries
/// [`EffectiveEgress::DenyAll`] without rewriting the strict [`BoxPolicy`] declaration, and carries
/// the ingress half verbatim.
///
/// The egress is not an `Option`: an absent section is already resolved to
/// [`EffectiveEgress::DenyAll`] or [`EffectiveEgress::AllowAll`], so a reader cannot mistake no
/// declaration for no rules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
// As on `BoxPolicy`, `deny_unknown_fields` makes the daemon's `{"error": "..."}` reply fall
// through the untagged `Errorable` to the `Err` arm. The strictness is also the wire contract with
// an older `min`, which rejects a key it has no field for, so a new fact rides its own reply
// (`GetSessionRuntimeFacts`, as live ingress rides `GetLiveIngress`) instead of a new field here.
// `credentialed_upstream` is the exception: a client that cannot read the reply shows a visible
// error, while a lane it cannot see is a security fact that `min session policy` reads from no
// other reply.
#[serde(deny_unknown_fields)]
pub struct EffectiveBoxPolicy {
    /// The effective egress: the declaration, or the default the rollout
    /// phase and the daemon's opt-out leave in force.
    pub egress: EffectiveEgress,
    /// Ingress policy; `None` when no explicit ingress config is present.
    pub ingress: Option<IngressPolicy>,
    /// The box's credentialed-upstream lane, carried verbatim from the declaration. `None` is no
    /// lane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentialed_upstream: Option<CredentialedUpstream>,
}

/// Resolves the effective egress of a box.
///
/// An absent `egress` section resolves to deny-all when the phase is
/// [`EgressDefaultPhase::InForce`], the box is own-address ([`NetworkMode::OwnIp`]) and the daemon
/// has not opted out. In every other case it resolves to allow-all: before the default is in force,
/// behind the opt-out, or for a box that owns no address to deny from.
///
/// A declared section is kept. Once the default is in force and not opted out, an absent
/// `allow_subnets` or `allow_dns_hosts` becomes present and empty on a box of any network mode, so
/// it grants nothing. Otherwise an absent list keeps the allow-all reading. `allow_protocols` is
/// left as declared in every arm: it filters the reach the destination lists grant and grants none
/// itself, so `allow_subnets = ["0.0.0.0/0"]` alone is the written-out IPv4 allow-all.
///
/// `opt_out` is the daemon's deny-all opt-out flag. The daemon passes it, because only the daemon
/// knows whether it set the flag.
#[must_use]
pub fn effective_egress(
    declared: Option<&EgressPolicy>,
    network: NetworkMode,
    phase: EgressDefaultPhase,
    opt_out: bool,
) -> EffectiveEgress {
    let in_force = phase == EgressDefaultPhase::InForce && !opt_out;
    match declared {
        Some(section) if in_force => {
            let mut section = section.clone();
            section.allow_subnets.get_or_insert_with(Vec::new);
            section.allow_dns_hosts.get_or_insert_with(Vec::new);
            EffectiveEgress::Declared(section)
        }
        Some(section) => EffectiveEgress::Declared(section.clone()),
        None if in_force && network == NetworkMode::OwnIp => EffectiveEgress::DenyAll,
        None => EffectiveEgress::AllowAll,
    }
}

/// Reads the deny-all opt-out from its raw environment spelling. The VM host daemon
/// (`MINVMD_EGRESS_DENY_ALL_OPT_OUT`) and the guest daemon share this parse. Only `1`, `true`, `yes`
/// or `on` opt out, ignoring case and surrounding whitespace. Absent or anything else keeps the
/// build's egress default.
#[must_use]
pub fn egress_deny_all_opt_out_from_raw(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// The lowest host port a dynamic ingress range may start at. Below it a port is privileged, and
/// the rootless switch cannot publish one.
pub const MIN_DYNAMIC_INGRESS_PORT: u16 = 1024;

/// The refusal for a non-empty `ingress` on a box that is not own-IP. A dynamic declaration (a range
/// or a non-deny stance) names the dynamic fields, otherwise the refusal names the port mappings.
/// The dynamic check comes first, matching the CLI's order, so both surfaces give the same first
/// complaint.
fn ingress_requires_own_ip(ingress: &IngressPolicy, mode: NetworkMode) -> PolicyError {
    let dynamic = ingress.dynamic_allowed_range.is_some()
        || ingress
            .dynamic_ingress
            .is_some_and(|d| d != DynamicIngress::Deny);
    if dynamic {
        PolicyError::DynamicIngressRequiresOwnIp { mode }
    } else {
        PolicyError::IngressRequiresOwnIp { mode }
    }
}

/// Why a session's networking policy is incompatible with its network mode.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// An egress policy was set on a [`NetworkMode::NoNet`] box, which has no network to enforce it
    /// on. The message names the mode word, not the `Debug` name.
    #[error(
        "egress rules need network mode own_ip or host_ip (this box is {}): a none box \
         has no network to apply them to",
        .mode.word()
    )]
    EgressRequiresNetwork { mode: NetworkMode },
    /// A static ingress port mapping was set on a box that is not [`NetworkMode::OwnIp`]. The
    /// message names policy fields and the mode word, not CLI flags, because every client reads it.
    #[error(
        "ingress port mappings need network mode own_ip (this box is {}): only an own-IP \
         box has a published address to apply them to",
        .mode.word()
    )]
    IngressRequiresOwnIp { mode: NetworkMode },
    /// A dynamic ingress declaration (a non-deny `dynamic_ingress` stance or a
    /// `dynamic_allowed_range`) was set on a box that is not [`NetworkMode::OwnIp`].
    #[error(
        "ingress dynamic_ingress and dynamic_allowed_range need network mode own_ip (this \
         box is {}): only an own-IP box has a published address to apply them to",
        .mode.word()
    )]
    DynamicIngressRequiresOwnIp { mode: NetworkMode },
    /// An ingress port mapping used a transport gvproxy cannot forward. gvproxy forwards only TCP
    /// and UDP, so any other protocol (such as ICMP) is rejected at validation.
    #[error("ingress port mapping uses protocol {proto}; only tcp and udp are supported")]
    UnsupportedIngressProtocol { proto: IpProto },
    /// An ingress port mapping published a host port below 1024, which the rootless switch cannot
    /// bind.
    #[error(
        "ingress port mapping publishes privileged host port {external_port}; \
         minimald refuses to publish host ports below 1024 — choose an \
         external_port >= 1024"
    )]
    PrivilegedPort { external_port: u16 },
    /// An egress `allow_subnets` entry is not a syntactically valid CIDR prefix (for example
    /// `10.0.0/8`).
    #[error("egress allow_subnets entry {cidr:?} is not a valid CIDR prefix")]
    InvalidSubnet { cidr: String },
    /// An egress `deny_subnets` entry is not a syntactically valid CIDR prefix.
    #[error("egress deny_subnets entry {cidr:?} is not a valid CIDR prefix")]
    InvalidDenySubnet { cidr: String },
    /// An egress `allow_dns_hosts` entry is not a valid DNS hostname: empty, contains whitespace, a
    /// label longer than 63 bytes or empty, a total length over 253, or characters outside
    /// `[A-Za-z0-9-_.]`.
    #[error(
        "egress allow_dns_hosts entry {host:?} is not a valid DNS hostname \
         (wildcards are not supported; write an internationalized name in its \
         punycode xn-- form)"
    )]
    InvalidDnsHost { host: String },
    /// An ingress `dynamic_allowed_range` has its lower bound above its upper bound (for example
    /// `(8443, 8000)`). The range is inclusive, so a reversed pair describes no ports.
    #[error(
        "ingress dynamic_allowed_range lower bound {lo} exceeds upper bound \
         {hi}; the range is inclusive — set lo <= hi"
    )]
    InvalidDynamicRange { lo: u16, hi: u16 },
    /// An ingress `dynamic_allowed_range` lower bound is a privileged host port (< 1024). The lower
    /// bound is the smallest host port a listen-published port may publish, so the rootless-privilege
    /// limit on a static `external_port` applies.
    #[error(
        "ingress dynamic_allowed_range lower bound {lo} is a privileged host \
         port; minimald refuses to publish host ports below 1024 — set a lower \
         bound >= 1024"
    )]
    PrivilegedDynamicRange { lo: u16 },
    /// An ingress port mapping publishes the same host port on the same transport more than once.
    /// gvproxy's static forwarder binds one forward per transport and host port. The same host port
    /// on TCP and UDP is two binds and is allowed.
    #[error(
        "ingress port mapping publishes {proto} host port {external_port} \
         more than once; each host port may appear in at most one ingress \
         mapping per protocol"
    )]
    DuplicateIngressPort { external_port: u16, proto: IpProto },
    /// An ingress port mapping targets box port 0, which is reserved and cannot receive forwarded
    /// connections.
    #[error(
        "ingress port mapping targets box port 0; port 0 is reserved — \
         choose an internal_port >= 1"
    )]
    InvalidIngressPort { internal_port: u16 },
}

/// The static ingress mapping checks [`Record::validate_policy`] runs before
/// its mode check, so a malformed mapping is named wherever it appears.
fn validate_port_mappings(mappings: &[PortMapping]) -> Result<(), PolicyError> {
    if let Some(proto) = mappings
        .iter()
        .map(|mapping| mapping.proto)
        .find(|proto| !matches!(proto, IpProto::Tcp | IpProto::Udp))
    {
        return Err(PolicyError::UnsupportedIngressProtocol { proto });
    }
    if let Some(external_port) = mappings
        .iter()
        .map(|mapping| mapping.external_port)
        .find(|&port| port < 1024)
    {
        return Err(PolicyError::PrivilegedPort { external_port });
    }
    let mut seen = std::collections::HashSet::new();
    if let Some(mapping) = mappings
        .iter()
        .find(|mapping| !seen.insert((mapping.external_port, mapping.proto)))
    {
        return Err(PolicyError::DuplicateIngressPort {
            external_port: mapping.external_port,
            proto: mapping.proto,
        });
    }
    if let Some(internal_port) = mappings
        .iter()
        .map(|mapping| mapping.internal_port)
        .find(|&port| port == 0)
    {
        return Err(PolicyError::InvalidIngressPort { internal_port });
    }
    Ok(())
}

/// Whether `s` is a syntactically valid IPv4 or IPv6 CIDR prefix (`<addr>/<prefix-len>`). Host bits
/// below the prefix are permitted.
fn is_valid_cidr(s: &str) -> bool {
    let Some((addr, prefix)) = s.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => prefix <= 32,
        Ok(std::net::IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

/// Whether `s` is a valid DNS hostname for an egress `allow_dns_hosts` entry: non-empty, no whitespace,
/// every label non-empty and at most 63 bytes, the whole name at most 253 bytes, every character in
/// `[A-Za-z0-9-_.]`, and no label starting or ending with a hyphen (RFC 1035). One trailing dot is
/// tolerated because the DNS gate strips it before matching.
pub fn is_valid_dns_host(s: &str) -> bool {
    if s.chars().any(char::is_whitespace) {
        return false;
    }
    let name = s.strip_suffix('.').unwrap_or(s);
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// The normalized (host-bits-masked) form of a syntactically valid CIDR
/// prefix, or `None` when `s` is not a valid prefix or already has no host
/// bits set. `10.0.0.1/8` normalizes to `10.0.0.0/8`; `10.0.0.0/8` is
/// already normalized and yields `None`, so callers can print a notice only
/// when the user's string is read as a different network than they wrote.
/// IPv6 prefixes also yield `None`: the egress rules compile only IPv4
/// subnets, so an IPv6 entry is never read as any network.
#[must_use]
pub fn normalized_cidr(s: &str) -> Option<String> {
    let (addr, prefix) = s.split_once('/')?;
    let prefix = prefix.parse::<u8>().ok()?;
    let ip = addr.parse::<std::net::IpAddr>().ok()?;
    let normalized = match ip {
        std::net::IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            let masked = u32::from(v4) & mask;
            if masked == u32::from(v4) {
                return None;
            }
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(masked))
        }
        std::net::IpAddr::V6(_) => return None,
    };
    Some(format!("{normalized}/{prefix}"))
}

/// Alias of [`BoxId`] for code that still says session.
pub type SessionId = BoxId;

/// Lifecycle status of a [`Record`].
///
/// Defaults to `Active`, so on-disk records without the field deserialize as finalized.
///
/// The store records the status verbatim. The manager actor enforces transitions such as
/// `Pending → Active`. Prefer `match` arms over `status == Active` so new variants surface as
/// compile errors.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(rename_all = "snake_case")]
pub enum BoxState {
    /// Composition is in flight; the record is a stub awaiting `SubmitVerdict`.
    #[serde(alias = "draft")]
    Pending,
    /// Composition finalized but the box is not attachable yet: the client is still uploading the
    /// composition's attachments to the daemon-side workspace. Becomes [`Self::Active`] when the client
    /// calls `FinalizeSession`, which the daemon gates on the attachments-ready marker. Attach refuses
    /// `Materializing` sessions.
    ///
    /// A daemon restart wipes the in-memory composition, so a `Materializing` record left on disk
    /// is unresumable. The manager reaps it at startup, as it reaps unresumable `Pending` records.
    Materializing,
    /// Composition complete, every side-channel upload on disk, and the session attachable. A
    /// record that spells it `running` loads as it.
    #[default]
    #[serde(alias = "running")]
    Active,
    /// A stop ended the box, or the daemon found it running with no
    /// process left. The record's `reason`, `exit_code` and
    /// `signal` say how it ended.
    Stopped,
    /// The box ended on its own, by timeout, or by an OOM kill.
    /// The record's `reason`, `exit_code` and `signal` say how it ended.
    Exited,
}

/// Default for [`Record::hooks_enabled`] and the matching field on `minimald_rpc::BoxConfig`. A
/// bare `#[serde(default)]` would give `false`.
fn hooks_enabled_default() -> bool {
    true
}

/// Deserialize [`Record::infrastructure_cas`]: a list, or the one PEM
/// string that a record's `root_certificate` held.
fn deserialize_infrastructure_cas<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Cas {
        One(String),
        List(Vec<String>),
    }
    Ok(match Option::<Cas>::deserialize(deserializer)? {
        None => Vec::new(),
        Some(Cas::One(pem)) => vec![pem],
        Some(Cas::List(cas)) => cas,
    })
}

/// Deserialize a session name, collapsing an empty string to `None`.
///
/// On-disk records may hold `""` where others hold `null`, both meaning no name. Loading both as
/// `None` gives every surface one representation.
fn deserialize_optional_name<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let name = Option::<String>::deserialize(deserializer)?;
    Ok(name.filter(|name| !name.is_empty()))
}

/// A box's identity: one `UUIDv7` whose random fields come from the OS CSPRNG, never a counter or a
/// digest of the box's facts. A client never presents one of its own.
///
/// The daemon's store mints [`Record::id`] at creation. On a VM host the host-side registration
/// mints the box's id outside the VM, where no process inside the VM can predict or arrange it.
/// On a VM guest the in-VM store still mints [`Record::id`], so the box's id there is
/// [`Record::box_id`].
///
/// Ids are unique per creation and never reused, so a revocation scoped to an id stays scoped
/// forever. The all-zero id is not a mint's output and never names a live box: a record read
/// without an id carries it until it is migrated, and the acceptor that reads a delivered header
/// refuses it like any id the source's attachment does not hold.
///
/// The hyphenated UUID form ([`Display`] and the default serde form) is what a record on disk, a
/// reply, a log line and `min ls` show. An audit record and the VM host's box control wire use 32
/// lowercase hex digits (`Uuid::simple`), kept through [`box_id_hex`]. A reader accepts either
/// spelling.
///
/// Ordered by its bytes, which for a `UUIDv7` is the order of its mint millisecond. One process
/// mints no two ids in the same millisecond, so its ids sort in creation order.
///
/// [`Display`]: std::fmt::Display
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BoxId(Uuid);

impl BoxId {
    /// Wraps `bytes` as a box id.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    /// The id's own 16 bytes.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 16] {
        self.0.into_bytes()
    }

    /// Mints a fresh box id: a `UUIDv7` with the clock's timestamp and 74 random bits from the OS
    /// CSPRNG. No two ids minted in one process share a mint millisecond, and each takes a later one
    /// than the id before it, so they sort in creation order. A mint whose clock reading is not after
    /// the last mint millisecond takes the millisecond after it (see [`next_mint_ms`]), so nothing
    /// waits for the clock.
    #[must_use]
    pub fn mint() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};

        static LAST_MINT_MS: AtomicU64 = AtomicU64::new(0);

        loop {
            let last = LAST_MINT_MS.load(Ordering::Acquire);
            let now = uuid::Timestamp::now(uuid::NoContext);
            let (secs, nanos) = now.to_unix();
            let clock_ms = secs * 1000 + u64::from(nanos) / 1_000_000;
            let ms = next_mint_ms(last, clock_ms);
            // A CAS that another mint overtook fails, and the loop reads
            // the new `last`. So `LAST_MINT_MS` only moves forward.
            if LAST_MINT_MS
                .compare_exchange(last, ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let stamp = if ms == clock_ms {
                    now
                } else {
                    uuid::Timestamp::from_unix(
                        uuid::NoContext,
                        ms / 1000,
                        // A remainder below 1000 always fits in a `u32`.
                        u32::try_from(ms % 1000).unwrap_or(0) * 1_000_000,
                    )
                };
                // `NoContext` gives the timestamp no counter bits, so
                // `new_v7` fills `rand_a` and `rand_b` with fresh random
                // bits.
                return Self(Uuid::new_v7(stamp));
            }
        }
    }

    /// The all-zero id: what a record read without an id carries until it
    /// is migrated. It never names a live box.
    #[must_use]
    pub fn nil() -> Self {
        Self(Uuid::nil())
    }

    /// Whether this is the all-zero id.
    #[must_use]
    pub fn is_nil(&self) -> bool {
        self.0.is_nil()
    }

    /// Parses a box id from either spelling it is written in: the
    /// hyphenated UUID form or 32 hex digits.
    ///
    /// # Errors
    ///
    /// Returns an error if the given string is not a UUID.
    pub fn parse_str(s: &str) -> Result<Self, uuid::Error> {
        Uuid::parse_str(s).map(Self)
    }

    /// The id as 32 lowercase hex digits.
    #[must_use]
    pub fn simple(&self) -> String {
        self.0.simple().to_string()
    }
}

/// The mint millisecond for a box id, given the `last` one this process
/// minted and the clock's reading `clock_ms`. It is the clock's reading
/// when that is after `last`. Otherwise it is `last + 1`: the clock read
/// in the same millisecond as the last mint, read before a mint that
/// overtook this one, or stepped back. The result is always after `last`.
#[must_use]
fn next_mint_ms(last: u64, clock_ms: u64) -> u64 {
    clock_ms.max(last.saturating_add(1))
}

impl From<Uuid> for BoxId {
    fn from(uuid: Uuid) -> Self {
        Self(uuid)
    }
}

impl AsRef<Uuid> for BoxId {
    fn as_ref(&self) -> &Uuid {
        &self.0
    }
}

impl fmt::Display for BoxId {
    /// The hyphenated UUID form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for BoxId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BoxId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Owned, not borrowed: a record read from a file or a request read
        // off a socket is deserialized from a reader, which lends no `&str`.
        let text = String::deserialize(deserializer)?;
        box_id_from_text(&text).map_err(serde::de::Error::custom)
    }
}

/// Reads a box id from either spelling. The error names both spellings.
fn box_id_from_text(text: &str) -> Result<BoxId, String> {
    BoxId::parse_str(text)
        .map_err(|_| format!("a box id is a UUID or 32 hex digits (16 bytes); got `{text}`"))
}

/// The serde adapter for a field whose wire spells a [`BoxId`] as 32 lowercase hex digits: the VM
/// host's box control wire and [`Record::box_id`]. It reads either spelling.
pub mod box_id_hex {
    use super::BoxId;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Writes `id` as 32 lowercase hex digits.
    ///
    /// # Errors
    ///
    /// Returns the serializer's error.
    pub fn serialize<S: Serializer>(id: &BoxId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&id.simple())
    }

    /// Reads a box id in either spelling.
    ///
    /// # Errors
    ///
    /// Returns an error if the text is not a box id.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<BoxId, D::Error> {
        BoxId::deserialize(deserializer)
    }

    /// The same adapter for an optional field.
    pub mod option {
        use super::BoxId;
        use serde::{Deserialize, Deserializer, Serializer};

        /// Writes `Some(id)` as 32 lowercase hex digits and `None` as null.
        ///
        /// # Errors
        ///
        /// Returns the serializer's error.
        #[allow(clippy::ref_option)] // serde's `with` hands the field by reference
        pub fn serialize<S: Serializer>(
            id: &Option<BoxId>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match id {
                Some(id) => serializer.serialize_some(&id.simple()),
                None => serializer.serialize_none(),
            }
        }

        /// Reads an optional box id in either spelling.
        ///
        /// # Errors
        ///
        /// Returns an error if the text is not a box id.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<BoxId>, D::Error> {
            Option::<BoxId>::deserialize(deserializer)
        }
    }
}

/// The pair of addresses a VM host daemon allocates for a box and hands back to its creator: where
/// the box lives on the switch, and where it is published on the guest's loopback.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxAddresses {
    /// The box's address on the switch: the lease its frames must carry
    /// and the key the host-side box table's row is filed under.
    pub switch_address: Ipv4Addr,
    /// The box's address on the guest's loopback, from the slice the host
    /// switch publishes at.
    pub loopback_address: Ipv4Addr,
}

/// The per-box egress enforcement state of a host-address session. `per_box` when the launch placed
/// the box in a classifier leaf of the host's cgroup tree. `none` when it did not, because the host
/// cannot decide per box or the box got no leaf, and the box runs with the host's address and no
/// verdict of its own.
///
/// The default is `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostIpEnforcement {
    /// The box's launch placed it in a classifier leaf: its egress verdict is
    /// decided on that leaf of its own.
    PerBox,
    /// The box runs with the host's address and no verdict of its own.
    #[default]
    None,
}

impl HostIpEnforcement {
    /// The machine spelling shared by the create response, the session runtime-facts reply and the
    /// daemon's log lines.
    #[must_use]
    pub fn machine_str(self) -> &'static str {
        match self {
            Self::PerBox => "per_box",
            Self::None => "none",
        }
    }
}

/// A task attachment entry outside `~/`, as the creating client judged it against the user's
/// `[patches]` policy on its own machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTaskAttachment {
    /// The entry's key as the task declares it: an absolute path.
    pub path: String,
    /// Whether it is an `attachments.file` entry, not an `attachments.dir` one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub file: bool,
    /// What the policy decided for it.
    pub decision: HostTaskAttachmentDecision,
}

/// What the user's `[patches]` policy decided for a [`HostTaskAttachment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostTaskAttachmentDecision {
    /// Allowed, for a task that declares it read-only.
    ReadOnly,
    /// Allowed, for a task that declares it read-write.
    ReadWrite,
    /// Matched by an `ignore` rule: the box starts without it.
    Ignored,
}

/// One grant's sealed value, delivered into the box: the box's
/// environment holds `sealed` in the variable `variable`. The value is
/// sealed to this host's Box Egress Proxy key, so it is not a credential
/// anywhere else. `Debug` prints the variable and never the value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedDelivery {
    /// The grant: the environment variable the value lands in.
    pub variable: String,
    /// The sealed value.
    pub sealed: String,
}

impl fmt::Debug for SealedDelivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedDelivery")
            .field("variable", &self.variable)
            .field("sealed", &"<redacted>")
            .finish()
    }
}

/// The on-disk row/record pertaining to a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is a separate stored fact with its own serde default, not a state machine"
)]
pub struct Record {
    /// The record's key: the id the store files this record under, and the id every event and reply
    /// names the box by. On a VM guest it is the in-VM store's key, not the id the VM host minted,
    /// which is [`Self::box_id`]. Written in the hyphenated form, and read in either spelling.
    #[serde(default = "BoxId::nil")]
    pub id: BoxId,
    /// The name a user assigned to this session, if any.
    #[serde(deserialize_with = "deserialize_optional_name")]
    pub name: Option<String>,

    /// The username of the creating user, at creation time.
    pub username: Option<String>,
    /// The absolute path upon which this session was built from.
    pub project_path: HostAbsPath,

    /// The network isolation mode for this session.
    #[serde(default)]
    pub network: NetworkMode,

    /// The networking policy (egress + ingress) configured for this session at launch.
    #[serde(default)]
    pub policy: BoxPolicy,

    /// Lifecycle status.
    #[serde(default)]
    pub status: BoxState,

    /// The `reason` a `stopped` or `exited` record ended for, as written: a reason this build does
    /// not know loads and saves unchanged. `None` for every other state. Write it with
    /// [`Self::set_state`] and read it with [`Self::state`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<crate::core::record::StoredReason>,

    /// The exit code recorded for a `stopped` or `exited` record, else `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,

    /// The number of the signal that ended a `stopped` box's entrypoint,
    /// else `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,

    /// Whether this session runs the lifecycle hooks composed into it. Cleared by `min session
    /// activate --no-hooks`.
    ///
    /// Persisted on the record because the attach, detach, and destroy transitions fire from
    /// processes that never saw the activating command line.
    #[serde(default = "hooks_enabled_default")]
    pub hooks_enabled: bool,

    /// The addresses the VM host daemon handed this box's registration at activation: the switch
    /// address the attach path configures the tap with, and the published loopback address the host
    /// side names the box by. Persisted so a re-attach, including after a daemon restart, uses the
    /// address the host table still holds a row for. `None` for a record without them: on a
    /// VM-backed host such a box is refused at launch and must be re-activated, while a native host
    /// self-allocates.
    #[serde(default)]
    pub box_addresses: Option<BoxAddresses>,

    /// The task addresses the same registration handed: the switch addresses this box's task runs
    /// attach at, one run per address at a time. Each is a row on the host carrying the box's id and
    /// egress, withdrawn with the box. Kept off [`BoxAddresses`] so that pair stays `Copy`. Empty for
    /// a record that handed no box addresses, and a VM-backed task run under such a record is
    /// refused and the session must be re-activated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_addresses: Vec<std::net::Ipv4Addr>,

    /// The box id the same registration handed back: the id the host's row of this box holds. The
    /// in-VM daemon and the creator name it when they ask about or resume the row, so a row the host
    /// handed another box at the same address is never taken for this box's. `None` for a record
    /// that handed no box addresses. A registered box with no id is never answered as standing, so
    /// it must be re-activated.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "box_id_hex::option"
    )]
    pub box_id: Option<BoxId>,

    /// The per-box egress enforcement this session's own launch placed its host-address box under,
    /// kept on the record rather than in `attrs` so no client can assert it. Daemon-owned: the create
    /// strips the key for every mode and only a launch sets this field.
    ///
    /// The reading surfaces show this record, not the host's current state: a box launched
    /// unenforced stays `none` for its life even after a later launch decides per box. Only the
    /// display halves lower it, so a host whose table has since stopped deciding reads as `none` for
    /// every box on it. They never raise it.
    ///
    /// `None` for a session that is not host-address (its verdict is decided on address leases) and
    /// for a host-address box that has not launched yet, whose reads fall back to the host's state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip_enforcement: Option<HostIpEnforcement>,

    /// Whether a launch has bound this box's host-side row. Set and persisted by the first host
    /// launch of a box that carries [`Self::box_addresses`]. The row lives as long as that launch's
    /// switch attachment and is never registered again, so once this is set, any host other than
    /// that first launch's is rowless, including every host after a daemon restart. Daemon-owned,
    /// like [`Self::host_ip_enforcement`]. `false` for a registered box that has not launched yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_row_bound: bool,

    /// The published loopback `address:port`s this box held at its last host launch. Read back at
    /// the box's first publish after a daemon restart: several boxes can publish one port at a
    /// shared address and one of them holds it, so the box that was serving it before the restart
    /// takes it again whichever box the restart publishes first. Daemon-owned, like
    /// [`Self::host_ip_enforcement`]. Empty for a box that has not launched or held no port.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub bound_ports: BTreeSet<SocketAddrV4>,

    /// Set on a box created for a single `min task run`, so the box dies with its run even if the
    /// daemon that accepted it does not: a restart's resume destroys a marked box instead of
    /// bringing it back. Set by the create that mints the record (the client's
    /// `BoxConfig::ends_with_run`). The box's actor clears it when a task run starts the box's
    /// entrypoint, so from then on a restart keeps the record. Read only by the resume
    /// (`resume_active_boxes`), which runs on Linux only, so on other hosts the mark is written
    /// and never read.
    ///
    /// Destroying the record of a run's `running` box at restart is interim. The intended behaviour
    /// is to set it to `stopped` and keep it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ends_with_run: bool,

    /// The sealed value of each of the box's GitHub grants, as the creating client minted them.
    /// Every host launch places each one in its grant's environment variable. Empty for a box with
    /// no grant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sealed_deliveries: Vec<SealedDelivery>,

    /// The task attachment entries outside `~/` the creating client judged against the user's
    /// `[patches]` policy. A launch of the box's task mounts an allowed one and leaves an ignored
    /// one out. Any other entry outside `~/` refuses the launch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_task_attachments: Vec<HostTaskAttachment>,

    /// The CAs the box's provider added that no stored spec holds, each PEM-encoded: the Box Egress
    /// Proxy's interception anchor of a box created with no spec. A box created with a spec holds
    /// them in the spec's `infrastructure_cas` instead. Every host launch adds them to the box's
    /// trust store.
    #[serde(
        default,
        alias = "root_certificate",
        deserialize_with = "deserialize_infrastructure_cas",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub infrastructure_cas: Vec<String>,

    /// The CAs of the creating client's configuration, each in canonical
    /// PEM, as the create carried them: the only CAs a launch of the box
    /// adds to the Box Host's own trust store, on a host that has one of
    /// its own. Empty for a box whose client configuration names none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_trusted_cas: Vec<String>,

    /// The Box Type this box was created as: the type its received spec names, such as a project
    /// type built on [`SESSION_BOX_TYPE`] or [`TASK_BOX_TYPE`], else [`SESSION_BOX_TYPE`] for a
    /// create that sends no spec. Daemon-owned: the create stamps it, after admission checked the
    /// spec's built-in root.
    #[serde(default)]
    pub box_type: Option<String>,

    /// The box whose workload created this one, stamped by the creating daemon from the caller's
    /// per-box identity and never from the request. `None` when the caller runs outside any box.
    /// Written as `null` when there is no parent, so a record with the key reads apart from one
    /// without it.
    #[serde(default)]
    pub parent: Option<BoxId>,

    /// The root of the project whose `minimal.toml` this box's entry came from: the resolved project
    /// directory the creating client named, as the daemon stamped it at creation.
    #[serde(default)]
    pub project_root: Option<HostAbsPath>,

    /// The project name the create derived the box's name from, or would have: the request's
    /// project name, else the project root's directory name. Daemon-stamped at creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,

    /// The entry the box's stored spec names, as the create read it. Daemon-stamped at creation.
    /// `None` for a box filed with no spec or a spec that names no entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,

    /// Whether the box's name was written by a person or derived from the project and the entry. A
    /// rename sets it to [`NameOrigin::Written`].
    #[serde(default)]
    pub name_origin: NameOrigin,

    /// Whether a release before Minimal 0.8 created the box. Such a box
    /// has no stored spec. Daemon-owned: the daemon start sets it on a
    /// record that has no project root, when it fills that root from
    /// [`Self::project_path`], and no create sets it. `false` for
    /// every other record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub created_before_0_8: bool,

    /// Free-form attributes.
    pub attrs: BTreeMap<String, String>,
}

/// Where a box's current name came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameOrigin {
    /// A person wrote the name: on the create request, or with a rename.
    #[default]
    Written,
    /// The daemon derived the name from the project name and the entry.
    Derived,
}

impl NameOrigin {
    /// The origin as the record and the wire spell it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Written => "written",
            Self::Derived => "derived",
        }
    }
}

impl std::fmt::Display for NameOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The Box Type of a box `min session activate` creates.
pub const SESSION_BOX_TYPE: &str = "session";

/// The Box Type of a box `min task run` creates.
pub const TASK_BOX_TYPE: &str = "task";

/// The built-in Box Type of a `[boxes.<name>]` entry that sets no type. It
/// supplies `loadout_mode = "open"` and no constraints.
pub const UNTYPED_BOX_TYPE: &str = "box";

/// The Box Type of a box `min` expands from a Package Build Spec.
pub const BUILD_BOX_TYPE: &str = "build";

/// The Box Spec of a box of the `build` type: the part a Package
/// Build Spec does not choose. Everything but the package, its dependencies,
/// its parent and its egress is the type's own.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BuildBoxSpec {
    /// Always [`BUILD_BOX_TYPE`].
    pub box_type: &'static str,
    /// The requesting box.
    pub parent: SessionId,
    /// The package the box builds.
    pub package: String,
    /// The build's declared dependencies.
    pub packages: Vec<String>,
    /// A build box has no terminal.
    pub pty_enabled: bool,
    /// It ends with its build.
    pub lifetime: &'static str,
    /// Nothing runs in it but the build.
    pub exec_enabled: bool,
    /// It takes no loadout.
    pub loadout_mode: &'static str,
    /// What it may reach, `None` for everything.
    pub egress: Option<EgressPolicy>,
}

impl BuildBoxSpec {
    /// The spec of the build box of `package`, for the box `parent`.
    #[must_use]
    pub fn derive(
        parent: SessionId,
        package: String,
        packages: Vec<String>,
        egress: Option<EgressPolicy>,
    ) -> Self {
        Self {
            box_type: BUILD_BOX_TYPE,
            parent,
            package,
            packages,
            pty_enabled: false,
            lifetime: "until_complete",
            exec_enabled: false,
            loadout_mode: "sealed",
            egress,
        }
    }
}

impl Record {
    /// The one state the record is in, read from its `status`
    /// and its stored ending.
    ///
    /// # Errors
    ///
    /// [`crate::core::record::UnreadableEnding`] when the record is `stopped` or
    /// `exited` and its `reason`, `exit_code` and `signal` are not a valid ending, such as a reason
    /// this build does not know.
    pub fn state(
        &self,
    ) -> Result<crate::core::record::RecordState, crate::core::record::UnreadableEnding> {
        crate::core::record::RecordState::from_stored(
            self.status,
            self.reason.as_ref(),
            self.exit_code,
            self.signal,
        )
    }

    /// Puts the record in `state`: its `status` and stored ending. A state with no ending clears the
    /// `reason`, `exit_code` and `signal`.
    pub fn set_state(&mut self, state: crate::core::record::RecordState) {
        let stored = state.to_stored();
        self.status = stored.status;
        self.reason = stored.reason;
        self.exit_code = stored.exit_code;
        self.signal = stored.signal;
    }

    /// [`Record::validate_policy`] plus the checks a record must pass only when it is created. Run
    /// on every launch, they would strand a session stored before the check existed.
    ///
    /// # Errors
    ///
    /// Any error [`Record::validate_policy`] returns, or
    /// [`PolicyError::InvalidDnsHost`] when an egress `allow_dns_hosts` entry
    /// is not a valid DNS hostname.
    pub fn validate_new_policy(&self) -> Result<(), PolicyError> {
        self.validate_policy()?;
        if let Some(bad) = self
            .policy
            .egress
            .as_ref()
            .and_then(EgressPolicy::first_invalid_dns_host)
        {
            return Err(PolicyError::InvalidDnsHost {
                host: bad.to_owned(),
            });
        }
        Ok(())
    }

    /// Validates that this record's networking policy is compatible with its network mode. An
    /// egress policy is accepted on an [`NetworkMode::OwnIp`] and on a [`NetworkMode::HostNet`] box,
    /// both of which carry a network the rules can bound, and rejected only on `NoNet`. An ingress
    /// policy is `OwnIp`-only, since the switch's static forwarder is the only ingress surface
    /// minimald can apply per session.
    ///
    /// Runs on every launch, so it holds only checks every stored record already passed when it was
    /// created. A check added later goes in [`Record::validate_new_policy`], so an upgrade never
    /// strands a session that was accepted before it.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::EgressRequiresNetwork`] when an egress policy is
    /// set on a none (`NoNet`) `PTask`, or
    /// [`PolicyError::DynamicIngressRequiresOwnIp`] when a dynamic ingress
    /// declaration, or [`PolicyError::IngressRequiresOwnIp`] when only a static
    /// ingress mapping, is set on anything but an `OwnIp` `PTask`. Returns
    /// [`PolicyError::UnsupportedIngressProtocol`] for an ingress mapping whose
    /// transport gvproxy's forwarder cannot expose,
    /// [`PolicyError::PrivilegedPort`] for one that publishes a host port below
    /// 1024, [`PolicyError::DuplicateIngressPort`] for a host port published
    /// twice on one transport, or [`PolicyError::InvalidIngressPort`] for one
    /// that targets box port 0. For a `PTask` that accepts egress, returns
    /// [`PolicyError::InvalidSubnet`] when an egress `allow_subnets` entry is
    /// not a valid CIDR prefix, [`PolicyError::InvalidDenySubnet`] when a
    /// `deny_subnets` entry is not, [`PolicyError::InvalidDynamicRange`] when
    /// the ingress `dynamic_allowed_range` lower bound exceeds its upper bound,
    /// or [`PolicyError::PrivilegedDynamicRange`] when that lower bound is a
    /// privileged host port (< 1024). Does not validate `dynamic_ingress`, which
    /// is accepted on an `OwnIp` `PTask` and serialized verbatim.
    pub fn validate_policy(&self) -> Result<(), PolicyError> {
        if let Some(ingress) = &self.policy.ingress {
            validate_port_mappings(&ingress.port_mappings)?;
        }
        // A none box has no network to enforce either declaration on.
        if self.network == NetworkMode::NoNet {
            if self.policy.egress.is_some() {
                return Err(PolicyError::EgressRequiresNetwork { mode: self.network });
            }
            if let Some(ingress) = self.policy.ingress.as_ref().filter(|i| !i.is_empty()) {
                return Err(ingress_requires_own_ip(ingress, self.network));
            }
            return Ok(());
        }
        // An own-address and a host-address box both carry a network their egress rules can bound,
        // so the syntactic checks run for both.
        if let Some(bad) = self
            .policy
            .egress
            .as_ref()
            .and_then(EgressPolicy::first_invalid_subnet)
        {
            return Err(PolicyError::InvalidSubnet {
                cidr: bad.to_owned(),
            });
        }
        if let Some(bad) = self
            .policy
            .egress
            .as_ref()
            .and_then(EgressPolicy::first_invalid_deny_subnet)
        {
            return Err(PolicyError::InvalidDenySubnet {
                cidr: bad.to_owned(),
            });
        }
        if self.network == NetworkMode::OwnIp {
            // A reversed range describes no ports, and a privileged lower bound names a host port
            // the rootless switch cannot publish.
            if let Some((lo, hi)) = self
                .policy
                .ingress
                .as_ref()
                .and_then(|ingress| ingress.dynamic_allowed_range)
            {
                if lo > hi {
                    return Err(PolicyError::InvalidDynamicRange { lo, hi });
                }
                if lo < MIN_DYNAMIC_INGRESS_PORT {
                    return Err(PolicyError::PrivilegedDynamicRange { lo });
                }
            }
            return Ok(());
        }
        // Host-address box: ingress still requires an own address, because the box shares its
        // host's namespace.
        if let Some(ingress) = self.policy.ingress.as_ref().filter(|i| !i.is_empty()) {
            return Err(ingress_requires_own_ip(ingress, self.network));
        }
        Ok(())
    }
}

/// Box names on one host and across hosts.
///
/// Many retained records can share a name, but only a live box (pending, materializing or
/// running) holds it, so at most one live box on a host has a given name. Every function here is
/// pure over the records it is given and answers with a `box_id`, never a name. Names compare
/// under ASCII case folding. A name that matches some record exactly picks among the exact matches
/// only, so a pair of names that differ only in case stays addressable.
pub mod box_name {
    use std::fmt;

    use crate::{BoxId, BoxState, Record};

    /// The exit code of every refusal in this module.
    pub const REFUSAL_EXIT_CODE: i32 = 2;

    /// The name a box can never take: it addresses the calling box.
    pub const RESERVED_NAME: &str = "self";

    /// The longest box name [`entry_box_name`] makes from an entry. It leaves
    /// room under the 63-octet DNS label limit for a fresh instance's `-<n>`.
    pub const ENTRY_NAME_MAX: usize = 48;

    /// The box name an entry gives, as one DNS label: ASCII letters
    /// and digits lowercased, `-`, `_` and `.` as `-`, other characters
    /// dropped, at most [`ENTRY_NAME_MAX`] octets, and no `-` at either end.
    /// An entry with nothing left names the box `box`. A `[box] name` or a
    /// `--name` never passes through here, so an invalid one is still refused.
    #[must_use]
    pub fn entry_box_name(entry: &str) -> String {
        let filtered: String = entry
            .chars()
            .filter_map(|c| {
                if c.is_ascii_alphanumeric() {
                    Some(c.to_ascii_lowercase())
                } else if matches!(c, '-' | '_' | '.') {
                    Some('-')
                } else {
                    None
                }
            })
            .take(ENTRY_NAME_MAX)
            .collect();
        let trimmed = filtered.trim_matches('-');
        if trimmed.is_empty() {
            "box".to_string()
        } else {
            trimmed.to_string()
        }
    }

    /// The longest box name: one DNS label.
    pub const BOX_NAME_MAX: usize = 63;

    /// `text` as DNS label characters, uncapped: ASCII letters and digits
    /// lowercased, `-`, `_` and `.` as `-`, other characters dropped, and
    /// no `-` at either end.
    fn label_chars(text: &str) -> String {
        let filtered: String = text
            .chars()
            .filter_map(|c| {
                if c.is_ascii_alphanumeric() {
                    Some(c.to_ascii_lowercase())
                } else if matches!(c, '-' | '_' | '.') {
                    Some('-')
                } else {
                    None
                }
            })
            .collect();
        filtered.trim_matches('-').to_string()
    }

    /// The first `max` octets of the ASCII label `label`, with no `-` left
    /// at the end.
    fn cut_label(label: &str, max: usize) -> &str {
        label[..label.len().min(max)].trim_end_matches('-')
    }

    /// The project name of a project root path: its last path component.
    /// An empty string when the path has none, as for `/`.
    #[must_use]
    pub fn project_name_of_root(root: &str) -> &str {
        root.trim_end_matches('/').rsplit('/').next().unwrap_or("")
    }

    /// The name a box takes from no project at all: a create that carries
    /// neither a project name nor a project root.
    pub const NO_PROJECT_NAME: &str = "box";

    /// Whether `text` is one DNS label: 1 to [`BOX_NAME_MAX`]
    /// ASCII letters, digits and `-`, with no `-` at either end.
    #[must_use]
    pub fn is_dns_label(text: &str) -> bool {
        (1..=BOX_NAME_MAX).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !text.starts_with('-')
            && !text.ends_with('-')
    }

    /// The project name a directory name gives: its bytes with
    /// each ASCII letter lowercased and each run of bytes that are not
    /// ASCII letters or digits as one `-`, cut to [`BOX_NAME_MAX`]
    /// characters, with no `-` at either end. A name with nothing left
    /// gives [`NO_PROJECT_NAME`]. The answer is always a DNS label.
    #[must_use]
    pub fn project_name_from_dir_bytes(dir_name: &[u8]) -> String {
        let mut converted = String::with_capacity(dir_name.len());
        for &byte in dir_name {
            if byte.is_ascii_alphanumeric() {
                converted.push(char::from(byte.to_ascii_lowercase()));
            } else if !converted.ends_with('-') {
                converted.push('-');
            }
        }
        converted.truncate(BOX_NAME_MAX);
        match converted.trim_matches('-') {
            "" => NO_PROJECT_NAME.to_string(),
            name => name.to_string(),
        }
    }

    /// The project name of a project root path: its last
    /// component, converted as [`project_name_from_dir_bytes`] converts it.
    #[must_use]
    pub fn project_name_of_dir(root: &str) -> String {
        project_name_from_dir_bytes(project_name_of_root(root).as_bytes())
    }

    /// The project name a create derives its box name from: the project
    /// name the request carries, else the name of the project root
    /// directory, else [`NO_PROJECT_NAME`]. A path never gives
    /// the name when a project name is present.
    #[must_use]
    pub fn request_project_name(project_name: Option<&str>, project_root: Option<&str>) -> String {
        match (project_name, project_root) {
            (Some(name), _) => name.to_string(),
            (None, Some(root)) => project_name_of_dir(root),
            (None, None) => NO_PROJECT_NAME.to_string(),
        }
    }

    /// The project part of a derived name, as one DNS label: ASCII letters
    /// and digits lowercased, and each run of other characters as one `-`,
    /// with no `-` at either end. A project with nothing left is `box`, so
    /// `cafébar` gives `caf-bar` and `日本` gives `box`.
    fn project_label(project: &str) -> String {
        let mut label = String::with_capacity(project.len());
        for c in project.chars() {
            if c.is_ascii_alphanumeric() {
                label.push(c.to_ascii_lowercase());
            } else if !label.is_empty() && !label.ends_with('-') {
                label.push('-');
            }
        }
        let label = label.trim_end_matches('-');
        if label.is_empty() {
            "box".to_string()
        } else {
            label.to_string()
        }
    }

    /// The name the Box Host derives for a box created with no requested
    /// name: the project name for the default entry
    /// (`entry` is `None`), else `<project>-<entry>`, and then `-<n>` for
    /// the `n`th fresh instance. The project is cleaned as
    /// [`project_label`] cleans it, and the entry to DNS label characters.
    /// The name fits [`BOX_NAME_MAX`] octets: the project is cut first,
    /// then the entry, and the instance number never.
    #[must_use]
    pub fn derived_box_name(project: &str, entry: Option<&str>, instance: Option<usize>) -> String {
        let suffix = instance.map(|n| format!("-{n}")).unwrap_or_default();
        let budget = BOX_NAME_MAX.saturating_sub(suffix.len());
        let project = project_label(project);
        let entry = entry.map(label_chars).filter(|entry| !entry.is_empty());
        let base = match entry {
            None => cut_label(&project, budget).to_string(),
            Some(entry) => {
                let entry = cut_label(&entry, budget);
                let room = budget.saturating_sub(entry.len() + 1);
                match cut_label(&project, room) {
                    "" => entry.to_string(),
                    project => format!("{project}-{entry}"),
                }
            }
        };
        let base = if base.is_empty() {
            "box"
        } else {
            base.as_str()
        };
        format!("{base}{suffix}")
    }

    /// The entry a session spec names when it names none of its own. A
    /// box of this entry takes the project name alone.
    pub const DEFAULT_ENTRY: &str = "default";

    /// The name a create with no requested name gives its box: [`derived_box_name`] of the `project`
    /// name and the `entry` of the stored `spec`. A spec with no readable `entry`, a spec of
    /// [`DEFAULT_ENTRY`], or no spec takes the project name alone. Only the `entry` key is read, so a
    /// spec that does not parse as a v0 spec still gives a name. The Box Host, `min box start` and
    /// `min dash` all name an unnamed box through this function.
    #[must_use]
    pub fn create_derived_name(
        project: &str,
        spec: Option<&serde_json_lenient::Value>,
        instance: Option<usize>,
    ) -> String {
        let entry = spec
            .and_then(|spec| spec.get("entry"))
            .and_then(serde_json_lenient::Value::as_str)
            .filter(|entry| *entry != DEFAULT_ENTRY);
        derived_box_name(project, entry, instance)
    }

    /// The `[box] name` a stored `spec` carries at `box.name`, when it
    /// carries one.
    #[must_use]
    pub fn spec_box_name(spec: Option<&serde_json_lenient::Value>) -> Option<&str> {
        spec.and_then(|spec| spec.get("box"))
            .and_then(|table| table.get("name"))
            .and_then(serde_json_lenient::Value::as_str)
    }

    /// The names no box takes, compared under ASCII case: the host's and
    /// the node's row labels, `local`, `localhost` and [`RESERVED_NAME`].
    pub const RESERVED_NAMES: [&str; 5] = [
        crate::core::zone_answer::HOST_ROW_LABEL,
        "local",
        "localhost",
        crate::core::zone_answer::NODE_ROW_LABEL,
        RESERVED_NAME,
    ];

    /// The reserved name `name` folds to, if any (see [`RESERVED_NAMES`]).
    #[must_use]
    pub fn reserved_name(name: &str) -> Option<&'static str> {
        RESERVED_NAMES
            .iter()
            .copied()
            .find(|reserved| name.eq_ignore_ascii_case(reserved))
    }

    /// Whether `name` parses as a box id. Lookups try an id before a
    /// name, so a box never takes a name of this form.
    #[must_use]
    pub fn is_box_id_form(name: &str) -> bool {
        BoxId::parse_str(name).is_ok()
    }

    /// The exit code of a refusal by a written-name check.
    pub const NAME_RULE_EXIT_CODE: i32 = 2;

    /// The rule a written name breaks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum NameRule {
        /// The name is not one DNS label.
        NotDnsLabel,
        /// The name folds to a reserved name (see [`RESERVED_NAMES`]).
        Reserved(&'static str),
        /// The name parses as a box id.
        BoxIdForm,
    }

    impl NameRule {
        /// The word for the rule, for a log line.
        #[must_use]
        pub fn word(self) -> &'static str {
            match self {
                Self::NotDnsLabel => "not_dns_label",
                Self::Reserved(_) => "reserved",
                Self::BoxIdForm => "box_id_form",
            }
        }
    }

    /// The refusal of a written name, from a create's requested name or a
    /// rename, that breaks a naming rule. It ends the command
    /// with [`NAME_RULE_EXIT_CODE`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NameRuleRefusal {
        /// The name that was asked for.
        pub name: String,
        /// The rule it breaks.
        pub rule: NameRule,
    }

    impl NameRuleRefusal {
        /// The start of the refusal's text. A client reads a reply that
        /// starts with it as this refusal.
        pub const LEAD: &'static str = "Cannot name a box `";

        /// The exit code of the refusal.
        #[must_use]
        pub fn exit_code(&self) -> i32 {
            NAME_RULE_EXIT_CODE
        }

        /// Whether `error` is the text of this refusal.
        #[must_use]
        pub fn is_text(error: &str) -> bool {
            error.starts_with(Self::LEAD)
        }
    }

    impl fmt::Display for NameRuleRefusal {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            // The name broke a rule, so it can hold any character. Escape
            // it, so a control character cannot reach the terminal.
            write!(f, "{}{}`: ", Self::LEAD, self.name.escape_debug())?;
            match self.rule {
                NameRule::NotDnsLabel => write!(
                    f,
                    "a box name is 1 to {BOX_NAME_MAX} ASCII letters, digits and `-`, \
                     with no `-` at either end."
                )?,
                NameRule::Reserved(reserved) => {
                    write!(f, "the name `{reserved}` is reserved.")?;
                }
                NameRule::BoxIdForm => f.write_str("the name has the form of a box id.")?,
            }
            f.write_str(" Choose another name.")
        }
    }

    impl std::error::Error for NameRuleRefusal {}

    impl From<NameRuleRefusal> for std::io::Error {
        fn from(refusal: NameRuleRefusal) -> Self {
            Self::new(std::io::ErrorKind::InvalidInput, refusal)
        }
    }

    /// Checks a name that a person wrote, as a create's requested name or
    /// a rename's new name: it must be one DNS label, it must
    /// not fold to a reserved name, and it must not parse as a box id.
    /// A derived name never comes here: a create walks past such a name.
    ///
    /// # Errors
    ///
    /// [`NameRuleRefusal`] with the first rule the name breaks.
    pub fn check_written_name(name: &str) -> Result<(), NameRuleRefusal> {
        let rule = if !is_dns_label(name) {
            Some(NameRule::NotDnsLabel)
        } else if let Some(reserved) = reserved_name(name) {
            Some(NameRule::Reserved(reserved))
        } else if is_box_id_form(name) {
            Some(NameRule::BoxIdForm)
        } else {
            None
        };
        match rule {
            None => Ok(()),
            Some(rule) => Err(NameRuleRefusal {
                name: name.to_string(),
                rule,
            }),
        }
    }

    /// The box of `boxes`, other than `except`, that has a name folding
    /// to `name`, in any state: the running one first, else the latest.
    /// A stopped or exited box keeps its name, so a written name cannot
    /// take it.
    #[must_use]
    pub fn name_holder<'a>(
        boxes: &'a [NamedBox],
        name: &str,
        except: Option<BoxId>,
    ) -> Option<&'a NamedBox> {
        let found: Vec<&NamedBox> = candidates(boxes, name)
            .into_iter()
            .filter(|b| Some(b.id) != except)
            .collect();
        found
            .iter()
            .copied()
            .find(|b| b.is_running())
            .or_else(|| latest(found.iter().copied()))
    }

    /// What a name derived from a project and an entry is made of, so the
    /// store can walk its candidates: the project name
    /// and the entry, when the spec names one other than
    /// [`DEFAULT_ENTRY`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DerivedName {
        project: String,
        entry: Option<String>,
    }

    impl DerivedName {
        /// The derived name of `project` and the `entry` of `spec`, read as
        /// [`create_derived_name`] reads it.
        #[must_use]
        pub fn new(project: &str, spec: Option<&serde_json_lenient::Value>) -> Self {
            let entry = spec
                .and_then(|spec| spec.get("entry"))
                .and_then(serde_json_lenient::Value::as_str)
                .filter(|entry| *entry != DEFAULT_ENTRY)
                .map(str::to_string);
            Self {
                project: project.to_string(),
                entry,
            }
        }

        /// The name, with `-<n>` for the `n`th instance. It fits
        /// [`BOX_NAME_MAX`] octets, and the number is never cut.
        #[must_use]
        pub fn name(&self, instance: Option<usize>) -> String {
            derived_box_name(&self.project, self.entry.as_deref(), instance)
        }

        /// The candidates in the order a create tries them: the name, then
        /// `<name>-1`, `<name>-2` and so on. A fresh instance starts at
        /// `<name>-1`.
        pub fn candidates(
            &self,
            fresh: bool,
        ) -> impl Iterator<Item = (String, Option<usize>)> + '_ {
            let first = (!fresh).then(|| (self.name(None), None));
            first
                .into_iter()
                .chain((1..).map(|n| (self.name(Some(n)), Some(n))))
        }
    }

    /// Why a derived name is taken, so a create walks on to the next
    /// candidate.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DerivedNameTaken {
        /// A retained record on this host has the name, in any state.
        Held(NamedBox),
        /// The name is reserved (see [`RESERVED_NAMES`]).
        Reserved,
        /// The name parses as a box id.
        BoxIdForm,
    }

    impl DerivedNameTaken {
        /// The word for the reason, for a log line.
        #[must_use]
        pub fn word(&self) -> &'static str {
            match self {
                Self::Held(_) => "held",
                Self::Reserved => "reserved",
                Self::BoxIdForm => "box_id_form",
            }
        }
    }

    /// Why `name` is taken for a derived name, or `None` when it is free.
    /// `boxes` are the retained records whose name folds to `name`. A stopped or exited record
    /// counts, so a derived name never reuses the name of a kept box. The running holder is named
    /// first, else the latest record.
    #[must_use]
    pub fn derived_name_taken(boxes: &[NamedBox], name: &str) -> Option<DerivedNameTaken> {
        if reserved_name(name).is_some() {
            return Some(DerivedNameTaken::Reserved);
        }
        if is_box_id_form(name) {
            return Some(DerivedNameTaken::BoxIdForm);
        }
        let found = candidates(boxes, name);
        found
            .iter()
            .copied()
            .find(|b| b.is_running())
            .or_else(|| latest(found.iter().copied()))
            .cloned()
            .map(DerivedNameTaken::Held)
    }

    /// The name a derived-name create takes, and the name it did not get.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DerivedAssignment {
        pub name: String,
        pub instance: Option<usize>,
        /// The first candidate and why it was taken. `None` for a fresh instance, which never
        /// asks for the bare name.
        pub not_taken: Option<(String, DerivedNameTaken)>,
    }

    /// Walks the candidates of `derived` and returns the first one that `taken` reports free.
    ///
    /// # Errors
    ///
    /// The first error of `taken`.
    ///
    /// # Panics
    ///
    /// Never in practice: a finite set of records leaves a number free.
    pub fn assign_derived_name<E>(
        derived: &DerivedName,
        fresh: bool,
        mut taken: impl FnMut(&str) -> Result<Option<DerivedNameTaken>, E>,
    ) -> Result<DerivedAssignment, E> {
        let mut not_taken = None;
        for (index, (name, instance)) in derived.candidates(fresh).enumerate() {
            match taken(&name)? {
                None => {
                    return Ok(DerivedAssignment {
                        name,
                        instance,
                        not_taken,
                    });
                }
                Some(reason) if index == 0 && !fresh => not_taken = Some((name, reason)),
                Some(_) => {}
            }
        }
        unreachable!("the candidate walk is unbounded")
    }

    /// What a name check reads of one retained record on one host.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NamedBox {
        pub id: BoxId,
        pub name: String,
        pub status: BoxState,
    }

    impl NamedBox {
        /// The facts of `record`, or `None` for a record with no name.
        #[must_use]
        pub fn from_record(record: &Record) -> Option<Self> {
            Some(Self {
                id: record.id,
                name: record.name.clone()?,
                status: record.status,
            })
        }

        /// Whether the box holds its name. A pending or materializing box holds it, so two
        /// creations of one name cannot both reach `running`. A stopped or exited box does not,
        /// so a new box can reuse the name.
        #[must_use]
        pub fn is_running(&self) -> bool {
            holds_name(self.status)
        }

        /// The state word a person reads.
        #[must_use]
        pub fn state_word(&self) -> &'static str {
            state_word(self.status)
        }
    }

    /// Whether a box in `status` holds its name (see
    /// [`NamedBox::is_running`]).
    #[must_use]
    pub fn holds_name(status: BoxState) -> bool {
        match status {
            BoxState::Pending | BoxState::Materializing | BoxState::Active => true,
            BoxState::Stopped | BoxState::Exited => false,
        }
    }

    fn state_word(status: BoxState) -> &'static str {
        match status {
            BoxState::Pending => "pending",
            BoxState::Materializing => "materializing",
            BoxState::Active => "running",
            BoxState::Stopped => "stopped",
            BoxState::Exited => "exited",
        }
    }

    /// The records whose name folds to `name` under ASCII case.
    #[must_use]
    pub fn candidates<'a>(boxes: &'a [NamedBox], name: &str) -> Vec<&'a NamedBox> {
        boxes
            .iter()
            .filter(|b| b.name.eq_ignore_ascii_case(name))
            .collect()
    }

    /// The records of `found` whose name is `name` in its exact case,
    /// when there are any, else all of `found`.
    fn prefer_exact<'a>(found: &[&'a NamedBox], name: &str) -> Vec<&'a NamedBox> {
        let exact: Vec<&NamedBox> = found.iter().copied().filter(|b| b.name == name).collect();
        if exact.is_empty() {
            found.to_vec()
        } else {
            exact
        }
    }

    /// The running box on this host, other than `except`, whose name
    /// folds to `name` under ASCII case: the box that blocks a creation,
    /// a rename or a resume to `name`.
    #[must_use]
    pub fn running_holder<'a>(
        boxes: &'a [NamedBox],
        name: &str,
        except: Option<BoxId>,
    ) -> Option<&'a NamedBox> {
        boxes
            .iter()
            .find(|b| Some(b.id) != except && b.is_running() && b.name.eq_ignore_ascii_case(name))
    }

    /// The most recently created of `boxes`. Ids are `UUIDv7`s, minted in
    /// creation order, so the greatest id is the latest box.
    #[must_use]
    pub fn latest<'a>(boxes: impl IntoIterator<Item = &'a NamedBox>) -> Option<&'a NamedBox> {
        boxes.into_iter().max_by_key(|b| b.id)
    }

    /// Resolves an unqualified name against one host: the running box of that name, else the
    /// most recently created one, else `None`. Names match under ASCII case folding, and the
    /// exact case only breaks a tie. Two running boxes of one name are a corrupt store. They
    /// resolve to the one in the exact case, else to neither.
    #[must_use]
    pub fn resolve_on_host(boxes: &[NamedBox], name: &str) -> Option<BoxId> {
        let found = candidates(boxes, name);
        let running: Vec<&NamedBox> = found.iter().copied().filter(|b| b.is_running()).collect();
        match running.as_slice() {
            [] => {}
            [one] => return Some(one.id),
            _ => {
                return match prefer_exact(&running, name).as_slice() {
                    [one] if one.name == name => Some(one.id),
                    _ => None,
                };
            }
        }
        latest(prefer_exact(&found, name)).map(|b| b.id)
    }

    /// One box a name matched on one host, as a refusal lists it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Candidate {
        pub host: String,
        pub id: BoxId,
        pub name: String,
        pub state: &'static str,
    }

    /// An unqualified name that matches boxes on more than one host, so
    /// resolution picks none.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AmbiguousName {
        pub name: String,
        /// `true` when every host that keeps a box of the name runs one.
        pub running: bool,
        /// One entry per matching box, in host order, in any state.
        pub candidates: Vec<Candidate>,
    }

    impl AmbiguousName {
        #[must_use]
        pub fn exit_code(&self) -> i32 {
            REFUSAL_EXIT_CODE
        }
    }

    impl fmt::Display for AmbiguousName {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            if self.running {
                write!(
                    f,
                    "Boxes named `{}` are running on more than one host. \
                     The name alone does not choose one of them.",
                    self.name
                )?;
            } else {
                write!(
                    f,
                    "More than one host keeps a box named `{}`. \
                     The name alone does not choose one of them.",
                    self.name
                )?;
            }
            f.write_str(" Use the box id. The boxes are:")?;
            for c in &self.candidates {
                write!(f, "\n  {}  {}  {}  {}", c.host, c.id, c.name, c.state)?;
            }
            Ok(())
        }
    }

    impl std::error::Error for AmbiguousName {}

    /// Resolves an unqualified name against every host the caller can reach. `hosts` pairs each
    /// host's name with its records.
    ///
    /// The name selects a box only when one host alone keeps boxes of that name, in any state.
    /// On that host the running box wins, else the latest. `None` when no host has one.
    ///
    /// # Errors
    ///
    /// [`AmbiguousName`] when boxes of the name, in any state, are on more
    /// than one host. It lists every candidate with its host and state.
    pub fn resolve_across_hosts(
        hosts: &[(String, Vec<NamedBox>)],
        name: &str,
    ) -> Result<Option<(String, BoxId)>, AmbiguousName> {
        let matched: Vec<(&str, Vec<&NamedBox>)> = hosts
            .iter()
            .map(|(host, boxes)| (host.as_str(), candidates(boxes, name)))
            .filter(|(_, found)| !found.is_empty())
            .collect();
        match matched.as_slice() {
            [] => Ok(None),
            [(host, found)] => {
                let on_host: Vec<NamedBox> = found.iter().map(|b| (*b).clone()).collect();
                Ok(resolve_on_host(&on_host, name).map(|id| ((*host).to_string(), id)))
            }
            _ => Err(AmbiguousName {
                name: name.to_string(),
                running: matched
                    .iter()
                    .all(|(_, found)| found.iter().any(|b| b.is_running())),
                candidates: matched
                    .iter()
                    .flat_map(|(host, found)| {
                        found.iter().map(move |b| Candidate {
                            host: (*host).to_string(),
                            id: b.id,
                            name: b.name.clone(),
                            state: b.state_word(),
                        })
                    })
                    .collect(),
            }),
        }
    }

    /// Why a rename was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum RenameRefusal {
        /// The new name breaks a naming rule.
        NameRule(NameRuleRefusal),
        /// Another box on the same host has the new name, in any state.
        Held {
            name: String,
            holder: BoxId,
            holder_name: String,
            state: &'static str,
        },
    }

    impl RenameRefusal {
        /// The start of the text that says only that the name is taken.
        pub const TAKEN_LEAD: &'static str = "The name `";

        /// The end of the text that says only that the name is taken.
        pub const TAKEN_TAIL: &'static str = "` is taken. Choose another name.";

        /// The exit code of the refusal.
        #[must_use]
        pub fn exit_code(&self) -> i32 {
            match self {
                Self::NameRule(refusal) => refusal.exit_code(),
                Self::Held { .. } => REFUSAL_EXIT_CODE,
            }
        }

        /// The text of the refusal for a caller who may not read the holder. It says only that
        /// the name is taken. A name rule refusal names no other box, so it is the same for every
        /// caller.
        #[must_use]
        pub fn hidden_text(&self) -> String {
            match self {
                Self::NameRule(refusal) => refusal.to_string(),
                Self::Held { name, .. } => {
                    format!("{}{name}{}", Self::TAKEN_LEAD, Self::TAKEN_TAIL)
                }
            }
        }
    }

    impl fmt::Display for RenameRefusal {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::NameRule(refusal) => refusal.fmt(f),
                Self::Held {
                    name,
                    holder,
                    holder_name,
                    state,
                } => write!(
                    f,
                    "The {state} session `{holder_name}` ({holder}) holds the name `{name}`. \
                     Rename it with `min box rename {holder} <new-name>`, \
                     or choose another name."
                ),
            }
        }
    }

    impl std::error::Error for RenameRefusal {}

    impl From<RenameRefusal> for std::io::Error {
        fn from(refusal: RenameRefusal) -> Self {
            let kind = match refusal {
                RenameRefusal::Held { .. } => std::io::ErrorKind::AlreadyExists,
                RenameRefusal::NameRule(_) => std::io::ErrorKind::InvalidInput,
            };
            Self::new(kind, refusal)
        }
    }

    /// The `data` of the `renamed` event: `old_name` is `null` when the box had no name.
    #[must_use]
    pub fn renamed_event_data(old_name: Option<&str>, new_name: &str) -> crate::events::EventData {
        let mut data = crate::events::EventData::new();
        data.insert(
            "old_name".to_string(),
            old_name.map_or(serde_json_lenient::Value::Null, Into::into),
        );
        data.insert("new_name".to_string(), new_name.into());
        data
    }

    /// Checks a rename of box `id` to `new_name` on the host whose records are `boxes`. The
    /// naming rules come first, then the other boxes.
    ///
    /// # Errors
    ///
    /// [`RenameRefusal::NameRule`] for a name that breaks a naming rule,
    /// and [`RenameRefusal::Held`] when another box on the host, in any
    /// state, has a name that folds to `new_name`.
    pub fn check_rename(
        boxes: &[NamedBox],
        id: BoxId,
        new_name: &str,
    ) -> Result<(), RenameRefusal> {
        check_written_name(new_name).map_err(RenameRefusal::NameRule)?;
        if let Some(holder) = name_holder(boxes, new_name, Some(id)) {
            return Err(RenameRefusal::Held {
                name: new_name.to_string(),
                holder: holder.id,
                holder_name: holder.name.clone(),
                state: holder.state_word(),
            });
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn named(n: u128, name: &str, status: BoxState) -> NamedBox {
            NamedBox {
                id: BoxId::from(uuid::Uuid::from_u128(n)),
                name: name.to_string(),
                status,
            }
        }

        #[test]
        fn written_name_rule() {
            for good in ["dev", "Dev-2", "a", &"a".repeat(BOX_NAME_MAX), "my-self"] {
                assert_eq!(check_written_name(good), Ok(()), "{good}");
            }
            let cases = [
                ("", NameRule::NotDnsLabel),
                (" dev", NameRule::NotDnsLabel),
                ("dev\n", NameRule::NotDnsLabel),
                ("-dev", NameRule::NotDnsLabel),
                ("dev-", NameRule::NotDnsLabel),
                ("de_v", NameRule::NotDnsLabel),
                ("de.v", NameRule::NotDnsLabel),
                (&"a".repeat(BOX_NAME_MAX + 1), NameRule::NotDnsLabel),
                ("self", NameRule::Reserved("self")),
                ("SELF", NameRule::Reserved("self")),
                ("localhost", NameRule::Reserved("localhost")),
                ("local", NameRule::Reserved("local")),
                ("0192f3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b", NameRule::BoxIdForm),
                ("0192f3c45d6e7f809a1b2c3d4e5f6a7b", NameRule::BoxIdForm),
            ];
            for (bad, rule) in cases {
                let refusal = check_written_name(bad).expect_err(bad);
                assert_eq!(refusal.rule, rule, "{bad:?}");
                assert_eq!(refusal.exit_code(), 2, "{bad:?}");
                let text = refusal.to_string();
                assert!(NameRuleRefusal::is_text(&text), "{text}");
                assert!(!text.contains('\n'), "{text:?}");
                assert!(text.ends_with(" Choose another name."), "{text}");
            }
            assert_eq!(
                check_written_name("self").unwrap_err().to_string(),
                "Cannot name a box `self`: the name `self` is reserved. Choose another name."
            );
            assert_eq!(
                check_written_name("a b").unwrap_err().to_string(),
                "Cannot name a box `a b`: a box name is 1 to 63 ASCII letters, digits \
                 and `-`, with no `-` at either end. Choose another name."
            );
        }

        #[test]
        fn rename_checks_the_name_rule_before_the_holder() {
            let me = named(1, "me", BoxState::Active);
            // A box named `self` cannot exist, but a rule refusal comes
            // first even when the records say otherwise.
            let odd = named(2, "self", BoxState::Active);
            let refusal = check_rename(&[me.clone(), odd], me.id, "self").unwrap_err();
            assert!(matches!(refusal, RenameRefusal::NameRule(_)), "{refusal:?}");
            assert_eq!(refusal.exit_code(), 2);

            for status in [
                BoxState::Stopped,
                BoxState::Exited,
                BoxState::Active,
                BoxState::Pending,
            ] {
                let other = named(3, "api", status);
                let refusal = check_rename(&[me.clone(), other.clone()], me.id, "API").unwrap_err();
                assert_eq!(
                    refusal,
                    RenameRefusal::Held {
                        name: "API".to_string(),
                        holder: other.id,
                        holder_name: "api".to_string(),
                        state: other.state_word(),
                    }
                );
                assert_eq!(refusal.exit_code(), 2);
                assert_eq!(
                    refusal.hidden_text(),
                    "The name `API` is taken. Choose another name."
                );
            }
            assert_eq!(check_rename(std::slice::from_ref(&me), me.id, "ME"), Ok(()));
        }

        #[test]
        fn written_name_rule_ambiguity_counts_every_state() {
            let hosts = vec![
                ("a".to_string(), vec![named(1, "dev", BoxState::Active)]),
                ("b".to_string(), vec![named(2, "dev", BoxState::Stopped)]),
            ];
            let err = resolve_across_hosts(&hosts, "dev").unwrap_err();
            assert_eq!(err.candidates.len(), 2);
            assert!(!err.running);
            assert_eq!(err.exit_code(), 2);
            let one = vec![(
                "a".to_string(),
                vec![
                    named(1, "dev", BoxState::Stopped),
                    named(2, "dev", BoxState::Active),
                ],
            )];
            assert_eq!(
                resolve_across_hosts(&one, "dev").unwrap(),
                Some(("a".to_string(), named(2, "dev", BoxState::Active).id))
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything but the package, its dependencies, its parent and its egress is the `build`
    /// type's own.
    #[test]
    fn build_box_spec_derives_from_the_build_spec() {
        let parent = SessionId::nil();
        let egress = EgressPolicy::deny_all();
        let spec = BuildBoxSpec::derive(
            parent,
            "claude-code".to_string(),
            vec!["nodejs".to_string()],
            Some(egress.clone()),
        );
        assert_eq!(
            spec,
            BuildBoxSpec {
                box_type: "build",
                parent,
                package: "claude-code".to_string(),
                packages: vec!["nodejs".to_string()],
                pty_enabled: false,
                lifetime: "until_complete",
                exec_enabled: false,
                loadout_mode: "sealed",
                egress: Some(egress),
            }
        );
    }

    /// A clock reading at or behind the last mint millisecond never moves the mint back.
    #[test]
    fn next_mint_ms_never_goes_back() {
        assert_eq!(next_mint_ms(1_000, 1_005), 1_005);
        assert_eq!(next_mint_ms(1_000, 1_000), 1_001);
        assert_eq!(next_mint_ms(1_000, 990), 1_001);
        assert_eq!(next_mint_ms(1_000, 0), 1_001);
        assert_eq!(next_mint_ms(0, 1_700_000_000_000), 1_700_000_000_000);
    }

    #[test]
    fn minted_ids_take_strictly_later_milliseconds() {
        let ids: Vec<BoxId> = (0..64).map(|_| BoxId::mint()).collect();
        let ms = |id: &BoxId| {
            let mut stamp = [0u8; 8];
            stamp[2..].copy_from_slice(&id.to_bytes()[..6]);
            u64::from_be_bytes(stamp)
        };
        for pair in ids.windows(2) {
            assert!(ms(&pair[0]) < ms(&pair[1]), "{} then {}", pair[0], pair[1]);
            assert!(pair[0] < pair[1]);
        }
    }

    /// A reader lends no borrowed string, and a record on disk and a request off a socket both
    /// read through one.
    #[test]
    fn box_id_deserializes_from_a_reader() {
        let id = BoxId::from_bytes([0x42; 16]);
        let wire = serde_json_lenient::to_string(&id).expect("an id serializes");
        let read: BoxId =
            serde_json_lenient::from_reader(wire.as_bytes()).expect("an id reads from a reader");
        assert_eq!(read, id);
    }

    #[test]
    fn effective_egress_summary_labels_are_pinned() {
        assert_eq!(
            EffectiveEgress::DenyAll.summary_label(),
            Some("deny-all (default)")
        );
        assert_eq!(
            EffectiveEgress::AllowAll.summary_label(),
            Some("allow-all (default)")
        );
        assert_eq!(
            EffectiveEgress::Declared(EgressPolicy::deny_all()).summary_label(),
            Some("deny-all")
        );
        let rules = EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..EgressPolicy::deny_all()
        };
        assert_eq!(EffectiveEgress::Declared(rules).summary_label(), None);
    }

    /// `word()` is the CLI vocabulary and differs from the serde form where the spellings differ.
    /// Routing either through the other would rename a log field or a wire value.
    #[test]
    fn network_mode_word_is_the_cli_word_not_the_serde_form() {
        assert_eq!(NetworkMode::NoNet.word(), "none");
        assert_eq!(NetworkMode::HostNet.word(), "host_ip");
        assert_eq!(NetworkMode::OwnIp.word(), "own_ip");
        for mode in [NetworkMode::NoNet, NetworkMode::HostNet] {
            let serde = serde_json_lenient::to_string(&mode).unwrap();
            assert_ne!(mode.word(), serde.trim_matches('"'), "{mode:?}");
        }
    }

    /// The lane is in effect for an own-address box on every host and for a host-address box on a
    /// VM host. Every other case still shows the declaration, marked with the mode that leaves it
    /// without effect.
    #[test]
    fn credentialed_upstream_in_effect_by_mode_and_host() {
        use paths::HostKind::{Minimald, Minvmd};
        const ROW: &str = "credentialed upstream  allowed to reach the Box Egress Proxy";
        for host in [Minimald, Minvmd] {
            assert!(CredentialedUpstream::in_effect(NetworkMode::OwnIp, host));
            assert_eq!(
                CredentialedUpstream::policy_row(NetworkMode::OwnIp, host),
                ROW
            );
            assert!(!CredentialedUpstream::in_effect(NetworkMode::NoNet, host));
            assert_eq!(
                CredentialedUpstream::policy_row(NetworkMode::NoNet, host),
                format!("{ROW} (not in effect: none box)")
            );
        }
        assert!(CredentialedUpstream::in_effect(
            NetworkMode::HostNet,
            Minvmd
        ));
        assert_eq!(
            CredentialedUpstream::policy_row(NetworkMode::HostNet, Minvmd),
            ROW
        );
        assert!(!CredentialedUpstream::in_effect(
            NetworkMode::HostNet,
            Minimald
        ));
        assert_eq!(
            CredentialedUpstream::policy_row(NetworkMode::HostNet, Minimald),
            format!("{ROW} (not in effect: host_ip box)")
        );
    }

    fn record_with(network: NetworkMode, policy: BoxPolicy) -> Record {
        Record {
            id: SessionId::nil(),
            name: None,
            username: None,
            project_path: HostAbsPath::try_new("/p").unwrap(),
            network,
            policy,
            status: BoxState::default(),
            reason: None,
            exit_code: None,
            signal: None,
            hooks_enabled: true,
            task_addresses: Vec::new(),
            box_addresses: None,
            host_ip_enforcement: None,
            box_id: None,
            host_row_bound: false,
            bound_ports: std::collections::BTreeSet::new(),
            ends_with_run: false,
            sealed_deliveries: Vec::new(),
            host_task_attachments: Vec::new(),
            infrastructure_cas: Vec::new(),
            host_trusted_cas: Vec::new(),
            box_type: None,
            parent: None,
            project_root: None,
            attrs: BTreeMap::new(),
            project_name: None,
            entry: None,
            name_origin: crate::NameOrigin::Written,
            created_before_0_8: false,
        }
    }

    /// A record without `hooks_enabled` loads with hooks on. A bare `#[serde(default)]` would
    /// yield `false` and silently disable hooks for every existing session.
    #[test]
    fn record_predating_hooks_enabled_defaults_to_on() {
        let json = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "name": null,
            "username": null,
            "project_path": "/p",
            "attrs": {}
        }"#;
        let r: Record = serde_json_lenient::from_str(json).expect("legacy record must still load");
        assert!(r.hooks_enabled);
    }

    #[test]
    fn record_honours_explicit_hooks_disabled() {
        let json = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "name": null,
            "username": null,
            "project_path": "/p",
            "hooks_enabled": false,
            "attrs": {}
        }"#;
        let r: Record = serde_json_lenient::from_str(json).expect("record must load");
        assert!(!r.hooks_enabled);
    }

    /// An absent `ends_with_run` reads as `false`, so the run-owned teardown never claims an
    /// existing session's box.
    #[test]
    fn record_predating_ends_with_run_defaults_to_plain() {
        let json = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "name": null,
            "username": null,
            "project_path": "/p",
            "attrs": {}
        }"#;
        let r: Record = serde_json_lenient::from_str(json).expect("legacy record must still load");
        assert!(!r.ends_with_run);
    }

    /// A record with the single string `root_certificate` loads it into `infrastructure_cas` and
    /// writes it back under that name. A record with neither key holds none.
    #[test]
    fn record_reads_root_certificate_into_infrastructure_cas() {
        let json = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "name": null,
            "username": null,
            "project_path": "/p",
            "root_certificate": "PEM",
            "attrs": {}
        }"#;
        let r: Record = serde_json_lenient::from_str(json).expect("legacy record must still load");
        assert_eq!(r.infrastructure_cas, ["PEM"]);
        let written = serde_json_lenient::to_value(&r).unwrap();
        assert_eq!(
            written["infrastructure_cas"],
            serde_json_lenient::json!(["PEM"])
        );
        assert!(written.get("root_certificate").is_none());
        let back: Record = serde_json_lenient::from_value(written).unwrap();
        assert_eq!(back.infrastructure_cas, ["PEM"]);

        let none: Record = serde_json_lenient::from_str(
            r#"{"id": "00000000-0000-0000-0000-000000000001", "name": null,
                "username": null, "project_path": "/p", "attrs": {}}"#,
        )
        .unwrap();
        assert!(none.infrastructure_cas.is_empty());
    }

    #[test]
    fn record_honours_explicit_ends_with_run() {
        let json = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "name": null,
            "username": null,
            "project_path": "/p",
            "ends_with_run": true,
            "attrs": {}
        }"#;
        let r: Record = serde_json_lenient::from_str(json).expect("record must load");
        assert!(r.ends_with_run);
    }

    /// The declaration parses (`Some`), a policy without the field parses as no declaration
    /// (`None`), and a field the declaration does not hold is refused rather than ignored.
    #[test]
    fn credentialed_upstream_declaration_parses() {
        let declared: BoxPolicy = serde_json_lenient::from_str(
            r#"{"egress":null,"ingress":null,"credentialed_upstream":{}}"#,
        )
        .expect("a policy carrying the declaration must parse");
        assert_eq!(
            declared.credentialed_upstream,
            Some(CredentialedUpstream::default()),
            "the declaration is carried on the policy, not swallowed"
        );
        // The settings are skipped when empty, so an empty declaration serializes as `{}`.
        assert!(
            serde_json_lenient::to_string(&declared)
                .unwrap()
                .contains(r#""credentialed_upstream":{}"#)
        );
        let json = serde_json_lenient::to_string(&declared).unwrap();
        let round_tripped: BoxPolicy = serde_json_lenient::from_str(&json).unwrap();
        assert_eq!(round_tripped, declared);

        let legacy: BoxPolicy = serde_json_lenient::from_str(r#"{"egress":null,"ingress":null}"#)
            .expect("a policy predating the field must still parse");
        assert_eq!(
            legacy.credentialed_upstream, None,
            "no declaration in the JSON is no lane, not an error"
        );
        let json = serde_json_lenient::to_string(&legacy).unwrap();
        assert!(
            !json.contains("credentialed_upstream"),
            "a policy with no declaration serializes exactly as it did before \
             the field existed, got: {json}"
        );

        assert!(
            serde_json_lenient::from_str::<BoxPolicy>(
                r#"{"egress":null,"ingress":null,"credentialed_upstream":{"steering":"dns"}}"#
            )
            .is_err(),
            "a field the declaration does not hold is refused, not ignored"
        );
    }

    #[test]
    fn egress_on_host_ip_box_accepted() {
        // An egress section is valid on a host-address box too. Its declaration is enforced on
        // the box's own cgroup.
        let record = record_with(
            NetworkMode::HostNet,
            BoxPolicy::new(
                Some(EgressPolicy {
                    allow_subnets: Some(vec!["10.0.0.0/8".into()]),
                    deny_subnets: Some(vec!["192.168.0.0/16".into()]),
                    ..EgressPolicy::default()
                }),
                None,
            ),
        );
        assert!(record.validate_policy().is_ok());
    }

    /// Only the truthy set opts out. Absent or anything else keeps the build's egress default.
    #[test]
    fn the_egress_opt_out_fails_closed() {
        assert!(!egress_deny_all_opt_out_from_raw(None));
        for value in ["1", "true", "TRUE", "yes", "on", " On "] {
            assert!(egress_deny_all_opt_out_from_raw(Some(value)), "{value:?}");
        }
        for value in ["", "0", "no", "off", "false", "garbage", "1x", "enabled"] {
            assert!(!egress_deny_all_opt_out_from_raw(Some(value)), "{value:?}");
        }
    }

    /// What an absent `egress` section resolves to, by rollout phase, opt-out and network mode.
    /// The deny-all arm is the section whose compiled rules admit nothing.
    #[test]
    fn effective_egress_by_phase_and_opt_out() {
        use crate::core::egress::EgressRules;

        let resolver = [100, 64, 0, 1];
        let lease = [100, 64, 0, 9];
        let declared = EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".into()]),
            ..EgressPolicy::default()
        };

        // In force, the default also resolves a destination list the section left absent
        // (`allow_dns_hosts` here) to present and empty.
        for phase in [EgressDefaultPhase::Announced, EgressDefaultPhase::InForce] {
            for opt_out in [false, true] {
                for network in [NetworkMode::OwnIp, NetworkMode::HostNet, NetworkMode::NoNet] {
                    let in_force = phase == EgressDefaultPhase::InForce && !opt_out;
                    let expected = if in_force {
                        EgressPolicy {
                            allow_dns_hosts: Some(Vec::new()),
                            ..declared.clone()
                        }
                    } else {
                        declared.clone()
                    };
                    assert_eq!(
                        effective_egress(Some(&declared), network, phase, opt_out),
                        EffectiveEgress::Declared(expected),
                        "a declared egress section under phase {phase:?}, \
                         opt_out {opt_out}, mode {network:?}",
                    );
                }
            }
        }

        assert_eq!(
            effective_egress(None, NetworkMode::OwnIp, EgressDefaultPhase::InForce, false),
            EffectiveEgress::DenyAll,
            "in force without the opt-out, an own-address box with no egress \
             section denies all (NET-074)",
        );
        assert_eq!(
            effective_egress(None, NetworkMode::OwnIp, EgressDefaultPhase::InForce, true),
            EffectiveEgress::AllowAll,
            "the opt-out keeps the shipped allow-all default (NET-077)",
        );
        assert_eq!(
            effective_egress(
                None,
                NetworkMode::OwnIp,
                EgressDefaultPhase::Announced,
                false
            ),
            EffectiveEgress::AllowAll,
            "while the default is only announced, an absent section still \
             allows all (NET-076)",
        );

        // A host-address box owns no address of its own to deny from, and a none box has no
        // network to deny on.
        for network in [NetworkMode::HostNet, NetworkMode::NoNet] {
            assert_eq!(
                effective_egress(None, network, EgressDefaultPhase::InForce, false),
                EffectiveEgress::AllowAll,
                "an absent section on a {network:?} box keeps the shipped default",
            );
        }

        assert_eq!(
            EgressRules::from_policy(Some(&EgressPolicy::deny_all()), resolver, lease),
            EgressRules::new(Some(Vec::new()), Some(Vec::new()), None, resolver, lease),
            "the deny-all section must compile to rules that admit nothing",
        );
    }

    /// In the expanded spec a destination list the section leaves absent grants nothing in its
    /// dimension, on an own-address and a host-address box alike. The opt-out keeps the allow-all
    /// reading of the absent list, and allow-all is written out as `0.0.0.0/0`.
    #[test]
    fn absent_destination_lists_grant_nothing_once_merged() {
        use crate::core::egress::{DropReason, EgressRules, FrameVerdict, summarize, verdict};

        let resolver = [100, 64, 0, 1];
        let lease = [100, 64, 0, 9];
        // A TCP SYN from the lease to a public address, port 443: the direct
        // connection a name allow list does not grant.
        let direct_to_ip = {
            let mut frame = vec![0u8; 14 + 20 + 20];
            frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            frame[14] = 0x45;
            frame[23] = 6;
            frame[26..30].copy_from_slice(&lease);
            frame[30..34].copy_from_slice(&[203, 0, 113, 7]);
            frame[36..38].copy_from_slice(&443u16.to_be_bytes());
            summarize(&frame)
        };
        let reach_on = |section: &EgressPolicy, network: NetworkMode, opt_out: bool| {
            let EffectiveEgress::Declared(merged) =
                effective_egress(Some(section), network, EgressDefaultPhase::InForce, opt_out)
            else {
                panic!("a declared section stays declared");
            };
            let rules = EgressRules::from_policy(Some(&merged), resolver, lease);
            (merged, verdict(&direct_to_ip, &rules))
        };
        let reach =
            |section: &EgressPolicy, opt_out: bool| reach_on(section, NetworkMode::OwnIp, opt_out);

        // Names only: the absent `allow_subnets` resolves to present and empty, and the direct
        // connection drops on the subnet dimension. That is the one drop a DNS pin lifts, so the
        // name grant still works. `allow_protocols` is a filter, not a grant, and stays as
        // declared.
        let names_only = EgressPolicy {
            allow_dns_hosts: Some(vec!["github.com".into()]),
            ..EgressPolicy::default()
        };
        let (merged, direct) = reach(&names_only, false);
        assert_eq!(
            merged,
            EgressPolicy {
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: Some(vec!["github.com".into()]),
                allow_protocols: None,
                deny_subnets: None,
            },
            "an absent destination list is present and empty once merged",
        );
        assert!(
            matches!(
                direct,
                FrameVerdict::Drop(DropReason::UndeclaredSubnet {
                    dst: [203, 0, 113, 7],
                    ..
                })
            ),
            "a name allow list grants no direct-to-address reach: {direct:?}",
        );
        assert!(
            !merged.admits_nothing(),
            "a section with a name allow list is not the deny-all shape",
        );
        // A host that decides per box refuses the narrowing natively. The resolved shape is what
        // a VM host's cohort and an unenforced box are held to.
        let (on_host_address, direct) = reach_on(&names_only, NetworkMode::HostNet, false);
        assert_eq!(
            on_host_address, merged,
            "a host-address declaration resolves the same"
        );
        assert!(
            matches!(
                direct,
                FrameVerdict::Drop(DropReason::UndeclaredSubnet { .. })
            ),
            "names-only on a host-address box grants no direct-to-address reach: {direct:?}",
        );

        let (opted_out, direct) = reach(&names_only, true);
        assert_eq!(
            opted_out, names_only,
            "the opt-out leaves the section as declared"
        );
        assert_eq!(direct, FrameVerdict::Admit, "the opt-out keeps allow-all");

        let written_out = EgressPolicy {
            allow_subnets: Some(vec!["0.0.0.0/0".into(), "::/0".into()]),
            ..EgressPolicy::default()
        };
        let (merged, direct) = reach(&written_out, false);
        assert_eq!(
            merged.allow_subnets, written_out.allow_subnets,
            "a written-out list is carried as declared",
        );
        assert_eq!(
            merged.allow_dns_hosts,
            Some(Vec::new()),
            "the names the written-out box did not list grant nothing",
        );
        assert_eq!(
            direct,
            FrameVerdict::Admit,
            "`0.0.0.0/0` admits every address"
        );
    }

    #[test]
    fn admits_nothing_reads_the_deny_all_shape() {
        // An absent list is not yet resolved (`effective_egress` decides what it grants), and a
        // non-empty destination list admits something, so neither is deny-all.
        assert!(EgressPolicy::deny_all().admits_nothing());
        assert!(!EgressPolicy::default().admits_nothing());
        assert!(
            !EgressPolicy {
                allow_subnets: Some(vec!["10.0.0.0/8".into()]),
                ..EgressPolicy::default()
            }
            .admits_nothing()
        );
        assert!(
            !EgressPolicy {
                allow_dns_hosts: Some(vec!["example.com".into()]),
                ..EgressPolicy::default()
            }
            .admits_nothing()
        );
        assert!(
            !EgressPolicy {
                allow_protocols: Some(vec![IpProto::Tcp]),
                ..EgressPolicy::default()
            }
            .admits_nothing()
        );
        // Protocols filter the granted reach and there is none to filter, so `allow_protocols`
        // does not matter. A protocols-only or denies-only declaration resolves to this shape.
        assert!(
            EgressPolicy {
                allow_subnets: Some(vec![]),
                allow_dns_hosts: Some(vec![]),
                ..EgressPolicy::default()
            }
            .admits_nothing()
        );
        assert!(
            EgressPolicy {
                allow_subnets: Some(vec![]),
                allow_dns_hosts: Some(vec![]),
                allow_protocols: Some(vec![IpProto::Tcp]),
                ..EgressPolicy::default()
            }
            .admits_nothing()
        );
        let protocols_only = EgressPolicy {
            allow_protocols: Some(vec![IpProto::Tcp]),
            ..EgressPolicy::default()
        };
        let EffectiveEgress::Declared(resolved) = effective_egress(
            Some(&protocols_only),
            NetworkMode::OwnIp,
            EgressDefaultPhase::InForce,
            false,
        ) else {
            panic!("a declared section stays declared");
        };
        assert!(
            resolved.admits_nothing(),
            "a protocols-only declaration grants no destination once resolved",
        );
        assert_eq!(
            EffectiveEgress::Declared(resolved).summary_label(),
            Some("deny-all")
        );
        // `deny_subnets` is not read.
        assert!(
            EgressPolicy {
                deny_subnets: Some(vec!["10.0.0.0/8".into()]),
                ..EgressPolicy::deny_all()
            }
            .admits_nothing()
        );
    }

    #[test]
    fn egress_on_none_box_is_validation_error() {
        // A none box has no network to enforce an egress declaration on. It is the only mode
        // that rejects egress.
        let record = record_with(
            NetworkMode::NoNet,
            BoxPolicy::new(Some(EgressPolicy::default()), None),
        );
        let err = record.validate_policy().unwrap_err();
        assert_eq!(
            err,
            PolicyError::EgressRequiresNetwork {
                mode: NetworkMode::NoNet
            }
        );
        assert_eq!(
            err.to_string(),
            "egress rules need network mode own_ip or host_ip (this box is none): a none box \
             has no network to apply them to"
        );
    }

    #[test]
    fn spec_accepts_egress_fields() {
        let egress = EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".into(), "fd00::/8".into()]),
            allow_protocols: Some(vec![IpProto::Tcp, IpProto::Udp]),
            allow_dns_hosts: Some(vec!["github.com".into()]),
            deny_subnets: Some(vec!["169.254.169.254/32".into()]),
        };
        for network in [NetworkMode::OwnIp, NetworkMode::HostNet] {
            let record = record_with(network, BoxPolicy::new(Some(egress.clone()), None));
            assert!(
                record.validate_policy().is_ok(),
                "all four egress fields must validate on {network:?}"
            );
        }
    }

    #[test]
    fn ingress_mappings_on_host_net_are_rejected() {
        let ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 18080,
                internal_port: 80,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        let record = record_with(NetworkMode::HostNet, BoxPolicy::new(None, Some(ingress)));
        assert_eq!(
            record.validate_policy(),
            Err(PolicyError::IngressRequiresOwnIp {
                mode: NetworkMode::HostNet
            })
        );
    }

    #[test]
    fn own_ip_refusals_name_the_fields_that_caused_them() {
        // Both refusals name the box's mode as a word and no CLI flag.
        let static_ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 18080,
                internal_port: 80,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        let err = record_with(
            NetworkMode::HostNet,
            BoxPolicy::new(None, Some(static_ingress)),
        )
        .validate_policy()
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "ingress port mappings need network mode own_ip (this box is host_ip): only an \
             own-IP box has a published address to apply them to"
        );

        let range_only = IngressPolicy {
            port_mappings: vec![],
            dynamic_allowed_range: Some((8000, 8443)),
            dynamic_ingress: None,
        };
        let err = record_with(NetworkMode::NoNet, BoxPolicy::new(None, Some(range_only)))
            .validate_policy()
            .unwrap_err();
        assert_eq!(
            err,
            PolicyError::DynamicIngressRequiresOwnIp {
                mode: NetworkMode::NoNet
            }
        );
        assert_eq!(
            err.to_string(),
            "ingress dynamic_ingress and dynamic_allowed_range need network mode own_ip (this \
             box is none): only an own-IP box has a published address to apply them to"
        );

        // The dynamic fields are named first, matching the CLI's check order.
        let mixed = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 18080,
                internal_port: 80,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: Some(DynamicIngress::Allow),
        };
        assert_eq!(
            record_with(NetworkMode::HostNet, BoxPolicy::new(None, Some(mixed))).validate_policy(),
            Err(PolicyError::DynamicIngressRequiresOwnIp {
                mode: NetworkMode::HostNet
            })
        );
    }

    #[test]
    fn icmp_ingress_on_host_net_returns_protocol_error_not_mode_error() {
        // The protocol check precedes the mode check.
        let ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 8080,
                internal_port: 80,
                proto: IpProto::Icmp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        assert_eq!(
            record_with(NetworkMode::HostNet, BoxPolicy::new(None, Some(ingress)))
                .validate_policy(),
            Err(PolicyError::UnsupportedIngressProtocol {
                proto: IpProto::Icmp
            })
        );
    }

    #[test]
    fn privileged_port_ingress_on_host_net_returns_port_error_not_mode_error() {
        // The privileged-port check precedes the mode check.
        let ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 80,
                internal_port: 8080,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        assert_eq!(
            record_with(NetworkMode::HostNet, BoxPolicy::new(None, Some(ingress)))
                .validate_policy(),
            Err(PolicyError::PrivilegedPort { external_port: 80 })
        );
    }

    #[test]
    fn icmp_ingress_mapping_is_rejected_even_on_own_ip() {
        // gvproxy's forwarder only exposes TCP and UDP.
        let ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 18080,
                internal_port: 80,
                proto: IpProto::Icmp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(None, Some(ingress)));
        assert_eq!(
            record.validate_policy(),
            Err(PolicyError::UnsupportedIngressProtocol {
                proto: IpProto::Icmp
            })
        );
    }

    #[test]
    fn privileged_external_port_is_rejected_even_on_own_ip() {
        let ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 80,
                internal_port: 8080,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(None, Some(ingress)));
        assert_eq!(
            record.validate_policy(),
            Err(PolicyError::PrivilegedPort { external_port: 80 })
        );
    }

    #[test]
    fn unprivileged_external_port_is_allowed_on_own_ip() {
        // The rule rejects ports below 1024, so 1024 is the first acceptable host port.
        let ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 1024,
                internal_port: 80,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(None, Some(ingress)));
        assert!(record.validate_policy().is_ok());
    }

    #[test]
    fn duplicate_host_port_is_rejected() {
        // gvproxy's static forwarder cannot bind the same host port and protocol to two
        // destinations, even with different box ports.
        let ingress = IngressPolicy {
            port_mappings: vec![
                PortMapping {
                    external_port: 18080,
                    internal_port: 80,
                    proto: IpProto::Tcp,
                },
                PortMapping {
                    external_port: 18080,
                    internal_port: 443,
                    proto: IpProto::Tcp,
                },
            ],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(None, Some(ingress)));
        assert_eq!(
            record.validate_policy(),
            Err(PolicyError::DuplicateIngressPort {
                external_port: 18080,
                proto: IpProto::Tcp,
            })
        );
    }

    #[test]
    fn ingress_mapping_errors_name_the_protocol_in_lowercase() {
        // The protocol is printed as a user spells it in `--ingress`.
        assert_eq!(
            PolicyError::UnsupportedIngressProtocol {
                proto: IpProto::Icmp
            }
            .to_string(),
            "ingress port mapping uses protocol icmp; only tcp and udp are supported"
        );
        assert_eq!(
            PolicyError::DuplicateIngressPort {
                external_port: 18080,
                proto: IpProto::Tcp,
            }
            .to_string(),
            "ingress port mapping publishes tcp host port 18080 more than once; \
             each host port may appear in at most one ingress mapping per protocol"
        );
    }

    #[test]
    fn same_host_port_on_tcp_and_udp_is_allowed() {
        // gvproxy keys each forward by protocol and host address.
        let ingress = IngressPolicy {
            port_mappings: vec![
                PortMapping {
                    external_port: 18080,
                    internal_port: 80,
                    proto: IpProto::Tcp,
                },
                PortMapping {
                    external_port: 18080,
                    internal_port: 80,
                    proto: IpProto::Udp,
                },
            ],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(None, Some(ingress)));
        assert!(record.validate_policy().is_ok());
    }

    #[test]
    fn box_port_zero_is_rejected() {
        // Port 0 cannot receive forwarded connections.
        let ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 18080,
                internal_port: 0,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(None, Some(ingress)));
        assert_eq!(
            record.validate_policy(),
            Err(PolicyError::InvalidIngressPort { internal_port: 0 })
        );
    }

    #[test]
    fn box_port_zero_check_precedes_mode_check() {
        let ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 18080,
                internal_port: 0,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        assert_eq!(
            record_with(NetworkMode::HostNet, BoxPolicy::new(None, Some(ingress)))
                .validate_policy(),
            Err(PolicyError::InvalidIngressPort { internal_port: 0 })
        );
    }

    #[test]
    fn egress_on_own_ip_is_allowed() {
        let record = record_with(
            NetworkMode::OwnIp,
            BoxPolicy::new(Some(EgressPolicy::default()), None),
        );
        assert!(record.validate_policy().is_ok());
    }

    #[test]
    fn invalid_egress_subnet_is_rejected_on_own_ip() {
        let egress = EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".into(), "not-a-cidr".into()]),
            ..EgressPolicy::default()
        };
        let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(Some(egress), None));
        assert_eq!(
            record.validate_policy(),
            Err(PolicyError::InvalidSubnet {
                cidr: "not-a-cidr".into()
            })
        );
    }

    #[test]
    fn valid_egress_subnets_are_accepted_on_own_ip() {
        let egress = EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".into(), "fd00::/8".into()]),
            ..EgressPolicy::default()
        };
        let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(Some(egress), None));
        assert!(record.validate_policy().is_ok());
    }

    #[test]
    fn invalid_egress_deny_subnet_is_rejected() {
        for network in [NetworkMode::OwnIp, NetworkMode::HostNet] {
            let egress = EgressPolicy {
                deny_subnets: Some(vec!["10.0.0.0/8".into(), "not-a-cidr".into()]),
                ..EgressPolicy::default()
            };
            let record = record_with(network, BoxPolicy::new(Some(egress), None));
            assert_eq!(
                record.validate_policy(),
                Err(PolicyError::InvalidDenySubnet {
                    cidr: "not-a-cidr".into()
                })
            );
        }
    }

    #[test]
    fn invalid_egress_dns_host_is_rejected() {
        for network in [NetworkMode::OwnIp, NetworkMode::HostNet] {
            for host in [
                "",
                "not a host",
                "a".repeat(64).as_str(),
                "-",
                "-foo.example.com",
                "foo-.example.com",
            ] {
                let egress = EgressPolicy {
                    allow_dns_hosts: Some(vec!["github.com".into(), host.into()]),
                    ..EgressPolicy::default()
                };
                let record = record_with(network, BoxPolicy::new(Some(egress), None));
                assert_eq!(
                    record.validate_new_policy(),
                    Err(PolicyError::InvalidDnsHost { host: host.into() })
                );
                // A stored session must still attach, so launch-time validation skips this check.
                assert_eq!(record.validate_policy(), Ok(()));
            }
        }
    }

    #[test]
    fn valid_egress_dns_hosts_are_accepted() {
        // The DNS gate strips a trailing dot before matching and permits underscores.
        let egress = EgressPolicy {
            allow_dns_hosts: Some(vec![
                "github.com".into(),
                "github.com.".into(),
                "my_host.internal".into(),
            ]),
            ..EgressPolicy::default()
        };
        for network in [NetworkMode::OwnIp, NetworkMode::HostNet] {
            let record = record_with(network, BoxPolicy::new(Some(egress.clone()), None));
            assert!(record.validate_new_policy().is_ok());
        }
    }

    #[test]
    fn normalized_cidr_masks_host_bits() {
        // A prefix already normalized yields `None`, so no notice is printed for it.
        assert_eq!(
            normalized_cidr("10.0.0.1/8"),
            Some("10.0.0.0/8".to_string())
        );
        assert_eq!(normalized_cidr("10.0.0.0/8"), None);
        assert_eq!(normalized_cidr("fd00::1/8"), None);
        assert_eq!(normalized_cidr("fd00::/8"), None);
        assert_eq!(normalized_cidr("not-a-cidr"), None);
    }

    #[test]
    fn egress_on_host_ip_box_rejects_ingress_mappings() {
        // Ingress requires an own address, so the record is rejected for its ingress half only.
        let ingress = IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: 18080,
                internal_port: 80,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        };
        let record = record_with(
            NetworkMode::HostNet,
            BoxPolicy::new(Some(EgressPolicy::default()), Some(ingress)),
        );
        assert_eq!(
            record.validate_policy(),
            Err(PolicyError::IngressRequiresOwnIp {
                mode: NetworkMode::HostNet
            })
        );
    }

    #[test]
    fn reversed_dynamic_range_is_rejected_on_own_ip() {
        // A lower bound above the upper bound describes no ports.
        let ingress = IngressPolicy {
            port_mappings: vec![],
            dynamic_allowed_range: Some((8443, 8000)),
            dynamic_ingress: None,
        };
        let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(None, Some(ingress)));
        assert_eq!(
            record.validate_policy(),
            Err(PolicyError::InvalidDynamicRange { lo: 8443, hi: 8000 })
        );
    }

    #[test]
    fn privileged_dynamic_range_lower_bound_is_rejected_on_own_ip() {
        // The rootless switch cannot publish a privileged host port. The bound is checked after
        // the reversed-range guard, so a well-ordered but privileged range is caught.
        for range in [(512u16, 1023u16), (80, 8080)] {
            let ingress = IngressPolicy {
                port_mappings: vec![],
                dynamic_allowed_range: Some(range),
                dynamic_ingress: None,
            };
            let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(None, Some(ingress)));
            assert_eq!(
                record.validate_policy(),
                Err(PolicyError::PrivilegedDynamicRange { lo: range.0 })
            );
        }
    }

    #[test]
    fn ordered_dynamic_range_is_accepted_on_own_ip() {
        // Equal bounds are a single-port range.
        for range in [(8000, 8443), (9000, 9000)] {
            let ingress = IngressPolicy {
                port_mappings: vec![],
                dynamic_allowed_range: Some(range),
                dynamic_ingress: None,
            };
            let record = record_with(NetworkMode::OwnIp, BoxPolicy::new(None, Some(ingress)));
            assert!(record.validate_policy().is_ok());
        }
    }

    #[test]
    fn empty_policy_on_host_net_is_allowed() {
        // An all-`None` policy configures nothing, so any mode accepts it.
        let record = record_with(NetworkMode::HostNet, BoxPolicy::default());
        assert!(record.validate_policy().is_ok());
        let record = record_with(
            NetworkMode::HostNet,
            BoxPolicy::new(None, Some(IngressPolicy::default())),
        );
        assert!(record.validate_policy().is_ok());
    }

    #[test]
    fn dynamic_ingress_setting_parses() {
        for (json, expected) in [
            ("\"allow\"", DynamicIngress::Allow),
            ("\"deny\"", DynamicIngress::Deny),
            ("\"ask\"", DynamicIngress::Ask),
        ] {
            let parsed: DynamicIngress =
                serde_json_lenient::from_str(json).expect("{json} must parse to {expected:?}");
            assert_eq!(parsed, expected);
        }

        let err = serde_json_lenient::from_str::<DynamicIngress>("\"unknown\"").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("unknown variant")
                && msg.contains("allow")
                && msg.contains("deny")
                && msg.contains("ask"),
            "unknown dynamic_ingress must name allowed variants: {msg}"
        );

        let ingress = IngressPolicy {
            port_mappings: vec![],
            dynamic_allowed_range: Some((8000, 8443)),
            dynamic_ingress: Some(DynamicIngress::Ask),
        };
        let json = serde_json_lenient::to_string(&ingress).unwrap();
        let rt: IngressPolicy = serde_json_lenient::from_str(&json).unwrap();
        assert_eq!(rt, ingress, "IngressPolicy must round-trip dynamic_ingress");

        let record = record_with(
            NetworkMode::OwnIp,
            BoxPolicy::new(None, Some(ingress.clone())),
        );
        assert!(
            record.validate_policy().is_ok(),
            "dynamic_ingress does not change validation"
        );

        // An explicit `deny` is the default, so it counts as `None` for the own-address rule.
        let deny_ingress = IngressPolicy {
            port_mappings: vec![],
            dynamic_allowed_range: None,
            dynamic_ingress: Some(DynamicIngress::Deny),
        };
        for network in [NetworkMode::HostNet, NetworkMode::NoNet] {
            let record = record_with(network, BoxPolicy::new(None, Some(deny_ingress.clone())));
            assert!(
                record.validate_policy().is_ok(),
                "dynamic_ingress = deny must be accepted on {network:?}"
            );
        }

        for network in [NetworkMode::HostNet, NetworkMode::NoNet] {
            for mode in [DynamicIngress::Allow, DynamicIngress::Ask] {
                let ingest = IngressPolicy {
                    dynamic_ingress: Some(mode),
                    ..IngressPolicy::default()
                };
                let record = record_with(network, BoxPolicy::new(None, Some(ingest)));
                assert_eq!(
                    record.validate_policy(),
                    Err(PolicyError::DynamicIngressRequiresOwnIp { mode: network }),
                    "dynamic_ingress = {mode} must be rejected on {network:?}"
                );
            }
        }
    }

    /// A record without a `status` field deserializes as `Active`.
    #[test]
    fn record_without_status_field_deserializes_as_active() {
        let raw = serde_json_lenient::json!({
            "id": SessionId::nil(),
            "name": null,
            "username": null,
            "project_path": "/p",
            "attrs": {},
        });
        let parsed: Record = serde_json_lenient::from_value(raw).expect("deserialize");
        assert_eq!(parsed.status, BoxState::Active);
    }

    /// An empty name loads as `None`, so `null` is the single representation of "no name" on every
    /// surface.
    #[test]
    fn record_with_empty_name_deserializes_as_none() {
        let raw = serde_json_lenient::json!({
            "id": SessionId::nil(),
            "name": "",
            "username": null,
            "project_path": "/p",
            "attrs": {},
        });
        let parsed: Record = serde_json_lenient::from_value(raw).expect("deserialize");
        assert_eq!(parsed.name, None);
    }

    #[test]
    fn session_status_default_is_active() {
        assert_eq!(BoxState::default(), BoxState::Active);
    }

    /// The serde alias reads the string `"draft"` as `Pending`.
    #[test]
    fn legacy_draft_string_deserializes_as_pending() {
        let parsed: BoxState = serde_json_lenient::from_value(serde_json_lenient::json!("draft"))
            .expect("deserialize");
        assert_eq!(parsed, BoxState::Pending);
    }

    /// The alias is read-only.
    #[test]
    fn pending_serializes_as_pending_not_draft() {
        let s = serde_json_lenient::to_string(&BoxState::Pending).expect("serialize");
        assert_eq!(s, "\"pending\"");
    }

    // ---- Box names across hosts ----

    mod box_names {
        use super::super::box_name::{
            AmbiguousName, Candidate, NamedBox, resolve_across_hosts, resolve_on_host,
        };
        use crate::{BoxId, BoxState};
        use proptest::prelude::*;

        fn named(id: u128, name: &str, status: BoxState) -> NamedBox {
            NamedBox {
                id: BoxId::from(uuid::Uuid::from_u128(id)),
                name: name.to_string(),
                status,
            }
        }

        fn id(n: u128) -> BoxId {
            BoxId::from(uuid::Uuid::from_u128(n))
        }

        #[test]
        fn entry_box_name_caps_trims_drops_and_falls_back() {
            use super::super::box_name::{ENTRY_NAME_MAX, entry_box_name};

            // The cap is 48 octets of the cleaned name.
            let long = "a".repeat(ENTRY_NAME_MAX + 12);
            assert_eq!(entry_box_name(&long), "a".repeat(ENTRY_NAME_MAX));

            // A `-` that the cap leaves at the end is trimmed again.
            let cut_at_dash = format!("{}_{}", "a".repeat(ENTRY_NAME_MAX - 1), "b".repeat(5));
            assert_eq!(entry_box_name(&cut_at_dash), "a".repeat(ENTRY_NAME_MAX - 1));

            // Unicode, tabs and spaces drop; `_` and `.` become `-`.
            assert_eq!(entry_box_name("\tCafé Bar\t"), "cafbar");
            assert_eq!(entry_box_name("Build_All.v2"), "build-all-v2");
            assert_eq!(entry_box_name("-_.dev.-_"), "dev");

            // An entry that cleans to nothing names the box `box`.
            assert_eq!(entry_box_name(""), "box");
            assert_eq!(entry_box_name("\t日本\t"), "box");
            assert_eq!(entry_box_name("-_."), "box");
        }

        /// Each candidate of a 63-octet derived name is one label of at most 63 octets and keeps
        /// its number whole.
        #[test]
        fn derived_name_takes_smallest_free_number_fitted_to_63() {
            use super::super::box_name::{
                BOX_NAME_MAX, DerivedName, DerivedNameTaken, assign_derived_name, is_dns_label,
            };

            let derived = DerivedName::new(&"p".repeat(70), None);
            let walked: Vec<String> = derived.candidates(false).take(12).map(|(n, _)| n).collect();
            assert_eq!(walked[0], "p".repeat(63));
            assert_eq!(walked[1], format!("{}-1", "p".repeat(61)));
            assert_eq!(walked[11], format!("{}-11", "p".repeat(60)));
            assert!(
                walked
                    .iter()
                    .all(|name| is_dns_label(name) && name.len() == BOX_NAME_MAX)
            );

            let taken: Vec<String> = walked[..3].to_vec();
            let got = assign_derived_name(&derived, false, |name| {
                Ok::<_, ()>(
                    taken
                        .iter()
                        .any(|t| t == name)
                        .then_some(DerivedNameTaken::Reserved),
                )
            })
            .unwrap();
            assert_eq!(got.name, walked[3]);
            assert_eq!(got.instance, Some(3));
            assert_eq!(
                got.not_taken,
                Some((walked[0].clone(), DerivedNameTaken::Reserved))
            );
        }

        /// A derived name is one label of at most 63 octets. The project is cut first, then the
        /// entry, and the fresh instance's number is never cut.
        #[test]
        fn derived_name_fits_63_cutting_project_then_entry_never_number() {
            use super::super::box_name::{
                BOX_NAME_MAX, DEFAULT_ENTRY, create_derived_name, derived_box_name,
                project_name_of_root, spec_box_name,
            };

            assert_eq!(derived_box_name("Web_App", None, None), "web-app");
            assert_eq!(derived_box_name("web", Some("lint"), None), "web-lint");
            assert_eq!(derived_box_name("web", Some("lint"), Some(3)), "web-lint-3");

            // The project is cut first.
            let project = "p".repeat(70);
            let name = derived_box_name(&project, Some("lint"), None);
            assert_eq!(name, format!("{}-lint", "p".repeat(58)));
            assert_eq!(name.len(), BOX_NAME_MAX);

            // The number keeps its digits, and the project gives the room.
            let name = derived_box_name(&project, Some("lint"), Some(12));
            assert_eq!(name, format!("{}-lint-12", "p".repeat(55)));
            assert_eq!(name.len(), BOX_NAME_MAX);

            // A project alone is cut to the label.
            let name = derived_box_name(&project, None, Some(7));
            assert_eq!(name, format!("{}-7", "p".repeat(61)));

            // With no room for the project, the entry is cut next.
            let entry = "e".repeat(80);
            let name = derived_box_name("web", Some(&entry), Some(100));
            assert_eq!(name, format!("{}-100", "e".repeat(59)));
            assert_eq!(name.len(), BOX_NAME_MAX);

            // A cut never leaves a `-` before the next part.
            let project = format!("{}_x", "p".repeat(57));
            assert_eq!(
                derived_box_name(&project, Some("lint"), None),
                format!("{}-lint", "p".repeat(57))
            );

            // Parts that clean to nothing.
            assert_eq!(derived_box_name("日本", Some("lint"), None), "box-lint");
            assert_eq!(derived_box_name("My_App.v2", None, None), "my-app-v2");
            assert_eq!(derived_box_name("cafébar", None, None), "caf-bar");
            assert_eq!(derived_box_name("a--b", Some("x"), None), "a-b-x");
            assert_eq!(derived_box_name("日本", None, None), "box");
            assert_eq!(derived_box_name("", None, Some(2)), "box-2");

            assert_eq!(project_name_of_root("/home/me/web/"), "web");
            assert_eq!(project_name_of_root("/home/me/web"), "web");
            assert_eq!(project_name_of_root("/"), "");

            let spec = |entry: &str| serde_json_lenient::json!({ "entry": entry, "box": { "name": "api" } });
            assert_eq!(
                create_derived_name("web", Some(&spec("lint")), None),
                "web-lint"
            );
            assert_eq!(
                create_derived_name("web", Some(&spec(DEFAULT_ENTRY)), None),
                "web"
            );
            assert_eq!(create_derived_name("web", None, Some(2)), "web-2");
            assert_eq!(spec_box_name(Some(&spec("lint"))), Some("api"));
            assert_eq!(spec_box_name(None), None);
        }

        /// A request's project name wins over its root, a root gives its converted directory name,
        /// and nothing gives `box`. Only a DNS label passes the label check.
        #[test]
        fn request_project_name_prefers_sent_name_then_root() {
            use super::super::box_name::{
                is_dns_label, project_name_from_dir_bytes, request_project_name,
            };

            assert_eq!(
                request_project_name(Some("web"), Some("/home/me/api")),
                "web"
            );
            assert_eq!(
                request_project_name(None, Some("/home/me/My App/")),
                "my-app"
            );
            assert_eq!(request_project_name(None, None), "box");

            assert_eq!(project_name_from_dir_bytes(b"__Web__App__"), "web-app");
            assert_eq!(project_name_from_dir_bytes("café".as_bytes()), "caf");
            assert_eq!(
                project_name_from_dir_bytes(&[0xff, b'a', 0xfe, b'b']),
                "a-b"
            );
            assert_eq!(project_name_from_dir_bytes("日本".as_bytes()), "box");
            // Cut to 63 first, then trimmed.
            let long = format!("{}_x", "p".repeat(62));
            assert_eq!(project_name_from_dir_bytes(long.as_bytes()), "p".repeat(62));

            assert!(is_dns_label("web"));
            assert!(is_dns_label("Web-2"));
            assert!(is_dns_label(&"a".repeat(63)));
            for bad in [
                "",
                "-web",
                "web-",
                "my_app",
                "my app",
                "café",
                &"a".repeat(64),
            ] {
                assert!(!is_dns_label(bad), "{bad:?}");
            }
        }

        fn status() -> impl Strategy<Value = BoxState> {
            prop_oneof![
                Just(BoxState::Pending),
                Just(BoxState::Materializing),
                Just(BoxState::Active),
                Just(BoxState::Stopped),
                Just(BoxState::Exited),
            ]
        }

        /// One host's records, with distinct ids and at most one running box per name under ASCII
        /// case.
        fn host_store() -> impl Strategy<Value = Vec<NamedBox>> {
            prop::collection::vec((0..3usize, status()), 0..8).prop_map(|rows| {
                let names = ["dev", "DEV", "web"];
                let mut running: Vec<String> = Vec::new();
                rows.into_iter()
                    .enumerate()
                    .map(|(i, (n, mut status))| {
                        let folded = names[n].to_ascii_lowercase();
                        if super::super::box_name::holds_name(status) {
                            if running.contains(&folded) {
                                status = BoxState::Stopped;
                            } else {
                                running.push(folded);
                            }
                        }
                        // Ids grow with creation order, as minted ids do.
                        named(u128::try_from(i).unwrap() + 1, names[n], status)
                    })
                    .collect()
            })
        }

        proptest! {
            #[test]
            fn unqualified_name_resolves_running_else_latest_for_every_store(
                store in host_store(),
                asked in prop_oneof![Just("dev"), Just("Dev"), Just("DEV"), Just("web"), Just("api")],
            ) {
                // A running box of the folded name answers whatever the case of the stopped ones.
                let folded: Vec<&NamedBox> =
                    store.iter().filter(|b| b.name.eq_ignore_ascii_case(asked)).collect();
                let running: Vec<&NamedBox> =
                    folded.iter().copied().filter(|b| b.is_running()).collect();
                let exact: Vec<&NamedBox> =
                    folded.iter().copied().filter(|b| b.name == asked).collect();
                let want = match running.as_slice() {
                    [one] => Some(one.id),
                    // The exact case breaks the tie among retained boxes.
                    _ if !exact.is_empty() => exact.iter().map(|b| b.id).max(),
                    _ => folded.iter().map(|b| b.id).max(),
                };
                prop_assert_eq!(resolve_on_host(&store, asked), want);
            }
        }

        #[test]
        fn unqualified_name_running_on_two_hosts_refused_exit2_lists_candidates() {
            let hosts = vec![
                (
                    "local0".to_string(),
                    vec![
                        named(1, "dev", BoxState::Stopped),
                        named(4, "dev", BoxState::Active),
                    ],
                ),
                (
                    "local-minvmd0".to_string(),
                    vec![named(2, "dev", BoxState::Active)],
                ),
            ];
            let err = resolve_across_hosts(&hosts, "dev").unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert_eq!(
                err,
                AmbiguousName {
                    name: "dev".to_string(),
                    running: true,
                    candidates: vec![
                        Candidate {
                            host: "local0".to_string(),
                            id: id(1),
                            name: "dev".to_string(),
                            state: "stopped",
                        },
                        Candidate {
                            host: "local0".to_string(),
                            id: id(4),
                            name: "dev".to_string(),
                            state: "running",
                        },
                        Candidate {
                            host: "local-minvmd0".to_string(),
                            id: id(2),
                            name: "dev".to_string(),
                            state: "running",
                        },
                    ],
                }
            );
            let text = err.to_string();
            for want in [
                "local0",
                "local-minvmd0",
                &id(4).to_string(),
                &id(2).to_string(),
                "are running on more than one host",
            ] {
                assert!(text.contains(want), "`{want}` missing from: {text}");
            }

            // The name is ambiguous in any state.
            let one_running = vec![
                hosts[0].clone(),
                (
                    "remote0".to_string(),
                    vec![named(3, "dev", BoxState::Exited)],
                ),
            ];
            let err = resolve_across_hosts(&one_running, "dev").unwrap_err();
            assert!(!err.running);
            assert_eq!(err.candidates.len(), 3);
            // No host has it.
            assert_eq!(resolve_across_hosts(&hosts, "web").unwrap(), None);
        }

        #[test]
        fn unqualified_name_retained_on_two_hosts_none_running_refused_exit2_lists_candidates() {
            let hosts = vec![
                (
                    "local0".to_string(),
                    vec![
                        named(1, "dev", BoxState::Stopped),
                        named(5, "web", BoxState::Active),
                    ],
                ),
                (
                    "local-minvmd0".to_string(),
                    vec![named(2, "Dev", BoxState::Exited)],
                ),
            ];
            let err = resolve_across_hosts(&hosts, "dev").unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert!(!err.running);
            assert_eq!(
                err.candidates,
                vec![
                    Candidate {
                        host: "local0".to_string(),
                        id: id(1),
                        name: "dev".to_string(),
                        state: "stopped",
                    },
                    Candidate {
                        host: "local-minvmd0".to_string(),
                        id: id(2),
                        name: "Dev".to_string(),
                        state: "exited",
                    },
                ]
            );
            let text = err.to_string();
            for want in [
                "local0  ",
                "local-minvmd0  ",
                "stopped",
                "exited",
                "More than one host keeps a box named `dev`",
            ] {
                assert!(text.contains(want), "`{want}` missing from: {text}");
            }

            // Records on one host only: its latest answers.
            let one_host = vec![(
                "local0".to_string(),
                vec![
                    named(1, "dev", BoxState::Stopped),
                    named(3, "dev", BoxState::Exited),
                ],
            )];
            assert_eq!(
                resolve_across_hosts(&one_host, "dev").unwrap(),
                Some(("local0".to_string(), id(3)))
            );
        }
    }
}
