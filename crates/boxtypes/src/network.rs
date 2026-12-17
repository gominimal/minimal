//! A box's network rules: the network mode, the egress allow and deny lists, the ingress port
//! mappings, the credentialed-upstream declaration, and the checks a box's rules must pass.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::core;

// The policy types below are built by struct literal in other crates, so they are not
// `#[non_exhaustive]`.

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

impl IpProto {
    /// The protocol's IPv4 wire number. The match is exhaustive, so a new variant must name its own
    /// number here or fail to compile instead of landing in an allow list under a wrong one.
    #[must_use]
    pub fn wire_number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmp => 1,
        }
    }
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
    /// it falls in this range and withdrawn when the listener closes. `boxes::core::egress::IngressRules`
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
            _ => false,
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

/// The static ingress mapping checks [`validate_policy`] runs before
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
/// The checks [`validate_policy`] runs, plus the checks a box's rules must pass only when the box
/// is created. Run on every launch, they would strand a box stored before the check existed.
///
/// # Errors
///
/// Any error [`validate_policy`] returns, or [`PolicyError::InvalidDnsHost`] when an egress
/// `allow_dns_hosts` entry is not a valid DNS hostname.
pub fn validate_new_policy(network: NetworkMode, policy: &BoxPolicy) -> Result<(), PolicyError> {
    validate_policy(network, policy)?;
    if let Some(bad) = policy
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

/// Checks that a box's networking policy is compatible with its network mode. An egress policy is
/// accepted on an [`NetworkMode::OwnIp`] and on a [`NetworkMode::HostNet`] box, both of which carry
/// a network the rules can bound, and rejected only on `NoNet`. An ingress policy is `OwnIp`-only,
/// since the switch's static forwarder is the only ingress surface minimald can apply per box.
///
/// Runs on every launch, so it holds only checks every stored record already passed when it was
/// created. A check added later goes in [`validate_new_policy`], so an upgrade never strands a box
/// that was accepted before it.
///
/// # Errors
///
/// Returns [`PolicyError::EgressRequiresNetwork`] when an egress policy is set on a none box,
/// [`PolicyError::DynamicIngressRequiresOwnIp`] when a dynamic ingress declaration, or
/// [`PolicyError::IngressRequiresOwnIp`] when only a static ingress mapping, is set on anything but
/// an own-address box. Returns the port mapping errors of [`PolicyError`] for a malformed mapping.
/// For a box that accepts egress, returns [`PolicyError::InvalidSubnet`] or
/// [`PolicyError::InvalidDenySubnet`] for an entry that is not a valid CIDR prefix, and
/// [`PolicyError::InvalidDynamicRange`] or [`PolicyError::PrivilegedDynamicRange`] for a bad
/// `dynamic_allowed_range`. Does not validate `dynamic_ingress`, which is accepted on an own-address
/// box and serialized verbatim.
pub fn validate_policy(network: NetworkMode, policy: &BoxPolicy) -> Result<(), PolicyError> {
    if let Some(ingress) = &policy.ingress {
        validate_port_mappings(&ingress.port_mappings)?;
    }
    // A none box has no network to enforce either declaration on.
    if network == NetworkMode::NoNet {
        if policy.egress.is_some() {
            return Err(PolicyError::EgressRequiresNetwork { mode: network });
        }
        if let Some(ingress) = policy.ingress.as_ref().filter(|i| !i.is_empty()) {
            return Err(ingress_requires_own_ip(ingress, network));
        }
        return Ok(());
    }
    // An own-address and a host-address box both carry a network their egress rules can bound,
    // so the syntactic checks run for both.
    if let Some(bad) = policy
        .egress
        .as_ref()
        .and_then(EgressPolicy::first_invalid_subnet)
    {
        return Err(PolicyError::InvalidSubnet {
            cidr: bad.to_owned(),
        });
    }
    if let Some(bad) = policy
        .egress
        .as_ref()
        .and_then(EgressPolicy::first_invalid_deny_subnet)
    {
        return Err(PolicyError::InvalidDenySubnet {
            cidr: bad.to_owned(),
        });
    }
    if network == NetworkMode::OwnIp {
        // A reversed range describes no ports, and a privileged lower bound names a host port the
        // rootless switch cannot publish.
        if let Some((lo, hi)) = policy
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
    // Host-address box: ingress still requires an own address, because the box shares its host's
    // namespace.
    if let Some(ingress) = policy.ingress.as_ref().filter(|i| !i.is_empty()) {
        return Err(ingress_requires_own_ip(ingress, network));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A policy with every field set, written as the daemon stores it in a box record.
    const STORED_POLICY: &str = concat!(
        r#"{"egress":{"allow_subnets":["10.0.0.0/8"],"allow_dns_hosts":["github.com"],"#,
        r#""allow_protocols":["tcp","udp"],"deny_subnets":["10.1.0.0/16"]},"#,
        r#""ingress":{"port_mappings":[{"external_port":8080,"internal_port":80,"proto":"tcp"}],"#,
        r#""dynamic_allowed_range":[9000,9100],"dynamic_ingress":"ask"},"#,
        r#""credentialed_upstream":{"bep":{"steering":"both"},"#,
        r#""store_upstreams":["registry.npmjs.org:443"]},"quic443":"block"}"#,
    );

    #[test]
    fn network_rules_read_and_write_the_same_bytes() {
        let policy: BoxPolicy =
            serde_json_lenient::from_str(STORED_POLICY).expect("the stored policy reads");
        assert_eq!(
            policy.egress.as_ref().and_then(|e| e.deny_subnets.clone()),
            Some(vec!["10.1.0.0/16".to_string()])
        );
        assert_eq!(
            policy.ingress.as_ref().and_then(|i| i.dynamic_ingress),
            Some(DynamicIngress::Ask)
        );
        assert_eq!(policy.quic443, Some(core::bep::Quic443::Block));
        assert_eq!(
            serde_json_lenient::to_string(&policy).expect("the policy writes"),
            STORED_POLICY
        );

        let empty = r#"{"egress":null,"ingress":null}"#;
        let policy: BoxPolicy = serde_json_lenient::from_str(empty).expect("an empty policy reads");
        assert_eq!(policy, BoxPolicy::default());
        assert_eq!(
            serde_json_lenient::to_string(&policy).expect("the policy writes"),
            empty
        );

        assert_eq!(
            serde_json_lenient::to_string(&NetworkMode::HostNet).expect("the mode writes"),
            r#""host_net""#
        );
        assert!(serde_json_lenient::from_str::<BoxPolicy>(r#"{"error":"x"}"#).is_err());
        assert_eq!(
            validate_new_policy(NetworkMode::OwnIp, &policy),
            Ok(()),
            "an empty policy passes the checks"
        );
    }
}
