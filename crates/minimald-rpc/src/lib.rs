//! Wire contract for minimald's oneshot SSH RPCs.
//!
//! This crate holds the protocol surface shared between the minimald server
//! and its clients: the subsystem names, the request/response payload types,
//! and the [`OneshotSshRpc`] trait that pairs them. It deliberately carries no
//! transport or server dependencies (no `russh`, no `tokio`) so that clients
//! — including the test harness and cross-platform integration tests — encode
//! and decode requests through the very same types the server handles.
//!
//! The server-side serving glue lives in the `minimald` crate.

use boxes::SessionId;
use chrono::Utc;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub mod exec;
pub mod taskenv;
pub mod trace;

pub use boxes::{
    BoxAddresses, BoxPolicy, CredentialedUpstream, DynamicIngress, EffectiveBoxPolicy,
    EffectiveEgress, EgressPolicy, IngressPolicy, IpProto, NetworkMode, PortMapping,
};

pub const RPC_SUBSYSTEM_PREFIX: &str = "minimald-v1-";

/// The daemon's grace period between a stop's SIGTERM and its SIGKILL
/// (BOX-013). A client that waits for a stop to land waits this long.
pub const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// The bound on one host probe the daemon makes. A stop waits this long
/// again after its last signal for the entrypoint to be reaped.
pub const HOST_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The message every RPC refusal carries once the daemon has begun its
/// shutdown: a client racing `min stop` matches on it to name the lost race
/// in plain language instead of surfacing the raw RPC chain. Matching keys
/// on this exact text across builds, so changing it is a wire-contract
/// change, not display copy.
pub const SHUTDOWN_REFUSAL: &str = "the daemon is shutting down";

/// Describes a minimal-specific RPC method sent over ssh.
///
/// Oneshot RPCs are not streaming. The trait pairs a subsystem name with its
/// request and response schemas; both the server (which decodes the request
/// and encodes the response) and clients (which do the reverse) implement
/// against this single contract.
pub trait OneshotSshRpc {
    /// The subsystem name used to call for this RPC.
    const NAME: &'static str;
    /// The type schema of the request.
    ///
    /// Bound on `Serialize` exists so that clients (including the test
    /// harness) can encode requests through the same type the handler
    /// decodes them with.
    type Request<'a>: Deserialize<'a> + Serialize;
    /// The type schema of the response.
    ///
    /// Bound on `DeserializeOwned` exists for symmetry with `Request`:
    /// clients decode the same type the handler emitted.
    type Response: Serialize + DeserializeOwned;
}

/// A convinence wrapper to let a response type be able to carry an error.
///
/// On the wire it is untagged: the response itself, or `{"error": "..."}`.
/// It decodes the refusal first: an object with a string `error` field is
/// a refusal, whatever other fields it carries, as a coded refusal does
/// ([`CreateSessionReply`]). No response has a top-level `error` field. A
/// response whose fields are all optional parses from any object, so tried
/// first it would read every refusal as a success (#4279: a refused
/// `StopBox` printed that the box stopped).
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum Errorable<S: std::fmt::Debug + PartialEq> {
    Ok(S),
    Err { error: String },
}

impl<'de, S> Deserialize<'de> for Errorable<S>
where
    S: Deserialize<'de> + std::fmt::Debug + PartialEq,
{
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The refusal's wire form. Other fields beside `error` are read
        /// past.
        #[derive(Deserialize)]
        struct Refusal {
            error: String,
        }

        /// The refusal first, then the response.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire<S> {
            Err(Refusal),
            Ok(S),
        }

        Ok(match Wire::<S>::deserialize(deserializer)? {
            Wire::Err(Refusal { error }) => Self::Err { error },
            Wire::Ok(response) => Self::Ok(response),
        })
    }
}

impl<S: std::fmt::Debug + PartialEq> Errorable<S> {
    pub fn unwrap(self) -> S {
        match self {
            Self::Ok(s) => s,
            Errorable::Err { error } => panic!("unwrap of error value: {error}"),
        }
    }

    pub fn ok(self) -> Option<S> {
        match self {
            Self::Ok(s) => Some(s),
            Errorable::Err { .. } => None,
        }
    }
    pub fn err(self) -> Option<String> {
        match self {
            Self::Ok(_) => None,
            Errorable::Err { error } => Some(error),
        }
    }
}

impl<T: std::fmt::Debug + PartialEq, E: ToString> From<Result<T, E>> for Errorable<T> {
    fn from(value: Result<T, E>) -> Self {
        match value {
            Err(e) => Self::Err {
                error: e.to_string(),
            },
            Ok(t) => Self::Ok(t),
        }
    }
}

/// An RPC to get the version of minimald.
pub struct GetVersion;

/// The response to the [`GetVersion`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetVersionResponse {
    pub version: String,
    pub long_version: String,
    pub stdlib_version: String,
    /// The version of the expansion the daemon applies to a box spec, as
    /// [`expander_version`] forms it (BOX-074). `None` from a daemon that
    /// predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expander_version: Option<String>,
}

/// The expander version of a build: the Box Spec shape version and the
/// projection version, joined by a dot (BOX-074). The client and the
/// daemon each pass their own `mfile` constants, so two builds that
/// expand and project a spec the same way report the same version.
#[must_use]
pub fn expander_version(spec_version: u32, projection_version: i64) -> String {
    format!("{spec_version}.{projection_version}")
}

/// What the client prints when its expander version differs from the
/// daemon's (BOX-074), or `None` when the two match. `daemon` is `None`
/// when the daemon reports no expander version. The create goes ahead:
/// the daemon's digest comparison and admission check are the checks
/// that refuse it.
#[must_use]
pub fn expander_skew_message(cli: &str, daemon: Option<&str>) -> Option<String> {
    let first = match daemon {
        Some(daemon) if daemon == cli => return None,
        Some(daemon) => format!(
            "This `min` uses minimal.toml expansion version {cli}, \
             and minimald uses expansion version {daemon}."
        ),
        None => format!(
            "This `min` uses minimal.toml expansion version {cli}, \
             and minimald does not report its expansion version."
        ),
    };
    Some(format!(
        "{first} The command continues. minimald refuses to create the box \
         if it reads the box settings differently from this `min`."
    ))
}

impl OneshotSshRpc for GetVersion {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetVersion");
    type Request<'a> = ();
    type Response = GetVersionResponse;
}

/// Set to a non-empty value to downgrade the version gate to a warning.
/// Escape hatch for deliberate skew (bisecting a daemon regression against a
/// known-good CLI); named in [`version_skew_message`] so anyone who hits the
/// gate finds it.
pub const SKEW_OVERRIDE_VAR: &str = "MINIMAL_ALLOW_VERSION_SKEW";

/// How [`version_skew_message`] names a daemon whose reply carried no
/// `daemon_version` at all.
///
/// Every RPC that the gated paths piggyback on reports the daemon's build
/// (see [`CreateSessionResponse::daemon_version`]). A reply without one comes
/// from a daemon built before that field existed — which is itself proof that
/// it is not this build, so it is a skew, not an unknown.
pub const UNVERSIONED_DAEMON: &str = "an older build that does not report its version";

/// The operator-facing account of a CLI/daemon version skew, or `None` when
/// the two builds match.
///
/// Lives in the wire crate because *both* ends produce it: the client when a
/// reply reports a build it did not expect, and the daemon when it refuses a
/// create whose [`CreateSessionRequest::must_match_version`] does not name it.
/// One definition means the operator reads the same sentence whichever side
/// caught the skew. Neither end knows the host's name here, so the steps name
/// `min host list` and a `<host>` placeholder.
#[must_use]
pub fn version_skew_message(cli: &str, daemon: &str) -> Option<String> {
    (cli != daemon).then(|| {
        format!(
            "{} {} Then run this command again. \
             Set {SKEW_OVERRIDE_VAR}=1 to continue anyway.",
            version_skew_lead(cli, daemon, None),
            version_skew_stop_steps(None),
        )
    })
}

/// How [`older_client_skew_message`] names the client's build, which the
/// request does not carry.
pub const OLDER_CLIENT: &str = "an older build";

/// The daemon's refusal of a request only a `min` of an older build sends,
/// such as a task run from before T43 ([`exec::ExecParseError::OlderClient`]).
/// The daemon is `daemon`. The skew override does not apply: the daemon no
/// longer serves the request, so the text leaves the override out. The
/// stop steps are left out too: a restart can start the same daemon, and
/// only a `min` of the daemon's build can send the request this daemon
/// serves. No `min` command updates `min` itself, so the text names none.
#[must_use]
pub fn older_client_skew_message(daemon: &str) -> String {
    format!(
        "{} This minimald no longer serves the request this min sent. \
         Only a min of build {daemon} can run this command.",
        version_skew_lead(OLDER_CLIENT, daemon, None),
    )
}

/// The sentences every version-skew refusal opens with: the two builds, and
/// why a pair of them is refused. `host` is the host's name as
/// `min host list` prints it, when the caller knows it.
#[must_use]
pub fn version_skew_lead(cli: &str, daemon: &str, host: Option<&str>) -> String {
    let daemon_is = match host {
        Some(host) => format!("the minimald on {host} is {daemon}"),
        None => format!("the running minimald is {daemon}"),
    };
    format!(
        "This min is {cli}, and {daemon_is}. \
         The two work together only when they come from the same build. \
         A command run across two builds can fail partway through and remove \
         what it created."
    )
}

/// The steps that put the daemon on `host` on the new build, for a
/// version-skew refusal. `None` names `min host list` and a `<host>`
/// placeholder. `min host stop` stops each running box before the daemon
/// (BCLI-049), so the steps say that the stop ends the boxes. The daemon
/// can stay up: a box did not stop, or a daemon of an older release, which
/// cannot list its boxes, refused while boxes run on it. `--force` is the
/// step for both.
#[must_use]
pub fn version_skew_stop_steps(host: Option<&str>) -> String {
    match host {
        Some(host) => format!(
            "Run `min host stop {host}` to stop each running box on {host} and then its daemon. \
             If the daemon does not stop, run `min host stop {host} --force`, which force-stops \
             each box and then the daemon."
        ),
        None => "Run `min host list` to find the host. \
                 Run `min host stop <host>` to stop each running box on that host and then its daemon. \
                 If the daemon does not stop, run `min host stop <host> --force`, which \
                 force-stops each box and then the daemon."
            .to_string(),
    }
}

/// How a user-namespace refusal opens (NET-143): the daemon formats a
/// create refused on the host's user-namespace verdict as this lead, the
/// cause (`sandbox::UsernsRestriction::cause`) closing the parenthesis,
/// and the cause's remedy for the daemon on a second line. Clients print
/// the daemon's text verbatim, as they do every create refusal, so nothing
/// on their side matches on the lead. Only the lead lives here: the cause
/// and remedy texts are `sandbox`'s, where the restriction is diagnosed
/// and both binaries that probe it already look.
pub const USER_NAMESPACE_REFUSAL_LEAD: &str =
    "this machine blocks the private sandbox every box runs in (";

/// An RPC to list sessions managed by this minimald.
pub struct ListSessions;

/// Describes how many times a bell fired, as well as when it last fired.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bell {
    pub count: usize,
    pub last: chrono::DateTime<Utc>,
}

/// Describes a terminal title
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Title {
    pub value: String,
    pub updated_at: chrono::DateTime<Utc>,
}

/// Describes attributes about a running session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunningSessionAttrs {
    pub last_stdout: Option<chrono::DateTime<Utc>>,
    pub last_stdin: Option<chrono::DateTime<Utc>>,
    pub title: Option<Title>,
    pub audible_bell: Option<Bell>,
    pub visual_bell: Option<Bell>,
}

/// The per-box egress enforcement state a host-address session's verdict
/// runs under (NET-079), spelled `per_box` when the session's own launch
/// placed its box in a classifier leaf of the host's cgroup tree and `none`
/// when it did not and the box runs with the host's address and no verdict
/// of its own.
///
/// The type is defined in the `boxes` crate — beside the
/// [`Record`](boxes::Record) field that carries a box's own launch
/// outcome, a session-plane type this crate already depends on — and
/// re-exported here so the paths this crate's clients spell stay what they
/// were: the listing's [`ListSessionsEntry::host_ip_enforcement`] answers in
/// it, and the stringly surfaces carry its machine spelling.
pub use boxes::HostIpEnforcement;

/// An entry in the ListSessions response.
///
/// `project_path` and `status` mirror the fields of the same name on the
/// session [`Record`](boxes::Record). They let a client resolve "which
/// session was built from this directory" and render a state glyph in a
/// picker without a follow-up `GetSessionRecord` round-trip per session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListSessionsEntry {
    pub id: SessionId,
    pub name: Option<String>,
    /// The absolute host path the session was built from. `None` on responses
    /// from daemons that predate this field — clients treat such entries as
    /// not matching the cwd but still listable/pickable. Always `Some` from a
    /// current daemon, since [`Record`](boxes::Record) requires the path.
    #[serde(default)]
    pub project_path: Option<paths::HostAbsPath>,
    /// The session's lifecycle status, used to render a state glyph in the
    /// interactive picker. Defaults to `Active` for daemons that predate the
    /// field so an older server still deserializes cleanly.
    #[serde(default)]
    pub status: boxes::BoxState,
    /// Git context for the project path, probed by the client at list time
    /// (the daemon cannot probe it: on macOS it runs in the minvmd guest,
    /// where the host's project paths do not exist and git is not on PATH).
    /// `None` on responses from daemons that predate this field, and
    /// whenever the client-side probe fails: not a repo, no git binary, or
    /// a timeout. Boxed so the (usually `None`) field stays small in the
    /// enums that wrap [`ListSessionsEntry`].
    #[serde(default)]
    pub git: Option<Box<GitInfo>>,
    pub attrs: Option<RunningSessionAttrs>,
    /// The per-box egress enforcement the session's box actually runs under
    /// (NET-079): [`HostIpEnforcement::PerBox`] when the box's own launch
    /// placed it in a classifier leaf of the host's tree,
    /// [`HostIpEnforcement::None`] when it did not and the box runs with the
    /// host's address and no verdict of its own. The box's own launch record,
    /// lowered to `none` by the daemon's one classifier fact when the host
    /// can no longer decide per box and never raised above it — so a box
    /// launched unenforced stays `none` for its life, whatever a later launch
    /// of another box decided — and the fact alone only while the session's
    /// box has not launched yet, the same state the create response answers
    /// over. `None` for a session that is not host-address (its verdict is
    /// decided on address leases, never on the host's cgroup tree), for a
    /// host-address box the classifier refused, whose launch said the
    /// refusal, and when the record could not be read back — defaulted so an
    /// entry from an older daemon still decodes, with the same silence the
    /// other surfaces read as "not a host-address session".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip_enforcement: Option<HostIpEnforcement>,
    /// The declared ingress ports this box yields because another box at the
    /// same shared loopback address holds them (NET-129, first-come), one
    /// entry per port naming the holding box: the same registry read
    /// [`BoxRuntimeFacts::shared_port_collisions`] answers from, so a
    /// listing and the policy view cannot disagree. Serde-defaulted, so an
    /// entry from a daemon that predates the field decodes as empty, and
    /// omitted when empty, so the common entry is unchanged on the wire.
    /// Neither this entry nor [`ListSessionsResponse`] is
    /// `deny_unknown_fields`, so a client that predates the field ignores a
    /// populated list rather than refusing the listing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_port_collisions: Vec<SharedPortCollision>,
}

/// The git state of a session's project path, probed by the client on the
/// host filesystem as of the last [`ListSessions`] response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitInfo {
    /// `git rev-parse --abbrev-ref HEAD` — the branch name, or `HEAD` when
    /// detached.
    pub branch: String,
    /// `git rev-parse --show-toplevel` — the working-tree root. For a
    /// linked worktree this is the worktree's root, not the main repo's.
    /// On the host's own filesystem.
    pub repo_root: String,
    /// The checkout is a linked worktree (or submodule): its git directory
    /// lives outside `<toplevel>/.git`.
    pub is_worktree: bool,
}

/// Resources shared by every session managed by a minimald instance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourcePool {
    pub cpu_cores: u32,
    pub memory_bytes: u64,
}

/// The response to the [`ListSessions`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListSessionsResponse {
    /// Host capacity shared by all sessions. Optional for compatibility
    /// with minimald versions that predate resource-pool reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_pool: Option<ResourcePool>,
    pub sessions: Vec<ListSessionsEntry>,
    /// The build this daemon runs, so a client can assert the pair matches
    /// without spending a round trip on [`GetVersion`]. `None` from a daemon
    /// that predates the field — see [`UNVERSIONED_DAEMON`] for why that is a
    /// skew rather than an unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    /// The id this daemon process took when it started. A restarted daemon
    /// reports a new one. `None` from a daemon that predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_epoch: Option<String>,
    /// Why `<name>.local.min.internal` hostnames will not route, when they
    /// will not. `None` means the daemon brought its host-side proxy up, or
    /// predates this field.
    ///
    /// The daemon keeps serving when the proxy fails to come up — sessions
    /// still activate and exec still works — so nothing else in this response
    /// betrays the loss. Without this the only trace is a `warn!` in the
    /// daemon log, and the user is at a terminal watching curl fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname_routing_unavailable: Option<String>,
    /// The port the host-side hostname proxy is serving on, so a client can
    /// tell a user where `<name>.min.internal` resolves from. The daemon
    /// listens on the port it was configured with, the documented default
    /// when it was not given one and that one was free, or on an
    /// OS-selected free port when the default was busy — which is why the
    /// port has to travel instead of staying a constant. `None` from a
    /// daemon that predates the field, or while the proxy has not come up
    /// yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname_proxy_port: Option<u16>,
    /// The UDP port the box-zone answerer is serving on, beside
    /// [`Self::hostname_proxy_port`] — where the host's resolver is pointed
    /// to answer `*.min.internal`. Carries the same configured / default /
    /// selected story that field does. `None` from a daemon that predates
    /// the field, or while the answerer has not come up yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_answerer_port: Option<u16>,
    /// Whether this daemon's box-zone answerer is bound in its own namespace
    /// — the one fact about the name surfaces this daemon can know (NET-018):
    /// with it the zone *can* be answered natively, without it the hostname
    /// proxy is the only surface that answers at all.
    ///
    /// It says no more than that, on purpose. The daemon probes nothing
    /// beyond itself for this field: the reserved range's presence on the
    /// loopback *it* sits on is the guest's on a VM-backed host, where it
    /// always reads present, so it is the wrong fact rather than an
    /// incomplete one; and whether the *host's* resolver is pointed at
    /// [`Self::zone_answerer_port`] is not a thing a daemon inside the guest
    /// can see at all. The client decides which surface is live from this
    /// fact plus the two it reads on the host itself (the resolver hook, the
    /// range on the host's own loopback), so no verb ever prints this field
    /// as the surface on a host whose resolver it cannot speak for.
    ///
    /// `false` is the default, so a daemon that predates the field reports
    /// the read that changes nothing: an older daemon's silence is not
    /// evidence its answerer serves, and a client that assumed it would name
    /// native DNS on a host that may not have one.
    #[serde(default)]
    pub answerer_bound: bool,
    /// Each listed box's network facts, keyed by its id (T110): the host
    /// loopback address its ports answer at and its effective egress
    /// posture. A box the daemon has no fact for is absent from the map,
    /// or carries `None` in the field it cannot fill. Serde-defaulted, so
    /// a reply from a daemon that predates the map reads as every box
    /// unreported, and omitted when empty, so the common reply from such
    /// a daemon is unchanged on the wire.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub box_networks: std::collections::BTreeMap<SessionId, BoxNetworkFacts>,
}

/// What a listing reports about one box's network (T110): where its ports
/// answer on the host and what its egress is held to. Both fields are
/// serde-defaulted and omitted when `None`, so a field this daemon could
/// not fill reads as unreported rather than as an invented value.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxNetworkFacts {
    /// The host loopback address the box's ports answer at: its own
    /// reserved-range address (NET-010), `127.0.0.1` where the range is
    /// absent, or the node's address for a host-address box. `None` while
    /// the box publishes nowhere, such as before its first launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loopback_address: Option<std::net::Ipv4Addr>,
    /// The egress posture the box is held to, from the same resolution
    /// `GetEffectiveSessionPolicy` answers. `None` when the daemon could
    /// not read the box's record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_posture: Option<EgressPosture>,
    /// Whether [`Self::loopback_address`] is the `127.0.0.1` fallback an
    /// own-address or `none` box takes where the reserved range is absent.
    /// `Some(false)` for a host-address box, whose node address can also be
    /// `127.0.0.1`. The client cannot tell those two apart without it.
    /// `None` when the box reports no address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_fallback: Option<bool>,
}

/// A box's effective egress, named as one posture (T110): the summary
/// `min session policy` prints for it. The client owns the printed words.
/// This is the machine spelling.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EgressPosture {
    /// No `egress` section, resolved to deny everything (NET-074).
    DenyAllDefault,
    /// No `egress` section, resolved to allow everything: the opt-out
    /// (NET-077), or a box without an address of its own.
    AllowAllDefault,
    /// A declared section that admits nothing (NET-075).
    DenyAll,
    /// A declared section with rules of its own.
    DeclaredRules,
    /// A `none` box: it has no network, so no egress posture applies.
    NoNetwork,
}

impl EgressPosture {
    /// The posture of `egress`, the effective egress the gate enforces,
    /// for a box in `network` mode. A `none` box has no network, whatever
    /// its egress resolves to, as `min session policy` says for it.
    #[must_use]
    pub fn of(egress: &boxes::EffectiveEgress, network: boxes::NetworkMode) -> Self {
        if network == boxes::NetworkMode::NoNet {
            return Self::NoNetwork;
        }
        match egress {
            boxes::EffectiveEgress::DenyAll => Self::DenyAllDefault,
            boxes::EffectiveEgress::AllowAll => Self::AllowAllDefault,
            boxes::EffectiveEgress::Declared(section) if section.admits_nothing() => Self::DenyAll,
            boxes::EffectiveEgress::Declared(_) => Self::DeclaredRules,
        }
    }
}

impl OneshotSshRpc for ListSessions {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ListSessions");
    type Request<'a> = ();
    type Response = ListSessionsResponse;
}

/// An RPC to read the session record for a session corresponding to the request.
pub struct GetSessionRecord;

/// The request for a [`GetSessionRecord`] RPC.
///
/// Serialized examples:
///
///  * `{"name": "my-session"}`
///  * `{"id": "<some-uuid>"}`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GetSessionRecordRequest {
    Name(String),
    Id(SessionId),
}

/// The response for a [`GetSessionRecord`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetSessionRecordResponse {
    pub record: Option<boxes::Record>,
    /// The build this daemon runs, so a client can assert the pair matches
    /// without spending a round trip on [`GetVersion`]. `None` from a daemon
    /// that predates the field — see [`UNVERSIONED_DAEMON`] for why that is a
    /// skew rather than an unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
}

impl OneshotSshRpc for GetSessionRecord {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetSessionRecord");
    type Request<'a> = GetSessionRecordRequest;
    type Response = GetSessionRecordResponse;
}

/// An RPC to snapshot a session's terminal screen without attaching.
pub struct GetSessionScreen;

/// A single terminal cell.
///
/// Colors are strings so the wire contract stays free of any terminal
/// library's color type: an ANSI-256 palette index is `"idx:<n>"` and a
/// truecolor value is `"#rrggbb"`. `None` is the terminal default.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenCell {
    pub ch: char,
    pub fg: Option<String>,
    pub bg: Option<String>,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub reverse: bool,
}

/// A row of terminal cells.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenRow {
    pub cells: Vec<ScreenCell>,
}

/// The terminal screen snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenSnapshot {
    pub rows: u16,
    pub cols: u16,
    pub cursor_row: Option<u16>,
    pub cursor_col: Option<u16>,
    pub lines: Vec<ScreenRow>,
}

impl OneshotSshRpc for GetSessionScreen {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetSessionScreen");
    type Request<'a> = SessionId;
    type Response = Errorable<ScreenSnapshot>;
}

/// An RPC to create a new session.
///
/// Allocates the session's record and brings its actor up; the
/// session exists but has no loadout yet. The client follows up with
/// [`ConfigureLoadout`] once the daemon-side workspace holds the
/// project files the composer reads — nothing here composes, so a
/// caller that only needs a session (sftp / exec / session-recovery)
/// can stop after this RPC.
pub struct CreateSession;

/// Session configuration that lives outside the composable
/// [`WireContribution`] — the user-supplied `name`, the project
/// path the session is built from, the network isolation mode, the
/// per-session networking policy, and free-form attrs.
///
/// `username` is deliberately *not* here: it comes from the SSH
/// connection context on the daemon side, never from the caller.
/// `id` and `status` are also out: id is allocated by the store,
/// status is managed by the manager actor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxConfig {
    /// User-supplied name. `None` is anonymous; the daemon may render
    /// a short display name (e.g. `<user>-<project>-<uuid-suffix>`).
    pub name: Option<String>,
    /// Absolute host path the session is built from. Names a location
    /// on the *client's* filesystem — the daemon uses it only for
    /// display and audit. Project files reach the daemon-side
    /// workspace out-of-band via the `WorkspaceFilesTarZst` SFTP-shaped
    /// upload after `CreateSession` returns, before `ConfigureLoadout`
    /// composes against them.
    pub project_path: paths::HostAbsPath,
    /// Network isolation mode.
    #[serde(default)]
    pub network: NetworkMode,
    /// Per-session networking policy (egress + ingress).
    #[serde(default)]
    pub policy: BoxPolicy,
    /// The addresses the VM host daemon handed this box's registration
    /// (T66), when the activating client registered one: its switch
    /// address, which the in-VM daemon attaches with instead of drawing
    /// its own, and its published loopback address. `None` for every other
    /// activation — a host that is not minvmd-backed, a box that is not
    /// own-address — and the daemon then attaches exactly as it always
    /// has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub box_addresses: Option<BoxAddresses>,
    /// The task addresses the same registration handed (NET-138): the
    /// switch addresses the box's task runs attach at, each filed on the
    /// host under the box's own row. Empty for every activation that
    /// handed no box addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_addresses: Vec<std::net::Ipv4Addr>,
    /// The box id the same registration handed back
    /// ([`boxes::Record::box_id`]): the id the host's row of the box
    /// holds. `None` for every activation that handed no box addresses.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "boxes::box_id_hex::option"
    )]
    pub box_id: Option<BoxId>,
    /// Whether the session runs the lifecycle hooks composed into it.
    /// Cleared by `min session activate --no-hooks`, and persisted onto
    /// the session record so the later attach/detach/destroy
    /// transitions — which run from processes that never saw the
    /// activating command — honour the same choice. Defaults to `true`
    /// so a client that predates the field gets hooks, not silence.
    #[serde(default = "default_hooks_enabled")]
    pub hooks_enabled: bool,
    /// Whether the box ends with the one `min task run` it is created for
    /// (NET-131): set by every task run, and persisted onto the
    /// record as [`boxes::Record::ends_with_run`] by the create itself, so
    /// a daemon restart at any point after the create destroys the box
    /// rather than resuming it. Defaults to `false`, which is every other
    /// create and every client that predates the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ends_with_run: bool,
    /// Free-form attributes (typed by the caller), persisted onto the
    /// session's record. The daemon writes none of its own: NET-079's
    /// per-box enforcement is a daemon-owned launch record, carried on the
    /// session record's own `host_ip_enforcement` field — written only by
    /// the box's launch, never by a create — and displayed as that record
    /// lowered by the host's current fact, so it is never a client attr.
    /// A client supplying the daemon's own `host_ip_enforcement` key has it
    /// stripped unconditionally, whatever the session's network mode — the
    /// state is the host's verdict, never a caller's assertion.
    #[serde(default)]
    pub attrs: std::collections::BTreeMap<String, String>,
    /// The sealed value of each of the box's GitHub grants (BEP-007), as
    /// the creating client minted them for [`Self::box_id`]. The daemon
    /// copies them into the box's record, and every launch places each one
    /// in its grant's environment variable. Empty for a box with no grant.
    /// A daemon that predates the field ignores it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sealed_deliveries: Vec<boxes::SealedDelivery>,
    /// The Box Egress Proxy's root certificate, PEM-encoded, as the client
    /// read it from the proxy's published identity, for a box with a grant
    /// the proxy serves. The daemon checks it against the published root,
    /// and adds it to the stored spec's `infrastructure_cas` when the box
    /// takes the proxy's interception. `None` for a box with no such grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_certificate: Option<String>,
    /// The CAs of the client configuration (user and organization
    /// `config.toml`), each in canonical PEM: the CAs the Box Host's own
    /// trust store may take for the box's fetches. Outside the spec and its
    /// projection. A project or a loadout never adds to it, since every box
    /// on the host shares that store. Empty when the client configuration
    /// names none. A daemon that predates the field ignores it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_trusted_cas: Vec<String>,
    /// The client verb that asked for the box. The daemon admits a spec
    /// only when its attributes fit the verb: a session start has a
    /// terminal, on which it runs its login shell or a command, a task run
    /// has no terminal and runs a command until it completes. The daemon stamps the record's Box Type
    /// from the verb only for a create whose spec names no type, or that
    /// carries no spec. A client that predates the field sends none, and
    /// the box is a session.
    #[serde(default)]
    pub creating_verb: CreatingVerb,
    /// The root of the project the box comes from: the directory that
    /// holds the project's `minimal.toml`, which can be a parent of
    /// [`Self::project_path`]. `None` from a client that predates the
    /// field. The daemon then records `project_path` as the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root: Option<paths::HostAbsPath>,
    /// The project name the client read (BOX-214): `[project] name` where
    /// the project declares it, else the project root directory's name
    /// converted to a DNS label. The daemon names a box that has no
    /// requested name from it, and refuses one that is not a DNS label.
    /// `None` from a client that predates the field. The daemon then takes
    /// the name of [`Self::project_root`]'s directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    /// The name a `host_ip` grant box registered under with the VM host
    /// daemon, when that is not the name the daemon gives the box. A fresh
    /// instance registers under a creation key of its own, because the
    /// daemon names it `<base>-<n>` only after the registration. The
    /// daemon's id mint asks by this name. `None` for every other box, and
    /// from a client that predates the field: the mint then asks by the
    /// box's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip_registration: Option<String>,
}

/// The [`BoxConfig::attrs`] key that carries the client's projection
/// digest of the spec it sends: the base64url SHA-256 of the spec's
/// Gatehouse §6.3.2 projection (BOX-071). The daemon stores it in the
/// box's record under the same key, beside its own digest under
/// [`DAEMON_PROJECTION_DIGEST_ATTR`]. A client that predates the key
/// sends none, and the record then holds the daemon's digest alone.
pub const CLIENT_PROJECTION_DIGEST_ATTR: &str = "projection_digest.client";

/// The record `attrs` key under which the daemon stores the digest it
/// recomputed from the spec it received (BOX-071). Daemon-owned: a
/// client that sends this key has it stripped at creation.
pub const DAEMON_PROJECTION_DIGEST_ATTR: &str = "projection_digest.daemon";

impl BoxConfig {
    /// The projection digest the client computed for the spec it sends,
    /// [`CLIENT_PROJECTION_DIGEST_ATTR`] (BOX-071). `None` when the client
    /// sent none.
    #[must_use]
    pub fn client_projection_digest(&self) -> Option<&str> {
        self.attrs
            .get(CLIENT_PROJECTION_DIGEST_ATTR)
            .map(String::as_str)
    }

    /// Sets the projection digest the client computed for the spec it
    /// sends (BOX-071).
    pub fn set_client_projection_digest(&mut self, digest: impl Into<String>) {
        self.attrs
            .insert(CLIENT_PROJECTION_DIGEST_ATTR.to_owned(), digest.into());
    }
}

/// The client verb that asked for a box ([`BoxConfig::creating_verb`]).
/// A closed set: a value outside it does not deserialize, so a new verb
/// would break an older daemon's decode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreatingVerb {
    /// `min session activate`, or the dashboard's create.
    #[default]
    Session,
    /// `min task run`.
    Task,
}

/// Serde default for [`BoxConfig::hooks_enabled`]. See
/// [`boxes::Record::hooks_enabled`] for why this cannot be a bare
/// `#[serde(default)]`.
fn default_hooks_enabled() -> bool {
    true
}

/// A box's identity ([`boxes::BoxId`]): the one id type every request and
/// reply names a box by, the same type as [`SessionId`]. Defined beside the
/// record that is keyed on it, and re-exported under the path its clients
/// spell. A session reply spells it in the hyphenated form. The VM host's
/// box control wire spells it as 32 hex digits, through
/// [`boxes::box_id_hex`] on each of its fields. Both are the bytes each
/// reply carried before the two id types merged.
pub use boxes::BoxId;

/// What a successful registration hands back: the allocated addresses —
/// the pair [`BoxAddresses`] has always carried — and the box id the
/// published row now holds ([`BoxId`]): the one the host minted for this
/// creation. A registration carries no id; this reply is where the client
/// learns its box's.
///
/// The id travels beside the addresses because both belong to the same
/// fact — this is the box the host just published — so the client records
/// the id it is handed, and the client's record, the sealed member's
/// claims and the proxy's attachment name the box by the same id. A
/// re-registration is a new creation and is handed a new id.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisteredBox {
    /// The box's address on the switch ([`BoxAddresses::switch_address`]).
    pub switch_address: std::net::Ipv4Addr,
    /// The box's published loopback address
    /// ([`BoxAddresses::loopback_address`]).
    pub loopback_address: std::net::Ipv4Addr,
    /// The box id the published row holds: the box's own UUIDv7, handed
    /// back to the registering client.
    #[serde(with = "boxes::box_id_hex")]
    pub box_id: BoxId,
    /// The task addresses filed with the box ([`RegisterBoxRequest::task_slots`]):
    /// one switch address per task slot, each a row of its own carrying
    /// the box's id and egress. Empty from a host that predates them, or
    /// for a registration that asked for none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_addresses: Vec<std::net::Ipv4Addr>,
}

/// How many task addresses an activation registers with its box: the
/// number of task runs (`min run` from inside the box, or a task run over
/// exec) one session holds an address for at once. Task runs are
/// interactive, so concurrency beyond a handful is rare, and the cost is
/// four addresses of a hand-out run of thousands on the default switch
/// (126 on a carved /24) — small enough that every own-address box can
/// pay it up front rather than draw inside the VM.
pub const TASK_SLOTS_PER_BOX: u8 = 4;

/// The wire types of the VM host daemon's box control socket (T66): the
/// one door a client has to the host-side box table (NET-138).
///
/// On a minvmd-backed host, `min session activate` opens this socket — a
/// UDS beside the daemon's ssh socket in the host's state dir — writes
/// one [`BoxControlRequest`] line of JSON — a registration when the box is
/// created, a withdrawal when the session that registered it is destroyed
/// or its activation fails — and reads one [`BoxControlReply`] line back.
/// Nothing else crosses it: the session RPCs are the daemon crate's
/// HTTP-shaped socket, and the box's switch and loopback addresses come
/// from here so the daemon's create request can carry them (see
/// [`BoxConfig`]).
///
/// These types live here rather than in `minvmd` because both ends depend
/// on this crate — the activating client and the host daemon — and the
/// protocol must not drift between them.
///
/// A box's identity is its [`BoxId`]: minted once per box by the host-side
/// creator outside the VM — never carried on the registration the client
/// sends — and handed back on the reply, so the client, the published row
/// and the proxy's attachment all name the box by one id.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisterBoxRequest {
    /// The box's name — the session name the following create request
    /// carries, so the host-side row and the session identify the same box.
    /// A box's id on the host is its name.
    pub name: String,
    /// The external ports the box's ingress rules admit, as the client
    /// expanded them. The host row holds the expanded ports rather than the
    /// rules so the rule grammar stays the client's: the attaching side
    /// reaches ports without re-parsing declarations.
    #[serde(default)]
    pub ingress_ports: Vec<u16>,
    /// The box's egress policy, as the client expanded it. Absent means the
    /// allow-all default — the same meaning the create request's policy
    /// carries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<EgressPolicy>,
    /// The box's declaration of a credentialed upstream (NET-134), carried
    /// from the session's policy: `Some` marks the Box Egress Proxy's
    /// listener as the box's infrastructure — the one destination its
    /// egress rules never decide — and `None`, the default, is no lane: the
    /// row the host publishes refuses the box's frames to the proxy's
    /// address under the box-to-host default-deny. The minimum of the proxy
    /// document's field schema; a client that predates the field declares
    /// nothing, exactly as one that never asked for a lane does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentialed_upstream: Option<CredentialedUpstream>,
    /// The box's dynamic-ingress stance (NET-045), from the same create
    /// inputs the session record holds: the stance half of the grant the
    /// host-side row holds a runtime port report against — a report under
    /// `allow` records in range, one under `ask` records what the attached
    /// human answered yes to, and `deny`, the stance an absent declaration
    /// carries, admits nothing. The host decides; the guest only reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_ingress: Option<DynamicIngress>,
    /// The range the stance admits runtime ports in, inclusive at both
    /// ends — the grant's range half. `None` permits nothing even under an
    /// `allow` stance, the same meaning the create request's absent range
    /// carries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_allowed_range: Option<(u16, u16)>,
    /// Whether the registration is held as a lease until its client
    /// commits it. With `hold`, the daemon writes the reply and keeps the
    /// connection open: the client writes one `commit` line once its
    /// session is active, and a close or an error before that line
    /// withdraws the row, so an activation that dies between registering
    /// and committing leaves no row holding its name. A `host_ip`
    /// registration has no row and is held the same way: a close before
    /// the commit withdraws its registration name, unless a box is already
    /// admitted under its id. A client that omits
    /// the field, or a daemon that predates it, keeps the one-shot
    /// registration: one line each way, and the row lives until its
    /// creator withdraws it.
    #[serde(default)]
    pub hold: bool,
    /// How many task addresses to register with the box (NET-138): the
    /// host draws one switch address per slot and files each as a row
    /// carrying the box's id and egress, withdrawn with the box. Zero —
    /// the default, and what a client that predates the field sends —
    /// registers none.
    #[serde(default)]
    pub task_slots: u8,
    /// Whether the box is a `host_ip` box (BEP-082). The host mints a box
    /// id for it and allocates no address: it has no row in the address
    /// table, and the reply is [`BoxControlReply::BoxIdMinted`]. `false`,
    /// the default and what a client that predates the field sends, is an
    /// own-address registration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_ip: bool,
    /// Whether the row stays when no relay carries it (NET-169): a
    /// host-address box's build row has no box attached to it between
    /// builds, so the box's retirement withdraws it instead of the detach
    /// grace.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stays_detached: bool,
}

/// What the build of one spec hash may reach (NET-167, NET-168): one entry of
/// a box's [`BuildGrantTable`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildGrant {
    /// The declared source URLs, each in the form it is fetched in.
    pub sources: Vec<String>,
    /// The build steps get open internet. Otherwise only the source fetch
    /// runs on a network.
    pub internet: bool,
}

/// A box's build grant table, by spec hash in hex (NET-165). `min` makes it at
/// the box's creation, from the commits the box's spec pinned.
pub type BuildGrantTable = std::collections::BTreeMap<String, BuildGrant>;

/// What a build grant never reaches (NET-167, NET-168): the private ranges of
/// RFC 1918, where a person's own network sits, the shared address space
/// the switch's subnet, its box leases and its host alias are carved from,
/// and link-local space, with their IPv6 counterparts, the IPv4-mapped form
/// of each IPv4 range and the NAT64 prefixes. The resolver stays reachable:
/// a box's own resolution is admitted ahead of its deny rules.
pub const BUILD_BOX_INTERNET_DENY: [&str; 15] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    // The same ranges in IPv6: unique local, link-local and loopback.
    "fc00::/7",
    "fe80::/10",
    "::1/128",
    // The IPv4 ranges above in their IPv4-mapped form.
    "::ffff:10.0.0.0/104",
    "::ffff:172.16.0.0/108",
    "::ffff:192.168.0.0/112",
    "::ffff:100.64.0.0/106",
    "::ffff:169.254.0.0/112",
    // The NAT64 prefixes, which embed an IPv4 address.
    "64:ff9b::/96",
    "64:ff9b:1::/48",
];

/// The egress of a build box reaching `hosts`, or the public internet
/// (NET-167, NET-168).
///
/// The internet branch, `0.0.0.0/0` less [`BUILD_BOX_INTERNET_DENY`], is an
/// interim (design §7.1 and §8): it lasts until per-package host lists
/// replace it (design §12 item 15), and then a build that declares `needs`
/// gets its package's listed hosts instead. The flip is tracked in
/// [gominimal/arch#158](https://github.com/gominimal/arch/issues/158).
#[must_use]
pub fn build_box_egress(
    hosts: &std::collections::BTreeSet<String>,
    internet: bool,
) -> EgressPolicy {
    let deny = Some(
        BUILD_BOX_INTERNET_DENY
            .iter()
            .map(ToString::to_string)
            .collect(),
    );
    if internet {
        return EgressPolicy {
            allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            allow_dns_hosts: Some(Vec::new()),
            allow_protocols: None,
            deny_subnets: deny,
        };
    }
    // A host that is a literal address is that one address, under the same
    // deny list, and never a name to resolve.
    let (addresses, names): (Vec<&String>, Vec<&String>) = hosts
        .iter()
        .partition(|host| literal_address(host).is_some());
    EgressPolicy {
        allow_subnets: Some(
            addresses
                .into_iter()
                .filter_map(|host| literal_address(host))
                .map(|address| match address {
                    std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                    std::net::IpAddr::V6(v6) => format!("{v6}/128"),
                })
                .collect(),
        ),
        allow_dns_hosts: Some(names.into_iter().cloned().collect()),
        allow_protocols: None,
        deny_subnets: deny,
    }
}

/// The address `host` names when it is a literal address, as a URL's host
/// writes it: an IPv6 address in brackets.
fn literal_address(host: &str) -> Option<std::net::IpAddr> {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
        .parse()
        .ok()
}

/// How long the in-VM daemon waits for its ask for a build grant
/// ([`BoxControlRequest::OpenBuildGrant`]) to be answered. The VM host daemon
/// opens no grant it could only answer later than this, because the asker
/// has given up and could never close it.
pub const BUILD_GRANT_ASK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// `min` files a box's build grant table with the host-side creator
/// ([`BoxControlRequest::FileBuildTable`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileBuildTableRequest {
    /// The box the table belongs to.
    pub session_id: SessionId,
    /// The table.
    pub table: BuildGrantTable,
    /// The box's network mode is `none`: the VM host daemon records that the
    /// box gets no grant, and `table` is empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_network: bool,
}

/// The guest asks for the build of one spec hash
/// ([`BoxControlRequest::OpenBuildGrant`]). It names a hash and nothing else:
/// never a host and never a rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenBuildGrantRequest {
    /// The box the build runs for.
    pub session_id: SessionId,
    /// The spec hash, in hex.
    pub spec_hash: String,
}

/// A grant the host-side creator opened: the build box's own row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenedBuildGrant {
    /// The row's name, which a close presents.
    pub grant_row: String,
    /// The addresses the build box attaches at.
    pub task_addresses: Vec<std::net::Ipv4Addr>,
    /// What the row admits, which the guest's own gate applies too.
    pub egress: EgressPolicy,
    /// The build steps may use the network, so the grant outlives the fetch.
    pub internet: bool,
}

/// The guest ends a grant before its deadline
/// ([`BoxControlRequest::CloseBuildGrant`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloseBuildGrantRequest {
    /// The row a grant opened.
    pub grant_row: String,
}

/// The guest says a box is gone, so its table ends
/// ([`BoxControlRequest::DropBuildTable`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DropBuildTableRequest {
    /// The box.
    pub session_id: SessionId,
}

/// The guest says a box that runs to completion ended
/// ([`BoxControlRequest::RevokeEndedRun`]): its run returned, or its start
/// failed. The box keeps its record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokeEndedRunRequest {
    /// The id the host minted for the box.
    #[serde(with = "boxes::box_id_hex")]
    pub box_id: BoxId,
}

/// The box whose build row [`BoxControlRequest::RegisterBuildRow`] asks for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisterBuildRowRequest {
    /// The box.
    pub session_id: SessionId,
}

/// The name of the row a host-address box's builds attach under (NET-169).
#[must_use]
pub fn requester_build_row_name(session_id: SessionId) -> String {
    format!("build-{session_id}")
}

/// The box whose builds attach under the row `name`
/// ([`requester_build_row_name`]), or `None` when `name` is no such row's.
#[must_use]
pub fn requester_build_row_session(name: &str) -> Option<SessionId> {
    let id = SessionId::parse_str(name.strip_prefix("build-")?).ok()?;
    (requester_build_row_name(id) == name).then_some(id)
}

/// The one line a held registration's client writes on the lease
/// connection once its session is active ([`RegisterBoxRequest::hold`]):
/// from then on the row stays when the connection closes.
pub const REGISTRATION_COMMIT_LINE: &str = "commit";

/// How each of the VM host daemon's address-capacity refusals of a
/// registration opens: the switch's hand-out run, the loopback slice, and
/// the machine's zone answerer, each with nothing left to hand out. The
/// refusal travels as a [`BoxControlReply::Error`] sentence; the daemon
/// spells these openings from here and the client classifies a refusal by
/// them ([`is_address_capacity_refusal`]), so the two cannot drift.
pub const SWITCH_PLAN_EXHAUSTED: &str = "the switch's address plan is exhausted";
/// See [`SWITCH_PLAN_EXHAUSTED`].
pub const LOOPBACK_SLICE_EXHAUSTED: &str = "the host's loopback slice is exhausted";
/// See [`SWITCH_PLAN_EXHAUSTED`]: the answerer's refusal, which names the
/// run after it.
pub const BOX_ADDRESSES_EXHAUSTED: &str = "every box address in";

/// Whether a registration refusal is the host running out of addresses
/// for a box — the host cannot hold one more — rather than a refusal of
/// this box's declaration. Matched anywhere in the sentence: the control
/// socket prefixes the answerer's reason with its own.
#[must_use]
pub fn is_address_capacity_refusal(error: &str) -> bool {
    [
        SWITCH_PLAN_EXHAUSTED,
        LOOPBACK_SLICE_EXHAUSTED,
        BOX_ADDRESSES_EXHAUSTED,
    ]
    .iter()
    .any(|opening| error.contains(opening))
}

/// The withdrawal a destroyed session's client sends for the row its
/// activation registered: the name the row went by and the pair the
/// registration handed back. The pair is the proof that the withdrawer is
/// the row's creator — a row is its registering side's to withdraw (NET-138),
/// and no other client holds the pair, which no session record but the
/// creator's carries.
///
/// Withdrawal answers [`BoxControlReply::Addresses`] echoing the pair back
/// when the row is gone. The daemon answers a row already withdrawn — or a
/// daemon restarted since the registration — the same way: no row at the
/// named switch address is the goal state either way, so the withdrawal
/// succeeds. A row that *is* published there under a different name or pair
/// is refused with [`BoxControlReply::Error`]: the requesting client is not
/// its creator, and no client may remove another box's row.
///
/// A withdrawal ends the row's admissions and returns its addresses: the
/// switch address to the host's hand-out run, handed again only after its
/// reuse quarantine (or at once for a row no frame ever crossed the gate
/// under), and the published loopback address to the machine's answerer.
/// Because an address can be handed again, the withdrawal may name the
/// row's [`BoxId`] — the epoch the pair was handed under — so a stale
/// creator never removes a newer row holding the same name and addresses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WithdrawBoxRequest {
    /// The name the row to withdraw was registered under.
    pub name: String,
    /// The switch address the registration handed back, which keys the row
    /// in the host table.
    pub switch_address: std::net::Ipv4Addr,
    /// The loopback address the registration handed back, which the pair
    /// proof checks against the row's own.
    pub loopback_address: std::net::Ipv4Addr,
    /// The box id the registration handed back with the pair, when the
    /// withdrawing client holds it: a row at the pair under another id is
    /// a newer box, and the withdrawal is refused with
    /// [`BoxControlReply::Error`] rather than removing it. `None` from a
    /// client that predates the field, or one that no longer holds the id
    /// (a destroy reads the pair from the session record, which carries
    /// none): the pair proof alone decides, as before.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "boxes::box_id_hex::option"
    )]
    pub box_id: Option<BoxId>,
}

/// A renamed session's request that the VM host daemon move its box to
/// the new name ([`BoxControlRequest::RenameBox`], #1116). A rename is a
/// session RPC to the in-VM daemon; the host keeps the box's row, its
/// creation and its published address under the name the box was
/// registered by until its creator says otherwise. This is that word: the
/// host re-keys the row and its creation to `new_name`, so the new name
/// answers the box's address and the old one answers nothing.
///
/// The pair and the box id prove the creator, as a withdrawal's do
/// ([`WithdrawBoxRequest`]); the id is required, because a rename is the
/// one verb where the name the row is under is not the name the client
/// holds. A row at the pair under another id is another box's, and the
/// rename is refused with [`BoxControlReply::Error`]; so is a new name
/// another box's row holds. A pair the host holds nothing for (no row, no
/// creation of the id) is answered as the echo: there is nothing to move.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RenameBoxRequest {
    /// The name the session had before the rename, for the host's log
    /// line. The host finds the box by the id, never by this.
    pub name: String,
    /// The session's name now: the name the row moves to.
    pub new_name: String,
    /// The switch address the registration handed back.
    pub switch_address: std::net::Ipv4Addr,
    /// The loopback address the registration handed back.
    pub loopback_address: std::net::Ipv4Addr,
    /// The box id the registration handed back.
    #[serde(with = "boxes::box_id_hex")]
    pub box_id: BoxId,
}

/// A creator's request for its box's row back
/// ([`BoxControlRequest::ResumeBox`], NET-138): the session that registered
/// the box presenting the pair — and the id, when it holds one — the
/// registration handed back, before it attaches to or runs in a box whose
/// row may have been withdrawn while nothing carried its frames: the box's
/// host ended and stayed down past the host's detach grace, or the VM host
/// daemon restarted under it.
///
/// The pair is the proof and the lookup key, as for a withdrawal
/// ([`WithdrawBoxRequest`]); every fact the reinstated row holds comes from
/// the host's own record of the registration, never from this request.
/// Answered with [`BoxControlReply::Registered`] — the row's addresses and
/// box id — whether the row stood or was reinstated, or with
/// [`BoxControlReply::Error`] when the host holds no registration of the
/// box the pair proves.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumeBoxRequest {
    /// The name the box was registered under.
    pub name: String,
    /// The switch address the registration handed back.
    pub switch_address: std::net::Ipv4Addr,
    /// The loopback address the registration handed back.
    pub loopback_address: std::net::Ipv4Addr,
    /// The box id the registration handed back, when the resuming client
    /// holds it: a registration of the name under another id is a newer
    /// box, and the resume is refused. `None` when the client holds no id
    /// (the session record carries none): the pair proof alone decides.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "boxes::box_id_hex::option"
    )]
    pub box_id: Option<BoxId>,
}

/// The in-VM daemon's read of whether the host still holds a row at its
/// box's switch address ([`BoxControlRequest::RowStanding`], NET-138):
/// asked before the daemon relaunches a box's host after the host it ran
/// ended, so the box rejoins the switch only while the host's row stands
/// for it. A read, never a report: the answer is the host's own table,
/// and the request changes nothing in it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RowStandingRequest {
    /// The switch address the host-side registration handed the box.
    pub switch_address: std::net::Ipv4Addr,
    /// The box id the same registration handed back: the row is answered
    /// as standing only when it is this box's own row. `None`, from a
    /// record that carries no id, is never answered as standing.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "boxes::box_id_hex::option"
    )]
    pub box_id: Option<BoxId>,
    /// The box whose build row the address is a task address of (NET-169):
    /// a host-address box, whose own record names no row. The row is
    /// answered as standing only when the box's build row
    /// ([`requester_build_row_name`]) stands and the address is one of its
    /// task rows. A host that predates this field reads it as no box id and
    /// answers no row, fail-closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_row_of: Option<SessionId>,
}

/// The in-VM daemon's ask for the id of a box it is about to create
/// ([`BoxControlRequest::MintBoxId`], BOX-002). The VM host daemon mints
/// every box id on an un-enrolled host and hands it to the in-VM daemon,
/// so the in-VM daemon never mints one and never takes one from its
/// client. Answered with [`BoxControlReply::BoxIdMinted`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MintBoxIdRequest {
    /// The switch address the box's registration handed it, when the box
    /// has one. The VM host daemon answers with the id it minted for the
    /// row at that address, so the box's record and its host row name one
    /// id. `None` for a box with no row: the VM host daemon mints a fresh
    /// id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch_address: Option<std::net::Ipv4Addr>,
    /// One token per create, the same on every retry of that create. The
    /// VM host daemon gives a row's id to one create only: a repeat ask
    /// with the same token gets the same id, and an ask with another token
    /// (or none) for a claimed row is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_token: Option<String>,
    /// The creation name of a `host_ip` box: a box that leaves the VM from
    /// the node's own address and has no switch address. The VM host daemon
    /// answers with the id the box's `host_ip` registration minted under
    /// that name, so the record and the sealed grants name one id
    /// (BEP-082). A name with no registration takes a fresh mint. `None`
    /// from an older in-VM daemon, and for every other box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip_name: Option<String>,
}

/// A name to hold in the host's zone without a row behind it
/// ([`BoxControlRequest::HoldBoxName`]): the interim a `host_ip` box's
/// name answers NODATA — the box exists, no address to tell — instead
/// of NXDOMAIN. Answered with [`BoxControlReply::NameHeld`]; idempotent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HoldBoxNameRequest {
    /// The box's name, as the session's create names it: the label the
    /// zone holds under the apex, normalized there.
    pub name: String,
    /// The session the hold is for. A hold records it, and a release that
    /// carries it frees only that session's holds, wherever a rename moved
    /// them, never a newer session's under the same name. `None` from a
    /// client that predates the field: the release is by name alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<boxes::SessionId>,
}

/// A `host_ip` box's egress policy, for the VM host's gate to hold while
/// the box is resident ([`BoxControlRequest::AdmitHostIpBox`], NET-085).
///
/// A `host_ip` box leaves the VM from the node's own address, so it has no
/// row of its own. The guest marks its frames, and root in the guest can
/// write the same mark on any frame. The host gate therefore decides a
/// marked frame from the node address by the union of the rules this verb
/// registers, and drops it when no `host_ip` box is resident. Keyed by the
/// session id, so an unnamed box and a task box register the same way.
/// Answered with [`BoxControlReply::HostIpBox`]; idempotent, and a second
/// admit for the same session replaces the policy the first one held.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostIpBoxRequest {
    /// The session the box runs as.
    pub session_id: boxes::SessionId,
    /// The box's egress policy, as the session's create declared it.
    /// Absent is the egress default's to fill, the same meaning the create
    /// request's policy carries. The host fills it under its own phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<EgressPolicy>,
    /// Whether the box declares a credentialed upstream (BEP-083): `true`
    /// opens the cohort's lane to the Box Egress Proxy's listener while the
    /// box is resident. `false`, the default and what a client that
    /// predates the field sends, declares no lane.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub credentialed_upstream: bool,
}

/// The session whose `host_ip` box left the VM host's resident set
/// ([`BoxControlRequest::RetireHostIpBox`]): its rules admit nothing from
/// then on. Answered with [`BoxControlReply::HostIpBox`]; a session the set
/// does not hold is the goal state already holding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetireHostIpBoxRequest {
    /// The session the box ran as.
    pub session_id: boxes::SessionId,
    /// How the box ended. Required, with no default: a request that does
    /// not say whether the box stopped or was destroyed is refused at
    /// decode, because only a destroy revokes the box's id (BEP-043). A
    /// client that predates the field also sends a retire on `min box
    /// stop`, so a default of destroyed would revoke the id of a box that
    /// `min box restart` brings back. Refused, nothing is retired or
    /// revoked.
    pub end: HostIpBoxEnd,
}

/// How a `host_ip` box left the VM host's resident set
/// ([`RetireHostIpBoxRequest::end`]).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostIpBoxEnd {
    /// The box stopped. A restart can bring it back under the same id, so
    /// its id is not revoked.
    Stopped,
    /// The box was destroyed. Its id is revoked at the Box Egress Proxy
    /// when it declared a credentialed upstream (BEP-043).
    Destroyed,
}

/// What side of the in-VM daemon reported a runtime-admitted port (NET-045,
/// NET-138): the fixed fact the host's log line and audit copy name, so a
/// tail can tell an expose decision from an answered ask from a listen
/// without parsing the daemon's own logs.
///
/// Reported, never trusted: the host records the port only inside the grant
/// the host-side registration holds ([`RegisterBoxRequest`]), whatever this
/// says — the source is a label on the report, not a permission.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortReportSource {
    /// An `expose` decided allow under a `dynamic_ingress = allow` stance.
    Expose,
    /// The attached human answered yes to an ask (NET-045).
    Ask,
    /// A listen-publish the box's own watcher made (the permitted-listener
    /// half of the dynamic stance).
    Listen,
}

/// The in-VM daemon's report that one of its boxes published a port at
/// runtime (NET-138): the fixed, size-bounded message — the row key, the
/// port, the protocol, and the reporting source, nothing else — the guest
/// sends the VM host daemon before the publish is reported to the caller.
///
/// The row key is the box's **switch address**, the address the host-side
/// registration handed back: it is the one fact the guest cannot invent a
/// row with, because no row exists at an address the host did not allocate,
/// so a report keyed anywhere else is refused as no row's. The port is
/// checked against the grant the row holds — the box's
/// `dynamic_ingress` stance and its allowed range, both carried at
/// registration — and a refusal answers [`BoxControlReply::Error`] naming
/// why, so the guest's publish unwinds with no partial mapping.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdmitPortRequest {
    /// The switch address of the row the port belongs to — the row's own
    /// key, the address the registration handed back.
    pub switch_address: std::net::Ipv4Addr,
    /// The runtime-published port the box is admitting.
    pub port: u16,
    /// The protocol the port was published under.
    pub proto: IpProto,
    /// Which side of the in-VM daemon reported it
    /// ([`PortReportSource`]): the label the host's log and audit lines
    /// carry.
    pub source: PortReportSource,
}

/// The in-VM daemon's report that one of its boxes stopped publishing a
/// runtime-admitted port: the withdrawal half of [`AdmitPortRequest`], the
/// same row key and port, sent when the mapping closes — an unexpose, a
/// listener's end, or the box's own stop.
///
/// A withdrawal is never refused by the cap or the rate the admit path
/// answers to: removing a fact the row holds is always the row's goal
/// state, so the host answers [`BoxControlReply::PortRecorded`] whether the
/// port was held or not.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct WithdrawPortRequest {
    /// The switch address of the row the port belongs to.
    pub switch_address: std::net::Ipv4Addr,
    /// The runtime-published port the box withdrew.
    pub port: u16,
    /// The protocol the port was published under.
    pub proto: IpProto,
    /// Which side of the in-VM daemon reported it
    /// ([`PortReportSource`]).
    pub source: PortReportSource,
}

/// Whether the listener a [`ListenNotice`] names opened or closed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ListenState {
    /// A process in a host-address box started to listen on the port.
    Listening,
    /// The listener on the port closed.
    Stopped,
}

/// The in-VM daemon's notice that a process in a host-address box started
/// or stopped listening on a TCP port of the guest node (NET-138, NET-129):
/// the fixed, size-bounded message the VM host daemon mirrors the node's
/// binds from. It carries a port and a state and nothing else — no
/// address, no path, no name, no box — so a forged notice can only select
/// a port at the node's own host-allocated address, never say where the
/// host binds it or for whom. Unknown fields refuse the line.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListenNotice {
    /// The TCP port the listener holds in the guest node's namespace.
    pub port: u16,
    /// Whether the listener opened or closed.
    pub state: ListenState,
}

impl ListenNotice {
    /// The longest request line a listen notice can be, its verb tag
    /// included: `{"verb":"listen_notice","port":65535,"state":"listening"}`
    /// is 57 bytes. The VM host daemon refuses a longer `listen_notice`
    /// line before the mirror sees it. The line is parsed first, so before
    /// the parse only the box control channel's own line bound applies.
    pub const MAX_LINE_BYTES: usize = 96;
}

/// Who decided a dynamic ingress request, as the in-VM daemon's expose
/// decision report names it ([`ExposeDecisionReport`]): the same three
/// deciders, in the same kebab-case spelling, as the in-VM daemon's own
/// audit record.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ExposeDecidedBy {
    /// The box's own `dynamic_ingress` declaration.
    BoxPolicy,
    /// The attached human, answering an `ask` (NET-045).
    AttachedHuman,
    /// The in-VM daemon, failing an `ask` closed with nobody attached.
    Daemon,
}

/// What became of a dynamic ingress request, as the expose decision report
/// names it ([`ExposeDecisionReport`]).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ExposeDecisionOutcome {
    /// The port was published.
    Published,
    /// The request was refused.
    Refused,
    /// The publish could not be made.
    PublishFailed,
}

/// The in-VM daemon's report of one dynamic ingress decision (NET-046): the
/// host keeps a copy of each decision in its own audit log, outside the VM,
/// so the record survives a box that erases the in-VM log.
///
/// Fixed and size-bounded like the port reports: the row key, the port, and
/// three closed enums. The box is named by the host from the row at
/// `switch_address`, never by a string the guest sends. A box with no
/// switch has no row key, so its report carries its box id instead, and
/// the host names the box from what it holds under that id. A report keyed
/// at no box the host holds is refused and leaves no record.
///
/// Both keys are serde-defaulted, so an older guest's report, which always
/// carries a switch address and never a box id, still reads.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExposeDecisionReport {
    /// The switch address of the row the decision is about. `None` for a
    /// box with no switch, which [`Self::box_id`] names instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch_address: Option<std::net::Ipv4Addr>,
    /// The box the decision is about, by its id. The host reads it only
    /// when the report carries no switch address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub box_id: Option<BoxId>,
    /// The port the box asked to publish.
    pub port: u16,
    /// The decision the box's `dynamic_ingress` setting made.
    pub decision: DynamicIngress,
    /// Who decided it.
    pub decided_by: ExposeDecidedBy,
    /// What became of the request.
    pub outcome: ExposeDecisionOutcome,
}

/// The longest `proto` or `rule` text a [`RefusedEgressReport`] carries.
/// The host clamps a longer one, so a report cannot grow the host's log.
pub const REFUSED_EGRESS_TEXT_MAX: usize = 64;

/// The longest `name` a [`RefusedEgressReport`] carries: the longest DNS
/// name in its text form. The host clamps a longer one.
pub const REFUSED_NAME_MAX: usize = 253;

/// The in-VM daemon's report of one refused own-address egress flow: the
/// relay dropped a box's frame against its egress rules and said so in its
/// rate-limited drop line, and the same event is reported to the host,
/// which appends it to its own audit log outside the VM.
///
/// Sent at most once per drop line, so under the same rate limit as that
/// line and never once per frame. The host caps the records it writes per
/// box again on its side, whatever the guest sends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefusedEgressReport {
    /// The switch address of the row of the box whose frame was dropped.
    pub switch_address: std::net::Ipv4Addr,
    /// The destination the dropped frame was sent to, when it had an IPv4
    /// destination to read.
    pub destination: Option<std::net::SocketAddrV4>,
    /// The frame's protocol as the drop line names it (`tcp`, `udp`,
    /// `icmp`, `ipv6`, ...), at most [`REFUSED_EGRESS_TEXT_MAX`] bytes.
    pub proto: String,
    /// The rule that dropped it, as the drop line names it, at most
    /// [`REFUSED_EGRESS_TEXT_MAX`] bytes.
    pub rule: String,
    /// The name the box looked up, when the refusal is of a name and not
    /// of a flow (NET-172): its resolver answered NXDOMAIN (NET-141). At
    /// most [`REFUSED_NAME_MAX`] bytes. Omitted for a flow, so a
    /// host that predates the field reads a flow's report unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// The read-only row verb's key: the box's name, the identity a row is
/// registered under ([`RegisterBoxRequest::name`]). Liveness is the table's
/// own fact — a name that no live box holds answers
/// [`BoxControlReply::NoRow`], never a destroyed box's last row, because a
/// withdrawn row is gone, not archived.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReadRowRequest {
    /// The name the row was registered under.
    pub name: String,
}

/// The read-only row verb's answer for a live box: the row's switch address
/// — the key its reports carry — beside the facts the host holds about it:
/// the egress allow-list derived from its declared rules, and its declared
/// and runtime-admitted ports, so a host-side read can see both halves of
/// what the gate admits for the box.
///
/// The allow-list is the row's compiled egress subnets as CIDR strings —
/// `0.0.0.0/0` for the absent-policy allow-all, empty for a row that
/// declared a policy no subnet passes — because the read is a person's
/// surface: the strings are the policy as it was declared, not the
/// compiled form only the gate reads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxRow {
    /// The name the row was registered under.
    pub name: String,
    /// The box's identity on its host ([`BoxId`]): the row's own
    /// host-minted id, so a host-side client can subscribe to the row's
    /// pending asks by an identity no guest-reported string can name
    /// (NET-045). Required the same way [`RegisteredBox::box_id`] is: a
    /// row read from a daemon that predates ids fails the whole parse on
    /// a new client rather than silently naming a box no id names.
    #[serde(with = "boxes::box_id_hex")]
    pub box_id: BoxId,
    /// The box's address on the switch: the row's key.
    pub switch_address: std::net::Ipv4Addr,
    /// The row's derived egress allow-list, as CIDR strings.
    pub egress_allow_list: Vec<String>,
    /// The external ports the box's ingress declaration admitted, in the
    /// order the registration carried them.
    pub declared_ports: Vec<u16>,
    /// The ports the row holds as runtime-admitted — reported by the in-VM
    /// daemon within the grant and not yet withdrawn — in report order.
    pub runtime_ports: Vec<u16>,
}

/// A pending ask's identity on its host: 16 bytes — one UUIDv4, 32
/// lowercase hex digits on the wire — minted by the VM host daemon when
/// the in-VM daemon reports an ask (NET-045), never carried by any
/// client: the offer hands the id to the attached host client, and the
/// recorded answer carries it back, so the id names one ask's whole
/// lifetime — offered, answered, consumed — and no client can name an
/// ask the host did not mint.
///
/// Unique per ask by construction, like [`BoxId`]: the daemon that mints
/// one draws it from the host's OS CSPRNG, and an answer for an id the
/// daemon never minted — or minted and already consumed — is refused, so
/// a recorded yes can be spent by exactly the one admit it answers and
/// never replayed. The wire form is one hex string, the same spelling a
/// diagnostic names an ask by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AskId([u8; 16]);

impl AskId {
    /// Wraps `bytes` as an ask id — the shape the VM host daemon mints and
    /// the offer and the recorded answer carry.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The id's own 16 bytes.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl std::fmt::Display for AskId {
    /// 32 lowercase hex digits — the one fixed form every diagnostic that
    /// names an ask id uses, so a log line and a socket capture read the
    /// same spelling.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for AskId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for AskId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text: &str = Deserialize::deserialize(deserializer)?;
        let bytes = hex::decode(text).map_err(serde::de::Error::custom)?;
        let bytes: [u8; 16] = match bytes.try_into() {
            Ok(bytes) => bytes,
            Err(bytes) => {
                return Err(serde::de::Error::custom(format!(
                    "an ask id is 32 hex digits (16 bytes); got {} bytes",
                    bytes.len()
                )));
            }
        };
        Ok(Self(bytes))
    }
}

/// The answer a host client records for one pending ask over the host
/// door (NET-045): `yes` from a human who picked Allow, `no` from a human
/// who picked Deny or ended the dialog without a pick — Ctrl-C, Escape, a
/// closed input — and `no_tty` when no terminal was there to render the
/// dialog at all, so the host's audit can tell a human's own *no* from a
/// render that never reached one.
///
/// The daemon never answers on its own behalf: a client that went away
/// before answering is an un-asked ask the admit path refuses, not an
/// answer this enum could carry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AskAnswer {
    /// The attached human chose Allow: the ask's port is recorded in the
    /// row, and the waiting admit publishes.
    Yes,
    /// The attached human chose Deny, or ended the dialog: the ask is
    /// cleared and admits nothing.
    No,
    /// No terminal was there to render the dialog: nobody answered, and
    /// the ask is cleared without recording a port.
    NoTty,
}

/// The in-VM daemon's report that one of its boxes' exposes was decided
/// `ask` (NET-045): the row key, the port and the protocol — nothing
/// else, the same fixed, size-bounded shape [`AdmitPortRequest`] carries,
/// and for the same reason: the guest can raise a question but never
/// answer one, and a name or a prompt string it might have sent is not
/// something a dialog could trust.
///
/// The VM host daemon mints the ask's [`AskId`], offers it to every host
/// client attached to the row, and holds this request's reply until a
/// recorded answer resolves it — there is no deadline on either side, so
/// an ask ends only by an answer or a cancellation, never by a timer
/// expiring a publish the human never saw.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdmitAskRequest {
    /// The switch address of the row the ask belongs to — the row's own
    /// key, the address the registration handed back.
    pub switch_address: std::net::Ipv4Addr,
    /// The port the exposure asks to publish.
    pub port: u16,
    /// The protocol the port would publish under.
    pub proto: IpProto,
}

/// A host client's recorded answer for one pending ask (NET-045): the
/// offer's [`AskId`] and the answer. Served on the host's control socket
/// only — the guest door refuses it, because a guest can raise a question
/// but never answer one — and the first recorded answer wins: every later
/// one is refused as an answer for an id the daemon already consumed, so
/// a yes can be spent by exactly the one admit it answered.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordAskAnswerRequest {
    /// The ask the offer named.
    pub ask_id: AskId,
    /// The answer the attached human gave, or the render's own no-tty.
    pub answer: AskAnswer,
}

/// An attached host client's subscription to one row's pending asks
/// (NET-045): keyed by the row's [`BoxId`] — the host-minted identity, so
/// a guest-reported name can never subscribe — and held only while the
/// connection lives. The daemon answers [`BoxControlReply::AsksSubscribed`],
/// then pushes one [`BoxControlReply::PendingAskOffer`] line per ask the
/// row gains and one [`BoxControlReply::PendingAskDismissed`] line per ask
/// another client answered, until the client closes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscribeAsksRequest {
    /// The row's box id — the host-minted identity the row read hands the
    /// client.
    #[serde(with = "boxes::box_id_hex")]
    pub box_id: BoxId,
}

/// One pending ask as the VM host daemon offers it to an attached client
/// (NET-045): the ask's id, the row it belongs to, and the port and
/// protocol the exposure named. The box's name travels here too — from
/// the host's own row, never from a guest-supplied string, because the
/// dialog the client renders is built from these fields alone.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingAskOffer {
    /// The ask's host-minted id: what the recorded answer carries back.
    pub ask_id: AskId,
    /// The row's box id — the identity the client subscribed by.
    #[serde(with = "boxes::box_id_hex")]
    pub box_id: BoxId,
    /// The box's name, from the host's own row: the one guest-untouched
    /// field the dialog's text is built from.
    pub name: String,
    /// The port the exposure asks to publish.
    pub port: u16,
    /// The protocol the port would publish under.
    pub proto: IpProto,
}

/// Why a pending ask will not publish (NET-045): the typed end the ask
/// met, so the in-VM daemon's refusal says which end it was rather than
/// parsing a sentence. [`Denied`] alone is the attached human's own no;
/// every other end is an ask nobody answered, and the guest fails it
/// closed the way it fails an ask with no client at all.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AskRefused {
    /// No row is published at the named switch address.
    NoRow,
    /// No host client was attached to the row's box when the ask arrived.
    NoClient,
    /// The row's pending-ask queue was at its bound when the ask arrived.
    QueueFull,
    /// The row's stance is not `ask`.
    StanceNotAsk,
    /// The row's grant admits no such port: no range is declared, or the
    /// port is outside the one that is. Refused at the host before any
    /// dialog is offered, so a client is never asked to answer for a
    /// publish the grant would refuse anyway.
    OutsideGrant,
    /// The attached human answered no.
    Denied,
    /// The dialog could not be rendered: no terminal was there.
    NoTty,
    /// The ask was cancelled before an answer: the row was withdrawn, the
    /// guest's connection ended, the last attached client detached, or
    /// the daemon stopped.
    Cancelled,
}

/// The VM host daemon's answer to the in-VM daemon's ask admit (NET-045):
/// the outcome of the ask the offered dialog decided, tagged `ask` so the
/// untagged reply cannot mistake it for any older shape. [`Admitted`]
/// alone records the port in the row — the one reply a publish may go
/// ahead on; [`Refused`] names which end the ask met
/// ([`AskRefused`]), and the guest's publish unwinds with no partial
/// mapping either way.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub enum AskAdmitOutcome {
    /// The attached human answered yes: the port is recorded in the row
    /// under the ask's id, and this admit — this one — may publish.
    Admitted {
        /// The ask that was answered.
        ask_id: AskId,
        /// The port the host now holds as runtime-admitted.
        port: u16,
        /// The protocol the port was recorded under.
        proto: IpProto,
    },
    /// The ask will not publish: the typed end it met.
    Refused {
        /// The ask that met this end.
        ask_id: AskId,
        /// Which end the ask met.
        reason: AskRefused,
        /// What cancelled the ask, for a [`AskRefused::Cancelled`] end;
        /// absent for every other end.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cause: Option<AskCancelCause>,
    },
}

/// What cancelled a pending ask (NET-045): the four ends an ask meets with
/// no answer, so the in-VM daemon and a late client can each say which.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AskCancelCause {
    /// The last host client attached to the box detached.
    LastDetach,
    /// The box's host row was withdrawn.
    RowWithdrawn,
    /// The in-VM daemon closed the asking connection: it withdrew the ask.
    GuestClosed,
    /// The VM host daemon is stopping.
    MinvmdStopping,
}

impl std::fmt::Display for AskCancelCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::LastDetach => "the last attached client detached",
            Self::RowWithdrawn => "the box's host row was withdrawn",
            Self::GuestClosed => "the guest connection closed",
            Self::MinvmdStopping => "minvmd is stopping",
        })
    }
}

/// How an already-ended ask ended (NET-045), as the VM host daemon answers
/// a late recorded answer for it: the client whose dialog outlived the ask
/// says what actually happened instead of guessing.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "end", rename_all = "snake_case")]
pub enum AskLateEnd {
    /// Another attach's yes admitted it.
    Allowed,
    /// Another attach answered no (or could not show the prompt).
    Denied,
    /// It was cancelled before an answer.
    Cancelled {
        /// What cancelled it.
        cause: AskCancelCause,
    },
}

/// The host-side port the in-VM daemon's box-port reports cross to: the
/// vsock port the guest dials `VMADDR_CID_HOST` on to report a runtime
/// admission or withdrawal into the host-held grant, pinned here because
/// both ends — the in-VM daemon that dials it and the VM host daemon that
/// bridges it to its guest control channel — depend on this crate, so the
/// report channel cannot drift between them. Beside the boot-marker port
/// (`minimald`'s `VM_HOST_MARKER_PORT`, 7350), one port per purpose: the
/// marker is one-way and fire-and-forget, this one answers, because a report
/// the grant refused must be refused *to the reporter* for the publish to
/// unwind (NET-138). Not 7351: the timekeep bridge owns that number, in the
/// opposite direction — the host dials *into* the guest on it — and one
/// number serving two purposes is two channels one misroute away.
pub const VM_HOST_BOX_REPORT_PORT: u32 = 7352;

/// The one request line the control socket takes: which verb the client
/// wants, tagged in the line itself.
///
/// The tag is the version corner, and it leans the safe way. A daemon that
/// predates a verb cannot parse the tagged line and refuses it — and an old
/// CLI's registration, untagged, fails the new daemon's parse the same way,
/// so the daemon is autospawned by the CLI from the same install and the
/// mixed-version pair is the corner, not the rule. Without the tag, dispatch
/// ordered register-then-withdraw would parse a withdraw line on a daemon
/// that predates the verb as a *spurious registration* — the line's extra
/// fields ignored, a row with no ports and an allow-all policy filling in,
/// spending a finite hand-out address — which is worse than the refusal:
/// the registering side's row stays published either way, but only the
/// refusal leaves no new fact on the host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum BoxControlRequest {
    /// Register the box's declaration: allocate the box's addresses on the
    /// host and fill the row the egress gate decides by.
    Register(RegisterBoxRequest),
    /// Withdraw the row a registration filled: the destroyed or failed
    /// session's creator presenting the pair the registration handed back.
    Withdraw(WithdrawBoxRequest),
    /// Move a renamed session's box row to its new name
    /// ([`RenameBoxRequest`], #1116): the creator presenting the pair and
    /// the box id its registration handed back. Served on the host's
    /// control socket only, answered with [`BoxControlReply::Addresses`]
    /// echoing the pair.
    RenameBox(RenameBoxRequest),
    /// Read the machine's zone-answerer status (see [`ZoneAnswererStatus`])
    /// — the read-only verb: no row is touched, no state changes, the reply
    /// is the status the answerer's acquisition last left.
    AnswererStatus,
    /// Hold a `host_ip` box's name in the host's zone with no row behind
    /// it ([`HoldBoxNameRequest`]): the interim that answers NODATA until
    /// the node's bind mirror lands. Served on the host's control socket
    /// only, answered with [`BoxControlReply::NameHeld`].
    HoldBoxName(HoldBoxNameRequest),
    /// Release a name [`BoxControlRequest::HoldBoxName`] holds: the box's
    /// session is gone, so the name answers nothing again. Answered with
    /// [`BoxControlReply::NameHeld`]; a name no hold kept is the goal
    /// state already holding.
    ReleaseBoxName(HoldBoxNameRequest),
    /// Hold a resident `host_ip` box's egress policy on the host
    /// ([`HostIpBoxRequest`], NET-085): the gate decides a box-marked frame
    /// from the node address by the union of the policies held. Served on
    /// the host's control socket only, answered with
    /// [`BoxControlReply::HostIpBox`].
    AdmitHostIpBox(HostIpBoxRequest),
    /// Drop the policy [`BoxControlRequest::AdmitHostIpBox`] holds for a
    /// session: the box stopped or was destroyed. Answered with
    /// [`BoxControlReply::HostIpBox`].
    RetireHostIpBox(RetireHostIpBoxRequest),
    /// The in-VM daemon's report that one of its boxes published a port at
    /// runtime (NET-138), carried on the daemon's own control channel: the
    /// host records it in the row only within the grant the host-side
    /// registration holds, and answers the refusal so the guest's publish
    /// unwinds.
    AdmitPort(AdmitPortRequest),
    /// The in-VM daemon's report that one of its boxes stopped publishing a
    /// runtime-admitted port: the withdrawal half of the admit report,
    /// accepted whatever the row's cap or rate says.
    WithdrawPort(WithdrawPortRequest),
    /// The in-VM daemon's report that an expose was decided `ask`
    /// (NET-045): carried on the daemon's own control channel like the
    /// port reports, answered when a host client the daemon offered the
    /// ask to records an answer — with no deadline on the reply, because
    /// no timer ever answers an ask.
    AdmitAsk(AdmitAskRequest),
    /// A host client's recorded answer for one pending ask (NET-045):
    /// served on the host's control socket only — the guest door refuses
    /// it, because a guest can raise a question but never answer one —
    /// and the first answer recorded for an ask is the only one that
    /// counts.
    RecordAskAnswer(RecordAskAnswerRequest),
    /// An attached host client's subscription to one row's pending asks
    /// (NET-045): keyed by the row's host-minted [`BoxId`] — never a
    /// guest-reported name — and served on the host's control socket
    /// only, whose owner-only file mode is its access control. The
    /// subscription lives exactly as long as the connection it arrived on.
    SubscribeAsks(SubscribeAsksRequest),
    /// File a box's build grant table (NET-165): `min` hands the host-side
    /// creator the table at the box's creation. Served on the host's control
    /// socket only, answered with [`BoxControlReply::BuildTable`].
    FileBuildTable(FileBuildTableRequest),
    /// The in-VM daemon's ask for the build of one spec hash (NET-165): the
    /// host finds the hash in the box's table and opens a row of the build
    /// box's own under a host-side deadline. Answered with
    /// [`BoxControlReply::BuildGrantOpened`], or
    /// [`BoxControlReply::NoBuildGrant`] for a hash the table does not hold.
    OpenBuildGrant(OpenBuildGrantRequest),
    /// The in-VM daemon's signal that a grant can end before its deadline.
    /// Nothing extends a grant. Answered with [`BoxControlReply::BuildTable`].
    CloseBuildGrant(CloseBuildGrantRequest),
    /// The in-VM daemon's signal that a box is gone: its table ends. Answered
    /// with [`BoxControlReply::BuildTable`].
    DropBuildTable(DropBuildTableRequest),
    /// The in-VM daemon's report that a box that runs to completion ended
    /// (BEP-043): the host revokes the box's credentialed lane at the Box
    /// Egress Proxy, as a destroy does, and keeps its row. Answered with
    /// [`BoxControlReply::RunRevoked`].
    RevokeEndedRun(RevokeEndedRunRequest),
    /// `min`'s request for the build row of a host-address box that has none
    /// (NET-169). The VM host daemon registers it from the rules it holds for
    /// the box, and from nothing the request carries. Served on the host's
    /// control socket only, answered with [`BoxControlReply::Registered`], or
    /// [`BoxControlReply::Error`] when it holds no rules for the box or they
    /// admit nothing.
    RegisterBuildRow(RegisterBuildRowRequest),
    /// Read one box's row by name — the read-only row verb: the row's
    /// switch address, its derived egress allow-list, and its declared and
    /// runtime-admitted ports, or [`BoxControlReply::NoRow`] when no live
    /// box holds the name. Served on the host's control socket only, whose
    /// owner-only file mode is its access control.
    ReadRow(ReadRowRequest),
    /// Release the interim answerer (NET-122's handover to the host
    /// service): the daemon stops the answerer it hosts and frees the hook
    /// port, then waits a bounded window for the service's channel and
    /// publishes its rows there, re-binding the interim if the channel
    /// never comes. Answered with [`BoxControlReply::AnswererRelease`] once
    /// the port is free; a daemon that hosts no interim answers a no-op.
    /// Accepted from the operator's uid and from root only.
    ReleaseAnswerer,
    /// Cancel a release: the daemon re-binds its interim answerer at once.
    /// A daemon with no release pending answers a no-op.
    ReleaseAnswererCancel,
    /// A creator's request for its box's row back ([`ResumeBoxRequest`],
    /// NET-138): served on the host's control socket only, answered with
    /// [`BoxControlReply::Registered`].
    ResumeBox(ResumeBoxRequest),
    /// The in-VM daemon's read of whether its box's row stands
    /// ([`RowStandingRequest`]): carried on the daemon's own control
    /// channel, answered with [`BoxControlReply::RowStanding`].
    RowStanding(RowStandingRequest),
    /// The in-VM daemon's read of whether the Box Egress Proxy's listener is
    /// live on the host (BEP-062): carried on the daemon's own control
    /// channel, answered with [`BoxControlReply::ProxyListening`]. A read,
    /// never a report: the proxy runs on the host, outside the VM, so the
    /// guest can only ask. The DNS gate of a `dns` or `both` box answers a
    /// steered name with the proxy's address only while the answer is
    /// `true`, and SERVFAIL otherwise.
    ProxyListening,
    /// Read every host port this VM's hostname proxy serves on (NET-150,
    /// NET-154): served on the VM host's control socket only, answered with
    /// [`BoxControlReply::ProxyPorts`]. A read: no state changes.
    ProxyPorts,
    /// The in-VM daemon's ask for the id of a box it is about to create
    /// ([`MintBoxIdRequest`], BOX-002): carried on the daemon's own control
    /// channel, answered with [`BoxControlReply::BoxIdMinted`].
    MintBoxId(MintBoxIdRequest),
    /// The in-VM daemon's report of one dynamic ingress decision
    /// ([`ExposeDecisionReport`], NET-046): carried on the daemon's own
    /// control channel, appended to the host's audit log, and answered with
    /// [`BoxControlReply::Audited`].
    ReportExposeDecision(ExposeDecisionReport),
    /// The in-VM daemon's report of one refused own-address egress flow
    /// ([`RefusedEgressReport`]): carried on the daemon's own control
    /// channel, appended to the host's audit log under a per-box cap, and
    /// answered with [`BoxControlReply::Audited`].
    ReportRefusedEgress(RefusedEgressReport),
    /// The in-VM daemon's notice that a host-address box's listener opened
    /// or closed ([`ListenNotice`], NET-138): carried on the daemon's own
    /// control channel. The VM host daemon mirrors the bind at the node's
    /// own address and answers [`BoxControlReply::PortRecorded`] when the
    /// mirror holds the notice, or [`BoxControlReply::Error`] naming why
    /// it does not.
    ListenNotice(ListenNotice),
}

/// The VM host daemon's answerer status: the state of the machine's
/// box-zone answerer as this daemon sees it (NET-138's single-operator
/// interim), read over the control socket by the verbs that surface it —
/// the session start and `min ls`.
///
/// The zone is answered by whichever VM host daemon bound the machine's
/// answerer port — the holder — and every other VM host daemon on the
/// machine registers its table's rows with the holder over the answerer
/// channel, so one answerer serves every VM's names. The status says which
/// of the states this daemon is in, so the client can say where to look and
/// who holds the port; whether the answerer is *live* at that port is the
/// client's own A query for `host.min.internal` to prove (the row the
/// answerer itself holds), not a fact this status could vouch for.
///
/// The CLI reads this over the control socket and never through the in-VM
/// daemon, because it is a host fact: a guest relaying a host fact is
/// forgeable from inside the escape boundary, and the answerer's port is
/// held on the host's loopback, where only the host's own client can read
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ZoneAnswererStatus {
    /// The answerer's acquisition has not finished its first pass: the
    /// daemon has not yet said which state it is in.
    Starting,
    /// This VM host daemon holds the machine's answerer port on the host
    /// loopback and answers the zone from its own host-authored table.
    Holder {
        /// The port the answerer listens on.
        port: u16,
    },
    /// Another VM host daemon on this machine holds the answerer port; this
    /// daemon's table rows answer through it over the answerer channel.
    Registered {
        /// The machine's answerer port the holder serves.
        port: u16,
    },
    /// The installed answerer host service holds the answerer port (NET-122's
    /// host service): the service manager holds its sockets and this
    /// daemon's table rows answer through it over the machine-global answerer
    /// channel. The zone is manager-held, so it answers whether or not any
    /// session holds it.
    ManagerHeld {
        /// The machine's answerer port the service serves.
        port: u16,
    },
    /// The answerer port is held by a process with no channel — a native
    /// minimald, or a foreign process — so this VM's names are not answered
    /// on the host and the hostname proxy remains the only surface.
    PortHeldNoChannel {
        /// The machine's answerer port, held by a process with no channel.
        port: u16,
    },
    /// The hostname proxy this VM host daemon reserved for its VM is not
    /// serving, and this is the host-side cause (T93): the port the
    /// supervisor drew or was pinned and what kept it from publishing. It
    /// rides the answerer's read because that read is already the one
    /// host-side fact the CLI asks this daemon for — the proxy's publish
    /// outcome is a host fact the same way the answerer's state is, never
    /// something the guest could vouch for, and it is the CLI's only way to
    /// say *why* the proxy is down rather than that it merely is.
    ProxyNotServing {
        /// The port the supervisor reserved and the guest could not publish.
        port: u16,
        /// What kept the proxy from serving on that port.
        cause: ProxyDownCause,
    },
}

/// Why a VM host daemon says its VM's hostname proxy is not serving (T93):
/// the terminal publish outcomes the supervisor itself reached — the port
/// it reserved is held by another process on the host, or the draws to find
/// a free one ran out — or that its publish is unconfirmed, the one
/// non-terminal state: the VM is up, the publish is not one the host saw. A
/// host that merely has no switch to publish through says nothing here: that
/// boot's proxy never attempted a publish, and its story stays the daemon
/// log's, not a cause this status could name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyDownCause {
    /// Another process on the host holds the published port — for a port
    /// the operator pinned this fails the start outright; for a drawn one
    /// it is what every redraw skipped.
    PortHeld,
    /// The drawn port's publish tries ran out: every port the reservation
    /// drew was already taken when the guest tried to publish it.
    RedrawsRanOut,
    /// The VM came up but the guest never reported the publish, and the
    /// supervisor could not attribute the port to this VM's own forwarder:
    /// nothing answers on it, or its holder is one the host does not let
    /// this user see. Not a failure — the VM stays up — but not a publish
    /// the host can vouch for either, so the surfaces say "unconfirmed"
    /// rather than "serving" until the guest's late report clears it.
    PublishUnconfirmed,
    /// The VM came up with its publish unconfirmed, and the guest's late
    /// report then said the port is held: the VM stays up with no hostname
    /// proxy — not a start failure, so it never reads like one. Names the
    /// holder as the host saw it when the report landed (`pid <pid>
    /// (<exe>)`), or `None` when the host would not name it.
    PortHeldAfterStart {
        /// Who holds the port, when the host let the supervisor see it.
        holder: Option<String>,
    },
}

/// The hostname proxy's terminal publish outcome the status reply carries
/// beside the answerer's state (T93): the port the failure is about, and
/// its named cause. A sibling of [`ZoneAnswererStatus`] on
/// [`AnswererStatusReply`], never a replacement for it — the answerer's
/// state is a fact about the machine's zone answerer and the proxy's
/// publish outcome a fact about the proxy, and one reply can carry both
/// without either substituting for the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyDown {
    /// The port the supervisor reserved and the guest could not publish.
    pub port: u16,
    /// What kept the proxy from serving on that port.
    pub cause: ProxyDownCause,
}

/// The answerer-status verb's answer (T93): the machine's zone-answerer
/// state as the daemon holds it ([`ZoneAnswererStatus`]), with the
/// hostname proxy's publish outcome — when the supervisor reached a cause
/// that names one — riding beside it as [`Self::proxy_down`] rather than
/// in place of it. The proxy-down cause is a fact about the proxy, never
/// a state of the answerer: substituting it for the answerer's state
/// dropped the zone-answerer facts entirely, leaving the CLI unable to
/// name who answers the zone or to probe for native DNS while the proxy
/// was down or its publish unconfirmed.
///
/// The wire shape is the status's own flat document — `state` at the top
/// level — with `proxy_down` an optional sibling key: a client that
/// predates the field ignores it (unknown fields are not refused), and a
/// client that knows it reads `None` from a daemon that predates it. The
/// older substituting shape — `state: "proxy_not_serving"` naming no
/// answerer fact — stays a variant a new client still parses, for the
/// daemons that still send it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnswererStatusReply {
    /// The machine's zone-answerer state, flattened so `state` stays at
    /// the document's top level, exactly where every reader of the
    /// status verb looks for it.
    #[serde(flatten)]
    pub answerer: ZoneAnswererStatus,
    /// Why this VM's hostname proxy is not serving, when the supervisor
    /// reached a cause that names it: the port the failure is about and
    /// its cause. `None` in every state where the status says nothing
    /// about the proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_down: Option<ProxyDown>,
}

impl<'de> Deserialize<'de> for AnswererStatusReply {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Manual on purpose: `flatten` inside an untagged variant's
        // payload is a shape serde cannot deserialize (it buffers into a
        // private format the untagged machinery rejects), so the reply
        // splits instead — the document whole, the sibling key out, the
        // rest through the status's own tagged shape, and the sibling
        // parsed as the fact it names.
        let whole = serde_json_lenient::Value::deserialize(deserializer)?;
        let mut object = match whole {
            serde_json_lenient::Value::Object(map) => map,
            other => {
                return Err(serde::de::Error::custom(format!(
                    "the answerer status is a JSON object; got {other}"
                )));
            }
        };
        // The sibling is read leniently: a cause this client does not know
        // (a newer daemon's variant) reads as no proxy fact, never as a
        // decode failure that would drop the answerer's state with it —
        // the displacement the sibling exists to remove.
        let proxy_down = object
            .remove("proxy_down")
            .and_then(|value| serde_json_lenient::from_value::<Option<ProxyDown>>(value).ok())
            .flatten();
        let answerer = serde_json_lenient::from_value(serde_json_lenient::Value::Object(object))
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            answerer,
            proxy_down,
        })
    }
}

/// The addresses a successful registration hands back
/// ([`boxes::BoxAddresses`]): the box's switch address and its published
/// loopback address, both allocated on the host from the address plan the
/// host switch serves — the same pair the create request carries so the
/// in-VM daemon attaches with it.
///
/// The one reply line the control socket answers any verb with: the handed
/// addresses, or the reason the verb did not happen. A registration hands
/// the allocated pair and the box id the row holds back
/// ([`RegisteredBox`]); a withdrawal echoes the pair it withdrew by, so
/// the client can check the daemon meant the row it asked about; the status
/// verb answers the answerer's state. Untagged so the reply stays one flat
/// JSON object either way.
///
/// The untagged order carries the same rule
/// [`Registered`](Self::Registered) documents: a variant is tried before
/// any it is a strict superset of. The ask shapes are disjoint from every
/// older one by a required field each carries and no other does —
/// [`AsksSubscribed`](Self::AsksSubscribed) its `subscribed`,
/// [`PendingAskOffer`](Self::PendingAskOffer) its `ask_id`,
/// [`PendingAskDismissed`](Self::PendingAskDismissed) its `dismissed`,
/// [`AskAnswerRecorded`](Self::AskAnswerRecorded) its `recorded`,
/// [`AskAdmit`](Self::AskAdmit) its `ask` tag — but two of them also carry
/// a port and a protocol, so a `PortRecorded` document is a strict subset
/// of their fields: they are placed before it rather than after, so an
/// offered ask cannot decode as a recorded port. The older newer shapes
/// stay disjoint the same way — [`Row`](Self::Row) its
/// `egress_allow_list`, [`NoRow`](Self::NoRow) its `no_row`,
/// [`PortRecorded`](Self::PortRecorded) its `proto`,
/// [`NameHeld`](Self::NameHeld) its `held` — so no document of
/// one can decode as another's, and the order among them is free.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum BoxControlReply {
    /// The record-ask-answer verb's answer for an ask that already ended
    /// (NET-045): how it ended, and the port and protocol it was about.
    /// Nothing is recorded. `already_ended` is required — the marker that
    /// keeps this document from decoding as any other reply; placed first,
    /// before every shape whose fields are a subset of its own.
    AskAlreadyEnded {
        /// The ask the late answer named.
        ask_id: AskId,
        /// The port the ask was about.
        port: u16,
        /// The protocol the ask was about.
        proto: IpProto,
        /// How the ask ended.
        already_ended: AskLateEnd,
    },
    /// The subscribe-asks verb's answer: the row's box id the client is
    /// now attached to. `subscribed` is required — the marker that keeps
    /// this document from decoding as any other reply, a registration's
    /// id-carrying answer included.
    AsksSubscribed {
        /// The marker: always `true`, carried so the untagged reply
        /// discriminates this from every other shape.
        subscribed: bool,
        /// The row's box id the subscription is attached to.
        #[serde(with = "boxes::box_id_hex")]
        box_id: BoxId,
    },
    /// A pending ask, pushed to a subscribed client's connection
    /// (NET-045): the ask's id, the row, the port and the protocol — the
    /// host row's own fields, never a guest-supplied string, because the
    /// dialog the client renders is built from these alone. Carries an
    /// `ask_id` no other reply shape has, and is placed before
    /// [`PortRecorded`](Self::PortRecorded), whose port and protocol are
    /// a subset of its fields.
    PendingAskOffer(PendingAskOffer),
    /// A pending ask taken away from a subscribed client: another client
    /// recorded the first answer, the ask was cancelled, or the client's
    /// own subscription ended — the dialog it may still be showing is not
    /// the one that decides. `dismissed` is required — the marker.
    PendingAskDismissed {
        /// The ask that is no longer this client's to answer.
        ask_id: AskId,
        /// The marker: always `true`, carried so the untagged reply
        /// discriminates this from every other shape.
        dismissed: bool,
    },
    /// The record-ask-answer verb's answer: the ask the daemon recorded
    /// the client's answer against — the first answer, because every
    /// later one is refused as an unknown-or-consumed id and answers
    /// [`Error`](Self::Error) instead. `recorded` is required — the
    /// marker.
    AskAnswerRecorded {
        /// The ask whose first answer this was.
        ask_id: AskId,
        /// The marker: always `true`, carried so the untagged reply
        /// discriminates this from every other shape.
        recorded: bool,
    },
    /// The ask admit's answer ([`AskAdmitOutcome`]): the ask's end, as a
    /// `ask`-tagged document no older reply shape can decode as.
    AskAdmit(AskAdmitOutcome),
    /// The registration succeeded: the allocated addresses and the box id
    /// the published row holds ([`RegisteredBox`]) — the reply the register
    /// verb answers with. The withdrawal never answers this: it has no id
    /// to hand back, and the addresses echo it has always answered with
    /// stays its answer ([`Addresses`](Self::Addresses)).
    ///
    /// First in the order on purpose. The reply is untagged and serde
    /// ignores a document's unknown fields, so a variant whose fields are
    /// a strict superset of another's must be tried before it: an
    /// id-carrying reply parsed as `Addresses` would silently drop the
    /// id, and the client would record no id for a box the host named. A
    /// reply that carries no `box_id` — from a daemon that predates ids —
    /// fails this variant and parses as `Addresses`: the registration
    /// succeeded, and the client simply records no id for the box.
    Registered(RegisteredBox),
    /// The verb succeeded: a withdrawal's echo of the pair the row went by,
    /// and a registration's answer on a daemon that predates box ids.
    Addresses(BoxAddresses),
    /// An admit or a retire of a `host_ip` box's policy was answered: the
    /// session back, `resident` saying which — `true` the gate holds the
    /// box's policy now, `false` it holds none for the session. The
    /// `resident` marker is this shape's own field, so no other reply
    /// decodes as it.
    HostIpBox {
        /// The session the admit or the retire was about.
        session_id: boxes::SessionId,
        /// The marker: whether the gate holds the box's policy now.
        resident: bool,
    },
    /// A hold or a release was answered: the name back, `held` saying
    /// which — `true` a hold the table now keeps, `false` a release that
    /// freed one (or found none).
    NameHeld {
        /// The name the hold or the release was about.
        name: String,
        /// The marker: whether the table holds the name now.
        held: bool,
    },
    /// The verb failed: `error` is a sentence naming why, for the client to
    /// warn with.
    Error { error: String },
    /// The answerer-status read succeeded: the state of the machine's
    /// zone answerer as the daemon holds it, with the hostname proxy's
    /// publish outcome riding beside it as a sibling rather than in
    /// place of it ([`AnswererStatusReply`] — T93). The flat `state` key
    /// stays where every reader of the status verb looks for it, so an
    /// older client still parses the answerer state and merely misses
    /// the sibling.
    Status(AnswererStatusReply),
    /// The read-only row verb's answer for a live box: the row's switch
    /// address, its derived egress allow-list, and its declared and
    /// runtime-admitted ports ([`BoxRow`]).
    Row(BoxRow),
    /// The read-only row verb's answer for a name no live box holds: the
    /// name back, with `no_row` marking the shape, so a reader cannot
    /// mistake "the row is gone" for a parse failure. `no_row` is required
    /// — the marker that keeps this document from decoding as any other
    /// reply.
    NoRow {
        /// The name that was asked about.
        name: String,
        /// The marker: always `true`, carried so the untagged reply
        /// discriminates this from a live row's answer.
        no_row: bool,
    },
    /// A port report was recorded: the port and protocol the host now holds
    /// — the one reply both report verbs answer with, the withdrawal
    /// included, because a withdrawal's goal state holds even when the
    /// port was never admitted.
    PortRecorded {
        /// The port the report named.
        port: u16,
        /// The protocol the report named.
        proto: IpProto,
    },
    /// A release or release-cancel was answered: `acted` says whether the
    /// daemon did anything (false: it hosted no interim, or had no release
    /// pending), and `detail` is the sentence it logged.
    AnswererRelease {
        /// Whether the request changed anything.
        acted: bool,
        /// What the daemon did, as its log line said it.
        detail: String,
    },
    /// A grant opened for a spec hash (NET-165). `grant_row` is required —
    /// the marker that keeps this document from decoding as any other reply.
    BuildGrantOpened(Box<OpenedBuildGrant>),
    /// The spec hash is not in the box's table, so the build follows the
    /// box's own rules (NET-169). `no_build_grant` is the marker.
    NoBuildGrant {
        /// The marker: always `true`.
        no_build_grant: bool,
    },
    /// The answer of the verbs that change a table or end a grant.
    /// `build_table` is the marker.
    BuildTable {
        /// The marker: always `true`.
        build_table: bool,
    },
    /// The answer to [`BoxControlRequest::RevokeEndedRun`]: whether the host
    /// sent a revocation. `false` for a box it holds no credentialed lane
    /// for. `run_revoked` is the marker.
    RunRevoked {
        /// Whether a revocation was sent.
        run_revoked: bool,
    },
    /// The row-standing read's answer: whether the host holds a row at the
    /// switch address asked about. `row_standing` is required — the marker
    /// that keeps this document from decoding as any other reply.
    RowStanding {
        /// The switch address that was asked about.
        switch_address: std::net::Ipv4Addr,
        /// Whether a row stands at it.
        row_standing: bool,
    },
    /// The proxy-listening read's answer: whether the Box Egress Proxy's
    /// listener is live on the host. `false` when the host runs no proxy.
    /// `listening` is required — the marker that keeps this document from
    /// decoding as any other reply.
    ProxyListening {
        /// Whether the proxy's listener is live.
        listening: bool,
    },
    /// The proxy-ports read's answer (NET-154): every host port the VM's
    /// hostname proxy serves on, the preferred port first. One port while
    /// the proxy serves on one, two once a proxy that started on a
    /// substitute port took its preferred port back. Empty when the proxy
    /// serves on no host port. `proxy_ports` is required — the marker that
    /// keeps this document from decoding as any other reply.
    ProxyPorts {
        /// The host ports, the preferred first.
        proxy_ports: Vec<u16>,
    },
    /// An audit report's answer: whether the host wrote a record for it.
    /// `false` when the host's per-box cap suppressed the record, which the
    /// host counts in its log instead. `audited` is required — the marker
    /// that keeps this document from decoding as any other reply.
    Audited {
        /// Whether a record was written.
        audited: bool,
    },
    /// The mint verb's answer (BOX-002): the id the VM host daemon minted
    /// for the box the in-VM daemon is about to create. It is also the
    /// answer to a `host_ip` registration ([`RegisterBoxRequest::host_ip`]):
    /// the box's id, with no address. `minted_box_id` is required — the marker that keeps this document from decoding as any
    /// other reply.
    BoxIdMinted {
        /// The box's id. The in-VM daemon files the box's record under it.
        #[serde(with = "boxes::box_id_hex")]
        minted_box_id: BoxId,
    },
}

/// The request for a [`CreateSession`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateSessionRequest {
    /// Out-of-band session config.
    pub config: BoxConfig,
    /// The build the caller expects the daemon to be. When set, the daemon
    /// compares it against its own version and fails the RPC with
    /// [`version_skew_message`] *before allocating anything*, so a skewed pair
    /// cannot leave a half-built session behind (#1251). `None` asserts
    /// nothing and behaves exactly as this RPC always has — which is what a
    /// client sends when the operator set [`SKEW_OVERRIDE_VAR`], since a
    /// daemon-side refusal is not something a client-side override could
    /// downgrade to a warning.
    ///
    /// Carried here rather than checked by a preceding [`GetVersion`] because
    /// this is the first RPC of the activation path, and that path must not
    /// pay a round trip for a check the create can make itself.
    ///
    /// A daemon that predates this field ignores it —
    /// [`CreateSessionRequest`] is not `deny_unknown_fields`, deliberately, so
    /// that older clients keep working — and is caught instead by the
    /// [`CreateSessionResponse::daemon_version`] it fails to echo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub must_match_version: Option<String>,
    /// The box's spec, as the client built it from the project's entry and
    /// the command's flags (BOX-068): a JSON object whose `v` names the
    /// spec's shape. The daemon stores it beside the box's record before the
    /// box starts, and refuses a create whose spec is not such an object.
    /// `None` comes from three senders: a client that predates the field,
    /// the dashboard create (#2635), and `min task run` of an interactive
    /// task (#2411). The daemon then files a record with no stored spec.
    ///
    /// The client validates `[network] egress`, `[network] ingress`,
    /// `[network.bep]` and `[secrets]`, and the request carries them to the
    /// daemon unchanged, key for key (BOX-080).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<serde_json_lenient::Value>,
    /// Whether the create asks for a fresh instance (BOX-163). The daemon
    /// names the box `<name>-<n>`, with the smallest `n` that no retained
    /// record on the host uses, and never refuses it for a held name.
    /// Nobody wrote `<name>-<n>`, so a reserved or box-id-form `<name>`
    /// takes a number too (`local` becomes `local-1`). Only a `<name>`
    /// that is not one DNS label refuses it, with [`NAME_RULE_EXIT_CODE`].
    /// `false`, the default, names the box `<name>`. A requested name
    /// that any retained box has, in any state, refuses the create
    /// ([`HeldNameRefusal`]), and one that breaks a naming rule refuses
    /// it with [`NAME_RULE_EXIT_CODE`].
    /// A derived name is never refused: when a retained record in any
    /// state has it, or it is reserved or of box-id form, the box takes
    /// the smallest free `<name>-<n>`, and the reply's
    /// [`CreateSessionResponse::name_not_taken`] says so. A daemon that
    /// predates the field reads every create as `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fresh_instance: bool,
}

/// The refusal of a [`CreateSession`] whose name another box on the host
/// has, in any state (BOX-007, BOX-163). The daemon sends its
/// [`Display`](std::fmt::Display) text as the reply's error, and a client
/// reads it back with [`Self::from_error`], so one definition spells and
/// parses it.
///
/// The refusal names the holder and its state only to a caller who may
/// read that box: the daemon read its record, and it names the caller as
/// its creator. For any other caller, `holder_name` is `None`, and the
/// text says only that the name is taken.
///
/// `holder` is `None` with a `holder_name` on the client too: the VM host
/// refused the box's registration under the name, and the in-VM daemon
/// could not say which box holds it. The refusal then names the held
/// spelling alone. Every form ends the command with [`Self::EXIT_CODE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldNameRefusal {
    /// The name the create asked for.
    pub name: String,
    /// The box that has the name, when it is known and the caller may
    /// read it.
    pub holder: Option<SessionId>,
    /// The holder's name, with the case it was given, when the caller may
    /// read it.
    pub holder_name: Option<String>,
    /// The holder's state word (`running`, `stopped`, ...), when it is
    /// known and the caller may read it.
    pub state: Option<String>,
}

/// The exit code a client ends with when the daemon refuses a create's
/// requested name or a rename's new name for a naming rule (BOX-007):
/// not one DNS label, reserved, or of box-id form. The reply's text is
/// [`boxes::box_name::NameRuleRefusal`]'s.
pub const NAME_RULE_EXIT_CODE: u8 = 2;

/// The exit code of a [`RenameSession`] refusal, read from the reply's
/// error: [`NAME_RULE_EXIT_CODE`] for a name that breaks a naming rule,
/// [`HeldNameRefusal::EXIT_CODE`] for a name another box has, and `None`
/// for any other failure. A daemon that predates BOX-007 sends
/// `invalid box name: ...` for a name rule and `The name \`self\` is
/// reserved. ...` for `self`, and those read as the name-rule code too.
#[must_use]
pub fn rename_refusal_exit_code(error: &str) -> Option<u8> {
    use boxes::box_name::{NameRuleRefusal, RenameRefusal};
    let name_rule = NameRuleRefusal::is_text(error)
        || error.starts_with("invalid box name: ")
        || error == "The name `self` is reserved. Choose another name.";
    // The holder is named to its reader, else the name is said to be taken.
    let held = (error.starts_with("The ") && error.contains(" holds the name `"))
        || (error.starts_with(RenameRefusal::TAKEN_LEAD)
            && error.ends_with(RenameRefusal::TAKEN_TAIL));
    if name_rule {
        Some(NAME_RULE_EXIT_CODE)
    } else if held {
        Some(HeldNameRefusal::EXIT_CODE)
    } else {
        None
    }
}

impl HeldNameRefusal {
    /// The exit code a client ends with on this refusal (BOX-163, as
    /// BOX-010 for a rename).
    pub const EXIT_CODE: u8 = 2;

    const HEAD: &'static str = "Cannot create a session named `";
    const NAME_END: &'static str = "`: ";
    const TAKEN: &'static str = "the name is taken.";
    const SESSION: &'static str = "session `";
    const HOLDS: &'static str = " holds that name.";

    /// The refusal a create reply's `error` carries, or `None` when the
    /// error is any other failure.
    pub fn from_error(error: &str) -> Option<Self> {
        let rest = error.strip_prefix(Self::HEAD)?;
        let (name, rest) = rest.split_once(Self::NAME_END)?;
        if rest.starts_with(Self::TAKEN) {
            return Some(Self {
                name: name.to_string(),
                holder: None,
                holder_name: None,
                state: None,
            });
        }
        let rest = rest.strip_prefix("the ")?;
        let (state, rest) = rest.split_once(Self::SESSION)?;
        let state = state.trim_end();
        // A box name is a DNS label, so it holds no backtick.
        let (holder_name, rest) = rest.split_once('`')?;
        let holder = if rest.starts_with(Self::HOLDS) {
            None
        } else {
            let (holder, _) = rest.strip_prefix(" (")?.split_once(')')?;
            if !rest.contains(Self::HOLDS) {
                return None;
            }
            Some(SessionId::parse_str(holder).ok()?)
        };
        Some(Self {
            name: name.to_string(),
            holder,
            holder_name: Some(holder_name.to_string()),
            state: (!state.is_empty()).then(|| state.to_string()),
        })
    }
}

impl std::fmt::Display for HeldNameRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            name,
            holder,
            holder_name,
            state,
        } = self;
        let (head, end, holds) = (Self::HEAD, Self::NAME_END, Self::HOLDS);
        let Some(holder_name) = holder_name else {
            return write!(f, "{head}{name}{end}{} Choose another name.", Self::TAKEN);
        };
        let state = state
            .as_deref()
            .map(|s| format!("{s} "))
            .unwrap_or_default();
        match holder {
            Some(holder) => write!(
                f,
                "{head}{name}{end}the {state}session `{holder_name}` ({holder}){holds} \
                 Rename that session with `min box rename {holder} <new-name>`, \
                 or choose another name.",
            ),
            None => write!(
                f,
                "{head}{name}{end}the {state}session `{holder_name}`{holds} Choose another name.",
            ),
        }
    }
}

impl std::error::Error for HeldNameRefusal {}

impl CreateSessionRequest {
    /// A create request for a box named `name` over `project_path`, with
    /// the given network mode and policy. Everything else takes the value
    /// a plain create sends: no handed addresses or box id, no task
    /// addresses, hooks on, not ended with a run, no attrs, no sealed
    /// deliveries, no root certificate, the session verb, no project root,
    /// no host-address registration name, no version assertion, no spec,
    /// and no fresh instance.
    pub fn new(
        name: impl Into<String>,
        project_path: paths::HostAbsPath,
        network: NetworkMode,
        policy: BoxPolicy,
    ) -> Self {
        Self {
            config: BoxConfig {
                name: Some(name.into()),
                project_path,
                network,
                policy,
                task_addresses: Vec::new(),
                box_id: None,
                box_addresses: None,
                hooks_enabled: default_hooks_enabled(),
                ends_with_run: false,
                attrs: Default::default(),
                sealed_deliveries: Vec::new(),
                root_certificate: None,
                host_trusted_cas: Vec::new(),
                creating_verb: CreatingVerb::default(),
                project_root: None,
                host_ip_registration: None,
                project_name: None,
            },
            must_match_version: None,
            spec: None,
            fresh_instance: false,
        }
    }
}

/// The response for a [`CreateSession`] RPC: the allocated session.
///
/// The session's loadout is not composed yet — the returned id is
/// what the client names it by in the [`ConfigureLoadout`] that
/// follows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateSessionResponse {
    /// Daemon-assigned session id.
    pub id: SessionId,
    /// The build this daemon runs, so a client can assert the pair matches
    /// without spending a round trip on [`GetVersion`]. `None` from a daemon
    /// that predates the field — see [`UNVERSIONED_DAEMON`] for why that is a
    /// skew rather than an unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    /// Why `<name>.local.min.internal` hostnames will not route, when they
    /// will not — see [`ListSessionsResponse::hostname_routing_unavailable`].
    ///
    /// Carried on the activation reply as well as the list because activation
    /// is where a user is about to rely on it, and the session comes up
    /// looking healthy either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname_routing_unavailable: Option<String>,
    /// The port the host-side hostname proxy is serving on — see
    /// [`ListSessionsResponse::hostname_proxy_port`].
    ///
    /// Carried on the activation reply as well as the list for the same
    /// reason as `hostname_routing_unavailable`: activation is where the
    /// user is about to rely on the names this port routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname_proxy_port: Option<u16>,
    /// The UDP port the box-zone answerer is serving on — see
    /// [`ListSessionsResponse::zone_answerer_port`].
    ///
    /// Carried on the activation reply as well as the list for the same
    /// reason as `hostname_proxy_port`: activation is where the user is
    /// about to point `HTTP(S)_PROXY` — and the host resolver — at this
    /// daemon's ports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_answerer_port: Option<u16>,
    /// Whether the daemon's session-start bind probe found the reserved local
    /// range absent — the interim verdict, true when this session is on the
    /// shared `127.0.0.1` interim rather than the range (NET-123).
    ///
    /// A client that reads `true` surfaces the naming advisory again
    /// (NET-122): a session on the interim is a fact nothing else shows.
    /// The interim ends when the range is installed on the host — on macOS
    /// the root-held boot step design §7.1 folds into the same advisory
    /// command, not yet part of the command the client renders.
    /// `false` from a daemon that predates
    /// the field is the safe read — nothing downstream is gated on it; the
    /// advisory a client prints from its own host-resolver detection is not,
    /// and the [`Self::daemon_version`] gate already refuses a daemon that
    /// old.
    #[serde(default)]
    pub interim_loopback: bool,
    /// Whether the serving daemon opted out of the deny-all egress default
    /// (NET-077). The rollout's one fact the client cannot know from its
    /// own build: the phase is a build-time constant both sides share
    /// ([`boxes::EGRESS_DEFAULT_PHASE`]), but the opt-out is set on the
    /// daemon alone. Carried here — on the reply the activation path
    /// already holds — so `min session activate` can keep its in-force note
    /// (NET-074) off a deployment that opted out: its bare boxes keep
    /// allow-all, and a note saying deny-all would be false there. (The
    /// field first carried the announcement, NET-076, now retired; it stays
    /// for client and daemon skew.)
    ///
    /// `None` from a daemon that predates the field — and a daemon that
    /// predates it cannot have the opt-out flag either, so a client reading
    /// `None` reads it as not opted out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_all_opt_out: Option<bool>,
    /// Whether this daemon's box-zone answerer is bound in its own namespace
    /// — see [`ListSessionsResponse::answerer_bound`] for what that fact
    /// does and does not say. Carried on the activation reply, beside the
    /// answerer's port it is the answerer's own half of, because activation
    /// is where the user is about to rely on the names the surface answers.
    #[serde(default)]
    pub answerer_bound: bool,
    /// The classifier advisory this host's verdict owes the session start
    /// (NET-079): `Some` only when both halves it is about are true — the
    /// daemon is not running inside a microVM, whose causes name its
    /// image's builder rather than anything the person starting a session
    /// could run, and the session is a host-address box, whose verdict is
    /// the one the host's cgroup tree decides — and that host cannot
    /// decide it per box, naming the cause in
    /// words, the state that leaves the box in — unenforced, except that
    /// a deny-all declaration is refused at placement while the probe
    /// that would decide it cannot be read — and the exact command that
    /// installs the
    /// classifier's privileged step only when that step is the cause that
    /// is missing, because a host that cannot confine a box is not
    /// cleared by installing anything. Spelled by the daemon, which is
    /// the one that read the host; printed by the client verbatim, and
    /// never a prompt — running the command (and any privilege prompt it
    /// carries) is the person's act, never the session start's: the start
    /// still hands the box the host's address and runs it unenforced, and
    /// only a deny-all declaration is refused later, at placement, while
    /// the probe that would decide it cannot be read.
    ///
    /// `None` from a host that decides per box: silence is that host's
    /// state, and a client reading `None` prints exactly what it printed
    /// before this field. `None` from a daemon that predates it reads the
    /// same way — nothing said, so nothing to print.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classifier_advisory: Option<String>,
    /// The per-box egress enforcement this host's verdict gives a
    /// host-address session (NET-079): `per_box` when this host can decide
    /// a box's verdict on a classifier leaf of its own, `none` when it
    /// cannot and the box runs with the host's address and no verdict of
    /// its own. Spelled in the machine spelling the daemon's log line and
    /// the other replies use, so a script reads the state as data and not
    /// by parsing the prose around it. `None` for a session that is not
    /// host-address: an own-address or none box's verdict is decided on
    /// address leases, never on the host's cgroup tree.
    ///
    /// The same derivation the listing and the policy read answer through,
    /// with the same refusal gate: the session this create is minting has
    /// no launch record yet, so the daemon's one classifier fact is the
    /// best either half of it knows, and the box the gate refuses — a
    /// deny-all host-address box the host cannot enforce, the one its own
    /// launch would refuse — carries no enforcement value anywhere.
    /// Never recorded at create: only a launch writes the box's own
    /// outcome. `None` from a daemon that
    /// predates the field is that daemon's silence, never a decided
    /// `per_box`: a client that reads nothing here claims nothing from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip_enforcement: Option<String>,
    /// The name the box took. `None` from a daemon that predates the
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The name a create with no requested name did not get, and why.
    /// `None` when the create took the first name it derived, when the
    /// request named the box, for a fresh instance, and from a daemon
    /// that predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_not_taken: Option<NameNotTaken>,
}

/// The name a create with no requested name did not get (BOX-163,
/// BOX-211): the daemon gave the box the smallest free `<name>-<n>` in its
/// place, and never refused the create.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NameNotTaken {
    /// The name the create derived first.
    pub name: String,
    /// Why the box did not get it.
    pub reason: NameTakenReason,
}

/// Why a derived name was taken.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NameTakenReason {
    /// A box on the host has the name, in any state. `holder` is `None`
    /// when the caller may not read that box.
    Held {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        holder: Option<NameHolder>,
    },
    /// The name is reserved.
    Reserved,
    /// The name has the form of a box id.
    BoxIdForm,
}

/// The box that has a name a create did not get.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NameHolder {
    /// The box's id.
    pub id: SessionId,
    /// The box's name, with the case it was given.
    pub name: String,
    /// The box's state word: `pending`, `materializing`, `running`,
    /// `stopped` or `exited`.
    pub state: String,
}

impl OneshotSshRpc for CreateSession {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "CreateSession");
    type Request<'a> = CreateSessionRequest;
    type Response = CreateSessionReply;
}

/// The reply to a [`CreateSession`]: the allocated session, or a refusal.
///
/// The wire form of [`Errorable`], with optional fields on the refusal. A
/// refusal that has a defined error carries its code, the exit code the
/// client ends with, and the next step (#3276). A reply from a daemon that
/// predates the fields, and every refusal with no defined error, carries
/// `error` alone and still decodes. A client that reads no code ends the
/// way it ends on any other refusal.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum CreateSessionReply {
    Ok(CreateSessionResponse),
    Err {
        /// The refusal for the user: what was refused, why, and the next
        /// step.
        error: String,
        /// The refusal's defined error, such as
        /// `gatehouse_unenrolled_node`, for the machine-mode answer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        /// The exit code the client ends with on this refusal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<u8>,
        /// The next step alone, for the machine-mode answer's hint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
}

impl CreateSessionReply {
    /// A refusal that carries its text alone.
    #[must_use]
    pub fn refused(error: impl Into<String>) -> Self {
        Self::Err {
            error: error.into(),
            code: None,
            exit_code: None,
            hint: None,
        }
    }

    /// The allocated session. Panics on a refusal.
    pub fn unwrap(self) -> CreateSessionResponse {
        match self {
            Self::Ok(created) => created,
            Self::Err { error, .. } => panic!("unwrap of error value: {error}"),
        }
    }

    /// The allocated session, or `None` on a refusal.
    pub fn ok(self) -> Option<CreateSessionResponse> {
        match self {
            Self::Ok(created) => Some(created),
            Self::Err { .. } => None,
        }
    }

    /// The refusal text, or `None` when the create succeeded.
    pub fn err(self) -> Option<String> {
        match self {
            Self::Ok(_) => None,
            Self::Err { error, .. } => Some(error),
        }
    }
}

/// An RPC to compose a session's loadout, completing its create flow.
///
/// Split from [`CreateSession`] because the composer reads the
/// project config out of the session's *daemon-side workspace*, which
/// only holds the project files once the client has streamed them up
/// via `WorkspaceFilesTarZst` — the record's `project_path` is a path
/// on the client's machine, which the daemon generally can't read.
/// So the client creates the session, populates its workspace, and
/// only then configures the loadout.
pub struct ConfigureLoadout;

/// An RPC that tells the daemon what `min` prepared for a box's builds
/// (NET-165): the task addresses of the box's own build row, and on a host
/// with no VM the box's build grant table. On a VM-backed host the table goes
/// to the VM host daemon and never to the guest.
pub struct PrepareBuildBoxes;

/// The request for a [`PrepareBuildBoxes`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrepareBuildBoxesRequest {
    /// The box the builds run for.
    pub session_id: SessionId,
    /// The task addresses of the box's own build row. A host-address box has
    /// none of its own, so `min` registers this row for its builds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_addresses: Vec<std::net::Ipv4Addr>,
    /// The box's build grant table, on a host with no VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<BuildGrantTable>,
}

/// The response for a [`PrepareBuildBoxes`] RPC.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrepareBuildBoxesResponse {}

impl OneshotSshRpc for PrepareBuildBoxes {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "PrepareBuildBoxes");
    type Request<'a> = PrepareBuildBoxesRequest;
    type Response = Errorable<PrepareBuildBoxesResponse>;
}

/// The request for a [`ConfigureLoadout`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigureLoadoutRequest {
    /// The session to configure, from [`CreateSessionResponse::id`].
    pub session_id: SessionId,
    /// Client-side Phase 1 contribution. Defaulted (empty) by
    /// callers that aren't composing a session, which take the
    /// empty-contribution fast path to
    /// [`ConfigureLoadoutResponse::Materialized`].
    #[serde(default)]
    pub contribution: boxes::wire::request::WireContribution,
}

/// The response for a [`ConfigureLoadout`] RPC.
///
/// Both variants are part of the Phase 2 flow and reachable on the
/// wire: `Materialized` when the daemon's composer finalizes in one
/// shot (the session record is now
/// [`Materializing`](boxes::BoxState::Materializing), not
/// yet `Active`), `Pending` when it collects items the client must
/// gate before composition completes (the client follows up via
/// `SubmitVerdict`).
///
/// In both `Materialized` branches the client still has to upload
/// patches and call `FinalizeSession` before the session is
/// attachable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConfigureLoadoutResponse {
    /// No items need user gating; composition is complete and the
    /// session record has advanced to
    /// [`Materializing`](boxes::BoxState::Materializing).
    /// The client still has to upload the composition's patches
    /// and call `FinalizeSession` before the session becomes
    /// attachable.
    Materialized,
    /// Items need client-side gating. The session stays in
    /// [`Pending`](boxes::BoxState::Pending); the client
    /// follows up with `SubmitVerdict` carrying the same id.
    Pending {
        /// Pending items the client must gate.
        response: boxes::wire::request::ContributionResponse,
    },
}

impl OneshotSshRpc for ConfigureLoadout {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ConfigureLoadout");
    type Request<'a> = ConfigureLoadoutRequest;
    type Response = Errorable<ConfigureLoadoutResponse>;
}

/// An RPC to promote a `Materializing` session to `Active`.
///
/// The client uploads composition patches to the daemon via
/// `WorkspacePatchesTarZst`, then calls this RPC to signal "every
/// side-channel upload is in and I'm ready for the session to be
/// attachable." The daemon checks for the patches-ready marker
/// under `<workspace>/patches/` and refuses to finalize if the
/// upload never completed.
///
/// Idempotent: calling on an already-`Active` session returns
/// success. Refused with `InvalidInput` on `Pending` sessions
/// (configure the loadout first) or `Materializing` sessions
/// missing the patches marker.
pub struct FinalizeSession;

/// The request for a [`FinalizeSession`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FinalizeSessionRequest {
    /// The session to finalize.
    pub session_id: SessionId,
    /// The client decodes [`FinalizeSessionResponse::shared_port_collisions`],
    /// so the daemon may fill it. [`FinalizeSessionResponse`] is
    /// `deny_unknown_fields`: a client built before that field would refuse a
    /// reply carrying it and abort the activation, so the daemon reports the
    /// list only to a client that asks. Serde-defaulted, so an older client's
    /// request reads as `false`, and omitted when `false`, so the request an
    /// older daemon reads is unchanged — it ignores the key either way.
    #[serde(default, skip_serializing_if = "is_false")]
    pub report_shared_port_collisions: bool,
}

/// Serde helper: omit a `false` request flag, so the request matches the one
/// a client that predates the flag sends.
fn is_false(v: &bool) -> bool {
    !*v
}

/// The response for a [`FinalizeSession`] RPC.
///
/// Carries what the session's `on_activate` hooks did, so the client can
/// report it: a hook that ran is otherwise invisible to the user, since
/// activation is headless and its output goes to the daemon log. A
/// *failing* activate hook fails the whole RPC instead, so anything
/// listed here succeeded.
/// `deny_unknown_fields`: a struct whose every field is optional parses
/// from *any* object, including `{"error": "..."}`. [`Errorable`] decodes
/// a refusal before the response, and this keeps a failed finalize from
/// decoding as a successful one with no hooks wherever the type is
/// decoded on its own.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FinalizeSessionResponse {
    /// One entry per `on_activate` hook that ran, in the order they ran.
    /// Serde-defaulted so a daemon that predates the field still answers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activate_hooks: Vec<RanHook>,
    /// True when the finalize's package check stepped aside — its deadline
    /// expired, or the session context or package graph could not be
    /// evaluated — rather than refusing an unknown package. The session
    /// still activates; the client warns so the operator knows unknown
    /// names will surface at first exec. Serde-defaulted and omitted when
    /// false so a daemon that predates the field still answers to an older
    /// client.
    #[serde(default, skip_serializing_if = "package_check_skipped_is_false")]
    pub package_check_skipped: bool,
    /// One entry per declared ingress port another box at the same shared
    /// address already holds, so this box's attach yields it (first-come):
    /// the port, and the box that holds it. The box still activates and
    /// serves its other ports; the client warns so the operator knows the
    /// declared mapping is served by the holding box, not this one.
    /// Serde-defaulted, so a reply from a daemon that predates the field
    /// decodes as empty; filled only when the request set
    /// [`FinalizeSessionRequest::report_shared_port_collisions`], because
    /// this struct is `deny_unknown_fields` and a client that predates the
    /// field would refuse the reply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_port_collisions: Vec<SharedPortCollision>,
}

/// A declared ingress port the box yields because another box at the same
/// shared loopback address holds it, as the finalize reply reports it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedPortCollision {
    /// The port both boxes declared and the holding box serves.
    pub port: u16,
    /// The holding box's name, as the warning names it.
    pub held_by: String,
}

/// What holds a declared host port that an activation refused (NET-144).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortHolder {
    /// Another box on this machine holds the port. Carries its box name.
    Box(String),
    /// No box in this daemon's hostname registry holds the port, so
    /// another program on this machine does. That program can be this
    /// daemon's own proxy or a box of another daemon on the machine.
    Host,
}

impl PortHolder {
    /// The holder as the daemon log names it: `box:<name>` or `host`.
    #[must_use]
    pub fn log_label(&self) -> String {
        match self {
            Self::Box(name) => format!("box:{name}"),
            Self::Host => "host".to_string(),
        }
    }
}

/// An activation refused because a declared ingress host port is already in
/// use on this machine (NET-144): the port, the box port the declaration
/// maps it to, and what holds it.
///
/// The refusal travels as the daemon's error text, which is exactly this
/// type's [`std::fmt::Display`]. The client reads it back with
/// [`Self::find_in`], so the two cannot drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInUseRefusal {
    /// The host port the declaration names.
    pub port: u16,
    /// The box port the declaration maps the host port to.
    pub box_port: u16,
    /// What holds the host port.
    pub holder: PortHolder,
}

/// The middle of the refusal's first line, after `Port <port>`.
const PORT_IN_USE_MIDDLE: &str = " is already in use on this machine by ";
/// The holder clause when no box holds the port.
const PORT_IN_USE_HOST: &str = "another program on this machine.";
/// The refusal's second line, up to the suggested host port.
const PORT_IN_USE_REMEDY: &str = "\nChoose another host port in --ingress (for example --ingress ";
/// The refusal's second line, after the suggested mapping.
const PORT_IN_USE_REMEDY_END: &str = ") or in [network] ingress in minimal.toml.";

impl PortInUseRefusal {
    /// The host port the remedy suggests: the next port up, or the one
    /// below when the refused port is the highest.
    #[must_use]
    pub fn suggested_port(&self) -> u16 {
        self.port
            .checked_add(1)
            .unwrap_or_else(|| self.port.saturating_sub(1))
    }

    /// The refusal inside `error`, if it carries one. The daemon's text can
    /// arrive inside other context, so the search does not need it to open
    /// the string.
    #[must_use]
    pub fn find_in(error: &str) -> Option<Self> {
        error
            .match_indices("Port ")
            .find_map(|(at, _)| Self::parse_at(&error[at + "Port ".len()..]))
    }

    fn parse_at(text: &str) -> Option<Self> {
        let digits = text.find(|c: char| !c.is_ascii_digit())?;
        let port: u16 = text[..digits].parse().ok()?;
        let rest = text[digits..].strip_prefix(PORT_IN_USE_MIDDLE)?;
        let remedy = rest.find(PORT_IN_USE_REMEDY)?;
        let holder = match &rest[..remedy] {
            PORT_IN_USE_HOST => PortHolder::Host,
            clause => PortHolder::Box(clause.strip_prefix("box ")?.strip_suffix('.')?.to_string()),
        };
        let mapping = &rest[remedy + PORT_IN_USE_REMEDY.len()..];
        let end = mapping.find(PORT_IN_USE_REMEDY_END)?;
        let (_, box_port) = mapping[..end].split_once(':')?;
        Some(Self {
            port,
            box_port: box_port.parse().ok()?,
            holder,
        })
    }
}

impl std::fmt::Display for PortInUseRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Port {}{PORT_IN_USE_MIDDLE}", self.port)?;
        match &self.holder {
            PortHolder::Box(name) => write!(f, "box {name}.")?,
            PortHolder::Host => f.write_str(PORT_IN_USE_HOST)?,
        }
        write!(
            f,
            "{PORT_IN_USE_REMEDY}{}:{}{PORT_IN_USE_REMEDY_END}",
            self.suggested_port(),
            self.box_port
        )
    }
}

impl std::error::Error for PortInUseRefusal {}

/// Serde helper: omit [`FinalizeSessionResponse::package_check_skipped`]
/// when it is `false`, so the common success payload is unchanged for
/// clients that predate the field.
fn package_check_skipped_is_false(v: &bool) -> bool {
    !*v
}

/// One hook that ran, as reported back to the client.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RanHook {
    /// Where it was declared, e.g. ``user loadout `dev` ``.
    pub declared_by: String,
    /// The hook's own description, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Tail of the hook's captured stdout and stderr, when it wrote
    /// any. Serde-defaulted so a daemon that predates the field still
    /// answers.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output: String,
}

impl OneshotSshRpc for FinalizeSession {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "FinalizeSession");
    type Request<'a> = FinalizeSessionRequest;
    type Response = Errorable<FinalizeSessionResponse>;
}

/// An RPC to rename an existing session.
pub struct RenameSession;

/// The request for a [`RenameSession`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenameSessionRequest {
    pub id: SessionId,
    pub new_name: String,
}

/// The response for a [`RenameSession`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RenameSessionResponse;

impl OneshotSshRpc for RenameSession {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "RenameSession");
    type Request<'a> = RenameSessionRequest;
    type Response = Errorable<RenameSessionResponse>;
}

/// The exit status an interactive attach ends with when the in-VM daemon
/// refused it because the VM host daemon withdrew the box's host-side row
/// (NET-138). The client reads it as its cue to ask the VM host daemon for
/// the row back ([`BoxControlRequest::ResumeBox`]), which reinstates it
/// from the host's own record of the box's creation under the same box id,
/// and to retry the attach one time. Only the interactive attach's channel
/// carries it: an exec channel ends the same refusal with 1.
///
/// This is the SSH channel's status, not `min`'s. `min` reads it as the
/// refusal only when the VM host holds no row of the box's own, and then
/// exits with 2 when another box holds the box's name, so the row cannot
/// come back under it, and with 1 when the row does not come back for
/// another reason or the retried attach is refused again. `min` exits with
/// this status when the box's shell exited with it, and when it could not
/// read the session's record, so could not check the row.
pub const ATTACH_ROW_ENDED_EXIT_STATUS: u32 = 253;

/// The exit status the daemon sends an interactive attach when the box's
/// entrypoint returned and so ended the box (BOX-038), where a detach
/// sends 0 (gominimal/minimal#4278). The record of the end can come a
/// moment after the attach ends, so without it `min` could not tell an
/// `exit` from a detach. It is wire-only: `min` reads the record and does
/// not exit with it.
pub const ATTACH_ENTRYPOINT_ENDED_EXIT_STATUS: u32 = 252;

/// An RPC to stop a running box and keep its record (BOX-013, BOX-018).
///
/// The daemon sends SIGTERM to every process in the box, waits its grace
/// period, sends SIGKILL to those still running, sets the record to
/// `stopped` and records an `exited` event. With `force`, it sends SIGKILL
/// to every process at once. The record, its events and the box's
/// filesystem stay until the box is reaped.
pub struct StopBox;

/// The request for a [`StopBox`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopBoxRequest {
    /// The box to stop.
    pub id: SessionId,
    /// Kill every process in the box at once, with no grace period.
    /// Absent, as from a client that does not send it, the stop is the
    /// graceful one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub force: bool,
}

/// The response for a [`StopBox`] RPC: how the stopped box ended, as its
/// record now stores it (BOX-011).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopBoxResponse {
    /// The entrypoint's exit status, when it exited before a signal ended
    /// it.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// The number of the signal that ended the entrypoint, when a signal
    /// of the stop ended it.
    #[serde(default)]
    pub signal: Option<i32>,
    /// The entrypoint returned before the stop could end the box, so the
    /// box already exited on its own and the stop changed nothing.
    /// `exit_code` is then that exit's code. Absent, as from a daemon that
    /// does not send it, the stop ended the box.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub already_exited: bool,
}

impl OneshotSshRpc for StopBox {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "StopBox");
    type Request<'a> = StopBoxRequest;
    type Response = Errorable<StopBoxResponse>;
}

/// An RPC to restart a box whose spec sets `lifetime = "until_stopped"`
/// (BOX-176).
///
/// The daemon checks the box first: its lifetime, then its name, its stored
/// spec and its volumes, in the order a resume checks them. A check that
/// fails answers [`RestartBoxResponse::Refused`] and changes nothing. A box
/// that passes is stopped as [`StopBox`] stops it, when it runs, and then
/// started again from the spec stored at its creation, under the same id
/// and name. A start that fails leaves the box `stopped` and answers the
/// start's error.
pub struct RestartBox;

/// The request for a [`RestartBox`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestartBoxRequest {
    /// The box to restart.
    pub id: SessionId,
}

/// The response for a [`RestartBox`] RPC: the box runs again, or a check
/// refused the restart and the box is as it was.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RestartBoxResponse {
    /// The box runs again, from its stored spec.
    Restarted {
        /// The box was running, and the restart stopped it first.
        was_running: bool,
    },
    /// A check refused the restart before it stopped anything.
    Refused(RestartRefusal),
}

/// Why a [`RestartBox`] was refused (BOX-176). The box's state is
/// unchanged, and a running box still runs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestartRefusal {
    /// Which check refused.
    pub kind: RestartRefusalKind,
    /// The exit code a client ends with on this refusal.
    pub exit_code: u8,
    /// The refusal for the user: what was refused, why, and the next step.
    pub message: String,
}

impl std::fmt::Display for RestartRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RestartRefusal {}

/// The check that refused a [`RestartBox`], in the order the daemon runs
/// them.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RestartRefusalKind {
    /// The box's spec does not set `lifetime = "until_stopped"`. Exit 2.
    Lifetime,
    /// Another running box holds the box's name. Exit 2.
    Name,
    /// This daemon cannot start the box from its stored spec. Exit 3.
    Spec,
    /// An upload into the box's workspace is in flight. Exit 2.
    Upload,
    /// A refusal kind this client does not know, from a newer daemon.
    #[serde(other)]
    Unknown,
}

impl RestartRefusalKind {
    /// The kind's name, as the daemon log spells it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Lifetime => "lifetime",
            Self::Name => "name",
            Self::Spec => "spec",
            Self::Upload => "upload",
            Self::Unknown => "unknown",
        }
    }
}

impl OneshotSshRpc for RestartBox {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "RestartBox");
    type Request<'a> = RestartBoxRequest;
    type Response = Errorable<RestartBoxResponse>;
}

/// An RPC to resume a stopped or exited box with no client attached
/// (BOX-030, BCLI-007): `min box resume --detach`.
///
/// The daemon runs the checks an attach's resume runs, in the same order,
/// and a check that fails answers [`ResumeDetachedResponse::Refused`] and
/// changes nothing. A box that passes starts again from the spec stored at
/// its creation, under the same id and name, as a restart starts it. A box
/// that runs already answers [`ResumeDetachedResponse::AlreadyRunning`]
/// and is left as it is. A start that fails leaves the box in the state it
/// resumed from and answers the start's error.
pub struct ResumeDetached;

/// The request for a [`ResumeDetached`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumeDetachedRequest {
    /// The box to resume.
    pub id: SessionId,
}

/// The response for a [`ResumeDetached`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ResumeDetachedResponse {
    /// The box was stopped or exited, and runs again from its stored spec.
    Resumed,
    /// The box was running, and nothing changed.
    AlreadyRunning,
    /// A check refused the resume, and the box is as it was.
    Refused(ResumeRefusal),
}

/// Why a [`ResumeDetached`] was refused (BOX-025, BOX-030). The box's
/// state is unchanged.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumeRefusal {
    /// The exit code a client ends with on this refusal: 2 for the terminal
    /// and the name checks, 3 for a stored spec this daemon cannot start,
    /// and 1 for an `on_activate` hook that failed on the resume.
    pub exit_code: u8,
    /// The refusal for the user: what was refused, why, and the next step.
    pub message: String,
}

impl std::fmt::Display for ResumeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ResumeRefusal {}

impl OneshotSshRpc for ResumeDetached {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ResumeDetached");
    type Request<'a> = ResumeDetachedRequest;
    type Response = Errorable<ResumeDetachedResponse>;
}

/// An RPC to list the box records this host keeps, in any state
/// (BOX-158).
pub struct ListBoxes;

/// The request for a [`ListBoxes`] RPC.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListBoxesRequest {
    /// List only the boxes whose project root is this one. Absent, the
    /// listing holds every box on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root: Option<paths::HostAbsPath>,
}

/// One box record in a [`ListBoxes`] or [`ShowBox`] reply (BOX-158,
/// BOX-159): who the box is and the state its record is in (BOX-011).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxListingEntry {
    /// The box's id.
    pub box_id: SessionId,
    /// The box's name, when it has one.
    #[serde(default)]
    pub name: Option<String>,
    /// The box's type, `None` for a record that predates the field.
    #[serde(default)]
    pub box_type: Option<String>,
    /// The built-in type the box's type is built on (BOX-059): the type
    /// itself for a built-in type, and the stored spec's `type.root` for a
    /// project type. `None` when the daemon cannot tell, and from a daemon
    /// that predates the field. [`Self::is_of_type_noun`] reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_root: Option<String>,
    /// The box that created this one, `None` for a box created outside
    /// any box.
    #[serde(default)]
    pub parent: Option<SessionId>,
    /// The root of the project the box came from, `None` for a record
    /// that predates the field.
    #[serde(default)]
    pub project_root: Option<paths::HostAbsPath>,
    /// The project name the box's name derives from, `None` for a record
    /// or a daemon that predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    /// The entry the box's spec names, `None` for a box with no entry, and
    /// for a record or a daemon that predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// Whether the box's name was written or derived. A record or a daemon
    /// that predates the field reads as written.
    #[serde(default)]
    pub name_origin: boxes::NameOrigin,
    /// The record's state as BOX-011 spells it: `pending`,
    /// `materializing`, `running`, `stopped` or `exited`.
    pub state: String,
    /// Why a `stopped` or `exited` box ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The entrypoint's exit status, where BOX-011 gives one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// The number of the signal that ended a stopped box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    /// Whether the box's stored spec sets `io.pty_enabled`, so a client can
    /// attach a terminal to it (BCLI-068). A daemon that predates the field
    /// sends none, and the box reads as one with no terminal.
    #[serde(default)]
    pub pty_enabled: bool,
    /// The `lifetime` the box's stored spec sets, such as `until_stopped`,
    /// so a client can name the command that starts the box again
    /// (BCLI-009). `None` for a spec that sets none, a box filed with no
    /// spec, and a daemon that predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime: Option<String>,
    /// The build boxes running for this box now (NET-171).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_boxes: Vec<RunningBuildBox>,
    /// The box's address and egress posture, the facts [`ListSessions`]
    /// reports for it in `box_networks` (T110). `None` from a daemon that
    /// predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<BoxNetworkFacts>,
    /// The egress enforcement shown beside the posture (NET-079), as
    /// [`ListSessionsEntry::host_ip_enforcement`] gives it. `None` for a box
    /// that is not a host-address box, and from a daemon that predates the
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip_enforcement: Option<HostIpEnforcement>,
    /// The title the box's terminal set, from the live attributes
    /// [`ListSessions`] reports (gominimal/minimal#3937). `None` for a box
    /// that set none or has no terminal, and from a daemon that predates the
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// When the box's terminal last wrote output, else when it last read
    /// input, from the same live attributes. `None` when neither is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity: Option<chrono::DateTime<Utc>>,
}

impl BoxListingEntry {
    /// Whether a type noun, `session` or `task`, covers this box
    /// (BCLI-030; owner ruling 2026-12-03, gominimal/minimal#3997): the
    /// box's type is `noun`, or its type is built on `noun`. A record
    /// with no type is covered by no noun.
    #[must_use]
    pub fn is_of_type_noun(&self, noun: &str) -> bool {
        self.box_type.as_deref() == Some(noun) || self.type_root.as_deref() == Some(noun)
    }
}

/// A build box running for a box (NET-171). It keeps no record (BOX-210), so
/// a client sees it only here, while it runs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunningBuildBox {
    /// The package it builds.
    pub package: String,
    /// What it may reach. `None` allows everything.
    pub egress: Option<boxes::EgressPolicy>,
    /// The host side granted it its reach (NET-165). Otherwise it follows
    /// the requesting box's rules (NET-169).
    pub granted: bool,
    /// Its network has ended: what is left of the build runs with no
    /// address, whatever `egress` says. Distinct from `egress: None`, which
    /// allows everything.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_network: bool,
}

/// The response for a [`ListBoxes`] RPC.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListBoxesResponse {
    /// Every retained record in the listing's scope, in box id order.
    #[serde(default)]
    pub boxes: Vec<BoxListingEntry>,
}

impl OneshotSshRpc for ListBoxes {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ListBoxes");
    type Request<'a> = ListBoxesRequest;
    type Response = Errorable<ListBoxesResponse>;
}

/// An RPC to read one box record (BOX-159).
pub struct ShowBox;

/// The request for a [`ShowBox`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShowBoxRequest {
    /// The box to read.
    pub id: SessionId,
}

/// The identity a box runs under, as the host reports it (BOX-140).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BoxIdentity {
    /// The box has no per-box identity, because the host is not
    /// enrolled with a Gatehouse. It serialises as `{"kind":"none"}`.
    #[default]
    None,
    /// An identity this build does not know.
    #[serde(other)]
    Unknown,
}

/// One exec running in a box, as a read of the box's record lists it
/// (BOX-159): the fields its `exec_started` event records (BOX-152).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveExec {
    /// The exec's id, which a wait, a stop or an attach takes.
    pub id: String,
    /// The exec's argv, as the client sent it.
    pub argv: Vec<String>,
    /// How the exec meets its client: `tty` for an exec that holds a PTY,
    /// `detached` for one that runs without a client, `attached` for one
    /// whose stdio is a client's pipes.
    pub mode: exec::ExecMode,
}

/// The response for a [`ShowBox`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShowBoxResponse {
    /// The record, with its state.
    pub record: BoxListingEntry,
    /// The identity the box runs under.
    #[serde(default)]
    pub identity: BoxIdentity,
    /// Each exec running in the box now, in exec id order (BOX-159). An
    /// exec leaves the list when it ends.
    #[serde(default)]
    pub live_execs: Vec<LiveExec>,
    /// The bytes on disk that a reap of the box frees: the box's
    /// directory, with its filesystem, record, events and log. The daemon
    /// gives it for a `stopped` or `exited` box only. It is absent for a
    /// box in any other state, for a box whose disk the daemon cannot
    /// measure, and from a daemon that predates the field. Absent never
    /// means zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bytes: Option<u64>,
    /// Whether the box is a host-address box with no addresses for its
    /// builds (NET-169). It carries no rule: the VM host daemon registers the
    /// row from the rules it holds for the box
    /// ([`BoxControlRequest::RegisterBuildRow`]). `false` from a daemon that
    /// predates the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missing_build_row: bool,
    /// Whether a release before Minimal 0.8 created the box, so it has no
    /// stored spec (#3936). `false` from a daemon that predates the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub created_before_0_8: bool,
}

impl OneshotSshRpc for ShowBox {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ShowBox");
    type Request<'a> = ShowBoxRequest;
    type Response = Errorable<ShowBoxResponse>;
}

/// An RPC to read the spec a box was created with: the stored copy beside
/// its record (BOX-068), for `min box spec <box>` (BCLI-022).
pub struct GetBoxSpec;

/// The request for a [`GetBoxSpec`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetBoxSpecRequest {
    /// The box to read, as a listing reports its id.
    pub id: SessionId,
}

/// The response for a [`GetBoxSpec`] RPC. An id that no retained record
/// names is the [`Errorable::Err`] that starts with
/// [`UNKNOWN_SESSION_ID_LEAD`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GetBoxSpecResponse {
    /// The stored spec, as its creating client sent it. `None` for a box
    /// with no stored spec: one created before specs were stored, or by a
    /// client that sent none.
    #[serde(default)]
    pub spec: Option<serde_json_lenient::Value>,
}

impl OneshotSshRpc for GetBoxSpec {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetBoxSpec");
    type Request<'a> = GetBoxSpecRequest;
    type Response = Errorable<GetBoxSpecResponse>;
}

/// An RPC that a command which waited for a box calls before it copies
/// the box's declared exports (BOX-198). The daemon grants the command
/// each export of the box's last end that no other command holds or has
/// reported, and refuses the rest. The connection the RPC came over holds
/// each granted export until the command reports it with
/// [`ReportExport`], or until that connection ends (BOX-202).
pub struct ClaimExports;

/// The request for a [`ClaimExports`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimExportsRequest {
    /// The box, as a listing reports its id.
    pub id: SessionId,
    /// The export paths to claim, as the box's spec declares them.
    pub paths: Vec<String>,
}

/// The response for a [`ClaimExports`] RPC. A box that has not ended is
/// an [`Errorable::Err`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimExportsResponse {
    /// The end the claim is for: the count of `exited` events on the box's
    /// record, so the box's first end is 1.
    pub end: u64,
    /// The paths this command holds now, in request order.
    pub granted: Vec<String>,
    /// The paths that another command holds or reported for this end, in
    /// request order.
    pub refused: Vec<String>,
}

impl OneshotSshRpc for ClaimExports {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ClaimExports");
    type Request<'a> = ClaimExportsRequest;
    type Response = Errorable<ClaimExportsResponse>;
}

/// An RPC that reports how one claimed export went (BOX-195). The daemon
/// appends one `file_exported` event to the box's record, and keeps the
/// export claimed for the end, so no later command copies it again.
pub struct ReportExport;

/// One file an export wrote under the project root.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportedFileReport {
    /// The file's path, relative to the project root.
    pub path: String,
    /// Its size in bytes.
    pub size: u64,
    /// Its sha256, in lowercase hex.
    pub sha256: String,
}

/// The request for a [`ReportExport`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportExportRequest {
    /// The box, as a listing reports its id.
    pub id: SessionId,
    /// The end the claim was granted for ([`ClaimExportsResponse::end`]).
    pub end: u64,
    /// The export's path, as the spec declares it.
    pub path: String,
    /// Whether every file and folder of the export was written.
    pub copied: bool,
    /// Each file this command wrote for the export.
    pub files: Vec<ExportedFileReport>,
}

/// The response for a [`ReportExport`] RPC. A path that this connection
/// does not hold is an [`Errorable::Err`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportExportResponse {
    /// The `ts` of the `file_exported` event the daemon appended.
    pub ts: u64,
}

impl OneshotSshRpc for ReportExport {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ReportExport");
    type Request<'a> = ReportExportRequest;
    type Response = Errorable<ReportExportResponse>;
}

/// An RPC to reap one box: delete its record, its events and its
/// filesystem (BOX-019, BOX-045).
///
/// The daemon reaps a `stopped` or `exited` box. It refuses a `running`
/// box and leaves it running, unless `force` is set. A forced reap stops
/// the box with the forced stop of [`StopBox`] first, then deletes it.
pub struct ReapBox;

/// The request for a [`ReapBox`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReapBoxRequest {
    /// The box to reap.
    pub id: SessionId,
    /// Stop a running box at once and then reap it. Absent, as from a
    /// client that does not send it, a running box is refused.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub force: bool,
}

/// The response for a [`ReapBox`] RPC.
///
/// `deny_unknown_fields`, so that `{"error": "..."}` never decodes as a
/// reap that succeeded.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReapBoxResponse {
    /// The box the daemon reaped, as its record read before the reap.
    pub reaped: BoxListingEntry,
    /// One line per `on_destroy` hook that did not succeed. A failing hook
    /// does not stop the reap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hook_failures: Vec<String>,
}

impl OneshotSshRpc for ReapBox {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ReapBox");
    type Request<'a> = ReapBoxRequest;
    type Response = Errorable<ReapBoxResponse>;
}

/// An RPC to reap every `stopped` or `exited` box that matches all the
/// given selectors (BOX-021). The daemon never reaps a box in any other
/// state. With no selector, every `stopped` and `exited` box matches.
pub struct PruneBoxes;

/// The request for a [`PruneBoxes`] RPC.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PruneBoxesRequest {
    /// Match only the boxes that entered `stopped` or `exited` at least
    /// this many seconds ago. A box with no record of when it entered
    /// either state does not match. Absent, the age does not narrow the
    /// prune.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_than_secs: Option<u64>,
    /// Match only the boxes whose parent is this box. Absent, the parent
    /// does not narrow the prune.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<SessionId>,
    /// Reap a matched box even when it holds work that a reap deletes,
    /// such as changed files or commits no remote has, as `min box rm
    /// --force` does. Without it, such a box is kept and named in the
    /// answer's `kept` (gominimal/minimal#4276).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub force: bool,
}

/// How long all the work checks of one [`PruneBoxes`] or [`PreviewPrune`]
/// may take together (gominimal/minimal#4276). Only the checks count
/// against it. A box not checked by then is kept, marked
/// [`PruneKept::out_of_time`]. A client waits this much
/// longer for either answer than for another call, so the reaps keep the
/// time they had before the checks.
pub const PRUNE_CHECKS_BUDGET: std::time::Duration = std::time::Duration::from_secs(40);

/// A box that a [`PruneBoxes`] or a [`PreviewPrune`] matched and keeps,
/// because it holds work that a reap deletes, or its work could not be
/// checked, and the request did not set `force` (gominimal/minimal#4276).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PruneKept {
    /// The box's record.
    pub record: BoxListingEntry,
    /// What the check found, as a [`SessionDelta`] for the box answers.
    pub at_risk: SessionDeltaResponse,
    /// The prune had spent [`PRUNE_CHECKS_BUDGET`] before it came to this
    /// box, so it kept the box without checking it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub out_of_time: bool,
}

/// A box that a [`PruneBoxes`] matched and did not reap.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PruneFailure {
    /// The box's id.
    pub box_id: SessionId,
    /// Why the daemon did not reap it.
    pub error: String,
}

/// The response for a [`PruneBoxes`] RPC.
///
/// `deny_unknown_fields`, so that `{"error": "..."}` never decodes as a
/// prune that reaped nothing.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PruneBoxesResponse {
    /// Every box the prune reaped, as its record read before the reap, in
    /// box id order.
    #[serde(default)]
    pub reaped: Vec<BoxListingEntry>,
    /// Every box the prune matched and did not reap, in box id order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<PruneFailure>,
    /// Every box the prune matched and kept, because it holds work, in box
    /// id order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<PruneKept>,
}

impl OneshotSshRpc for PruneBoxes {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "PruneBoxes");
    type Request<'a> = PruneBoxesRequest;
    type Response = Errorable<PruneBoxesResponse>;
}

/// An RPC to preview a [`PruneBoxes`]: it lists every box that a prune
/// with the same selectors matches, with the disk each one holds, and
/// reaps none (BOX-021). The request is a [`PruneBoxesRequest`], and the
/// match is the one [`PruneBoxes`] makes.
pub struct PreviewPrune;

/// One box a [`PreviewPrune`] matched.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrunePreviewEntry {
    /// The box's record, as a prune that reaps it reports it.
    pub record: BoxListingEntry,
    /// The bytes on disk that a reap of the box frees, as
    /// [`ShowBoxResponse::disk_bytes`] gives them. Absent when the daemon
    /// cannot measure them. Absent never means zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bytes: Option<u64>,
}

/// The response for a [`PreviewPrune`] RPC.
///
/// `deny_unknown_fields`, so that `{"error": "..."}` never decodes as a
/// preview that matched nothing.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreviewPruneResponse {
    /// Every box a prune with these selectors reaps now, in box id order.
    #[serde(default)]
    pub matched: Vec<PrunePreviewEntry>,
    /// Every box a prune with these selectors matches and keeps, because it
    /// holds work, in box id order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<PruneKept>,
}

impl OneshotSshRpc for PreviewPrune {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "PreviewPrune");
    type Request<'a> = PruneBoxesRequest;
    type Response = Errorable<PreviewPruneResponse>;
}

/// An RPC to destroy an existing session.
pub struct DestroySession;

/// The request for a [`DestroySession`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestroySessionRequest {
    pub id: SessionId,
    /// Destroy the session only if it has not finished activating (record
    /// not yet `Active`), decided by the session itself after any finalize
    /// already in flight: the destroy a client sends to clean up an
    /// activation it gave up on (inbox#690). Absent, as from a client that
    /// predates it, the destroy is unconditional, as it always was.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub only_if_unfinalized: bool,
}

/// How a [`DestroySession`] for an id the daemon holds no record of opens:
/// the daemon formats that refusal as this lead followed by the quoted id.
/// The client matches on it to tell an already-destroyed session (the
/// loser of two concurrent destroys) from a destroy that failed, so both
/// sides read the one constant rather than each spelling the text.
pub const UNKNOWN_SESSION_ID_LEAD: &str = "no session with ID";

/// The words of a `StopBox` refusal for a box whose create is still in
/// flight (#4279). The client finds the refusal by them, and ends `min box
/// stop` with exit 2: the box's state does not admit a stop.
pub const STILL_BEING_CREATED_STOP_MARK: &str = "is still being created, so it was not stopped.";

/// The response for a [`DestroySession`] RPC.
///
/// Carries the session's failed `on_destroy` hooks, so the client can
/// report them: a failing destroy hook does not stop the destroy, and
/// without this the only trace is the daemon log.
///
/// This was a unit struct, which encodes as `null`. It still does when
/// no hook failed, so a client and a daemon either side of the change
/// keep agreeing on a clean destroy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    from = "DestroySessionResponseWire",
    into = "DestroySessionResponseWire"
)]
pub struct DestroySessionResponse {
    /// One line per `on_destroy` hook that did not succeed: where it was
    /// declared and what happened, followed by its captured output tail
    /// on the lines after, when there is any.
    pub hook_failures: Vec<String>,
    /// The destroy was `only_if_unfinalized` and the session had finished:
    /// it was kept, and is live. Only ever set in answer to such a request,
    /// so a client that predates the flag never sees it.
    pub kept: bool,
}

/// [`DestroySessionResponse`] on the wire: `null` (the old unit shape)
/// or an object.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum DestroySessionResponseWire {
    Unit(()),
    Fields(DestroySessionResponseFields),
}

/// `deny_unknown_fields` for the same reason as on
/// [`FinalizeSessionResponse`]: without it, `{"error": "..."}` parses as
/// a successful destroy with no failures.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DestroySessionResponseFields {
    #[serde(default)]
    hook_failures: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    kept: bool,
}

impl From<DestroySessionResponseWire> for DestroySessionResponse {
    fn from(wire: DestroySessionResponseWire) -> Self {
        match wire {
            DestroySessionResponseWire::Unit(()) => Self::default(),
            DestroySessionResponseWire::Fields(f) => Self {
                hook_failures: f.hook_failures,
                kept: f.kept,
            },
        }
    }
}

impl From<DestroySessionResponse> for DestroySessionResponseWire {
    fn from(resp: DestroySessionResponse) -> Self {
        if resp.hook_failures.is_empty() && !resp.kept {
            Self::Unit(())
        } else {
            Self::Fields(DestroySessionResponseFields {
                hook_failures: resp.hook_failures,
                kept: resp.kept,
            })
        }
    }
}

impl OneshotSshRpc for DestroySession {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "DestroySession");
    type Request<'a> = DestroySessionRequest;
    type Response = Errorable<DestroySessionResponse>;
}

/// An RPC to read what work is at risk in a session's workspace — what a
/// destroy would permanently lose. Serves the destroy-confirm listing in
/// `min session destroy`.
pub struct SessionDelta;

/// The request for a [`SessionDelta`] RPC. By id only: every caller has
/// already resolved the session record (destroy must, to name what it
/// deletes), so there is no name-lookup arm.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDeltaRequest {
    pub id: SessionId,
}

/// The response for a [`SessionDelta`] RPC: the session's at-risk state, in
/// decreasing order of precision. Row strings render as `A <path>` /
/// `M <path>` / `D <path>`, sorted by path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionDeltaResponse {
    /// The workspace is a git repository and git answered: what is at risk
    /// is precisely the uncommitted work and the unpushed commits. Both
    /// empty/zero means the session is proven clean — everything is
    /// committed and pushed, and a destroy loses nothing.
    Vcs {
        /// One row per file with uncommitted changes (untracked renders
        /// as `A`).
        uncommitted: Vec<String>,
        /// Commits on any branch, or on a detached HEAD, that no remote has.
        unpushed_commits: u64,
        /// The subjects of the newest of those commits, newest first, at
        /// most ten; `unpushed_commits` counts them all. Empty from a daemon
        /// that predates it.
        #[serde(default)]
        commits: Vec<String>,
    },
    /// No usable VCS state (no root `.git`, git missing or failing): the
    /// rows are the files that differ from the activation-time baseline,
    /// which may include work that was committed during the session. An
    /// empty vec means nothing changed since activation.
    ChangedSinceActivation { rows: Vec<String> },
    /// [`Self::ChangedSinceActivation`] for a box that also holds commits
    /// made in it that no remote has (#4179): the baseline leaves `.git`
    /// out, so it cannot see them. Sent only when there is at least one, so
    /// a client that predates this variant reads the answer as
    /// [`Self::Unavailable`] and does not remove the box unasked.
    ChangedWithCommits {
        /// As in [`Self::ChangedSinceActivation`]; may be empty.
        rows: Vec<String>,
        /// Commits on any branch, or on a detached HEAD, that no remote has
        /// and that the box did not start with.
        unpushed_commits: u64,
        /// The subjects of the newest of those commits, newest first, at
        /// most ten.
        commits: Vec<String>,
    },
    /// The workspace exists, but reading it failed: `path` is what could not
    /// be checked, and `error` says why in plain words, lower-case, for the
    /// client to print after the path. A client that predates this variant
    /// fails to decode it and treats the answer as [`Self::Unavailable`].
    Unchecked { path: String, error: String },
    /// Neither VCS state nor a baseline delta could be computed — no such
    /// session, no running host, no baseline, or the bounded computation
    /// failed. The caller cannot claim anything about the workspace.
    Unavailable,
}

impl SessionDeltaResponse {
    /// Whether the answer proves the box holds nothing that a reap deletes:
    /// everything committed and pushed, or nothing changed since it started.
    /// Every other answer, an unchecked one included, is work at risk, and
    /// `min box rm` and `min box prune` both keep the box for it.
    #[must_use]
    pub fn nothing_at_risk(&self) -> bool {
        match self {
            Self::Vcs {
                uncommitted,
                unpushed_commits,
                ..
            } => uncommitted.is_empty() && *unpushed_commits == 0,
            Self::ChangedSinceActivation { rows } => rows.is_empty(),
            Self::ChangedWithCommits { .. } | Self::Unchecked { .. } | Self::Unavailable => false,
        }
    }
}

impl OneshotSshRpc for SessionDelta {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "SessionDelta");
    type Request<'a> = SessionDeltaRequest;
    type Response = SessionDeltaResponse;
}

/// An RPC asking the daemon to shut down its session manager so the process
/// can terminate gracefully.
pub struct Shutdown;

/// How long a daemon that answered [`ShutdownResponse::ShuttingDown`] drains
/// the connections it already accepted before it aborts them. It holds its
/// instance lock through that drain. A daemon of this build closes its
/// listener before the drain; an older one keeps it bound until the drain
/// ends, so a client waiting for the socket to refuse needs this long.
pub const SHUTDOWN_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long to wait for a daemon that answered [`ShutdownResponse::ShuttingDown`]
/// to be gone: its drain ([`SHUTDOWN_DRAIN_GRACE`]) and a margin for its exit.
/// A client waits this long for the daemon's socket to refuse, and a starting
/// daemon this long for the departing one to release the instance lock.
pub const SHUTDOWN_DEPARTURE_WAIT: std::time::Duration =
    SHUTDOWN_DRAIN_GRACE.saturating_add(std::time::Duration::from_secs(1));

/// The request for a [`Shutdown`] RPC.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShutdownRequest {
    /// When `true`, live sessions are destroyed and the daemon shuts down
    /// regardless. When `false`, the daemon refuses to shut down if any
    /// session is still live, answering with [`ShutdownResponse::SessionsLive`].
    #[serde(default)]
    pub force: bool,
}

/// The response for a [`Shutdown`] RPC.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShutdownResponse {
    /// The daemon accepted the request: the session manager is shutting down
    /// and rejecting further work.
    ShuttingDown,
    /// The daemon refused: live sessions exist and `force` was not set. No
    /// state changed; the caller may retry with `force = true`.
    SessionsLive,
}

impl OneshotSshRpc for Shutdown {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "Shutdown");
    type Request<'a> = ShutdownRequest;
    type Response = ShutdownResponse;
}

/// Resume a `Pending` session with the client's per-item
/// [`ContributionVerdict`]. The daemon promotes the record
/// `Pending → Materializing` and replies with
/// [`BoxStep::Materialized`](boxes::wire::request::BoxStep::Materialized);
/// the client still has to upload patches and call
/// `FinalizeSession` before the session is attachable.
/// A `Fault` reply carries a structured
/// [`WireError`](boxes::wire::errors::WireError) —
/// `UnknownSessionId` for a verdict against no stashed session,
/// `WrongState` if the record isn't `Pending`, or an
/// `InvalidContribution` / `Internal` reflecting a failed
/// `resume_from_verdict`.
pub struct SubmitVerdict;

impl OneshotSshRpc for SubmitVerdict {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "SubmitVerdict");
    type Request<'a> = boxes::wire::request::ContributionVerdict;
    type Response = Errorable<boxes::wire::request::BoxStep>;
}

/// Abort a `Pending` session before its `SubmitVerdict`.
///
/// Called by the client when its Phase 3 gating produces no verdict —
/// user cancelled at a prompt, policy hooks returned `Abort`, or an
/// upstream resolution / expansion failed. Drops the daemon's stash
/// entry and deletes the on-disk `Pending` record so the session name
/// is freed and the stash slot isn't burned.
///
/// Refuses non-`Pending` records: an unknown id or a record already
/// promoted to `Active` (destroy that via [`DestroySession`]) surfaces
/// as an `Errorable::Err`.
pub struct AbortSession;

/// The request for an [`AbortSession`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbortSessionRequest {
    pub id: SessionId,
}

/// The response for an [`AbortSession`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AbortSessionResponse;

impl OneshotSshRpc for AbortSession {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "AbortSession");
    type Request<'a> = AbortSessionRequest;
    type Response = Errorable<AbortSessionResponse>;
}

// ---------------------------------------------------------------------------
// Networking policy types (Unit 2: egress, ingress, dynamic port mapping).
//
// `PortMapping`, `EgressPolicy`, `IngressPolicy`, `BoxPolicy`, and the
// effective halves (`EffectiveEgress`, `EffectiveBoxPolicy`) are defined
// in `boxes` and re-exported above, so the only live per-session store
// (`boxes::Record`) can carry the policy configured at launch without a
// `boxes` → `minimald-rpc` dependency cycle. The RPC method types below
// stay here, where the wire contract lives.
// ---------------------------------------------------------------------------

/// An RPC to read the effective networking policy for a session (R2.6).
pub struct GetSessionPolicy;

/// Request for the [`GetSessionPolicy`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GetSessionPolicyRequest {
    Name(String),
    Id(SessionId),
}

impl OneshotSshRpc for GetSessionPolicy {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetSessionPolicy");
    type Request<'a> = GetSessionPolicyRequest;
    type Response = Errorable<BoxPolicy>;
}

/// An RPC to read the *effective* networking policy for a session: the same
/// record [`GetSessionPolicy`] serves, with its egress half resolved to what
/// the gate enforces (NET-075) — the answer `min session policy` renders.
///
/// A separate response rather than a field on [`BoxPolicy`], so the
/// strict declaration a client reads back stays exactly what the box was
/// launched with: the deny-all default (NET-074) reaches the client as
/// `deny_all` in this response without rewriting the record. The daemon
/// answers it, not the client, because the inputs are the daemon's own
/// facts — the rollout phase its build ships and its opt-out flag
/// (NET-077) — which no client can know.
pub struct GetEffectiveSessionPolicy;

/// Request for the [`GetEffectiveSessionPolicy`] RPC: the same lookup as
/// [`GetSessionPolicyRequest`], over the same record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GetEffectiveSessionPolicyRequest {
    Name(String),
    Id(SessionId),
}

impl OneshotSshRpc for GetEffectiveSessionPolicy {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetEffectiveSessionPolicy");
    type Request<'a> = GetEffectiveSessionPolicyRequest;
    type Response = Errorable<EffectiveBoxPolicy>;
}

/// One live dynamic-ingress mapping (NET-044): a port a process inside the box
/// published at runtime with the box's own `min net expose`, held from the
/// publish until the box stops.
///
/// Not a [`PortMapping`]: a declaration names what a box *may* publish, and
/// this is what it *did* — the mapping's `local` is a full `host:port` on the
/// box's own published address (NET-010), not an external port number to bind
/// wherever the publish surface happens to stand, so the row a client renders
/// can name the address a connection actually reaches.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveMapping {
    /// The host-side `host:port` the forward is published on, spelled as the
    /// switch bound it.
    pub local: String,
    /// The port inside the box the forward delivers to.
    pub internal_port: u16,
    /// The transport the forward carries.
    pub proto: IpProto,
    /// Whether the box's own relay gate has not admitted the port. A current
    /// daemon admits a runtime publish at the gate in the same step it binds
    /// the forward (NET-044), so it always answers `Some(false)`. Only a
    /// daemon from before that change answers `Some(true)`: its gate admitted
    /// only the declared ports, so a connection to such a row's `local` was
    /// answered by the relay, not by the box.
    ///
    /// An `Option`, defaulted on the wire, so a reply from a daemon older
    /// than the field — one that carries no `pending` key — still decodes,
    /// as `None`: the row's state reads as *unknown*, and never as the
    /// reachable reading a missing key must not default itself into. Both
    /// renderings `min session policy` writes spell that (`unknown` in the
    /// text row, `null` in the JSON document); a daemon that does carry the
    /// field answers `Some(true)` or `Some(false)`, and only those.
    ///
    /// Deprecated: daemons from the gate-admits-exposed-ports change onward
    /// always send `Some(false)`, so the field carries information only from
    /// an older daemon. Remove it, and the client's `pending` rendering, when
    /// the support window for those older daemons ends.
    #[serde(default)]
    pub pending: Option<bool>,
}

impl LiveMapping {
    /// The `host:port` pair a client renders, split — `None` when `local` is
    /// not a `host:port` pair with a numeric port, a shape the daemon never
    /// publishes.
    #[must_use]
    pub fn host_port(&self) -> Option<(&str, u16)> {
        let (host, port) = self.local.rsplit_once(':')?;
        Some((host, port.parse().ok()?))
    }
}

/// An RPC to read the live dynamic-ingress mappings a session's box published
/// at runtime (NET-044) — the rows `min session policy` lists beside the
/// declaration, which is what makes a publish visible rather than only
/// permitted.
///
/// A separate response rather than a field on [`EffectiveBoxPolicy`], for
/// the same reason the effective halves are separate from the strict
/// [`BoxPolicy`] at all: the declaration is a fact about the launch, and
/// these are facts about the running box. They are also the live actor's own
/// state — a box that is not running holds none — so this resolves the session
/// where [`GetSessionPolicy`] and [`GetEffectiveSessionPolicy`] read the
/// record.
pub struct GetLiveIngress;

/// Request for the [`GetLiveIngress`] RPC: the same lookup as
/// [`GetSessionPolicyRequest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GetLiveIngressRequest {
    Name(String),
    Id(SessionId),
}

impl OneshotSshRpc for GetLiveIngress {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetLiveIngress");
    type Request<'a> = GetLiveIngressRequest;
    type Response = Errorable<Vec<LiveMapping>>;
}

/// An RPC to read the runtime facts about a session a policy render wants
/// beside its rules (NET-079): the per-box egress enforcement the session's
/// box actually runs under — the same state [`ListSessionsEntry::host_ip_enforcement`]
/// and the create response answer over, served the same way.
///
/// A separate reply rather than a field on [`EffectiveBoxPolicy`] because
/// that policy struct is `deny_unknown_fields`: a strict struct an older `min`
/// has no field for rejects a new key rather than ignoring it, so a fact that
/// did not exist when that client was built must ride its own reply, the same
/// shape live ingress takes ([`GetLiveIngress`]) — an older client that cannot
/// ask for it never sees it, and a newer one degrades to silence rather than
/// failing to read the rules at all. The facts are the daemon's to answer,
/// because the enforcement is decided on the host's cgroup tree and recorded
/// by the daemon at the box's own launch: no client can read either.
pub struct GetSessionRuntimeFacts;

/// Request for the [`GetSessionRuntimeFacts`] RPC: the same lookup as
/// [`GetEffectiveSessionPolicyRequest`], over the same record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GetSessionRuntimeFactsRequest {
    Name(String),
    Id(SessionId),
}

/// The runtime facts [`GetSessionRuntimeFacts`] answers with.
///
/// Not `deny_unknown_fields`: runtime facts grow, and a client built before
/// a later fact must still read the ones it knows, so an unknown key is
/// ignored. [`Errorable`] reads the daemon's `{"error": "..."}` as a refusal
/// before it tries this type. The required `id` also keeps an object
/// without one from decoding as a facts reply with nothing to report, where
/// this type is decoded on its own: serde reads a missing `Option` as
/// `None`, so an all-optional struct would parse *any* object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxRuntimeFacts {
    /// The session these facts are about: the record the daemon read them
    /// from. Required, so the daemon's error reply never decodes as facts.
    pub id: SessionId,
    /// The per-box egress enforcement the session's box actually runs under
    /// (NET-079): the box's own launch record —
    /// [`Record::host_ip_enforcement`](boxes::Record) — lowered to `none`
    /// when the host can no longer decide per box and never raised above it,
    /// and the host's own state only while the session's box has not
    /// launched. `None` for a session that is not host-address, for a
    /// host-address box the classifier refused, and when the record could not
    /// be read back — the same states
    /// [`ListSessionsEntry::host_ip_enforcement`] names.
    pub host_ip_enforcement: Option<HostIpEnforcement>,
    /// The permitted listening ports the box's listen watcher left
    /// unpublished because their allow's audit record could not be written
    /// (NET-046 fails closed), in port order. A watcher-driven publish has
    /// no caller to answer, so this is where its failure reaches the user:
    /// `min session policy` prints a warning per port. Absent when empty,
    /// and absent from a daemon that predates the field — both read as
    /// nothing to warn about.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unaudited_listen_ports: Vec<u16>,
    /// The daemon's audit log path the warnings for
    /// [`Self::unaudited_listen_ports`] name. Set only beside a non-empty
    /// list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_log: Option<String>,
    /// The declared ingress ports this box's attach yields because another
    /// box at the same shared loopback address holds them (first-come):
    /// one entry per port, naming the holding box. Serde-defaulted and
    /// omitted when empty, so a daemon that predates the field still
    /// answers to an older client; a client that cannot ask reads the
    /// same silence an empty list reads as.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_port_collisions: Vec<SharedPortCollision>,
    /// The names this box looked up that its egress refused (NET-172):
    /// one row per name, the most recent refusal first. Serde-defaulted and
    /// omitted when empty, so a daemon that predates the field reads as a
    /// box that was refused nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_names: Vec<RefusedName>,
    /// How many refused names the daemon stopped keeping for this box,
    /// because the box was refused more distinct names than it keeps
    /// (NET-172). Omitted when zero.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub refused_names_not_kept: u64,
}

/// Serde helper: leave a zero count out.
const fn is_zero_u64(count: &u64) -> bool {
    *count == 0
}

/// One name a box looked up that its egress refused (NET-141), as the
/// daemon keeps it for the box (NET-172). A repeat of the name is counted
/// on this row, never kept as a row of its own.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefusedName {
    /// The name, lowercased and without the root dot.
    pub name: String,
    /// The record type of the last refused query for the name (`A`,
    /// `AAAA`, ...).
    pub query_type: String,
    /// How many queries for the name were refused.
    pub count: u64,
    /// When the name was first refused: Unix seconds.
    pub first_refused: i64,
    /// When the name was last refused: Unix seconds.
    pub last_refused: i64,
}

impl OneshotSshRpc for GetSessionRuntimeFacts {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetSessionRuntimeFacts");
    type Request<'a> = GetSessionRuntimeFactsRequest;
    type Response = Errorable<BoxRuntimeFacts>;
}

/// An RPC to list the lifecycle hooks composed into a session, and where
/// each was declared.
///
/// Served from the session's persisted composition snapshot rather than
/// live state, so it answers after a daemon restart and for a session
/// nobody is attached to. The snapshot holds only the hooks that
/// survived the user-policy gate, so what this returns is what will
/// actually run — not what the loadouts and project asked for.
pub struct GetSessionHooks;

/// Request for the [`GetSessionHooks`] RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GetSessionHooksRequest {
    Name(String),
    Id(SessionId),
}

impl OneshotSshRpc for GetSessionHooks {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetSessionHooks");
    type Request<'a> = GetSessionHooksRequest;
    /// Each hook paired with the loadout or project that declared it, in
    /// setup order (project first, then loadouts). Teardown order is the
    /// reverse; the caller renders whichever it needs.
    type Response = Errorable<Vec<boxes::wire::primitives::WireProvenancedHook>>;
}

/// An RPC for a process inside a PTask to request a dynamic ingress port
/// mapping at runtime (R2.4).
pub struct DynamicPortMap;

/// Request for the [`DynamicPortMap`] RPC.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicPortMapRequest {
    pub id: SessionId,
    pub external_port: u16,
    pub internal_port: u16,
    pub proto: IpProto,
}

impl DynamicPortMapRequest {
    pub fn new(id: SessionId, external_port: u16, internal_port: u16, proto: IpProto) -> Self {
        Self {
            id,
            external_port,
            internal_port,
            proto,
        }
    }
}

/// Response for the [`DynamicPortMap`] RPC.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicPortMapResponse;

impl OneshotSshRpc for DynamicPortMap {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "DynamicPortMap");
    type Request<'a> = DynamicPortMapRequest;
    type Response = Errorable<DynamicPortMapResponse>;
}

// ---------------------------------------------------------------------------
// WireGuard mesh status (Unit 4: R4.6).
//
// These types are the wire contract for `minimal mesh status` and carry no
// WireGuard dependency, so they compile in every build regardless of the
// daemon's `networking-wg` feature. A daemon built without the feature answers
// with `configured = false`.
// ---------------------------------------------------------------------------

/// One peer's entry in a [`MeshStatus`].
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshPeerStatus {
    /// The peer's configured name.
    pub name: String,
    /// The peer's WireGuard public key, base64-encoded.
    pub public_key: String,
    /// The peer's UDP endpoint (`host:port`), if known.
    pub endpoint: Option<String>,
    /// Seconds since the last completed handshake with this peer, or `None` if
    /// no handshake has completed.
    pub last_handshake_secs: Option<u64>,
}

impl MeshPeerStatus {
    /// Builds a peer status entry. The struct is `#[non_exhaustive]`, so the
    /// daemon (a different crate) constructs it through this constructor.
    #[must_use]
    pub fn new(
        name: String,
        public_key: String,
        endpoint: Option<String>,
        last_handshake_secs: Option<u64>,
    ) -> Self {
        Self {
            name,
            public_key,
            endpoint,
            last_handshake_secs,
        }
    }
}

/// The current WireGuard mesh state, as returned by [`GetMeshStatus`] (R4.6).
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshStatus {
    /// Whether a WireGuard mesh is configured and running. `false` when the
    /// daemon was built without the `networking-wg` feature or no mesh config
    /// is present.
    pub configured: bool,
    /// This node's WireGuard public key, base64-encoded; `None` when not
    /// configured.
    pub own_public_key: Option<String>,
    /// The subnets this node advertises to the mesh (subnet-router model),
    /// rendered as CIDR strings.
    pub advertised_subnets: Vec<String>,
    /// The configured peers and their last-handshake state.
    pub peers: Vec<MeshPeerStatus>,
}

impl MeshStatus {
    /// Builds a configured mesh status. The struct is `#[non_exhaustive]`, so
    /// the daemon constructs it through this constructor.
    #[must_use]
    pub fn new(
        own_public_key: String,
        advertised_subnets: Vec<String>,
        peers: Vec<MeshPeerStatus>,
    ) -> Self {
        Self {
            configured: true,
            own_public_key: Some(own_public_key),
            advertised_subnets,
            peers,
        }
    }

    /// The status reported when no mesh is configured, or the daemon was built
    /// without the `networking-wg` feature.
    #[must_use]
    pub fn unconfigured() -> Self {
        Self {
            configured: false,
            own_public_key: None,
            advertised_subnets: Vec::new(),
            peers: Vec::new(),
        }
    }
}

/// An RPC to read the current WireGuard mesh status (R4.6).
pub struct GetMeshStatus;

impl OneshotSshRpc for GetMeshStatus {
    const NAME: &'static str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "GetMeshStatus");
    type Request<'a> = ();
    type Response = MeshStatus;
}

// ---------------------------------------------------------------------------
// Diagnostic bundle (`min bug`).
// ---------------------------------------------------------------------------

/// Streaming RPC subsystem: the daemon's contribution to a `min bug`
/// diagnostic bundle.
///
/// Not an [`OneshotSshRpc`]: the client writes one JSON-encoded
/// [`DiagBundleRequest`] and half-closes, then the daemon streams back a
/// zstd-compressed tar archive of its diagnostic bundle and closes. Errors hit
/// before streaming starts are relayed over extended-data stream 1, so a client
/// that reads zero payload bytes should surface the extended data as the
/// failure reason.
///
/// Served identically by the native Linux minimald and the in-VM minimald
/// behind the minvmd bridge — the archive's `meta.json` says which one
/// answered.
pub const DIAG_BUNDLE_SUBSYSTEM: &str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "DiagBundleTarZst");

/// Request body for [`DIAG_BUNDLE_SUBSYSTEM`].
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagBundleRequest {
    /// Per-log-file tail cap in bytes; `0` means the daemon's default. The
    /// daemon clamps this to its own ceiling — the value is caller-controlled.
    #[serde(default)]
    pub log_tail_bytes: u64,
    /// Include the recursive state-dir listing (names/sizes only).
    #[serde(default = "default_true")]
    pub include_state_listing: bool,
}

impl Default for DiagBundleRequest {
    fn default() -> Self {
        Self {
            log_tail_bytes: 0,
            include_state_listing: true,
        }
    }
}

/// The type is `#[non_exhaustive]`, so other crates cannot write a struct
/// literal for it; these are how a client departs from the defaults.
impl DiagBundleRequest {
    #[must_use]
    pub fn with_log_tail_bytes(mut self, bytes: u64) -> Self {
        self.log_tail_bytes = bytes;
        self
    }

    #[must_use]
    pub fn with_state_listing(mut self, include: bool) -> Self {
        self.include_state_listing = include;
        self
    }
}

fn default_true() -> bool {
    true
}

/// Reclaim the daemon's local cache, streaming progress.
///
/// Not an [`OneshotSshRpc`]: the client writes one JSON-encoded
/// [`CleanCacheRequest`] (an empty body asks for the daemon's defaults) and
/// half-closes, then the daemon streams back one JSON-encoded
/// [`CleanCacheUpdate`] per line — a `Removed` for each thing reclaimed, then
/// exactly one terminal `Done` or `Failed` — and closes.
pub const CLEAN_CACHE_SUBSYSTEM: &str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "CleanCache");

/// Request body for [`CLEAN_CACHE_SUBSYSTEM`].
#[non_exhaustive]
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanCacheRequest {
    /// Only reclaim cache entries unread for at least this many seconds; `0`
    /// means the daemon's default. Note that a small value is honored as
    /// given — the daemon holds back what its sessions need, not what is
    /// merely recent.
    #[serde(default)]
    pub older_than_secs: u64,
}

/// The type is `#[non_exhaustive]`, so other crates cannot write a struct
/// literal for it; this is how a client departs from the defaults.
impl CleanCacheRequest {
    #[must_use]
    pub fn with_older_than_secs(mut self, secs: u64) -> Self {
        self.older_than_secs = secs;
        self
    }
}

/// One line of a [`CLEAN_CACHE_SUBSYSTEM`] response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CleanCacheUpdate {
    /// Something was reclaimed. `detail` is the daemon's own rendering of it,
    /// so every transport reports a clean identically; it is for humans, not
    /// for parsing.
    Removed { detail: String },
    /// Terminal: the clean finished, having removed this many cache entries
    /// and leftover execution directories.
    Done { entries: usize, dirs: usize },
    /// Terminal: the clean ran and failed. Nothing, some, or all of the
    /// reclaimable set may have gone before it stopped.
    Failed { error: String },
}

impl CleanCacheUpdate {
    /// Whether this update ends the stream.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Done { .. } | Self::Failed { .. })
    }
}

/// Read a box's lifecycle events (BOX-162), streaming.
///
/// Not an [`OneshotSshRpc`]: the client writes one JSON-encoded
/// [`ReadEventsRequest`] and half-closes. The daemon then streams back one
/// JSON-encoded [`ReadEventsUpdate`] per line: an `Event` for each retained
/// event in the order it was written, then, with `follow`, each new event as
/// it is written. Exactly one terminal line ends the stream: `Done` after the
/// retained events of a read that does not follow, `Reaped` when a followed
/// box is reaped, or `Failed`. A request the daemon refuses before it reads
/// any event leaves the stream empty and says why on extended data.
pub const READ_EVENTS_SUBSYSTEM: &str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ReadEvents");

/// Request body for [`READ_EVENTS_SUBSYSTEM`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReadEventsRequest {
    /// The box whose events to read.
    pub id: SessionId,
    /// Keep the stream open after the retained events, and send each new
    /// event as it is written, until the box is reaped or the client
    /// closes the channel.
    #[serde(default)]
    pub follow: bool,
}

/// One line of a [`READ_EVENTS_SUBSYSTEM`] response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadEventsUpdate {
    /// One event of the box, in the order the daemon wrote it.
    Event { event: boxes::events::BoxEvent },
    /// Terminal: every retained event was sent, and the read does not
    /// follow.
    Done,
    /// Terminal: the followed box was reaped, so no event follows.
    Reaped,
    /// Terminal: the read stopped on an error after it started.
    Failed { error: String },
}

impl ReadEventsUpdate {
    /// Whether this update ends the stream.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Event { .. })
    }
}

/// Read a box's output log (BOX-155), streaming.
///
/// The log holds every byte the box's entrypoint wrote to its terminal,
/// from each start of the box, whether or not a client was attached. The
/// daemon alone writes it, outside every path the box can reach (BOX-164).
///
/// Not an [`OneshotSshRpc`]: the client writes one JSON-encoded
/// [`ReadLogRequest`] and half-closes. The daemon then streams back one
/// JSON-encoded [`ReadLogUpdate`] per line: an `Output` for each chunk of
/// the log from the request's `offset`, in log order, then, with
/// `follow`, each new chunk as the box writes it. Exactly one terminal
/// line ends the stream: `Done` at the end of the log for a read that does
/// not follow, `Reaped` when a followed box is reaped, or `Failed`. A
/// request the daemon refuses before it reads the log, such as an unknown
/// id, leaves the stream empty and says why on extended data.
///
/// The log holds at most 8 MiB. Past that, the daemon replaces the file
/// with a line that says older output was dropped, then the newest output,
/// half the cap in all. One stream sends no byte twice across a drop. It
/// goes on with the bytes after the ones it already sent, so an `Output`
/// offset can then be smaller than the one before it. When the stream fell
/// behind by more than one drop, it sends the new file from its first
/// byte, and the dropped-output line marks the gap.
///
/// The design does not state this cap yet. A box that writes more than
/// 8 MiB loses the start of its log, which departs from
/// docs/architecture.md line 473 ("complete from the box's start").
/// <https://github.com/gominimal/arch/issues/159> decides the bound.
pub const READ_LOG_SUBSYSTEM: &str = constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ReadLog");

/// Request body for [`READ_LOG_SUBSYSTEM`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReadLogRequest {
    /// The box whose log to read.
    pub id: SessionId,
    /// The byte of the log file to start from: 0 for the whole log. A
    /// later read can resume from a `Done` offset. After a drop of the
    /// oldest output (see [`READ_LOG_SUBSYSTEM`]) the file starts again, so
    /// an offset from before the drop does not name the same byte.
    #[serde(default)]
    pub offset: u64,
    /// Keep the stream open at the end of the log, and send each new chunk
    /// as the box writes it, until the box is reaped or the client closes
    /// the channel.
    #[serde(default)]
    pub follow: bool,
}

/// One line of a [`READ_LOG_SUBSYSTEM`] response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadLogUpdate {
    /// The log's bytes from `offset`, in log order. The bytes are the
    /// terminal's raw output, so the wire carries them hex-encoded.
    Output {
        offset: u64,
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    /// Terminal: the read reached the end of the log, and does not follow.
    /// `offset` is the log's length, where a later read can resume.
    Done { offset: u64 },
    /// Terminal: the followed box was reaped, so no output follows.
    Reaped,
    /// Terminal: the read stopped on an error after it started.
    Failed { error: String },
}

impl ReadLogUpdate {
    /// Whether this update ends the stream.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Output { .. })
    }
}

/// Serialises bytes as one lowercase hex string.
mod hex_bytes {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        hex::decode(text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod read_events_tests {
    use super::*;
    use boxes::events::{BoxEvent, BoxEventType};

    /// BOX-162: the request and every update line survive the wire.
    #[test]
    fn read_events_request_round_trips() {
        let id = SessionId::mint();
        for follow in [false, true] {
            let req = ReadEventsRequest { id, follow };
            let bytes = serde_json_lenient::to_vec(&req).unwrap();
            let back: ReadEventsRequest = serde_json_lenient::from_slice(&bytes).unwrap();
            assert_eq!(back, req);
        }
        // A client that sends no `follow` reads without following.
        let bare = format!(r#"{{"id":"{id}"}}"#);
        let back: ReadEventsRequest = serde_json_lenient::from_str(&bare).unwrap();
        assert!(!back.follow);

        let updates = [
            ReadEventsUpdate::Event {
                event: BoxEvent {
                    box_id: id,
                    parent: Some(SessionId::mint()),
                    ts: 1_700_000_000_000,
                    kind: BoxEventType::Exited,
                    data: [("reason".to_string(), "stopped".into())]
                        .into_iter()
                        .collect(),
                },
            },
            ReadEventsUpdate::Done,
            ReadEventsUpdate::Reaped,
            ReadEventsUpdate::Failed {
                error: "the events file cannot be read".to_string(),
            },
        ];
        for update in updates {
            let bytes = serde_json_lenient::to_vec(&update).unwrap();
            let back: ReadEventsUpdate = serde_json_lenient::from_slice(&bytes).unwrap();
            assert_eq!(
                back.is_terminal(),
                !matches!(update, ReadEventsUpdate::Event { .. })
            );
            assert_eq!(back, update);
        }
    }
}

#[cfg(test)]
mod stop_box_tests {
    use super::*;

    /// BOX-013: the stop request and its response survive the wire, and a
    /// request without `force` reads as the graceful stop.
    #[test]
    fn stop_box_request_round_trips() {
        let id = SessionId::mint();
        for force in [false, true] {
            let req = StopBoxRequest { id, force };
            let bytes = serde_json_lenient::to_vec(&req).unwrap();
            let back: StopBoxRequest = serde_json_lenient::from_slice(&bytes).unwrap();
            assert_eq!(back, req);
        }
        let bare = format!(r#"{{"id":"{id}"}}"#);
        let back: StopBoxRequest = serde_json_lenient::from_str(&bare).unwrap();
        assert!(!back.force, "a request without force is the graceful stop");

        let responses = [
            StopBoxResponse {
                exit_code: None,
                signal: Some(15),
                already_exited: false,
            },
            StopBoxResponse {
                exit_code: Some(0),
                signal: None,
                already_exited: false,
            },
            StopBoxResponse {
                exit_code: Some(3),
                signal: None,
                already_exited: true,
            },
            StopBoxResponse::default(),
        ];
        for response in responses {
            let wire: Errorable<StopBoxResponse> = Errorable::Ok(response.clone());
            let bytes = serde_json_lenient::to_vec(&wire).unwrap();
            let back: Errorable<StopBoxResponse> = serde_json_lenient::from_slice(&bytes).unwrap();
            match back {
                Errorable::Ok(back) => assert_eq!(back, response),
                Errorable::Err { error } => panic!("the response read back as an error: {error}"),
            }
        }
        assert_eq!(
            StopBox::NAME,
            constcat::concat!(RPC_SUBSYSTEM_PREFIX, "StopBox")
        );
    }
}

#[cfg(test)]
mod restart_box_tests {
    use super::*;

    /// BOX-176: a restart's answer and its typed refusal read back as sent,
    /// and an error reply reads back as an error, not as an answer.
    #[test]
    fn restart_box_reply_round_trips() {
        let responses = [
            RestartBoxResponse::Restarted { was_running: true },
            RestartBoxResponse::Refused(RestartRefusal {
                kind: RestartRefusalKind::Name,
                exit_code: 2,
                message: "refused".to_string(),
            }),
        ];
        for response in responses {
            let wire: Errorable<RestartBoxResponse> = Errorable::Ok(response.clone());
            let bytes = serde_json_lenient::to_vec(&wire).unwrap();
            let back: Errorable<RestartBoxResponse> =
                serde_json_lenient::from_slice(&bytes).unwrap();
            assert_eq!(back, Errorable::Ok(response));
        }
        let error: Errorable<RestartBoxResponse> =
            serde_json_lenient::from_str(r#"{"error":"it failed"}"#).unwrap();
        assert_eq!(
            error,
            Errorable::Err {
                error: "it failed".to_string()
            }
        );
        let newer: RestartRefusalKind = serde_json_lenient::from_str(r#""quota""#).unwrap();
        assert_eq!(newer, RestartRefusalKind::Unknown);
        assert_eq!(
            RestartBox::NAME,
            constcat::concat!(RPC_SUBSYSTEM_PREFIX, "RestartBox")
        );
    }

    /// BCLI-007: a detached resume's answers and its refusal read back as
    /// sent, and an error reply reads back as an error.
    #[test]
    fn resume_detached_reply_round_trips() {
        let responses = [
            ResumeDetachedResponse::Resumed,
            ResumeDetachedResponse::AlreadyRunning,
            ResumeDetachedResponse::Refused(ResumeRefusal {
                exit_code: 2,
                message: "refused".to_string(),
            }),
        ];
        for response in responses {
            let wire: Errorable<ResumeDetachedResponse> = Errorable::Ok(response.clone());
            let bytes = serde_json_lenient::to_vec(&wire).unwrap();
            let back: Errorable<ResumeDetachedResponse> =
                serde_json_lenient::from_slice(&bytes).unwrap();
            assert_eq!(back, Errorable::Ok(response));
        }
        let error: Errorable<ResumeDetachedResponse> =
            serde_json_lenient::from_str(r#"{"error":"it failed"}"#).unwrap();
        assert_eq!(
            error,
            Errorable::Err {
                error: "it failed".to_string()
            }
        );
        assert_eq!(
            ResumeDetached::NAME,
            constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ResumeDetached")
        );
    }
}

#[cfg(test)]
mod box_listing_tests {
    use super::*;

    fn entry(state: &str) -> BoxListingEntry {
        BoxListingEntry {
            type_root: None,
            title: None,
            last_activity: None,
            network: None,
            host_ip_enforcement: None,
            box_id: SessionId::mint(),
            name: Some("web".to_string()),
            box_type: Some("session".to_string()),
            parent: None,
            project_root: Some(paths::HostAbsPath::try_new("/home/dev/proj").unwrap()),
            project_name: Some("proj".to_string()),
            entry: Some("web".to_string()),
            name_origin: boxes::NameOrigin::Derived,
            state: state.to_string(),
            reason: None,
            exit_code: None,
            signal: None,
            pty_enabled: true,
            lifetime: None,
            build_boxes: Vec::new(),
        }
    }

    /// BOX-158, BOX-159: a listing reply and a read reply keep each box's
    /// state, its ending and its parent across the wire.
    #[test]
    fn box_listing_reply_carries_state_and_parent() {
        let running = entry("running");
        let mut stopped = entry("stopped");
        stopped.parent = Some(running.box_id);
        stopped.reason = Some("stopped".to_string());
        stopped.signal = Some(15);
        let mut exited = entry("exited");
        exited.reason = Some("oom".to_string());
        exited.exit_code = Some(137);
        let listing = ListBoxesResponse {
            boxes: vec![running.clone(), stopped.clone(), exited],
        };
        let bytes = serde_json_lenient::to_vec(&Errorable::Ok(listing.clone())).unwrap();
        match serde_json_lenient::from_slice::<Errorable<ListBoxesResponse>>(&bytes).unwrap() {
            Errorable::Ok(back) => {
                assert_eq!(back, listing);
                assert_eq!(back.boxes[1].state, "stopped");
                assert_eq!(back.boxes[1].parent, Some(running.box_id));
                assert_eq!(back.boxes[0].parent, None);
            }
            Errorable::Err { error } => panic!("the listing read back as an error: {error}"),
        }

        // An unscoped request is the bare object, and a scoped one keeps
        // its project root.
        let bare: ListBoxesRequest = serde_json_lenient::from_str("{}").unwrap();
        assert_eq!(bare.project_root, None);
        let scoped = ListBoxesRequest {
            project_root: Some(paths::HostAbsPath::try_new("/home/dev/proj").unwrap()),
        };
        let bytes = serde_json_lenient::to_vec(&scoped).unwrap();
        assert_eq!(
            serde_json_lenient::from_slice::<ListBoxesRequest>(&bytes).unwrap(),
            scoped
        );

        let show = ShowBoxResponse {
            record: stopped,
            identity: BoxIdentity::None,
            live_execs: vec![LiveExec {
                id: "exec-1".to_string(),
                argv: vec!["sleep".to_string(), "60".to_string()],
                mode: crate::exec::ExecMode::Detached,
            }],
            disk_bytes: Some(4096),
            missing_build_row: false,
            created_before_0_8: false,
        };
        let bytes = serde_json_lenient::to_vec(&Errorable::Ok(show.clone())).unwrap();
        match serde_json_lenient::from_slice::<Errorable<ShowBoxResponse>>(&bytes).unwrap() {
            Errorable::Ok(back) => assert_eq!(back, show),
            Errorable::Err { error } => panic!("the read reply read back as an error: {error}"),
        }
        // BCLI-068: a record from a daemon that predates `pty_enabled`
        // reads as a box with no terminal.
        let older: BoxListingEntry = serde_json_lenient::from_str(&format!(
            r#"{{"box_id":"{}","state":"running"}}"#,
            show.record.box_id
        ))
        .unwrap();
        assert!(!older.pty_enabled);
        // A reply from a daemon that predates the name fields reads with no
        // project name and no entry, and its name as written.
        assert_eq!(older.project_name, None);
        assert_eq!(older.entry, None);
        assert_eq!(older.name_origin, boxes::NameOrigin::Written);
        // A newer reply keeps the three fields across the wire.
        let named = entry("running");
        let text = serde_json_lenient::to_string(&named).unwrap();
        assert!(text.contains(r#""project_name":"proj""#), "{text}");
        assert!(text.contains(r#""entry":"web""#), "{text}");
        assert!(text.contains(r#""name_origin":"derived""#), "{text}");
        assert_eq!(
            serde_json_lenient::from_str::<BoxListingEntry>(&text).unwrap(),
            named
        );
        // The identity none serialises with the name BOX-140 reports.
        assert_eq!(
            serde_json_lenient::to_string(&BoxIdentity::None).unwrap(),
            r#"{"kind":"none"}"#
        );
        // An identity a newer daemon reports reads as unknown, not as a
        // failed reply.
        let newer: BoxIdentity = serde_json_lenient::from_str(r#"{"kind":"enrolled"}"#).unwrap();
        assert_eq!(newer, BoxIdentity::Unknown);

        assert_eq!(
            ListBoxes::NAME,
            constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ListBoxes")
        );
        assert_eq!(
            ShowBox::NAME,
            constcat::concat!(RPC_SUBSYSTEM_PREFIX, "ShowBox")
        );
    }
}

#[cfg(test)]
mod mint_box_id_tests {
    use super::*;

    /// BOX-002: the mint verb and its answer survive the wire, the answer
    /// decodes as itself among the untagged replies, and an ask with no
    /// switch address spells none.
    #[test]
    fn mint_box_id_request_and_reply_round_trip() {
        for request in [
            BoxControlRequest::MintBoxId(MintBoxIdRequest::default()),
            BoxControlRequest::MintBoxId(MintBoxIdRequest {
                switch_address: Some(std::net::Ipv4Addr::new(100, 64, 0, 7)),
                create_token: Some("create-1".to_string()),
                host_ip_name: None,
            }),
            BoxControlRequest::MintBoxId(MintBoxIdRequest {
                switch_address: None,
                create_token: Some("create-2".to_string()),
                host_ip_name: Some("agent".to_string()),
            }),
        ] {
            let line = serde_json_lenient::to_string(&request).unwrap();
            assert!(line.contains(r#""verb":"mint_box_id""#), "{line}");
            let back: BoxControlRequest = serde_json_lenient::from_str(&line).unwrap();
            assert_eq!(back, request);
        }
        let bare = serde_json_lenient::to_string(&BoxControlRequest::MintBoxId(
            MintBoxIdRequest::default(),
        ))
        .unwrap();
        assert!(!bare.contains("switch_address"), "{bare}");
        assert!(!bare.contains("create_token"), "{bare}");
        assert!(!bare.contains("host_ip_name"), "{bare}");
        // An older in-VM daemon's ask carries no name, and decodes as none.
        let older: BoxControlRequest =
            serde_json_lenient::from_str(r#"{"verb":"mint_box_id","create_token":"c"}"#).unwrap();
        let BoxControlRequest::MintBoxId(older) = older else {
            panic!("decoded as another verb: {older:?}");
        };
        assert_eq!(older.host_ip_name, None);

        let reply = BoxControlReply::BoxIdMinted {
            minted_box_id: BoxId::mint(),
        };
        let line = serde_json_lenient::to_string(&reply).unwrap();
        let back: BoxControlReply = serde_json_lenient::from_str(&line).unwrap();
        assert_eq!(back, reply);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod rename_box_tests {
    use super::*;

    /// #1116: the host-side rename verb survives the wire under its own
    /// tag, and a request without the box id is no rename: the id is the
    /// proof, so a line that lacks it does not decode.
    #[test]
    fn rename_box_request_round_trips_and_requires_the_box_id() {
        let request = BoxControlRequest::RenameBox(RenameBoxRequest {
            name: "web".to_string(),
            new_name: "front".to_string(),
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 7),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 3),
            box_id: BoxId::mint(),
        });
        let line = serde_json_lenient::to_string(&request).unwrap();
        assert!(line.contains(r#""verb":"rename_box""#), "{line}");
        let back: BoxControlRequest = serde_json_lenient::from_str(&line).unwrap();
        assert_eq!(back, request);

        let without_id = r#"{"verb":"rename_box","name":"web","new_name":"front",
            "switch_address":"100.64.0.7","loopback_address":"127.0.64.3"}"#;
        serde_json_lenient::from_str::<BoxControlRequest>(without_id)
            .expect_err("a rename without the box id is refused at the parse");
    }
}
