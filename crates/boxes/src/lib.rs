//! The box record and name, plus the modules for the store, wire, daemon and client sides. The
//! box id, the network rules, the terminal text escaping, the composition types and their wire
//! messages are defined in `boxtypes` and re-exported here under their old paths.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use serde::{Deserialize, Serialize};

use paths::HostAbsPath;

pub mod client;
pub mod core;
pub mod daemon;
pub use client_config::credential_rules;
pub use client_config::keys;
pub mod events;
pub mod store;
pub use boxtypes::wire;

pub use boxtypes::network::{
    BoxPolicy, CredentialedUpstream, DynamicIngress, EGRESS_DEFAULT_PHASE, EffectiveBoxPolicy,
    EffectiveEgress, EgressDefaultPhase, IngressPolicy, MIN_DYNAMIC_INGRESS_PORT, PolicyError,
    PortMapping, effective_egress, egress_deny_all_opt_out_from_raw, normalized_cidr,
};
pub use boxtypes::{
    BUILD_BOX_TYPE, BoxId, EgressPolicy, IpProto, NetworkMode, SESSION_BOX_TYPE, TASK_BOX_TYPE,
    UNTYPED_BOX_TYPE, box_id_hex, is_valid_dns_host, network, terminal,
};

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

    /// The task addresses the same registration handed: the switch addresses the package builds this
    /// box asks for attach at, one process per address at a time. Each is a row on the host carrying
    /// the box's id and egress, withdrawn with the box. Kept off [`BoxAddresses`] so that pair stays
    /// `Copy`. Empty for a record that handed no box addresses: a `host_ip` box on a VM host then
    /// refuses a package build that needs the network until an attach registers the addresses. A task
    /// that runs in the box does not read this list.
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
        network::validate_new_policy(self.network, &self.policy)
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
        network::validate_policy(self.network, &self.policy)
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

    pub use boxtypes::box_name::{
        BOX_NAME_MAX, NO_PROJECT_NAME, is_dns_label, project_name_from_dir_bytes,
        project_name_of_dir, project_name_of_root, request_project_name,
    };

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

    /// Each moved type and function is reachable under its `boxes` path and is the same item.
    #[test]
    fn moved_types_keep_their_old_names() {
        fn same<T>(_: fn(T) -> T) {}
        same::<boxtypes::BoxId>(|id: BoxId| id);
        same::<boxtypes::NetworkMode>(|mode: NetworkMode| mode);
        same::<boxtypes::IpProto>(|proto: IpProto| proto);
        same::<boxtypes::EgressPolicy>(|egress: EgressPolicy| egress);
        same::<boxtypes::core::bep::SecretGrant>(|grant: core::bep::SecretGrant| grant);
        same::<boxtypes::core::bep::BepSettings>(|bep: core::bep::BepSettings| bep);
        same::<boxtypes::core::services::ServiceSecret>(|s: core::services::ServiceSecret| s);

        assert_eq!(SESSION_BOX_TYPE, "session");
        assert_eq!(TASK_BOX_TYPE, "task");
        assert_eq!(UNTYPED_BOX_TYPE, "box");
        assert_eq!(BUILD_BOX_TYPE, "build");
        assert_eq!(core::bep::REFUSAL_EXIT_CODE, 3);
        assert!(is_valid_dns_host("example.com"));
        assert_eq!(box_name::BOX_NAME_MAX, 63);
        assert_eq!(box_name::NO_PROJECT_NAME, "box");
        assert!(box_name::is_dns_label("app"));
        assert_eq!(box_name::project_name_of_dir("/src/My App"), "my-app");

        let id = BoxId::mint();
        let json = serde_json_lenient::to_string(&id).expect("serializes");
        let back: boxtypes::BoxId = serde_json_lenient::from_str(&json).expect("reads");
        assert_eq!(back, id);
    }

    /// A record stored with network rules loads through the old paths, keeps every rule, passes
    /// the launch checks, and refuses a bad rule with the same message.
    #[test]
    fn stored_network_rules_still_load() {
        let json = r#"{
            "id": "00000000-0000-0000-0000-000000000002",
            "name": null,
            "username": null,
            "project_path": "/p",
            "network": "own_ip",
            "policy": {
                "egress": {
                    "allow_subnets": ["10.0.0.0/8"],
                    "allow_dns_hosts": ["github.com"],
                    "allow_protocols": ["tcp"],
                    "deny_subnets": ["10.1.0.0/16"]
                },
                "ingress": {
                    "port_mappings": [{"external_port": 8080, "internal_port": 80, "proto": "tcp"}],
                    "dynamic_allowed_range": [9000, 9100],
                    "dynamic_ingress": "allow"
                },
                "quic443": "allow"
            },
            "attrs": {}
        }"#;
        let mut record: Record =
            serde_json_lenient::from_str(json).expect("a stored record with network rules loads");
        assert_eq!(record.network, NetworkMode::OwnIp);
        let egress: &EgressPolicy = record.policy.egress.as_ref().expect("egress is kept");
        assert_eq!(egress.allow_dns_hosts, Some(vec!["github.com".to_string()]));
        assert_eq!(egress.deny_subnets, Some(vec!["10.1.0.0/16".to_string()]));
        let ingress: &IngressPolicy = record.policy.ingress.as_ref().expect("ingress is kept");
        assert_eq!(
            ingress.port_mappings,
            [PortMapping {
                external_port: 8080,
                internal_port: 80,
                proto: IpProto::Tcp,
            }]
        );
        assert_eq!(ingress.dynamic_ingress, Some(DynamicIngress::Allow));
        assert_eq!(record.policy.quic443, Some(core::bep::Quic443::Allow));
        assert_eq!(record.validate_new_policy(), Ok(()));
        assert_eq!(
            terminal::printable("a\u{1b}b"),
            "a\\u{1b}b",
            "the terminal module keeps its old path"
        );

        record.policy.egress = Some(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0/8".to_string()]),
            ..EgressPolicy::default()
        });
        let refusal = record
            .validate_policy()
            .expect_err("a bad subnet is refused");
        assert_eq!(
            refusal.to_string(),
            "egress allow_subnets entry \"10.0.0/8\" is not a valid CIDR prefix"
        );
    }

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
        let record: Record =
            serde_json_lenient::from_str(json).expect("a saved record with the old spelling loads");
        let secrets = &record
            .policy
            .credentialed_upstream
            .expect("the lane is kept")
            .secrets;
        assert_eq!(
            secrets["NPM_TOKEN"].source,
            crate::core::bep::GrantSource::Broker
        );
        assert_eq!(secrets["NPM_TOKEN"].scopes, ["keychain:npm"]);
    }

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
        use crate::core::egress::EgressRules;

        let resolver = [100, 64, 0, 1];
        let lease = [100, 64, 0, 9];
        // A public address: the direct connection a name allow list does not grant.
        let public = [203, 0, 113, 7];
        // Whether the compiled address dimension covers the public address. A frame to an
        // address it does not cover is refused as an undeclared subnet.
        let reach_on = |section: &EgressPolicy, network: NetworkMode, opt_out: bool| {
            let EffectiveEgress::Declared(merged) =
                effective_egress(Some(section), network, EgressDefaultPhase::InForce, opt_out)
            else {
                panic!("a declared section stays declared");
            };
            let rules = EgressRules::from_policy(Some(&merged), resolver, lease);
            let covered = rules
                .allow_subnets()
                .is_none_or(|allow| allow.iter().any(|cidr| cidr.contains(public)));
            (merged, covered)
        };
        let reach =
            |section: &EgressPolicy, opt_out: bool| reach_on(section, NetworkMode::OwnIp, opt_out);

        // Names only: the absent `allow_subnets` resolves to present and empty, and the direct
        // connection is not covered by the subnet dimension. That is the one drop a DNS pin lifts, so the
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
            !direct,
            "a name allow list grants no direct-to-address reach"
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
            !direct,
            "names-only on a host-address box grants no direct-to-address reach"
        );

        let (opted_out, direct) = reach(&names_only, true);
        assert_eq!(
            opted_out, names_only,
            "the opt-out leaves the section as declared"
        );
        assert!(direct, "the opt-out keeps allow-all");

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
        assert!(direct, "`0.0.0.0/0` covers every address");
    }

    /// Every case of the published table of network decisions declares its box rules in a form
    /// the rule compiler keeps whole: each subnet parses as an IPv4 block and each protocol is
    /// compiled, so the table's answers are for the rules it shows. The relay on a native host and
    /// the check outside a VM each run the cases' answers against the shared decision.
    #[test]
    fn box_rules_still_parse_every_declared_entry() {
        use crate::core::egress::EgressRules;

        const TABLE: &str = include_str!("../testdata/network-decisions.json");
        let table: serde_json_lenient::Value =
            serde_json_lenient::from_str(TABLE).expect("the table of network decisions is JSON");
        let cases = table["cases"]
            .as_array()
            .expect("the table holds a list of cases");
        assert!(!cases.is_empty(), "the table holds cases");
        let resolver = [100, 64, 0, 1];
        let lease = [100, 64, 0, 9];
        for case in cases {
            let name = case["case"].as_str().expect("every case is named");
            let egress: EgressPolicy = serde_json_lenient::from_value(case["egress"].clone())
                .unwrap_or_else(|err| panic!("case {name:?}: its egress rules do not read: {err}"));
            let rules = EgressRules::from_policy(Some(&egress), resolver, lease);
            let declared = |list: &Option<Vec<String>>| list.as_ref().map(Vec::len);
            assert_eq!(
                rules.allow_subnets().map(<[_]>::len),
                declared(&egress.allow_subnets),
                "case {name:?}: an allow_subnets entry does not parse: {:?}",
                egress.allow_subnets,
            );
            assert_eq!(
                rules.deny_subnets().map(<[_]>::len),
                declared(&egress.deny_subnets),
                "case {name:?}: a deny_subnets entry does not parse: {:?}",
                egress.deny_subnets,
            );
            assert_eq!(
                rules.allow_protocols().map(<[_]>::len),
                egress.allow_protocols.as_ref().map(Vec::len),
                "case {name:?}: an allow_protocols entry is not compiled: {:?}",
                egress.allow_protocols,
            );
        }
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
