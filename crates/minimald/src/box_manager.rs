use std::{collections::BTreeMap, io::ErrorKind::NotFound};

use crate::{
    box_actor::{BoxActor, BoxActorConfig, BoxHandle, RestartError},
    box_runtime::HostAttrs,
    store::{BoxRecordHandle, RecordPredicate, Store, StoreHandle},
};
use boxes::SessionId;
use boxes::events::{BoxEvent, BoxEventType, EventData};
use paths::DaemonAbsPath;
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::RwLock;
use tokio::sync::{Mutex, oneshot};
use tokio_util::sync::CancellationToken;

pub(crate) mod composables;
mod handle;
mod upgrade;
#[cfg(test)]
use composables::{
    ProjectResolution, build_composables, resolve_project_ctx_and_graph, run_compose, run_composer,
};
pub use handle::{BoxControl, BoxManagerHandle, WeakBoxManagerHandle};

/// A short summary of the metadata of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxInfo {
    pub id: SessionId,
    pub name: Option<String>,
    /// The absolute host path the session was built from. Surfaced through
    /// `ListSessions` so a client can match sessions against the current
    /// working directory without a per-session `GetSessionRecord` round-trip.
    pub project_path: paths::HostAbsPath,
    /// The session's lifecycle status, surfaced so a client picker can
    /// render a state glyph.
    pub status: boxes::BoxState,
    pub attrs: Option<HostAttrs>,
}

/// A key you can use to identify a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoxKeyPredicate {
    Id(SessionId),
    Name(String),
}

impl From<BoxKeyPredicate> for RecordPredicate {
    fn from(pred: BoxKeyPredicate) -> Self {
        match pred {
            BoxKeyPredicate::Id(id) => RecordPredicate::Id(id),
            BoxKeyPredicate::Name(name) => RecordPredicate::Name(name),
        }
    }
}

/// Transport / internal error when communicating with the sessions actor.
type BoxManagerError = std::io::Error;

/// A create refused because the VM host daemon gave the box no id
/// (BOX-002). It rides inside a [`BoxManagerError`], so the `CreateSession`
/// handler can tell it apart and answer the client with its text, in place
/// of dropping the channel as it does for an internal failure.
#[derive(Debug)]
pub(crate) struct BoxIdNotMinted(String);

impl std::fmt::Display for BoxIdNotMinted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BoxIdNotMinted {}

impl BoxIdNotMinted {
    /// Whether `error` is a create refused for want of a minted id.
    pub(crate) fn is(error: &BoxManagerError) -> bool {
        error.get_ref().is_some_and(|inner| inner.is::<Self>())
    }
}

/// NET-079's observability, for the create path's half of the refusal: how
/// many creates this daemon has refused because a host-address box's
/// declaration named rules the classifier cannot enforce while the host
/// decided per box. Process-global like the fact it reads — the count is
/// the daemon's, not a session's — and only counted here: a launch
/// refused on the same ground is that launch's own refusal, logged beside
/// the box it refused, never a create this counter saw.
static REFUSED_UNENFORCEABLE_CREATES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Reads how many creates this daemon has refused over an unenforceable
/// host-address declaration — the counter's surface, for a diagnostics
/// pass or a test that wants the count itself rather than the log line
/// each refusal also writes.
pub(crate) fn refused_unenforceable_creates() -> u64 {
    REFUSED_UNENFORCEABLE_CREATES.load(std::sync::atomic::Ordering::Relaxed)
}

/// The classifier tree and mount table a host-address create re-reads the
/// host over, standing in for the real tree and the daemon's own mount table
/// in a test that built a tree of its own. `None` in every production path.
#[cfg(test)]
pub(crate) static CREATE_CLASSIFIER_TREE_STANDIN: std::sync::Mutex<
    Option<(std::path::PathBuf, String)>,
> = std::sync::Mutex::new(None);

/// The cgroup a create reads the daemon in, standing in for
/// `/proc/self/cgroup` in a test that moves the daemon. `None` in every
/// production path.
#[cfg(test)]
pub(crate) static CREATE_OWN_CGROUP_STANDIN: std::sync::Mutex<Option<String>> =
    std::sync::Mutex::new(None);

/// The daemon's cgroup as a create reads it (gominimal/inbox#1054): its
/// own, read live, unless a test stood one in.
fn create_own_cgroup() -> Option<String> {
    #[cfg(test)]
    if let Some(cgroup) = CREATE_OWN_CGROUP_STANDIN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
    {
        return Some(cgroup);
    }
    sandbox::classifier::own_cgroup_path()
}

/// The tree and mount table a create's re-read answers over: the constant
/// tree every launch reads and the daemon's own mount table, read live
/// (`None`), unless a test stood a tree in.
fn create_classifier_tree() -> (std::path::PathBuf, Option<String>) {
    #[cfg(test)]
    if let Some((root, mountinfo)) = CREATE_CLASSIFIER_TREE_STANDIN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
    {
        return (root, Some(mountinfo));
    }
    (
        std::path::PathBuf::from(sandbox::classifier::TREE_ROOT),
        None,
    )
}

/// The host's classifier fact a create answers over (NET-079). Another
/// mode's box reads the node fact as it stands. A host-address create reads
/// it too, unless the stored fact says the probe could not read the table
/// or the daemon was not in its leaf: those are the causes a later read can
/// clear without anything on the host changing (the placement unit places a
/// daemon whose start outran it), so the create re-reads the host rather
/// than answer from a stale read.
/// A re-read that does not run keeps the stored fact. A host-address create
/// also re-reads when the daemon stands in another cgroup than the one the
/// fact was read in (gominimal/inbox#1054: `min finalize-install` placed a
/// running daemon after its start-up reading), so it never answers in the
/// second before the daemon's own cgroup watch would notice the move; when
/// that re-read fails, the create goes on to the probe-unreadable retry
/// below rather than answer the stale fact as re-read.
// The create lines carry the fact as `host_fact`, never as
// `host_ip_enforcement`: that field marks the per-launch classifier record,
// and readers of the log take every line with it as a launch decision.
async fn create_host_ip_fact(
    network: boxes::NetworkMode,
    session_name: &str,
) -> crate::box_runtime::HostIpEnforcementFact {
    if !matches!(network, boxes::NetworkMode::HostNet) {
        return crate::box_runtime::host_ip_enforcement_fact();
    }
    let (root, mountinfo) = create_classifier_tree();
    if crate::box_runtime::re_read_if_moved(
        root.clone(),
        mountinfo.clone(),
        create_own_cgroup(),
        "a host-address create",
    )
    .await
    {
        let fact = crate::box_runtime::host_ip_enforcement_fact();
        tracing::info!(
            session_name,
            reread = true,
            host_fact = %fact.enforcement.machine_str(),
            cause = fact.cause.map(crate::net::classifier::Cause::detail),
            "host-address create re-read the classifier fact because the daemon \
             moved since the fact was read"
        );
        return fact;
    }
    let stored = crate::box_runtime::host_ip_enforcement_fact();
    if !matches!(
        stored.cause,
        Some(
            crate::net::classifier::Cause::ProbeUnreadable
                | crate::net::classifier::Cause::DaemonNotPlaced
        )
    ) {
        tracing::info!(
            session_name,
            reread = false,
            host_fact = %stored.enforcement.machine_str(),
            "host-address create answered from the stored classifier fact"
        );
        return stored;
    }
    match crate::box_runtime::re_read_classifier_fact(
        root,
        mountinfo,
        crate::guest::is_microvm_daemon(),
    )
    .await
    {
        Ok((_, decision)) => {
            let fact = crate::box_runtime::host_ip_enforcement_fact();
            tracing::info!(
                session_name,
                reread = true,
                host_fact = %fact.enforcement.machine_str(),
                cause = decision.cause().map(crate::net::classifier::Cause::detail),
                "host-address create re-read the classifier fact the start-up \
                 probe could not read"
            );
            fact
        }
        Err(e) => {
            tracing::warn!(
                session_name,
                reread = false,
                error = %e,
                "host-address create could not re-read the classifier fact, \
                 so it answers from the stored one"
            );
            stored
        }
    }
}

/// Assemble a [`boxes::Record`] from the out-of-band session
/// config and the SSH-supplied username, then validate its policy.
/// Returns `Err(io::InvalidInput)` if the policy is incompatible
/// with the network mode (R2.1) — so an invalid session is never
/// written to the store. The `id` field is left as `nil`; the store
/// mints the record's box id at `create` time.
///
/// The `CreateSession` handler always persists the record as
/// `Pending`; the session actor's create flow promotes it to
/// `Active` once composition finalizes.
///
/// The daemon stamps the box's type, parent and project root here
/// (BOX-001): `box_type` is the creating verb's, `parent` is `parent`, which
/// the caller derives from the creating connection and never from the
/// request, and `project_root` is the project root the client resolved,
/// or the project path when an older client sends no root.
fn build_record(
    config: minimald_rpc::BoxConfig,
    username: Option<String>,
    status: boxes::BoxState,
    box_type: &str,
    parent: Option<SessionId>,
) -> Result<boxes::Record, std::io::Error> {
    // BEP-007: a delivery's variable is written into the box's environment
    // and into the file its shell sources, so a name that is not a POSIX
    // variable name is refused here and never reaches the store.
    if let Some(delivery) = config.sealed_deliveries.iter().find(|delivery| {
        boxes::core::primitives::StrictVarName::try_new(delivery.variable.as_str()).is_err()
    }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "the GitHub grant {:?} is not a valid environment variable name",
                delivery.variable
            ),
        ));
    }
    let record = boxes::Record {
        id: SessionId::nil(),
        name: config.name,
        username,
        // The root the client resolved from the project's `minimal.toml`.
        // A client that predates the field sends none: the working path is
        // the best root the daemon has then.
        project_root: Some(
            config
                .project_root
                .unwrap_or_else(|| config.project_path.clone()),
        ),
        project_path: config.project_path,
        network: config.network,
        policy: config.policy,
        // The handed addresses ride the record: the attach path reads the
        // switch address back out of it, so a re-attach — after a restart
        // included — reuses the address the host table still holds instead
        // of drawing a new one the row would not match.
        box_addresses: config.box_addresses,
        // The package builds the box asks for attach at these, one process
        // per address, so the in-VM daemon draws nothing for one (NET-138).
        task_addresses: config.task_addresses,
        status,
        reason: None,
        exit_code: None,
        signal: None,
        hooks_enabled: config.hooks_enabled,
        // Daemon-owned from its first line: a create holds no launch's
        // outcome to record, and the key a client might assert in `attrs`
        // is stripped above, so only a launch ever writes this field.
        host_ip_enforcement: None,
        // The id the host's row of the box holds, beside its addresses.
        box_id: config.box_id,
        // Daemon-owned as well: only a launch binds the box's host-side row.
        host_row_bound: false,
        bound_ports: std::collections::BTreeSet::new(),
        // Written by the create itself, never later: a box that ends with
        // its run is marked from its first record, so no restart can land
        // in a window where it reads as a plain session (NET-131).
        ends_with_run: config.ends_with_run,
        // BEP-007: the grants' sealed values ride the record, so every host
        // launch of the box, after a daemon restart included, places them.
        sealed_deliveries: config.sealed_deliveries,
        host_trusted_cas: config.host_trusted_cas,
        infrastructure_cas: Vec::new(),
        box_type: Some(box_type.to_string()),
        parent,
        attrs: config.attrs,
        project_name: None,
        entry: None,
        name_origin: boxes::NameOrigin::Written,
        created_before_0_8: false,
    };
    record
        .validate_new_policy()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    Ok(record)
}

/// Encapsulates the return channel for messages back from the actor.
#[derive(Debug)]
pub(crate) struct Responder<T>(oneshot::Sender<Result<T, BoxManagerError>>);

impl<T> Responder<T> {
    /// Constructs both ends of the return channel.
    pub(crate) fn channel() -> (Self, oneshot::Receiver<Result<T, BoxManagerError>>) {
        let (send, recv) = oneshot::channel();
        (Self(send), recv)
    }

    /// Awaits the provided future, transmitting its result to the caller.
    pub(crate) async fn handle<F>(self, fut: F)
    where
        F: Future<Output = Result<T, BoxManagerError>>,
    {
        let _ = self.0.send(fut.await);
    }
}

/// CreateSession payload — boxed so it doesn't dominate
/// `ManagerMessage`'s size (the variant carries a full session
/// config; other variants are just a few words).
#[derive(Debug)]
struct CreateSessionMsg {
    config: minimald_rpc::BoxConfig,
    /// Authenticated SSH username, supplied by the RPC handler from
    /// the SSH connection context (never the client).
    username: Option<String>,
    /// The creating connection's liveness, see
    /// [`BoxManagerHandle::create_session_by`].
    creator: Option<std::sync::Weak<()>>,
    responder: Responder<SessionId>,
}

/// A create that carries the box's spec (BOX-068): the create itself and
/// the spec the client sent on its request.
#[derive(Debug)]
struct CreateBoxMsg {
    create: CreateSessionMsg,
    spec: Option<serde_json_lenient::Value>,
    /// Whether the create asks for a fresh instance (BOX-163): the box is
    /// named `<name>-<n>` and never refused for a held name.
    fresh: bool,
    /// Where a created box's host-address fact goes: the one the create's
    /// own gate read ([`create_host_ip_fact`]), so the reply states what
    /// this create saw rather than whatever the global fact reads later.
    fact: Option<
        tokio::sync::oneshot::Sender<(crate::box_runtime::HostIpEnforcementFact, CreatedName)>,
    >,
}

/// The refusal of a create whose name another box has, in any state
/// (BOX-007, BOX-163). It names the holder, as a rename's refusal does
/// (BOX-010), and the rename command that frees the name. The reply
/// names the holder only to a caller who may read it ([`Self::creator`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeldNameRefusal {
    /// The name the create asked for.
    pub(crate) name: String,
    /// The box that has it.
    pub(crate) holder: SessionId,
    /// The holder's name, with the case it was given.
    pub(crate) holder_name: String,
    /// The holder's state word (`running`, `stopped`, ...).
    pub(crate) state: &'static str,
    /// The holder's creator, as read from its record.
    pub(crate) creator: HolderCreator,
}

impl HeldNameRefusal {
    /// The exit code of the refusal.
    pub(crate) fn exit_code(&self) -> i32 {
        boxes::box_name::REFUSAL_EXIT_CODE
    }
}

impl std::fmt::Display for HeldNameRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            name,
            holder,
            holder_name,
            state,
            ..
        } = self;
        write!(
            f,
            "A {state} session named `{holder_name}` ({holder}) already exists, so a new \
             box cannot take the name `{name}`. Rename it with \
             `min box rename {holder} <new-name>`, or choose another name."
        )
    }
}

impl std::error::Error for HeldNameRefusal {}

/// The name a create gave its box, for the create's reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreatedName {
    /// The name the box took.
    pub(crate) name: Option<String>,
    /// The derived name the box did not get, when it was taken.
    pub(crate) not_taken: Option<NotTakenName>,
}

/// A derived name a create did not get (BOX-163), with the reason, and
/// the creator of the box that has it. The reply names that box only to
/// a caller who may read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NotTakenName {
    /// The name the create derived first.
    pub(crate) name: String,
    /// Why the box did not get it.
    pub(crate) reason: boxes::box_name::DerivedNameTaken,
    /// The creator of the box that has the name, as read from its record.
    pub(crate) holder_creator: HolderCreator,
}

/// The creator of the box that holds a derived name, as the create read
/// it back. A record that was not read is kept apart from one that records
/// no creator, so the reply never names a holder it could not check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HolderCreator {
    /// The record was read and names this SSH user as its creator.
    User(String),
    /// The record was read and records no creator.
    NoCreator,
    /// The record is gone or could not be read, or the name has no holder.
    Unread,
}

/// Where a new box's name came from (BOX-211), for the create's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameSource {
    /// The request's name, as the client wrote it.
    Request,
    /// Derived from the project name and the entry.
    Derived,
}

impl NameSource {
    fn word(self) -> &'static str {
        match self {
            Self::Request => "request name",
            Self::Derived => "project and entry",
        }
    }
}

impl NameSource {
    /// The origin a record keeps for a name from this source.
    const fn origin(self) -> boxes::NameOrigin {
        match self {
            Self::Request => boxes::NameOrigin::Written,
            Self::Derived => boxes::NameOrigin::Derived,
        }
    }
}

/// The name fields a create stamps on its record (BOX-158, BOX-159,
/// BOX-164): the name's origin, the project name and the entry. The
/// daemon reads them from the request and the stored spec at creation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordNaming {
    project_name: String,
    entry: Option<String>,
    origin: boxes::NameOrigin,
}

impl RecordNaming {
    /// The fields for a create of `config` with `spec`, named from
    /// `source`. The project name is the one a derived name uses, also
    /// when the request wrote the name.
    fn of(
        config: &minimald_rpc::BoxConfig,
        spec: Option<&serde_json_lenient::Value>,
        source: NameSource,
    ) -> Self {
        let entry = spec
            .and_then(|spec| spec.get("entry"))
            .and_then(serde_json_lenient::Value::as_str)
            .map(str::to_string);
        Self {
            project_name: request_project(config),
            entry,
            origin: source.origin(),
        }
    }

    /// Writes the fields onto `record`.
    fn stamp(self, record: &mut boxes::Record) {
        record.project_name = Some(self.project_name);
        record.entry = self.entry;
        record.name_origin = self.origin;
    }
}

/// What a derived box name comes from (BOX-211, BOX-214): the project
/// name the request carries, else the project root directory's name, and
/// the stored spec, whose `entry` names the entry. A sent project name is
/// never overridden by a path, and the spec's `[box] name` is never read.
/// The client derives the same name through the same functions.
fn derived_name_of(
    config: &minimald_rpc::BoxConfig,
    spec: Option<&serde_json_lenient::Value>,
) -> boxes::box_name::DerivedName {
    boxes::box_name::DerivedName::new(&request_project(config), spec)
}

/// The project name a create's derived name uses: the name the request
/// carries, else the project root directory's name, else `box`.
fn request_project(config: &minimald_rpc::BoxConfig) -> String {
    // A client that predates `project_root` sends none, and the record
    // takes `project_path` as the root, so the name does too.
    let root = config.project_root.as_ref().unwrap_or(&config.project_path);
    boxes::box_name::request_project_name(config.project_name.as_deref(), Some(root.as_str()))
}

/// The refusal of a create whose project name is not a DNS label
/// (BOX-216). The name is never converted. Exits 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectNameRefusal {
    /// The project name the request carried, as written.
    pub(crate) value: String,
}

impl ProjectNameRefusal {
    /// The exit code of the refusal: 3, a configuration error.
    pub(crate) const EXIT_CODE: i32 = 3;

    /// The refusal of `config`'s project name, when it carries one that is
    /// not a DNS label.
    fn of(config: &minimald_rpc::BoxConfig) -> Option<Self> {
        let value = config.project_name.as_deref()?;
        (!boxes::box_name::is_dns_label(value)).then(|| Self {
            value: value.to_string(),
        })
    }
}

impl std::fmt::Display for ProjectNameRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[project] name = {:?} in minimal.toml is not a DNS label, so no box was \
             created. A DNS label holds 1 to 63 ASCII letters, digits and `-`, with no \
             `-` at either end. Change [project] name to a DNS label.",
            self.value
        )
    }
}

impl std::error::Error for ProjectNameRefusal {}

/// The name a create gives its box (BOX-211): the request's name exactly
/// as written, else the name derived from the project and the entry. A
/// box's name is never read from its spec, and every creator gets the
/// same rule.
fn creation_name(
    config: &minimald_rpc::BoxConfig,
    spec: Option<&serde_json_lenient::Value>,
) -> (String, NameSource) {
    match config.name.as_deref() {
        Some(name) => (name.to_string(), NameSource::Request),
        None => (
            derived_name_of(config, spec).name(None),
            NameSource::Derived,
        ),
    }
}

/// The name of a fresh instance of `base` (BOX-163): `<base>-<n>`, with
/// the smallest positive `n` that no name in `retained` uses under ASCII
/// case. Answers the name and its `n`.
fn fresh_instance_name<'a>(
    base: &str,
    retained: impl IntoIterator<Item = &'a str>,
) -> (String, usize) {
    let prefix = format!("{base}-");
    let used: std::collections::BTreeSet<usize> = retained
        .into_iter()
        .filter_map(|name| {
            let head = name.get(..prefix.len())?;
            if !head.eq_ignore_ascii_case(&prefix) {
                return None;
            }
            let tail = &name[prefix.len()..];
            // `dev-01` is not `dev-1`: only the plain spelling of `n`
            // counts as using it.
            if tail.starts_with('0') {
                return None;
            }
            tail.parse::<usize>().ok()
        })
        .collect();
    let n = (1..)
        .find(|n| !used.contains(n))
        .expect("a finite set leaves a positive integer unused");
    (format!("{base}-{n}"), n)
}

impl BoxManagerHandle {
    /// [`Self::create_session_by`] for a create request that carries the
    /// box's spec (BOX-068). The manager checks the spec before it files
    /// the record, and writes it beside the record before the box's actor
    /// starts. A create whose spec is refused files nothing.
    pub async fn create_box_with_spec(
        &self,
        config: minimald_rpc::BoxConfig,
        spec: Option<serde_json_lenient::Value>,
        username: Option<String>,
        creator: Option<std::sync::Weak<()>>,
    ) -> Result<SessionId, BoxManagerError> {
        self.send_create_box(config, spec, false, username, creator, None)
            .await
    }

    /// [`Self::create_box_with_spec`] for a create that asks for a fresh
    /// instance (BOX-163). The box is named `<name>-<n>`, with the smallest
    /// `n` no retained record on this host uses, whether or not a running
    /// box holds `<name>`. A request with `fresh_instance` set reaches this.
    pub async fn create_fresh_box_with_spec(
        &self,
        config: minimald_rpc::BoxConfig,
        spec: Option<serde_json_lenient::Value>,
        username: Option<String>,
        creator: Option<std::sync::Weak<()>>,
    ) -> Result<SessionId, BoxManagerError> {
        self.send_create_box(config, spec, true, username, creator, None)
            .await
    }

    /// [`Self::create_box_with_spec`], or the fresh-instance create when
    /// `fresh` is set, that also returns the host-address fact the create's
    /// own gate read. The create reply states this fact, never a later read
    /// of the global one, which another create or launch may have refreshed
    /// in between.
    pub(crate) async fn create_box_reporting_fact(
        &self,
        config: minimald_rpc::BoxConfig,
        spec: Option<serde_json_lenient::Value>,
        fresh: bool,
        username: Option<String>,
        creator: Option<std::sync::Weak<()>>,
    ) -> Result<
        (
            SessionId,
            crate::box_runtime::HostIpEnforcementFact,
            CreatedName,
        ),
        BoxManagerError,
    > {
        let (send, recv) = tokio::sync::oneshot::channel();
        let id = self
            .send_create_box(config, spec, fresh, username, creator, Some(send))
            .await?;
        let (fact, created_name) = recv
            .await
            .expect("a created box's manager sends its fact before its id");
        Ok((id, fact, created_name))
    }

    async fn send_create_box(
        &self,
        config: minimald_rpc::BoxConfig,
        spec: Option<serde_json_lenient::Value>,
        fresh: bool,
        username: Option<String>,
        creator: Option<std::sync::Weak<()>>,
        fact: Option<
            tokio::sync::oneshot::Sender<(crate::box_runtime::HostIpEnforcementFact, CreatedName)>,
        >,
    ) -> Result<SessionId, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::CreateBox(Box::new(CreateBoxMsg {
                create: CreateSessionMsg {
                    config,
                    username,
                    creator,
                    responder: send,
                },
                spec,
                fresh,
                fact,
            })))
            .await;
        recv.await.expect("corresponding sessions manager is dead")
    }
}

impl BoxManagerHandle {
    /// Every retained box record on this host, in any state, in box id
    /// order (BOX-158). With `project_root`, only the records whose
    /// project root, as the create recorded it, is that one. The daemon
    /// start gives a record that predates the field the project path it
    /// carries as its project root, so such a box is in its project's
    /// scoped listing too.
    pub async fn list_boxes(
        &self,
        project_root: Option<&paths::HostAbsPath>,
    ) -> Result<Vec<minimald_rpc::BoxListingEntry>, BoxManagerError> {
        use tracing::Instrument as _;
        let scope = project_root.map_or_else(|| "host".to_string(), |root| root.to_string());
        let span = tracing::info_span!(
            "box.list",
            scope = %scope,
            count = tracing::field::Empty
        );
        async {
            let (send, recv) = Responder::channel();
            // Ignore send errors - the recv will also fail.
            let _ = self.sender.send(ManagerMessage::Listing(send)).await;
            let records = recv
                .await
                .expect("corresponding sessions manager is dead")?;
            let mut boxes: Vec<_> = records
                .iter()
                .filter(|(record, _)| {
                    project_root.is_none_or(|root| record.project_root.as_ref() == Some(root))
                })
                .map(|(record, traits)| {
                    box_listing_entry(
                        record,
                        traits.pty,
                        traits.lifetime.clone(),
                        traits.type_root.clone(),
                    )
                })
                .collect();
            boxes.sort_by_key(|entry| entry.box_id);
            tracing::Span::current().record("count", boxes.len());
            tracing::info!(scope = %scope, count = boxes.len(), "listed boxes");
            Ok(boxes)
        }
        .instrument(span)
        .await
    }

    /// The record id of each box in `listed`, in order. A listing reports
    /// a record's `box_id` where it has one (a VM guest's differs from its
    /// `id`), so each id resolves as a `box_id` first and as an `id` second,
    /// as [`show_box`](Self::show_box) resolves it. An id no record names
    /// stays as it is. The registry and the live attributes are keyed by the
    /// record id (gominimal/minimal#3937).
    pub async fn record_ids(
        &self,
        listed: &[SessionId],
    ) -> Result<Vec<SessionId>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.sender.send(ManagerMessage::Listing(send)).await;
        let records = recv
            .await
            .expect("corresponding sessions manager is dead")?;
        Ok(listed
            .iter()
            .map(|id| {
                records
                    .iter()
                    .find(|(record, _)| record.box_id == Some(*id))
                    .or_else(|| records.iter().find(|(record, _)| record.id == *id))
                    .map_or(*id, |(record, _)| record.id)
            })
            .collect())
    }

    /// One box record with its state, the identity the box runs under and
    /// its live execs (BOX-159). `id` is the id a listing reports: it
    /// resolves as a record's `box_id` first and as its `id` second, so
    /// every id [`list_boxes`](Self::list_boxes) prints reads back here.
    /// `None` for an id no retained record names. It starts no actor.
    pub async fn show_box(
        &self,
        id: SessionId,
    ) -> Result<Option<minimald_rpc::ShowBoxResponse>, BoxManagerError> {
        use tracing::Instrument as _;
        let span = tracing::info_span!(
            "box.show",
            session_id = %id,
            found = tracing::field::Empty,
            disk = tracing::field::Empty
        );
        async {
            let (send, recv) = Responder::channel();
            // Ignore send errors - the recv will also fail.
            let _ = self.sender.send(ManagerMessage::Listing(send)).await;
            let records = recv
                .await
                .expect("corresponding sessions manager is dead")?;
            // The listing reports `box_id` where a record has one (a VM
            // guest's differs from its `id`), so that key wins.
            let record = records
                .iter()
                .find(|(record, _)| record.box_id == Some(id))
                .or_else(|| records.iter().find(|(record, _)| record.id == id));
            tracing::Span::current().record("found", record.is_some());
            tracing::info!(session_id = %id, found = record.is_some(), "read a box record");
            let Some((record, traits)) = record else {
                return Ok(None);
            };
            // BOX-159: the disk a reap frees, for a box a reap can take.
            let disk_bytes = if is_ended(record) {
                self.box_disk_bytes(record).await
            } else {
                None
            };
            tracing::Span::current().record("disk", disk_bytes.is_some());
            Ok(Some(minimald_rpc::ShowBoxResponse {
                record: box_listing_entry(
                    record,
                    traits.pty,
                    traits.lifetime.clone(),
                    traits.type_root.clone(),
                ),
                // BOX-140: no host this daemon runs on is enrolled with a
                // Gatehouse, so every box reports the identity none.
                identity: minimald_rpc::BoxIdentity::None,
                // BOX-159: each exec running in the box, from the execs this
                // daemon started under an id (BOX-149).
                live_execs: crate::exec::live_execs(record.id),
                disk_bytes,
                // NET-169: a host-address box with no addresses for its
                // builds, which `min` asks the VM host daemon to register at
                // the box's next attach or restart.
                missing_build_row: record.network == boxes::NetworkMode::HostNet
                    && record.task_addresses.is_empty(),
                // #3936: a box from before 0.8 has no stored spec.
                created_before_0_8: record.created_before_0_8,
            }))
        }
        .instrument(span)
        .await
    }

    /// The bytes on disk that a reap of the box `record` names frees
    /// (BOX-021, BOX-159), measured off the manager loop, so a large box
    /// does not hold up other requests. `None` when the box cannot be
    /// measured: the daemon log names the box and the error, and no figure
    /// stands in for it.
    async fn box_disk_bytes(&self, record: &boxes::Record) -> Option<u64> {
        let box_id = record.box_id.unwrap_or(record.id);
        let (send, recv) = Responder::channel();
        // A send error means the manager is gone: the recv fails as well.
        let _ = self
            .sender
            .send(ManagerMessage::EventsSource(record.id, send))
            .await;
        let measured = match recv.await {
            Ok(Ok(Some(object))) => {
                let dir = object.dir();
                crate::traced::spawn_blocking(move || dir.disk_bytes())
                    .await
                    .unwrap_or_else(|join| Err(std::io::Error::other(join)))
            }
            Ok(Ok(None)) => Err(std::io::Error::new(
                NotFound,
                "no retained record names the box",
            )),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            )),
        };
        match measured {
            Ok(bytes) => Some(bytes),
            Err(error) => {
                tracing::warn!(
                    box_id = %box_id,
                    session_id = %record.id,
                    %error,
                    "box disk: the disk the box holds cannot be measured; it has no figure"
                );
                None
            }
        }
    }
}

impl BoxManagerHandle {
    /// The built-in root of `record`'s type, as a listing reports it
    /// ([`listed_type_root`]), reading the box's stored spec for a project
    /// type. A built-in type needs no read. A spec that cannot be read
    /// gives `None`, and the detail goes to the log.
    async fn stored_type_root(&self, record: &boxes::Record) -> Option<String> {
        if let Some(root) = listed_type_root(record, None) {
            return Some(root);
        }
        record.box_type.as_ref()?;
        let (send, recv) = Responder::channel();
        // A send error means the manager is gone: the recv fails as well,
        // and the match below reports it.
        if self
            .sender
            .send(ManagerMessage::EventsSource(record.id, send))
            .await
            .is_err()
        {
            tracing::debug!(session_id = %record.id, "the manager is gone");
        }
        let stored = match recv.await {
            Ok(Ok(Some(object))) => object.load_spec(),
            Ok(Ok(None)) => Ok(None),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            )),
        };
        match stored {
            Ok(stored) => listed_type_root(record, stored.as_deref()),
            Err(error) => {
                tracing::warn!(
                    session_id = %record.id,
                    %error,
                    "could not read the box's stored spec; its type's root is not reported"
                );
                None
            }
        }
    }

    /// The spec box `id` was created with: the stored copy beside its
    /// record (BOX-068), for `GetBoxSpec` (BCLI-022). `id` resolves as
    /// [`Self::show_box`] resolves it. `None` for an id no retained record
    /// names. `Some(None)` for a box with no stored spec.
    ///
    /// # Errors
    ///
    /// An I/O error if the records or the spec file cannot be read, and
    /// `InvalidData` for a spec file that is not JSON.
    pub async fn get_box_spec(
        &self,
        id: SessionId,
    ) -> Result<Option<Option<serde_json_lenient::Value>>, BoxManagerError> {
        use tracing::Instrument as _;
        let span = tracing::info_span!(
            "box.spec",
            session_id = %id,
            found = tracing::field::Empty,
            stored = tracing::field::Empty
        );
        async {
            let Some(record) = self.retained_record(id).await? else {
                tracing::Span::current().record("found", false);
                tracing::info!(session_id = %id, found = false, "read a box spec");
                return Ok(None);
            };
            tracing::Span::current().record("found", true);
            let (send, recv) = Responder::channel();
            // A send error means the manager is gone: the recv fails as well.
            let _ = self
                .sender
                .send(ManagerMessage::EventsSource(record.id, send))
                .await;
            let object = recv.await.map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    minimald_rpc::SHUTDOWN_REFUSAL,
                )
            })??;
            let Some(object) = object else {
                // The box was reaped between the two reads.
                tracing::info!(session_id = %id, found = false, "read a box spec");
                return Ok(None);
            };
            let bytes = object.load_spec()?;
            tracing::Span::current().record("stored", bytes.is_some());
            tracing::info!(session_id = %id, found = true, stored = bytes.is_some(), "read a box spec");
            bytes
                .map(|bytes| {
                    serde_json_lenient::from_slice(&bytes)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
                })
                .transpose()
                .map(Some)
        }
        .instrument(span)
        .await
    }

    /// The retained record that `id` names, read as [`Self::show_box`]
    /// reads it: as a record's `box_id` first and as its `id` second.
    async fn retained_record(
        &self,
        id: SessionId,
    ) -> Result<Option<boxes::Record>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.sender.send(ManagerMessage::Records(send)).await;
        let records = recv
            .await
            .expect("corresponding sessions manager is dead")?;
        Ok(records
            .iter()
            .find(|record| record.box_id == Some(id))
            .or_else(|| records.iter().find(|record| record.id == id))
            .cloned())
    }

    /// Reaps the box `id` (BOX-019): deletes its record, its events
    /// (BOX-045) and its filesystem, runs its `on_destroy` hooks and
    /// releases the address and the name it holds. A `stopped` or `exited`
    /// box is reaped. A `running` box is refused and left running, unless
    /// `force` is set: then the box is stopped as a forced [`Self::stop_box`]
    /// stops it, and reaped after. Nothing reaps a box but this call and
    /// [`Self::prune_boxes`] (BOX-024).
    ///
    /// # Errors
    ///
    /// `NotFound` for an id no record names, `InvalidInput` for a box this
    /// call refuses, `ConnectionRefused` while the daemon shuts down, or
    /// the error the stop or the delete ended on.
    pub async fn reap_box(
        &self,
        id: SessionId,
        force: bool,
    ) -> Result<minimald_rpc::ReapBoxResponse, BoxManagerError> {
        if self.in_shutdown.is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            ));
        }
        let Some(record) = self.retained_record(id).await? else {
            tracing::info!(box_id = %id, force, "reap: no retained record names the box");
            return Err(unknown_box(id));
        };
        self.reap_record(record, force).await
    }

    /// [`Self::reap_box`] for a record already read, in a span of its own.
    async fn reap_record(
        &self,
        record: boxes::Record,
        force: bool,
    ) -> Result<minimald_rpc::ReapBoxResponse, BoxManagerError> {
        use tracing::Instrument as _;
        let key = record.id;
        let span = tracing::info_span!(
            "box.reap",
            box_id = %record.box_id.unwrap_or(key),
            session_id = %key,
            force,
            outcome = tracing::field::Empty
        );
        async {
            let outcome = self.reap_record_now(record, force).await;
            let word = match &outcome {
                Ok(_) => "reaped",
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => "refused",
                Err(_) => "failed",
            };
            tracing::Span::current().record("outcome", word);
            match &outcome {
                Ok(reply) => tracing::info!(
                    box_id = %reply.reaped.box_id,
                    session_id = %key,
                    name = ?reply.reaped.name,
                    state = %reply.reaped.state,
                    force,
                    hook_failures = reply.hook_failures.len(),
                    "reaped a box: its record, events and files are deleted"
                ),
                Err(error) => tracing::info!(
                    session_id = %key,
                    force,
                    outcome = word,
                    %error,
                    "reap: the box was not reaped"
                ),
            }
            outcome
        }
        .instrument(span)
        .await
    }

    /// The reap itself. A forced reap stops a running box at once first.
    /// A forced reap of a box whose resume is in flight waits for the
    /// resume to end, for at most [`REAP_RESUME_WAIT`], and then reaps the
    /// box in the state the resume left it: it stops a box the resume
    /// started. It does not cancel the resume. A reap that is not forced
    /// refuses such a box at once.
    async fn reap_record_now(
        &self,
        mut record: boxes::Record,
        force: bool,
    ) -> Result<minimald_rpc::ReapBoxResponse, BoxManagerError> {
        let key = record.id;
        let deadline = tokio::time::Instant::now() + REAP_RESUME_WAIT;
        loop {
            if force
                && matches!(
                    record.state(),
                    Ok(boxes::core::record::RecordState::Running)
                )
            {
                tracing::info!(
                    session_id = %key,
                    "reap: stopping the running box at once before the reap"
                );
                match self.stop_box(key, true).await {
                    Ok(ending) => {
                        tracing::info!(session_id = %key, ending = ?ending, "reap: the forced stop ended the box");
                    }
                    // The box ended between the read and the stop. The reap
                    // below reads the state it ended in.
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
                    Err(e) => return Err(e),
                }
                record = self
                    .get_record(BoxKeyPredicate::Id(key))
                    .await?
                    .ok_or_else(|| unknown_box(key))?;
            }
            // The reaped box has no terminal left to attach to.
            let type_root = self.stored_type_root(&record).await;
            let reaped = box_listing_entry(&record, false, None, type_root);
            let (send, recv) = Responder::channel();
            // A send error means the manager is gone: the recv fails as well.
            let _ = self.sender.send(ManagerMessage::ReapEnded(key, send)).await;
            let outcome = recv.await.unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    minimald_rpc::SHUTDOWN_REFUSAL,
                ))
            });
            match outcome {
                Err(e)
                    if force && is_resume_pending(&e) && tokio::time::Instant::now() < deadline =>
                {
                    tracing::info!(
                        session_id = %key,
                        "reap: waiting for the box's resume to end before the forced reap"
                    );
                    tokio::time::sleep(REAP_RESUME_POLL).await;
                    record = self
                        .get_record(BoxKeyPredicate::Id(key))
                        .await?
                        .ok_or_else(|| unknown_box(key))?;
                }
                outcome => {
                    let end = outcome?;
                    #[cfg(target_os = "linux")]
                    if let Some(name) = &end.held_name {
                        self.hand_over_name(key, record.box_id.unwrap_or(key), name)
                            .await;
                    }
                    return Ok(minimald_rpc::ReapBoxResponse {
                        reaped,
                        hook_failures: end.hook_failures.unwrap_or_default(),
                    });
                }
            }
        }
    }

    /// Hands the name row that the reaped box `reaped` held to the next
    /// retained box with the same name (NET-012, NET-128), and returns once
    /// the manager did it. The manager first makes sure the reaped box no
    /// longer holds the row, and then picks the successor and registers it
    /// in the same step, so a reap or a resume that lands between the two
    /// cannot leave the name with no row while a box with it is retained.
    /// A failure here does not fail the reap: the daemon log names it.
    /// Answers with the box that took the row, or `None` when no box did.
    #[cfg(target_os = "linux")]
    async fn hand_over_name(
        &self,
        reaped: SessionId,
        reaped_box: SessionId,
        name: &str,
    ) -> Option<SessionId> {
        let (send, recv) = Responder::channel();
        // A send error means the manager is gone: the recv fails as well.
        let _ = self
            .sender
            .send(ManagerMessage::HandOverName(
                NameHandOver {
                    reaped,
                    reaped_box,
                    name: name.to_string(),
                },
                send,
            ))
            .await;
        recv.await.ok().and_then(Result::ok).flatten()
    }

    /// Reaps every `stopped` or `exited` box that matches all the given
    /// selectors (BOX-021), and answers with each box it reaped and each
    /// one it matched and did not reap. `older_than` matches a box that
    /// entered `stopped` or `exited` at least that long ago, as the `ts` of
    /// its last `exited` event says. A box with no `exited` event never
    /// matches it. `parent` matches a box whose parent is that box. A box
    /// in any other state never matches. Each reap is a
    /// [`Self::reap_box`] that is not forced, so a box that resumes after
    /// the match is refused, not reaped. Unless `force`, a box that holds
    /// work a reap deletes, or whose work cannot be checked, is kept, as
    /// `min box rm` keeps it, and named in the answer's `kept`
    /// (gominimal/minimal#4276).
    ///
    /// # Errors
    ///
    /// `ConnectionRefused` while the daemon shuts down, or the store's
    /// error from the read of the records.
    pub async fn prune_boxes(
        &self,
        older_than: Option<std::time::Duration>,
        parent: Option<SessionId>,
        force: bool,
    ) -> Result<minimald_rpc::PruneBoxesResponse, BoxManagerError> {
        self.prune_boxes_at(older_than, parent, force, std::time::SystemTime::now())
            .await
    }

    /// The box a prune keeps instead of reaping `record`, or `None` when
    /// the reap may go ahead (gominimal/minimal#4276). The box's workspace
    /// is checked as a `SessionDelta` for the box checks it, the check
    /// `min box rm` makes: a box whose answer is not
    /// [`minimald_rpc::SessionDeltaResponse::nothing_at_risk`] is kept, with
    /// the answer. The check gets `rm`'s bound, [`PRUNE_CHECK_TIMEOUT`],
    /// or what is left of `budget` when that is less, and the time it
    /// takes comes off `budget`. A check that runs out reads as one that
    /// could not be made, so the box is kept. Once `budget` is spent, the
    /// box is kept unchecked and marked `out_of_time`.
    async fn prune_keeps(
        &self,
        record: &boxes::Record,
        budget: &mut std::time::Duration,
    ) -> Option<minimald_rpc::PruneKept> {
        let box_id = record.box_id.unwrap_or(record.id);
        let bound = (*budget).min(PRUNE_CHECK_TIMEOUT);
        let out_of_time = bound.is_zero();
        // The store keys a box's actor by its record's id, which differs
        // from `box_id` for a retained VM record.
        let check = async {
            match self.get_session(BoxKeyPredicate::Id(record.id)).await {
                Ok(Some(handle)) => handle.workspace_at_risk().await,
                Ok(None) | Err(_) => minimald_rpc::SessionDeltaResponse::Unavailable,
            }
        };
        // Once the budget is spent, the check is not started at all: even a
        // timeout of zero polls it once, and that can start the box's actor.
        let at_risk = if out_of_time {
            minimald_rpc::SessionDeltaResponse::Unavailable
        } else {
            let started = tokio::time::Instant::now();
            let answer = tokio::time::timeout(bound, check)
                .await
                .unwrap_or(minimald_rpc::SessionDeltaResponse::Unavailable);
            *budget = budget.saturating_sub(started.elapsed());
            answer
        };
        if at_risk.nothing_at_risk() {
            return None;
        }
        tracing::info!(
            box_id = %box_id,
            session_id = %record.id,
            "prune: the box holds work a reap deletes, or it cannot be checked; kept"
        );
        let type_root = self.stored_type_root(record).await;
        Some(minimald_rpc::PruneKept {
            record: box_listing_entry(record, false, None, type_root),
            at_risk,
            out_of_time,
        })
    }

    /// Whether the box `record` names entered `stopped` or `exited` at
    /// least `older_than` before `now`, for a prune's age selector
    /// (BOX-021). A box with no `exited` event, or whose events cannot be
    /// read, does not match, and the daemon log names it.
    async fn ended_long_enough(
        &self,
        record: &boxes::Record,
        older_than: std::time::Duration,
        now: std::time::SystemTime,
    ) -> bool {
        let box_id = record.box_id.unwrap_or(record.id);
        let events = match self.box_events(record.id).await {
            Ok(mut reader) => reader.read_new(),
            Err(error) => Err(error),
        };
        let events = match events {
            Ok(events) => events,
            Err(error) => {
                tracing::info!(
                    box_id = %box_id,
                    session_id = %record.id,
                    %error,
                    "prune: the box's events cannot be read; the age selector skips it"
                );
                return false;
            }
        };
        match ended_at(&events) {
            Some(ended) => now.duration_since(ended).is_ok_and(|age| age >= older_than),
            None => {
                tracing::info!(
                    box_id = %box_id,
                    session_id = %record.id,
                    "prune: the box has no exited event; the age selector skips it"
                );
                false
            }
        }
    }

    /// [`Self::prune_boxes`] with `now` as the time that `older_than`
    /// counts back from.
    pub(crate) async fn prune_boxes_at(
        &self,
        older_than: Option<std::time::Duration>,
        parent: Option<SessionId>,
        force: bool,
        now: std::time::SystemTime,
    ) -> Result<minimald_rpc::PruneBoxesResponse, BoxManagerError> {
        use tracing::Instrument as _;
        let span = tracing::info_span!(
            "box.prune",
            older_than_secs = older_than.map(|d| d.as_secs()),
            parent = parent.map(tracing::field::display),
            matched = tracing::field::Empty,
            reaped = tracing::field::Empty,
            failed = tracing::field::Empty,
            kept = tracing::field::Empty
        );
        async {
            if self.in_shutdown.is_cancelled() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    minimald_rpc::SHUTDOWN_REFUSAL,
                ));
            }
            let matched = self.prune_candidates(older_than, parent, now).await?;
            tracing::Span::current().record("matched", matched.len());
            let mut reply = minimald_rpc::PruneBoxesResponse::default();
            // Only the checks spend it: the disk reads and the reaps do not.
            let mut budget = minimald_rpc::PRUNE_CHECKS_BUDGET;
            for record in matched {
                let box_id = record.box_id.unwrap_or(record.id);
                // Each box is checked just before its reap, so a box that
                // gains work while the boxes before it are handled is
                // still kept.
                if !force && let Some(kept) = self.prune_keeps(&record, &mut budget).await {
                    reply.kept.push(kept);
                    continue;
                }
                match self.reap_record(record, false).await {
                    Ok(reaped) => reply.reaped.push(reaped.reaped),
                    Err(error) => reply.failed.push(minimald_rpc::PruneFailure {
                        box_id,
                        error: error.to_string(),
                    }),
                }
            }
            tracing::Span::current().record("reaped", reply.reaped.len());
            tracing::Span::current().record("failed", reply.failed.len());
            tracing::Span::current().record("kept", reply.kept.len());
            tracing::info!(
                older_than_secs = older_than.map(|d| d.as_secs()),
                parent = parent.map(tracing::field::display),
                reaped = reply.reaped.len(),
                failed = reply.failed.len(),
                kept = reply.kept.len(),
                "pruned the stopped and exited boxes"
            );
            Ok(reply)
        }
        .instrument(span)
        .await
    }

    /// The records a prune with these selectors reaps, in box id order
    /// (BOX-021): every `stopped` or `exited` box that matches all the
    /// given selectors. [`Self::prune_boxes_at`] reaps them and
    /// [`Self::preview_prune_at`] lists them, so the two match the same
    /// boxes.
    async fn prune_candidates(
        &self,
        older_than: Option<std::time::Duration>,
        parent: Option<SessionId>,
        now: std::time::SystemTime,
    ) -> Result<Vec<boxes::Record>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.sender.send(ManagerMessage::Records(send)).await;
        let records = recv
            .await
            .expect("corresponding sessions manager is dead")?;
        let mut matched = Vec::new();
        for record in records {
            if !prune_matches(&record, parent) {
                continue;
            }
            if let Some(older_than) = older_than
                && !self.ended_long_enough(&record, older_than, now).await
            {
                continue;
            }
            matched.push(record);
        }
        matched.sort_by_key(|record| record.box_id.unwrap_or(record.id));
        Ok(matched)
    }

    /// Lists every box that [`Self::prune_boxes`] with the same selectors
    /// reaps, with the disk each one holds, and reaps none (BOX-021). A
    /// box whose disk cannot be measured is listed with no figure. A box
    /// the prune would keep is in `kept`, as [`Self::prune_boxes`] keeps it.
    ///
    /// # Errors
    ///
    /// The store's error from the read of the records.
    pub async fn preview_prune(
        &self,
        older_than: Option<std::time::Duration>,
        parent: Option<SessionId>,
        force: bool,
    ) -> Result<minimald_rpc::PreviewPruneResponse, BoxManagerError> {
        self.preview_prune_at(older_than, parent, force, std::time::SystemTime::now())
            .await
    }

    /// [`Self::preview_prune`] with `now` as the time that `older_than`
    /// counts back from.
    pub(crate) async fn preview_prune_at(
        &self,
        older_than: Option<std::time::Duration>,
        parent: Option<SessionId>,
        force: bool,
        now: std::time::SystemTime,
    ) -> Result<minimald_rpc::PreviewPruneResponse, BoxManagerError> {
        use tracing::Instrument as _;
        let span = tracing::info_span!(
            "box.prune_preview",
            older_than_secs = older_than.map(|d| d.as_secs()),
            parent = parent.map(tracing::field::display),
            matched = tracing::field::Empty,
            unmeasured = tracing::field::Empty
        );
        async {
            let matched = self.prune_candidates(older_than, parent, now).await?;
            // Only the checks spend it: the disk reads and the reaps do not.
            let mut budget = minimald_rpc::PRUNE_CHECKS_BUDGET;
            let mut reply = minimald_rpc::PreviewPruneResponse::default();
            for record in matched {
                // The preview keeps the boxes the prune keeps, by the same
                // check and the same bounds.
                if !force && let Some(kept) = self.prune_keeps(&record, &mut budget).await {
                    reply.kept.push(kept);
                    continue;
                }
                let disk_bytes = self.box_disk_bytes(&record).await;
                let type_root = self.stored_type_root(&record).await;
                reply.matched.push(minimald_rpc::PrunePreviewEntry {
                    // As a prune reports a reaped box: no terminal is left.
                    record: box_listing_entry(&record, false, None, type_root),
                    disk_bytes,
                });
            }
            let unmeasured = reply
                .matched
                .iter()
                .filter(|entry| entry.disk_bytes.is_none())
                .count();
            tracing::Span::current().record("matched", reply.matched.len());
            tracing::Span::current().record("unmeasured", unmeasured);
            tracing::info!(
                older_than_secs = older_than.map(|d| d.as_secs()),
                parent = parent.map(tracing::field::display),
                matched = reply.matched.len(),
                unmeasured,
                "previewed a prune: no box was reaped"
            );
            Ok(reply)
        }
        .instrument(span)
        .await
    }
}

/// Whether `record` is `stopped` or `exited`: a box a reap that is not
/// forced can take.
fn is_ended(record: &boxes::Record) -> bool {
    matches!(
        record.state(),
        Ok(boxes::core::record::RecordState::Stopped(_)
            | boxes::core::record::RecordState::Exited(_))
    )
}

/// Whether `record` is a prune candidate (BOX-021): it is `stopped` or
/// `exited`, and it matches the `parent` selector when one is given. The
/// `older_than` selector needs the record's events, so
/// [`BoxManagerHandle::prune_boxes_at`] checks it after this one.
fn prune_matches(record: &boxes::Record, parent: Option<SessionId>) -> bool {
    if !is_ended(record) {
        return false;
    }
    parent.is_none_or(|parent| record.parent == Some(parent))
}

/// When the box entered `stopped` or `exited`: the `ts` of the last
/// `exited` event in `events`. `None` when no `exited` event is there.
fn ended_at(events: &[BoxEvent]) -> Option<std::time::SystemTime> {
    events
        .iter()
        .rev()
        .find(|event| event.kind == BoxEventType::Exited)
        .map(|event| std::time::UNIX_EPOCH + std::time::Duration::from_millis(event.ts))
}

/// The refusal of a stop of the box `id` while its create is still in
/// flight: its record is `pending` or `materializing` (#4279).
fn still_being_created_stop_refusal(id: SessionId) -> String {
    format!(
        "Box `{id}` {} Run `min box stop {id}` again once `min ls` shows it running.",
        minimald_rpc::STILL_BEING_CREATED_STOP_MARK
    )
}

/// The refusal for an id no retained record names.
fn unknown_box(id: SessionId) -> BoxManagerError {
    std::io::Error::new(
        NotFound,
        format!(
            "{} `{}`",
            minimald_rpc::UNKNOWN_SESSION_ID_LEAD,
            id.as_ref()
        ),
    )
}

/// A record as a listing reports it (BOX-158): its identity fields and its
/// state as BOX-011 spells it. A `stopped` or `exited` record whose stored
/// ending is not a row of the BOX-011 table reports its status with the
/// stored `reason`, `exit_code` and `signal` as they are.
/// `pty_enabled` is whether the box has a terminal ([`record_has_pty`]).
/// `type_root` is the built-in type its type is built on
/// ([`listed_type_root`]).
fn box_listing_entry(
    record: &boxes::Record,
    pty_enabled: bool,
    lifetime: Option<String>,
    type_root: Option<String>,
) -> minimald_rpc::BoxListingEntry {
    let (state, reason, exit_code, signal) = match record.state() {
        Ok(state) => (
            state.name(),
            state.reason().map(|reason| reason.name().to_string()),
            state.exit_code(),
            state.signal(),
        ),
        Err(_) => (
            match record.status {
                boxes::BoxState::Pending => "pending",
                boxes::BoxState::Materializing => "materializing",
                boxes::BoxState::Active => "running",
                boxes::BoxState::Stopped => "stopped",
                boxes::BoxState::Exited => "exited",
            },
            record
                .reason
                .as_ref()
                .map(|reason| reason.as_str().to_string()),
            record.exit_code,
            record.signal,
        ),
    };
    minimald_rpc::BoxListingEntry {
        title: None,
        last_activity: None,
        network: None,
        host_ip_enforcement: None,
        box_id: record.box_id.unwrap_or(record.id),
        name: record.name.clone(),
        box_type: record.box_type.clone(),
        type_root,
        parent: record.parent,
        project_root: record.project_root.clone(),
        project_name: record.project_name.clone(),
        entry: record.entry.clone(),
        name_origin: record.name_origin,
        state: state.to_string(),
        reason,
        exit_code,
        signal,
        pty_enabled,
        lifetime,
        build_boxes: crate::build_boxes::running_build_boxes(&record.id.to_string()),
    }
}

/// Whether a box has a terminal (BCLI-068): its stored spec sets
/// `io.pty_enabled`, as the PTY check of a resume reads it (BOX-030). A box
/// filed with no spec has only its Box Type to go by, and a session has a
/// terminal, as the resume reads it too.
pub(crate) fn record_has_pty(record: &boxes::Record, stored_spec: Option<&[u8]>) -> bool {
    match stored_spec {
        Some(bytes) => crate::box_runtime::stored_spec_sets_pty(bytes),
        None => record
            .box_type
            .as_deref()
            .is_none_or(|box_type| box_type == boxes::SESSION_BOX_TYPE),
    }
}

/// What a listing reads from a box's stored spec beside its record.
#[derive(Debug, Clone)]
pub(crate) struct ListedTraits {
    /// Whether the box has a terminal ([`record_has_pty`]).
    pub pty: bool,
    /// The `box.lifetime` its stored spec sets ([`stored_spec_lifetime`]).
    pub lifetime: Option<String>,
    /// The built-in type the box's type is built on ([`listed_type_root`]).
    pub type_root: Option<String>,
}

/// The built-in type a box's type is built on (BOX-059), so a type noun
/// lists the boxes of the types that extend it (BCLI-030; owner ruling
/// 2026-12-03, gominimal/minimal#3997). A built-in type is its own root.
/// A project type takes the root its stored spec names, as admission read
/// it (BOX-160). `None` for a record with no type, and for a project type
/// whose stored spec is missing or names no built-in root.
pub(crate) fn listed_type_root(
    record: &boxes::Record,
    stored_spec: Option<&[u8]>,
) -> Option<String> {
    let box_type = record.box_type.as_deref()?;
    if let Some(root) = mfile::box_types::builtin(box_type) {
        return Some(root.to_owned());
    }
    let spec = serde_json_lenient::from_slice::<serde_json_lenient::Value>(stored_spec?).ok()?;
    spec_type_root(&spec, box_type)
        .ok()
        .map(|(_, root)| root.to_owned())
}

/// The `box.lifetime` a box's stored spec sets, such as `until_stopped`
/// (BCLI-009). `None` for a box filed with no spec, a spec that sets none,
/// and bytes that are not a JSON object.
pub(crate) fn stored_spec_lifetime(stored_spec: Option<&[u8]>) -> Option<String> {
    let spec = serde_json_lenient::from_slice::<serde_json_lenient::Value>(stored_spec?).ok()?;
    spec.get("box")?
        .get("lifetime")?
        .as_str()
        .map(str::to_owned)
}

/// The bytes the daemon stores for a box's spec (BOX-068): the spec the
/// client sent, serialized with its keys in order. A spec must be a JSON
/// object whose `v` is a whole number, the spec's version.
///
/// # Errors
///
/// `InvalidInput`, naming the problem, for a spec that is not such an
/// object.
fn spec_bytes(spec: &serde_json_lenient::Value) -> Result<Vec<u8>, BoxManagerError> {
    let has_version = spec
        .as_object()
        .and_then(|object| object.get("v"))
        .is_some_and(serde_json_lenient::Value::is_u64);
    if !has_version {
        return Err(BoxManagerError::new(
            std::io::ErrorKind::InvalidInput,
            "The create request carries a box spec without a version. \
             The daemon accepts a spec that is a JSON object with a whole number `v`. \
             No box was created.",
        ));
    }
    serde_json_lenient::to_vec(spec)
        .map_err(|e| BoxManagerError::other(format!("could not serialize the box spec: {e}")))
}

/// The refusal of a create whose spec carries a value that the constraints
/// of its type's built-in root exclude (BOX-160). The daemon checks this
/// at admission, whatever the client checked before it sent the spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RootConstraintRefusal {
    /// The spec's Box Type, its `box.type`.
    pub(crate) box_type: String,
    /// The built-in type that `box_type` is built on.
    pub(crate) root: String,
    /// The key's dotted path in the spec, such as `io.pty_enabled`.
    pub(crate) key: String,
    /// The value the spec carries, as one line of JSON.
    pub(crate) value: String,
    /// The values the root allows, as the message names them.
    pub(crate) allowed: String,
}

impl RootConstraintRefusal {
    /// The exit code of the refusal: 3, a configuration error.
    pub(crate) const EXIT_CODE: i32 = 3;

    /// The exit code of the refusal.
    pub(crate) fn exit_code(&self) -> i32 {
        Self::EXIT_CODE
    }

    /// The box the refusal speaks of, after its article: its type, and the
    /// built-in type that type extends when the two differ.
    fn kind(&self) -> String {
        let Self { box_type, root, .. } = self;
        if box_type == root {
            format!("box of the built-in type `{root}`")
        } else {
            format!("box of type `{box_type}`, which extends the built-in type `{root}`,")
        }
    }
}

impl std::fmt::Display for RootConstraintRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            key,
            value,
            allowed,
            ..
        } = self;
        let kind = self.kind();
        write!(
            f,
            "The box spec sets `{key}` to `{value}`. \
             A {kind} allows {allowed} for `{key}`. \
             No box was created. Change the value in minimal.toml, then create the box again."
        )
    }
}

impl std::error::Error for RootConstraintRefusal {}

/// The top-level spec sections that can carry a flat setting, such as
/// `io` for `pty_enabled` or `box` for `loadout_mode`.
const FLAT_KEY_SECTIONS: [&str; 6] = ["box", "execution", "install", "io", "nesting", "network"];

/// The refusal of a create whose spec does not name its Box Type's
/// built-in root (BOX-160). Either `box.type` is not a built-in type and
/// `type.root` is absent, or `type.root` is not a built-in type, or
/// `box.type` is a built-in type and `type.root` names a different one.
/// A built-in type is its own root, so a different `type.root` would
/// check the spec against the wrong constraints. In each case the daemon
/// has no root it can trust, so it refuses the spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnknownRootRefusal {
    /// The key that names the type, `box.type` or `type.root`.
    pub(crate) key: &'static str,
    /// The value the spec carries at `key`, as one line of text.
    pub(crate) value: String,
    /// The built-in `box.type` that a different `type.root` contradicts,
    /// when that is the reason for the refusal.
    pub(crate) builtin_type: Option<&'static str>,
}

impl UnknownRootRefusal {
    /// The exit code of the refusal: 3, a configuration error.
    pub(crate) const EXIT_CODE: i32 = RootConstraintRefusal::EXIT_CODE;

    /// The exit code of the refusal.
    pub(crate) fn exit_code(&self) -> i32 {
        Self::EXIT_CODE
    }
}

impl std::fmt::Display for UnknownRootRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            key,
            value,
            builtin_type,
        } = self;
        if let Some(builtin_type) = builtin_type {
            return write!(
                f,
                "The box spec sets `box.type` to `{builtin_type}` and `type.root` to `{value}`. \
                 The built-in type `{builtin_type}` is its own root. \
                 No box was created. Remove `type.root` from the spec, \
                 or set it to `{builtin_type}`, then create the box again."
            );
        }
        let builtins: Vec<String> = mfile::box_types::BUILTIN_BOX_TYPES
            .iter()
            .chain([&boxes::UNTYPED_BOX_TYPE])
            .map(|b| format!("`{b}`"))
            .collect();
        let situation = if *key == "type.root" {
            format!("The box spec sets `type.root` to `{value}`, which is not a built-in type.")
        } else {
            format!(
                "The box spec sets `box.type` to `{value}`, \
                 but it does not name the built-in type that `{value}` extends."
            )
        };
        write!(
            f,
            "{situation} The built-in types are {}. No box was created.",
            builtins.join(", ")
        )
    }
}

impl std::error::Error for UnknownRootRefusal {}

/// What a create's spec states that the creating verb does not admit
/// (BOX-001). A start creates a box with a terminal, which runs its login
/// shell or a command on that terminal; a run creates a box with no
/// terminal that runs a command until it completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerbMismatch {
    /// The spec does not state `io.pty_enabled`.
    PtyUnstated,
    /// A start's spec runs a command and sets `io.pty_enabled` to `false`.
    RunCommand,
    /// A start's spec sets `io.pty_enabled` to `false`.
    NoTerminal,
    /// A run's spec sets `io.pty_enabled` to `true`.
    Terminal,
    /// A run's spec runs no command.
    NoRunCommand,
    /// A run's spec sets `box.lifetime` to `until_stopped`.
    UntilStopped,
}

impl From<mfile::spec::VerbMismatch> for VerbMismatch {
    fn from(mismatch: mfile::spec::VerbMismatch) -> Self {
        use mfile::spec::VerbMismatch as M;
        match mismatch {
            M::RunCommand => Self::RunCommand,
            M::NoTerminal => Self::NoTerminal,
            M::Terminal => Self::Terminal,
            M::NoRunCommand => Self::NoRunCommand,
            M::UntilStopped => Self::UntilStopped,
        }
    }
}

/// The attributes of a create's spec that admission checks against the
/// creating verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VerbAttributes(mfile::spec::VerbAttributes);

impl VerbAttributes {
    /// Reads the attributes of `spec`, whose type's built-in root is `root`.
    /// The box runs a command when `execution.exec` is set, and, for a spec
    /// with no `[execution]`, when its root implies one.
    fn of_spec(spec: &serde_json_lenient::Value, root: &str) -> Self {
        let runs_command = match spec.get("execution") {
            Some(execution) => execution.get("exec").is_some_and(|exec| !exec.is_null()),
            None => mfile::spec::implied_runs_command(root),
        };
        let until_stopped = spec
            .get("box")
            .and_then(|b| b.get("lifetime"))
            .and_then(serde_json_lenient::Value::as_str)
            == Some("until_stopped");
        Self(mfile::spec::VerbAttributes {
            pty_enabled: spec
                .get("io")
                .and_then(|io| io.get("pty_enabled"))
                .and_then(serde_json_lenient::Value::as_bool),
            runs_command,
            lifetime: if until_stopped {
                mfile::spec::Lifetime::UntilStopped
            } else {
                mfile::spec::Lifetime::UntilComplete
            },
        })
    }

    /// The first attribute `verb` does not admit, `None` when it admits
    /// them all. A spec must state `io.pty_enabled`.
    fn mismatch(self, verb: minimald_rpc::CreatingVerb) -> Option<VerbMismatch> {
        if self.0.pty_enabled.is_none() {
            return Some(VerbMismatch::PtyUnstated);
        }
        let verb = match verb {
            minimald_rpc::CreatingVerb::Session => mfile::spec::CreateVerb::Start,
            minimald_rpc::CreatingVerb::Task => mfile::spec::CreateVerb::Run,
        };
        verb.mismatch(&self.0).map(VerbMismatch::from)
    }
}

/// The refusal of a create whose spec's attributes the creating verb does
/// not admit (BOX-001). The check reads the spec's attributes, never its
/// type, so it holds for every box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerbAttributeRefusal {
    /// What the spec states that the verb does not admit.
    pub(crate) mismatch: VerbMismatch,
    /// The entry the spec names, when it names one.
    pub(crate) entry: Option<String>,
    /// Whether the other verb admits the spec.
    pub(crate) other_verb_fits: bool,
}

impl VerbAttributeRefusal {
    /// The exit code of the refusal: 3, a configuration error, as for the
    /// other refusals of a spec at admission.
    pub(crate) const EXIT_CODE: i32 = RootConstraintRefusal::EXIT_CODE;

    /// The exit code of the refusal.
    pub(crate) fn exit_code(&self) -> i32 {
        Self::EXIT_CODE
    }
}

impl std::fmt::Display for VerbAttributeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let situation = match self.mismatch {
            VerbMismatch::PtyUnstated => "The box spec does not set `io.pty_enabled`.",
            VerbMismatch::RunCommand => {
                "The box spec runs a command and sets `io.pty_enabled` to `false`. A start \
                 creates a box that runs a command only with a terminal."
            }
            VerbMismatch::NoTerminal => {
                "The box spec sets `io.pty_enabled` to `false`. \
                 A start creates only boxes with a terminal."
            }
            VerbMismatch::Terminal => {
                "The box spec sets `io.pty_enabled` to `true`. \
                 A run creates only boxes with no terminal."
            }
            VerbMismatch::NoRunCommand => {
                "The box spec runs no command. A run creates only boxes that run one."
            }
            VerbMismatch::UntilStopped => {
                "The box spec sets `box.lifetime` to `until_stopped`. \
                 A run creates only boxes whose lifetime is `until_complete`."
            }
        };
        write!(f, "{situation} No box was created.")?;
        if !self.other_verb_fits {
            return Ok(());
        }
        let entry = self.entry.as_deref().unwrap_or("<entry>");
        match self.mismatch {
            VerbMismatch::RunCommand | VerbMismatch::NoTerminal => {
                write!(f, " Run `min box run {entry}` to run it.")
            }
            VerbMismatch::Terminal | VerbMismatch::NoRunCommand | VerbMismatch::UntilStopped => {
                write!(f, " Run `min box start {entry}` to start it.")
            }
            VerbMismatch::PtyUnstated => Ok(()),
        }
    }
}

impl std::error::Error for VerbAttributeRefusal {}

/// The refusal of a create whose spec's attributes `verb` does not admit
/// (BOX-001). `None` when it admits them, and when the spec names no
/// built-in root, which [`root_constraint_refusal`] refuses.
fn verb_attribute_refusal(
    spec: &serde_json_lenient::Value,
    verb: minimald_rpc::CreatingVerb,
    verb_type: &str,
) -> Option<VerbAttributeRefusal> {
    use minimald_rpc::CreatingVerb;
    let (_, root) = spec_type_root(spec, verb_type).ok()?;
    let attributes = VerbAttributes::of_spec(spec, root);
    let mismatch = attributes.mismatch(verb)?;
    let other = match verb {
        CreatingVerb::Session => CreatingVerb::Task,
        CreatingVerb::Task => CreatingVerb::Session,
    };
    Some(VerbAttributeRefusal {
        mismatch,
        entry: spec
            .get("entry")
            .and_then(serde_json_lenient::Value::as_str)
            .map(str::to_owned),
        other_verb_fits: attributes.mismatch(other).is_none(),
    })
}

/// The refusal of a create whose spec's type is built on a built-in type
/// that this release does not create boxes of (BOX-063).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnsupportedRootRefusal {
    /// The type the spec names.
    pub(crate) box_type: String,
    /// The built-in type the spec's type is built on.
    pub(crate) root: &'static str,
}

impl UnsupportedRootRefusal {
    /// The exit code of the refusal: 3, as for the other refusals of a
    /// spec at admission.
    pub(crate) const EXIT_CODE: i32 = RootConstraintRefusal::EXIT_CODE;

    /// The exit code of the refusal.
    pub(crate) fn exit_code(&self) -> i32 {
        Self::EXIT_CODE
    }
}

impl std::fmt::Display for UnsupportedRootRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { box_type, root } = self;
        let kind = if box_type == root {
            format!("the built-in type `{root}`")
        } else {
            format!("the type `{box_type}`, which extends the built-in type `{root}`")
        };
        write!(
            f,
            "The box spec names {kind}. This release does not create boxes of the \
             built-in type `{root}`. No box was created."
        )
    }
}

impl std::error::Error for UnsupportedRootRefusal {}

/// The refusal of a create whose spec names a type built on a root this
/// release does not create boxes of (BOX-063). `None` when the root is
/// supported, and when the spec names no built-in root, which
/// [`root_constraint_refusal`] refuses.
fn unsupported_root_refusal(
    spec: &serde_json_lenient::Value,
    verb_type: &str,
) -> Option<UnsupportedRootRefusal> {
    let (box_type, root) = spec_type_root(spec, verb_type).ok()?;
    (!mfile::expand::is_expandable_root(root)).then_some(UnsupportedRootRefusal { box_type, root })
}

/// Why the admission check of BOX-160 refuses a create.
#[derive(Debug)]
enum AdmissionRootRefusal {
    /// The spec names a type with no built-in root.
    UnknownRoot(UnknownRootRefusal),
    /// The spec carries a value its root's constraints exclude.
    Constraint(RootConstraintRefusal),
}

/// The two projection digests of a create's spec (BOX-071): the one the
/// client sent, and the one the daemon recomputed from the spec it
/// received.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ProjectionDigests {
    /// The client's digest, or why the create carries none.
    client: ClientDigest,
    /// The daemon's digest, `None` when the create carries no spec or the
    /// spec has no projection.
    daemon: Option<String>,
    /// Why the daemon has no digest for a spec that the create carries.
    unprojected: Option<String>,
}

/// The client's projection digest on a create (BOX-071).
///
/// A malformed value stays distinct from an absent one, so that BOX-072
/// can refuse it as a differing digest and not accept it as a client that
/// predates the key. The malformed value itself is never kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum ClientDigest {
    /// The client sent no digest.
    #[default]
    Absent,
    /// The client sent a value that is not a digest in form.
    Malformed,
    /// The client sent a digest in form.
    Digest(String),
}

impl ProjectionDigests {
    /// The client's digest as the span and the log name it: the digest,
    /// `malformed`, or `none`. A malformed value is never named as sent.
    fn client_word(&self) -> &str {
        match &self.client {
            ClientDigest::Absent => "none",
            ClientDigest::Malformed => "malformed",
            ClientDigest::Digest(digest) => digest.as_str(),
        }
    }

    /// Records both digests on the create's span and writes them to the
    /// daemon log.
    fn record(&self, span: &tracing::Span, session_name: &str) {
        let client = self.client_word();
        let daemon = self.daemon.as_deref().unwrap_or("none");
        span.record("client_projection_digest", client);
        span.record("daemon_projection_digest", daemon);
        match &self.unprojected {
            Some(why) => tracing::warn!(
                session_name,
                client_projection_digest = client,
                daemon_projection_digest = daemon,
                reason = %why,
                "the daemon computed no projection digest for the box spec"
            ),
            None => tracing::info!(
                session_name,
                client_projection_digest = client,
                daemon_projection_digest = daemon,
                policy = PROJECTION_POLICY_NONE,
                "computed the box spec's projection digest"
            ),
        }
    }
}

/// The projection digests of a create (BOX-071): the client's from
/// `config`, and the daemon's recomputed from `spec`, the spec the create
/// carries. A spec that names no type is of `verb_type`.
fn projection_digests(
    config: &minimald_rpc::BoxConfig,
    spec: Option<&serde_json_lenient::Value>,
    verb_type: &str,
) -> ProjectionDigests {
    let client = match config.client_projection_digest() {
        None => ClientDigest::Absent,
        Some(digest) if is_projection_digest(digest) => ClientDigest::Digest(digest.to_owned()),
        Some(digest) => {
            tracing::warn!(
                digest_len = digest.len(),
                "ignored a client projection digest that is not 43 base64url characters"
            );
            ClientDigest::Malformed
        }
    };
    let (daemon, unprojected) = match spec.map(|s| mfile::projection::spec_digest(s, verb_type)) {
        None => (None, None),
        Some(Ok(digest)) => (Some(digest), None),
        Some(Err(why)) => (None, Some(why.to_string())),
    };
    ProjectionDigests {
        client,
        daemon,
        unprojected,
    }
}

/// The refusal of a create whose client projection digest differs from
/// the one the daemon recomputed from the spec it received (BOX-072).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectionDigestRefusal;

impl std::fmt::Display for ProjectionDigestRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "No box was created. minimald read different box settings from the box spec \
             than the `min` that sent it. This can happen when `min` and minimald are \
             different builds. Run `min stop` to stop minimald, then run the \
             command again to start minimald from the same build as `min`.",
        )
    }
}

impl std::error::Error for ProjectionDigestRefusal {}

/// The refusal of a create whose spec carries CAs the daemon does not take
/// from a client: an `infrastructure_cas` list, which only this daemon
/// adds, or a `trusted_cas` item that is not one CA certificate in
/// canonical PEM, within its validity. The refusal comes before the record
/// exists, so it leaves nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TrustedCaRefusal {
    /// The spec carries `infrastructure_cas`.
    InfrastructureCas,
    /// The spec's `trusted_cas` is not a list.
    NotAList,
    /// The item at `index` (from 0) of the spec's `trusted_cas` is refused,
    /// for the reason `why`.
    Item { index: usize, why: String },
    /// The item at `index` (from 0) of the create's `host_trusted_cas` is
    /// refused, for the reason `why`.
    HostItem { index: usize, why: String },
}

impl TrustedCaRefusal {
    /// The exit code of the refusal: 3, a configuration error.
    pub(crate) const EXIT_CODE: i32 = 3;

    /// The refusal of `spec`, a create's spec, at `now` (Unix seconds), or
    /// `None` when the daemon takes its CAs.
    pub(crate) fn of(spec: &serde_json_lenient::Value, now: i64) -> Option<Self> {
        if spec.get("infrastructure_cas").is_some() {
            return Some(Self::InfrastructureCas);
        }
        let Some(items) = spec.get("trusted_cas")?.as_array() else {
            return Some(Self::NotAList);
        };
        items.iter().enumerate().find_map(|(index, item)| {
            let pem = item
                .as_object()
                .filter(|item| item.len() == 1)
                .and_then(|item| item.get("pem"))
                .and_then(serde_json_lenient::Value::as_str);
            let why = match pem {
                None => "it is not a table with one `pem` string".to_owned(),
                Some(pem) => mfile::trusted_ca::check_canonical(pem, now)
                    .err()?
                    .to_string(),
            };
            Some(Self::Item { index, why })
        })
    }

    /// The refusal of `cas`, a create's `host_trusted_cas`, at `now` (Unix
    /// seconds), or `None` when each is one CA certificate in canonical
    /// PEM, within its validity.
    pub(crate) fn of_host(cas: &[String], now: i64) -> Option<Self> {
        cas.iter().enumerate().find_map(|(index, pem)| {
            let why = mfile::trusted_ca::check_canonical(pem, now)
                .err()?
                .to_string();
            Some(Self::HostItem { index, why })
        })
    }
}

impl std::fmt::Display for TrustedCaRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InfrastructureCas => f.write_str(
                "No box was created. The box spec carries `infrastructure_cas`. \
                 Only the host that runs the box adds that list, and a box spec \
                 that `min` sends never carries it.",
            ),
            Self::NotAList => {
                f.write_str("No box was created. The box spec's `trusted_cas` is not a list.")
            }
            Self::Item { index, why } => write!(
                f,
                "No box was created. Item {n} of the box spec's `trusted_cas` is not \
                 a CA the box can trust: {why}.",
                n = index + 1,
            ),
            Self::HostItem { index, why } => write!(
                f,
                "No box was created. Item {n} of the CAs from the client configuration \
                 is not a CA the host can trust: {why}.",
                n = index + 1,
            ),
        }
    }
}

impl std::error::Error for TrustedCaRefusal {}

/// The current time in Unix seconds, for the validity check of
/// [`TrustedCaRefusal::of`].
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The BEP interception anchor the box takes (BEP-011), in canonical PEM:
/// the root certificate the create carries, when it passed the
/// published-root check (`proxy_serves`), the box declares a credentialed
/// upstream, and its steering is not `off`. `None` for every other box, so
/// a box with no grant gets no anchor.
fn interception_anchor(config: &minimald_rpc::BoxConfig, proxy_serves: bool) -> Option<String> {
    use boxes::core::bep::Steering;
    if !proxy_serves {
        return None;
    }
    let upstream = config.policy.credentialed_upstream.as_ref()?;
    if upstream.bep.resolved_steering() == Steering::Off {
        return None;
    }
    let der = certificate_der(config.root_certificate.as_deref()?)?;
    Some(mfile::trusted_ca::canonical_pem(&der))
}

/// Adds `anchor` to the `infrastructure_cas` of `spec`, the spec the
/// daemon stores, as its one `{ pem }` item. A spec that is not an object
/// is left as it is: [`spec_bytes`] refuses it.
fn add_infrastructure_ca(spec: &mut serde_json_lenient::Value, anchor: String) {
    if let Some(object) = spec.as_object_mut() {
        object.insert(
            "infrastructure_cas".to_owned(),
            serde_json_lenient::json!([{ "pem": anchor }]),
        );
    }
}

impl ProjectionDigests {
    /// Whether the create must be refused (BOX-072): the client sent a
    /// digest, or a value that is not one, and it differs from the
    /// daemon's. A client that sends no digest predates the key, and a
    /// create with no spec has nothing to compare, so neither is refused.
    fn mismatch(&self, has_spec: bool) -> bool {
        has_spec
            && match &self.client {
                ClientDigest::Absent => false,
                ClientDigest::Malformed => true,
                ClientDigest::Digest(client) => self.daemon.as_deref() != Some(client.as_str()),
            }
    }
}

/// The policy that a create evaluates against the projection (BOX-073).
/// No host this daemon runs on is enrolled, so the create evaluates no
/// policy, and the span and the log say `none`.
pub(crate) const PROJECTION_POLICY_NONE: &str = "none";

/// Whether `digest` has the form of a projection digest: SHA-256 as
/// base64url with no padding, 43 characters. A client value of any other
/// form is not stored, logged or recorded on the span: the span and the
/// log say `malformed` in its place.
fn is_projection_digest(digest: &str) -> bool {
    digest.len() == 43
        && digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The spec's Box Type and the built-in type it is built on (BOX-071): the
/// type is `box.type`. A built-in type is its own root (Gatehouse §6.3.2),
/// so the root of a built-in `box.type` is the type itself, and the root
/// of a project type is `type.root`. A spec with no `box.type` is of
/// `verb_type`, the type the creating verb files the box under.
///
/// # Errors
///
/// [`UnknownRootRefusal`] when the spec does not name a built-in root: a
/// built-in `box.type` with a different `type.root`, a `type.root` that is
/// not a built-in type, or a project type with no `type.root`. A spec that
/// names a type with no root, or the wrong one, never passes unchecked.
fn spec_type_root(
    spec: &serde_json_lenient::Value,
    verb_type: &str,
) -> Result<(String, &'static str), UnknownRootRefusal> {
    let text =
        |v: &serde_json_lenient::Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    let box_type = spec
        .get("box")
        .and_then(|b| b.get("type"))
        .map_or_else(|| verb_type.to_owned(), text);
    let type_root = spec.get("type").and_then(|t| t.get("root")).map(text);
    if let Some(builtin_type) = mfile::box_types::builtin(&box_type) {
        return match type_root {
            Some(root) if root != builtin_type => Err(UnknownRootRefusal {
                key: "type.root",
                value: root,
                builtin_type: Some(builtin_type),
            }),
            _ => Ok((box_type, builtin_type)),
        };
    }
    let (key, root) = match type_root {
        Some(root) => ("type.root", root),
        None => ("box.type", box_type.clone()),
    };
    match mfile::box_types::builtin(&root) {
        Some(root) => Ok((box_type, root)),
        None => Err(UnknownRootRefusal {
            key,
            value: root,
            builtin_type: None,
        }),
    }
}

/// The Box Type a create files its record under (BOX-001): the type the
/// received `spec` names, else `verb_type`, the creating verb's type, for a
/// create with no spec or a spec that names no type.
fn record_box_type(spec: Option<&serde_json_lenient::Value>, verb_type: &str) -> String {
    spec.and_then(|spec| spec_type_root(spec, verb_type).ok())
        .map_or_else(|| verb_type.to_owned(), |(box_type, _)| box_type)
}

/// The values a constraint that is not a table admits: a list's items, or
/// the value itself.
fn admitted(constraint: &serde_json_lenient::Value) -> &[serde_json_lenient::Value] {
    match constraint {
        serde_json_lenient::Value::Array(items) => items,
        other => std::slice::from_ref(other),
    }
}

/// The values a constraint allows, as the refusal names them.
fn constraint_words(constraint: &serde_json_lenient::Value) -> String {
    let words: Vec<String> = admitted(constraint)
        .iter()
        .map(|v| format!("`{v}`"))
        .collect();
    match words.as_slice() {
        [] => "no value".to_owned(),
        [one] => format!("only {one}"),
        [rest @ .., last] => format!("only {} or {last}", rest.join(", ")),
    }
}

/// The first place in `value`, at key path `path`, that `constraint`
/// excludes: the path, the value and the constraint that excludes it. A
/// table constrains only the keys it names. A list value is checked item
/// by item.
fn first_excluded(
    path: &str,
    constraint: &serde_json_lenient::Value,
    value: &serde_json_lenient::Value,
) -> Option<(String, String, serde_json_lenient::Value)> {
    use serde_json_lenient::Value;
    let exclude = |value: &Value| Some((path.to_owned(), value.to_string(), constraint.clone()));
    match (constraint, value) {
        (Value::Object(c), Value::Object(v)) => c.iter().find_map(|(k, cv)| {
            v.get(k)
                .and_then(|vv| first_excluded(&format!("{path}.{k}"), cv, vv))
        }),
        (Value::Object(_), _) => exclude(value),
        (_, Value::Array(items)) => items
            .iter()
            .find(|item| !admitted(constraint).contains(item))
            .and_then(exclude),
        _ if admitted(constraint).contains(value) => None,
        _ => exclude(value),
    }
}

/// Checks a create's spec against the constraints of its type's built-in
/// root (BOX-160), at admission. A flat setting is checked at its flat
/// key and under each section that carries it. The check reads the spec
/// and never changes it.
///
/// A spec with no `box.type` is of `verb_type`: the type the creating
/// verb stamps for a create, and the record's type for a start from a
/// stored spec ([`stored_spec_root_refusal`]). A create checks the spec's
/// attributes against the creating verb after this check
/// ([`verb_attribute_refusal`]).
///
/// # Errors
///
/// [`AdmissionRootRefusal::UnknownRoot`] when the spec names a type with
/// no built-in root, and [`AdmissionRootRefusal::Constraint`] for the
/// first value a constraint excludes, naming the type, its root and the key.
fn root_constraint_refusal(
    spec: &serde_json_lenient::Value,
    verb_type: &str,
) -> Result<(), AdmissionRootRefusal> {
    let (box_type, root) =
        spec_type_root(spec, verb_type).map_err(AdmissionRootRefusal::UnknownRoot)?;
    builtin_root_refusal(spec, box_type, root)
}

/// The admission check of BOX-160 for a start from a box's stored spec
/// (BOX-025, BOX-176): `spec`, the stored spec as its caller parsed it,
/// goes through [`root_constraint_refusal`], the check a create of the
/// same spec meets, with the record's type in the place of the creating
/// verb's. A start is refused wherever a create of that spec would be.
///
/// # Errors
///
/// Why the stored spec breaks its type's built-in root, worded for a start
/// from it rather than a create. A create refuses it with exit 3, and so
/// does the start.
pub(crate) fn stored_spec_root_refusal(
    spec: &serde_json_lenient::Value,
    record_type: &str,
) -> Result<(), std::io::Error> {
    let why = match root_constraint_refusal(spec, record_type) {
        Ok(()) => return Ok(()),
        Err(AdmissionRootRefusal::Constraint(refusal)) => format!(
            "The settings it was created with set `{key}` to `{value}`, and a {kind} \
             allows {allowed} for `{key}`.",
            key = refusal.key,
            value = refusal.value,
            kind = refusal.kind(),
            allowed = refusal.allowed,
        ),
        Err(AdmissionRootRefusal::UnknownRoot(UnknownRootRefusal {
            key,
            value,
            builtin_type: Some(builtin_type),
        })) => format!(
            "The settings it was created with set `box.type` to `{builtin_type}` and \
             `{key}` to `{value}`, and the built-in type `{builtin_type}` is its own root."
        ),
        Err(AdmissionRootRefusal::UnknownRoot(UnknownRootRefusal { key, value, .. })) => {
            // As the create's refusal words it: a `type.root` that is not
            // a built-in type, or a project type that does not name the
            // built-in type it extends.
            if key == "type.root" {
                format!(
                    "The settings it was created with set `type.root` to `{value}`, which is \
                     not a built-in type."
                )
            } else {
                format!(
                    "The settings it was created with set `box.type` to `{value}`, but they \
                     do not name the built-in type that `{value}` extends."
                )
            }
        }
    };
    Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, why))
}

/// Checks `spec` against the constraints of the built-in `root`, for a
/// box of type `box_type`.
fn builtin_root_refusal(
    spec: &serde_json_lenient::Value,
    box_type: String,
    root: &str,
) -> Result<(), AdmissionRootRefusal> {
    let constraints = serde_json_lenient::to_value(mfile::box_types::builtin_constraints(root))
        .expect("a TOML table serializes as JSON");
    let Some(constraints) = constraints.as_object() else {
        return Ok(());
    };
    for (key, constraint) in constraints {
        let mut places = vec![(key.clone(), spec.get(key))];
        if !constraint.is_object() {
            for section in FLAT_KEY_SECTIONS {
                if let Some(nested) = spec.get(section).and_then(|s| s.get(key)) {
                    places.push((format!("{section}.{key}"), Some(nested)));
                }
            }
        }
        for (path, value) in places {
            let Some(value) = value else {
                continue;
            };
            if let Some((key, value, constraint)) = first_excluded(&path, constraint, value) {
                return Err(AdmissionRootRefusal::Constraint(RootConstraintRefusal {
                    box_type,
                    root: root.to_owned(),
                    key,
                    value,
                    allowed: constraint_words(&constraint),
                }));
            }
        }
    }
    Ok(())
}

/// The Box Spec sections that a spec can carry and that this daemon does
/// not enforce (BOX-076): the top-level key, the key inside it when the
/// section is one key of a table, and the section as the log names it.
/// `[[file_exports]]` is not one: the command that waits for the box
/// copies it on the client (BOX-185).
const UNENFORCED_SECTIONS: [(&str, Option<&str>, &str); 4] = [
    ("file_imports", None, "[[file_imports]]"),
    ("github_imports", None, "[[github_imports]]"),
    ("otel", None, "[otel]"),
    (
        "network",
        Some("vpn_network_names"),
        "[network] vpn_network_names",
    ),
];

/// How many `lifecycle_hooks` the received spec carries, each with its
/// `declared_by` (BOX-179). `None` for a spec with no hook list.
fn stored_hook_count(spec: &serde_json_lenient::Value) -> Option<usize> {
    spec.get("lifecycle_hooks")
        .and_then(serde_json_lenient::Value::as_array)
        .map(Vec::len)
}

/// The sections of `spec` that the daemon carries in the stored spec but
/// does not enforce, in the order of [`UNENFORCED_SECTIONS`], each once.
fn unenforced_sections(spec: &serde_json_lenient::Value) -> Vec<&'static str> {
    let Some(object) = spec.as_object() else {
        return Vec::new();
    };
    UNENFORCED_SECTIONS
        .iter()
        .filter(|(key, inner, _)| match (object.get(*key), inner) {
            (Some(_), None) => true,
            (Some(value), Some(inner)) => value.get(*inner).is_some(),
            (None, _) => false,
        })
        .map(|(_, _, section)| *section)
        .collect()
}

/// The identity every box on this daemon runs under, as the create span
/// records it (BOX-140). No host this daemon runs on has an identity
/// plane, so the mode is always `none`.
pub(crate) const IDENTITY_MODE_NONE: &str = "none";

/// The names of the `[secrets]` entries of `spec` that set
/// `source = "broker"`, in name order.
fn brokered_secrets(spec: &serde_json_lenient::Value) -> Vec<String> {
    let Some(secrets) = spec.get("secrets").and_then(|s| s.as_object()) else {
        return Vec::new();
    };
    let mut names: Vec<String> = secrets
        .iter()
        .filter(|(_, entry)| entry.get("source").and_then(|s| s.as_str()) == Some("broker"))
        .map(|(name, _)| name.clone())
        .collect();
    names.sort();
    names
}

/// Whether the `[secrets]` entry `entry` asks for a `github:` scope, the
/// same test as [`boxes::core::bep::SecretGrant::is_github`].
fn is_github_grant(entry: &serde_json_lenient::Value) -> bool {
    entry
        .get("scopes")
        .and_then(|s| s.as_array())
        .is_some_and(|scopes| {
            scopes
                .iter()
                .filter_map(|scope| scope.as_str())
                .any(|scope| scope.starts_with("github:"))
        })
}

/// The names of the brokered secrets of `spec` that a create refuses
/// while no identity plane is configured (BOX-081), in name order. With no
/// node-local proxy, every brokered secret is refused. A node-local proxy
/// serves only a GitHub grant, so with a proxy the brokered secrets with
/// no `github:` scope are refused. A `source = "store"` secret is never
/// refused here (BOX-141).
fn refused_broker_grants(spec: &serde_json_lenient::Value, proxy_serves: bool) -> Vec<String> {
    let mut names = brokered_secrets(spec);
    if proxy_serves {
        let secrets = spec.get("secrets").and_then(|s| s.as_object());
        names.retain(|name| {
            !secrets
                .and_then(|secrets| secrets.get(name))
                .is_some_and(is_github_grant)
        });
    }
    names
}

/// The refusal of a create whose spec carries a brokered secret that
/// nothing on this host can serve (BOX-081), with the names of the refused
/// secrets. `proxy_serves` says whether the request carries one
/// well-formed root certificate ([`proxy_root_certificate`]). A client sets
/// it only from an identity that a node-local proxy published.
fn unenrolled_broker_refusal(
    spec: &serde_json_lenient::Value,
    proxy_serves: bool,
) -> Option<(boxes::core::bep::ActivationRefused, Vec<String>)> {
    let grants = refused_broker_grants(spec, proxy_serves);
    if grants.is_empty() {
        return None;
    }
    // The refusal text calls a grant a "GitHub grant" unless this flag is
    // set, and then it says "secret". A grant with no `github:` scope is
    // not a GitHub grant, so the text must say "secret" for it.
    let secrets = spec.get("secrets").and_then(|s| s.as_object());
    let not_github = grants.iter().any(|name| {
        !secrets
            .and_then(|secrets| secrets.get(name))
            .is_some_and(is_github_grant)
    });
    Some((
        boxes::core::bep::unenrolled_node(
            grants.clone(),
            not_github,
            // When `proxy_serves` is true, this cause's text is wrong: a
            // proxy is present and serves only GitHub grants. The cause
            // for that case lives in `crates/boxes` (#3277).
            boxes::core::bep::ProxyAbsence::NotServed,
            // A spec comes from any entry, and not with the minimal.toml
            // table that set its `secrets`, so the refusal names none.
            None,
        ),
        grants,
    ))
}

/// Where the node-local proxy publishes its identity, under `home`:
/// `.minimal/bep/identity.json`, the path `min` reads it from.
/// [`BoxManager::init`] passes the daemon's home. A test passes its own
/// directory, so a proxy on the test host does not change what it sees.
fn published_identity_path(home: &std::path::Path) -> std::path::PathBuf {
    home.join(".minimal/bep/identity.json")
}

/// What the daemon found where the node-local proxy publishes its
/// identity, for the create gate of BOX-081.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PublishedRoot {
    /// No identity file is there, or the daemon has no path to look at.
    /// That is the case on a microVM guest, where the proxy publishes on
    /// the host. The gate checks only the certificate's shape.
    Absent,
    /// The root certificate in the published identity.
    Root(String),
    /// An identity file is there, but the daemon cannot use it: another
    /// user can change it, it is not valid JSON, it was not read, or it
    /// carries no root certificate. The gate does not fall back to the
    /// shape check, so nothing matches.
    Unusable,
}

impl PublishedRoot {
    /// A short name for the log, without the certificate itself.
    fn label(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Root(_) => "root",
            Self::Unusable => "unusable",
        }
    }
}

/// What the node-local proxy published at `path`. Only a missing file
/// (or no path) makes the gate advisory. Any other read error makes the
/// identity [`PublishedRoot::Unusable`], so a damaged file or one with the
/// wrong owner does not let a made-up certificate through. An identity with
/// no root certificate is unusable too: it names no root, so no
/// certificate can match it.
fn published_root_certificate(path: Option<&std::path::Path>) -> PublishedRoot {
    let Some(path) = path else {
        return PublishedRoot::Absent;
    };
    match bep::publish::Identity::read(path) {
        Ok(identity) => match identity.root_certificate {
            Some(root) => PublishedRoot::Root(root),
            None => {
                tracing::warn!(
                    path = %path.display(),
                    "the published identity carries no root certificate, so the create \
                     gate counts no root certificate as the proxy's"
                );
                PublishedRoot::Unusable
            }
        },
        Err(bep::publish::PublishError::Io { ref source, .. }) if source.kind() == NotFound => {
            PublishedRoot::Absent
        }
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not use the published identity, so the create gate counts no root \
                 certificate as the proxy's"
            );
            PublishedRoot::Unusable
        }
    }
}

/// The DER bytes of the one certificate in `pem`, or `None` when `pem` is
/// not one PEM certificate.
fn certificate_der(pem: &str) -> Option<Vec<u8>> {
    bep::publish::Identity {
        root_certificate: Some(pem.to_owned()),
        ..Default::default()
    }
    .root_certificate_der()
    .ok()
}

/// Whether `certificate` counts as the node-local proxy's root
/// certificate for the BOX-081 gate. On a microVM host the proxy runs
/// beside the host daemon, outside this guest. So the gate takes the
/// certificate the caller read from the proxy's published identity, and
/// it accepts only one well-formed certificate block. An empty or
/// malformed value counts as no certificate, and the brokered secret is
/// refused.
///
/// `published` is what this daemon found where the proxy publishes its
/// identity. When it reads a root (a native host), the certificate counts
/// only when it is that root, and a made-up certificate is refused. When
/// an identity file is there but unusable, or it carries no root, no
/// certificate counts. Only with no published identity file is the check
/// advisory: it trusts the caller, and a made-up certificate passes it.
/// Even then, only a GitHub grant passes, because a node-local proxy
/// serves no other brokered secret.
fn proxy_root_certificate(certificate: Option<&str>, published: &PublishedRoot) -> bool {
    let Some(certificate) = certificate.filter(|c| crate::trust_store::is_one_certificate(c))
    else {
        return false;
    };
    match published {
        // An identity with a root that is not one PEM certificate names
        // no root to match, so nothing matches it.
        PublishedRoot::Root(root) => {
            certificate_der(root).is_some_and(|root| Some(root) == certificate_der(certificate))
        }
        PublishedRoot::Unusable => false,
        PublishedRoot::Absent => true,
    }
}

/// The exit code of a create that the admission check of BOX-160 refused:
/// the error carries a [`RootConstraintRefusal`] or an
/// [`UnknownRootRefusal`]. A [`VerbAttributeRefusal`], a spec whose
/// attributes the creating verb does not admit (BOX-001), and an
/// [`UnsupportedRootRefusal`] (BOX-063) give their exit codes too. So do a [`ProjectNameRefusal`] (BOX-216), a
/// requested name that breaks a naming rule (BOX-007), a host-address
/// declaration this host cannot enforce (NET-079, exit 3) and a
/// [`TrustedCaRefusal`]. `None` for any other error.
pub(crate) fn admission_refusal(error: &std::io::Error) -> Option<u8> {
    let inner = error.get_ref()?;
    let code = if let Some(refusal) = inner.downcast_ref::<RootConstraintRefusal>() {
        refusal.exit_code()
    } else if let Some(refusal) = inner.downcast_ref::<VerbAttributeRefusal>() {
        refusal.exit_code()
    } else if let Some(refusal) = inner.downcast_ref::<UnsupportedRootRefusal>() {
        refusal.exit_code()
    } else if inner.is::<ProjectNameRefusal>() {
        ProjectNameRefusal::EXIT_CODE
    } else if inner.is::<TrustedCaRefusal>() {
        TrustedCaRefusal::EXIT_CODE
    } else if let Some(refusal) = inner.downcast_ref::<boxes::box_name::NameRuleRefusal>() {
        refusal.exit_code()
    } else if inner.is::<crate::net::classifier::UnenforceableDeclaration>() {
        i32::from(crate::net::classifier::UnenforceableDeclaration::EXIT_CODE)
    } else {
        inner.downcast_ref::<UnknownRootRefusal>()?.exit_code()
    };
    u8::try_from(code).ok()
}

/// The un-enrolled refusal an error from a create carries, if any.
pub(crate) fn unenrolled_refusal(
    error: &std::io::Error,
) -> Option<&boxes::core::bep::ActivationRefused> {
    error
        .get_ref()?
        .downcast_ref::<boxes::core::bep::ActivationRefused>()
}

enum ManagerMessage {
    List(Responder<Vec<BoxInfo>>),
    /// Every retained record, in any state (BOX-158). Read-only against
    /// the store: it starts no actor and probes no host.
    Records(Responder<Vec<boxes::Record>>),
    /// [`Self::Records`], each record with whether its box has a terminal
    /// ([`record_has_pty`]), for the listing and the read (BCLI-068).
    Listing(Responder<Vec<(boxes::Record, ListedTraits)>>),
    GetRecord(BoxKeyPredicate, Responder<Option<boxes::Record>>),
    /// The retained box an events read follows (BOX-162): its on-disk
    /// object, so the read runs off the mainloop. `None` for an id no
    /// retained record names.
    EventsSource(SessionId, Responder<Option<boxes::store::DiskBox>>),
    /// The record and the on-disk object of the box `id`, read under one
    /// teardown check (BOX-017). `None` for an id no record names, and
    /// for a box being torn down, as to [`GetRecord`](Self::GetRecord).
    /// It never starts an actor.
    EndedSource(
        SessionId,
        Responder<Option<(boxes::Record, boxes::store::DiskBox)>>,
    ),
    GetSession(BoxKeyPredicate, Responder<Option<BoxHandle>>),
    /// The handle of the session's live actor, if it has one. Read-only
    /// against the `running` map: unlike [`GetSession`](Self::GetSession)
    /// it never starts an actor, so a stopped box stays without one. Linux
    /// only, like the publish-move receiver that asks it: on macOS minimald
    /// runs inside the Linux guest.
    #[cfg(target_os = "linux")]
    GetRunning(SessionId, Responder<Option<BoxHandle>>),
    /// Snapshot a running session's terminal screen (`min dash`'s
    /// `GetSessionScreen`). Read-only against the `running` map — unlike
    /// [`GetSession`](Self::GetSession) it never starts an actor, and a
    /// session with no live host answers `None`.
    GetScreen(
        BoxKeyPredicate,
        Responder<Option<minimald_rpc::ScreenSnapshot>>,
    ),
    /// Read a session's persisted composition snapshot. Read-only
    /// against the store — like [`GetRecord`](Self::GetRecord) and
    /// unlike [`GetSession`](Self::GetSession), it never starts an
    /// actor, so inspecting a stopped session leaves it stopped.
    GetComposition(
        BoxKeyPredicate,
        Responder<Option<boxes::core::compose::Composition>>,
    ),
    /// How many session actors are live. Test-only, and the only way
    /// to observe the read-only-ness of [`GetRecord`](Self::GetRecord)
    /// and [`GetComposition`](Self::GetComposition) — "did that query
    /// start an actor?" is otherwise invisible from outside.
    #[cfg(test)]
    RunningCount(Responder<usize>),
    /// The ids of the live session actors, in the order the `running`
    /// map holds them. Test-only: it shows that the holder keeps its boxes
    /// in box id order, which is their creation order.
    #[cfg(test)]
    RunningIds(Responder<Vec<SessionId>>),
    CreateSession(Box<CreateSessionMsg>),
    /// A create that carries the box's spec (BOX-068).
    CreateBox(Box<CreateBoxMsg>),
    /// Destroy a session; with `true`, only if it has not finished
    /// activating (`None` when it was kept).
    DeleteSession(SessionId, bool, Responder<Option<Vec<String>>>),
    /// Reap the box `id` only if its record is `stopped` or `exited` and
    /// no resume of it is in flight (BOX-019). Otherwise it refuses, and
    /// the box is left as it is. A reap is a destroy otherwise: it runs
    /// the box's `on_destroy` hooks and releases its address and name.
    ReapEnded(SessionId, Responder<ReapEnd>),
    /// Releases the name row of a reaped box, if its teardown left it, and
    /// registers the row for the next retained box with the name (NET-012,
    /// NET-128). The successor is picked here, among the boxes not being
    /// removed. A no-op for the successor when another box took the row
    /// since, or when a resume of a box with that name is in flight.
    #[cfg(target_os = "linux")]
    HandOverName(NameHandOver, Responder<Option<SessionId>>),
    Shutdown(bool, Responder<Result<(), ()>>),
    /// Bring up the actor of every `Active` record whose box owns a name,
    /// so a restarted daemon routes the names of the sessions it restored
    /// (see [`BoxManagerHandle::resume_active_sessions`]). Answers with how many
    /// actors it started.
    #[cfg(target_os = "linux")]
    ResumeActive(Responder<usize>),
    /// The box, other than the one named by the id, that holds the name a
    /// resume asks for (BOX-025), or `None`. A `None` claims the name for
    /// the id until [`Self::ReleaseNameClaim`]. Read from the store and the
    /// claims alone, so it never waits on an actor.
    RunningNameHolder(SessionId, String, Responder<Option<NameHolder>>),
    /// Fire-and-forget: drop the name claim of a resume that ended, as
    /// refused or as running (BOX-025). A no-op for an id with no claim.
    ReleaseNameClaim(SessionId),
    /// Fire-and-forget: drop the `running` entry for a session whose actor
    /// terminated on its own (abort, failed verdict resume, create failure).
    /// A no-op for an id already removed; ids are never reused, so a stale
    /// evict can't remove a fresh actor.
    Evict(SessionId),
}

impl ManagerMessage {
    /// The variant's name, for the manager loop's span.
    fn kind(&self) -> &'static str {
        match self {
            Self::List(..) => "List",
            Self::Records(..) => "Records",
            Self::Listing(..) => "Listing",
            Self::GetRecord(..) => "GetRecord",
            Self::EventsSource(..) => "EventsSource",
            Self::EndedSource(..) => "EndedSource",
            Self::GetSession(..) => "GetSession",
            #[cfg(target_os = "linux")]
            Self::GetRunning(..) => "GetRunning",
            Self::GetScreen(..) => "GetScreen",
            Self::GetComposition(..) => "GetComposition",
            #[cfg(test)]
            Self::RunningCount(..) => "RunningCount",
            #[cfg(test)]
            Self::RunningIds(..) => "RunningIds",
            Self::CreateSession(..) => "CreateSession",
            // A create with a spec is still the create RPC's message: the
            // span kind stays `CreateSession`, so traces and the trace tests
            // see one kind for every create (BOX-068).
            Self::CreateBox(..) => "CreateSession",
            Self::DeleteSession(..) => "DeleteSession",
            Self::ReapEnded(..) => "ReapEnded",
            #[cfg(target_os = "linux")]
            Self::HandOverName(..) => "HandOverName",
            Self::Shutdown(..) => "Shutdown",
            #[cfg(target_os = "linux")]
            Self::ResumeActive(..) => "ResumeActive",
            Self::RunningNameHolder(..) => "RunningNameHolder",
            Self::ReleaseNameClaim(..) => "ReleaseNameClaim",
            Self::Evict(..) => "Evict",
        }
    }
}

/// Routes session operations to per-session [`BoxActor`] actors, spawning
/// them as needed: `CreateSession` allocates a record and spawns the actor
/// that owns the create flow, `GetSession` brings a known session's actor up
/// from disk, and `DeleteSession` tears one down. Everything session-
/// specific (compose state, verdicts, rename, attach) lives on the session
/// actor behind its [`BoxHandle`].
///
/// Follows the actor pattern.
#[derive(Debug)]
pub struct BoxManager {
    /// Cancelled once a shutdown proceeds, before any session is stopped.
    /// Shared with every [`BoxManagerHandle`], so a command the shutdown ends
    /// can tell (see [`BoxManagerHandle::is_shutting_down`]).
    in_shutdown: CancellationToken,
    receiver: crate::traced::Receiver<ManagerMessage>,
    /// The live session actors, keyed by box id. A box id is a `UUIDv7`
    /// and orders by its bytes, so the map holds its boxes in the time
    /// order their ids were minted: creation order. The shutdown stops
    /// them in that order.
    running: BTreeMap<SessionId, BoxHandle>,
    /// Sessions whose teardown runs on a task of its own (`DeleteSession`):
    /// out of `running`, their record on disk until the task deletes it. The
    /// resolver reads such a session as gone, so an attach, a listing's
    /// bring-up or a second destroy in that window starts no second actor and
    /// runs no `on_destroy` hook twice. A task removes its id as it ends.
    tearing_down: Arc<std::sync::Mutex<BTreeSet<SessionId>>>,
    /// The names that resumes in flight claimed, keyed by the resuming box
    /// (BOX-025). Each box has its own actor, so two stopped boxes that
    /// share a name can resume at once. The name check claims the name, and
    /// a later check for that name finds the claim, so at most one of them
    /// writes `running`. The resume releases its claim when it ends.
    name_claims: BTreeMap<SessionId, String>,
    /// The teardown tasks, joined by `Shutdown` before the state volume is
    /// quiesced: a hook still running or a record delete still in flight
    /// would otherwise race the unmount.
    teardowns: tokio::task::JoinSet<()>,
    store: StoreHandle,

    /// A weak handle to this manager, which can be duplicated so
    /// that downstream actors (session, session host) have a handle
    /// to do operations on us.
    weak_self: WeakBoxManagerHandle,

    /// Daemon-scoped mctx state (config, stdlib_dir, vcs, cache) cloned
    /// into each session actor, which composes its loadout and builds its
    /// per-session `mctx::Context` on top. Built once at daemon startup by
    /// the caller (which keeps its own handle on it, for the housekeeping
    /// that runs outside any session) and shared here behind an `Arc`.
    daemon_ctx: Arc<mctx::DaemonContext>,

    minimal_state_dir: DaemonAbsPath,
    minimal_cache_dir: DaemonAbsPath,
    /// The daemon-scoped gvproxy switch, handed to each session it starts so an
    /// `OwnIp` PTask attaches to the one per-host switch (R1.4/R1.5/R1.6).
    net_switch: Arc<Mutex<crate::net::SwitchClient>>,

    /// In-memory PTask hostname registry (Unit 3). Shared behind an `Arc<RwLock>`
    /// so the daemon's host-side proxies ([`crate::net::proxy`]) can resolve a
    /// `Host:` header without routing through the actor mainloop, while the
    /// manager still mutates it under `&mut self`. The lock is only ever held for
    /// a synchronous register/deregister/resolve, never across an `.await`.
    /// `HostNet` PTasks register on launch and withdraw on teardown.
    #[cfg(target_os = "linux")]
    hostnames: Arc<RwLock<crate::net::dns::HostnameRegistry>>,

    /// The answerer's lease book for this host (NET-010): the durable record
    /// of which published namespace — a box or the node — holds which granted
    /// address of the reserved local range, one record per host, written
    /// through by every daemon on it. It is the address half of a publish, as
    /// the registry beside it is the name half: a session's own-address box
    /// asks it at finalize and returns its address at destroy, holding it
    /// through its `BoxActorConfig`. Every ask is a synchronous
    /// read-modify-write under the record's own lock file, so two daemons on
    /// one host are serialized by the file system rather than by each other —
    /// no daemon asks another for an address, and none self-assigns (design
    /// §7.1).
    #[cfg(target_os = "linux")]
    loopback: Arc<crate::net::dns::LoopbackLeaseBook>,

    /// Whether this daemon opted out of the deny-all egress default
    /// (NET-077), threaded from the server config into every session actor
    /// so each one resolves its own effective egress (NET-074) the same way
    /// the RPC path does.
    deny_all_opt_out: bool,

    /// Where the node-local proxy publishes its identity, or `None` when
    /// the daemon has no home to look in. On a microVM guest the path
    /// names no file, because the proxy publishes on the host. The create
    /// gate of BOX-081 reads it (see [`proxy_root_certificate`]).
    bep_identity: Option<std::path::PathBuf>,
}

impl BoxManager {
    /// Launches a sessions manager managing sessions in
    /// the given minimal state dir. `home` is where it looks for the
    /// node-local proxy's published identity.
    pub async fn init(
        minimal_state_dir: DaemonAbsPath,
        minimal_cache_dir: DaemonAbsPath,
        daemon_ctx: Arc<mctx::DaemonContext>,
        net_switch: Arc<Mutex<crate::net::SwitchClient>>,
        deny_all_opt_out: bool,
        home: Option<&std::path::Path>,
    ) -> Result<BoxManagerHandle, std::io::Error> {
        let bep_identity = home.map(published_identity_path);
        Self::init_with_bep_identity(
            minimal_state_dir,
            minimal_cache_dir,
            daemon_ctx,
            net_switch,
            deny_all_opt_out,
            bep_identity,
        )
        .await
    }

    /// [`BoxManager::init`], with the path where the node-local proxy
    /// publishes its identity given by the caller, or `None` for no path.
    async fn init_with_bep_identity(
        minimal_state_dir: DaemonAbsPath,
        minimal_cache_dir: DaemonAbsPath,
        daemon_ctx: Arc<mctx::DaemonContext>,
        net_switch: Arc<Mutex<crate::net::SwitchClient>>,
        deny_all_opt_out: bool,
        bep_identity: Option<std::path::PathBuf>,
    ) -> Result<BoxManagerHandle, std::io::Error> {
        let store = Store::init(minimal_state_dir.clone()).await?;

        // Reap unresumable on-disk records left over from a prior
        // daemon lifetime. Both `Pending` (compose in flight — the
        // in-memory `PendingComposeState` didn't survive the
        // restart) and `Materializing` (composition ready but
        // patches upload state is lost) are meaningless without
        // in-memory context, so the record can't be brought back
        // to a working state. Delete them here rather than let
        // them linger and confuse `min ls` / hold their names
        // hostage.
        reap_unresumable_records(
            &store,
            minimal_state_dir.as_utf8_path().as_std_path(),
            &net_switch,
        )
        .await?;

        // BOX-154: no box process outlives the daemon that launched it, so
        // every record still `running` here has no process left. Set each
        // to `stopped` with no code and no signal. An attach resumes it
        // from its stored spec (BOX-025), and the restart's resume below
        // no longer brings it back.
        let stopped = stop_orphaned_running_records(&store).await?;
        if stopped > 0 {
            tracing::info!(
                stopped,
                "restart: set running records with no process left to stopped"
            );
        }

        // A box that Minimal 0.7 created has no project root, project name
        // or entry. Fill them once from what its record carries, so the
        // listing, the read and an attach see the same values. A failure
        // leaves a field absent and never stops the start.
        let completed = upgrade::complete_upgraded_records(&store).await;
        if completed > 0 {
            tracing::info!(
                completed,
                "upgrade: completed the records of boxes created before Minimal 0.8"
            );
        }

        let running = BTreeMap::new();
        let (sender, receiver) = crate::traced::channel(8);
        // The manager's root (TEL-030): it serves every request for the
        // daemon's life, so it never pins whatever span its creator ran in,
        // and the hand-over and publish-move loops below run under it too,
        // as its children: they live exactly as long, and a lifetime loop
        // that is a root of its own reads as a stray trace in the export.
        // Its ids are noted (`adopt_trace` with no caller), so the work no
        // request asks for (the boot resume, a hand-over the daemon's own
        // range walk makes) joins this trace instead of starting one. Made
        // before the registry below, so a microVM daemon's start walk runs
        // in it too.
        //
        // The root closes when the mainloop ends: the loops end with the
        // mainloop (`mainloop_done`), not at the runtime's drop, so a root
        // that never closed (and never exported) cannot hide the boot work
        // as orphans.
        let root = tracing::info_span!(
            parent: None,
            "sessions.manager",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
        );
        let root = crate::traced::detach(root);
        crate::exec::adopt_trace(&root, None);
        #[cfg(target_os = "linux")]
        let lifetime = root.in_scope(crate::traced::caller_context);
        #[cfg(target_os = "linux")]
        let mainloop_done = CancellationToken::new();
        // Shared so the host-side proxies can resolve `Host:` headers directly;
        // a clone is held by both the actor (which mutates it) and the handle
        // (which hands it to the proxies via `hostnames()`). Whether the
        // daemon sits on the gvproxy switch decides how an own-address box's
        // name routes: straight to its lease on a VM host (the daemon holds a
        // tap on the switch), or through the published-loopback forwarder on a
        // native host (NET-001).
        //
        // The registry mints its names under this daemon instance's host id —
        // the same one the switch carries, seeded from the daemon id — so two
        // daemons on one host mint distinct names and route both sets at the
        // same time (NET-027) instead of the second daemon's registrations
        // overwriting the first's under the shared `local` label.
        //
        // The registry and the lease book are one publish's two halves, built
        // beside each other: the book is the answerer's record of the
        // addresses granted on this host (NET-010's arbitration, design §7.1),
        // the registry the names that answer them. Allocation in the reserved
        // local range is host-global and arbitrated through that record, so
        // this daemon asks it rather than carving the range for itself — and
        // the same record is what a restarted daemon re-derives its live
        // grants from, rather than starting from an empty table: the sweep
        // below frees the grants of boxes whose sessions are gone, and every
        // box that is still live keeps its line for its resumed session to
        // re-register with.
        //
        // A VM daemon asks for one address for its *node* before any box does
        // (NET-129: "one allocated address per VM node") — the address its
        // host-address boxes answer at. A native node's address is the host
        // loopback itself, which it already owns.
        #[cfg(target_os = "linux")]
        let range_walk: Arc<std::sync::OnceLock<Arc<RangeWalk>>> = Arc::default();
        #[cfg(target_os = "linux")]
        let (hostnames, loopback) = {
            // This daemon's start, on the record's own clock: the stamp the
            // sweep's race guard reads. A grant another daemon on this host
            // makes from this moment on — most importantly for a session
            // whose record the liveness snapshot below was read without —
            // is never this sweep's to free, so a stopped host's fresh
            // grants survive this daemon's start rather than being read as
            // dead by a snapshot that predates them.
            let daemon_start = crate::net::dns::unix_now_secs();
            let switch = net_switch.lock().await;
            let transport = switch.transport();
            let on_switch = matches!(transport, crate::net::SwitchTransport::HostShuttle { .. });
            // The daemon-start bind probe (NET-123's obligation): the
            // addresses the book grants are only publishable where the
            // reserved local range binds, so the probe is run once here —
            // over the host the publishes will bind on — and its verdict
            // gates every grant. Which host that is depends on where this
            // daemon's forwarder lives: a native daemon spawns its gvproxy
            // itself, so its own loopback is the publish surface and the
            // local bind probe is the honest one; a daemon on the gvproxy
            // switch is inside a microVM, and its forwarder binds the
            // *host's* loopback — a machine the guest cannot see, and whose
            // verdict its own `lo` would lie about, since the guest carries
            // the whole `127/8` whatever the host carries. So that shape
            // conducts the same whole-range walk through the forwarder
            // itself, over the same shuttle the publishes ride: the bind is
            // the only question that decides whether an address is
            // publishable, and the forwarder is the only thing that can do
            // the binding there. Either arm is the real probe, never the
            // session-start stand-in `rpc.rs`'s tests install: the stand-in
            // is process-global, and a daemon built in one test must not see
            // another test's absent verdict.
            //
            // The two arms are not equally cheap, and only the cheap one is
            // waited on. The local bind probe answers in microseconds, so it
            // is read here, on the way to the book. The forwarder-conducted
            // walk is two request/response rounds per address of the range on
            // one control channel, and a channel that does not answer takes
            // seconds to say so — long enough that awaiting it here would put
            // it on `BoxManager::init`'s critical path, which is the one path
            // `Server::run` waits on before it starts *accepting*: a guest
            // daemon that held its own SSH accept for the host's loopback
            // verdict would make every `minvmd stop` race the probe instead
            // of reaching the daemon behind it. So that arm is spawned here
            // and its verdict applied when it lands
            // (`land_range_verdict`): the book opens on the pending verdict
            // (no box publishes at an address nothing has vouched for; a
            // namespace the record already names keeps its line, and the
            // present landing restores it, NET-013) and the walk, once it
            // has an answer, both un-withholds and hands the node its
            // address, and re-points the publishes the window left
            // standing — a hand the landing overrules moves onto the
            // interim, an interim ask the landing upgrades to a grant or
            // its hand — so no box holds an address the landed
            // verdict contradicts, and the interim never outstays the
            // window that made it.
            let (probe, shuttle) = match transport {
                crate::net::SwitchTransport::HostShuttle { cid, port } => (None, Some((cid, port))),
                _ => (
                    Some(
                        crate::traced::spawn_blocking(crate::net::loopback::probe)
                            .await
                            .unwrap_or_else(|join_error| {
                                tracing::warn!(
                                    error = %join_error,
                                    "the daemon-start loopback probe was lost; \
                                     reading the range absent",
                                );
                                crate::net::loopback::RangeProbe::failed_to_run()
                            }),
                    ),
                    None,
                ),
            };
            if let Some(probe) = probe.as_ref() {
                tracing::info!(
                    surface = probe.surface(),
                    interim = probe.interim(),
                    first_failure = ?probe.first_failure,
                    "daemon-start loopback probe picked the publish surface",
                );
            }
            let present = probe.as_ref().is_some_and(|probe| probe.present());
            // The state the book opens on. Where a probe ran, its answer is
            // the host's: a native daemon's own loopback is its publish
            // surface, so it measures the range itself on the way here. The
            // one arm that leaves `probe` unset — the gvproxy switch above —
            // is the daemon that cannot measure its own, so its book opens
            // pending and the spawned walk below lands the verdict. That a
            // book can be open without one is the whole reason the verdict is
            // a state and not a fact.
            let verdict = match (&probe, present) {
                (None, _) => crate::net::dns::RangeVerdict::Pending,
                (Some(_), true) => crate::net::dns::RangeVerdict::Present,
                (Some(_), false) => crate::net::dns::RangeVerdict::Absent,
            };
            // The answerer's record for this host, under the state root every
            // daemon instance on it shares. Unreadable records withhold
            // grants (never guess an address another namespace may hold);
            // absent ranges grant nothing, the interim's business.
            let book = crate::net::dns::LoopbackLeaseBook::open(&minimal_state_dir, verdict)?;
            let swept = book.release_dead_boxes(&live_session_ids(&store).await?, daemon_start);
            if !swept.is_empty() {
                tracing::info!(
                    addresses = ?swept,
                    "released loopback leases whose sessions are gone from the store",
                );
            }
            // The collision report the record's own arbitration cannot make
            // (NET-010, reported like a port collision): every
            // reserved-range address a live publish holds on this host that
            // this record does not name. That is the shape a second state
            // root produces — its daemon grants an address this root's
            // record already gave out, neither record naming the other's
            // grants, and the collision being on the address means no bind
            // ever fails to tell either daemon. Advisory: a warn per
            // address, the operator's signal to separate the roots or land
            // the host-side arbiter that closes the gap. This is the
            // daemon-start half — over whatever was live before this daemon
            // came up; the session-start half
            // (`BoxActor::report_unrecorded_publishes`) catches the grants a
            // second root makes after it.
            for address in book.unrecorded_publishes() {
                crate::net::dns::warn_publish_collision(address);
            }
            // The node's own address (NET-129): a native node's is the host
            // loopback it already owns, and a VM node's is a grant the range
            // verdict gates — so on a VM node it is the spawned walk's to
            // make, not this block's, and the registry opens on the interim
            // address a withheld grant falls back to (`new`'s own default,
            // named here because it is the interim, not an omission).
            let registry =
                crate::net::dns::HostnameRegistry::new(switch.host_id().to_owned(), on_switch)
                    .with_node_address(Ipv4Addr::LOCALHOST);
            let hostnames: Arc<RwLock<crate::net::dns::HostnameRegistry>> =
                Arc::new(RwLock::new(registry));
            let loopback = Arc::new(book);
            if let Some((cid, port)) = shuttle {
                // Spawned after the sweep above, so the node's grant cannot
                // race the daemon-start liveness pass that frees dead boxes'
                // lines; the book's own flock serializes it against every
                // other ask either way. Holds only `Arc`s, so a daemon that
                // shuts down mid-walk leaves it to land on a closed book —
                // grants then withhold, the shutdown-time answer anyway.
                //
                // The blocking work below — the book's std-Mutex'd flock and
                // the registry's std RwLock, not the awaited walk — is a
                // deliberate choice, not an oversight: it is the same class
                // of ask a session actor's own `lease_loopback_address`
                // makes on the same runtime, and both are bounded by the
                // other holders' critical sections (a small-file
                // read-modify-write, a registry read), so neither parks a
                // worker for an unbounded length. `spawn_blocking` would move
                // the ask but not shorten it, and would add a thread whose
                // whole job is to wait on a lock the actor path already waits
                // on inline.
                //
                // The landing runs on this spawned task — off the manager's
                // mailbox and off every session actor's — so nothing orders
                // it against a destroy, a stop, or a rename. The present
                // arm's apply ([`apply_interim_upgrade`]) therefore re-checks
                // each box under the registry's write lock before it
                // publishes, and releases a grant drawn for a box whose
                // publish is gone.
                //
                // The same walk runs again at each session start
                // ([`RangeWalk::session_start`]), so a host that gains the
                // range after this daemon started publishes its next box in
                // the range, and a host that loses it moves its boxes to the
                // interim. The walk lets one walk
                // run at a time, so the session-start walk never overlaps
                // this one on the forwarder.
                let walk = Arc::new(RangeWalk::new(
                    RangeWalkSource::Forwarder(crate::net::policy::ControlChannel::Vsock {
                        cid,
                        port,
                    }),
                    Arc::clone(&loopback),
                    Arc::clone(&hostnames),
                ));
                // The cell is new and empty here, so the set cannot fail.
                let _ = range_walk.set(Arc::clone(&walk));
                // In the manager's root (above), not in no span at all.
                root.in_scope(|| {
                    crate::traced::spawn(async move {
                        walk.daemon_start().await;
                    })
                });
            }
            (hostnames, loopback)
        };
        let in_shutdown = CancellationToken::new();
        let handle = BoxManagerHandle {
            sender,
            in_shutdown: in_shutdown.clone(),
            #[cfg(target_os = "linux")]
            lifetime,
            #[cfg(target_os = "linux")]
            hostnames: Arc::clone(&hostnames),
            #[cfg(target_os = "linux")]
            range_walk,
            #[cfg(all(test, target_os = "linux"))]
            loopback: Arc::clone(&loopback),
        };
        // A non-owning path back to this actor, handed to each spawned session
        // so its binding can request destruction (see `weak_self`).
        let weak_self = handle.downgrade();
        // NET-129: each shared-address port the registry hands to a new
        // holder is passed to that box's session, which binds the port's
        // forward if the box is running. Off the registry's lock and off
        // the session that made the hand-over, which may be the destroyed
        // holder this manager is still waiting on.
        #[cfg(target_os = "linux")]
        {
            let (sender, mut hand_overs) = tokio::sync::mpsc::unbounded_channel();
            hostnames
                .write()
                .expect("hostname registry lock poisoned")
                .notify_hand_overs(sender);
            let manager = weak_self.clone();
            // Serves hand-overs for the manager's life, under its root. Each
            // hand-over is handled in a span of its own in the trace of the
            // work that made it (a destroy, a release, a publish; TEL-022),
            // or in the manager's when the daemon made it by itself.
            let done = mainloop_done.clone();
            let serve = async move {
                loop {
                    let next = tokio::select! {
                        biased;
                        () = done.cancelled() => None,
                        next = hand_overs.recv() => next,
                    };
                    let Some((hand_over, caller)) = next else {
                        return;
                    };
                    let Some(manager) = manager.upgrade() else {
                        return;
                    };
                    let span = tracing::info_span!(
                        parent: None,
                        "sessions.hand_over",
                        port = hand_over.port,
                        trace_id = tracing::field::Empty,
                        span_id = tracing::field::Empty,
                        parent_span_id = tracing::field::Empty,
                    );
                    crate::exec::adopt_trace(&span, caller.or(lifetime));
                    let bind = async {
                        let holder = manager
                            .get_session(BoxKeyPredicate::Id(hand_over.holder))
                            .await;
                        if let Ok(Some(holder)) = holder {
                            holder
                                .bind_handed_port(hand_over.address, hand_over.port)
                                .await;
                        }
                    };
                    tracing::Instrument::instrument(bind, span).await;
                }
            };
            let lifelong = tracing::info_span!(parent: &root, "sessions.hand_overs");
            let serve = tracing::Instrument::instrument(serve, lifelong);
            root.in_scope(|| crate::traced::spawn(serve));
        }
        // #2748: each move of a box's publish is passed to that box's
        // session, which binds its declared ports at the new address and
        // moves the forwards its `min net expose` bound at the old one, if
        // the box is running. Off the registry's lock, like the hand-overs
        // above. Only a live actor is asked: the landing moves stopped boxes
        // too, and a box with no actor has no forward to move, so none is
        // started for it. Its next attach binds at the new address.
        #[cfg(target_os = "linux")]
        {
            let (sender, mut moves) = tokio::sync::mpsc::unbounded_channel();
            hostnames
                .write()
                .expect("hostname registry lock poisoned")
                .notify_publish_moves(sender);
            let manager = weak_self.clone();
            // Under the manager's root, each move in its sender's trace, as
            // the hand-overs above.
            let done = mainloop_done.clone();
            let serve = async move {
                loop {
                    let next = tokio::select! {
                        biased;
                        () = done.cancelled() => None,
                        next = moves.recv() => next,
                    };
                    let Some((moved, caller)) = next else {
                        return;
                    };
                    let Some(manager) = manager.upgrade() else {
                        return;
                    };
                    let span = tracing::info_span!(
                        parent: None,
                        "sessions.publish_move",
                        trace_id = tracing::field::Empty,
                        span_id = tracing::field::Empty,
                        parent_span_id = tracing::field::Empty,
                    );
                    crate::exec::adopt_trace(&span, caller.or(lifetime));
                    let rebind = async {
                        if let Ok(Some(holder)) = manager.running_session(moved.holder).await {
                            let ports = moved.hand_overs.iter().map(|hand_over| hand_over.port);
                            holder
                                .publish_moved(moved.from, moved.to, ports.collect())
                                .await;
                        }
                    };
                    tracing::Instrument::instrument(rebind, span).await;
                }
            };
            let lifelong = tracing::info_span!(parent: &root, "sessions.publish_moves");
            let serve = tracing::Instrument::instrument(serve, lifelong);
            root.in_scope(|| crate::traced::spawn(serve));
        }
        let mngr = Self {
            in_shutdown,
            receiver,
            running,
            tearing_down: Arc::default(),
            name_claims: BTreeMap::new(),
            teardowns: tokio::task::JoinSet::new(),
            store,
            weak_self,
            daemon_ctx,
            minimal_state_dir,
            minimal_cache_dir,
            net_switch,
            #[cfg(target_os = "linux")]
            hostnames,
            #[cfg(target_os = "linux")]
            loopback,
            deny_all_opt_out,
            bep_identity,
        };

        // The manager's mainloop runs in its root (see above). Each
        // message's span names its sender (see `mainloop`). Its end, however
        // it ends (all senders gone, a panic, the runtime's drop), ends the
        // loops above, so the root closes with it.
        #[cfg(target_os = "linux")]
        let ends_loops = mainloop_done.drop_guard();
        let serve = async move {
            #[cfg(target_os = "linux")]
            let _ends_loops = ends_loops;
            mngr.mainloop().await;
        };
        root.in_scope(|| crate::traced::spawn(serve));
        Ok(handle)
    }
}

/// What asks whether the host binds the reserved local range, for a daemon
/// whose publish surface is the host's loopback, not its own.
#[cfg(target_os = "linux")]
pub(crate) enum RangeWalkSource {
    /// The host forwarder, asked over the control channel the publishes
    /// ride ([`crate::net::policy::probe_publish_surface`]).
    Forwarder(crate::net::policy::ControlChannel),
    /// A test's stand-in for the forwarder's binds: no Linux host can make
    /// the range absent, and no harness daemon has a host forwarder.
    #[cfg(test)]
    StandIn(Arc<dyn Fn() -> crate::net::loopback::RangeProbe + Send + Sync>),
}

/// The answer a session-start range walk gives the create handler.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub(crate) struct RangeWalkAnswer {
    /// The probe the verdict rests on: this walk's, or the concurrent
    /// walk's when this call took that walk's answer.
    pub(crate) probe: crate::net::loopback::RangeProbe,
    /// Whether this session start walked the range. `false` only when a
    /// walk that ended while this one waited for its turn gave the answer.
    pub(crate) walked: bool,
    /// How many boxes the landing moved off the `127.0.0.1` interim onto
    /// their range addresses.
    pub(crate) moved: usize,
    /// Whether this walk was a fault of the channel over a landed present
    /// verdict, so the verdict stayed present and `probe` is the failed
    /// walk's, not the verdict's.
    pub(crate) kept_present: bool,
}

/// Whether a probe that did not bind the whole range rests on a refusal
/// the forwarder answered, recorded as `AddrNotAvailable`, rather than on
/// a fault of the channel.
#[cfg(target_os = "linux")]
fn range_probe_refused(probe: &crate::net::loopback::RangeProbe) -> bool {
    matches!(
        probe.first_failure,
        Some((_, std::io::ErrorKind::AddrNotAvailable))
    )
}

/// The forwarder-conducted walk of the reserved local range (NET-123) and
/// the landing of its verdict, shared by the daemon-start walk and every
/// session-start walk of a microVM daemon.
///
/// One walk runs at a time: the walks share one probe port on one
/// forwarder, and a session start that waits behind a walk takes that
/// walk's answer, not a second walk of its own.
#[cfg(target_os = "linux")]
pub(crate) struct RangeWalk {
    source: RangeWalkSource,
    book: Arc<crate::net::dns::LoopbackLeaseBook>,
    registry: Arc<RwLock<crate::net::dns::HostnameRegistry>>,
    /// How many walks ended, read before a caller waits for its turn.
    walks: std::sync::atomic::AtomicU64,
    /// The turn, and the last walk's probe.
    last: Mutex<Option<crate::net::loopback::RangeProbe>>,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for RangeWalk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let source = match &self.source {
            RangeWalkSource::Forwarder(_) => "forwarder",
            #[cfg(test)]
            RangeWalkSource::StandIn(_) => "stand-in",
        };
        f.debug_struct("RangeWalk")
            .field("source", &source)
            .field(
                "walks",
                &self.walks.load(std::sync::atomic::Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl RangeWalk {
    pub(crate) fn new(
        source: RangeWalkSource,
        book: Arc<crate::net::dns::LoopbackLeaseBook>,
        registry: Arc<RwLock<crate::net::dns::HostnameRegistry>>,
    ) -> Self {
        Self {
            source,
            book,
            registry,
            walks: std::sync::atomic::AtomicU64::new(0),
            last: Mutex::new(None),
        }
    }

    /// Asks the source to bind the whole range once.
    async fn probe(&self) -> crate::net::loopback::RangeProbe {
        match &self.source {
            RangeWalkSource::Forwarder(control) => {
                crate::net::policy::probe_publish_surface(control).await
            }
            #[cfg(test)]
            RangeWalkSource::StandIn(walk) => walk(),
        }
    }

    /// Walks the range and lands the verdict. The caller holds the turn.
    ///
    /// A walk that neither bound the whole range nor got a refusal from the
    /// forwarder (a timeout, a missing socket, a malformed reply) is a fault
    /// of the channel, not a fact about the host's loopback. Over a landed
    /// present verdict such a walk lands nothing: the verdict stays present
    /// and every box keeps its range address. The returned flag says so.
    /// Over a pending or absent verdict the walk lands absent as before,
    /// because the interim is what the surface can promise without an answer.
    async fn walk_and_land(&self) -> (crate::net::loopback::RangeProbe, usize, bool) {
        let probe = self.probe().await;
        if !probe.present() && !range_probe_refused(&probe) && self.present_landed() {
            tracing::warn!(
                probe = %probe.summary(),
                first_failure = ?probe.first_failure,
                action = "loopback-range-walk-inconclusive",
                "the range walk got no answer from the forwarder; \
                 the present verdict stays and every box keeps its address",
            );
            self.walks.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            return (probe, 0, true);
        }
        let moved = land_range_verdict(
            &self.book,
            &self.registry,
            if probe.present() {
                crate::net::dns::RangeVerdict::Present
            } else {
                crate::net::dns::RangeVerdict::Absent
            },
        );
        if probe.present() {
            self.grant_node_address();
        }
        self.walks.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        (probe, moved, false)
    }

    /// Whether the book holds a landed present verdict: it vouches for an
    /// address inside the reserved range only then.
    fn present_landed(&self) -> bool {
        ::switch::loopback::range_hosts()
            .next()
            .is_some_and(|host| self.book.vouches_for(host))
    }

    /// Hands the node its own loopback address once the range is present
    /// (NET-129). The grant is idempotent by namespace, so a later present
    /// landing asks again at no cost.
    fn grant_node_address(&self) {
        let node = match self.book.grant(crate::net::dns::LeaseNamespace::Node) {
            crate::net::dns::LoopbackGrant::Granted(address) => address,
            crate::net::dns::LoopbackGrant::RecordUnavailable => {
                // The shutdown shape: a daemon that went down mid-walk has
                // closed its book, and the grant that comes back is the
                // closed book's, not a fault on the host — the manager stops
                // every session before it closes, so there is nothing left
                // to publish an interim for either. An unreadable record
                // lands here too, said at the same level: neither is a
                // verdict about this host's range.
                tracing::debug!(
                    grant = ?crate::net::dns::LoopbackGrant::RecordUnavailable,
                    "the node's own loopback address was not granted — \
                     the book was closed for shutdown, or its record could \
                     not be read or written",
                );
                return;
            }
            other => {
                tracing::warn!(
                    grant = ?other,
                    "the node's own loopback address was not granted; \
                     publishing host-address boxes on the 127.0.0.1 interim",
                );
                return;
            }
        };
        self.registry
            .write()
            .expect("hostname registry lock poisoned")
            .set_node_address(node);
    }

    /// The daemon-start walk: spawned off `BoxManager::init`'s critical
    /// path, it lands the first verdict the book opened pending on.
    pub(crate) async fn daemon_start(&self) {
        let mut last = self.last.lock().await;
        let (probe, _, _) = self.walk_and_land().await;
        tracing::info!(
            via = "forwarder",
            surface = probe.surface(),
            interim = probe.interim(),
            first_failure = ?probe.first_failure,
            "the daemon-start range probe walked the forwarder's loopback \
             and picked the publish surface",
        );
        if !probe.present() {
            tracing::warn!(
                first_failure = ?probe.first_failure,
                "the reserved local range is absent on the publish surface; \
                 publishing boxes on the 127.0.0.1 interim",
            );
        }
        *last = Some(probe);
    }

    /// The session-start walk: walks the range again at every session
    /// start, whatever verdict landed last, and lands what it finds. The
    /// range can go away under a running VM, so a present verdict is
    /// bind-probed again too: a present-to-absent walk lands the absent
    /// arm, which moves every box in the range onto the `127.0.0.1`
    /// interim. Only a refusal the forwarder answered lands that arm over a
    /// present verdict. A walk that got no answer keeps the verdict
    /// ([`Self::walk_and_land`]). A walk that ended while this call waited for its turn gives
    /// this call its answer.
    pub(crate) async fn session_start(&self) -> RangeWalkAnswer {
        let seen = self.walks.load(std::sync::atomic::Ordering::Acquire);
        let mut last = self.last.lock().await;
        let ended_while_waiting = self.walks.load(std::sync::atomic::Ordering::Acquire) != seen;
        if let Some(probe) = last.as_ref().filter(|_| ended_while_waiting) {
            return RangeWalkAnswer {
                probe: probe.clone(),
                walked: false,
                moved: 0,
                kept_present: false,
            };
        }
        let (probe, moved, kept_present) = self.walk_and_land().await;
        if kept_present {
            // The verdict did not move, so the last walk's probe stays the
            // one a waiting session start takes as its answer.
            return RangeWalkAnswer {
                probe,
                walked: true,
                moved,
                kept_present,
            };
        }
        *last = Some(probe.clone());
        RangeWalkAnswer {
            probe,
            walked: true,
            moved,
            kept_present,
        }
    }
}

/// One box's move off the `127.0.0.1` interim, as the present landing's
/// sweep draws it: the box (`session`, `name`, `ports`) and the address it
/// is to move to — its own hand for a box a creator handed one (`hand`,
/// never a grant drawn from the pool: a hand is only ever replaced by
/// `127.0.0.1`, and the attach path's forwards name the hand as their
/// `local`), a grant the answerer just leased for a box nobody handed an
/// address.
#[cfg(target_os = "linux")]
pub(crate) struct InterimUpgrade {
    /// The session whose box the move re-publishes.
    pub(crate) session: SessionId,
    /// The box name the move re-registers.
    pub(crate) name: String,
    /// The ports the box's declaration publishes.
    pub(crate) ports: BTreeSet<u16>,
    /// The address the box moves to.
    pub(crate) address: Ipv4Addr,
    /// Whether `address` is the box's own hand rather than a grant the
    /// landing drew — the arm that discards a move must not release a hand
    /// it never drew.
    pub(crate) hand: bool,
}

/// Lands a range verdict the way the deferred walk lands it
/// ([`RangeWalk`]'s daemon-start and session-start walks): the state moves
/// first, then the arm that follows it runs over the publishes the old
/// verdict left standing — the one moment a verdict's landing has effects
/// beside the atomic it sets, and the reason the walk cannot simply store
/// its answer.
///
/// An **absent** landing moves every own-address publish standing inside the
/// reserved local range onto the `127.0.0.1` interim (NET-123): the surface
/// cannot bind what those boxes hold, so their attach would fail at it until
/// destroy. The landing is the one moment the daemon holds both facts — the
/// verdict and every publish it contradicts — so it re-publishes each such
/// box at the interim, name and route with it, and the box's attach binds
/// where the surface listens instead of failing until destroy. The node's
/// own address moves to the interim too when it stands in the range, so
/// the names of host-address boxes stop answering at it. The arm is
/// a belt behind the pending window's gate: no production path publishes a
/// reserved-range address under anything but a landed present verdict — a
/// hand waits for one or stands at the interim, and a resumed box the
/// record already names is answered with the interim until the present
/// landing restores its recorded address — so a publish this arm finds is
/// one a verdict vouched for and a later landing contradicts.
///
/// A **present** landing moves every own-address publish standing at the
/// interim onto the address it is owed: its own hand for a box a creator
/// handed one, a grant the answerer just leased for a box nobody handed an
/// address. The interim is the ask's own answer for a verdict that had not
/// landed, never an address the box owns, so the landing that replaces the
/// verdict is the moment those asks upgrade — without it the box would
/// stand at `127.0.0.1` until destroy. The move is drawn in two halves
/// ([`draw_interim_upgrades`], [`apply_interim_upgrade`]) because the draw
/// runs outside every registry lock — the ask is a read-modify-write of the
/// answerer's record under its own lock file — and the box can die inside
/// that window: the apply re-checks, under the write lock, that the box
/// still holds its name and still stands at the interim, and a box that
/// does not has nothing published — names are first-writer-owned, so a
/// destroyed box's re-registered name would block the next box that takes
/// it — and, when its publish is gone (the destroyed box), its drawn grant
/// released unpublished.
///
/// The verdict is set **before** either arm runs, so a registration racing
/// the landing reads the landed verdict: its hand is gated by
/// [`crate::net::dns::LoopbackLeaseBook::vouches_for`] — and a hand that
/// meets it unvouched is woken by the landing's broadcast, inside the
/// daemon's one verdict deadline it waits bounded by
/// ([`crate::net::dns::LoopbackLeaseBook::await_vouch_for`]), or re-reads
/// the verdict under the registry's write lock before it publishes — its
/// ask by the verdict's own arm, and each sweep only re-publishes what
/// still stands.
///
/// Returns how many boxes the present arm moved off the interim, for the
/// session-start walk's log line. The other arms return `0`.
#[cfg(target_os = "linux")]
fn land_range_verdict(
    book: &crate::net::dns::LoopbackLeaseBook,
    registry: &RwLock<crate::net::dns::HostnameRegistry>,
    verdict: crate::net::dns::RangeVerdict,
) -> usize {
    book.set_range_verdict(verdict);
    match verdict {
        crate::net::dns::RangeVerdict::Present => draw_interim_upgrades(book, registry)
            .iter()
            .filter(|upgrade| apply_interim_upgrade(book, registry, upgrade))
            .count(),
        crate::net::dns::RangeVerdict::Absent => {
            // The boxes the window published at reserved-range addresses:
            // the surface cannot bind what they hold, and their attach
            // would fail at it until destroy. One registry lock across the
            // sweep, so no answer reads a half-moved table.
            let mut reg = registry.write().expect("hostname registry lock poisoned");
            for (session, name, from, ports) in reg.own_publishes_in_reserved_range() {
                tracing::warn!(
                    session_id = %session,
                    session_name = &name,
                    from = %from,
                    to = %Ipv4Addr::LOCALHOST,
                    action = "loopback-range-absent-box",
                    "a box's publish stood inside the reserved local range; \
                     the range is absent on the publish surface, so the \
                     publish — name and route with it — moves to the \
                     127.0.0.1 interim",
                );
                reg.publish_own_address(session, &name, Ipv4Addr::LOCALHOST, ports.clone());
                reg.register_own_ip(session, &name, ports);
            }
            // The node's own address a present landing granted: host-address
            // boxes route at it, and the surface cannot bind it now. The
            // node's lease stays in the book, so the next present landing
            // grants the same address back.
            let node = reg.node_address();
            if ::switch::loopback::range_hosts().any(|host| host == node) {
                tracing::warn!(
                    from = %node,
                    to = %Ipv4Addr::LOCALHOST,
                    action = "loopback-range-absent-node",
                    "the node's own loopback address stood inside the reserved \
                     local range; the range is absent on the publish surface, \
                     so the node's names move to the 127.0.0.1 interim",
                );
                reg.set_node_address(Ipv4Addr::LOCALHOST);
            }
            0
        }
        // The state a book opens on and the state a test re-opens it in:
        // nothing has been published under it to sweep.
        crate::net::dns::RangeVerdict::Pending => 0,
    }
}

/// The present landing's first half: enumerate the boxes standing at the
/// interim under a read lock, then — outside every registry lock — draw the
/// address each is to move to, the hand a creator gave it or a grant the
/// answerer just leased. Split from the apply because the draw's grant is a
/// read-modify-write of the answerer's record under its lock file, and the
/// registry is what every DNS answer this daemon serves reads; the apply
/// re-checks under the write lock what the box is *now*, because the window
/// between the two halves is long enough for a box to die in.
///
/// A grant withheld at the draw leaves the box at the interim — the
/// surface's own answer again, said out loud — and its next finalize
/// re-asks. A hand the (just-landed) present verdict does not vouch for is
/// not moved at all: the same gate the registration path reads.
#[cfg(target_os = "linux")]
pub(crate) fn draw_interim_upgrades(
    book: &crate::net::dns::LoopbackLeaseBook,
    registry: &RwLock<crate::net::dns::HostnameRegistry>,
) -> Vec<InterimUpgrade> {
    let standing = registry
        .read()
        .expect("hostname registry lock poisoned")
        .interim_own_publishes();
    let mut drawn = Vec::new();
    for publish in standing {
        // A box a creator handed an address moves back to it, never to a
        // grant from the pool: the hand is the host-side table's row, the
        // address the attach path's expose requests name, and a hand is
        // only ever replaced by `127.0.0.1` — so the landing's move for it
        // is the return, not a substitution, and a hand the verdict does
        // not vouch for leaves the box where it is, never drawing a grant.
        if let Some(hand) = publish.hand {
            if book.vouches_for(hand) {
                drawn.push(InterimUpgrade {
                    session: publish.session,
                    name: publish.name,
                    ports: publish.ports,
                    address: hand,
                    hand: true,
                });
            }
            continue;
        }
        match book.grant(crate::net::dns::LeaseNamespace::Box {
            session: publish.session,
        }) {
            crate::net::dns::LoopbackGrant::Granted(address) => drawn.push(InterimUpgrade {
                session: publish.session,
                name: publish.name,
                ports: publish.ports,
                address,
                hand: false,
            }),
            // A grant withheld at the draw leaves the box at the interim
            // — the surface's own answer again — and its next finalize
            // re-asks.
            granted => tracing::warn!(
                session_id = %publish.session,
                session_name = &publish.name,
                grant = ?granted,
                action = "loopback-lease-withheld",
                "the verdict landed present but the box's re-ask was \
                 refused; it keeps the 127.0.0.1 interim it stands on"
            ),
        }
    }
    drawn
}

/// The present landing's second half: re-publish one drawn box at the
/// address it was drawn — under the write lock, and only if the box still
/// exists. The draw ran outside every registry lock, so between it and this
/// the box may have been destroyed, its name taken over by a
/// rename or a later session, or its publish moved off the interim by its
/// own next registration; names are first-writer-owned, so any of those
/// means the move publishes nothing. `true` when the move was made, `false`
/// when it was discarded. A discarded box whose publish is gone — the
/// destroyed box — has the drawn grant released back through the
/// answerer's channel, outside the registry's lock the same way the draw
/// took it, so a dead box's landing cannot spend an address the pool would
/// then hold spoken for. One whose publish still stands keeps the grant:
/// the grant is idempotent by namespace, so a box that moved off the
/// interim through its own re-registration stands at the very address the
/// draw recorded, and a renamed one is answered with it at its next
/// registration; releasing it would free an address a live box holds. A
/// stopped box keeps its name, so the move applies to it with its stopped
/// marker intact.
///
/// A move also sends the move itself, with a hand-over for each port the box
/// declares ([`crate::net::dns::HostnameRegistry::hand_over_moved_publish`]).
/// A box that runs has its forwards at the interim, where its attach,
/// its `min net expose` and its listen watcher bound them, so without these
/// its name would answer at an address no forward listens on. Its actor
/// binds the declared forwards and moves the exposed ones to the new
/// address. Its listen watcher reads the new address on its next poll and
/// moves the ports it published. A box with no actor running gets nothing:
/// none is started for it, and its next attach binds at the new address.
///
/// The re-check is a runtime one, not an ordering argument: the landing
/// runs on the deferred walk's own spawned task
/// ([`crate::box_manager::BoxManager::init`]), never through the manager's
/// mailbox or a session actor's, so a destroy can land anywhere between
/// the draw's enumeration, its grant, and this apply.
#[cfg(target_os = "linux")]
pub(crate) fn apply_interim_upgrade(
    book: &crate::net::dns::LoopbackLeaseBook,
    registry: &RwLock<crate::net::dns::HostnameRegistry>,
    upgrade: &InterimUpgrade,
) -> bool {
    // The re-check, and the move, under the one write lock: no answer reads
    // a half-moved table, and no other registration can slip between the
    // check and the publish.
    let (applied, publish_gone) = {
        let mut reg = registry.write().expect("hostname registry lock poisoned");
        let standing = reg.published_own_address(upgrade.session);
        let box_still_exists = reg.name_held_by(upgrade.session, &upgrade.name)
            && standing == Some(Ipv4Addr::LOCALHOST);
        let applied = if !box_still_exists {
            false
        } else {
            // The move is said out loud, naming the box and both addresses
            // (NET-123 §7.1): the interim was a publishable stand-in, the
            // move is the box taking the address it was owed.
            tracing::warn!(
                session_id = %upgrade.session,
                session_name = &upgrade.name,
                from = %Ipv4Addr::LOCALHOST,
                to = %upgrade.address,
                action = "loopback-range-present-box",
                "the verdict landed present; a box standing on the \
                 127.0.0.1 interim moves to the address it is owed — its \
                 own hand for a handed box, a grant the answerer leased it"
            );
            reg.publish_own_address(
                upgrade.session,
                &upgrade.name,
                upgrade.address,
                upgrade.ports.clone(),
            );
            reg.register_own_ip(upgrade.session, &upgrade.name, upgrade.ports.clone());
            // The forwards follow the name (#2748): a box that runs bound
            // them at the interim, so its actor binds each port again at the
            // address the name now answers at, and moves the ports its
            // `min net expose` published there.
            reg.hand_over_moved_publish(upgrade.session, Ipv4Addr::LOCALHOST);
            true
        };
        (applied, standing.is_none())
    };
    if applied {
        return true;
    }
    // The discard: publish nothing, and hand the drawn grant back only when
    // the box's publish is gone — the destroyed box. A box still standing
    // somewhere keeps the grant (see the doc above). A hand is never
    // released — it was never drawn from the pool, and the host-side table's
    // row keeps it whatever this daemon does. The release runs outside the
    // registry's lock, the same order the draw's grant took it in; its
    // answer says which call actually took the line, the discard's or a
    // destroy that got there first.
    let released = if upgrade.hand || !publish_gone {
        None
    } else {
        book.release(crate::net::dns::LeaseNamespace::Box {
            session: upgrade.session,
        })
    };
    tracing::warn!(
        session_id = %upgrade.session,
        session_name = &upgrade.name,
        from = %Ipv4Addr::LOCALHOST,
        to = %upgrade.address,
        released = ?released,
        action = "loopback-lease-discarded",
        "the box moved or died inside the landing's window; the publish it \
         stood on is not moved, and the grant drawn for a destroyed box is \
         released unpublished"
    );
    false
}

/// The ids of every session record the store holds: the store's whole live
/// set, not this daemon's. The session store lives under the shared state
/// root, so every daemon instance on the host reads the same set — which is
/// what makes a box's session id a host-global key, and the answerer's
/// start-time sweep ([`crate::net::dns::LoopbackLeaseBook::release_dead_boxes`])
/// a verdict about the *host*, not about which daemon happened to restart:
/// a grant is dead exactly when its session is gone from the store, however
/// many daemons are running.
#[cfg(target_os = "linux")]
async fn live_session_ids(
    store: &crate::store::StoreHandle,
) -> Result<BTreeSet<SessionId>, std::io::Error> {
    let mut live = BTreeSet::new();
    for handle in store.handles().await? {
        live.insert(*handle.id());
    }
    Ok(live)
}

/// Delete on-disk records whose status is unresumable after a
/// daemon restart. See [`BoxManager::init`] for why `Pending` and
/// `Materializing` records fall into this category. A delete
/// failure is logged and skipped — a leftover record wastes a
/// name until it's cleaned up manually but shouldn't block
/// startup.
async fn reap_unresumable_records(
    store: &crate::store::StoreHandle,
    state_dir: &std::path::Path,
    switch: &Mutex<crate::net::SwitchClient>,
) -> Result<(), std::io::Error> {
    let handles = store.handles().await?;
    for handle in handles {
        let record = match handle.record().await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(
                    session_id = %handle.id(),
                    error = %e,
                    "reap: could not read record; skipping",
                );
                continue;
            }
        };
        // BOX-012: the restart reaps only pending and materializing
        // records. Every other state, running included, is kept.
        // A stopped or exited record whose ending this build cannot read
        // is not pending or materializing, so the restart keeps it.
        let Ok(state) = record.state() else {
            continue;
        };
        if !state.reaped_at_restart() {
            continue;
        }
        let id = *handle.id();
        // NET-165: the box's build table ends with it.
        crate::build_boxes::drop_table(state_dir, id, switch).await;
        if let Err(e) = handle.delete().await {
            tracing::warn!(
                session_id = %id,
                error = %e,
                state = state.name(),
                "reap: failed to delete unresumable record",
            );
        } else {
            tracing::info!(
                session_id = %id,
                state = state.name(),
                "reap: deleted unresumable record left over from a prior daemon lifetime",
            );
        }
    }
    Ok(())
}

/// BOX-154: sets every record the daemon finds `running` at its start, with
/// no process left in the box, to `stopped` with no exit code and no signal,
/// and records an `exited` event with that reason and no signal. No signal
/// of this daemon ended such a box. Answers how many records it set.
///
/// Every box process dies with the daemon that launched it (the container
/// arms `PR_SET_PDEATHSIG`), so a starting daemon finds no process in any
/// box. A record marked to end with its run is left to the resume, which
/// destroys it (NET-131, gominimal/inbox#731).
///
/// [`BoxManager::init`] calls this before the restart's resume
/// ([`BoxManager::resume_active_sessions`]), so that resume finds no
/// orphaned `running` record to bring back.
pub(crate) async fn stop_orphaned_running_records(
    store: &crate::store::StoreHandle,
) -> Result<usize, std::io::Error> {
    use boxes::core::record::{RecordState, StopEnding};

    let mut stopped = 0;
    for handle in store.handles().await? {
        let mut record = match handle.record().await {
            Ok(record) => record,
            Err(error) => {
                tracing::warn!(
                    session_id = %handle.id(),
                    %error,
                    "restart: could not read the record; its state is left as it is",
                );
                continue;
            }
        };
        if record.ends_with_run || !matches!(record.state(), Ok(RecordState::Running)) {
            continue;
        }
        let ending = StopEnding::AtDaemonStart;
        record.set_state(RecordState::Stopped(ending));
        handle.write(record).await?;
        let object = handle.object().await?;
        write_box_event(
            &object,
            BoxEventType::Exited,
            crate::box_actor::stopped_event_data(ending),
        )?;
        tracing::info!(
            session_id = %handle.id(),
            "restart: set a running record with no process left to stopped, with no signal",
        );
        stopped += 1;
    }
    Ok(stopped)
}

/// The data of the `resumed` event a resume records (BOX-025): the state
/// the box resumed from, `stopped` or `exited`.
pub(crate) fn resumed_event_data(from: &boxes::core::record::RecordState) -> EventData {
    let mut data = EventData::new();
    data.insert("from".to_string(), from.name().into());
    data
}

/// The box that holds a name a resume asks for (BOX-025).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NameHolder {
    /// The name the box answers to.
    pub(crate) name: String,
    /// The box's id.
    pub(crate) id: SessionId,
    /// `true` when the box does not run yet, and its own resume claimed the
    /// name. `false` when its record reads `running`.
    pub(crate) resuming: bool,
}

impl BoxManagerHandle {
    /// The box other than `id` that holds the name `name`, for a resume's
    /// name check (BOX-025), or `None`. A `None` claims the name for `id`,
    /// so a concurrent resume of another box with that name finds it held.
    /// The caller must release the claim with [`Self::release_name_claim`]
    /// once the resume writes `running` or is refused. The manager reads
    /// only the store and its claims to answer.
    ///
    /// # Errors
    ///
    /// `ConnectionRefused` while the daemon shuts down, or the store's error.
    pub(crate) async fn running_name_holder(
        &self,
        id: SessionId,
        name: String,
    ) -> Result<Option<NameHolder>, BoxManagerError> {
        if self.in_shutdown.is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            ));
        }
        let (send, recv) = Responder::channel();
        // A send error means the manager is gone: the recv fails as well.
        let _ = self
            .sender
            .send(ManagerMessage::RunningNameHolder(id, name, send))
            .await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            ))
        })
    }

    /// Drops the name claim that [`Self::running_name_holder`] made for `id`.
    /// A no-op when `id` holds no claim or the manager is gone.
    pub(crate) async fn release_name_claim(&self, id: SessionId) {
        // A send error means the manager is gone, and its claims with it.
        let _ = self.sender.send(ManagerMessage::ReleaseNameClaim(id)).await;
    }

    /// Stops the running box `id` and keeps its record (BOX-013, BOX-018),
    /// with the daemon's grace period between SIGTERM and SIGKILL. Answers
    /// how the box ended: stopped, or already exited when the entrypoint
    /// returned first and the box ended on its own (BOX-038).
    ///
    /// # Errors
    ///
    /// `NotFound` for an id no record names, `InvalidInput` for a box still being
    /// created or already stopped, `ConnectionRefused` while the daemon shuts down, or
    /// the error the stop itself ended on.
    pub async fn stop_box(
        &self,
        id: SessionId,
        force: bool,
    ) -> Result<StopAnswer, BoxManagerError> {
        self.stop_box_answer(id, force, crate::box_actor::STOP_GRACE)
            .await
    }

    /// [`Self::stop_box`] with the grace period `grace`, for a caller that
    /// needs the stop's own ending. A box whose entrypoint returned before
    /// the stop ended it is refused with `InvalidInput`, as a box that is
    /// not running is.
    #[cfg(test)]
    pub(crate) async fn stop_box_with_grace(
        &self,
        id: SessionId,
        force: bool,
        grace: std::time::Duration,
    ) -> Result<boxes::core::record::StopEnding, BoxManagerError> {
        match self.stop_box_answer(id, force, grace).await? {
            StopAnswer::Stopped(ending) => Ok(ending),
            StopAnswer::AlreadyExited(ending) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "session `{}` exited before the stop reached it ({ending:?})",
                    id.as_ref()
                ),
            )),
        }
    }

    /// [`Self::stop_box`] with the grace period `grace`. The `stop` span
    /// records `outcome` as `stopped` or `already_exited`.
    pub(crate) async fn stop_box_answer(
        &self,
        id: SessionId,
        force: bool,
        grace: std::time::Duration,
    ) -> Result<StopAnswer, BoxManagerError> {
        use tracing::Instrument as _;
        let span = tracing::info_span!(
            "stop",
            session_id = %id,
            force,
            outcome = tracing::field::Empty,
        );
        let answer = self
            .stop_box_answer_inner(id, force, grace)
            .instrument(span.clone())
            .await;
        if let Ok(answer) = &answer {
            span.record("outcome", answer.outcome());
        }
        answer
    }

    async fn stop_box_answer_inner(
        &self,
        id: SessionId,
        force: bool,
        grace: std::time::Duration,
    ) -> Result<StopAnswer, BoxManagerError> {
        if self.in_shutdown.is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            ));
        }
        let unknown = || {
            std::io::Error::new(
                NotFound,
                format!(
                    "{} `{}`",
                    minimald_rpc::UNKNOWN_SESSION_ID_LEAD,
                    id.as_ref()
                ),
            )
        };
        let record = self
            .get_record(BoxKeyPredicate::Id(id))
            .await?
            .ok_or_else(unknown)?;
        match record.state() {
            Ok(boxes::core::record::RecordState::Running) => {}
            // #4279: the create is still in flight, and its client finishes
            // it. A stop here would leave that create to bring the box up.
            Ok(
                state @ (boxes::core::record::RecordState::Pending
                | boxes::core::record::RecordState::Materializing),
            ) => {
                tracing::info!(
                    session_id = %id,
                    state = state.name(),
                    "stop refused: the box is still being created"
                );
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    still_being_created_stop_refusal(id),
                ));
            }
            // The box already exited: the stop answers that, as a stop that
            // the entrypoint's return beat does (BOX-038), and `min box
            // stop` says the box was already stopped. A stopped box stays a
            // refusal: the CLI reads that state before it stops.
            Ok(state @ boxes::core::record::RecordState::Exited(_)) => {
                if let Some(answer) = self.ended_while_stopping(id).await {
                    return Ok(answer);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "session `{}` is {}, not running, so there is nothing to stop",
                        id.as_ref(),
                        state.name()
                    ),
                ));
            }
            Ok(state) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "session `{}` is {}, not running, so there is nothing to stop",
                        id.as_ref(),
                        state.name()
                    ),
                ));
            }
            Err(error) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    error.to_string(),
                ));
            }
        }
        #[cfg(test)]
        stop_dispatch_seam::reached(id).await;
        tracing::info!(session_id = %id, force, "stop: dispatching to the session");
        let session = self.get_session(BoxKeyPredicate::Id(id)).await;
        // The entrypoint can return between the read above and here, and
        // its actor then ends the box as `exited` (BOX-038). A handle given
        // out after that is a fresh actor with no host, whose stop would
        // write a second ending over the first. Read the record again, so
        // the box keeps the ending it already has.
        if let Some(answer) = self.ended_while_stopping(id).await {
            return Ok(answer);
        }
        let session = session?.ok_or_else(unknown)?;
        match session.stop_box(force, grace).await {
            Ok(ending) => {
                tracing::info!(
                    session_id = %id,
                    outcome = "stopped",
                    ending = ?ending,
                    "stop: the stop ended the box"
                );
                Ok(StopAnswer::Stopped(ending))
            }
            // The actor ended before it took the stop: an earlier stop of
            // the same box, or the entrypoint's own return, ended it. The
            // record then says how the box ended, and that is this stop's
            // answer too.
            Err(error) => match self.ended_while_stopping(id).await {
                Some(answer) => Ok(answer),
                None => Err(error),
            },
        }
    }

    /// The answer for a stop of `id` when the record says the box already
    /// ended, as it does when another stop or the entrypoint's return
    /// (BOX-038) ended it first. `None` while the box still runs, or when
    /// the record cannot be read.
    async fn ended_while_stopping(&self, id: SessionId) -> Option<StopAnswer> {
        let record = self.get_record(BoxKeyPredicate::Id(id)).await.ok()??;
        let answer = match record.state().ok()? {
            boxes::core::record::RecordState::Stopped(ending) => StopAnswer::Stopped(ending),
            boxes::core::record::RecordState::Exited(ending) => StopAnswer::AlreadyExited(ending),
            _ => return None,
        };
        let state = answer.state();
        match answer {
            StopAnswer::Stopped(ending) => tracing::info!(
                session_id = %id,
                outcome = answer.outcome(),
                ending = ?ending,
                "stop: an earlier stop ended the box; answering with its ending"
            ),
            StopAnswer::AlreadyExited(ending) => tracing::info!(
                session_id = %id,
                outcome = answer.outcome(),
                ending = ?ending,
                exit_code = state.exit_code(),
                "stop: the box already exited before the stop reached it; answering with its exit"
            ),
        }
        Some(answer)
    }

    /// Resumes the stopped or exited box `id` with no client attached
    /// (BOX-030, BCLI-007). Answers whether the box resumed: `false` for a
    /// box that was running already.
    ///
    /// # Errors
    ///
    /// [`crate::box_actor::AttachError::ResumeRefused`] when a check
    /// refused the resume and left the box as it was. `LoadoutFailed` with
    /// `NotFound` for an id no record names, or `ConnectionRefused` while
    /// the daemon shuts down. The start's error when the start failed.
    pub(crate) async fn resume_detached(
        &self,
        id: SessionId,
    ) -> Result<bool, crate::box_actor::AttachError> {
        use crate::box_actor::AttachError;

        if self.in_shutdown.is_cancelled() {
            return Err(AttachError::LoadoutFailed(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            )));
        }
        let unknown = || {
            AttachError::LoadoutFailed(std::io::Error::new(
                NotFound,
                format!(
                    "{} `{}`",
                    minimald_rpc::UNKNOWN_SESSION_ID_LEAD,
                    id.as_ref()
                ),
            ))
        };
        let record = self
            .get_record(BoxKeyPredicate::Id(id))
            .await
            .map_err(AttachError::LoadoutFailed)?
            .ok_or_else(unknown)?;
        // The user the box's processes run as, as a host launched with no
        // client takes it.
        let username = record.username.clone().unwrap_or_else(|| "user".into());
        tracing::info!(box_id = %id, "resume: dispatching a detached resume to the box");
        let box_handle = self
            .get_session(BoxKeyPredicate::Id(id))
            .await
            .map_err(AttachError::LoadoutFailed)?
            .ok_or_else(unknown)?;
        box_handle.resume_detached(username).await
    }

    /// Restarts the box `id` (BOX-176), with the daemon's grace period
    /// between SIGTERM and SIGKILL when the box runs. Answers whether the
    /// box was running.
    ///
    /// # Errors
    ///
    /// [`RestartError::Refused`] when a check refused the restart and left
    /// the box as it was. [`RestartError::Failed`] with `NotFound` for an id
    /// no record names, `ConnectionRefused` while the daemon shuts down, or
    /// the error the start ended on, which leaves the box `stopped`.
    pub(crate) async fn restart_box(&self, id: SessionId) -> Result<bool, RestartError> {
        self.restart_box_with_grace(id, crate::box_actor::STOP_GRACE)
            .await
    }

    /// [`Self::restart_box`] with the grace period `grace`. The restart
    /// resolves the box and hands it to the box's actor, which runs the
    /// checks, the stop and the start in its message loop.
    pub(crate) async fn restart_box_with_grace(
        &self,
        id: SessionId,
        grace: std::time::Duration,
    ) -> Result<bool, RestartError> {
        if self.in_shutdown.is_cancelled() {
            return Err(RestartError::Failed(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            )));
        }
        let unknown = || {
            RestartError::Failed(std::io::Error::new(
                NotFound,
                format!(
                    "{} `{}`",
                    minimald_rpc::UNKNOWN_SESSION_ID_LEAD,
                    id.as_ref()
                ),
            ))
        };
        let record = self
            .get_record(BoxKeyPredicate::Id(id))
            .await
            .map_err(RestartError::Failed)?
            .ok_or_else(unknown)?;
        // The user the box's processes run as, as a host launched with no
        // client takes it.
        let username = record.username.clone().unwrap_or_else(|| "user".into());
        tracing::info!(session_id = %id, "restart: dispatching to the session");
        let session = self
            .get_session(BoxKeyPredicate::Id(id))
            .await
            .map_err(RestartError::Failed)?
            .ok_or_else(unknown)?;
        session.restart_box(username, grace).await
    }

    /// The state and directories of the box `id` when the box is stopped
    /// or exited, read from the store with no actor started (BOX-017).
    /// Answers `None` for an id no record names, for a box being torn
    /// down, and for a box that is not ended: that box has, or can get,
    /// an actor through [`Self::get_session`].
    ///
    /// # Errors
    ///
    /// A store error, or `InvalidData` for a record whose state this
    /// build cannot read.
    pub(crate) async fn ended_box(
        &self,
        id: SessionId,
    ) -> Result<Option<EndedBox>, BoxManagerError> {
        // One manager message reads the record and the object, so a delete
        // cannot start between the two reads.
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::EndedSource(id, send))
            .await;
        let Some((record, object)) = recv
            .await
            .expect("corresponding sessions manager is dead")?
        else {
            return Ok(None);
        };
        let state = record
            .state()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        if !matches!(
            state,
            boxes::core::record::RecordState::Stopped(_)
                | boxes::core::record::RecordState::Exited(_)
        ) {
            return Ok(None);
        }
        // The object is the store's object for the record, with no actor
        // behind it. Its directories are the box's retained files.
        use boxes::store::BoxObject as _;
        Ok(Some(EndedBox {
            state,
            paths: crate::box_actor::BoxPaths {
                working: object.workspace_path(),
                cache: object.cache_path(),
                home: object.home_path(),
                patches: object.patches_path(),
                hooks: object.hooks_path(),
            },
        }))
    }
}

/// The test seam for a stop that the entrypoint's return races (BOX-038):
/// a test pauses the stop of one box after it read the record as running
/// and before it reaches the box's actor. Keyed by box id, so tests running
/// beside each other never pause each other's stops.
#[cfg(test)]
pub(crate) mod stop_dispatch_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use boxes::SessionId;
    use tokio::sync::oneshot;

    type Pause = (oneshot::Sender<()>, oneshot::Receiver<()>);

    static PAUSED: Mutex<Option<HashMap<SessionId, Pause>>> = Mutex::new(None);

    /// Pauses the next stop of `id` at its dispatch. Answers a receiver
    /// that fires when the stop reaches the pause, and the sender that
    /// releases it.
    pub(crate) fn pause(id: SessionId) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (reached_tx, reached_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        PAUSED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, (reached_tx, release_rx));
        (reached_rx, release_tx)
    }

    /// Waits here when a test paused the stop of `id`.
    pub(super) async fn reached(id: SessionId) {
        let paused = PAUSED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .and_then(|p| p.remove(&id));
        if let Some((reached, release)) = paused {
            let _ = reached.send(());
            let _ = release.await;
        }
    }
}

/// How a stop of a running box ended (BOX-013, BOX-038).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopAnswer {
    /// The stop ended the box, or an earlier stop of it did.
    Stopped(boxes::core::record::StopEnding),
    /// The entrypoint returned before the stop could end the box, and the
    /// box ended on its own: the record keeps that ending.
    AlreadyExited(boxes::core::record::ExitEnding),
}

impl StopAnswer {
    /// The record state this answer reports.
    #[must_use]
    pub const fn state(&self) -> boxes::core::record::RecordState {
        match *self {
            Self::Stopped(ending) => boxes::core::record::RecordState::Stopped(ending),
            Self::AlreadyExited(ending) => boxes::core::record::RecordState::Exited(ending),
        }
    }

    /// The `outcome` the stop span and the daemon log record.
    #[must_use]
    pub const fn outcome(&self) -> &'static str {
        match self {
            Self::Stopped(_) => "stopped",
            Self::AlreadyExited(_) => "already_exited",
        }
    }
}

/// A stopped or exited box, as [`BoxManagerHandle::ended_box`] reads it
/// from the store.
#[derive(Debug)]
pub(crate) struct EndedBox {
    /// How the box ended.
    pub state: boxes::core::record::RecordState,
    /// The box's retained directories.
    pub paths: crate::box_actor::BoxPaths,
}

/// Per-session deadline for the host probes this manager makes — the
/// attributes [`ManagerMessage::List`] reports, and the screen snapshot
/// [`ManagerMessage::GetScreen`] answers with.
///
/// A probe crosses two more actor mailboxes — the session actor, then its
/// host — either of which can legitimately be mid-operation. The manager's
/// mainloop is serial and is the single entry point for *every* session RPC,
/// so it must never wait on one of them without a bound: a session that could
/// not answer once wedged `min ls`, `min session ...` and even `Shutdown`
/// daemon-wide until the daemon was killed. A session that misses the
/// deadline reports no `attrs` / no screen, which is what a session with no
/// running host already reports.
///
/// Aliases the session actor's bound on the same probes rather than picking
/// its own number, so the two hops cannot drift apart.
const HOST_PROBE_TIMEOUT: std::time::Duration = crate::box_actor::HOST_PROBE_TIMEOUT;

impl BoxManager {
    /// The async task which handles interactions with the
    /// manager.
    async fn mainloop(mut self) {
        while let Some((msg, caller)) = self.receiver.recv().await {
            // One span per message, opened now and a child of the sender's
            // ids (see `traced::Receiver::recv`): a message that holds the
            // loop (an inline await on a busy actor) shows as a long span
            // here, and every caller queued behind it waits for its end.
            let span = tracing::info_span!(
                parent: None,
                "sessions.manager.message",
                kind = msg.kind(),
                queued_behind = self.receiver.len(),
                trace_id = tracing::field::Empty,
                span_id = tracing::field::Empty,
                parent_span_id = tracing::field::Empty,
            );
            crate::exec::adopt_trace(&span, caller);
            tracing::Instrument::instrument(self.handle_message(msg), span).await;
        }
    }

    /// Resolves the predicate to a live session actor, spawning one from the
    /// on-disk record if the session is known but not running. Shared by
    /// every manager operation that needs a session actor.
    ///
    /// The store is consulted *before* the running map so a session mid-
    /// self-teardown (its actor deleted the record but hasn't been evicted
    /// yet) resolves to `None` rather than a dying handle. Record status
    /// doesn't gate resolution: the actor's state machine decides which
    /// operations are valid, including for a `Pending` record brought up
    /// without its (in-memory only, so long-gone) compose state — such a
    /// session resolves to an unconfigured `Draft` that can be re-configured
    /// or aborted, rather than to an unreachable record.
    async fn resolve_session(
        &mut self,
        pred: BoxKeyPredicate,
    ) -> Result<Option<BoxHandle>, BoxManagerError> {
        if self.in_shutdown.is_cancelled() {
            return Err(BoxManagerError::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            ));
        }
        let Some(handle) = self.store.find(pred.into()).await? else {
            return Ok(None);
        };
        let session_id = *handle.id();
        // Being torn down: the record outlives the actor by the length of
        // its teardown task, and a session in that window is gone, not idle.
        // Checked before `running`: a cleanup destroy leaves its actor there
        // while the actor decides (it may keep the session), and a handle
        // given out meanwhile would queue behind that destroy, against a
        // session the system may have ended by the time it is served.
        if self
            .tearing_down
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&session_id)
        {
            return Ok(None);
        }
        if let Some(h) = self.running.get(&session_id) {
            return Ok(Some(h.clone()));
        }
        // Not running, start it! The find above is an await, so a teardown
        // can delete the record and leave the tearing-down set before the
        // check that follows it; the actor then fails to read a record that
        // is gone, and that is "no such session" to the caller, not an error.
        let h = match BoxActor::run(self.session_config(handle)).await {
            Ok(h) => h,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        self.running.insert(session_id, h.clone());
        Ok(Some(h))
    }

    /// Whether the session that answers to `name` is in the tearing-down
    /// set: `None` when no record answers to it any more (a teardown that
    /// ended since the caller's collision). A store error reads as
    /// `Some(false)`: the caller then reports the plain collision it
    /// already had.
    async fn name_is_being_destroyed(&self, name: &str) -> Option<bool> {
        match self
            .store
            .find(RecordPredicate::Name(name.to_string()))
            .await
        {
            Ok(Some(handle)) => Some(
                self.tearing_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(handle.id()),
            ),
            Ok(None) => None,
            Err(_) => Some(false),
        }
    }

    /// Starts the actor of every `Active` record whose box owns a name
    /// (`HostNet`, `OwnIp`) and has no actor yet.
    ///
    /// A restart no longer relaunches a box whose processes are gone
    /// (BOX-154): [`BoxManager::init`] already set each such record to
    /// `stopped`, so this resume skips it, and the box's next attach resumes
    /// it from its stored spec (BOX-025). What this resume still finds
    /// `Active` is a record whose box is still live, plus a run's box, which
    /// it destroys (NET-131). A session's name is
    /// registered when its actor starts ([`BoxActor::run`]), and a restarted
    /// daemon otherwise starts an actor only when an RPC first names the
    /// session, so until then the name of a session `min ls` lists as active
    /// answers NXDOMAIN and the proxy has no route for it.
    ///
    /// A resumed box with an own address its VM handed it
    /// (`record.box_addresses`) also gets its host launched, detached from
    /// this resume and unattached to any client: the host's launch is what
    /// attaches the box's shuttle, whose lease announcement — a gratuitous
    /// ARP from the box's address, the one frame an idle box sends — marks
    /// the box's host-side row carried (minvmd's `BoxTable::carry`), and
    /// the attach binds its declared ingress forwards — so the box's
    /// published name keeps answering and its ingress binds without waiting
    /// for a client's first exec or attach.
    /// The row a reloaded host registry reinstated awaits this first frame
    /// under its resume bound, which the VM's cold boot must fit inside.
    ///
    /// Resuming through [`BoxActor::run`] keeps one registration path, with
    /// its collision rules and its rule never to wait on the range verdict.
    /// It is idempotent: a session already in `running` is skipped, and a
    /// later RPC that names a resumed session finds its actor there rather
    /// than registering it again.
    ///
    /// A record whose box name is already routed for another session is not
    /// resumed: [`crate::net::dns::HostnameRegistry`] lets the later
    /// registration take the route over, and a restart must not move a name
    /// from one session to another. The check keys on the session id, not
    /// the name — two restored sessions can share one registry name
    /// outright (two unnamed sessions whose project directories share a
    /// basename), the pair the store's name-uniqueness check never sees, as
    /// well as fold to one hostname. That record keeps the lazy path.
    /// A record that cannot be read, or whose actor fails to start, is
    /// logged and skipped, so one bad record costs only its own name.
    #[cfg(target_os = "linux")]
    async fn resume_active_sessions(&mut self) -> Result<usize, BoxManagerError> {
        if self.in_shutdown.is_cancelled() {
            return Ok(0);
        }
        let mut resumed = 0;
        // Oldest session first (the id is a UUIDv7): each resumed box
        // publishes as its actor starts, and a shared-address port goes to
        // the first box publishing it, so this order gives the port to the
        // box created earliest — the box a live hand-over elects (NET-129)
        // — unless a later box bound it before the restart, which takes it
        // back at its own publish (`restore_bound_ports`). The store lists
        // its keys by a random suffix of the id.
        let mut handles = self.store.handles().await?;
        handles.sort_by_key(|handle| *handle.id());
        for handle in handles {
            let session_id = *handle.id();
            // Running, or being torn down (its record outlives its actor by
            // the teardown task's length): either way not one to bring up.
            if self.running.contains_key(&session_id)
                || self
                    .tearing_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(&session_id)
            {
                continue;
            }
            let record = match handle.record().await {
                Ok(record) => record,
                Err(error) => {
                    tracing::warn!(
                        session_id = %session_id,
                        %error,
                        "resume: could not read the session record; its name stays \
                         unregistered until an RPC names the session",
                    );
                    continue;
                }
            };
            // A box that ends with its run dies with it even when the
            // daemon did not (NET-131): the create marked the record, so a
            // daemon death at any point after the create leaves the mark
            // set. Destroying here is the same teardown a finished run's
            // own box-end takes, so the box's `on_destroy` hooks run and
            // its record is removed. The status and network filter below
            // never sees it: a run box can hold any status the run's
            // launch left it in.
            //
            // The actor comes up without registering the box's name, so
            // it never takes over a name another box routes. The hooks
            // run off the manager's message handling: each can take up to
            // its timeout, and daemon startup and every queued RPC must
            // not wait on them. The actor sits in `running` until they
            // end, so an RPC naming the box in that window, such as the
            // surviving run client's `DeleteSession`, reaches this actor
            // rather than bringing up a second one.
            //
            // The interim is deliberate, not an oversight: the
            // architecture's stopped-with-reason flip is BOX-012/BOX-154
            // work owned by gominimal/inbox#731. The stored status enum
            // (`BoxState`) has no `stopped` spelling and `Record`
            // carries no `reason` field yet, so a restart cannot set
            // `stopped` with `reason = "stopped"` here without adding
            // both first. Applying that change on this PR would grow
            // its scope past the run-owned-box reap it ships. Keeping
            // this TODO until the inbox work lands and removes it.
            //
            // TODO(gominimal/inbox#731, BOX-012/BOX-154): this reap of a
            // run's `running` record at restart is an interim against
            // architecture line 495: a restart sets an orphaned `running`
            // record to `stopped` and keeps it (spec 29 BOX-154). BOX-012
            // reaps only `pending` and `materializing`. The flip sets the
            // record to `stopped` and keeps it.
            if record.ends_with_run {
                tracing::info!(
                    session_id = %session_id,
                    session_name = record.name.as_deref().unwrap_or("<anonymous>"),
                    "resume: destroying a run's box instead of resuming it \
                     (its run ended with the daemon)",
                );
                let actor = self.start_box_teardown(session_id, &handle, false).await;
                let manager = self.weak_self.clone();
                crate::traced::spawn_detached(
                    tracing::info_span!(
                        parent: None,
                        "resume_run_owned_teardown",
                        session_id = %session_id
                    ),
                    async move {
                        match Self::finish_box_teardown(actor, handle).await {
                            Ok(hook_failures) => {
                                for failure in hook_failures {
                                    tracing::warn!(
                                        %failure,
                                        "resume: an on_destroy hook of the run-owned \
                                         box failed; the box is destroyed anyway",
                                    );
                                }
                                // A manager-initiated teardown does not
                                // evict itself.
                                if let Some(manager) = manager.upgrade() {
                                    manager.evict(session_id).await;
                                }
                            }
                            // The destroy ended the actor, but its record
                            // is still on disk. The closed actor stays in
                            // `running`, so a later `DeleteSession` reaches
                            // it, its destroy answers `Ok` with no hooks
                            // run, and the fallback record delete removes
                            // the record. Evicting here instead makes that
                            // delete bring up a new actor, which runs the
                            // `on_destroy` hooks a second time.
                            //
                            // No retry until one of those two comes: the
                            // run's client may have died with the daemon,
                            // so no delete may ever arrive. That is
                            // deliberate: the next restart reaps the record
                            // through this same path, so the leftover is
                            // bounded by a restart and not retried inside
                            // this run.
                            // Retrying sooner means evicting the closed
                            // actor or spawning a second teardown, and
                            // either lets a later delete bring up a fresh
                            // actor that runs the `on_destroy` hooks a
                            // second time.
                            Err(error) => tracing::warn!(
                                %error,
                                "resume: destroying the run-owned box failed; \
                                 leaving its record for a later delete",
                            ),
                        }
                    },
                );
                continue;
            }
            if !matches!(record.status, boxes::BoxState::Active)
                || !matches!(
                    record.network,
                    boxes::NetworkMode::HostNet | boxes::NetworkMode::OwnIp
                )
            {
                continue;
            }
            let name = crate::box_actor::registry_name(&record);
            if let Some(owner) = self
                .hostnames
                .read()
                .expect("hostname registry lock poisoned")
                .hostname_held_by_another(session_id, &name)
            {
                tracing::warn!(
                    session_id = %session_id,
                    session_name = &name,
                    owner,
                    action = "hostname-collision",
                    "resume: the box name is already routed for another session; \
                     not resuming this one, so the restart does not move the name",
                );
                continue;
            }
            match BoxActor::run(self.session_config(handle)).await {
                Ok(session) => {
                    // An own-address box's host is what carries its shuttle,
                    // and with the shuttle the row's first frame — the lease
                    // announcement its attach sends (`net::switch`), the frame
                    // that stands the reloaded row and binds the declared
                    // ingress. Launched detached from this resume and never
                    // attached to a client, so the next attach or exec finds
                    // it and reuses it, as an exec-minted host is reused.
                    if matches!(record.network, boxes::NetworkMode::OwnIp)
                        && record.box_addresses.is_some()
                    {
                        let session = session.clone();
                        let username = record.username.clone().unwrap_or_else(|| "user".into());
                        crate::traced::spawn_detached(
                            tracing::info_span!(
                                parent: None,
                                "resume_own_ip_host",
                                session_id = %session_id
                            ),
                            async move {
                                if let Err(error) = session.ensure_host(username).await {
                                    tracing::warn!(
                                        %error,
                                        "resume: could not launch the own-address \
                                         box's host; its ingress binds at its \
                                         first exec or attach",
                                    );
                                }
                            },
                        );
                    }
                    self.running.insert(session_id, session);
                    resumed += 1;
                }
                Err(error) => tracing::warn!(
                    session_id = %session_id,
                    session_name = &name,
                    %error,
                    "resume: could not start the session's actor; its name stays \
                     unregistered until an RPC names the session",
                ),
            }
        }
        if resumed > 0 {
            tracing::info!(resumed, "resumed active sessions so their names route");
        }
        Ok(resumed)
    }

    /// The running box other than `id` whose name is `name` (BOX-025): the
    /// name its route answers to, as [`crate::box_actor::registry_name`]
    /// gives it, compared without ASCII case as hostnames are. Answers that
    /// box's name and id, or `None`. A box being torn down holds no name. A
    /// record that cannot be read can belong to a running box that holds the
    /// name, so it fails the check, and the resume is refused.
    async fn running_name_holder(
        &self,
        id: SessionId,
        name: &str,
    ) -> Result<Option<NameHolder>, BoxManagerError> {
        let tearing_down = self
            .tearing_down
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for handle in self.store.handles().await? {
            let other = *handle.id();
            if other == id || tearing_down.contains(&other) {
                continue;
            }
            let record = match handle.record().await {
                Ok(record) => record,
                // A record removed since the listing belongs to no box.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    tracing::warn!(
                        session_id = %other,
                        %error,
                        "resume: could not read a record while checking the name",
                    );
                    return Err(std::io::Error::new(
                        error.kind(),
                        format!(
                            "The record of session `{other}` cannot be read, so its name is \
                             not known: {error}."
                        ),
                    ));
                }
            };
            if matches!(
                record.state(),
                Ok(boxes::core::record::RecordState::Running)
            ) {
                let held = crate::box_actor::registry_name(&record);
                if held.eq_ignore_ascii_case(name) {
                    return Ok(Some(NameHolder {
                        name: held,
                        id: other,
                        resuming: false,
                    }));
                }
            }
        }
        Ok(None)
    }

    /// [`Self::running_name_holder`], then the claims of the resumes in
    /// flight (BOX-025). When neither holds `name`, `id` claims it. The
    /// manager loop runs one message at a time, so of two checks for one
    /// name, the later one sees the claim of the earlier one.
    async fn claim_name(
        &mut self,
        id: SessionId,
        name: String,
    ) -> Result<Option<NameHolder>, BoxManagerError> {
        // A box that a removal tears down does not start again: the
        // removal's destroy can be queued behind the attach that resumes
        // it, and it then destroys a box that is running.
        let removing = self
            .tearing_down
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&id);
        if removing {
            tracing::info!(
                session_id = %id,
                "resume: the box is being removed; it is not started"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                format!(
                    "Box `{}` is being removed, so it was not started.",
                    id.as_ref()
                ),
            ));
        }
        if let Some(holder) = self.running_name_holder(id, &name).await? {
            return Ok(Some(holder));
        }
        let claimed = self
            .name_claims
            .iter()
            .find(|(other, held)| **other != id && held.eq_ignore_ascii_case(&name));
        if let Some((other, held)) = claimed {
            return Ok(Some(NameHolder {
                name: held.clone(),
                id: *other,
                resuming: true,
            }));
        }
        self.name_claims.insert(id, name);
        Ok(None)
    }

    /// The manager's half of a teardown: the box's actor in `running`, or one
    /// brought up from its record and put in `running`. The actor stays there
    /// until its caller removes or evicts it once the teardown ends, so an
    /// RPC naming the box meanwhile reaches the same actor; its mailbox is
    /// closed after the destroy, so a second destroy answers `Ok` with no
    /// hooks run. `None` when the actor refuses to come up, and the record is
    /// then removed without its hooks. `registers_name` is the bring-up's
    /// [`BoxActorConfig::registers_name`]: `false` for the resume's
    /// teardown, whose actor must not take over another box's name.
    async fn start_box_teardown(
        &mut self,
        id: SessionId,
        handle: &BoxRecordHandle,
        registers_name: bool,
    ) -> Option<BoxHandle> {
        if let Some(hnd) = self.running.get(&id) {
            return Some(hnd.clone());
        }
        let mut config = self.session_config(handle.clone());
        config.registers_name = registers_name;
        match BoxActor::run(config).await {
            Ok(hnd) => {
                self.running.insert(id, hnd.clone());
                Some(hnd)
            }
            // A record the actor refuses to come up on — a
            // restart-orphaned `Materializing` one is the known case —
            // must still be destroyable, so fall through to deleting it
            // directly. A box that cannot be torn down is worse than one
            // torn down without its hooks.
            Err(e) => {
                tracing::warn!(
                    session_id = %id,
                    error = %e,
                    "could not start the session to run its destroy hooks; \
                     removing its record without them",
                );
                None
            }
        }
    }

    /// The half of a teardown that waits on the box's `on_destroy` hooks.
    /// It holds nothing of the manager's, so the resume can run it off the
    /// manager's own message handling. Answers the hook failures.
    async fn finish_box_teardown(
        actor: Option<BoxHandle>,
        handle: BoxRecordHandle,
    ) -> Result<Vec<String>, BoxManagerError> {
        match actor {
            Some(hnd) => {
                let hook_failures = hnd.destroy().await?;
                // Belt-and-braces: a dead actor (self-terminated but not
                // yet evicted) reads as `Ok` above, and may have died
                // *without* deleting its record (its own delete failed).
                // Remove any leftover; `NotFound` is the normal
                // already-deleted case.
                if let Err(e) = handle.delete().await
                    && e.kind() != NotFound
                {
                    return Err(e);
                }
                Ok(hook_failures)
            }
            None => {
                handle.delete().await?;
                Ok(Vec::new())
            }
        }
    }

    /// The spawn-time config for a session actor backing `record`. The one
    /// place the daemon-scoped dependencies are gathered, so the create and
    /// bring-up-from-disk paths can't hand their actors different worlds.
    fn session_config(&self, record: BoxRecordHandle) -> BoxActorConfig {
        BoxActorConfig {
            minimal_state_dir: self.minimal_state_dir.clone(),
            minimal_cache_dir: self.minimal_cache_dir.clone(),
            daemon_ctx: Arc::clone(&self.daemon_ctx),
            record,
            net_switch: Arc::clone(&self.net_switch),
            manager: self.weak_self.clone(),
            deny_all_opt_out: self.deny_all_opt_out,
            creator: None,
            registers_name: true,
            #[cfg(target_os = "linux")]
            hostnames: Arc::clone(&self.hostnames),
            #[cfg(target_os = "linux")]
            loopback: Arc::clone(&self.loopback),
        }
    }

    /// Allocate a session's record and bring its actor up as `Draft`.
    /// Compose is *not* driven from here: the client's `cmd_activate` runs
    /// its own workspace upload (`WorkspaceFilesTarZst`) after the
    /// returned id, then sends a separate `ConfigureLoadout` RPC that the
    /// actor handles to compose the loadout and promote itself to
    /// `Active`. That split is load-bearing — the compose reads the
    /// project mfile off the daemon-side workspace, which is only
    /// populated once the upload has landed.
    ///
    /// If the actor can't be spawned the record is rolled back — the caller
    /// never received an id, so nothing else could ever reach the session to
    /// abort it, and a `Pending` record left parked would hold its name
    /// hostage.
    #[tracing::instrument(
        level = "info",
        name = "box.create",
        skip_all,
        fields(
            box_id = tracing::field::Empty,
            box_type = tracing::field::Empty,
            parent = tracing::field::Empty,
            spec_bytes = tracing::field::Empty,
            name_given = tracing::field::Empty,
            name = tracing::field::Empty,
            // BOX-140: the identity the box runs under.
            identity = IDENTITY_MODE_NONE,
            fresh,
            // BOX-160: the admission refusal, when the create is refused.
            refusal = tracing::field::Empty,
            // BOX-071: the client's and the daemon's projection digests.
            client_projection_digest = tracing::field::Empty,
            daemon_projection_digest = tracing::field::Empty,
            // BOX-073: the host is not enrolled, so no policy is evaluated
            // against the projection.
            policy = PROJECTION_POLICY_NONE,
        )
    )]
    async fn create_session(
        &mut self,
        mut config: minimald_rpc::BoxConfig,
        spec: Option<serde_json_lenient::Value>,
        fresh: bool,
        username: Option<String>,
        creator: Option<std::sync::Weak<()>>,
    ) -> Result<
        (
            SessionId,
            crate::box_runtime::HostIpEnforcementFact,
            CreatedName,
        ),
        BoxManagerError,
    > {
        if self.in_shutdown.is_cancelled() {
            return Err(BoxManagerError::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            ));
        }
        // BOX-216: a project name that is not a DNS label is refused before
        // any name is derived, and before anything is allocated.
        if let Some(refusal) = ProjectNameRefusal::of(&config) {
            tracing::info!(
                project_name = %refusal.value,
                exit_code = ProjectNameRefusal::EXIT_CODE,
                "create refused: the project name is not a DNS label"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                refusal,
            ));
        }
        // NET-079: a host that decides per box refuses a host-address
        // declaration naming rules its classifier cannot enforce — a denied
        // range, a narrowing allow list — and refuses it here, before
        // anything is allocated: no record, no id, no name held, no actor
        // spawned. The host's state is the daemon's one node fact, as
        // [`create_host_ip_fact`] returns it: the stored fact, except that
        // a host-address create re-reads the host when the stored fact says
        // the start-up probe could not read the table. The gate asks the
        // same `can_decide_per_box` the launch that follows re-reads for
        // its own gate; a host that cannot decide per box answers `false`
        // and the create falls through to the exception whole — the box is
        // created, runs unenforced and is recorded as such, never refused
        // on this ground. Own-address boxes are untouched here: their
        // declarations are enforced on the address the box holds, so the
        // gate is the host-address mode's alone.
        let host_ip_fact = create_host_ip_fact(
            config.network,
            config
                .name
                .as_deref()
                .unwrap_or(crate::rpc::ANONYMOUS_SESSION),
        )
        .await;
        if let Some(rules) = crate::net::classifier::refuses_unenforceable_declaration(
            config.network,
            host_ip_fact.can_decide_per_box(),
            config.policy.egress.as_ref(),
        ) {
            let refusal = crate::net::classifier::unenforceable_declaration_refusal(&rules);
            REFUSED_UNENFORCEABLE_CREATES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tracing::info!(
                session_name = config.name.as_deref().unwrap_or(crate::rpc::ANONYMOUS_SESSION),
                network_mode = %config.network.word(),
                host_ip_enforcement = %minimald_rpc::HostIpEnforcement::PerBox.machine_str(),
                refused_unenforceable_creates = refused_unenforceable_creates(),
                refusal = %refusal,
                "refused a create whose host-address declaration names rules \
                 this host's classifier cannot enforce"
            );
            return Err(refusal);
        }
        // BOX-211: the box takes the request's name, else the name derived
        // from its project and entry. The span keeps the name the request gave, so a refusal
        // reads against what the client asked for.
        let span = tracing::Span::current();
        span.record(
            "name_given",
            config
                .name
                .as_deref()
                .unwrap_or(crate::rpc::ANONYMOUS_SESSION),
        );
        let (base, source) = creation_name(&config, spec.as_ref());
        // BOX-007: a requested name is a written name. One that breaks a
        // naming rule refuses the create with exit 2, before any name is
        // assigned and before any record is read. A fresh instance's name
        // is `<base>-<n>`, which nobody wrote: `min task run` sends an
        // interactive task's entry name this way. Only a base that is not
        // one DNS label refuses it. A reserved or box-id-form base takes a
        // number, as any name the form rule excludes does.
        if source == NameSource::Request
            && let Err(refusal) = boxes::box_name::check_written_name(&base)
            && (!fresh || refusal.rule == boxes::box_name::NameRule::NotDnsLabel)
        {
            tracing::info!(
                rule = refusal.rule.word(),
                exit_code = refusal.exit_code(),
                fresh,
                "refused a create: the requested name breaks a naming rule"
            );
            return Err(refusal.into());
        }
        // The record keeps where its name came from, the project name and
        // the entry, stamped here from the request and the spec. Nothing the
        // box itself runs writes them.
        let naming = RecordNaming::of(&config, spec.as_ref(), source);
        // BEP-082: a fresh instance and a derived-name create registered
        // under a creation key, and only a key for their own base counts.
        // A derived name's base is its first candidate: the store can give
        // the box `<base>-<n>` after the mint. See `host_ip_mint_name`.
        let key_base = (fresh || source == NameSource::Derived).then(|| base.clone());
        // A derived name goes to the store, which walks its candidates
        // against every retained record and files the record in one step.
        // Until then the box carries the first candidate.
        let derived =
            (source == NameSource::Derived).then(|| derived_name_of(&config, spec.as_ref()));
        let name = match base {
            base if fresh && derived.is_none() => {
                let retained = self.retained_names().await?;
                let retained_names = retained.iter().map(String::as_str);
                let (name, n) = fresh_instance_name(&base, retained_names);
                tracing::info!(
                    base = %base,
                    name = %name,
                    suffix = n,
                    retained = retained.len(),
                    "named a fresh box with the smallest suffix no retained record uses"
                );
                Some(name)
            }
            name => Some(name),
        };
        if config.name != name {
            tracing::info!(
                name_given = ?config.name,
                name = ?name,
                source = source.word(),
                "named the box from its project and entry"
            );
        }
        span.record(
            "name",
            name.as_deref().unwrap_or(crate::rpc::ANONYMOUS_SESSION),
        );
        config.name = name;
        // BOX-076: the sections the daemon carries but does not enforce,
        // read before the spec becomes its stored bytes.
        let unenforced = spec.as_ref().map(unenforced_sections).unwrap_or_default();
        // BOX-068, BOX-179: the hooks the stored spec keeps, each with its
        // declarer, counted for the log line that stores the spec.
        let stored_hooks = spec.as_ref().and_then(stored_hook_count);
        // BOX-081: no identity plane is configured on this host, so a
        // brokered secret is refused unless a node-local proxy serves the
        // box and the secret is a GitHub grant. The refusal comes before the record exists, so it leaves no
        // record, id or name behind. A certificate that is not one
        // well-formed block does not count as the proxy's.
        // Where this daemon can read the proxy's published identity, the
        // certificate must also be that identity's root. An identity file
        // that is there but unusable counts no certificate as the root.
        let published = match config.root_certificate {
            Some(_) => published_root_certificate(self.bep_identity.as_deref()),
            None => PublishedRoot::Absent,
        };
        let proxy_serves = proxy_root_certificate(config.root_certificate.as_deref(), &published);
        if config.root_certificate.is_some() && !proxy_serves {
            tracing::info!(
                session_name = config
                    .name
                    .as_deref()
                    .unwrap_or(crate::rpc::ANONYMOUS_SESSION),
                published_identity = published.label(),
                "the create carries a root certificate that is not one well-formed \
                 certificate block, or not the root in the proxy's published identity, \
                 so no node-local proxy counts as serving the box"
            );
        }
        if let Some((refusal, grants)) = spec
            .as_ref()
            .and_then(|spec| unenrolled_broker_refusal(spec, proxy_serves))
        {
            tracing::info!(
                session_name = config.name.as_deref().unwrap_or(crate::rpc::ANONYMOUS_SESSION),
                identity = IDENTITY_MODE_NONE,
                secrets = ?grants,
                code = boxes::core::bep::GATEHOUSE_UNENROLLED_NODE,
                exit_code = refusal.exit_code(),
                proxy_serves,
                "refused a create: the spec carries a brokered secret that nothing on this \
                 host serves, and no identity plane is configured"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                refusal,
            ));
        }
        // A client never sets `infrastructure_cas`, and every `trusted_cas`
        // item must be one CA certificate in canonical PEM, within its
        // validity, whatever the client checked. The refusal comes before
        // the record exists, so it leaves nothing.
        if let Some(refusal) = spec
            .as_ref()
            .and_then(|spec| TrustedCaRefusal::of(spec, unix_now()))
            .or_else(|| TrustedCaRefusal::of_host(&config.host_trusted_cas, unix_now()))
        {
            span.record("refusal", tracing::field::display(&refusal));
            tracing::info!(
                session_name = config
                    .name
                    .as_deref()
                    .unwrap_or(crate::rpc::ANONYMOUS_SESSION),
                refusal = %refusal,
                "refused a create: the box spec carries CAs the daemon does not take"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                refusal,
            ));
        }
        // BOX-160: the daemon re-checks the spec against its root's
        // constraints at admission, whatever the client checked. The
        // refusal comes before the record exists, so it leaves nothing.
        // A spec with no `box.type` is checked as the type the creating
        // verb stamps for it, so leaving the type out skips nothing. The
        // verb's type is never an admission rule of its own.
        let verb_type = match config.creating_verb {
            minimald_rpc::CreatingVerb::Session => boxes::SESSION_BOX_TYPE,
            minimald_rpc::CreatingVerb::Task => boxes::TASK_BOX_TYPE,
        };
        let session_name = config
            .name
            .as_deref()
            .unwrap_or(crate::rpc::ANONYMOUS_SESSION);
        match spec
            .as_ref()
            .map(|spec| root_constraint_refusal(spec, verb_type))
        {
            Some(Err(AdmissionRootRefusal::Constraint(refusal))) => {
                span.record("refusal", tracing::field::display(&refusal));
                tracing::info!(
                    session_name,
                    box_type = %refusal.box_type,
                    root = %refusal.root,
                    key = %refusal.key,
                    value = %refusal.value,
                    exit_code = refusal.exit_code(),
                    "refused a create: the box spec carries a value its type's built-in root excludes"
                );
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    refusal,
                ));
            }
            Some(Err(AdmissionRootRefusal::UnknownRoot(refusal))) => {
                span.record("refusal", tracing::field::display(&refusal));
                tracing::info!(
                    session_name,
                    key = refusal.key,
                    value = %refusal.value,
                    exit_code = refusal.exit_code(),
                    builtin_type = refusal.builtin_type,
                    "refused a create: the box spec does not name its type's built-in root"
                );
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    refusal,
                ));
            }
            Some(Ok(())) | None => {}
        }
        // BOX-063: the daemon refuses a root this release does not create
        // boxes of, whatever the client checked.
        if let Some(refusal) = spec
            .as_ref()
            .and_then(|spec| unsupported_root_refusal(spec, verb_type))
        {
            span.record("refusal", tracing::field::display(&refusal));
            tracing::info!(
                session_name,
                box_type = %refusal.box_type,
                root = refusal.root,
                exit_code = refusal.exit_code(),
                "refused a create: the box spec's type is built on a root this release does not create"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                refusal,
            ));
        }
        // BOX-001: a start creates a box with a terminal that runs no
        // command, and a run a box with no terminal that runs a command
        // until it completes. The check reads the spec's attributes, so
        // it holds for every type, before the record exists.
        if let Some(refusal) = spec
            .as_ref()
            .and_then(|spec| verb_attribute_refusal(spec, config.creating_verb, verb_type))
        {
            span.record("refusal", tracing::field::display(&refusal));
            tracing::info!(
                session_name,
                verb = ?config.creating_verb,
                mismatch = ?refusal.mismatch,
                exit_code = refusal.exit_code(),
                "refused a create: the box spec's attributes do not fit the creating verb"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                refusal,
            ));
        }
        // BOX-071: the daemon recomputes the projection digest from the
        // spec it received, and the record stores it beside the client's.
        // The daemon's key is its own: a client that sends it has it
        // dropped.
        config
            .attrs
            .remove(minimald_rpc::DAEMON_PROJECTION_DIGEST_ATTR);
        let digests = projection_digests(&config, spec.as_ref(), verb_type);
        // A client value that is not a digest in form is not stored. A
        // client digest is stored only beside a daemon digest: with no
        // spec, or a spec the daemon cannot project, the record has
        // nothing to compare it with. The log still names it.
        if !matches!(digests.client, ClientDigest::Digest(_)) || digests.daemon.is_none() {
            config
                .attrs
                .remove(minimald_rpc::CLIENT_PROJECTION_DIGEST_ATTR);
        }
        if let Some(daemon) = &digests.daemon {
            config.attrs.insert(
                minimald_rpc::DAEMON_PROJECTION_DIGEST_ATTR.to_owned(),
                daemon.clone(),
            );
        }
        digests.record(&span, session_name);
        // BOX-072: a client that projected the spec to another digest
        // read it otherwise. The refusal comes before the record exists,
        // so it leaves no record, id or name behind.
        if digests.mismatch(spec.is_some()) {
            let refusal = ProjectionDigestRefusal;
            span.record("refusal", "projection digest mismatch");
            tracing::info!(
                session_name,
                client_projection_digest = digests.client_word(),
                daemon_projection_digest = digests.daemon.as_deref().unwrap_or("none"),
                "refused a create: the client's projection digest differs from the daemon's"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                refusal,
            ));
        }
        // BOX-073: this host is not enrolled, so the create evaluates no
        // policy against the projection. The span's `policy` field says so.
        // BOX-068: the spec is checked before the record exists, so a
        // refused spec leaves no record, id or name behind.
        // BOX-001: the record's type is the one the received spec names,
        // such as a project type built on `session` or `task`. A create with
        // no spec, or a spec that names no type, takes the creating verb's
        // type. A client that predates the verb sends none, which reads as
        // the session verb. Admission above refused a spec with no built-in
        // root, so the spec's type always has one.
        let box_type = record_box_type(spec.as_ref(), verb_type);
        // BEP-011: the proxy's interception anchor joins the stored spec's
        // `infrastructure_cas`, after the digest check: the projection
        // never holds it. Every launch of the box reads it from there.
        // A create with no spec keeps the anchor on the record instead.
        let mut spec = spec;
        let mut record_cas = Vec::new();
        match (spec.as_mut(), interception_anchor(&config, proxy_serves)) {
            (Some(spec), Some(anchor)) => {
                add_infrastructure_ca(spec, anchor);
                tracing::debug!(
                    session_name,
                    "added the Box Egress Proxy's root to the stored spec's infrastructure_cas"
                );
            }
            (None, Some(anchor)) => {
                record_cas.push(anchor);
                tracing::debug!(
                    session_name,
                    "kept the Box Egress Proxy's root on the record of a box with no spec"
                );
            }
            (_, None) => {}
        }
        let spec = match spec.as_ref().map(spec_bytes).transpose() {
            Ok(spec) => spec,
            Err(refusal) => {
                tracing::info!(
                    session_name = config.name.as_deref().unwrap_or(crate::rpc::ANONYMOUS_SESSION),
                    refusal = %refusal,
                    "refused the box spec on a create"
                );
                return Err(refusal);
            }
        };
        if let Some(bytes) = &spec {
            tracing::Span::current().record("spec_bytes", bytes.len());
        }
        // BOX-001, BOX-002: a client never names a box's id, so the id the
        // request carries is dropped here. On a VM guest the VM host daemon
        // mints the id and this daemon files the record under it. A box
        // with a row takes the id its registration minted, so the record
        // and the row name one id. On a native host the store mints it.
        let mut config = config;
        let client_box_id = config.box_id.take();
        let switch_address = config.box_addresses.as_ref().map(|a| a.switch_address);
        // BEP-082: a `host_ip` grant box has no row, and its registration
        // minted its id under the box's name. See `host_ip_mint_name`.
        let host_ip_name = host_ip_mint_name(&config, key_base.as_deref());
        let control = crate::box_actor::switch_control_of(&self.net_switch).await;
        let minted = match crate::net::listeners::mint_box_id(
            &control,
            switch_address,
            host_ip_name.clone(),
        )
        .await
        {
            None => None,
            Some(Ok(minted)) => Some(minted),
            Some(Err(error)) => {
                tracing::warn!(
                    session_name = config.name.as_deref().unwrap_or(crate::rpc::ANONYMOUS_SESSION),
                    ?switch_address,
                    %error,
                    "refused a create: the VM host daemon handed no box id"
                );
                // A typed refusal, so the client gets this text as the
                // create's reply and never a closed channel. A refusal
                // names a row the client registered: the client withdraws
                // that row on a failed create and registers a fresh one on
                // the next run, so a re-run gets a new id. A VM that never
                // answered gives no such promise, so that text stops.
                let cause = error.to_string();
                let cause = cause.trim_end_matches('.');
                let next = if error.kind() == std::io::ErrorKind::TimedOut {
                    ""
                } else {
                    " Run the command again."
                };
                return Err(BoxManagerError::other(BoxIdNotMinted(format!(
                    "No session was created. The VM gave the new session no id: {cause}.{next}"
                ))));
            }
        };
        if let Some(minted) = minted {
            tracing::info!(
                box_id = %minted,
                ?switch_address,
                ?host_ip_name,
                box_name = ?config.name,
                client_box_id = ?client_box_id,
                "took the box id the VM host daemon minted; the request's box id is ignored"
            );
        } else if let Some(client_box_id) = client_box_id {
            tracing::info!(
                %client_box_id,
                "ignored the box id the request carried; the store mints the box id"
            );
        }
        // The record's row id is the minted id, and only for a box with a
        // row: a box with no row has no row id.
        config.box_id = minted.filter(|_| switch_address.is_some());
        // BOX-001, BOX-140: no caller reaches this daemon from inside a box
        // (a host with no nesting carries no per-box caller identity), so
        // every box created here has no parent. A parent comes from the
        // creating connection once one can carry that identity, never from
        // the request body.
        let parent = None;
        // BOX-001: the record takes the type read from the spec above.
        let mut record = build_record(
            config,
            username,
            boxes::BoxState::Pending,
            &box_type,
            parent,
        )?;
        record.infrastructure_cas = record_cas;
        naming.stamp(&mut record);
        tracing::Span::current().record("box_type", box_type.as_str());
        let project_root = record.project_root.clone();
        let name = record.name.clone();
        let retry = record.clone();
        let store = self.store.clone();
        let create = |record| {
            let store = store.clone();
            async move {
                match minted {
                    Some(id) => store.create_under(record, id).await,
                    None => store.create(record).await,
                }
            }
        };
        let (handle, created_name) = if let Some(derived) = derived {
            // BOX-163, BOX-211: a derived name is never refused. A taken
            // one gives the smallest free `<name>-<n>`.
            let (handle, assigned) = store.create_derived(record, minted, derived, fresh).await?;
            tracing::Span::current().record("name", assigned.name.as_str());
            if fresh && let Some(n) = assigned.instance {
                tracing::info!(
                    base = ?key_base,
                    name = %assigned.name,
                    suffix = n,
                    "named a fresh box with the smallest suffix no retained record uses"
                );
            }
            let created_name = self.created_name(assigned).await;
            (handle, created_name)
        } else {
            let handle = match create(record).await {
                Ok(handle) => handle,
                // The name may be held by a session whose destroy is still
                // running (its record outlives its actor by the length of the
                // teardown task, a stalled clone's connect timeout at worst):
                // say so, rather than report a plain collision the user cannot
                // see in `min ls`, where that session is no longer listed.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // The teardown runs beside this mainloop, so it can end
                    // between the collision and the re-read: a record gone by
                    // then was a session destroyed meanwhile, and the name is
                    // free now, so take it. Once: a second collision is a
                    // session created meanwhile, which is a plain collision.
                    let Some(name) = name.clone() else {
                        return Err(e);
                    };
                    match self.name_is_being_destroyed(&name).await {
                        Some(true) => {
                            return Err(BoxManagerError::new(
                                std::io::ErrorKind::AlreadyExists,
                                format!(
                                    "a session named `{name}` is still being destroyed; run \
                                 `min session activate --name {name}` again once it is gone"
                                ),
                            ));
                        }
                        None => match create(retry).await {
                            Ok(handle) => handle,
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                return Err(self.held_name_refusal(&name, e).await);
                            }
                            Err(e) => return Err(e),
                        },
                        // BOX-163: a running box holds the name, so the create
                        // is refused, naming the holder, and files nothing.
                        Some(false) => return Err(self.held_name_refusal(&name, e).await),
                    }
                }
                Err(e) => return Err(e),
            };
            let created_name = CreatedName {
                name,
                not_taken: None,
            };
            (handle, created_name)
        };
        let session_id = *handle.id();
        let box_id = session_id;
        let parent_field = parent.map_or_else(|| "none".to_string(), |p: SessionId| p.to_string());
        let span = tracing::Span::current();
        span.record("box_id", tracing::field::display(box_id));
        span.record("parent", parent_field.as_str());
        tracing::info!(
            session_id = %session_id,
            box_id = %box_id,
            box_type = %box_type,
            parent = %parent_field,
            project_root = ?project_root.as_ref().map(paths::HostAbsPath::as_str),
            "filed the box record"
        );

        // BOX-040: the `created` event is the first line of the box's
        // events, written as its record is filed. An event that cannot be
        // written takes the record with it, as a spec that cannot be stored
        // does below: the caller never received the id.
        let object = match handle.object().await {
            Ok(object) => object,
            Err(e) => {
                discard_new_record(handle, "the box record could not be read back").await;
                return Err(e);
            }
        };
        if let Err(e) = write_box_event(&object, BoxEventType::Created, EventData::new()) {
            tracing::warn!(
                session_id = %session_id,
                error = %e,
                "could not write the box's created event; deleting the record"
            );
            discard_new_record(handle, "the created event was not written").await;
            return Err(e);
        }

        // BOX-068: the spec is written beside the record before the actor
        // starts. A spec that cannot be written takes the record with it:
        // the caller never received the id, so nothing else could reach it.
        if let Some(bytes) = &spec {
            let stored = object.store_spec(bytes).map(|()| object.spec_path());
            match stored {
                Ok(path) => {
                    tracing::info!(
                        session_id = %session_id,
                        spec_bytes = bytes.len(),
                        spec_path = %path.as_str(),
                        lifecycle_hooks = ?stored_hooks,
                        "stored the box spec"
                    );
                    // BOX-076: one warning for each unenforced section.
                    // The stored spec keeps the section, and the box is
                    // created.
                    for section in &unenforced {
                        tracing::warn!(
                            session_id = %session_id,
                            section = ?section,
                            "the box spec carries a section this daemon does not \
                             enforce; the box is created without it"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        session_id = %session_id,
                        error = %e,
                        "could not store the box spec; deleting the record"
                    );
                    if let Err(del_err) = handle.delete().await
                        && del_err.kind() != NotFound
                    {
                        tracing::warn!(
                            session_id = %session_id,
                            error = %del_err,
                            "failed to delete the session record after the spec \
                             was not stored; it will linger until it is deleted explicitly",
                        );
                    }
                    return Err(e);
                }
            }
        }

        let mut seed = self.session_config(handle.clone());
        seed.creator = creator;
        match BoxActor::run(seed).await {
            Ok(session) => {
                self.running.insert(session_id, session);
                Ok((session_id, host_ip_fact, created_name))
            }
            // The actor never started, so no one else will delete the
            // record. Best-effort: the spawn error is what the client needs
            // to see, and a leftover `Pending` record is inert — no actor
            // holds it, so it only costs a name until it is deleted.
            Err(e) => {
                if let Err(del_err) = handle.delete().await
                    && del_err.kind() != NotFound
                {
                    tracing::warn!(
                        session_id = %session_id,
                        error = %del_err,
                        "failed to delete the session record after a create \
                         failure; it will linger until it is deleted explicitly",
                    );
                }
                Err(e)
            }
        }
    }

    /// What a create's reply says about the name the store assigned: the
    /// name, and the name not taken with its holder's creator, read back
    /// from the holder's record. A holder gone since, or a record that
    /// cannot be read, is `Unread`, and the reply then hides the holder.
    async fn created_name(&self, assigned: boxes::box_name::DerivedAssignment) -> CreatedName {
        let not_taken = match assigned.not_taken {
            None => None,
            Some((name, reason)) => {
                let holder_creator = match &reason {
                    boxes::box_name::DerivedNameTaken::Held(holder) => {
                        match self.store.find(RecordPredicate::Id(holder.id)).await {
                            Ok(Some(handle)) => match handle.record().await {
                                Ok(record) => match record.username {
                                    Some(user) => HolderCreator::User(user),
                                    None => HolderCreator::NoCreator,
                                },
                                Err(_) => HolderCreator::Unread,
                            },
                            _ => HolderCreator::Unread,
                        }
                    }
                    _ => HolderCreator::Unread,
                };
                Some(NotTakenName {
                    name,
                    reason,
                    holder_creator,
                })
            }
        };
        CreatedName {
            name: Some(assigned.name),
            not_taken,
        }
    }

    /// The name of every retained record on this host, in any state, for
    /// a fresh instance's suffix (BOX-163). A record removed since the
    /// listing is skipped. A record that cannot be read fails the create:
    /// its name can be the suffix this create would take.
    async fn retained_names(&self) -> Result<Vec<String>, BoxManagerError> {
        let mut names = Vec::new();
        for handle in self.store.handles().await? {
            match handle.record().await {
                Ok(record) => names.extend(record.name),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    tracing::warn!(
                        session_id = %handle.id(),
                        %error,
                        "create: could not read a record while picking a fresh name's suffix",
                    );
                    return Err(error);
                }
            }
        }
        Ok(names)
    }

    /// The refusal of a create whose name `name` another box has, in any
    /// state (BOX-007, BOX-163): the running box of the name, else the
    /// latest, with its state and its creator. `store` is the store's own
    /// refusal, answered as it is when the holder is gone by the time this
    /// reads the records.
    async fn held_name_refusal(&self, name: &str, store: std::io::Error) -> BoxManagerError {
        let mut named = Vec::new();
        let mut creators = std::collections::BTreeMap::new();
        if let Ok(handles) = self.store.handles().await {
            for handle in handles {
                let Ok(record) = handle.record().await else {
                    continue;
                };
                if let Some(found) = boxes::box_name::NamedBox::from_record(&record)
                    && found.name.eq_ignore_ascii_case(name)
                {
                    let creator = match record.username {
                        Some(user) => HolderCreator::User(user),
                        None => HolderCreator::NoCreator,
                    };
                    creators.insert(found.id, creator);
                    named.push(found);
                }
            }
        }
        let Some(holder) = boxes::box_name::name_holder(&named, name, None) else {
            tracing::info!(
                name,
                error = %store,
                "refused a create whose name another box has; the holder is gone since"
            );
            return store;
        };
        let refusal = HeldNameRefusal {
            name: name.to_string(),
            holder: holder.id,
            holder_name: holder.name.clone(),
            state: holder.state_word(),
            creator: creators.remove(&holder.id).unwrap_or(HolderCreator::Unread),
        };
        tracing::info!(
            name,
            holder = %refusal.holder,
            holder_name = %refusal.holder_name,
            holder_state = refusal.state,
            exit_code = refusal.exit_code(),
            "refused a create: another box has its name"
        );
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, refusal)
    }

    /// Handles a specific message recieved by the manager.
    async fn handle_message(&mut self, msg: ManagerMessage) {
        match msg {
            // Lists all sessions.
            ManagerMessage::List(r) => {
                let running = &self.running;
                let store = &self.store;
                // A session being torn down is gone here as it is to the
                // resolver: its record outlives its actor only by the length
                // of the teardown task.
                let tearing_down = self
                    .tearing_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                r.handle(async move {
                    let mut records = Vec::with_capacity(32);
                    for handle in store.handles().await? {
                        if tearing_down.contains(handle.id()) {
                            continue;
                        }
                        records.push(handle.record().await?);
                    }
                    // The attrs probes run in parallel and each under
                    // `HOST_PROBE_TIMEOUT`, so one unresponsive session
                    // costs its own `attrs` rather than the mainloop.
                    // Serially they would also cost N deadlines instead of
                    // one, which the mainloop pays on behalf of every
                    // queued RPC.
                    let out =
                        futures::future::join_all(records.into_iter().map(|record| async move {
                            let attrs = match running.get(&record.id) {
                                Some(h) => tokio::time::timeout(HOST_PROBE_TIMEOUT, h.get_attrs())
                                    .await
                                    .unwrap_or(None),
                                None => None,
                            };
                            BoxInfo {
                                id: record.id,
                                name: record.name.clone(),
                                project_path: record.project_path.clone(),
                                status: record.status,
                                attrs,
                            }
                        }))
                        .await;
                    Ok(out)
                })
                .await;
            }
            // Gets every retained record, in any state.
            ManagerMessage::Records(r) => {
                // A record in teardown is gone here, as it is to `List`.
                let tearing_down = self
                    .tearing_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                r.handle(async {
                    let mut records = Vec::new();
                    for handle in self.store.handles().await? {
                        if !tearing_down.contains(handle.id()) {
                            records.push(handle.record().await?);
                        }
                    }
                    Ok::<_, BoxManagerError>(records)
                })
                .await;
            }
            // Gets every retained record, as `Records` does, with whether
            // the box's stored spec gives it a terminal.
            ManagerMessage::Listing(r) => {
                let tearing_down = self
                    .tearing_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                r.handle(async {
                    let mut records = Vec::new();
                    for handle in self.store.handles().await? {
                        if tearing_down.contains(handle.id()) {
                            continue;
                        }
                        let record = handle.record().await?;
                        // A spec that cannot be read leaves the Box Type
                        // to go by, as for a box filed with no spec, so a
                        // session still lists with its terminal.
                        let stored = match handle.object().await.and_then(|o| o.load_spec()) {
                            Ok(stored) => stored,
                            Err(error) => {
                                tracing::warn!(
                                    session_id = %record.id,
                                    %error,
                                    "could not read the box's stored spec; terminal taken from its box type"
                                );
                                None
                            }
                        };
                        let traits = ListedTraits {
                            pty: record_has_pty(&record, stored.as_deref()),
                            lifetime: stored_spec_lifetime(stored.as_deref()),
                            type_root: listed_type_root(&record, stored.as_deref()),
                        };
                        records.push((record, traits));
                    }
                    Ok::<_, BoxManagerError>(records)
                })
                .await;
            }
            // Gets the record for a specific session.
            ManagerMessage::GetRecord(pred, r) => {
                let tearing_down = self
                    .tearing_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                r.handle(async {
                    Ok::<_, BoxManagerError>(match self.store.find(pred.into()).await? {
                        // Gone, as to the listing and the resolver.
                        Some(handle) if tearing_down.contains(handle.id()) => None,
                        Some(handle) => Some(handle.record().await?),
                        None => None,
                    })
                })
                .await;
            }
            ManagerMessage::EventsSource(id, r) => {
                r.handle(async {
                    Ok::<_, BoxManagerError>(
                        match self.store.find(RecordPredicate::Id(id)).await? {
                            Some(handle) => Some(handle.object().await?),
                            None => None,
                        },
                    )
                })
                .await;
            }
            ManagerMessage::EndedSource(id, r) => {
                let tearing_down = self
                    .tearing_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                r.handle(async {
                    Ok::<_, BoxManagerError>(
                        match self.store.find(RecordPredicate::Id(id)).await? {
                            // Gone, as to `GetRecord`: a delete that has
                            // started hands out no paths of the box.
                            Some(handle) if tearing_down.contains(handle.id()) => None,
                            Some(handle) => Some((handle.record().await?, handle.object().await?)),
                            None => None,
                        },
                    )
                })
                .await;
            }
            #[cfg(target_os = "linux")]
            ManagerMessage::ResumeActive(r) => {
                r.handle(self.resume_active_sessions()).await;
            }
            ManagerMessage::RunningNameHolder(id, name, r) => {
                r.handle(self.claim_name(id, name)).await;
            }
            ManagerMessage::ReleaseNameClaim(id) => {
                self.name_claims.remove(&id);
            }
            #[cfg(test)]
            ManagerMessage::RunningCount(r) => {
                let n = self.running.len();
                r.handle(async move { Ok::<_, BoxManagerError>(n) }).await;
            }
            #[cfg(test)]
            ManagerMessage::RunningIds(r) => {
                let ids: Vec<SessionId> = self.running.keys().copied().collect();
                r.handle(async move { Ok::<_, BoxManagerError>(ids) }).await;
            }
            ManagerMessage::GetComposition(pred, r) => {
                let tearing_down = self
                    .tearing_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                r.handle(async {
                    Ok::<_, BoxManagerError>(match self.store.find(pred.into()).await? {
                        // Gone, as to `GetRecord`: one answer per session
                        // across the read RPCs during its teardown.
                        Some(handle) if tearing_down.contains(handle.id()) => None,
                        Some(handle) => handle.load_composition().await?,
                        None => None,
                    })
                })
                .await;
            }
            // Get the session actor for the predicate, starting it
            // if the session is known but not running.
            ManagerMessage::GetSession(pred, r) => {
                r.handle(self.resolve_session(pred)).await;
            }
            #[cfg(target_os = "linux")]
            ManagerMessage::GetRunning(id, r) => {
                let running = self.running.get(&id).cloned();
                r.handle(async move { Ok::<_, BoxManagerError>(running) })
                    .await;
            }
            // Snapshot a running session's screen without starting its
            // actor. A name resolves through the store to its id, then the
            // `running` map answers only for live actors.
            ManagerMessage::GetScreen(pred, r) => {
                // Resolving the predicate to a live actor stays on the
                // mainloop: the store's handlers are all synchronous, so
                // that hop cannot park. The probe does not stay — it
                // crosses the session actor and then its host, either of
                // which can be mid-attach or mid-teardown, and this loop
                // is the single entry point for every session RPC.
                //
                // `min dash` polls this for the focused session on every
                // refresh tick, so leaving it inline meant one wedged host
                // froze `List`, `GetRecord`, `CreateSession` and `Shutdown`
                // daemon-wide — the same failure `List` was just fixed for,
                // reached through `GetSessionScreen` instead.
                let resolved = async {
                    let id = match pred {
                        BoxKeyPredicate::Id(id) => id,
                        BoxKeyPredicate::Name(name) => {
                            match self.store.find(RecordPredicate::Name(name)).await? {
                                Some(handle) => handle.record().await?.id,
                                None => return Ok(None),
                            }
                        }
                    };
                    Ok::<_, BoxManagerError>(self.running.get(&id).cloned())
                }
                .await;
                match resolved {
                    // Spawned *and* bounded: spawning alone would only move
                    // the hang off this loop and onto a task nothing reaps,
                    // leaving the client on an unanswered oneshot.
                    Ok(Some(h)) => {
                        crate::traced::spawn(async move {
                            r.handle(async move {
                                Ok(tokio::time::timeout(HOST_PROBE_TIMEOUT, h.get_screen())
                                    .await
                                    .unwrap_or(None))
                            })
                            .await;
                        });
                    }
                    // Unknown session, or known but not running: answered
                    // here, since neither touches a host.
                    other => r.handle(async move { other.map(|_| None) }).await,
                }
            }
            // Create a session: allocate the record (as `Pending`) and spawn
            // the session actor. Composing the loadout and promoting the
            // record still belong to the actor; the RPC handler drives that
            // step inline against the freshly-spawned actor, so the client
            // sees the composition outcome in the same `CreateSession`
            // response rather than a separate round-trip.
            ManagerMessage::CreateSession(msg) => {
                let CreateSessionMsg {
                    config,
                    username,
                    creator,
                    responder,
                } = *msg;
                let created = self
                    .create_session(config, None, false, username, creator)
                    .await
                    .map(|(id, _, _)| id);
                responder.handle(async move { created }).await;
            }
            ManagerMessage::CreateBox(msg) => {
                let CreateBoxMsg {
                    create:
                        CreateSessionMsg {
                            config,
                            username,
                            creator,
                            responder,
                        },
                    spec,
                    fresh,
                    fact,
                } = *msg;
                let created = self
                    .create_session(config, spec, fresh, username, creator)
                    .await
                    .map(|(id, host_ip_fact, created_name)| {
                        if let Some(fact) = fact {
                            let _ = fact.send((host_ip_fact, created_name));
                        }
                        id
                    });
                responder.handle(async move { created }).await;
            }
            // Deletes a session: see `delete_box`.
            ManagerMessage::DeleteSession(id, only_if_unfinalized, r) => {
                self.destroy_box(id, only_if_unfinalized, r).await;
            }
            // Reaps a stopped or exited box (BOX-019): the state check and
            // the delete's claim run in this one message, so no resume
            // starts between them.
            ManagerMessage::ReapEnded(id, r) => match self.reap_refusal(id).await {
                Ok(None) => self.reap_ended(id, r).await,
                Ok(Some(refusal)) => r.handle(async { Err(refusal) }).await,
                Err(e) => r.handle(async { Err(e) }).await,
            },
            #[cfg(target_os = "linux")]
            ManagerMessage::HandOverName(hand_over, r) => {
                let successor = self.hand_over_reaped_name(hand_over).await;
                r.handle(async move { Ok::<_, BoxManagerError>(successor) })
                    .await;
            }
            ManagerMessage::Shutdown(force, r) => {
                r.handle(async {
                    // Busy sessions (a `Draft` awaiting its verdict, or a
                    // live host) block an unforced shutdown. Idle actors
                    // don't: every created session now has one, so mere
                    // existence can't be the guard or a create-and-
                    // disconnect client would wedge unforced shutdowns
                    // forever.
                    if !force {
                        for hnd in self.running.values() {
                            if hnd.is_busy().await {
                                return Ok(Err(()));
                            }
                        }
                    }

                    self.in_shutdown.cancel();
                    // Stop live sessions. Each actor kills its host and
                    // withdraws its own PTask hostname (R3.5) on the way
                    // down; records — and, with them, the loopback grants
                    // their boxes would resume at — are kept, since shutdown
                    // is not deletion.
                    for hnd in self.running.values() {
                        hnd.stop().await;
                    }
                    self.running.clear();
                    // Teardowns in flight (`DeleteSession` runs them on tasks
                    // of their own) end before the volume is quiesced: a hook
                    // mid-run or a record delete mid-write would otherwise
                    // race the unmount. The wait is as long as the slowest
                    // of them: a claimed actor reaches its `Destroy` only
                    // after the message it is in, so one inside a stalled
                    // package-graph clone holds shutdown for that clone's
                    // connect timeout (minutes on a dropped route), as the
                    // inline destroy used to; its hooks' timeouts come after.
                    // So does a wait for a hook slot: a destroy with hooks
                    // first takes one of the actor's `DESTROY_HOOK_RUNS`, so
                    // with every slot held it waits behind those runs, each
                    // bounded by its own hooks' timeouts. That wait is the
                    // price of the cap, and it ends: no slot is held past
                    // its run.
                    while let Some(joined) = self.teardowns.join_next().await {
                        log_teardown_join(joined);
                    }
                    // Release the cache's held-open alog fd: it lives on the
                    // state volume, and a surviving write-open fd there makes
                    // the post-drain quiesce (R2.1 syncfs + unmount) fail
                    // EBUSY, leaving the ext4 journal dirty on clean stops.
                    self.daemon_ctx.release_cache_read_tracker();
                    #[cfg(target_os = "linux")]
                    // And the answerer's lease book's lock-file fd — the one
                    // descriptor the book holds open, on the same state
                    // volume, for the same quiesce contract. Read-only, so
                    // it holds no journal back on its own, but the contract
                    // is that the stop leaves *no* descriptor of the
                    // daemon's on the volume.
                    self.loopback.close();
                    Ok(Ok(()))
                })
                .await
            }
            // Actor-initiated termination: drop the running entry. The
            // actor already handled its record and hostname; ids are never
            // reused, so a stale evict can't remove a fresh actor.
            ManagerMessage::Evict(id) => {
                self.running.remove(&id);
                // An actor that ended mid-resume holds its claim no more.
                self.name_claims.remove(&id);
            }
        }
    }
}

impl BoxManager {
    /// Deletes a session: tears down its running host and actor (if any),
    /// then removes its on-disk record. With `only_if_unfinalized`, only a
    /// session that has not finished activating (`None` when it was kept).
    ///
    /// The mainloop resolves the record and claims the actor; the teardown
    /// itself runs on a task of its own. Awaiting the actor here held every
    /// queued caller behind it: the reap of a session whose client gave up
    /// on `min session activate` while the actor was inside a stalled
    /// package-graph clone parked `min ls` for the rest of the clone's
    /// connect timeout (70 s in the lab, 710d).
    async fn delete_box(
        &mut self,
        id: SessionId,
        only_if_unfinalized: bool,
        r: Responder<Option<Vec<String>>>,
    ) {
        if self.in_shutdown.is_cancelled() {
            r.handle(async {
                Err(BoxManagerError::new(
                    std::io::ErrorKind::ConnectionRefused,
                    minimald_rpc::SHUTDOWN_REFUSAL,
                ))
            })
            .await;
            return;
        }
        let handle = match self.store.find(RecordPredicate::Id(id)).await {
            Ok(Some(handle)) => handle,
            Ok(None) => {
                r.handle(async {
                    Err(std::io::Error::new(
                        NotFound,
                        format!(
                            "{} `{}`",
                            minimald_rpc::UNKNOWN_SESSION_ID_LEAD,
                            id.as_ref()
                        ),
                    ))
                })
                .await;
                return;
            }
            Err(e) => {
                r.handle(async { Err(e) }).await;
                return;
            }
        };
        // A destroy only for an unfinished session (inbox#690) goes
        // to a live actor unclaimed: the actor decides, after any
        // finalize ahead of it in its mailbox, and evicts itself if
        // it destroys. An idle session has no finalize in flight, so
        // its record answers: a finished one is kept, an unfinished
        // one takes the unconditional path below.
        if only_if_unfinalized {
            let busy = self
                .tearing_down
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&id);
            if busy {
                r.handle(async {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ResourceBusy,
                        format!(
                            "a destroy of session `{}` is already in flight; if the \
                             session is still listed once it ends, destroy it again",
                            id.as_ref()
                        ),
                    ))
                })
                .await;
                return;
            }
            if let Some(hnd) = self.running.get(&id).cloned() {
                // In the tearing-down set until the actor answers, as
                // an unconditional destroy is for its whole teardown:
                // a second destroy is refused rather than queued
                // behind this one (where it would destroy a session
                // this one reports kept), a listing skips the
                // session rather than reading a record the actor may
                // be deleting, and a resolve finds nothing (the actor
                // stays in `running`, unclaimed, since the session
                // may be kept; the set is what hides it). A kept
                // session leaves the set with the answer, and is
                // listed and resolved again.
                let tearing_down = Arc::clone(&self.tearing_down);
                let handle = handle.clone();
                tearing_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(id);
                let span = tracing::Span::current();
                self.teardowns.spawn(tracing::Instrument::instrument(
                    async move {
                        let release = TearingDown {
                            set: tearing_down,
                            id,
                        };
                        let answer: Result<Option<Vec<String>>, BoxManagerError> = async {
                            let answer = hnd.destroy_if_unfinalized().await?;
                            // Belt-and-braces, as on the unconditional
                            // path: a dead actor (self-terminated, not
                            // yet evicted) reads as destroyed above,
                            // and may have died without deleting its
                            // record. Only a destroyed answer removes
                            // a leftover: a kept session's record is
                            // the session. `NotFound` is the normal,
                            // already-deleted case.
                            if answer.is_some()
                                && let Err(e) = handle.delete().await
                                && e.kind() != NotFound
                            {
                                return Err(e);
                            }
                            Ok(answer)
                        }
                        .await;
                        // Out of the set before the answer goes out: a
                        // caller that reads the record or the listing on
                        // the reply must not find a kept session still
                        // hidden behind the set.
                        drop(release);
                        r.handle(async { answer }).await;
                    },
                    span,
                ));
                while let Some(joined) = self.teardowns.try_join_next() {
                    log_teardown_join(joined);
                }
                return;
            }
            match handle.record().await {
                Ok(record) if record.status == boxes::BoxState::Active => {
                    r.handle(async { Ok(None) }).await;
                    return;
                }
                Ok(_) => {}
                Err(e) => {
                    r.handle(async { Err(e) }).await;
                    return;
                }
            }
        }
        // One teardown per session: a second destroy that lands
        // while the first runs is refused rather than brought up
        // as a fresh actor whose hooks would run again.
        let tearing_down = Arc::clone(&self.tearing_down);
        let first = tearing_down
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id);
        if !first {
            r.handle(async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ResourceBusy,
                    format!(
                        "a destroy of session `{}` is already in flight; if the \
                         session is still listed once it ends, destroy it again",
                        id.as_ref()
                    ),
                ))
            })
            .await;
            return;
        }
        // Teardown belongs to the actor, so an idle session gets
        // one brought up rather than having its record deleted
        // out from under it. That used to be a fair shortcut —
        // "nothing to undo" — but a session's `on_destroy` hooks
        // now run on this path, and skipping the actor skipped
        // them silently for any session whose actor had been
        // reaped (every session, after a daemon restart).
        //
        // Claimed here, brought up and torn down on a task of its
        // own: the mainloop awaits neither the actor's start (a
        // record and composition read) nor its destroy (hooks), so
        // a listing served meanwhile neither waits nor probes it.
        // The caller gets the outcome when the task ends.
        let claimed = self.running.remove(&id);
        let seed = match claimed {
            Some(_) => None,
            None => Some(self.session_config(handle.clone())),
        };
        let in_shutdown = self.in_shutdown.clone();
        let span = tracing::Span::current();
        self.teardowns.spawn(tracing::Instrument::instrument(
            async move {
                // Out of the set as this task ends, whatever its outcome.
                let _release = TearingDown {
                    set: tearing_down,
                    id,
                };
                r.handle(async {
                    // A shutdown that began after this destroy was
                    // accepted: an idle session is not brought up
                    // now (a fresh actor and sandbox while shutdown
                    // waits on this task). The destroy is refused, as
                    // one that arrived during shutdown is above, and
                    // the record stays for the next start.
                    if seed.is_some() && in_shutdown.is_cancelled() {
                        return Err(BoxManagerError::new(
                            std::io::ErrorKind::ConnectionRefused,
                            minimald_rpc::SHUTDOWN_REFUSAL,
                        ));
                    }
                    let actor = match (claimed, seed) {
                        (Some(hnd), _) => Some(hnd),
                        (None, Some(seed)) => match BoxActor::run(seed).await {
                            // The check above ran before the bring-up;
                            // a shutdown that began during it stops the
                            // fresh actor as it stops a live one, and
                            // the destroy is refused before its hooks
                            // would mint a sandbox.
                            Ok(hnd) if in_shutdown.is_cancelled() => {
                                hnd.stop().await;
                                return Err(BoxManagerError::new(
                                    std::io::ErrorKind::ConnectionRefused,
                                    minimald_rpc::SHUTDOWN_REFUSAL,
                                ));
                            }
                            Ok(hnd) => Some(hnd),
                            // A record the actor refuses to come up on — a
                            // restart-orphaned `Materializing` one is the
                            // known case — must still be destroyable, so
                            // fall through to deleting it directly. A
                            // session that cannot be torn down is worse
                            // than one torn down without its hooks.
                            Err(e) => {
                                tracing::warn!(
                                    session_id = %id,
                                    error = %e,
                                    "could not start the session to run its destroy hooks; \
                                     removing its record without them",
                                );
                                None
                            }
                        },
                        // A claimed actor comes with no seed; the
                        // match above covers every pair that occurs.
                        (None, None) => None,
                    };
                    match actor {
                        Some(hnd) => {
                            let hook_failures = hnd.destroy().await?;
                            // Belt-and-braces: a dead actor (self-terminated
                            // but not yet evicted) reads as `Ok` above, and
                            // may have died *without* deleting its record
                            // (its own delete failed). Remove any leftover;
                            // `NotFound` is the normal already-deleted case.
                            if let Err(e) = handle.delete().await
                                && e.kind() != NotFound
                            {
                                return Err(e);
                            }
                            Ok(Some(hook_failures))
                        }
                        None => {
                            handle.delete().await?;
                            Ok(Some(Vec::new()))
                        }
                    }
                })
                .await;
            },
            span,
        ));
        // Finished tasks leave the set on their own; their join
        // handles leave it here, so the set holds only the live ones.
        while let Some(joined) = self.teardowns.try_join_next() {
            log_teardown_join(joined);
        }
    }
}

impl BoxManager {
    /// Why a reap of `id` is refused (BOX-019), or `None` when the reap can
    /// go on. A box that is not `stopped` or `exited`, or whose resume is
    /// in flight, is refused. An unknown id, and a shutdown, answer `None`:
    /// [`Self::delete_box`] refuses them with its own error.
    async fn reap_refusal(
        &self,
        id: SessionId,
    ) -> Result<Option<BoxManagerError>, BoxManagerError> {
        use boxes::core::record::RecordState;
        if self.in_shutdown.is_cancelled() {
            return Ok(None);
        }
        let Some(handle) = self.store.find(RecordPredicate::Id(id)).await? else {
            return Ok(None);
        };
        let state = handle
            .record()
            .await?
            .state()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let resuming = self.name_claims.contains_key(&id);
        Ok(match state {
            RecordState::Stopped(_) | RecordState::Exited(_) if resuming => Some(
                std::io::Error::new(std::io::ErrorKind::InvalidInput, ResumePending(id)),
            ),
            RecordState::Stopped(_) | RecordState::Exited(_) => None,
            RecordState::Running => Some(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Box `{}` is running, so it was not removed. \
                         A forced removal stops the box first and then removes it.",
                    id.as_ref()
                ),
            )),
            RecordState::Pending | RecordState::Materializing => Some(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Box `{}` is still being created, so it was not removed. \
                     Only a stopped or exited box can be removed.",
                    id.as_ref()
                ),
            )),
        })
    }
}

/// The name row a reap hands over: the reaped box and the name it held.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct NameHandOver {
    /// The manager key of the reaped box.
    reaped: SessionId,
    /// The reaped box's `box_id`, for the daemon log.
    reaped_box: SessionId,
    /// The name whose row the reaped box held before its teardown.
    name: String,
}

/// The retained box that takes the row of `name` after the reap of
/// `reaped` (NET-012, NET-128), among `records`: the running holder, else
/// the most recent creation, which is the greatest UUIDv7 id. This is the
/// order of `boxes::resolve_on_host` and the store's `find_by_name`. Only a
/// box with a network that owns a name is a holder.
#[cfg(target_os = "linux")]
fn name_successor(records: &[boxes::Record], reaped: SessionId, name: &str) -> Option<SessionId> {
    use boxes::core::record::RecordState;
    let holders = || {
        records.iter().filter(|record| {
            record.id != reaped
                && matches!(
                    record.network,
                    boxes::NetworkMode::HostNet | boxes::NetworkMode::OwnIp
                )
                && crate::box_actor::registry_name(record).eq_ignore_ascii_case(name)
        })
    };
    let running = holders()
        .filter(|record| matches!(record.state(), Ok(RecordState::Running)))
        .map(|record| record.id)
        .min();
    running.or_else(|| {
        holders()
            .filter(|record| {
                matches!(
                    record.state(),
                    Ok(RecordState::Stopped(_) | RecordState::Exited(_))
                )
            })
            .map(|record| record.id)
            .max()
    })
}

/// What a reap that went on answers: the hook failures of the destroy,
/// and the name whose row the box held before the destroy.
#[derive(Debug)]
pub(crate) struct ReapEnd {
    /// The destroy's answer, as [`ManagerMessage::DeleteSession`] gives it.
    hook_failures: Option<Vec<String>>,
    /// The box's name, when it held the name's row in the hostname
    /// registry before the destroy.
    held_name: Option<String>,
}

impl BoxManager {
    /// The reap half of [`ManagerMessage::ReapEnded`]: notes whether the
    /// box holds its name's row, and then destroys it as
    /// [`Self::delete_box`] does.
    async fn reap_ended(&mut self, id: SessionId, r: Responder<ReapEnd>) {
        #[cfg(target_os = "linux")]
        let held_name = self.held_name(id).await;
        #[cfg(not(target_os = "linux"))]
        let held_name = None;
        let (send, recv) = Responder::channel();
        self.delete_box(id, false, send).await;
        let span = tracing::Span::current();
        self.teardowns.spawn(tracing::Instrument::instrument(
            async move {
                r.handle(async move {
                    let hook_failures = recv.await.unwrap_or_else(|_| {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionRefused,
                            minimald_rpc::SHUTDOWN_REFUSAL,
                        ))
                    })?;
                    Ok(ReapEnd {
                        hook_failures,
                        held_name,
                    })
                })
                .await;
            },
            span,
        ));
        while let Some(joined) = self.teardowns.try_join_next() {
            log_teardown_join(joined);
        }
    }

    /// The destroy that [`ManagerMessage::DeleteSession`] asks for: as
    /// [`Self::delete_box`], and then, when the destroyed box held its
    /// name's row, the row goes to the next retained box with that name, as
    /// a reap hands it over (BOX-019, NET-012). The destroy answers after
    /// both. The `destroy` span records the box that took the row as
    /// `successor`, or `none`.
    async fn destroy_box(
        &mut self,
        id: SessionId,
        only_if_unfinalized: bool,
        r: Responder<Option<Vec<String>>>,
    ) {
        let span = tracing::info_span!(
            "destroy",
            session_id = %id,
            successor = tracing::field::Empty,
        );
        #[cfg(target_os = "linux")]
        let held = self.held_name_of_box(id).await;
        #[cfg(not(target_os = "linux"))]
        let held: Option<(SessionId, String)> = None;
        let Some((destroyed_box, name)) = held else {
            span.record("successor", tracing::field::display("none"));
            tracing::Instrument::instrument(self.delete_box(id, only_if_unfinalized, r), span)
                .await;
            return;
        };
        let (send, recv) = Responder::channel();
        tracing::Instrument::instrument(
            self.delete_box(id, only_if_unfinalized, send),
            span.clone(),
        )
        .await;
        let manager = self.weak_self.clone();
        // Not on `teardowns`: the handover is a message to this manager, and
        // a shutdown that waits on `teardowns` reads no message meanwhile.
        crate::traced::spawn(tracing::Instrument::instrument(
            async move {
                let answer = recv.await.unwrap_or_else(|_| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        minimald_rpc::SHUTDOWN_REFUSAL,
                    ))
                });
                // Only a destroyed box gives up its row: `Ok(None)` is a box
                // that was kept, and an error left the box as it is.
                let destroyed = matches!(answer, Ok(Some(_)));
                let successor = match manager.upgrade() {
                    #[cfg(target_os = "linux")]
                    Some(manager) if destroyed => {
                        manager.hand_over_name(id, destroyed_box, &name).await
                    }
                    _ => None,
                };
                let shown = successor.map_or_else(|| "none".to_string(), |s| s.to_string());
                tracing::Span::current().record("successor", tracing::field::display(&shown));
                if destroyed {
                    tracing::info!(
                        box_id = %destroyed_box,
                        session_name = &name,
                        successor = %shown,
                        "destroy: the destroyed box held the name's row; \
                         the successor holds it now (none: no box does)"
                    );
                }
                r.handle(async { answer }).await;
            },
            span,
        ));
    }

    /// The `box_id` and name of box `id`, when the box holds that name's
    /// row in the hostname registry.
    #[cfg(target_os = "linux")]
    async fn held_name_of_box(&self, id: SessionId) -> Option<(SessionId, String)> {
        let handle = self.store.find(RecordPredicate::Id(id)).await.ok()??;
        let record = handle.record().await.ok()?;
        let name = crate::box_actor::registry_name(&record);
        self.hostnames
            .read()
            .expect("hostname registry lock poisoned")
            .name_held_by(id, &name)
            .then(|| (record.box_id.unwrap_or(id), name))
    }

    /// The name of box `id`, when the box holds that name's row in the
    /// hostname registry.
    #[cfg(target_os = "linux")]
    async fn held_name(&self, id: SessionId) -> Option<String> {
        let handle = self.store.find(RecordPredicate::Id(id)).await.ok()??;
        let record = handle.record().await.ok()?;
        let name = crate::box_actor::registry_name(&record);
        self.hostnames
            .read()
            .expect("hostname registry lock poisoned")
            .name_held_by(id, &name)
            .then_some(name)
    }

    /// The manager half of a reap's name handover. The reaped box's row
    /// goes first: its teardown withdraws it, and a teardown that ran
    /// without an actor leaves it, so it is withdrawn here. Then the
    /// successor is picked among the retained boxes that are not being
    /// removed, and takes the row. Both steps run in one message, so no
    /// other message of the manager lands between them. Answers with the
    /// box that took the row, or `None` when no box did.
    #[cfg(target_os = "linux")]
    async fn hand_over_reaped_name(&mut self, hand_over: NameHandOver) -> Option<SessionId> {
        let NameHandOver {
            reaped,
            reaped_box,
            name,
        } = hand_over;
        {
            let mut registry = self
                .hostnames
                .write()
                .expect("hostname registry lock poisoned");
            let left = registry.name_held_by(reaped, &name);
            if left {
                registry.withdraw_own_name(reaped, &name);
            }
            tracing::info!(
                box_id = %reaped_box,
                session_id = %reaped,
                session_name = &name,
                withdrawn_here = left,
                action = "name-released",
                "reap: the removed box no longer holds the name"
            );
        }
        let tearing_down = self
            .tearing_down
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut records = Vec::new();
        let read: Result<(), BoxManagerError> = async {
            for handle in self.store.handles().await? {
                if !tearing_down.contains(handle.id()) {
                    records.push(handle.record().await?);
                }
            }
            Ok(())
        }
        .await;
        if let Err(error) = read {
            tracing::warn!(
                box_id = %reaped_box,
                session_name = &name,
                %error,
                "reap: the records cannot be read; the name is not handed over"
            );
            return None;
        }
        let Some(successor) = name_successor(&records, reaped, &name) else {
            tracing::info!(
                box_id = %reaped_box,
                session_name = &name,
                "reap: no retained box has the name; it answers nothing"
            );
            return None;
        };
        self.hand_over_name(successor).await.then_some(successor)
    }

    /// Registers the name row of the retained box `successor`, after a
    /// reap removed the box that held it (NET-012). A box with a live actor
    /// is registered here, and a stopped or exited one is marked stopped
    /// (NET-128). A box with no actor gets one, and its bring-up registers
    /// the name as a resume's bring-up does. Answers whether `successor`
    /// holds the row afterwards.
    #[cfg(target_os = "linux")]
    async fn hand_over_name(&mut self, successor: SessionId) -> bool {
        use boxes::core::record::RecordState;
        let removing = self
            .tearing_down
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&successor);
        if removing {
            tracing::info!(
                session_id = %successor,
                "reap: the next holder of the name is being removed; the name is not handed over"
            );
            return false;
        }
        let handle = match self.store.find(RecordPredicate::Id(successor)).await {
            Ok(Some(handle)) => handle,
            Ok(None) => return false,
            Err(error) => {
                tracing::warn!(
                    session_id = %successor,
                    %error,
                    "reap: the next holder of the name cannot be found; the name is not handed over"
                );
                return false;
            }
        };
        let record = match handle.record().await {
            Ok(record) => record,
            Err(error) => {
                tracing::warn!(
                    session_id = %successor,
                    %error,
                    "reap: the record of the next holder of the name cannot be read; \
                     the name is not handed over"
                );
                return false;
            }
        };
        let name = crate::box_actor::registry_name(&record);
        if self
            .name_claims
            .iter()
            .any(|(id, held)| *id != successor && held.eq_ignore_ascii_case(&name))
        {
            tracing::info!(
                session_id = %successor,
                session_name = &name,
                "reap: a resume of a box with the name is in flight; it registers the name"
            );
            return false;
        }
        {
            let registry = self
                .hostnames
                .read()
                .expect("hostname registry lock poisoned");
            if registry.name_held_by(successor, &name) {
                return true;
            }
            if let Some(owner) = registry.hostname_held_by_another(successor, &name) {
                tracing::info!(
                    session_id = %successor,
                    session_name = &name,
                    owner,
                    "reap: another box took the name since the reap; the name is not handed over"
                );
                return false;
            }
        }
        let ended = matches!(
            record.state(),
            Ok(RecordState::Stopped(_) | RecordState::Exited(_))
        );
        if self.running.contains_key(&successor) {
            let mut registry = self
                .hostnames
                .write()
                .expect("hostname registry lock poisoned");
            let registered = match record.network {
                boxes::NetworkMode::HostNet => {
                    registry.register_host_net(successor, &name);
                    true
                }
                boxes::NetworkMode::OwnIp => registry
                    .register_own_ip(
                        successor,
                        &name,
                        crate::net::switch::declared_request_ports(Some(&record.policy)),
                    )
                    .is_some(),
                _ => false,
            };
            if !registered {
                tracing::info!(
                    session_id = %successor,
                    session_name = &name,
                    "reap: the next holder of the name has no published address; \
                     the name is not handed over"
                );
                return false;
            }
            if ended {
                registry.mark_stopped(successor);
            }
        } else {
            match BoxActor::run(self.session_config(handle)).await {
                Ok(hnd) => {
                    self.running.insert(successor, hnd);
                }
                Err(error) => {
                    tracing::warn!(
                        session_id = %successor,
                        %error,
                        "reap: the next holder of the name did not come up; \
                         the name is not handed over"
                    );
                    return false;
                }
            }
        }
        tracing::info!(
            box_id = %record.box_id.unwrap_or(successor),
            session_id = %successor,
            session_name = &name,
            ended,
            action = "name-handed-over",
            "reap: the name now answers for the next box that holds it"
        );
        true
    }
}

/// How long a prune waits for the check of one box's work: the bound
/// `min box rm` gives the same check (gominimal/minimal#4276).
const PRUNE_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);

/// How long a forced reap waits for a resume in flight to end.
const REAP_RESUME_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How often a forced reap checks whether the resume it waits for ended.
const REAP_RESUME_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// The refusal of a reap of a `stopped` or `exited` box whose resume is in
/// flight (BOX-019, BOX-025).
#[derive(Debug)]
struct ResumePending(SessionId);

impl std::fmt::Display for ResumePending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Box `{}` is resuming, so it was not removed. \
             Remove it again after the resume ends.",
            self.0.as_ref()
        )
    }
}

impl std::error::Error for ResumePending {}

/// Whether `error` is the [`ResumePending`] refusal.
fn is_resume_pending(error: &BoxManagerError) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<ResumePending>())
}

/// Deletes a record whose create failed before its id reached the caller.
/// Best-effort: the create's own error is what the caller sees.
async fn discard_new_record(handle: crate::store::BoxRecordHandle, why: &str) {
    let session_id = *handle.id();
    if let Err(e) = handle.delete().await
        && e.kind() != NotFound
    {
        tracing::warn!(
            session_id = %session_id,
            error = %e,
            why,
            "failed to delete the session record after a create failure; \
             it will linger until it is deleted explicitly",
        );
    }
}

/// Counts the box events this daemon wrote. A follower of a box's events
/// (BOX-162) waits on it, so a new event wakes the follower at once.
static EVENTS_WRITTEN: std::sync::LazyLock<tokio::sync::watch::Sender<u64>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::Sender::new(0));

/// How often a follower that saw no new event checks whether its box was
/// reaped. A reap deletes the box's directory on any of several paths, and
/// none of them wakes the follower.
const REAP_POLL: std::time::Duration = std::time::Duration::from_millis(200);

/// Writes one lifecycle event of the box `object` is (BOX-040), stamped
/// now with the box's id and parent and carrying `data`, and wakes every
/// follower. `created` passes an empty `data`. Only the
/// daemon calls this, and the file it appends to is outside every path
/// mounted into the box (BOX-041). Logs one line per event written.
///
/// # Errors
///
/// An I/O error if the event cannot be appended.
pub(crate) fn write_box_event(
    object: &boxes::store::DiskBox,
    kind: BoxEventType,
    data: EventData,
) -> Result<BoxEvent, std::io::Error> {
    use boxes::store::BoxObject as _;

    let mut event = BoxEvent::for_record(object.record(), kind);
    event.data = data;
    object.append_event(&event)?;
    EVENTS_WRITTEN.send_modify(|n| *n = n.wrapping_add(1));
    tracing::info!(
        box_id = %event.box_id,
        parent = %event.parent.map_or_else(|| "none".to_string(), |p| p.to_string()),
        event_type = kind.name(),
        ts = event.ts,
        events_path = %object.events_path().as_str(),
        "wrote a box event"
    );
    Ok(event)
}

/// The keys of the `data` object of a `file_exported` event (BOX-195).
pub mod export_data {
    /// The export's path, as the spec declares it.
    pub const PATH: &str = "path";
    /// Whether every file and folder of the export was written.
    pub const COPIED: &str = "copied";
    /// Each file the command wrote, with its `path`, `size` and `sha256`.
    pub const FILES: &str = "files";
    /// The end the export was claimed for: the count of `exited` events
    /// on the record when the claim was granted.
    pub const END: &str = "end";
}

/// Where one export of one end of a box stands (BOX-198): one line of the
/// box's export claims file, written when the daemon grants the export.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ExportClaimEntry {
    /// The record id of the box.
    #[serde(rename = "box")]
    pub box_id: SessionId,
    /// The end the export was granted for.
    pub end: u64,
    /// The export's path, as the spec declares it.
    pub path: String,
    /// The id, on this daemon run, of the connection that holds the claim.
    pub connection: u64,
    /// The id of the daemon run that granted the claim.
    pub boot: String,
}

/// The name of the file beside a box's events that holds its export claims
/// (BOX-198). It is part of the box's record, so it goes with the box.
pub(crate) const EXPORT_CLAIMS_FILE: &str = "export_claims.jsonl";

/// The id of this daemon run. A claim that an earlier run granted holds
/// nothing, because its connection ended with that run (BOX-202).
static BOOT_ID: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| uuid::Uuid::now_v7().to_string());

/// The connections of this daemon run that claimed exports, each with its
/// id and its liveness. This is only a cache of liveness: the claims are
/// on the box's record. A connection that ended leaves the cache, and its
/// id is never given again, so its claims hold nothing (BOX-202).
#[derive(Debug, Default)]
pub(crate) struct ExportHolders {
    /// The id the next new connection gets.
    next: u64,
    /// Each live connection's id and liveness.
    live: Vec<(u64, std::sync::Weak<()>)>,
}

impl ExportHolders {
    /// Drops each connection that ended.
    fn prune(&mut self) {
        self.live.retain(|(_, live)| live.strong_count() > 0);
    }

    /// The id of the connection whose liveness is `holder`, if it claimed
    /// before and is live.
    fn find(&self, holder: &std::sync::Weak<()>) -> Option<u64> {
        self.live
            .iter()
            .find(|(_, live)| std::sync::Weak::ptr_eq(live, holder) && live.strong_count() > 0)
            .map(|(id, _)| *id)
    }

    /// The id of the connection whose liveness is `holder`. A connection
    /// seen for the first time gets a new id.
    fn id_of(&mut self, holder: &std::sync::Weak<()>) -> u64 {
        if let Some(id) = self.find(holder) {
            return id;
        }
        self.next += 1;
        self.live.push((self.next, holder.clone()));
        self.next
    }

    /// Whether `entry` still holds its export: its daemon run is this one
    /// and its connection is live.
    fn holds(&self, entry: &ExportClaimEntry) -> bool {
        entry.boot == *BOOT_ID
            && self
                .live
                .iter()
                .any(|(id, live)| *id == entry.connection && live.strong_count() > 0)
    }
}

/// The cache of live claiming connections. Its lock is also held from the
/// read of a box's claims and events to the write of a grant or a report,
/// so two commands never both hold one export of an end.
static EXPORT_CLAIMS: std::sync::LazyLock<std::sync::Mutex<ExportHolders>> =
    std::sync::LazyLock::new(Default::default);

/// Locks [`EXPORT_CLAIMS`]. A panic while the lock was held leaves the
/// cache whole, so a poisoned lock is still used.
pub(crate) fn export_claims() -> std::sync::MutexGuard<'static, ExportHolders> {
    EXPORT_CLAIMS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The path of the export claims file of the box whose events are at
/// `object`.
fn export_claims_path(object: &boxes::store::DiskBox) -> camino::Utf8PathBuf {
    object
        .events_path()
        .as_utf8_path()
        .with_file_name(EXPORT_CLAIMS_FILE)
}

/// Every claim entry on the record of the box at `object`. A line that does
/// not parse, torn by a crash, is skipped: the run that wrote it is over,
/// so it holds nothing.
fn read_export_claims(
    object: &boxes::store::DiskBox,
) -> Result<Vec<ExportClaimEntry>, std::io::Error> {
    let path = export_claims_path(object);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    Ok(text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| match serde_json_lenient::from_str(line) {
            Ok(entry) => Some(entry),
            Err(error) => {
                tracing::warn!(
                    claims_path = %path,
                    %error,
                    "skipped an export claim line that does not parse"
                );
                None
            }
        })
        .collect())
}

/// Appends `entries` to the export claims file of the box at `object`, and
/// syncs it before this returns (BOX-198). The box's directory is never
/// created here.
fn append_export_claims(
    object: &boxes::store::DiskBox,
    entries: &[ExportClaimEntry],
) -> Result<(), std::io::Error> {
    use std::io::Write as _;

    if entries.is_empty() {
        return Ok(());
    }
    let mut bytes = Vec::new();
    for entry in entries {
        serde_json_lenient::to_writer(&mut bytes, entry)?;
        bytes.push(b'\n');
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(export_claims_path(object))?;
    file.write_all(&bytes)?;
    file.sync_data()
}

/// The paths of the exports of end `end` that a `file_exported` event in
/// `events` reports.
fn reported_exports(events: &[BoxEvent], end: u64) -> std::collections::HashSet<&str> {
    events
        .iter()
        .filter(|event| {
            event.kind == BoxEventType::FileExported
                && event
                    .data
                    .get(export_data::END)
                    .and_then(serde_json_lenient::Value::as_u64)
                    == Some(end)
        })
        .filter_map(|event| {
            event
                .data
                .get(export_data::PATH)
                .and_then(serde_json_lenient::Value::as_str)
        })
        .collect()
}

impl BoxManagerHandle {
    /// The record of the ended box `id`, its events reader, and its last
    /// end: the count of its `exited` events.
    async fn ended_box_events(
        &self,
        id: SessionId,
    ) -> Result<(boxes::Record, BoxEventsReader, Vec<BoxEvent>, u64), BoxManagerError> {
        let Some(record) = self.retained_record(id).await? else {
            return Err(unknown_box(id));
        };
        let mut reader = self.box_events(record.id).await?;
        let events = reader.read_new()?;
        let end = events
            .iter()
            .filter(|event| event.kind == BoxEventType::Exited)
            .count() as u64;
        Ok((record, reader, events, end))
    }

    /// Claims the exports `paths` of the last end of box `id` for the
    /// connection whose liveness is `holder` (BOX-198). Each path that no
    /// live connection holds and no command reported for that end is
    /// granted, and the rest are refused. The grant is recorded before
    /// this returns, so two callers never both hold one export of an end.
    ///
    /// # Errors
    ///
    /// `NotFound` for an id no record names, `InvalidInput` for a box that
    /// is running or has never ended, or an I/O error if its events cannot
    /// be read.
    pub async fn claim_exports(
        &self,
        id: SessionId,
        paths: &[String],
        holder: &std::sync::Weak<()>,
    ) -> Result<minimald_rpc::ClaimExportsResponse, BoxManagerError> {
        let (record, mut reader, mut events, end) = self.ended_box_events(id).await?;
        let ended = matches!(
            record.status,
            boxes::BoxState::Stopped | boxes::BoxState::Exited
        );
        if !ended || end == 0 {
            tracing::info!(
                session_id = %record.id,
                status = ?record.status,
                end,
                "export claim: the box has not ended; nothing is granted"
            );
            // The client puts this reason after "because". A box with an
            // end that runs now was resumed. Any other box has no end.
            let reason = if end > 0 {
                "the box is running again, so its files can change"
            } else {
                "the box has not ended"
            };
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                reason,
            ));
        }
        let mut granted = Vec::new();
        let mut refused = Vec::new();
        // The lock is held from the last read of the claims and the events
        // to the write of the grant, so two callers never both hold one
        // export of an end.
        let mut holders = export_claims();
        holders.prune();
        events.extend(reader.read_new()?);
        let reported = reported_exports(&events, end);
        // An entry holds its export while its connection is live on this
        // daemon run (BOX-202) and no report for the export is written.
        let held: std::collections::HashSet<String> = read_export_claims(&reader.object)?
            .into_iter()
            .filter(|entry| entry.box_id == record.id && entry.end == end && holders.holds(entry))
            .map(|entry| entry.path)
            .collect();
        for path in paths {
            if granted.contains(path) || refused.contains(path) {
                continue;
            }
            if reported.contains(path.as_str()) || held.contains(path) {
                refused.push(path.clone());
            } else {
                granted.push(path.clone());
            }
        }
        let connection = holders.id_of(holder);
        let entries: Vec<ExportClaimEntry> = granted
            .iter()
            .map(|path| ExportClaimEntry {
                box_id: record.id,
                end,
                path: path.clone(),
                connection,
                boot: BOOT_ID.clone(),
            })
            .collect();
        // The grant is on the record before the command hears of it.
        if let Err(error) = append_export_claims(&reader.object, &entries) {
            tracing::warn!(
                session_id = %record.id,
                end,
                %error,
                "export claim: the claim was not written to the box's record; nothing is granted"
            );
            return Err(error);
        }
        drop(holders);
        tracing::info!(
            session_id = %record.id,
            end,
            connection,
            granted = ?granted,
            refused = ?refused,
            "export claim"
        );
        Ok(minimald_rpc::ClaimExportsResponse {
            end,
            granted,
            refused,
        })
    }

    /// Appends the `file_exported` event of one export that the connection
    /// whose liveness is `holder` claimed (BOX-195). The event keeps the
    /// export refused for the end, so no later command copies it again. A
    /// report that is not written leaves the claim held, so the end of the
    /// connection releases it (BOX-200, BOX-202).
    ///
    /// # Errors
    ///
    /// `NotFound` for an id no record names, `PermissionDenied` when
    /// `holder` does not hold the export for that end, or the I/O error of
    /// the read of the claims or of the append.
    pub async fn report_export(
        &self,
        report: &minimald_rpc::ReportExportRequest,
        holder: &std::sync::Weak<()>,
    ) -> Result<BoxEvent, BoxManagerError> {
        let Some(record) = self.retained_record(report.id).await? else {
            return Err(unknown_box(report.id));
        };
        let mut reader = self.box_events(record.id).await?;
        // The lock is held from the check of the claim to the write of the
        // event, so one claim is reported once.
        let holders = export_claims();
        let events = reader.read_new()?;
        let connection = holders.find(holder);
        // A claims file that cannot be read is an I/O error, not a refusal:
        // the claim can still be held.
        let holds = match connection {
            Some(connection)
                if !reported_exports(&events, report.end).contains(report.path.as_str()) =>
            {
                read_export_claims(&reader.object)
                    .inspect_err(|error| {
                        tracing::warn!(
                            session_id = %record.id,
                            export = %report.path,
                            %error,
                            "export report: the export claims could not be read"
                        );
                    })?
                    .iter()
                    .any(|entry| {
                        entry.box_id == record.id
                            && entry.end == report.end
                            && entry.path == report.path
                            && entry.connection == connection
                            && holders.holds(entry)
                    })
            }
            _ => false,
        };
        if !holds {
            tracing::info!(
                session_id = %record.id,
                end = report.end,
                export = %report.path,
                connection = ?connection,
                "export report refused: this connection does not hold the export"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "this command does not hold the export `{}` of the box",
                    report.path
                ),
            ));
        }
        let files: Vec<serde_json_lenient::Value> = report
            .files
            .iter()
            .map(|file| {
                serde_json_lenient::json!({
                    "path": file.path,
                    "size": file.size,
                    "sha256": file.sha256,
                })
            })
            .collect();
        let mut data = EventData::new();
        data.insert(export_data::PATH.into(), report.path.clone().into());
        data.insert(export_data::COPIED.into(), report.copied.into());
        data.insert(export_data::FILES.into(), files.into());
        data.insert(export_data::END.into(), report.end.into());
        let written = write_box_event(&reader.object, BoxEventType::FileExported, data);
        drop(holders);
        written.inspect_err(|error| {
            tracing::warn!(
                session_id = %record.id,
                export = %report.path,
                %error,
                "export report: the file_exported event was not written; the claim stays held"
            );
        })
    }

    /// Every export claim on the record of box `id` (BOX-198).
    ///
    /// # Errors
    ///
    /// `NotFound` for an id no record names, or an I/O error if the claims
    /// cannot be read.
    #[cfg(test)]
    pub(crate) async fn export_claim_entries(
        &self,
        id: SessionId,
    ) -> Result<Vec<ExportClaimEntry>, BoxManagerError> {
        let reader = self.box_events(id).await?;
        read_export_claims(&reader.object)
    }
}

/// A read of one box's events (BOX-162): every retained event in the order
/// it was written, then, for a follower, each new one as it is written.
#[derive(Debug)]
pub struct BoxEventsReader {
    object: boxes::store::DiskBox,
    /// The byte offset after the last complete line read.
    offset: u64,
    /// Subscribed before the first read, so no write after it is missed.
    written: tokio::sync::watch::Receiver<u64>,
}

impl BoxEventsReader {
    /// The id of the box whose events this reads.
    pub fn box_id(&self) -> SessionId {
        use boxes::store::BoxObject as _;
        self.object.record().id
    }

    /// Every event written since the last read, in the order it was
    /// written. The first call returns every retained event.
    ///
    /// # Errors
    ///
    /// An I/O error if the events file exists but cannot be read, and
    /// `InvalidData`, naming the byte offset, if a complete line does not
    /// parse as an event. The read then cannot be complete, so it fails.
    pub fn read_new(&mut self) -> Result<Vec<BoxEvent>, std::io::Error> {
        self.written.borrow_and_update();
        let decoded = self.object.read_events_from(self.offset)?;
        for (offset, error) in &decoded.refused {
            tracing::warn!(
                box_id = %self.box_id(),
                offset,
                error = %error,
                events_path = %self.object.events_path().as_str(),
                "refused a line of a box's events file: it does not parse as an event"
            );
        }
        if let Some((offset, error)) = decoded.refused.first() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("the line at byte {offset} of the events file is not an event: {error}"),
            ));
        }
        self.offset += decoded.consumed;
        Ok(decoded.events)
    }

    /// Waits for the next events written. `None` once the box is reaped,
    /// with no event left to read.
    ///
    /// Cancel-safe: an event read is returned in the same poll, so a
    /// dropped call loses none.
    ///
    /// # Errors
    ///
    /// An I/O error if the events file exists but cannot be read.
    pub async fn next_events(&mut self) -> Result<Option<Vec<BoxEvent>>, std::io::Error> {
        loop {
            let events = self.read_new()?;
            if !events.is_empty() {
                return Ok(Some(events));
            }
            if !self.object.is_retained() {
                // An event written after the read above and before the reap
                // is still returned. The stream ends on the first empty
                // read after the box is gone.
                let last = self.read_new()?;
                return Ok((!last.is_empty()).then_some(last));
            }
            tokio::select! {
                _ = self.written.changed() => {}
                () = tokio::time::sleep(REAP_POLL) => {}
            }
        }
    }
}

impl BoxManagerHandle {
    /// Opens a read of the events of the box `id` (BOX-162).
    ///
    /// # Errors
    ///
    /// `NotFound` if no retained record names `id`.
    pub async fn box_events(&self, id: SessionId) -> Result<BoxEventsReader, BoxManagerError> {
        // Subscribe first: an event written between the lookup and the
        // first read then wakes the follower.
        let written = EVENTS_WRITTEN.subscribe();
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::EventsSource(id, send))
            .await;
        match recv
            .await
            .expect("corresponding sessions manager is dead")?
        {
            Some(object) => Ok(BoxEventsReader {
                object,
                offset: 0,
                written,
            }),
            None => Err(std::io::Error::new(
                NotFound,
                format!(
                    "{} `{}`",
                    minimald_rpc::UNKNOWN_SESSION_ID_LEAD,
                    id.as_ref()
                ),
            )),
        }
    }
}

/// A teardown task that ended by a panic or a cancel took its responder
/// with it, so its caller saw a closed channel and nothing said why: the
/// join error is the only record of it, so it goes to the log.
fn log_teardown_join(joined: Result<(), tokio::task::JoinError>) {
    if let Err(e) = joined {
        tracing::error!(error = %e, "a session teardown task did not finish on its own");
    }
}

/// Removes a session from the manager's tearing-down set when its teardown
/// task ends, however it ends.
struct TearingDown {
    set: Arc<std::sync::Mutex<BTreeSet<SessionId>>>,
    id: SessionId,
}

impl Drop for TearingDown {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
    }
}

/// The name a box's id mint asks the VM host daemon to answer from a
/// registration (BEP-082), or `None` for a fresh mint.
///
/// Only a `host_ip` box with no box addresses and a declared credentialed
/// upstream registered, so only that box sends a name. It sends the name
/// it registered under: the config's `host_ip_registration`, else the
/// box's name. A fresh instance and a derived-name create registered
/// under a creation key, because this daemon names them `<base>` or
/// `<base>-<n>` only after the registration. `key_base` is that base: the
/// first derived candidate for a derived name. It is `None` for a create
/// with a written name. The key counts only as `<key_base>~<hex>`. Any other value
/// is ignored, so a client cannot name another box's registration and
/// take its id. A `host_ip` box with no grant registered nothing. If it
/// sent its name, it could take the id of another live box that
/// registered the same name.
fn host_ip_mint_name(config: &minimald_rpc::BoxConfig, key_base: Option<&str>) -> Option<String> {
    let grant_box = matches!(config.network, boxes::NetworkMode::HostNet)
        && config.box_addresses.is_none()
        && config.policy.credentialed_upstream.is_some();
    if !grant_box {
        return None;
    }
    if let Some(key) = config.host_ip_registration.as_deref() {
        if key_base.is_some_and(|base| is_creation_key_of(key, base)) {
            return Some(key.to_string());
        }
        tracing::warn!(
            host_ip_registration = %key,
            key_base = ?key_base,
            box_name = ?config.name,
            "ignored a host_ip registration key that is not a creation key \
             for this box's base; the mint asks by the box's name"
        );
    }
    config.name.clone()
}

/// Whether `key` is a creation key for `base` (BEP-082): `<base>~` and
/// then one or more lowercase hex digits. The base compares under ASCII
/// case, as box names do.
fn is_creation_key_of(key: &str, base: &str) -> bool {
    let Some(head) = key.get(..base.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(base) {
        return false;
    }
    let Some(hex) = key[base.len()..].strip_prefix('~') else {
        return false;
    };
    !hex.is_empty() && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod host_ip_mint_name_tests {
    use super::host_ip_mint_name;
    use std::net::Ipv4Addr;

    fn config(network: boxes::NetworkMode) -> minimald_rpc::BoxConfig {
        minimald_rpc::BoxConfig {
            name: Some("agent".to_string()),
            project_path: paths::HostAbsPath::try_new("/work/project").unwrap(),
            network,
            policy: Default::default(),
            task_addresses: Vec::new(),
            box_id: None,
            box_addresses: None,
            hooks_enabled: true,
            ends_with_run: false,
            attrs: Default::default(),
            sealed_deliveries: Vec::new(),
            root_certificate: None,
            host_trusted_cas: Vec::new(),
            creating_verb: minimald_rpc::CreatingVerb::Session,
            project_root: None,
            host_ip_registration: None,
            project_name: None,
        }
    }

    fn with_upstream(mut config: minimald_rpc::BoxConfig) -> minimald_rpc::BoxConfig {
        config.policy.credentialed_upstream = Some(boxes::CredentialedUpstream::default());
        config
    }

    // BEP-082: a `host_ip` box with no grant registered nothing, so its
    // mint is a fresh one.
    #[test]
    fn host_ip_box_record_takes_the_registration_id_only_with_a_grant() {
        assert_eq!(
            host_ip_mint_name(&config(boxes::NetworkMode::HostNet), None),
            None
        );
    }

    // BEP-082: a `host_ip` grant box asks for the id its registration minted.
    #[test]
    fn host_ip_box_record_takes_the_registration_id_of_a_grant_box() {
        let config = with_upstream(config(boxes::NetworkMode::HostNet));
        assert_eq!(host_ip_mint_name(&config, None), Some("agent".to_string()));
    }

    // BEP-082: a box with addresses takes its id from its row, never a name.
    #[test]
    fn host_ip_box_record_takes_the_registration_id_never_for_a_row_box() {
        let mut config = with_upstream(config(boxes::NetworkMode::HostNet));
        config.box_addresses = Some(minimald_rpc::BoxAddresses {
            switch_address: Ipv4Addr::new(100, 64, 0, 21),
            loopback_address: Ipv4Addr::new(127, 0, 0, 21),
        });
        assert_eq!(host_ip_mint_name(&config, None), None);
    }

    // BEP-082: the mint asks by a creation key only on a fresh instance or
    // a derived-name create, and only by a key for the box's own base.
    #[test]
    fn host_ip_box_record_takes_the_registration_key_only_for_its_own_fresh_base() {
        let key = "agent~00112233445566778899aabbccddeeff";
        let mut config = with_upstream(config(boxes::NetworkMode::HostNet));
        config.host_ip_registration = Some(key.to_string());
        assert_eq!(
            host_ip_mint_name(&config, Some("agent")),
            Some(key.to_string())
        );
        assert_eq!(
            host_ip_mint_name(&config, None),
            Some("agent".to_string()),
            "a create with a written name asks by its name"
        );
        assert_eq!(
            host_ip_mint_name(&config, Some("other")),
            Some("agent".to_string()),
            "a key for another base is ignored"
        );
        for wrong in ["agent", "agent~", "agent~XYZ", "agent-1", "other~00"] {
            config.host_ip_registration = Some(wrong.to_string());
            assert_eq!(
                host_ip_mint_name(&config, Some("agent")),
                Some("agent".to_string()),
                "{wrong} is not a creation key for agent"
            );
        }
    }
}

#[cfg(test)]
#[cfg(test)]
pub(crate) mod tests;

/// The create path's stamping (BOX-001), driven through the manager actor
/// the `CreateSession` handler calls.
#[cfg(test)]
mod create_stamp_tests {
    use super::*;
    use tempfile::TempDir;

    fn daemon_abs(p: &std::path::Path) -> DaemonAbsPath {
        DaemonAbsPath::try_new(p.to_str().unwrap()).unwrap()
    }

    /// A manager over fresh state and cache directories, its sessions on
    /// the mock launcher, so no create here starts a real box.
    async fn manager() -> (TempDir, TempDir, BoxManagerHandle) {
        let state = TempDir::new().unwrap();
        let cache = TempDir::new().unwrap();
        let switch = Arc::new(Mutex::new(crate::net::SwitchClient::new(
            "/nonexistent/gvproxy",
            state.path().join("gvproxy"),
        )));
        let mctx_config = mctx::ConfigBuilder::new()
            .with_cache_dir(cache.path())
            .with_state_dir(state.path())
            .with_daemon_id("test".to_string())
            .build()
            .unwrap();
        let daemon_ctx = Arc::new(mctx::DaemonContext::init(mctx_config).unwrap());
        let mngr = BoxManager::init_with_bep_identity(
            daemon_abs(state.path()),
            daemon_abs(cache.path()),
            daemon_ctx,
            switch,
            false,
            Some(published_identity_path(state.path())),
        )
        .await
        .unwrap();
        (state, cache, mngr)
    }

    /// A create request that tries to assert a parent and a type through
    /// the one free-form field a client fills.
    fn config(name: &str, project: &str) -> minimald_rpc::BoxConfig {
        minimald_rpc::BoxConfig {
            name: Some(name.to_string()),
            project_path: paths::HostAbsPath::try_new(project).unwrap(),
            network: boxes::NetworkMode::default(),
            policy: Default::default(),
            task_addresses: Vec::new(),
            box_id: None,
            box_addresses: None,
            hooks_enabled: true,
            ends_with_run: false,
            attrs: [
                ("parent".to_string(), SessionId::mint().to_string()),
                ("box_type".to_string(), "task".to_string()),
            ]
            .into_iter()
            .collect(),
            sealed_deliveries: Vec::new(),
            root_certificate: None,
            host_trusted_cas: Vec::new(),
            creating_verb: minimald_rpc::CreatingVerb::Session,
            project_root: None,
            host_ip_registration: None,
            project_name: None,
        }
    }

    /// The bytes of the spec file beside the record of box `id`, if any.
    fn stored_spec(state: &TempDir, id: SessionId) -> Option<Vec<u8>> {
        for dir in std::fs::read_dir(state.path().join("sessions")).unwrap() {
            let dir = dir.unwrap().path();
            let Ok(record) = std::fs::read_to_string(dir.join("record.json")) else {
                continue;
            };
            if record.contains(&id.to_string()) {
                return std::fs::read(dir.join(boxes::store::SPEC_FILE)).ok();
            }
        }
        None
    }

    /// BOX-068: the spec on the create request is stored beside the new
    /// box's record. A create with no spec stores none, and a spec without
    /// a version is refused before any record is filed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_stores_the_spec_beside_the_record() {
        let (state, _cache, mngr) = manager().await;
        let spec = serde_json_lenient::json!({
            "v": 0,
            "entry": "default",
            "box": {"type": "session"},
            "io": {"pty_enabled": true},
            "install": {"packages": ["git"]},
            "network": {"mode": "host_ip"},
        });
        let id = mngr
            .create_box_with_spec(
                config("specced", "/home/dev/proj"),
                Some(spec.clone()),
                None,
                None,
            )
            .await
            .unwrap();
        let stored = stored_spec(&state, id).expect("the spec is stored beside the record");
        let stored: serde_json_lenient::Value = serde_json_lenient::from_slice(&stored).unwrap();
        assert_eq!(stored, spec);

        let id = mngr
            .create_box_with_spec(config("no-spec", "/home/dev/proj"), None, None, None)
            .await
            .unwrap();
        assert_eq!(stored_spec(&state, id), None);

        let err = mngr
            .create_box_with_spec(
                config("bad-spec", "/home/dev/proj"),
                // It fits a start, so only the missing version refuses it.
                Some(serde_json_lenient::json!({
                    "box": {"type": "session"},
                    "io": {"pty_enabled": true},
                })),
                None,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("carries a box spec without a version"),
            "{err}"
        );
        assert!(
            mngr.get_record(BoxKeyPredicate::Name("bad-spec".to_string()))
                .await
                .unwrap()
                .is_none(),
            "a refused spec files no record"
        );
    }

    /// BCLI-022: `GetBoxSpec` answers with the spec stored beside the
    /// box's record, as the creating client sent it. A box with no stored
    /// spec answers with none, and an id no record names finds no box.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn get_box_spec_returns_stored_spec() {
        let (_state, _cache, mngr) = manager().await;
        let spec = serde_json_lenient::json!({
            "v": 0,
            "entry": "default",
            "box": {"type": "session", "lifetime": "until_complete"},
            "io": {"pty_enabled": true},
            "install": {"packages": ["git"]},
            "network": {"mode": "own_ip"},
        });
        let id = mngr
            .create_box_with_spec(
                config("specced", "/home/dev/proj"),
                Some(spec.clone()),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(mngr.get_box_spec(id).await.unwrap(), Some(Some(spec)));

        let id = mngr
            .create_box_with_spec(config("no-spec", "/home/dev/proj"), None, None, None)
            .await
            .unwrap();
        assert_eq!(mngr.get_box_spec(id).await.unwrap(), Some(None));

        assert_eq!(mngr.get_box_spec(SessionId::mint()).await.unwrap(), None);
    }

    async fn record(mngr: &BoxManagerHandle, id: SessionId) -> boxes::Record {
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the created record is filed")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_assigns_uuidv7_id_type_and_parent() {
        let (_state, _cache, mngr) = manager().await;
        let first = mngr
            .create_session(config("first", "/home/dev/proj"), None)
            .await
            .unwrap();
        let second = mngr
            .create_session(config("second", "/home/dev/proj"), None)
            .await
            .unwrap();
        assert_ne!(first, second, "each create mints its own id");

        for id in [first, second] {
            let record = record(&mngr, id).await;
            assert_eq!(record.id, id);
            assert_eq!(
                record.id.as_ref().get_version(),
                Some(uuid::Version::SortRand),
                "the box id is a UUIDv7"
            );
            assert_eq!(record.box_type.as_deref(), Some(boxes::SESSION_BOX_TYPE));
            assert_eq!(
                record.parent, None,
                "a caller outside any box creates a box with no parent, \
                 whatever the request carries"
            );
        }
    }

    /// BOX-001: the record's type is the creating verb's, one box per verb.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn legacy_create_path_records_type_from_creating_verb() {
        let (_state, _cache, mngr) = manager().await;
        for (name, verb, expected) in [
            (
                "by-session",
                minimald_rpc::CreatingVerb::Session,
                boxes::SESSION_BOX_TYPE,
            ),
            (
                "by-task",
                minimald_rpc::CreatingVerb::Task,
                boxes::TASK_BOX_TYPE,
            ),
        ] {
            let mut config = config(name, "/home/dev/proj");
            config.creating_verb = verb;
            let id = mngr.create_session(config, None).await.unwrap();
            assert_eq!(record(&mngr, id).await.box_type.as_deref(), Some(expected));
        }
    }

    /// BOX-001: a create whose spec names a project type records that
    /// type, and the stored spec keeps it with its built-in root. A listing
    /// reports the root, so the type nouns list the box (BCLI-030; owner
    /// ruling 2026-12-03, gominimal/minimal#3997). A built-in type is its
    /// own root, and a create with no spec takes the verb's type.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_records_the_project_type_its_spec_names() {
        let (state, _cache, mngr) = manager().await;
        let spec = |box_type: &str, root: Option<&str>| {
            let mut spec = serde_json_lenient::json!({
                "v": 0,
                "entry": "net",
                "box": {"type": box_type},
                "install": {"packages": []},
                "network": {"mode": "host_ip"},
            });
            if let Some(root) = root {
                spec["type"] = serde_json_lenient::json!({"root": root});
            }
            // A start's box has a terminal and a run's has none; with no
            // `[execution]`, a `task` root implies a run command.
            let pty = root.unwrap_or(box_type) != "task";
            spec["io"] = serde_json_lenient::json!({"pty_enabled": pty});
            spec
        };
        let mut created = Vec::new();
        for (name, verb, box_type, root) in [
            (
                "netsess-box",
                minimald_rpc::CreatingVerb::Session,
                "netsess",
                Some("session"),
            ),
            (
                "ci-box",
                minimald_rpc::CreatingVerb::Task,
                "ci",
                Some("task"),
            ),
            (
                "plain-session",
                minimald_rpc::CreatingVerb::Session,
                "session",
                None,
            ),
        ] {
            let mut config = config(name, "/home/dev/proj");
            config.creating_verb = verb;
            let sent = spec(box_type, root);
            let id = mngr
                .create_box_with_spec(config, Some(sent.clone()), None, None)
                .await
                .unwrap();
            assert_eq!(
                record(&mngr, id).await.box_type.as_deref(),
                Some(box_type),
                "{name}"
            );
            let stored: serde_json_lenient::Value =
                serde_json_lenient::from_slice(&stored_spec(&state, id).unwrap()).unwrap();
            assert_eq!(stored["box"]["type"], box_type, "{name}");
            assert_eq!(stored, sent, "{name}");
            created.push((id, root.unwrap_or(box_type)));
        }
        let mut legacy = config("legacy-task", "/home/dev/proj");
        legacy.creating_verb = minimald_rpc::CreatingVerb::Task;
        let legacy = mngr.create_session(legacy, None).await.unwrap();
        created.push((legacy, boxes::TASK_BOX_TYPE));

        let listed = mngr.list_boxes(None).await.unwrap();
        for (id, root) in created {
            let entry = listed
                .iter()
                .find(|entry| entry.box_id == id)
                .expect("the box is listed");
            assert_eq!(entry.type_root.as_deref(), Some(root), "{entry:?}");
            assert!(entry.is_of_type_noun(root), "{entry:?}");
            let other = if root == boxes::SESSION_BOX_TYPE {
                boxes::TASK_BOX_TYPE
            } else {
                boxes::SESSION_BOX_TYPE
            };
            assert!(!entry.is_of_type_noun(other), "{entry:?}");
        }
    }

    /// BOX-001, BOX-046: a spec of the built-in type `box`, started with a
    /// terminal or run with a command, files a record of the type `box`
    /// whose listed root is `box`. Neither type noun matches it, the
    /// daemon's digest equals the client's, and a start from the stored
    /// spec passes admission.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_records_box_type_and_root_for_typeless_entry() {
        use minimald_rpc::{CreatingVerb, DAEMON_PROJECTION_DIGEST_ATTR};
        let (state, _cache, mngr) = manager().await;
        let mut created = Vec::new();
        for (name, verb, pty, exec) in [
            ("shell", CreatingVerb::Session, true, None),
            ("job", CreatingVerb::Task, false, Some("make")),
        ] {
            let mut sent = serde_json_lenient::json!({
                "v": 0,
                "entry": name,
                "box": {"type": boxes::UNTYPED_BOX_TYPE},
                "io": {"pty_enabled": pty},
                "install": {"packages": []},
                "network": {"mode": "none"},
            });
            if let Some(exec) = exec {
                sent["execution"] = serde_json_lenient::json!({"exec": [exec]});
            }
            let table: toml::Table =
                serde_json_lenient::from_value(sent.clone()).expect("the spec is a table");
            let facts = mfile::projection::TypeFacts::of_spec(&table, boxes::SESSION_BOX_TYPE)
                .expect("the client projects the spec");
            assert_eq!((facts.name.as_str(), facts.root.as_str()), ("box", "box"));
            let client = mfile::projection::project(&table, &facts).digest();
            let mut config = config(name, "/home/dev/proj");
            config.creating_verb = verb;
            config.set_client_projection_digest(client.clone());
            let id = mngr
                .create_box_with_spec(config, Some(sent), None, None)
                .await
                .unwrap_or_else(|e| panic!("{name}: the verb admits the spec: {e}"));
            let filed = record(&mngr, id).await;
            assert_eq!(filed.box_type.as_deref(), Some("box"), "{name}");
            assert_eq!(
                filed
                    .attrs
                    .get(DAEMON_PROJECTION_DIGEST_ATTR)
                    .map(String::as_str),
                Some(client.as_str()),
                "{name}: the daemon's digest is the client's"
            );
            let stored: serde_json_lenient::Value =
                serde_json_lenient::from_slice(&stored_spec(&state, id).unwrap()).unwrap();
            stored_spec_root_refusal(&stored, boxes::UNTYPED_BOX_TYPE)
                .unwrap_or_else(|e| panic!("{name}: a start from the stored spec: {e}"));
            created.push(id);
        }
        let listed = mngr.list_boxes(None).await.unwrap();
        for id in created {
            let entry = listed
                .iter()
                .find(|entry| entry.box_id == id)
                .expect("the box is listed");
            assert_eq!(entry.type_root.as_deref(), Some("box"), "{entry:?}");
            assert!(!entry.is_of_type_noun(boxes::SESSION_BOX_TYPE), "{entry:?}");
            assert!(!entry.is_of_type_noun(boxes::TASK_BOX_TYPE), "{entry:?}");
        }
    }

    /// BOX-001: a create whose spec's attributes the creating verb does not
    /// admit is refused with exit 3 naming the attribute, and files no
    /// record. The check reads attributes, never the type: a `task` spec
    /// with no `[execution]` runs a command through the entrypoint its root
    /// implies, so a run admits it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_refuses_a_spec_whose_attributes_break_the_verb() {
        use minimald_rpc::CreatingVerb::{Session, Task};
        let (_state, _cache, mngr) = manager().await;
        let spec = |box_type: &str,
                    pty: Option<bool>,
                    exec: Option<Option<&str>>,
                    lifetime: Option<&str>| {
            let mut spec = serde_json_lenient::json!({
                "v": 0,
                "entry": "check",
                "box": {"type": box_type},
                "install": {"packages": []},
                "network": {"mode": "host_ip"},
            });
            if let Some(pty) = pty {
                spec["io"] = serde_json_lenient::json!({"pty_enabled": pty});
            }
            match exec {
                Some(Some(command)) => {
                    spec["execution"] = serde_json_lenient::json!({"exec": [command]});
                }
                Some(None) => spec["execution"] = serde_json_lenient::json!({}),
                None => {}
            }
            if let Some(lifetime) = lifetime {
                spec["box"]["lifetime"] = serde_json_lenient::json!(lifetime);
            }
            spec
        };
        for (name, verb, sent, message) in [
            (
                "start-runs-command",
                Session,
                spec("box", Some(false), Some(Some("make")), None),
                "The box spec runs a command and sets `io.pty_enabled` to `false`. A start \
                 creates a box that runs a command only with a terminal. No box was created. \
                 Run `min box run check` to run it.",
            ),
            (
                "start-no-terminal",
                Session,
                spec("box", Some(false), Some(None), None),
                "The box spec sets `io.pty_enabled` to `false`. A start creates only boxes \
                 with a terminal. No box was created.",
            ),
            (
                "task-as-session",
                Session,
                spec("task", Some(false), None, None),
                "The box spec runs a command and sets `io.pty_enabled` to `false`. A start \
                 creates a box that runs a command only with a terminal. No box was created. \
                 Run `min box run check` to run it.",
            ),
            (
                "run-terminal",
                Task,
                spec("box", Some(true), Some(None), None),
                "The box spec sets `io.pty_enabled` to `true`. A run creates only boxes \
                 with no terminal. No box was created. Run `min box start check` to start it.",
            ),
            (
                "run-no-command",
                Task,
                spec("box", Some(false), Some(None), None),
                "The box spec runs no command. A run creates only boxes that run one. \
                 No box was created.",
            ),
            (
                "session-as-task",
                Task,
                spec("session", Some(true), None, None),
                "The box spec sets `io.pty_enabled` to `true`. A run creates only boxes \
                 with no terminal. No box was created. Run `min box start check` to start it.",
            ),
            (
                "run-until-stopped",
                Task,
                spec(
                    "box",
                    Some(false),
                    Some(Some("make")),
                    Some("until_stopped"),
                ),
                "The box spec sets `box.lifetime` to `until_stopped`. A run creates only \
                 boxes whose lifetime is `until_complete`. No box was created.",
            ),
            (
                "pty-unstated",
                Task,
                spec("box", None, Some(Some("make")), None),
                "The box spec does not set `io.pty_enabled`. No box was created.",
            ),
        ] {
            let mut config = config(name, "/home/dev/proj");
            config.creating_verb = verb;
            let err = mngr
                .create_box_with_spec(config, Some(sent), None, None)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{name}");
            let refusal = err
                .get_ref()
                .and_then(|e| e.downcast_ref::<VerbAttributeRefusal>())
                .unwrap_or_else(|| panic!("{name}: a verb attribute refusal: {err}"));
            assert_eq!(refusal.exit_code(), 3);
            assert_eq!(refusal.to_string(), message, "{name}");
            // The reply to the client carries the exit code (rpc.rs).
            assert_eq!(admission_refusal(&err), Some(3), "{name}");
            assert!(
                mngr.get_record(BoxKeyPredicate::Name(name.to_string()))
                    .await
                    .unwrap()
                    .is_none(),
                "{name}: a refused create files no record"
            );
        }

        for (name, verb, sent) in [
            ("task-implied", Task, spec("task", Some(false), None, None)),
            ("ci-implied", Task, {
                let mut sent = spec("ci", Some(false), None, None);
                sent["type"] = serde_json_lenient::json!({"root": "task"});
                sent
            }),
            (
                "box-run",
                Task,
                spec("box", Some(false), Some(Some("make")), None),
            ),
            (
                "box-start",
                Session,
                spec("box", Some(true), Some(None), Some("until_stopped")),
            ),
            (
                "session-implied",
                Session,
                spec("session", Some(true), None, None),
            ),
            // BOX-160: a start admits a command on a terminal, and runs it there.
            (
                "start-runs-command-pty",
                Session,
                spec("box", Some(true), Some(Some("make")), None),
            ),
            (
                "session-exec",
                Session,
                spec("session", Some(true), Some(Some("make")), None),
            ),
        ] {
            let mut config = config(name, "/home/dev/proj");
            config.creating_verb = verb;
            mngr.create_box_with_spec(config, Some(sent), None, None)
                .await
                .unwrap_or_else(|err| panic!("{name}: the verb admits the spec: {err}"));
        }
    }

    /// BOX-063: a create whose spec's type is built on a root this release
    /// does not create boxes of is refused with exit 3 and files no record,
    /// whatever its attributes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_refuses_a_spec_built_on_an_unsupported_root() {
        let (_state, _cache, mngr) = manager().await;
        for (name, box_type, root, message) in [
            (
                "agent-run",
                "agent",
                None,
                "The box spec names the built-in type `agent`. This release does not create \
                 boxes of the built-in type `agent`. No box was created.",
            ),
            (
                "derived-build-run",
                "ci",
                Some("build"),
                "The box spec names the type `ci`, which extends the built-in type `build`. \
                 This release does not create boxes of the built-in type `build`. \
                 No box was created.",
            ),
        ] {
            let mut sent = serde_json_lenient::json!({
                "v": 0,
                "entry": "check",
                "box": {"type": box_type},
                "io": {"pty_enabled": false},
                "execution": {"exec": ["make"]},
                "install": {"packages": []},
                "network": {"mode": "host_ip"},
            });
            if let Some(root) = root {
                sent["type"] = serde_json_lenient::json!({"root": root});
            }
            let mut config = config(name, "/home/dev/proj");
            config.creating_verb = minimald_rpc::CreatingVerb::Task;
            let err = mngr
                .create_box_with_spec(config, Some(sent), None, None)
                .await
                .unwrap_err();
            let refusal = err
                .get_ref()
                .and_then(|e| e.downcast_ref::<UnsupportedRootRefusal>())
                .unwrap_or_else(|| panic!("{name}: an unsupported root refusal: {err}"));
            assert_eq!(refusal.to_string(), message, "{name}");
            assert_eq!(admission_refusal(&err), Some(3), "{name}");
            assert!(
                mngr.get_record(BoxKeyPredicate::Name(name.to_string()))
                    .await
                    .unwrap()
                    .is_none(),
                "{name}: a refused create files no record"
            );
        }
    }

    /// BOX-001: the record holds the project root the client resolved, not
    /// the working path. A client that sends no root gets the working path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_records_project_root() {
        let (_state, _cache, mngr) = manager().await;
        let mut rooted = config("rooted", "/home/dev/proj/sub");
        rooted.project_root = Some(paths::HostAbsPath::try_new("/home/dev/proj").unwrap());
        let id = mngr.create_session(rooted, None).await.unwrap();
        assert_eq!(
            record(&mngr, id).await.project_root,
            Some(paths::HostAbsPath::try_new("/home/dev/proj").unwrap())
        );

        let id = mngr
            .create_session(config("older-client", "/home/dev/proj/sub"), None)
            .await
            .unwrap();
        assert_eq!(
            record(&mngr, id).await.project_root,
            Some(paths::HostAbsPath::try_new("/home/dev/proj/sub").unwrap())
        );
    }
}

/// [`BoxManagerHandle::ended_box`] against a delete in flight (BOX-017).
#[cfg(test)]
mod ended_box_tests {
    use super::*;
    use boxes::wire::primitives::{
        WireHookScript, WireLifecycleHook, WireProvenancedHook, WireSource,
    };
    use boxes::wire::request::WireContribution;
    use tempfile::TempDir;

    fn daemon_abs(p: &std::path::Path) -> DaemonAbsPath {
        DaemonAbsPath::try_new(p.to_str().unwrap()).unwrap()
    }

    /// A manager over fresh state and cache directories, its boxes on the
    /// mock launcher.
    async fn manager() -> (TempDir, TempDir, BoxManagerHandle) {
        let state = TempDir::new().unwrap();
        let cache = TempDir::new().unwrap();
        let switch = Arc::new(Mutex::new(crate::net::SwitchClient::new(
            "/nonexistent/gvproxy",
            state.path().join("gvproxy"),
        )));
        let mctx_config = mctx::ConfigBuilder::new()
            .with_cache_dir(cache.path())
            .with_state_dir(state.path())
            .with_daemon_id("test".to_string())
            .build()
            .unwrap();
        let daemon_ctx = Arc::new(mctx::DaemonContext::init(mctx_config).unwrap());
        let mngr = BoxManager::init_with_bep_identity(
            daemon_abs(state.path()),
            daemon_abs(cache.path()),
            daemon_ctx,
            switch,
            false,
            Some(published_identity_path(state.path())),
        )
        .await
        .unwrap();
        (state, cache, mngr)
    }

    fn config(name: &str) -> minimald_rpc::BoxConfig {
        minimald_rpc::BoxConfig {
            name: Some(name.to_string()),
            project_path: paths::HostAbsPath::try_new("/proj").unwrap(),
            network: boxes::NetworkMode::default(),
            policy: Default::default(),
            task_addresses: Vec::new(),
            box_id: None,
            box_addresses: None,
            hooks_enabled: true,
            ends_with_run: false,
            attrs: Default::default(),
            sealed_deliveries: Vec::new(),
            root_certificate: None,
            host_trusted_cas: Vec::new(),
            creating_verb: minimald_rpc::CreatingVerb::Session,
            project_root: None,
            host_ip_registration: None,
            project_name: None,
        }
    }

    /// Creates the box `name` and activates it with the `on_destroy` hook
    /// `body`.
    async fn active_box(mngr: &BoxManagerHandle, name: &str, body: String) -> SessionId {
        let id = mngr.create_session(config(name), None).await.unwrap();
        let handle = mngr
            .get_session(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the new box resolves");
        let contribution = WireContribution {
            lifecycle_hooks: vec![WireProvenancedHook {
                hook: WireLifecycleHook {
                    on_destroy: Some(WireHookScript::Inline {
                        body,
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        };
        assert!(
            handle
                .configure_loadout(contribution)
                .await
                .unwrap()
                .is_none()
        );
        handle.finalize().await.unwrap();
        id
    }

    /// A delete that has started hides the box from `ended_box`, as it
    /// does from every other read: the read hands out no paths of a box
    /// that the delete is about to remove.
    ///
    /// The delete message goes into the manager's mailbox ahead of the
    /// read, with no wait for its answer. The mailbox is served in order,
    /// one message at a time, and the delete puts the box in the
    /// tearing-down set before the manager takes the next message. So the
    /// read lands after the delete has started: inside its window, or
    /// after it removed the record. A stopped box's delete has no hook
    /// that a test can hold open, because no actor hosts an ended box.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ended_box_refuses_a_box_whose_delete_has_started() {
        let (_state, _cache, mngr) = manager().await;
        let id = active_box(&mngr, "ended", "true".to_string()).await;
        mngr.stop_box_with_grace(id, false, std::time::Duration::from_secs(5))
            .await
            .expect("the stop succeeds");
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while mngr.running_count().await != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the stopped box's actor did not end");
        let ended = mngr
            .ended_box(id)
            .await
            .unwrap()
            .expect("a stopped box with no delete in flight is served");
        assert!(
            std::path::Path::new(ended.paths.working.as_str()).exists(),
            "the stopped box keeps its files"
        );

        let (send, deleted) = Responder::channel();
        mngr.sender
            .send(ManagerMessage::DeleteSession(id, false, send))
            .await
            .expect("the manager takes the delete");
        assert!(
            mngr.ended_box(id).await.unwrap().is_none(),
            "a box whose delete has started hands out no paths"
        );

        deleted
            .await
            .expect("the manager answers the delete")
            .expect("the delete succeeds");
        assert!(mngr.ended_box(id).await.unwrap().is_none());
        assert!(
            mngr.get_record(BoxKeyPredicate::Id(id))
                .await
                .unwrap()
                .is_none(),
            "the delete removed the record"
        );
    }
}
