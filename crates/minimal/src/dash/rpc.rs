//! Daemon RPC for the TUI: host discovery, refresh, and the session actions, over
//! [`minimal_client`]. A host is one daemon socket: the native `minimald`'s, plus one per VM on
//! the `minvmd` backend.

#[cfg(test)]
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::{SessionRpc, session_rpc_failed};
use anyhow::Context as _;
use boxes::{BoxPolicy, EffectiveBoxPolicy, NetworkMode, SessionId};
use minimal_client::Client;
use minimald_rpc::{
    BoxConfig, CreateSession, CreateSessionRequest, DestroySession, DestroySessionRequest,
    Errorable, GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest, GetSessionRecord,
    GetSessionRecordRequest, GetVersion, ListSessions, OneshotSshRpc, RenameSession,
    RenameSessionRequest,
};

/// Deadline for the UI-loop RPCs. The draw loop awaits these inline, so a wedged but connected
/// daemon (a suspended microVM behind libkrun's always-accepting bridge) must fail fast.
const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Per-attempt deadline when reconnecting a host mid-run. Connect retries absorb about 2s, so
/// anything longer is a wedged acceptor.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

/// The host kinds in probe order: `false` is the host `minimald`'s socket, `true` the microVM
/// backend's, which is one socket per VM (see [`probe_candidates`]).
const PROBES: &[bool] = &[false, true];

const HOST_LABEL: &str = "host";

#[must_use]
pub fn host_kind_of_label(label: &str) -> paths::HostKind {
    if label == HOST_LABEL {
        paths::HostKind::Minimald
    } else {
        paths::HostKind::Minvmd
    }
}

/// The default VM's sidebar group label. Saved dashboard state ([`state::DashState`]) records it,
/// and `host_rank` orders it first among VMs.
const DEFAULT_VM_LABEL: &str = "vm";

/// The sidebar label of a VM's host group: the VM's own name, or [`DEFAULT_VM_LABEL`] for the
/// default VM.
///
/// A VM named `host` or `vm` would share a label with another host. The dashboard keys refresh,
/// attach and saved state by label alone, and [`connect_missing`] skips a candidate whose label a
/// connected host carries, so that VM's boxes would never reach the host list. Those names are
/// escaped to `vm:host` and `vm:vm`, which no VM name can spell because
/// [`paths::validate_vm_name`] admits no colon.
fn vm_label(vm: &str) -> String {
    if vm == paths::DEFAULT_VM_NAME {
        DEFAULT_VM_LABEL.to_string()
    } else if vm == HOST_LABEL || vm == DEFAULT_VM_LABEL {
        format!("{DEFAULT_VM_LABEL}:{vm}")
    } else {
        vm.to_string()
    }
}

pub struct Host {
    /// Sidebar group label: `host`, `vm`, or a named VM's name (see [`vm_label`]).
    pub label: String,
    /// The daemon's SSH socket, for attach and for background tasks that need their own
    /// connection.
    pub sock: std::path::PathBuf,
    pub client: Client,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host").field("label", &self.label).finish()
    }
}

#[derive(Debug, Clone)]
pub struct HostData {
    pub label: String,
    pub version: String,
    pub sessions: Vec<minimald_rpc::ListSessionsEntry>,
}

/// The `(label, socket)` probe candidates in probe order: the host `minimald`'s socket, then the
/// default VM's and every named VM's.
fn probe_candidates(minimal_dir: Option<&Path>) -> Vec<(String, PathBuf)> {
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for &vm_side in PROBES {
        if !vm_side {
            let Ok(sock) = minimal_client::resolve_socket_path(minimal_dir, false) else {
                continue;
            };
            push_candidate(&mut candidates, HOST_LABEL.to_string(), sock);
            continue;
        }
        let Ok(vms) = minimal_client::enumerate_vm_sockets(minimal_dir, true) else {
            continue;
        };
        for vm in vms {
            push_candidate(&mut candidates, vm_label(&vm.vm), vm.sock);
        }
    }
    candidates
}

/// Adds a candidate, deduped by socket path. Two probes can resolve to one socket (on macOS the
/// host kind maps to the minvmd state dir), so the later, more specific label wins and one daemon
/// is never listed twice.
fn push_candidate(candidates: &mut Vec<(String, PathBuf)>, label: String, sock: PathBuf) {
    if let Some(existing) = candidates.iter_mut().find(|(_, s)| *s == sock) {
        existing.0 = label;
        return;
    }
    candidates.push((label, sock));
}

/// A provider the dashboard reached and did not join, because its daemon is not this `min`'s
/// build. Nothing is asked of it past the version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedHost {
    pub label: String,
    /// `None` when the version check timed out or failed.
    pub daemon_version: Option<String>,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct Discovered {
    pub hosts: Vec<Host>,
    pub refused: Vec<RefusedHost>,
}

/// The version gate applied to each provider on its own connection. `cli` is this `min`'s build
/// and `allow_skew` is [`minimal_client::SKEW_OVERRIDE_VAR`]. Both are fields so tests can set the
/// override without a process-global env var.
#[derive(Debug, Clone)]
pub(crate) struct VersionGate {
    pub(crate) cli: String,
    pub(crate) allow_skew: bool,
    /// The answer to the version check for the provider at a label, in place of its daemon's own.
    /// Test daemons are all this build and all answer, and a test needs one that differs.
    #[cfg(test)]
    pub(crate) reports: HashMap<String, Result<String, String>>,
}

impl VersionGate {
    fn this_build() -> Self {
        Self {
            cli: version::VERSION.to_string(),
            allow_skew: minimal_client::skew_override_set(),
            #[cfg(test)]
            reports: HashMap::new(),
        }
    }

    /// `host` is the provider's name as `min host list` prints it, when this machine's state dir
    /// names it, and goes into the refusal's next step.
    fn admit(&self, label: &str, host: Option<&str>, daemon: &str) -> Result<(), RefusedHost> {
        if daemon == self.cli {
            return Ok(());
        }
        if self.allow_skew {
            tracing::info!(
                provider = label,
                cli = %self.cli,
                daemon,
                "provider build is skewed; joined under the override"
            );
            return Ok(());
        }
        Err(RefusedHost {
            label: label.to_string(),
            daemon_version: Some(daemon.to_string()),
            message: dash_skew_message(&self.cli, daemon, host),
        })
    }
}

/// The refusal for a provider whose build is not this `min`'s. It does not tell the user to run
/// the dashboard again, because the dashboard starts no daemon, and the override applies when
/// `min dash` opens.
fn dash_skew_message(cli: &str, daemon: &str, host: Option<&str>) -> String {
    let again = match host {
        Some(host) => format!(
            "The dashboard lists {host} again when its daemon runs the same build as this min."
        ),
        None => "The dashboard lists the host again when its daemon runs the same build as \
                 this min."
            .to_string(),
    };
    format!(
        "{} {} {again} Run `{}=1 min dash` to use it anyway.",
        minimald_rpc::version_skew_lead(cli, daemon, host),
        minimald_rpc::version_skew_stop_steps(host),
        minimal_client::SKEW_OVERRIDE_VAR,
    )
}

/// The refusal for a provider whose daemon connected but gave no version. The cause goes to the
/// log and not here, because it can name an RPC.
fn dash_unanswered_message(host: Option<&str>) -> String {
    match host {
        Some(host) => format!(
            "The minimald on {host} gave no version when the dashboard asked for it, so the \
             dashboard does not use {host}. \
             Run `min host show {host}` to see the state of {host}. \
             The dashboard asks {host} again while it runs."
        ),
        None => "The minimald of this provider gave no version when the dashboard asked for \
                 it, so the dashboard does not use it. \
                 Run `min host list` to see the state of each host. \
                 The dashboard asks it again while it runs."
            .to_string(),
    }
}

fn host_name_at(minimal_dir: Option<&Path>, sock: &Path) -> Option<String> {
    let hosts = crate::cmd::hosts::local_hosts(minimal_dir).ok()?;
    hosts
        .into_iter()
        .find(|h| h.socket() == sock)
        .map(|h| h.name)
}

/// Nothing else is asked of a new connection until `gate` admits it. A daemon that gives no
/// version is refused, since its build cannot be told.
async fn admit_version_gated(
    client: &mut Client,
    gate: &VersionGate,
    label: &str,
    sock: &Path,
    minimal_dir: Option<&Path>,
) -> Result<(), RefusedHost> {
    let answer = timed::<GetVersion>(client, ())
        .await
        .map(|v| v.version)
        .map_err(|e| format!("{e:#}"));
    #[cfg(test)]
    let answer = gate.reports.get(label).cloned().unwrap_or(answer);
    let host = host_name_at(minimal_dir, sock);
    match answer {
        Ok(daemon) => gate.admit(label, host.as_deref(), &daemon),
        Err(error) => {
            tracing::warn!(provider = label, %error, "daemon gave no version; refused");
            Err(RefusedHost {
                label: label.to_string(),
                daemon_version: None,
                message: dash_unanswered_message(host.as_deref()),
            })
        }
    }
}

/// Probes the known socket paths and connects to each reachable daemon. A socket that does not
/// exist is skipped without a connect attempt, so a down host costs no connect-retry delay.
///
/// Each connection is version-gated on its own: a provider of another build is returned in
/// [`Discovered::refused`] and never joined, unless the override var admits it.
pub async fn discover(minimal_dir: Option<&Path>) -> Discovered {
    discover_gated(minimal_dir, &VersionGate::this_build()).await
}

pub(crate) async fn discover_gated(minimal_dir: Option<&Path>, gate: &VersionGate) -> Discovered {
    let mut found = Discovered::default();
    for (label, sock) in probe_candidates(minimal_dir) {
        if !sock.exists() {
            continue;
        }
        let mut client = match Client::connect(&sock).await {
            Ok(client) => client,
            Err(e) => {
                tracing::warn!(provider = label, error = %e, "socket present but daemon unreachable");
                continue;
            }
        };
        match admit_version_gated(&mut client, gate, &label, &sock, minimal_dir).await {
            Ok(()) => found.hosts.push(Host {
                label,
                sock,
                client,
            }),
            Err(refused) => {
                tracing::warn!(provider = label, "provider refused");
                found.refused.push(refused);
            }
        }
    }
    found
}

/// Connects to any canonical host not already served, so a daemon that (re)appears mid-run joins
/// the dashboard. Each attempt is bounded by [`CONNECT_TIMEOUT`] so a wedged acceptor can't stall
/// the UI loop.
///
/// Version-gated per connection like [`discover`]. A provider of another build is not joined and
/// does not fail the loop. The returned list is every provider this pass refused, so one that has
/// since stopped or come back on this build drops out of it.
pub async fn connect_missing(
    hosts: &mut Vec<Host>,
    minimal_dir: Option<&Path>,
) -> Vec<RefusedHost> {
    connect_missing_gated(hosts, minimal_dir, &VersionGate::this_build()).await
}

pub(crate) async fn connect_missing_gated(
    hosts: &mut Vec<Host>,
    minimal_dir: Option<&Path>,
    gate: &VersionGate,
) -> Vec<RefusedHost> {
    let mut refused = Vec::new();
    for (label, sock) in probe_candidates(minimal_dir) {
        if hosts.iter().any(|p| p.label == label || p.sock == sock) {
            continue;
        }
        if !sock.exists() {
            continue;
        }
        let mut client = match tokio::time::timeout(CONNECT_TIMEOUT, Client::connect(&sock)).await {
            Ok(Ok(client)) => client,
            Ok(Err(e)) => {
                tracing::debug!(provider = label, error = %e, "provider reconnect failed");
                continue;
            }
            Err(_) => {
                tracing::debug!(provider = label, "provider reconnect timed out");
                continue;
            }
        };
        match admit_version_gated(&mut client, gate, &label, &sock, minimal_dir).await {
            Ok(()) => {
                tracing::info!(provider = label, "provider connected");
                hosts.push(Host {
                    label,
                    sock,
                    client,
                });
            }
            Err(refusal) => {
                tracing::debug!(provider = label, "provider refused");
                refused.push(refusal);
            }
        }
    }
    refused
}

async fn timed<R: OneshotSshRpc>(
    client: &mut Client,
    request: R::Request<'_>,
) -> Result<R::Response, anyhow::Error>
where
    R::Response: serde::de::DeserializeOwned,
{
    tokio::time::timeout(RPC_TIMEOUT, client.oneshot_rpc::<R>(request))
        .await
        .map_err(|_| anyhow::anyhow!("{} RPC timed out after {RPC_TIMEOUT:?}", R::NAME))?
}

pub async fn refresh(host: &mut Host) -> Result<HostData, anyhow::Error> {
    let version = timed::<GetVersion>(&mut host.client, ())
        .await
        .context("GetVersion RPC failed")?;
    let mut sessions = timed::<ListSessions>(&mut host.client, ())
        .await
        .context("ListSessions RPC failed")?
        .sessions;
    // The daemon cannot probe git (on macOS it runs in the minvmd guest),
    // so fill each session's git context host-side before rendering.
    minimal_client::fill_git_info(&mut sessions).await;
    Ok(HostData {
        label: host.label.clone(),
        version: version.version,
        sessions,
    })
}

/// The session's record and effective networking policy, for the detail pane. The policy has its
/// egress half resolved to what the gate enforces, so the pane can mark `(default)` when the
/// deny-all a session is held to is the rollout's default and not its own declaration.
///
/// A failed policy lookup does not cost the pane its record. It comes back as the policy's `Err`.
pub async fn fetch_detail(
    host: &mut Host,
    id: SessionId,
) -> Result<(Option<boxes::Record>, Result<EffectiveBoxPolicy, String>), anyhow::Error> {
    let record = timed::<GetSessionRecord>(&mut host.client, GetSessionRecordRequest::Id(id))
        .await
        .context("GetSessionRecord RPC failed")?
        .record;
    let policy = match timed::<GetEffectiveSessionPolicy>(
        &mut host.client,
        GetEffectiveSessionPolicyRequest::Id(id),
    )
    .await
    .context("GetEffectiveSessionPolicy RPC failed")
    {
        Ok(Errorable::Ok(policy)) => Ok(policy),
        Ok(Errorable::Err { error }) => Err(error),
        Err(e) => Err(format!("{e:#}")),
    };
    Ok((record, policy))
}

/// Snapshot the session's live terminal screen. `Ok(None)` when the session
/// has no running host (the daemon answers "session is not active").
pub async fn fetch_screen(
    host: &mut Host,
    id: SessionId,
) -> Result<Option<minimald_rpc::ScreenSnapshot>, anyhow::Error> {
    let resp = timed::<minimald_rpc::GetSessionScreen>(&mut host.client, id)
        .await
        .context("GetSessionScreen RPC failed")?;
    Ok(resp.ok())
}

async fn hold_box_name(sock: &Path, name: &str, id: SessionId, hold: bool) {
    crate::hold_box_name_with_vm_host(crate::control_sock_beside(sock), name, Some(id), hold).await;
}

/// The session's record, best-effort: `None` when it cannot be read.
pub async fn record_of(host: &mut Host, id: SessionId) -> Option<boxes::Record> {
    timed::<GetSessionRecord>(&mut host.client, GetSessionRecordRequest::Id(id))
        .await
        .ok()
        .and_then(|resp| resp.record)
}

/// Settles what an attach from the dashboard owes the VM host daemon beside `sock`, from the
/// session's `record` as [`record_of`] read it. The box's host row is asked back first, as
/// `min session attach` does, because the box's host may have ended and stayed down past the
/// daemon's detach grace, and the in-VM daemon relaunches it only while its row stands.
///
/// Returns the pair the row was registered with. An attach that ends in the shell-exit prompt's
/// Delete leaves no record to read it from, and [`crate::release_held_name_after_attach`] still
/// owes the row's withdrawal. `None` when the record cannot be read or holds no row.
///
/// The zone hold of a `host_ip` box's name is not re-made here. Only the CLI's attach and exec
/// re-send it (`rehold_held_name_before_attach`), because a re-hold owes the destroy-race undo
/// that follows it, and this path has no client to make that undo with. A session attached only
/// from the dashboard therefore carries a hold nothing re-makes, and after a VM host daemon
/// restart the reload expiry drops it once the reconfirm bound passes.
///
/// # Errors
///
/// The VM host daemon cannot be reached: the attach does not go ahead, and the status line shows
/// the message `min session attach` fails with. A daemon that answers late or refuses the resume
/// is a warn line, and the attach goes on.
pub async fn prepare_attach(
    sock: &Path,
    record: Option<boxes::Record>,
) -> anyhow::Result<Option<(boxes::BoxAddresses, Option<boxes::BoxId>)>> {
    minimal_client::box_registration::resume_box_row(sock, record.as_ref()).await?;
    // A `host_ip` box's egress, re-admitted as `min session attach` re-admits
    // it: a VM host daemon that restarted holds none, and its gate then drops
    // the box's frames outside the VM. Idempotent. The record was
    // read before the admit, so a session destroyed in between has its rules
    // retired here, with the retries, once a second lookup finds it gone.
    if let Some(record) = record.as_ref()
        && record.network == NetworkMode::HostNet
        && crate::host_ip_box_with_vm_host_declaring(
            minimal_client::box_registration::vm_host_control_sock(sock),
            record.id,
            record.policy.egress.clone(),
            record.policy.credentialed_upstream.is_some(),
            crate::HostIpBoxChange::Admit,
        )
        .await
    {
        match crate::attached_box_record(sock, record.id).await {
            Ok(None) => {
                crate::retire_host_ip_box_with_vm_host(
                    minimal_client::box_registration::vm_host_control_sock(sock),
                    record.id,
                    crate::HostIpBoxEnd::Destroyed,
                )
                .await;
            }
            // Only a session still there was admitted for good, as on
            // `min session attach`.
            Ok(Some(_)) => tracing::info!(
                session = %record.id,
                box = record.name.as_deref().unwrap_or("<unnamed>"),
                "admitted the host_ip box's egress on the VM host daemon"
            ),
            Err(_) => {}
        }
    }
    // The pair and the box id beside it, for the after-attach withdrawal:
    // the id proves a box renamed since its registration, and goes
    // only with a pair.
    Ok(record.and_then(|record| record.box_addresses.map(|pair| (pair, record.box_id))))
}

/// Settles what destroyed session `id` held on the VM host daemon beside `sock`: the row an
/// own-address box registered is withdrawn with the pair off its record, and a `host_ip` box's
/// zone hold is released.
async fn settle_destroyed_box(sock: &Path, id: SessionId, record: &boxes::Record) {
    // A `host_ip` box's egress goes with its session, named or not.
    // The retire is sent again when an exchange fails, so one lost exchange
    // leaves no gone box's rules in the gate's union.
    if record.network == NetworkMode::HostNet && record.box_addresses.is_none() {
        crate::retire_host_ip_box_with_vm_host(
            minimal_client::box_registration::vm_host_control_sock(sock),
            id,
            crate::HostIpBoxEnd::Destroyed,
        )
        .await;
    }
    let Some(name) = record.name.as_deref() else {
        return;
    };
    if let Some(addresses) = record.box_addresses {
        crate::withdraw_box_row_with_vm_host(sock, name, addresses, record.box_id).await;
    } else if crate::holds_name(record) {
        hold_box_name(sock, name, id, false).await;
    }
}

pub async fn destroy(host: &mut Host, id: SessionId) -> Result<(), anyhow::Error> {
    let record = record_of(host, id).await;
    match timed::<DestroySession>(
        &mut host.client,
        DestroySessionRequest {
            id,
            only_if_unfinalized: false,
        },
    )
    .await
    .context("DestroySession RPC failed")?
    {
        Errorable::Ok(_) => {
            if let Some(record) = record {
                settle_destroyed_box(&host.sock, id, &record).await;
            }
            Ok(())
        }
        Errorable::Err { error } => Err(anyhow::anyhow!(error)),
    }
}

pub async fn rename(host: &mut Host, id: SessionId, new_name: &str) -> Result<(), anyhow::Error> {
    let record = record_of(host, id).await;
    match timed::<RenameSession>(
        &mut host.client,
        RenameSessionRequest {
            id,
            new_name: new_name.to_string(),
        },
    )
    .await
    .context("RenameSession RPC failed")?
    {
        Errorable::Ok(_) => {
            // The same move `min session rename` and `min box rename` make:
            // the old name is withdrawn by the box's id and nothing is
            // retired, so a `host_ip` box keeps its egress rules.
            if let Some(record) = record {
                crate::rename_box_with_vm_host(
                    crate::control_sock_beside(&host.sock),
                    &record,
                    new_name,
                )
                .await;
            }
            Ok(())
        }
        Errorable::Err { error } => Err(anyhow::anyhow!(error)),
    }
}

/// The full activate flow behind the create form: create the record, upload the project tree and
/// the loadouts' staged hook scripts, send the contribution the caller composed, upload the
/// composition's attachment files, and finalize, so the new session comes up `Active`.
///
/// Connects its own client so it can run as a background task. A `ConfigureLoadout` that comes
/// back `Pending` aborts the session and tells the user to run `min session start` instead,
/// because the TUI has no gating wizard.
///
/// An own-address box on a VM-backed host registers its host row before the create, holds the
/// registration's lease until the session is active, and withdraws the row on any failure after
/// it exists ([`create_registering`]).
///
/// The caller resolves the upload root and its [`crate::UploadDecision`], so the TUI can ask its
/// own confirm before anything reaches the daemon. `Confirm` is answered against the create
/// form's modal first, and a declined answer arrives as [`crate::UploadDecision::Declined`]. The
/// loadout composition, staged hook scripts, and hook budget arrive as
/// [`crate::loadouts::ActivationInputs`], resolved against the same project path.
#[allow(clippy::too_many_arguments)]
pub async fn activate(
    sock: &Path,
    name: Option<String>,
    project_path: paths::HostAbsPath,
    upload_root: camino::Utf8PathBuf,
    network: NetworkMode,
    decision: crate::UploadDecision,
    mut inputs: crate::loadouts::ActivationInputs,
    picked: PickedEntry,
) -> Result<Activated, anyhow::Error> {
    // The version gate is the `must_match_version` on the create below and the version the reply
    // echoes back, not a `GetVersion` ahead of them: the create carries the check without an
    // extra round trip. Without a gate, `FinalizeSession` fails on a skewed pair after the record
    // exists, and the abort below destroys the session the user just created.
    let mut request = CreateSessionRequest::new(
        String::new(),
        project_path.clone(),
        network,
        BoxPolicy::default(),
    );
    // The form can leave the box unnamed. [`create_registering`] names it when it registers, and
    // otherwise the daemon does.
    request.config.name = name;
    // A daemon of another build refuses the create before it allocates anything. `None` under
    // the skew override.
    request.must_match_version = minimal_client::version_assertion();
    // A refusal here comes before the daemon sees anything. The grants are minted once the box
    // registers, in [`create_registering`].
    let entry = picked.name.clone();
    let (request, contribution, grants) = put_picked_entry_off_worker(
        request,
        std::mem::take(&mut inputs.contribution),
        upload_root.clone(),
        picked,
    )
    .await?;
    inputs.contribution = contribution;
    let mut client = Client::connect(sock).await?;
    let undeclared_own_ip =
        request.config.network == NetworkMode::OwnIp && request.config.policy.egress.is_none();
    let (created, mut row) = create_registering(
        sock,
        request.config.clone(),
        request.spec.as_ref(),
        &grants,
        &mut client,
        |client, config| {
            let mut request = request.clone();
            request.config = config;
            Box::pin(async move {
                client
                    .oneshot_rpc::<CreateSession>(request)
                    .await
                    .map_err(|error| session_rpc_failed(SessionRpc::CreateSession, error))
            })
        },
    )
    .await?;
    // A daemon that ignores the assertion echoes no version, and that silence is itself the skew.
    // Refuse before the upload and the finalize. The daemon reaps the unfinalized record when
    // this connection drops, and the row its registration bought is withdrawn.
    if let Err(error) = minimal_client::ensure_version_reported(created.daemon_version.as_deref()) {
        row.withdraw().await;
        return Err(error);
    }
    let id = created.id;
    let egress_deny_all_default = undeclared_own_ip && deny_all_default_binds(&created);
    // A `host_ip` box's egress is admitted on the VM host daemon before the box runs anything.
    // The guard retires it if the flow below fails.
    let mut host_ip_residency = crate::HostIpResidency::admit(
        minimal_client::box_registration::vm_host_control_sock(sock),
        id,
        request.config.network,
        request.config.policy.egress.as_ref(),
    )
    .await;

    // The registration's lease is held across the flow and committed only
    // once the session is active: until then a dashboard that dies leaves
    // the VM host daemon to withdraw the row on the lease's close.
    let lease = row.take_lease();
    let flow = minimal_client::box_registration::finalize_holding_lease(lease, async {
        // Quiet because the TUI owns the screen. The notices stay unrendered, since an empty
        // session is the caller's own answer.
        let outcome = crate::run_workspace_upload(
            &mut client,
            id,
            &upload_root,
            entry.as_deref(),
            decision,
            || Ok(false),
            crate::UploadProgress::Quiet,
        )
        .await?;
        // Upload the loadouts' external hook scripts before the configure:
        // the daemon gates `FinalizeSession` on the upload's ready-marker, and
        // a composition naming a script that never arrived cannot finalize.
        client
            .upload_hook_scripts(id, &inputs.hook_scripts)
            .await
            .context("Failed to upload lifecycle hook scripts")?;
        // Collect the attachment uploads before the contribution moves into the `ConfigureLoadout`
        // RPC. They land in the final composition of a `Materialized` response, the only one the
        // dashboard accepts, so the client is authoritative for them.
        let mut attachments = minimal_client::contribution_attachment_uploads(&inputs.contribution);
        minimal_client::dedup_attachment_uploads(&mut attachments);
        let configured = client
            .oneshot_rpc::<minimald_rpc::ConfigureLoadout>(minimald_rpc::ConfigureLoadoutRequest {
                session_id: id,
                contribution: inputs.contribution,
            })
            .await
            .map_err(|error| session_rpc_failed(SessionRpc::ConfigureLoadout, error))?;
        match configured {
            Errorable::Ok(minimald_rpc::ConfigureLoadoutResponse::Materialized) => {}
            Errorable::Ok(minimald_rpc::ConfigureLoadoutResponse::Pending { .. }) => {
                anyhow::bail!(
                    "this project needs approvals the dashboard cannot ask for; \
                     create it with `min session start` instead"
                );
            }
            Errorable::Err { error } => anyhow::bail!("{error}"),
        }
        // The composition's attachments must arrive between `ConfigureLoadout` and `FinalizeSession`:
        // the daemon's finalize gate refuses a composition whose attachment upload never completed.
        // Quiet, because a progress bar would corrupt the dashboard's screen.
        client
            .upload_attachments_quiet(id, &attachments)
            .await
            .context("uploading composition attachments")?;
        match client
            .oneshot_rpc_with_hook_budget::<minimald_rpc::FinalizeSession>(
                minimald_rpc::FinalizeSessionRequest {
                    session_id: id,
                    // The dashboard's status line does not render the yielded
                    // ports, so it does not ask for them.
                    report_shared_port_collisions: false,
                },
                inputs.hook_budget,
            )
            .await
            .context("FinalizeSession RPC failed")?
        {
            Errorable::Ok(ok) => Ok((ok.package_check_skipped, outcome)),
            Errorable::Err { error } => anyhow::bail!("{error}"),
        }
    })
    .await;

    // A failed flow must not orphan the record: a `Pending` stub would hold
    // its name and be reaped at the next daemon restart anyway.
    match flow {
        Ok((package_check_skipped, upload)) => {
            if let Some(residency) = host_ip_residency.as_mut() {
                residency.keep();
            }
            // The proxy keeps the box's egress once the session is active.
            if let Some(proxy) = row.proxy.take() {
                proxy.keep();
            }
            // A `host_ip` box holds its name in the zone (NODATA), read off the record so the
            // name the daemon gave is the one held.
            if let Ok(resp) = client
                .oneshot_rpc::<GetSessionRecord>(GetSessionRecordRequest::Id(id))
                .await
                && let Some(record) = resp.record.filter(crate::holds_name)
                && let Some(name) = record.name.as_deref()
            {
                hold_box_name(sock, name, id, true).await;
            }
            Ok(Activated {
                id,
                upload,
                package_check_skipped,
                egress_deny_all_default,
            })
        }
        Err(e) => {
            let _ = client
                .oneshot_rpc::<minimald_rpc::AbortSession>(minimald_rpc::AbortSessionRequest { id })
                .await;
            row.withdraw().await;
            Err(e)
        }
    }
}

/// The host row an own-address box's dashboard create registered with the VM host daemon. Its
/// creator owes it a withdrawal on every failure after it exists, by the id the registration
/// handed back, so a late withdrawal never removes a newer box. Empty for a box that registered
/// nothing: a native host, a `host_ip` or `none` box.
struct BoxRow {
    control_sock: Option<PathBuf>,
    name: Option<String>,
    registration: Option<minimal_client::box_registration::RegisteredWithVmHost>,
    /// The proxy's hold on the box's grants. Dropped by a failure, it
    /// makes the proxy forget the box's declared egress.
    proxy: Option<crate::mint::ProxyRegistration>,
}

impl BoxRow {
    /// Withdraws the row, best-effort. Does nothing for a box that registered none.
    async fn withdraw(&self) {
        minimal_client::box_registration::withdraw_box_row(
            self.control_sock.clone(),
            self.name.as_deref(),
            self.registration
                .as_ref()
                .map(|registration| registration.addresses),
            self.registration
                .as_ref()
                .and_then(|registration| registration.box_id),
        )
        .await;
    }

    fn take_lease(&mut self) -> Option<minimal_client::box_registration::BoxLease> {
        self.registration
            .as_mut()
            .and_then(|registration| registration.lease.take())
    }
}

type CreateFuture<'c> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = anyhow::Result<minimald_rpc::CreateSessionReply>>
            + Send
            + 'c,
    >,
>;

/// The dashboard's `CreateSession` with an own-address box's registration around it. On a
/// VM-backed host (`sock` in a VM host's host dir, with its control socket beside it, see
/// [`vm_host_control_sock`](minimal_client::box_registration::vm_host_control_sock)) the box
/// registers first, and the create carries the addresses the registration handed back, since the
/// in-VM daemon refuses an own-address box with none.
///
/// A box the form left unnamed takes the entry's `[box] name`. Failing that, a box that registers
/// takes the name the daemon derives from the project and the entry in `spec`
/// ([`derived_name`]), because the row is registered under the name and the daemon must give the
/// box the same one. A box that does not register goes unnamed, and the daemon derives the same
/// name. A name that a live row or a running box holds refuses the create, naming the holder.
/// Every failure after the row exists withdraws it, with its id.
///
/// On a native host, or for a box that is not own-address, nothing registers. `create` sends the
/// create request on `client`.
async fn create_registering<C: Send>(
    sock: &Path,
    mut config: BoxConfig,
    spec: Option<&serde_json_lenient::Value>,
    grants: &BoxGrants,
    client: &mut C,
    mut create: impl for<'c> FnMut(&'c mut C, BoxConfig) -> CreateFuture<'c>,
) -> anyhow::Result<(minimald_rpc::CreateSessionResponse, BoxRow)> {
    use minimal_client::box_registration::{
        control_sock_beside, register_box_beside, vm_host_control_sock,
    };
    let control_sock = control_sock_beside(sock);
    let registers = config.network == NetworkMode::OwnIp && vm_host_control_sock(sock).is_some();
    // A blank form name already took the entry's `[box] name` on the request, and the stored
    // spec carries no name. With neither, a box that registers takes the name derived from the
    // project name.
    if registers && config.name.is_none() {
        config.name = Some(derived_name(&config, spec));
    }
    tracing::info!(
        requested_name = ?config.name,
        registers,
        "dashboard create: the request carries the form's name, else the \
         derived name when the box registers, else none"
    );
    let mut row = BoxRow {
        control_sock,
        name: None,
        registration: None,
        proxy: None,
    };
    if let Some(name) = config.name.as_deref() {
        row.registration =
            match register_box_beside(sock, config.network, name, &config.policy).await {
                Ok(registered) => registered,
                // A live row holds the name. Refuse as the CLI does, with the held spelling and
                // the next step, not the raw text.
                Err(error) => {
                    let Some(held) = error
                        .downcast_ref::<minimal_client::box_registration::NameAlreadyHeld>()
                        .map(|refused| refused.held.clone())
                    else {
                        return Err(error);
                    };
                    return Err(crate::cmd::registration_held_name_refusal(
                        name, &held, None,
                    ));
                }
            };
    }
    row.name.clone_from(&config.name);
    config.box_addresses = row
        .registration
        .as_ref()
        .map(|registration| registration.addresses);
    config.task_addresses = row
        .registration
        .as_ref()
        .map(|registration| registration.task_addresses.clone())
        .unwrap_or_default();
    // The id the VM host daemon minted stays on the row, for the withdrawal. The create relays
    // none: the in-VM daemon takes the id from the VM host daemon alone.
    config.box_id = None;
    // Each grant is minted for the id the registration handed back, before the create. The
    // create carries each sealed value. A failed mint withdraws the row.
    let config = mint_box_grants(config, &mut row, grants).await?;
    let created = create(client, config).await;
    if let Ok(minimald_rpc::CreateSessionReply::Ok(created)) = created {
        return Ok((created, row));
    }
    // A failed create abandons the row its registration bought: no session
    // holds the pair. A held name keeps the reply's text, which names the
    // holder.
    row.withdraw().await;
    match created {
        Ok(minimald_rpc::CreateSessionReply::Err { error, .. }) => Err(anyhow::anyhow!(error)),
        Err(error) => Err(error),
        Ok(minimald_rpc::CreateSessionReply::Ok(_)) => unreachable!("a created box returned above"),
    }
}

/// Mints `grants` for the box id the registration on `row` handed back, and returns `config` with
/// each sealed value and the proxy's root certificate on it. The proxy's hold on the box goes on
/// `row`. A failed mint withdraws the row. The request built here only carries `config` to the
/// mint and is never sent.
async fn mint_box_grants(
    config: BoxConfig,
    row: &mut BoxRow,
    grants: &BoxGrants,
) -> anyhow::Result<BoxConfig> {
    let registered_id = row
        .registration
        .as_ref()
        .and_then(|registration| registration.box_id);
    let mut minting = CreateSessionRequest::new(
        String::new(),
        config.project_path.clone(),
        config.network,
        BoxPolicy::default(),
    );
    minting.config = config;
    row.proxy = crate::mint_into_request(
        &mut minting,
        row.name.as_deref(),
        registered_id,
        &grants.github,
        &grants.github_narrowings,
        &grants.store,
        grants.config_dir.clone(),
        row.control_sock.clone(),
        grants.proxy_log.clone(),
        &crate::ProxyHost::this_host(),
    )
    .await?;
    Ok(minting.config)
}

/// The name the daemon gives a create that asks for none, from the derivation the daemon and
/// `min box start` share ([`boxes::box_name::create_derived_name`]). A box registered under it
/// matches the box the daemon names.
fn derived_name(config: &BoxConfig, spec: Option<&serde_json_lenient::Value>) -> String {
    let root = config.project_root.as_ref().unwrap_or(&config.project_path);
    let project =
        boxes::box_name::request_project_name(config.project_name.as_deref(), Some(root.as_str()));
    boxes::box_name::create_derived_name(&project, spec, None)
}

#[derive(Debug)]
pub struct Activated {
    pub id: SessionId,
    /// What the tree upload did. The create's status line says which skip left the new box
    /// without the project.
    pub upload: crate::WorkspaceUpload,
    /// The daemon's package check stepped aside at finalize, so unknown package names surface at
    /// first exec. The status line says so.
    pub package_check_skipped: bool,
    /// The box is own-address with no egress section, on a daemon that has not opted out, so the
    /// deny-all default binds it and it reaches nothing outside itself. The status line says so.
    pub egress_deny_all_default: bool,
}

/// Whether the deny-all egress default binds the own-address box with no egress section that
/// `created` answers: the build's phase has it in force, and the daemon did not report an opt-out.
fn deny_all_default_binds(created: &minimald_rpc::CreateSessionResponse) -> bool {
    match boxes::EGRESS_DEFAULT_PHASE {
        boxes::EgressDefaultPhase::Announced => false,
        boxes::EgressDefaultPhase::InForce => created.deny_all_opt_out != Some(true),
    }
}

/// Resolves the upload root of `dir` and whether it is a VCS root, on a
/// blocking thread. The root is the directory that holds the project's
/// `minimal.toml`, or `dir` when there is none.
pub(super) async fn resolve_project_off_worker(
    dir: &camino::Utf8Path,
) -> Result<(camino::Utf8PathBuf, bool), anyhow::Error> {
    let dir = dir.to_path_buf();
    crate::spawn_blocking_in_one_project_reading(move || {
        // The TUI owns the screen: the create puts the file's hints on the
        // status line.
        let root = crate::resolve_upload_root_quiet(&dir)?;
        let repo = minimal_client::file_upload::is_vcs_root(root.as_std_path());
        Ok::<_, anyhow::Error>((root, repo))
    })
    .await
    .context("resolving the upload root")?
}

#[derive(Debug, Clone, Default)]
pub struct PickedEntry {
    /// The entry the create form picked. `None` applies the session entry
    /// pick that `min session start` makes with no entry.
    pub name: Option<String>,
    /// The gated loadouts of the selected-loadouts layer.
    pub(crate) selected: crate::SelectedLoadouts,
    /// Reads the client's store rules for the spec's `[secrets]`.
    pub(crate) global: Option<crate::GlobalArgs>,
}

impl PickedEntry {
    #[must_use]
    pub fn new(name: Option<String>) -> Self {
        Self {
            name,
            ..Self::default()
        }
    }
}

/// Puts the picked entry on the create request and its contribution: the
/// network and policy `min box start` gives the entry, the
/// entry's expansion, the project root `upload_root`, and the
/// box's spec with its hooks. The request's `name` is the spec's
/// `[box] name`, as `min box start --name` gives it. The request's network
/// mode is the form's: when it is the entry's own mode the start runs with no
/// `--network`, and otherwise the form's mode is the start's `--network`.
///
/// # Errors
///
/// Fails on a `minimal.toml` that does not load or expand, and when the
/// picked entry is not a session entry of the project. With no picked
/// entry, fails when no single session entry can be picked. Fails on the
/// entry's network or secret settings where `min box start` refuses them.
fn put_picked_entry(
    request: &mut CreateSessionRequest,
    contribution: &mut boxes::wire::request::WireContribution,
    upload_root: &camino::Utf8Path,
    picked: &PickedEntry,
) -> Result<BoxGrants, anyhow::Error> {
    put_picked_entry_with(
        request,
        contribution,
        upload_root,
        picked,
        &bep::store::HostStore,
    )
}

/// [`put_picked_entry`] with `store` as the host's native store.
pub(crate) fn put_picked_entry_with(
    request: &mut CreateSessionRequest,
    contribution: &mut boxes::wire::request::WireContribution,
    upload_root: &camino::Utf8Path,
    picked: &PickedEntry,
    store: &dyn bep::store::SecretStore,
) -> Result<BoxGrants, anyhow::Error> {
    let dir = request.config.project_path.as_utf8_path().to_path_buf();
    let box_name = request.config.name.clone();
    // The pick `min session start` makes: a typed entry the project does
    // not declare as a session is refused, and no entry picks one.
    // The only entry a start admits takes the place of the implicit
    // `default` session, as for a start with no entry name.
    // The entries and the settings checked below come from one read, so a
    // declared entry always has settings for the create to compare.
    let (bytes, _) = crate::project_file_read(&dir)?;
    let entries = match &bytes {
        Some(bytes) => mfile::entry::read_entries(bytes)
            .map_err(|error| crate::ProjectFileInvalid { error })?,
        None => Vec::new(),
    };
    let sole = bytes
        .as_deref()
        .and_then(|bytes| crate::sole_startable_entry(bytes, &entries));
    let picked_entry = match sole {
        Some(entry) if picked.name.as_deref().is_none_or(|name| name == entry.name) => entry,
        _ => crate::pick_start_entry(
            crate::TypeFilter::SESSION,
            None,
            &entries,
            picked.name.as_deref(),
        )?,
    };
    // The entry's attributes must fit a start, as for `min session start`. The refusal names the
    // dashboard, where the person started it.
    crate::refuse_entry_verb(
        bytes.as_deref(),
        &picked_entry,
        mfile::spec::CreateVerb::Start,
        "The dashboard",
    )?;
    let entry_io = bytes
        .as_deref()
        .filter(|_| !picked_entry.implicit)
        .map(|bytes| crate::picked_spec_io(bytes, &picked_entry))
        .transpose()?;
    let entry = picked_entry.name;
    // The entry's `[network]`, `[secrets]` and Box Egress Proxy settings,
    // through the checks `min box start` runs. The form opens with the
    // entry's own mode, so a form left as it opened starts the entry as
    // `min box start <entry>` does. A mode the person changed in the form is
    // the create's `--network`, and the form sets no other flag.
    let form_network = request.config.network;
    let own_network = entry_network_mode(&dir, &entry)?;
    let global = picked.global.clone().unwrap_or_default();
    let mut args = crate::cli::ActivateArgs::unflagged();
    if form_network != own_network {
        args.network = Some(
            crate::cli::parse_network_mode(form_network.word())
                .map_err(|error| anyhow::anyhow!(error))?,
        );
    }
    let checks = crate::check_project(
        &global,
        &mut args,
        &dir,
        Some(&entry),
        None,
        (Vec::new(), None),
        crate::ProjectPrompts::Dashboard,
        store,
        &picked.selected,
    )?;
    request.config.network = args.network_mode().into();
    request.config.policy = checks.policy;
    tracing::debug!(
        entry = %entry,
        network = request.config.network.word(),
        form_changed_network = form_network != own_network,
        egress = request.config.policy.egress.is_some(),
        github_grants = checks.github_grants.len(),
        store_grants = checks.store_grants.len(),
        "dashboard create: the request takes the entry's network and secret settings"
    );
    // The stored spec reads the expansion the checks read.
    let selected = crate::SelectedLoadouts {
        service_facts: checks.service_facts,
        ..picked.selected.clone()
    };
    crate::put_box_entry(
        request,
        contribution,
        &crate::BoxEntryCreate {
            dir: &dir,
            project_root: upload_root,
            entry: Some(&entry),
            entry_io,
            box_name: box_name.as_deref(),
            selected: &selected,
            global: picked.global.as_ref(),
            entry_args: &[],
        },
    )?;
    // The mint reads the GitHub reach of the spec the request
    // carries.
    let (github, github_narrowings) =
        crate::stamped_github_reach(request, (&checks.github_grants, &checks.github_narrowings))?;
    Ok(BoxGrants {
        github,
        github_narrowings,
        store: checks.store_grants,
        config_dir: global.config_dir,
        proxy_log: crate::proxy_log_path(global.minimal_dir.as_deref()),
    })
}

/// The grants a dashboard create mints once the box registers, and where the mint reads its
/// settings.
#[derive(Debug, Default)]
pub(crate) struct BoxGrants {
    github: Vec<String>,
    /// The narrowing of each GitHub grant whose scopes name repositories.
    github_narrowings: std::collections::BTreeMap<String, boxes::core::bep::Narrowing>,
    store: Vec<crate::mint::StoreGrant>,
    /// The `min --config-dir` override.
    config_dir: Option<PathBuf>,
    /// The proxy's log, which a refusal names when the proxy does not answer.
    proxy_log: Option<PathBuf>,
}

/// The network mode `min box start <entry>` gives `entry` of the project at `dir` with no
/// `--network`: the entry's `network.mode`, else the default mode.
///
/// # Errors
///
/// Fails on a `minimal.toml` that does not load, and on network settings that a start refuses to
/// read.
pub(crate) fn entry_network_mode(
    dir: &camino::Utf8Path,
    entry: &str,
) -> Result<NetworkMode, anyhow::Error> {
    let egress = crate::project_egress(dir, Some(entry))?;
    Ok(egress
        .mode
        .unwrap_or_else(|| crate::cli::default_network_mode().into()))
}

/// [`put_picked_entry`], off the async worker: it reads the project's
/// `minimal.toml` and the client configuration, and a stalled mount must
/// not stall the dashboard.
async fn put_picked_entry_off_worker(
    mut request: CreateSessionRequest,
    mut contribution: boxes::wire::request::WireContribution,
    upload_root: camino::Utf8PathBuf,
    picked: PickedEntry,
) -> Result<
    (
        CreateSessionRequest,
        boxes::wire::request::WireContribution,
        BoxGrants,
    ),
    anyhow::Error,
> {
    crate::spawn_blocking_in_one_project_reading(move || {
        let grants = put_picked_entry(&mut request, &mut contribution, &upload_root, &picked)?;
        Ok::<_, anyhow::Error>((request, contribution, grants))
    })
    .await
    .context("reading the session entry")?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dashboard resolves the upload root on a blocking thread from the start's one reading,
    /// so a `minimal.toml` written nearer the directory during the start does not move the root.
    #[tokio::test]
    async fn the_upload_root_comes_from_the_starts_reading() {
        let project = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(project.path())
            .unwrap()
            .to_path_buf();
        std::fs::write(root.join(mfile::MFILE_NAME), "[project]\nname = \"web\"\n").unwrap();
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        let (during, _) = crate::with_one_project_reading(async {
            crate::project_file_quiet(&sub).unwrap();
            std::fs::write(sub.join(mfile::MFILE_NAME), "[project]\nname = \"api\"\n").unwrap();
            resolve_project_off_worker(&sub).await
        })
        .await
        .unwrap();
        assert_eq!(during, root);

        let (after, _) = resolve_project_off_worker(&sub).await.unwrap();
        assert_eq!(after, sub);
    }

    /// A stand-in VM host daemon on `control_sock`: it answers one connection per reply in
    /// `replies`, in order, and hands back the request lines it read. Each connection is held
    /// open until the last one is answered, as a registration's lease is.
    fn fake_vm_host(
        control_sock: &Path,
        replies: Vec<minimald_rpc::BoxControlReply>,
    ) -> std::thread::JoinHandle<Vec<String>> {
        use std::io::{BufRead as _, Write as _};
        let listener = std::os::unix::net::UnixListener::bind(control_sock).unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            let mut lines = Vec::new();
            for reply in replies {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = std::io::BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut reply = serde_json_lenient::to_string(&reply).unwrap();
                reply.push('\n');
                reader.get_mut().write_all(reply.as_bytes()).unwrap();
                lines.push(line);
                held.push(reader);
            }
            lines
        })
    }

    /// A harness daemon behind the native host's socket (label `host`, host `local-minimald0`)
    /// and one behind the default VM's (label `vm`, host `local-minvmd0`), both under `dir`. The
    /// servers must outlive the test's connections.
    async fn two_providers(dir: &tempfile::TempDir) -> Vec<minimald::test_harness::TestServer> {
        let mut servers = Vec::new();
        for host_dir in ["local-minimald0", "local-minvmd0"] {
            let host_dir = dir.path().join("providers").join(host_dir);
            std::fs::create_dir_all(&host_dir).unwrap();
            let server = minimald::test_harness::TestServer::new().await;
            server.listen_on_uds(&host_dir.join("ssh.sock")).await;
            servers.push(server);
        }
        servers
    }

    /// The gate for this build, under which the provider labelled `vm`
    /// reports `0.0.0-skewed`.
    fn vm_skewed(allow_skew: bool) -> VersionGate {
        VersionGate {
            cli: version::VERSION.to_string(),
            allow_skew,
            reports: HashMap::from([("vm".to_string(), Ok("0.0.0-skewed".to_string()))]),
        }
    }

    fn vm_refusal() -> RefusedHost {
        RefusedHost {
            label: "vm".to_string(),
            daemon_version: Some("0.0.0-skewed".to_string()),
            message: format!(
                "This min is {}, and the minimald on local-minvmd0 is 0.0.0-skewed. \
                 The two work together only when they come from the same build. \
                 A command run across two builds can fail partway through and remove what it \
                 created. \
                 Run `min host stop local-minvmd0` to stop each running box on local-minvmd0 \
                 and then its daemon. \
                 If the daemon does not stop, run `min host stop local-minvmd0 --force`, which \
                 force-stops each box and then the daemon. \
                 The dashboard lists local-minvmd0 again when its daemon runs the same build as \
                 this min. \
                 Run `MINIMAL_ALLOW_VERSION_SKEW=1 min dash` to use it anyway.",
                version::VERSION
            ),
        }
    }

    fn labels(hosts: &[Host]) -> Vec<&str> {
        hosts.iter().map(|h| h.label.as_str()).collect()
    }

    #[tokio::test]
    async fn discover_refuses_only_the_skewed_provider() {
        let dir = tempfile::TempDir::new().unwrap();
        let _servers = two_providers(&dir).await;
        let found = discover_gated(Some(dir.path()), &vm_skewed(false)).await;
        assert_eq!(labels(&found.hosts), ["host"]);
        assert_eq!(found.refused, [vm_refusal()]);
    }

    #[tokio::test]
    async fn a_provider_that_gives_no_version_is_refused_with_its_own_text() {
        let dir = tempfile::TempDir::new().unwrap();
        let _servers = two_providers(&dir).await;
        let gate = VersionGate {
            cli: version::VERSION.to_string(),
            allow_skew: true,
            reports: HashMap::from([(
                "vm".to_string(),
                Err("GetVersion RPC timed out after 5s".to_string()),
            )]),
        };
        let unanswered = RefusedHost {
            label: "vm".to_string(),
            daemon_version: None,
            message: "The minimald on local-minvmd0 gave no version when the dashboard asked \
                      for it, so the dashboard does not use local-minvmd0. \
                      Run `min host show local-minvmd0` to see the state of local-minvmd0. \
                      The dashboard asks local-minvmd0 again while it runs."
                .to_string(),
        };
        let found = discover_gated(Some(dir.path()), &gate).await;
        assert_eq!(labels(&found.hosts), ["host"]);
        assert_eq!(
            found.refused,
            std::slice::from_ref(&unanswered),
            "the override does not admit it"
        );

        let mut hosts = Vec::new();
        let refused = connect_missing_gated(&mut hosts, Some(dir.path()), &gate).await;
        assert_eq!(labels(&hosts), ["host"]);
        assert_eq!(refused, [unanswered]);
    }

    #[tokio::test]
    async fn discover_admits_a_skewed_provider_under_the_override() {
        let dir = tempfile::TempDir::new().unwrap();
        let _servers = two_providers(&dir).await;
        let found = discover_gated(Some(dir.path()), &vm_skewed(true)).await;
        assert_eq!(labels(&found.hosts), ["host", "vm"]);
        assert!(found.refused.is_empty(), "{:?}", found.refused);
    }

    #[tokio::test]
    async fn connect_missing_surfaces_a_skewed_provider() {
        let dir = tempfile::TempDir::new().unwrap();
        let _servers = two_providers(&dir).await;
        let mut hosts = Vec::new();
        let refused = connect_missing_gated(&mut hosts, Some(dir.path()), &vm_skewed(false)).await;
        assert_eq!(labels(&hosts), ["host"]);
        assert_eq!(refused, [vm_refusal()]);

        let refused = connect_missing_gated(&mut hosts, Some(dir.path()), &vm_skewed(true)).await;
        assert_eq!(labels(&hosts), ["host", "vm"]);
        assert!(refused.is_empty(), "{refused:?}");
    }

    /// A VM host's host dir inside `dir`, which a dashboard's ssh socket and the VM host
    /// daemon's control socket share.
    fn vm_host_dir(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        host_dir
    }

    #[test]
    fn deny_all_default_binds_unless_the_daemon_opted_out() {
        let mut reply = created();
        assert!(
            deny_all_default_binds(&reply),
            "no field: the default binds"
        );
        reply.deny_all_opt_out = Some(false);
        assert!(deny_all_default_binds(&reply));
        reply.deny_all_opt_out = Some(true);
        assert!(!deny_all_default_binds(&reply), "an opted-out daemon");
    }

    fn own_ip_config(dir: &Path, name: Option<&str>) -> BoxConfig {
        let mut config = CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(
                camino::Utf8PathBuf::from_path_buf(dir.join("web-app")).unwrap(),
            )
            .unwrap(),
            NetworkMode::OwnIp,
            BoxPolicy::default(),
        )
        .config;
        config.name = name.map(str::to_string);
        config
    }

    fn created() -> minimald_rpc::CreateSessionResponse {
        serde_json_lenient::from_str(r#"{"id":"00000000-0000-0000-0000-000000000000"}"#)
            .expect("a create reply")
    }

    #[tokio::test]
    async fn tui_own_ip_create_registers_and_hands_addresses() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = vm_host_dir(&dir);
        let ssh_sock = host_dir.join("ssh.sock");
        let box_id = minimald_rpc::BoxId::from_bytes([7; 16]);
        let handed = minimald_rpc::RegisteredBox {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
            box_id,
            task_addresses: Vec::new(),
        };
        let server = fake_vm_host(
            &host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
            vec![minimald_rpc::BoxControlReply::Registered(handed.clone())],
        );
        let mut sent = Vec::new();
        let (_, row) = create_registering(
            &ssh_sock,
            own_ip_config(dir.path(), None),
            None,
            &BoxGrants::default(),
            &mut sent,
            |sent, config| {
                sent.push(config);
                Box::pin(async { Ok(minimald_rpc::CreateSessionReply::Ok(created())) })
            },
        )
        .await
        .expect("the registered box is created");
        let lines = server.join().unwrap();

        assert_eq!(lines.len(), 1, "one registration, one request");
        let request: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(lines[0].trim()).expect("the request is the wire type");
        let minimald_rpc::BoxControlRequest::Register(request) = request else {
            panic!("a registration is carried by the register verb");
        };
        assert!(request.hold, "the create holds its registration as a lease");
        assert_eq!(
            request.name, "web-app",
            "an unnamed box is registered under the derived name, not a minted one"
        );

        let [config] = sent.as_slice() else {
            panic!("one create, got {}", sent.len());
        };
        assert_eq!(
            config.name.as_deref(),
            Some(request.name.as_str()),
            "the create names the session the row was registered under"
        );
        assert_eq!(
            config.box_addresses,
            Some(boxes::BoxAddresses {
                switch_address: handed.switch_address,
                loopback_address: handed.loopback_address,
            }),
            "the create carries the handed addresses"
        );
        assert_eq!(config.box_id, None, "the create relays no box id");
        let registration = row.registration.as_ref().expect("the row is the create's");
        assert_eq!(registration.box_id, Some(box_id));
        assert!(
            registration.lease.is_some(),
            "the lease is held for the flow"
        );
    }

    #[tokio::test]
    async fn tui_activation_registers_task_slots_for_own_ip_box() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = vm_host_dir(&dir);
        let ssh_sock = host_dir.join("ssh.sock");
        let task_addresses = vec![
            std::net::Ipv4Addr::new(100, 64, 0, 3),
            std::net::Ipv4Addr::new(100, 64, 0, 4),
        ];
        let server = fake_vm_host(
            &host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
            vec![minimald_rpc::BoxControlReply::Registered(
                minimald_rpc::RegisteredBox {
                    switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
                    loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
                    box_id: minimald_rpc::BoxId::from_bytes([7; 16]),
                    task_addresses: task_addresses.clone(),
                },
            )],
        );
        let mut sent = Vec::new();
        create_registering(
            &ssh_sock,
            own_ip_config(dir.path(), Some("web")),
            None,
            &BoxGrants::default(),
            &mut sent,
            |sent, config| {
                sent.push(config);
                Box::pin(async { Ok(minimald_rpc::CreateSessionReply::Ok(created())) })
            },
        )
        .await
        .expect("the registered box is created");
        let lines = server.join().unwrap();
        let request: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(lines[0].trim()).expect("the request is the wire type");
        let minimald_rpc::BoxControlRequest::Register(request) = request else {
            panic!("a registration is carried by the register verb");
        };
        assert_eq!(
            request.task_slots,
            minimald_rpc::TASK_SLOTS_PER_BOX,
            "the registration asks for the box's task addresses"
        );
        let [config] = sent.as_slice() else {
            panic!("one create, got {}", sent.len());
        };
        assert_eq!(
            config.task_addresses, task_addresses,
            "the create carries the task addresses the host handed"
        );
    }

    #[tokio::test]
    async fn tui_own_ip_create_failure_withdraws_the_row() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = vm_host_dir(&dir);
        let ssh_sock = host_dir.join("ssh.sock");
        let box_id = minimald_rpc::BoxId::from_bytes([9; 16]);
        let addresses = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 3),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 1),
        };
        let server = fake_vm_host(
            &host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
            vec![
                minimald_rpc::BoxControlReply::Registered(minimald_rpc::RegisteredBox {
                    switch_address: addresses.switch_address,
                    loopback_address: addresses.loopback_address,
                    box_id,
                    task_addresses: Vec::new(),
                }),
                minimald_rpc::BoxControlReply::Addresses(addresses),
            ],
        );
        let failed = create_registering(
            &ssh_sock,
            own_ip_config(dir.path(), Some("web")),
            None,
            &BoxGrants::default(),
            &mut (),
            |(), _config| {
                Box::pin(async {
                    Ok(minimald_rpc::CreateSessionReply::refused(
                        "the project path is not a directory",
                    ))
                })
            },
        )
        .await;
        let error = match failed {
            Ok(_) => panic!("the refused create is the dashboard's error"),
            Err(error) => format!("{error:#}"),
        };
        assert_eq!(error, "the project path is not a directory");
        let lines = server.join().unwrap();

        assert_eq!(lines.len(), 2, "a registration, then its withdrawal");
        let request: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(lines[1].trim()).expect("the request is the wire type");
        let minimald_rpc::BoxControlRequest::Withdraw(request) = request else {
            panic!("the abandoned row goes by the withdraw verb");
        };
        assert_eq!(request.name, "web");
        assert_eq!(request.switch_address, addresses.switch_address);
        assert_eq!(request.loopback_address, addresses.loopback_address);
        assert_eq!(
            request.box_id,
            Some(box_id),
            "the withdrawal names the id the registration handed back"
        );
    }

    #[tokio::test]
    async fn tui_own_ip_create_refused_registration_creates_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = vm_host_dir(&dir);
        let ssh_sock = host_dir.join("ssh.sock");
        let server = fake_vm_host(
            &host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
            vec![minimald_rpc::BoxControlReply::Error {
                error: "the switch's address plan is exhausted".to_string(),
            }],
        );
        let failed = create_registering(
            &ssh_sock,
            own_ip_config(dir.path(), Some("web")),
            None,
            &BoxGrants::default(),
            &mut (),
            |(), _config| -> CreateFuture<'_> {
                panic!("no create is sent for a box that did not register")
            },
        )
        .await;
        let error = match failed {
            Ok(_) => panic!("the refused registration is the dashboard's error"),
            Err(error) => format!("{error:#}"),
        };
        assert!(
            error.starts_with("registering the box with the VM host daemon failed")
                && error.contains("address plan is exhausted"),
            "the refusal surfaces with its reason: {error}"
        );
        assert_eq!(server.join().unwrap().len(), 1);
    }

    /// The refusal is reached before the mint reads the home directory, so the test does not
    /// depend on a proxy on this host.
    #[tokio::test]
    async fn dashboard_create_with_grants_withdraws_the_row_when_the_mint_fails() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = vm_host_dir(&dir);
        let ssh_sock = host_dir.join("ssh.sock");
        let addresses = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 5),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 2),
        };
        let server = fake_vm_host(
            &host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
            vec![
                // A host that hands back no ids registers the box with no id.
                minimald_rpc::BoxControlReply::Addresses(addresses),
                minimald_rpc::BoxControlReply::Addresses(addresses),
            ],
        );
        let grants = BoxGrants {
            github: vec!["GH_TOKEN".to_string()],
            ..BoxGrants::default()
        };
        let failed = create_registering(
            &ssh_sock,
            own_ip_config(dir.path(), Some("web")),
            None,
            &grants,
            &mut (),
            |(), _config| -> CreateFuture<'_> {
                panic!("no create is sent for a box whose grants were not minted")
            },
        )
        .await;
        let error = match failed {
            Ok(_) => panic!("the failed mint is the dashboard's error"),
            Err(error) => format!("{error:#}"),
        };
        assert!(
            error.contains("GH_TOKEN"),
            "the refusal names the grant it could not mint: {error}"
        );
        let lines = server.join().unwrap();

        assert_eq!(lines.len(), 2, "a registration, then its withdrawal");
        let request: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(lines[1].trim()).expect("the request is the wire type");
        let minimald_rpc::BoxControlRequest::Withdraw(request) = request else {
            panic!("the row the failed mint abandons goes by the withdraw verb");
        };
        assert_eq!(request.name, "web", "the mint withdraws the row's name");
        assert_eq!(request.switch_address, addresses.switch_address);
        assert_eq!(request.loopback_address, addresses.loopback_address);
        assert_eq!(request.box_id, None, "the host handed back no id");
    }

    /// Native minimald's answerer door sits beside its ssh socket under the VM host's control
    /// socket name, and a registration must never be sent to it.
    #[tokio::test]
    async fn tui_own_ip_create_on_a_native_host_registers_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minimald0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let _answerer_door = std::os::unix::net::UnixListener::bind(
            host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
        )
        .unwrap();
        let mut sent = Vec::new();
        let (_, row) = create_registering(
            &host_dir.join("ssh.sock"),
            own_ip_config(dir.path(), None),
            None,
            &BoxGrants::default(),
            &mut sent,
            |sent, config| {
                sent.push(config);
                Box::pin(async { Ok(minimald_rpc::CreateSessionReply::Ok(created())) })
            },
        )
        .await
        .expect("the native create goes ahead");
        assert!(row.registration.is_none());
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].name, None);
        assert_eq!(sent[0].box_addresses, None);
    }

    #[tokio::test]
    async fn tui_attach_resumes_the_box_first() {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let addresses = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 4),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 2),
        };
        let server = fake_vm_host(
            &dir.path()
                .join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
            vec![minimald_rpc::BoxControlReply::Registered(
                minimald_rpc::RegisteredBox {
                    switch_address: addresses.switch_address,
                    loopback_address: addresses.loopback_address,
                    box_id: minimald_rpc::BoxId::from_bytes([3; 16]),
                    task_addresses: Vec::new(),
                },
            )],
        );
        let mut record = own_ip_record(Some(addresses));
        record.name = Some("web".to_string());
        let pair = prepare_attach(&ssh_sock, Some(record))
            .await
            .expect("the VM host answers the resume");
        assert_eq!(
            pair,
            Some((addresses, None)),
            "the attach keeps the pair it read"
        );
        let lines = server.join().unwrap();
        assert_eq!(lines.len(), 1, "one resume before the attach");
        let request: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(lines[0].trim()).expect("the request is the wire type");
        let minimald_rpc::BoxControlRequest::ResumeBox(request) = request else {
            panic!("the row is asked back by the resume verb");
        };
        assert_eq!(request.name, "web");
        assert_eq!(request.switch_address, addresses.switch_address);
        assert_eq!(request.loopback_address, addresses.loopback_address);
    }

    fn own_ip_record(box_addresses: Option<boxes::BoxAddresses>) -> boxes::Record {
        boxes::Record {
            id: SessionId::nil(),
            name: None,
            username: None,
            project_path: paths::HostAbsPath::try_new("/p").unwrap(),
            network: NetworkMode::OwnIp,
            policy: BoxPolicy {
                egress: None,
                ingress: None,
                credentialed_upstream: None,
                quic443: None,
            },
            status: boxes::BoxState::default(),
            reason: None,
            exit_code: None,
            signal: None,
            hooks_enabled: true,
            box_addresses,
            task_addresses: Vec::new(),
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
            attrs: Default::default(),
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::Written,
            created_before_0_8: false,
        }
    }

    #[tokio::test]
    async fn tui_destroy_withdraws_box_row() {
        use std::io::{BufRead as _, Write as _};
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let listener = std::os::unix::net::UnixListener::bind(
            dir.path()
                .join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
        )
        .unwrap();
        let handed = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
        };
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            reader
                .get_mut()
                .write_all(
                    b"{\"switch_address\":\"100.64.0.2\",\"loopback_address\":\"127.0.64.0\"}\n",
                )
                .unwrap();
            line
        });
        let record = boxes::Record {
            id: SessionId::nil(),
            name: Some("web".to_string()),
            username: None,
            project_path: paths::HostAbsPath::try_new("/p").unwrap(),
            network: NetworkMode::OwnIp,
            policy: BoxPolicy {
                egress: None,
                ingress: None,
                credentialed_upstream: None,
                quic443: None,
            },
            status: boxes::BoxState::default(),
            reason: None,
            exit_code: None,
            signal: None,
            hooks_enabled: true,
            task_addresses: Vec::new(),
            box_addresses: Some(handed),
            host_ip_enforcement: None,
            box_id: Some(SessionId::from_bytes([9; 16])),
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
            attrs: Default::default(),
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::Written,
            created_before_0_8: false,
        };
        settle_destroyed_box(&ssh_sock, record.id, &record).await;
        let line = server.join().unwrap();
        let request: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(line.trim()).expect("the request is the wire type");
        let minimald_rpc::BoxControlRequest::Withdraw(request) = request else {
            panic!("a destroyed box's row goes by the withdraw verb");
        };
        assert_eq!(request.name, "web");
        assert_eq!(request.switch_address, handed.switch_address);
        assert_eq!(request.loopback_address, handed.loopback_address);
        assert_eq!(
            request.box_id,
            Some(SessionId::from_bytes([9; 16])),
            "the withdrawal carries the record's box id"
        );
    }

    #[tokio::test]
    async fn tui_destroy_retires_a_host_ip_box() {
        use std::io::{BufRead as _, Write as _};
        let dir = tempfile::TempDir::new().unwrap();
        // A VM host's state dir: the retire goes only to a VM host daemon.
        let host_dir = dir.path().join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let ssh_sock = host_dir.join("ssh.sock");
        let listener = std::os::unix::net::UnixListener::bind(
            host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
        )
        .unwrap();
        let id = SessionId::from_bytes([7; 16]);
        // One exchange: the retire. The name hold's release that follows
        // finds no listener and warns, which the test does not read.
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // Closed before the reply, so the release finds no listener.
            drop(listener);
            let mut reader = std::io::BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let reply = serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::HostIpBox {
                session_id: id,
                resident: false,
            })
            .unwrap();
            reader
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .unwrap();
            line
        });
        let mut record = own_ip_record(None);
        record.id = id;
        record.name = Some("web".to_string());
        record.network = NetworkMode::HostNet;
        settle_destroyed_box(&ssh_sock, record.id, &record).await;
        let line = server.join().unwrap();
        let request: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(line.trim()).expect("the request is the wire type");
        let minimald_rpc::BoxControlRequest::RetireHostIpBox(retire) = request else {
            panic!("a destroyed host_ip box goes by the retire verb first: {request:?}");
        };
        assert_eq!(retire.session_id, id);
    }

    /// A stand-in VM host daemon at `control_sock` that answers every
    /// `host_ip` admit, and drops the first `unanswered` retires: their
    /// connection closes, so the exchange fails. Returns the count of
    /// admits and the count of retires it was sent.
    fn fake_vm_host_dropping_retires(
        control_sock: &Path,
        unanswered: u32,
    ) -> (
        std::sync::Arc<std::sync::atomic::AtomicU32>,
        std::sync::Arc<std::sync::atomic::AtomicU32>,
    ) {
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::UnixListener::bind(control_sock).unwrap();
        let admits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let retires = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let (seen_admits, seen_retires) = (admits.clone(), retires.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut lines = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                if lines.read_line(&mut line).await.is_err() {
                    continue;
                }
                let session_id = match serde_json_lenient::from_str(line.trim()) {
                    Ok(minimald_rpc::BoxControlRequest::AdmitHostIpBox(admit)) => {
                        seen_admits.fetch_add(1, SeqCst);
                        admit.session_id
                    }
                    Ok(minimald_rpc::BoxControlRequest::RetireHostIpBox(retire)) => {
                        if seen_retires.fetch_add(1, SeqCst) < unanswered {
                            continue;
                        }
                        retire.session_id
                    }
                    _ => continue,
                };
                let answer =
                    serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::HostIpBox {
                        session_id,
                        resident: false,
                    })
                    .unwrap();
                let mut writer = lines.into_inner();
                let _ = writer.write_all(format!("{answer}\n").as_bytes()).await;
            }
        });
        (admits, retires)
    }

    #[tokio::test]
    async fn tui_destroy_retires_a_host_ip_box_after_a_lost_exchange() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = vm_host_dir(&dir);
        let ssh_sock = host_dir.join("ssh.sock");
        let (_, retires) = fake_vm_host_dropping_retires(
            &host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
            1,
        );
        let mut record = own_ip_record(None);
        record.id = SessionId::from_bytes([7; 16]);
        record.network = NetworkMode::HostNet;
        settle_destroyed_box(&ssh_sock, record.id, &record).await;
        assert_eq!(
            retires.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the destroy's retire is sent again after the first is lost"
        );
    }

    #[tokio::test]
    async fn dashboard_attach_retires_a_gone_host_ip_box_after_a_lost_exchange() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = vm_host_dir(&dir);
        let ssh_sock = host_dir.join("ssh.sock");
        let (admits, retires) = fake_vm_host_dropping_retires(
            &host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
            1,
        );
        // A session daemon with no sessions: the second lookup finds the
        // box gone.
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let mut record = own_ip_record(None);
        record.id = SessionId::from_bytes([7; 16]);
        record.network = NetworkMode::HostNet;
        let pair = prepare_attach(&ssh_sock, Some(record))
            .await
            .expect("a host_ip box has no row to ask back");
        assert_eq!(pair, None, "a host_ip box has no pair");
        assert_eq!(
            admits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the attach re-admits the box first"
        );
        assert_eq!(
            retires.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the undo's retire is sent again after the first is lost"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dash_create_blank_name_takes_box_start_name() {
        use minimald_rpc::{CreateSession, CreateSessionReply, ListSessions};

        let dir = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(dir.path().join("Web_App")).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(mfile::MFILE_NAME),
            "[sessions.default]\npackages = []\n\n[sessions.dev]\npackages = []\n\n\
             [sessions.api]\npackages = []\n[sessions.api.box]\nname = \"web\"\n",
        )
        .unwrap();
        let project_path = paths::HostAbsPath::try_new(root.clone()).unwrap();
        let blank = || {
            // The harness's request, which asserts no daemon build: each
            // create goes to a harness daemon of this build.
            let mut request =
                minimald::test_harness::create_session_req("unused", project_path.as_str());
            request.config.name = None;
            request.config.network = NetworkMode::HostNet;
            request
        };
        async fn name_on(server: &minimald::test_harness::TestServer) -> Option<String> {
            let listed = server.connect().await.call::<ListSessions>(&()).await;
            let [only] = listed.sessions.as_slice() else {
                panic!("one box on the daemon: {:?}", listed.sessions);
            };
            only.name.clone()
        }

        // An entry's `[box] name` names the box before the derived name.
        for (entry, expected) in [
            (None, "web-app"),
            (Some("dev"), "web-app-dev"),
            (Some("api"), "web"),
        ] {
            let entries = crate::project_entries(&root).unwrap();
            let start = crate::StartEntry {
                filter: crate::TypeFilter::ANY,
                command: "min box start",
                entry: entry.map(str::to_owned),
                name: None,
                detach: true,
                overrides: crate::StartOverrideArgs::default(),
            };
            let crate::StartPlan::Session { options, .. } =
                crate::plan_start(&start, &entries, false).unwrap();
            let mut started = blank();
            crate::put_box_entry(
                &mut started,
                &mut boxes::wire::request::WireContribution::default(),
                &crate::BoxEntryCreate {
                    dir: &root,
                    project_root: &root,
                    entry: options.entry.as_deref(),
                    entry_io: options.entry_io,
                    box_name: options.box_name.as_deref(),
                    selected: &crate::SelectedLoadouts::default(),
                    global: None,
                    entry_args: &[],
                },
            )
            .unwrap();
            let start_daemon = minimald::test_harness::TestServer::new().await;
            match start_daemon
                .connect()
                .await
                .call::<CreateSession>(&started)
                .await
            {
                CreateSessionReply::Ok(_) => {}
                CreateSessionReply::Err { error, .. } => panic!("min box start: {error}"),
            }

            let mut dashed = blank();
            put_picked_entry(
                &mut dashed,
                &mut boxes::wire::request::WireContribution::default(),
                &root,
                &PickedEntry::new(entry.map(str::to_owned)),
            )
            .unwrap();
            let dash_daemon = minimald::test_harness::TestServer::new().await;
            let sock = dir.path().join("ssh.sock");
            let _ = std::fs::remove_file(&sock);
            dash_daemon.listen_on_uds(&sock).await;
            let mut client = dash_daemon.connect().await;
            let request = dashed.clone();
            create_registering(
                &sock,
                dashed.config.clone(),
                dashed.spec.as_ref(),
                &BoxGrants::default(),
                &mut client,
                |client, config| {
                    let mut request = request.clone();
                    request.config = config;
                    Box::pin(async move { Ok(client.call::<CreateSession>(&request).await) })
                },
            )
            .await
            .expect("the dashboard's create");

            let start_name = name_on(&start_daemon).await;
            assert_eq!(start_name.as_deref(), Some(expected), "{entry:?}");
            assert_eq!(
                name_on(&dash_daemon).await,
                start_name,
                "{entry:?}: the dashboard's blank-name box takes the box start name"
            );

            let vm_dir = tempfile::TempDir::new().unwrap();
            let host_dir = vm_host_dir(&vm_dir);
            let server = fake_vm_host(
                &host_dir.join(minimal_client::attach::VM_HOST_CONTROL_SOCK_FILE),
                vec![minimald_rpc::BoxControlReply::Registered(
                    minimald_rpc::RegisteredBox {
                        switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
                        loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
                        box_id: minimald_rpc::BoxId::from_bytes([7; 16]),
                        task_addresses: Vec::new(),
                    },
                )],
            );
            let mut config = dashed.config.clone();
            config.network = NetworkMode::OwnIp;
            let mut sent = Vec::new();
            create_registering(
                &host_dir.join("ssh.sock"),
                config,
                dashed.spec.as_ref(),
                &BoxGrants::default(),
                &mut sent,
                |sent, config| {
                    sent.push(config);
                    Box::pin(async { Ok(minimald_rpc::CreateSessionReply::Ok(created())) })
                },
            )
            .await
            .expect("the registered box is created");
            let lines = server.join().unwrap();
            let request: minimald_rpc::BoxControlRequest =
                serde_json_lenient::from_str(lines[0].trim()).unwrap();
            let minimald_rpc::BoxControlRequest::Register(request) = request else {
                panic!("a registration is carried by the register verb");
            };
            assert_eq!(Some(request.name.as_str()), start_name.as_deref());
            assert_eq!(
                sent[0].name, start_name,
                "the create asks for the same name"
            );
        }
    }

    #[tokio::test]
    async fn dashboard_create_from_a_subdirectory_sends_the_project_root() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[upstream]\nrepo = \"https://github.com/gominimal/pkgs\"\n",
        )
        .unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let project_path = paths::HostAbsPath::try_new(sub.clone()).unwrap();
        let mut request = CreateSessionRequest::new(
            String::new(),
            project_path.clone(),
            NetworkMode::HostNet,
            BoxPolicy::default(),
        );

        request.config.name = None;

        let (upload_root, _) = resolve_project_off_worker(project_path.as_utf8_path())
            .await
            .unwrap();
        let mut contribution = boxes::wire::request::WireContribution::default();
        put_picked_entry(
            &mut request,
            &mut contribution,
            &upload_root,
            &PickedEntry::default(),
        )
        .unwrap();

        assert_eq!(
            request.config.project_root,
            Some(paths::HostAbsPath::try_new(root).unwrap())
        );
        assert_eq!(request.config.project_path.as_str(), sub.as_str());
    }

    #[test]
    fn dashboard_refusal_for_an_unapproved_credential_names_the_dashboard() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[sessions.dev.network]\nmode = \"own_ip\"\n\
             [sessions.dev.network.egress]\nallow_dns_hosts = [\"registry.npmjs.org\"]\n\
             [sessions.dev.network.bep]\nsteering = \"proxy_env\"\n\
             [sessions.dev.secrets.NPM_TOKEN]\nsource = \"store\"\n\
             store = \"keychain\"\nid = \"npm-token\"\n",
        )
        .unwrap();
        let config = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(config.path().join("minimal")).unwrap();
        std::fs::write(
            config.path().join("minimal/config.toml"),
            "[secret-store-rules.npm-token]\nauthorities = [\"registry.npmjs.org\"]\n\
             header = \"Authorization\"\nprefix = \"Bearer \"\n",
        )
        .unwrap();
        let global = crate::GlobalArgs {
            config_dir: Some(config.path().to_path_buf()),
            ..Default::default()
        };
        let root = camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        let mut args = crate::cli::ActivateArgs::unflagged();
        let err = crate::check_project(
            &global,
            &mut args,
            &root,
            Some("dev"),
            None,
            (Vec::new(), None),
            crate::ProjectPrompts::Dashboard,
            &crate::EveryItemStore,
            &crate::SelectedLoadouts::default(),
        )
        .expect_err("no rule approves the credential");
        let text = format!("{err}");
        assert!(text.contains("min dash cannot ask this question"), "{text}");
        assert!(text.contains("min box start <entry>"), "{text}");
        assert!(!text.contains("--no-input"), "{text}");
        assert!(!text.contains("no terminal"), "{text}");
    }

    #[test]
    fn dashboard_create_with_a_named_entry_stores_the_box_start_spec() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[defaults.session]\npackages = [\"git\"]\n\n\
             [sessions.dev]\npackages = [\"rust\"]\n\n\
             [sessions.dev.network]\nmode = \"own_ip\"\n\n\
             [sessions.dev.network.egress]\nallow_dns_hosts = [\"registry.npmjs.org\"]\n\n\
             [sessions.dev.network.bep]\nsteering = \"proxy_env\"\n\n\
             [sessions.dev.secrets.NPM_TOKEN]\nsource = \"store\"\n\
             store = \"keychain\"\nid = \"npm-token\"\n",
        )
        .unwrap();
        let config = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(config.path().join("minimal")).unwrap();
        std::fs::write(
            config.path().join("minimal/config.toml"),
            "[secret-store-rules.npm-token]\nauthorities = [\"registry.npmjs.org\"]\n\
             header = \"Authorization\"\nprefix = \"Bearer \"\n",
        )
        .unwrap();
        // The project is approved for its credential.
        std::fs::write(
            config.path().join("minimal/user_policy.toml"),
            format!(
                "[credential-rules]\nrules = [{{ project = {:?}, credential = {{ source = \
                 \"store\", store = \"keychain\", id = \"npm-token\" }}, action = \"allow\" }}]\n",
                dir.path()
            ),
        )
        .unwrap();
        let global = crate::GlobalArgs {
            config_dir: Some(config.path().to_path_buf()),
            no_input: true,
            ..Default::default()
        };
        let root = camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        let project_path = paths::HostAbsPath::try_new(root.clone()).unwrap();
        let fresh = |network: NetworkMode, policy: BoxPolicy| {
            let mut request =
                CreateSessionRequest::new(String::new(), project_path.clone(), network, policy);
            request.config.name = None;
            request
        };

        let entries = crate::project_entries(&root).unwrap();
        let start = crate::StartEntry {
            filter: crate::TypeFilter::ANY,
            command: "min box start",
            entry: Some("dev".to_owned()),
            name: None,
            detach: true,
            overrides: crate::StartOverrideArgs::default(),
        };
        let crate::StartPlan::Session { options, .. } =
            crate::plan_start(&start, &entries, false).unwrap();
        let mut args = crate::cli::ActivateArgs::unflagged();
        let flags = crate::flag_network_overrides(&args).unwrap();
        let checks = crate::check_project(
            &global,
            &mut args,
            &root,
            options.entry.as_deref(),
            options.quic443,
            flags,
            crate::ProjectPrompts::Terminal,
            &crate::EveryItemStore,
            &crate::SelectedLoadouts::default(),
        )
        .expect("min box start dev passes its project checks");
        let mut started = fresh(args.network_mode().into(), checks.policy);
        let mut started_contribution = boxes::wire::request::WireContribution::default();
        crate::put_box_entry(
            &mut started,
            &mut started_contribution,
            &crate::BoxEntryCreate {
                dir: &root,
                project_root: &root,
                entry: options.entry.as_deref(),
                entry_io: options.entry_io,
                box_name: options.box_name.as_deref(),
                selected: &crate::SelectedLoadouts::default(),
                global: Some(&global),
                entry_args: &[],
            },
        )
        .unwrap();

        let mut created = fresh(NetworkMode::OwnIp, BoxPolicy::default());
        let mut created_contribution = boxes::wire::request::WireContribution::default();
        let grants = put_picked_entry_with(
            &mut created,
            &mut created_contribution,
            &root,
            &PickedEntry {
                name: Some("dev".to_owned()),
                global: Some(global.clone()),
                ..PickedEntry::default()
            },
            &crate::EveryItemStore,
        )
        .expect("the dashboard creates a box from an entry with network and secret settings");

        let spec = created.spec.clone().expect("the dashboard sends a spec");
        assert_eq!(spec["entry"], "dev", "{spec}");
        assert_eq!(
            spec["install"]["packages"],
            serde_json_lenient::json!(["git", "rust"])
        );
        assert_eq!(spec["secrets"]["NPM_TOKEN"]["id"], "npm-token", "{spec}");
        assert_eq!(created.spec, started.spec);
        assert!(created.config.client_projection_digest().is_some());
        assert_eq!(
            created.config.client_projection_digest(),
            started.config.client_projection_digest()
        );
        assert_eq!(created.config.network, NetworkMode::OwnIp);
        assert_eq!(created.config.network, started.config.network);
        assert!(created.config.policy.egress.is_some(), "the entry's egress");
        assert_eq!(created.config.policy, started.config.policy);
        assert_eq!(created.config.project_root, started.config.project_root);
        assert_eq!(created_contribution, started_contribution);
        assert_eq!(
            created_contribution
                .entry
                .as_ref()
                .map(|entry| entry.name.as_str()),
            Some("dev")
        );
        assert_eq!(grants.github, checks.github_grants);
        assert_eq!(grants.store, checks.store_grants);
        assert_eq!(grants.store.len(), 1, "{:?}", grants.store);

        let mut unknown = fresh(NetworkMode::OwnIp, BoxPolicy::default());
        let error = put_picked_entry(
            &mut unknown,
            &mut boxes::wire::request::WireContribution::default(),
            &root,
            &PickedEntry::new(Some("nope".to_owned())),
        )
        .expect_err("an undeclared entry is refused");
        assert!(format!("{error:#}").contains("nope"), "{error:#}");
    }

    /// Picks `dev` with `network` in the form, in a project whose `dev` entry declares `table`.
    /// Returns the result, the request and the contribution as the call leaves them.
    fn dashboard_request_for_entry_with(
        table: &str,
        network: NetworkMode,
    ) -> (
        Result<BoxGrants, anyhow::Error>,
        CreateSessionRequest,
        boxes::wire::request::WireContribution,
    ) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            format!("[sessions.dev]\n\n{table}"),
        )
        .unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        let mut request = CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(root.clone()).unwrap(),
            network,
            BoxPolicy::default(),
        );
        let mut contribution = boxes::wire::request::WireContribution::default();
        let config = tempfile::tempdir().unwrap();
        let picked = PickedEntry {
            name: Some("dev".to_owned()),
            global: Some(crate::GlobalArgs {
                config_dir: Some(config.path().to_path_buf()),
                no_input: true,
                ..Default::default()
            }),
            ..PickedEntry::default()
        };
        let result = put_picked_entry_with(
            &mut request,
            &mut contribution,
            &root,
            &picked,
            &crate::EveryItemStore,
        );
        (result, request, contribution)
    }

    #[test]
    fn dashboard_create_applies_the_entry_network_egress() {
        let (result, request, contribution) = dashboard_request_for_entry_with(
            "[sessions.dev.network]\nmode = \"own_ip\"\n\n\
             [sessions.dev.network.egress]\nallow_dns_hosts = [\"github.com\"]\n",
            NetworkMode::OwnIp,
        );
        result.expect("an entry with network.egress is created");
        let egress = request
            .config
            .policy
            .egress
            .as_ref()
            .expect("the entry's egress is on the request");
        assert_eq!(
            egress.allow_dns_hosts.as_deref(),
            Some(["github.com".to_owned()].as_slice())
        );
        assert!(request.spec.is_some());
        assert!(contribution.entry.is_some());
    }

    #[test]
    fn dashboard_create_starts_an_entry_with_a_run_command_on_its_terminal() {
        let (result, request, contribution) =
            dashboard_request_for_entry_with("bash = \"make\"\n", NetworkMode::HostNet);
        result.expect("an entry with a run command on a terminal is created");
        let spec = request.spec.as_ref().expect("the request carries a spec");
        assert_eq!(
            spec.pointer("/io/pty_enabled"),
            Some(&serde_json_lenient::Value::Bool(true)),
            "{spec}"
        );
        assert_eq!(
            spec.pointer("/execution/exec"),
            Some(&serde_json_lenient::json!(["/bin/bash", "-c", "make"])),
            "{spec}"
        );
        assert!(contribution.entry.is_some());
    }

    /// A form left with the entry's own mode starts the entry with that mode, and a mode the person
    /// picked in the form is the start's `--network`.
    #[test]
    fn dashboard_create_takes_the_form_mode_as_network_only_when_changed() {
        let (result, request, contribution) = dashboard_request_for_entry_with(
            "[sessions.dev.network]\nmode = \"none\"\n",
            NetworkMode::NoNet,
        );
        result.expect("the entry starts with its own mode");
        assert_eq!(request.config.network, NetworkMode::NoNet);
        assert!(contribution.entry.is_some());

        let (result, request, _) = dashboard_request_for_entry_with(
            "[sessions.dev.network]\nmode = \"none\"\n",
            NetworkMode::HostNet,
        );
        result.expect("the form's mode replaces the entry's");
        assert_eq!(request.config.network, NetworkMode::HostNet);
    }

    /// The entry's own mode is its `network.mode`, else the mode a start with no `--network` gives.
    #[test]
    fn entry_network_mode_is_the_mode_a_start_gives() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[sessions.dev.network]\nmode = \"own_ip\"\n\n[sessions.web]\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).unwrap();
        assert_eq!(entry_network_mode(root, "dev").unwrap(), NetworkMode::OwnIp);
        assert_eq!(
            entry_network_mode(root, "web").unwrap(),
            crate::cli::default_network_mode().into()
        );
    }

    #[test]
    fn dashboard_create_refuses_a_store_secret_with_no_rule() {
        let (result, request, contribution) = dashboard_request_for_entry_with(
            "[sessions.dev.network]\nmode = \"own_ip\"\n\n\
             [sessions.dev.network.bep]\nsteering = \"proxy_env\"\n\n\
             [sessions.dev.secrets.NPM_TOKEN]\nsource = \"store\"\n\
             store = \"keychain\"\nid = \"npm-token\"\n",
            NetworkMode::OwnIp,
        );
        let error = result.expect_err("a store reference with no rule is refused");
        assert!(format!("{error:#}").contains("npm-token"), "{error:#}");
        assert!(request.spec.is_none(), "no spec on a refused create");
        assert!(
            contribution.entry.is_none(),
            "no expansion on a refused create"
        );
    }

    #[test]
    fn probes_every_named_vm() {
        let dir = tempfile::tempdir().unwrap();
        let host_dir = dir.path().join("providers/local-minvmd0");
        for vm in ["alpha", "beta"] {
            std::fs::create_dir_all(host_dir.join(vm)).unwrap();
        }
        let candidates = probe_candidates(Some(dir.path()));
        let label_at = |sock: &std::path::Path| -> Option<String> {
            candidates
                .iter()
                .find(|(_, s)| s == sock)
                .map(|(label, _)| label.clone())
        };
        assert_eq!(
            label_at(&host_dir.join("ssh.sock")).as_deref(),
            Some("vm"),
            "the default VM is probed under its historic label: {candidates:?}"
        );
        for vm in ["alpha", "beta"] {
            assert_eq!(
                label_at(&host_dir.join(vm).join("ssh.sock")).as_deref(),
                Some(vm),
                "{vm} has a state dir, so its socket is probed: {candidates:?}"
            );
        }
        let unique: std::collections::HashSet<_> =
            candidates.iter().map(|(_, s)| s.clone()).collect();
        assert_eq!(
            candidates.len(),
            unique.len(),
            "one socket must never be probed twice: {candidates:?}"
        );
    }

    #[test]
    fn vms_named_for_the_reserved_labels_keep_their_own_candidates() {
        let dir = tempfile::tempdir().unwrap();
        let host_dir = dir.path().join("providers/local-minvmd0");
        for vm in ["host", "vm"] {
            std::fs::create_dir_all(host_dir.join(vm)).unwrap();
        }
        let candidates = probe_candidates(Some(dir.path()));
        let label_at = |sock: &std::path::Path| -> Option<String> {
            candidates
                .iter()
                .find(|(_, s)| s == sock)
                .map(|(label, _)| label.clone())
        };
        assert_eq!(
            label_at(&host_dir.join("ssh.sock")).as_deref(),
            Some("vm"),
            "the default VM keeps its own historic label: {candidates:?}"
        );
        assert_eq!(
            label_at(&host_dir.join("host").join("ssh.sock")).as_deref(),
            Some("vm:host"),
            "a VM named `host` must not take the host daemon's label: {candidates:?}"
        );
        assert_eq!(
            label_at(&host_dir.join("vm").join("ssh.sock")).as_deref(),
            Some("vm:vm"),
            "a VM named `vm` must not take the default VM's label: {candidates:?}"
        );
        let unique_labels: std::collections::HashSet<_> =
            candidates.iter().map(|(label, _)| label.clone()).collect();
        assert_eq!(
            candidates.len(),
            unique_labels.len(),
            "every candidate keeps a label no other candidate carries — the \
             label is the identity `connect_missing` and the dashboard resolve \
             providers by: {candidates:?}"
        );
    }
}

#[cfg(test)]
mod version_gate_tests {
    /// Asserted as an inventory rather than a count, so adding, removing or reclassifying a
    /// connection fails here.
    #[test]
    fn every_dashboard_connection_is_version_gated() {
        assert_eq!(
            connect_site_inventory(),
            [
                "activate = gated",
                "connect_missing_gated = gated",
                "discover_gated = gated",
            ]
        );
    }

    /// `refresh` keeps its `GetVersion` because the sidebar renders each host's build.
    #[test]
    fn the_dashboard_activation_makes_no_version_round_trip() {
        let body = function_code("activate").expect("rpc.rs no longer defines activate");
        for round_trip in ["GetVersion", "ensure_version_match"] {
            assert!(
                !body.contains(round_trip),
                "activate reintroduced a version round trip ({round_trip})"
            );
        }
        assert!(
            body.contains("must_match_version"),
            "activate no longer asserts its build on the create"
        );
        assert!(
            body.contains("ensure_version_reported"),
            "activate no longer checks the build the create echoed back"
        );
        assert!(
            function_code("refresh").is_some_and(|f| f.contains("GetVersion")),
            "the sidebar still needs each provider's version"
        );
    }

    fn fn_decls(lines: &[&str]) -> Vec<(usize, String)> {
        lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| {
                let t = l.trim_start();
                let t = t
                    .strip_prefix("pub(crate) ")
                    .or_else(|| t.strip_prefix("pub "))
                    .unwrap_or(t);
                let t = t.strip_prefix("async ").unwrap_or(t);
                t.strip_prefix("fn ")
                    .map(|rest| (i, rest.split(['(', '<']).next().unwrap_or("").to_string()))
            })
            .collect()
    }

    /// The named function's code with comments dropped, because the comments name the very
    /// mechanisms the scanners look for.
    fn function_code(name: &str) -> Option<String> {
        let src = include_str!("rpc.rs");
        let lines: Vec<&str> = src.lines().collect();
        let decls = fn_decls(&lines);
        let at = decls.iter().position(|(_, n)| n == name)?;
        let to = decls.get(at + 1).map_or(lines.len(), |(d, _)| *d);
        Some(
            lines[decls[at].0..to]
                .iter()
                .filter(|l| !l.trim_start().starts_with("//"))
                .copied()
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }

    /// Attributes every direct `Client` connection in this file to the function that opens it, and
    /// reports it as gated by the assertion on its own first RPC, or as ungated with a comment
    /// saying why. An unclassified connection fails the test.
    fn connect_site_inventory() -> Vec<String> {
        // Concatenated so this scanner does not match itself.
        const NEEDLE: &str = concat!("Client", "::connect(");
        let src = include_str!("rpc.rs");
        let lines: Vec<&str> = src.lines().collect();
        let decls = fn_decls(&lines);

        let mut sites = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !line.contains(NEEDLE) {
                continue;
            }
            let (start, name) = decls
                .iter()
                .rev()
                .find(|(d, _)| *d < i)
                .cloned()
                .unwrap_or((0, "<top level>".to_string()));
            let end = decls
                .iter()
                .find(|(d, _)| *d > start)
                .map_or(lines.len(), |(d, _)| *d);
            let body = &lines[start..end];
            let gated = body.iter().any(|l| {
                l.contains("must_match_version")
                    || l.contains("ensure_version_reported")
                    || l.contains("ensure_version_match")
                    || l.contains("_version_gated(")
            });
            let explained = body.iter().any(|l| l.contains("not version-gated"));
            let label = match (gated, explained) {
                (true, _) => "gated",
                (false, true) => "ungated (explained)",
                (false, false) => panic!("unclassified daemon connection in {name}"),
            };
            sites.push(format!("{name} = {label}"));
        }
        sites.sort();
        sites
    }
}
