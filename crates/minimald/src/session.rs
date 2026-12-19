use crate::channel_progress::ChannelProgress;
use crate::session_sop::{
    BuildUpdate, CheckOpts, CheckUpdate, MaterializeOpts, MaterializeUpdate, SideOp,
};

use crate::sessions::{SessionControl, WeakManagerHandle, composables};
use crate::store::SessionRecordHandle;
use crate::{
    ChannelConfig,
    session_delta::{self, DeltaSource},
    session_host::{self, HostAttrs, WinSize},
};
use common::SpecHash;
use mctx::ConfigBuilder;
use ot::OpTracker;
use paths::DaemonAbsPath;
use russh::{Channel, server::Msg};
use sessions::keys::SessionKeys;
use sessions::wire::request::ContributionResponse;
use sessions::{
    Record, SessionStatus,
    core::compose::Composition,
    daemon::composer::{ComposeOutcome, PendingComposeState, resume_from_verdict},
    store::{DiskSession, SessionObject},
    wire::request::{ContributionVerdict, SessionStep, WireContribution},
};
use std::collections::HashSet;
use std::fmt::{self};
use std::ops::ControlFlow;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::RwLock;
use tokio::sync::mpsc::WeakSender;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;

mod helpers;

pub(crate) use helpers::*;

/// Writes `content`, a box's default `minimal.toml`, to `toml_path` in the
/// box's workspace `wsp` if no file is there yet, so a concurrent writer's
/// file is never clobbered by the default. The write stays inside the
/// workspace ([`mfile::File::edit_within`]): the box controls it, so a link
/// there that leads out of it, or that dangles, is refused, never followed.
pub(crate) fn write_default_mfile(
    wsp: &std::path::Path,
    toml_path: &std::path::Path,
    content: String,
) -> Result<(), String> {
    mfile::File::edit_within::<mfile::Error>(wsp, toml_path, |existing| {
        Ok(existing.is_none().then_some(content))
    })
    .map_err(|e| e.to_string())
}

/// Why this host refuses the unprivileged user namespace every session
/// sandbox needs, with the fix to run — `None` when nothing is visible.
///
/// Probed at failure time rather than reused from the daemon's startup
/// probe: the sysctls it reads take effect live (the host-setup doc's
/// `sysctl -w` fix needs no daemon restart), so a startup verdict could
/// name a restriction already lifted, or miss one set since. The probe is a
/// handful of `/proc` reads on a path that has already failed.
#[cfg(target_os = "linux")]
fn userns_spawn_hint() -> Option<String> {
    sandbox2::user_namespaces_restriction()
        .map(|r| format!("{r} — fix: {}", crate::userns_restriction_fix(r)))
}

/// Off Linux no user namespace is involved, so there is nothing to name.
#[cfg(not(target_os = "linux"))]
fn userns_spawn_hint() -> Option<String> {
    None
}

/// The error a failed host attach surfaces: the bare symptom, plus the
/// userns diagnosis and fix when there is one (see [`userns_spawn_hint`]).
/// A host that dies in the launch-to-attach window on a userns-restricted
/// host (stock Ubuntu 24.04+) otherwise leaves the client with a symptom
/// that names neither the restriction nor the fix.
fn spawn_failed_error(userns_spawn_hint: Option<&str>) -> std::io::Error {
    with_userns_hint(
        std::io::Error::other(
            "the session's sandbox process exited before the attach could connect to it",
        ),
        userns_spawn_hint,
    )
}

/// `err` with the userns diagnosis and fix appended when there is one,
/// keeping its kind. A launch that fails outright on a userns-restricted
/// host (an own-ip session wiring the netns of a child that already died on
/// its `uid_map` write) otherwise reaches the client with the same
/// cause-less symptom as a host that dies before its attach. The probe
/// sees the host, not this error, so the hint is labelled the likely cause
/// and the error's own message stays first.
fn with_userns_hint(err: std::io::Error, userns_spawn_hint: Option<&str>) -> std::io::Error {
    match userns_spawn_hint {
        Some(hint) => std::io::Error::new(err.kind(), format!("{err} — likely cause: {hint}")),
        None => err,
    }
}

/// An error that occurred when attaching to a running session/its-shell.
#[derive(Debug)]
pub enum AttachError {
    SpawnFailed(std::io::Error),
    NoPty,
    ContextCreationFailed(String),
    /// The session's networking policy is incompatible with its network mode
    /// (R2.1): e.g. an egress section on a non-`OwnIp` PTask.
    InvalidPolicy(sessions::PolicyError),
    /// Configuring the loadout of an as-yet-unconfigured session, on the way
    /// into the attach, failed.
    LoadoutFailed(std::io::Error),
    /// Recording the launch's egress-enforcement outcome on the session
    /// record (NET-079) failed: the box the launch minted was killed and
    /// the attach failed, because a host-address box whose record says
    /// nothing about it must not run as though it had an outcome — the
    /// reads would answer the host's state for a box that did launch,
    /// which is exactly what a record exists to outrank.
    LaunchRecordUnwritable(std::io::Error),
    /// The session isn't attachable yet. Either its composition is
    /// still awaiting the client's contribution verdict
    /// (`SubmitVerdict` hasn't landed), or its composition
    /// finalized but the session is `Materializing` — the
    /// client still owes a patches upload + `FinalizeSession`
    /// before a shell can be minted.
    SessionPending,
    /// The session's `WorkspaceFilesTarZst` upload is still streaming, so
    /// the workspace the attach would configure against is incomplete:
    /// the Draft shortcut would scaffold a default against a half-empty
    /// tree and later conflict with the uploaded layout. The client
    /// should retry once the upload has landed.
    WorkspaceUploadInFlight,
    /// The session host is alive but busy (its mailbox stayed full past the
    /// attach deadline). The client should retry.
    SessionBusy,
    /// This box carries host-handed addresses (T66), the launch that bound
    /// its host-side row no longer holds the slot — its loop ended, a later
    /// launch replaced it, or the daemon restarted — and the VM host daemon
    /// holds no row for it (NET-138): the row was withdrawn after its detach
    /// grace and its creator did not resume it. The host gate drops frames
    /// from an unregistered source, so any host handed out now would be
    /// "rowless". Only the box's creator registers or resumes a row, and the
    /// client resumes it before every attach and exec, so the message names
    /// a re-run as the way forward, and a new activation once the host no
    /// longer holds the creator's record to resume from.
    BoxHostRowEnded,
}

impl std::error::Error for AttachError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AttachError::InvalidPolicy(e) => Some(e),
            AttachError::LoadoutFailed(e) => Some(e),
            AttachError::LaunchRecordUnwritable(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for AttachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttachError::ContextCreationFailed(e) => {
                write!(f, "init of minimal context: {e}")
            }
            AttachError::NoPty => write!(f, "SSH channel did not configure a PTY"),
            AttachError::SpawnFailed(e) => write!(f, "session spawn: {e}"),
            AttachError::InvalidPolicy(e) => write!(f, "invalid session policy: {e}"),
            AttachError::LoadoutFailed(e) => write!(f, "configuring session loadout: {e}"),
            AttachError::LaunchRecordUnwritable(e) => write!(
                f,
                "starting the session failed: the session's saved state could \
                 not be updated: {e}"
            ),
            AttachError::SessionPending => write!(
                f,
                "session isn't attachable yet (still being activated; retry \
                 after the activation finishes)"
            ),
            AttachError::WorkspaceUploadInFlight => write!(
                f,
                "session is still receiving its workspace upload; retry the \
                 attach once the upload completes"
            ),
            AttachError::SessionBusy => {
                write!(f, "the session is busy; run the attach again in a moment")
            }
            AttachError::BoxHostRowEnded => write!(
                f,
                "the VM host daemon released this session's network addresses; run \
                 the same command again to restore them. If it is refused again, \
                 destroy the session with `min session destroy <session>` and start \
                 it again with `min session activate`"
            ),
        }
    }
}

/// The paths on the daemon relevant to a session's internals.
#[derive(Debug)]
pub struct SessionPaths {
    pub working: DaemonAbsPath,
    pub cache: DaemonAbsPath,
    pub home: DaemonAbsPath,
    /// Where the daemon stages client-uploaded composition patches
    /// (`WorkspacePatchesTarZst` unpacks under this dir, keyed by
    /// the patch's sandbox-home-relative destination). Directory
    /// may not exist yet — it's created on the first successful
    /// upload.
    pub patches: DaemonAbsPath,
    /// Where the daemon stages client-uploaded external lifecycle-hook
    /// scripts (`WorkspaceHookScriptsTarZst` unpacks under this dir,
    /// keyed by the script's staged path). Like `patches`, it may not
    /// exist yet — a session whose hooks are all inline never uploads
    /// anything here.
    pub hooks: DaemonAbsPath,
}

/// The control channel `switch`'s switch is reached on: its control
/// socket for a switch this daemon spawned, the host shuttle's vsock port
/// for the VM host's.
pub(crate) async fn switch_control_of(
    switch: &Mutex<crate::net::SwitchClient>,
) -> crate::net::policy::ControlChannel {
    let switch = switch.lock().await;
    match switch.transport() {
        crate::net::SwitchTransport::LocalSpawn => {
            crate::net::policy::ControlChannel::Unix(switch.control_socket())
        }
        crate::net::SwitchTransport::HostShuttle { cid, port } => {
            crate::net::policy::ControlChannel::Vsock { cid, port }
        }
    }
}

/// Everything a [`Session`] actor needs at spawn time. Every session actor
/// is spawned through [`Session::run`] with one of these, whether it is
/// backed by a freshly allocated record (the `CreateSession` path) or an
/// existing one being brought up from disk (the `GetSession` path); what the
/// session *is* comes from its record, not from the spawn site.
pub(crate) struct SessionConfig {
    pub minimal_state_dir: DaemonAbsPath,
    pub minimal_cache_dir: DaemonAbsPath,
    pub daemon_ctx: Arc<mctx::DaemonContext>,

    /// Handle to this session's record.
    pub record: SessionRecordHandle,
    /// Handle to the session manager, powers operations initiated within the session.
    pub manager: WeakManagerHandle,

    pub net_switch: Arc<Mutex<crate::net::SwitchClient>>,
    /// The daemon's shared PTask hostname registry; the actor registers its
    /// route on spawn, relinks on rename, and withdraws on stop/destroy.
    #[cfg(target_os = "linux")]
    pub hostnames: Arc<RwLock<crate::net::dns::HostnameRegistry>>,
    /// The answerer's lease book for this host (NET-010): the durable record
    /// a grant of the reserved local range is arbitrated through. The actor
    /// asks it for this session's box at finalize (NET-010/NET-011) and
    /// returns the address at destroy — through the registry the publish and
    /// the withdrawal bookend. Every ask is a synchronous read-modify-write
    /// under the record's own lock file, so two daemons on one host are
    /// serialized by the record, not by each other.
    #[cfg(target_os = "linux")]
    pub loopback: Arc<crate::net::dns::LoopbackLeaseBook>,
    /// Whether the daemon opted out of the deny-all egress default
    /// (NET-077): the launcher and the task path read it to resolve this
    /// session's effective egress (NET-074), and the start line below logs
    /// it so a diagnostics bundle can name the posture without the daemon's
    /// flags.
    pub deny_all_opt_out: bool,
    /// The liveness of the connection that created this session over
    /// `CreateSession`, or `None` for a session brought up any other way
    /// (from disk, or by an in-process caller). See `Session::creator`.
    pub creator: Option<std::sync::Weak<()>>,
}

/// The daemon log's one line for an activation refused on a declared host
/// port that something else holds (NET-144): the session, the port, the
/// address and the holder (`box:<name>` or `host`).
#[cfg(target_os = "linux")]
fn warn_port_refusal(
    record: &Record,
    address: Option<std::net::Ipv4Addr>,
    refusal: &minimald_rpc::PortInUseRefusal,
) {
    tracing::warn!(
        session = %record.id,
        port = refusal.port,
        address = %address.map_or_else(|| "none".to_string(), |address| address.to_string()),
        holder = %refusal.holder.log_label(),
        action = "host-port-in-use",
        "declared ingress port is already in use; activation refused"
    );
}

/// The egress *section* the gate compiles for a session: the materialized
/// form of [`sessions::effective_egress`]'s answer — `None` for the
/// allow-all default, the deny-all section for an absent declaration under the
/// in-force default (NET-074), and a declaration with the destination lists
/// it left absent resolved as that function documents. `phase` is the
/// rollout phase to resolve under — the launcher and the task path pass
/// [`sessions::EGRESS_DEFAULT_PHASE`], the phase this build ships, and the
/// tests name [`sessions::EgressDefaultPhase::InForce`] so the posture they
/// prove does not hang on that constant. `opt_out` is the daemon's deny-all
/// opt-out (NET-077), threaded from the server config.
///
/// Shared by the session launcher (the box's own gate) and the task path
/// ([`crate::exec::task_network`]), so a task runs under the same egress
/// its session does.
pub(crate) fn effective_egress_section(
    policy: &sessions::SessionPolicy,
    network: sessions::NetworkMode,
    phase: sessions::EgressDefaultPhase,
    opt_out: bool,
) -> Option<sessions::EgressPolicy> {
    match sessions::effective_egress(policy.egress.as_ref(), network, phase, opt_out) {
        sessions::EffectiveEgress::DenyAll => Some(sessions::EgressPolicy::deny_all()),
        sessions::EffectiveEgress::AllowAll => None,
        sessions::EffectiveEgress::Declared(section) => Some(section),
    }
}

/// The classifier leaf a package build for the box `box_id` runs in
/// (NET-155): the leaf the box's launch placed it in, under `root`. The
/// launch places a box in exactly one subtree, so the leaf is the one of the
/// two that exists.
///
/// `placed` is whether the box's launch recorded a leaf of its own
/// ([`sessions::HostIpEnforcement::PerBox`]). A box that was never placed has no
/// leaf by design (it is not host-address, or the host has no classifier
/// tree), and its builds run in the daemon's own cgroup, as before. A placed
/// box whose leaf is gone fails closed: the build is refused, never run
/// outside the box's egress verdict. The `Err` is the refusal for the person
/// who asked for the build.
pub(crate) fn box_build_leaf(
    root: &std::path::Path,
    box_id: &str,
    box_name: &str,
    placed: bool,
) -> Result<Option<sandbox2::config::ClassifierLeaf>, String> {
    let leaf = [
        sandbox2::config::Verdict::Deny,
        sandbox2::config::Verdict::Allow,
    ]
    .into_iter()
    .map(|verdict| sandbox2::config::ClassifierLeaf::under(root, box_id, verdict))
    .find(|leaf| leaf.dir().is_dir());
    match leaf {
        Some(leaf) => Ok(Some(leaf)),
        None if placed => Err(placed_box_build_refusal(box_name)),
        None => Ok(None),
    }
}

/// The network the package builds of the box `record` attach to, when the
/// box has no classifier leaf (NET-155). A box with no network gets
/// [`op::BuildNetwork::none`], so its builds never take the daemon's network
/// or the daemon's fetch. A host-address box gets `None`, because a box with
/// no leaf of that kind has no per-box enforcement.
pub(crate) fn box_build_network(
    record: &sessions::Record,
    switch: &Arc<Mutex<crate::net::SwitchClient>>,
    deny_all_opt_out: bool,
) -> Option<op::BuildNetwork> {
    match record.network {
        sessions::NetworkMode::NoNet => Some(op::BuildNetwork::none()),
        _ => own_address_build_network(record, switch, deny_all_opt_out),
    }
}

/// The network the package builds of the box `record` attach to, when the
/// box has a network namespace of its own and so no classifier leaf: an
/// own-address box (NET-155). Each build gets the network a task of the box
/// gets ([`crate::exec::task_network`]): a task address of the box's own,
/// under the box's egress rules. So the box's egress verdict decides every
/// connection the build makes, and the build is never the daemon's own
/// traffic. `None` for every other box.
pub(crate) fn own_address_build_network(
    record: &sessions::Record,
    switch: &Arc<Mutex<crate::net::SwitchClient>>,
    deny_all_opt_out: bool,
) -> Option<op::BuildNetwork> {
    if record.network != sessions::NetworkMode::OwnIp {
        return None;
    }
    let egress = effective_egress_section(
        &record.policy,
        record.network,
        sessions::EGRESS_DEFAULT_PHASE,
        deny_all_opt_out,
    );
    let denies_all =
        crate::net::classifier::verdict_of(egress.as_ref()) == sandbox2::config::Verdict::Deny;
    let admits_name = move |host: &str| crate::net::dns_gate::admits_name(egress.as_ref(), host);
    let record = record.clone();
    let switch = Arc::clone(switch);
    Some(
        op::BuildNetwork::new(move || {
            Arc::new(OwnAddressBuildNetwork {
                inner: crate::exec::task_network(
                    &record,
                    &switch,
                    sessions::EGRESS_DEFAULT_PHASE,
                    deny_all_opt_out,
                ),
                record: record.clone(),
                switch: Arc::clone(&switch),
            }) as Arc<dyn sandbox2::Network>
        })
        .with_denies_all(denies_all)
        .with_admits_name(admits_name),
    )
}

/// The network of one package build of an own-address box (NET-155). Before
/// each plan it asks, as a task run does, whether the box's host-side row
/// still stands, so the build never attaches under another box's row.
struct OwnAddressBuildNetwork {
    record: sessions::Record,
    switch: Arc<Mutex<crate::net::SwitchClient>>,
    inner: Arc<dyn sandbox2::Network>,
}

impl std::fmt::Debug for OwnAddressBuildNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnAddressBuildNetwork")
            .field("box_id", &self.record.id)
            .finish_non_exhaustive()
    }
}

impl sandbox2::Network for OwnAddressBuildNetwork {
    fn plan(&self) -> sandbox2::PlanFuture<'_> {
        Box::pin(async move {
            crate::exec::ensure_task_rows_stand(&self.record, &self.switch)
                .await
                .map_err(sandbox2::NetworkError::new)?;
            self.inner.plan().await
        })
    }

    fn attach(&self, spawned: sandbox2::Spawned) -> sandbox2::AttachFuture<'_> {
        self.inner.attach(spawned)
    }

    fn abandon(&self) -> sandbox2::AbandonFuture<'_> {
        self.inner.abandon()
    }
}

/// The refusal for a build of the box `box_name` when its launch placed it
/// in a classifier leaf and that leaf is gone (NET-155). Every refusal of
/// this kind uses this text: [`box_build_leaf`] and the task path
/// (`exec::task_build_refusal`).
///
/// Only an Active box reaches this refusal: `context()` refuses a stopped or
/// exited box first. An Active placed box loses its leaf when its shell ends
/// (the host's teardown removes the leaf). An attach with no running shell
/// mints a new one, and that launch places the box in a leaf again, so the
/// attach is the next step.
pub(crate) fn placed_box_build_refusal(box_name: &str) -> String {
    format!(
        "the build for box {box_name} did not start: box {box_name} runs under \
         egress rules, and its shell is not running to apply them to the build. \
         Run `min session attach {box_name}` to start its shell, then run the \
         build again."
    )
}

/// The policy the gate enforces for a session: its declared ingress, and its
/// egress resolved to the section [`effective_egress_section`] names — the
/// deny-all section for an own-address box with no `egress` section once the
/// default is in force (NET-074), the allow-all default for everything an
/// opt-out (NET-077) or an earlier phase leaves in place, and a declaration
/// with the destination lists it left absent resolved. `phase` resolves
/// under, exactly as [`effective_egress_section`] documents. The
/// declaration on the record is left untouched: the strict `SessionPolicy`
/// a client reads back stays exactly what the box was launched with.
pub(crate) fn effective_session_policy(
    policy: &sessions::SessionPolicy,
    network: sessions::NetworkMode,
    phase: sessions::EgressDefaultPhase,
    opt_out: bool,
) -> sessions::SessionPolicy {
    sessions::SessionPolicy {
        egress: effective_egress_section(policy, network, phase, opt_out),
        ingress: policy.ingress.clone(),
        // The credentialed-upstream declaration (NET-134) resolves nothing —
        // the lane it opens is decided host-side, by the row the client's
        // registration fills — so it is carried verbatim, like the ingress:
        // the effective policy a box's gate reads keeps the lane the box
        // declared beside it.
        credentialed_upstream: policy.credentialed_upstream.clone(),
    }
}

/// Lifecycle-dependent state of a session actor: the multi-step create flow
/// as a state machine. Session-lifetime state (record snapshot, dirs,
/// tracker, handles) lives on [`Session`] itself.
#[derive(Debug)]
enum SessionInner {
    /// Session allocated but is accumulating configuration / not yet started.
    Draft {
        /// Daemon-side resume state for [`resume_from_verdict`], stashed by a
        /// [`ComposeOutcome::Pending`] loadout. `None` before the loadout is
        /// configured at all, and for an actor spawned from a `Pending`
        /// record — the state is in-memory only, so it died with whichever
        /// actor produced it. Either way there is nothing to resume, and
        /// `SubmitVerdict` faults.
        pending: Option<Box<PendingComposeState>>,
    },
    /// Composition finalized (record status `Active`), or spawned from an
    /// on-disk `Active` record.
    Active {
        /// The finalized [`Composition`] this session was created with.
        /// `None` only when the sidecar is missing or corrupt on a
        /// session brought up from disk after a daemon restart —
        /// [`load_composition`] logs a warning and the launcher
        /// falls back to its baseline set in that case.
        ///
        /// The launcher currently consumes only the composition's packages
        /// and vars. Patches (need file-upload plumbing) and lifecycle hooks
        /// (need in-sandbox exec plumbing) are held here but not yet applied.
        composition: Option<Arc<Composition>>,
        /// The running host, if minted, paired with the `JoinHandle` of its
        /// runtime loop so teardown can be awaited on destroy.
        host: Option<LaunchedHost>,
        /// Side operations.
        sops: Vec<SideOp>,
    },
}

/// How a session actor's mainloop ended, deciding whether the actor still
/// needs to notify the manager to drop its `running` entry. Manager-initiated
/// terminations (`Stop`, `Destroy`) already removed the entry on the manager
/// side; actor-initiated ones (`Abort`, a failed verdict resume) must evict
/// themselves after the mailbox closes.
enum Teardown {
    ManagerInitiated,
    SelfInitiated,
}

/// A launched host: its handle, paired with the `JoinHandle` of its runtime
/// loop so teardown can be awaited on destroy.
type LaunchedHost = (
    session_host::HostHandle,
    JoinHandle<Result<i32, std::io::Error>>,
);

/// Where in the session lifecycle a host launch is happening, which decides
/// whether the launch has to wait for an `Active` record.
///
/// Only [`Session::finalize`]'s launch is `Activating`. Every other
/// launch happens after the session is attachable and keeps the status gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchPhase {
    /// A launch against a session that is already `Active`: an attach, or an
    /// exec's [`Session::ensure_host`]. Both check the record's status
    /// themselves before getting here; the gate in [`Session::context`] is
    /// their backstop.
    Attached,
    /// The pre-activation launch inside [`Session::finalize`]. It runs while
    /// the record is still `Materializing` by construction — promoting to
    /// `Active` is what finalize does *after* the activation hooks this host
    /// exists to run — so it cannot take the `Active` gate without
    /// deadlocking against itself.
    Activating,
}

/// How long *all* of a teardown transition's hooks get, together.
///
/// A hook's own timeout is capped at
/// [`MAX_HOOK_TIMEOUT`](sessions::core::lifecyclehook::MAX_HOOK_TIMEOUT)
/// to keep one from holding a session open, but nothing bounds how many
/// hooks a composition may carry — so without a total, N of them at the
/// cap would hold a destroy for N×5 minutes and defeat the point. This
/// is that total. Wide enough that an honest teardown never meets it;
/// the hooks are a courtesy, and the destroy is the contract.
const TEARDOWN_HOOK_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);

/// How long a teardown transition will wait for the sandbox it needs to
/// run its hooks in.
///
/// Nothing else about a host launch is time-bounded, because every other
/// caller is a user waiting on their own attach. A teardown is not: the
/// hooks are a courtesy and the destroy is the contract, so the launch
/// gets a deadline and the session is torn down either way. Generous
/// enough to cover a cold cache on a loaded box — this is a backstop
/// against a wedge, not a performance budget.
const HOOK_LAUNCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// How long [`Session::check_composed_packages`] waits for the session
/// graph to resolve before stepping aside.
///
/// Evaluating the graph can clone the upstream repo when the daemon's
/// cache is cold — network I/O with no bound of its own — and the check
/// runs inside the `FinalizeSession` round-trip. The deadline on that
/// round-trip is otherwise the *client's* (`minimal-client`'s 60 s base
/// plus the activate-hook budget; the dashboard grants only the base),
/// and a client that expires does not cancel the daemon-side finalize:
/// the session actor runs on, and may promote the record — running the
/// activate hooks on the way — while the client, which has already
/// reported a failed activation and best-effort-destroyed the session,
/// believes nothing was activated. So the daemon bounds the work it
/// adds itself: past this deadline the check logs a warning, steps
/// aside, and reports the skip back to the client. Expiry cancels the
/// wait, not the evaluation — the detached `spawn_blocking` runs to
/// completion and warms the cache the launch reads — and finalize
/// proceeds exactly as it did before the check existed, the launch
/// resolving names at first exec as it always has.
///
/// Half the client's 60 s base: a warm cache evaluates in seconds, well
/// inside it, and what follows the check in finalize — patch
/// materialization, and the host mint an activate hook needs — keeps
/// the other half of the base for itself.
pub(crate) const PACKAGE_CHECK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// This session's workspace baseline for the shell-exit prompt's change
/// detection, established once before the first host launches and reused
/// across every host teardown and rebuild. Re-arming the baseline at each
/// launch would re-snapshot an already-modified workspace when a "keep
/// filesystem" exit is followed by a reattach, so the next exit would detect
/// no changes and drop the save-then-delete option.
enum WorkspaceBaseline {
    /// No host has launched yet; the baseline is armed on the first launch.
    Unarmed,
    /// Armed once at first launch and reused for the session's lifetime. Holds
    /// the arm result verbatim — including the `None` of a walk that timed out
    /// — so a rebuild never re-snapshots against a dirty tree.
    Armed(Option<Arc<DeltaSource>>),
}

// Opaque so `Session`'s derived `Debug` need not dump the whole baseline
// snapshot: only whether the baseline is armed and present is informative.
impl fmt::Debug for WorkspaceBaseline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unarmed => f.write_str("Unarmed"),
            Self::Armed(delta) => write!(f, "Armed(present: {})", delta.is_some()),
        }
    }
}

/// Deadline for a read-only probe of a session's host — the terminal
/// attributes and the screen snapshot.
///
/// Spawning those probes off the session actor (see
/// [`Session::handle_message`]) keeps the *actor* responsive, but says
/// nothing about the spawned task: against a host that never answers, an
/// unbounded probe outlives every caller that gave up on it. Nor does it
/// stay parked in the same place:
/// [`HOST_MAILBOX_CAPACITY`](crate::session_host::HOST_MAILBOX_CAPACITY)
/// messages in, a wedged host's mailbox is full and the probe blocks in
/// `send` rather than `recv` — still forever, and still one stranded task
/// per poll. `min dash` polls the focused session's screen on every refresh
/// tick, which makes that leak unbounded in the one case the bound exists
/// for.
///
/// So the probe is bounded here too, not only at its callers: a task that
/// cannot answer within the deadline ends, and the caller reads the same
/// `None` a session with no running host already reports.
///
/// [`crate::sessions::Manager`] bounds these probes again on its own
/// mainloop. That is not redundant — this deadline covers a wedged *host*,
/// and the manager's covers a wedged *session actor*, which can be parked in
/// an inline `EnsureHost`, `Attach`, or `ConfigureLoadout` and never reach
/// the spawn at all.
pub(crate) const HOST_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Awaits a host probe under [`HOST_PROBE_TIMEOUT`], collapsing both a
/// missed deadline and a dead host to `None`.
pub(crate) async fn probe_host<T>(
    probe: impl std::future::Future<Output = Result<T, ()>>,
) -> Option<T> {
    tokio::time::timeout(HOST_PROBE_TIMEOUT, probe)
        .await
        .ok()?
        .ok()
}

/// The PTY size a host minted with nothing attached starts at. A client that
/// attaches later resizes it; until then only an unattached shell sees it.
const UNATTACHED_WIN_SIZE: WinSize = WinSize {
    rows: 24,
    cols: 80,
    xpixel: 0,
    ypixel: 0,
};

/// The rows `min session policy` lists as a box's live ingress (NET-044), by
/// the runtime surface that published them. Kept apart because the two are
/// read differently: a runtime expose binds before the box's relay gate
/// admits its port, so whether its row is reachable is read off the gate's
/// compile set when served, while a listen publication is admitted at the
/// gate as its own publish's last step, so its row is reachable as it
/// stands.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LiveIngressRows {
    /// The box's own `min net expose` publications, in publish order.
    pub(crate) exposed: Vec<minimald_rpc::LiveMapping>,
    /// The listen watcher's publications of in-range listens under `allow`,
    /// in port order: one per listener still holding its port.
    pub(crate) listened: Vec<minimald_rpc::LiveMapping>,
    /// The permitted listening ports the listen watcher left unpublished
    /// because their audit record could not be written (NET-046), in port
    /// order — the warnings `min session policy` prints.
    pub(crate) unaudited_listen_ports: Vec<u16>,
}

enum SessionMessage {
    GetPaths(oneshot::Sender<SessionPaths>),
    MakeContext(oneshot::Sender<Result<mctx::Context, String>>),
    Attach(
        oneshot::Sender<Result<(), AttachError>>,
        SessionHandle,
        String,
        Channel<Msg>,
        ChannelConfig,
        /// The attaching connection's liveness, see [`Session::creator`].
        Option<std::sync::Weak<()>>,
    ),
    GetHostAttrs(oneshot::Sender<Option<HostAttrs>>),
    /// Hand back this session's host, minting one — with no channel bound to
    /// it — if the session has none running. Used by the exec path, which runs
    /// a command inside the session's sandbox and so needs the sandbox up, but
    /// has no terminal to attach and nothing to render progress to.
    EnsureHost(
        oneshot::Sender<Result<session_host::HostHandle, AttachError>>,
        SessionHandle,
        String,
    ),
    /// The workspace's at-risk report (what a destroy would lose), served
    /// to the `SessionDelta` RPC for the destroy confirm. `Unavailable`
    /// without a running host, or when the host cannot compute it.
    GetWorkspaceDelta(oneshot::Sender<minimald_rpc::SessionDeltaResponse>),
    /// Snapshot the running host's terminal screen for a read-only preview
    /// (`min dash`'s `GetSessionScreen`). `None` when no host is running.
    GetHostScreen(oneshot::Sender<Option<minimald_rpc::ScreenSnapshot>>),
    /// Compose a `Draft` session's loadout from the project config and the
    /// client's wire contribution. `None` finalizes the session (`Active`);
    /// `Some(response)` parks it in `Draft` awaiting a verdict. Refused with
    /// `AlreadyExists` once `Active`; a compose failure is answered as an
    /// error and leaves the actor `Draft`, ready for another attempt.
    ConfigureLoadout(
        WireContribution,
        oneshot::Sender<Result<Option<ContributionResponse>, std::io::Error>>,
    ),
    /// Resume a `Draft` session with the client's verdict, promoting it to
    /// `Active`. Boxed so the variant doesn't dominate the enum's size.
    /// Answered with a `WrongState` fault on an `Active` or unconfigured
    /// session, and with a composer fault on an unresumable verdict — none
    /// of which are terminal for the actor.
    SubmitVerdict(
        Box<(
            ContributionVerdict,
            oneshot::Sender<Result<SessionStep, std::io::Error>>,
        )>,
    ),
    /// Promote a `Materializing` session to `Active`, gating on the
    /// patches-ready marker under `<workspace>/patches/`. Idempotent
    /// on an already-`Active` session; refused with `InvalidInput`
    /// on `Pending` (configure the loadout first).
    Finalize(oneshot::Sender<Result<minimald_rpc::FinalizeSessionResponse, std::io::Error>>),
    /// Run this session's `on_detach` hooks, sent by a binding that has
    /// left a session which outlives it. Answered when they have run (or
    /// been skipped), so a departing binding can await them.
    RunDetachHooks(oneshot::Sender<()>),
    /// Abort a `Draft` session: delete its record and stop the actor.
    /// Refused with `InvalidInput` on an `Active` session (use `Destroy`).
    Abort(oneshot::Sender<Result<(), std::io::Error>>),
    /// Rename the session: persist the new name through the record handle,
    /// refresh the in-memory snapshot, and relink the PTask hostname.
    Rename(String, oneshot::Sender<Result<(), std::io::Error>>),
    /// Whether this session blocks an unforced daemon shutdown: a `Draft`
    /// holding compose state (a client is mid create flow, and stopping
    /// would strand it) or an `Active` with a minted host. A `Draft` that
    /// was merely created isn't busy — nothing is in flight to strand.
    IsBusy(oneshot::Sender<bool>),
    /// Shutdown-stop: kill the host (if any), withdraw the hostname, and stop
    /// the actor — the on-disk record is kept.
    Stop(oneshot::Sender<()>),
    /// Full teardown: like [`Stop`](Self::Stop), but also deletes the on-disk
    /// record.
    Destroy(oneshot::Sender<Result<Vec<String>, std::io::Error>>),
    GetRecord(oneshot::Sender<Record>),
    /// The daemon's shared gvproxy switch, reached through the session because
    /// that is the handle the task path holds.
    GetNetSwitch(oneshot::Sender<Arc<Mutex<crate::net::SwitchClient>>>),
    /// Whether this daemon opted out of the deny-all egress default
    /// (NET-077), read by the task path so a task resolves its session's
    /// effective egress (NET-074) the same way the launcher does.
    GetDenyAllOptOut(oneshot::Sender<bool>),
    /// Hand back the session's composition, if it has one. Sourced from
    /// the persisted snapshot: `Session::run` loads it at spawn, so this
    /// answers for an actor brought up from disk after a restart.
    GetComposition(oneshot::Sender<Option<Arc<Composition>>>),
    /// Hand back an `Arc` clone of this session's patches-upload lock, see
    /// [`Session::patches_upload_lock`].
    GetPatchesUploadLock(oneshot::Sender<Arc<Mutex<()>>>),
    /// Hand back an `Arc` clone of this session's hook-scripts-upload lock,
    /// see [`Session::hook_scripts_upload_lock`].
    GetHookScriptsUploadLock(oneshot::Sender<Arc<Mutex<()>>>),
    /// Mark one `WorkspaceFilesTarZst` upload into this session as
    /// started (true) or finished (false), see
    /// [`Session::workspace_uploads_in_flight`]. The ack fires once the
    /// actor has applied the change, so a Begin is visible to an attach
    /// before the upload pulls its first byte. It carries whether the
    /// change was applied: a Begin is refused unless the session is still
    /// unconfigured (`Draft { pending: None }`), since an upload comes
    /// before the configure in the create flow. One already composed and
    /// awaiting its verdict is refused too: the upload would change the
    /// tree under a composition already computed. `configure_loadout`
    /// holds the other side, refusing while any upload is in flight.
    SetWorkspaceUploadInFlight(bool, oneshot::Sender<bool>),
    /// Register a live direct-tcpip forward relay as belonging to this
    /// session, so teardown takes it down too: a session that goes away
    /// aborts its forwards rather than leaving relays pointing into a box
    /// that no longer exists.
    TrackForward(tokio::task::AbortHandle),
    /// Kick off a background package build as a session side-op. Replies with
    /// the receiver end of the build's event stream.
    StartBuild {
        rebuild: bool,
        pkgs: Vec<String>,
        reply: oneshot::Sender<Result<mpsc::Receiver<BuildUpdate>, std::io::Error>>,
    },
    /// Kick off a background check run as a session side-op. Replies with the
    /// receiver end of the run's result stream.
    StartCheck {
        opts: CheckOpts,
        reply: oneshot::Sender<Result<mpsc::Receiver<CheckUpdate>, std::io::Error>>,
    },
    /// Kick off a background materialize run as a session side-op. Replies with
    /// the receiver end of the run's stream.
    StartMaterialize {
        opts: MaterializeOpts,
        reply: oneshot::Sender<Result<mpsc::Receiver<MaterializeUpdate>, std::io::Error>>,
    },
    /// Publish `port` for this box at runtime (NET-043): the request a process
    /// inside the box sends with its own `min net expose`, decided against the
    /// box's `dynamic_ingress` setting and — when it allows — bound on the
    /// switch and recorded as a live mapping (NET-044). Answered with the
    /// published mapping, or the typed reason the request was refused.
    ExposeDynamic {
        port: u16,
        reply:
            oneshot::Sender<Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>>,
    },
    /// A shared-address port this box took over while another box held it
    /// (NET-129): bind its forward now if the box is running, so the port
    /// is served without waiting for the box's next attach. Sent by the
    /// sessions manager for each hand-over the name registry makes.
    #[cfg(target_os = "linux")]
    BindHandedPort {
        address: std::net::Ipv4Addr,
        port: u16,
    },
    /// The box's publish moved from `from` to `to` (#2748): bind each of
    /// `ports`, the declared ports it holds at `to`, and unbind their
    /// forwards at `from`, then move the forwards its `min net expose`
    /// bound at `from`, if the box is running, so they listen where its
    /// name answers. Sent by the sessions manager for each move the name
    /// registry makes, to a box whose actor runs. Linux only, as the
    /// registry's hand-overs are: on macOS minimald runs inside the Linux guest.
    #[cfg(target_os = "linux")]
    PublishMoved {
        from: std::net::Ipv4Addr,
        to: std::net::Ipv4Addr,
        ports: Vec<u16>,
    },
    /// The live dynamic-ingress mappings this box published at runtime
    /// (NET-044), by the surface that published them — what the
    /// `GetLiveIngress` RPC serves. Empty for a box that published none.
    LiveIngress(oneshot::Sender<LiveIngressRows>),
    /// The attached human's answer to a runtime port-publish ask routed to
    /// them (NET-045), sent by the task [`Session::route_ask`] spawned —
    /// never by the actor itself, which must not park on a human.
    /// [`AskEnd::Unanswered`] means nobody was attached to answer, which is
    /// the ask's own fail-closed case rather than an error to report.
    ///
    /// Carries the ask's [`AskId`], not just its port: two asks can share a
    /// port, and an answer that arrived keyed only by that would pop whichever
    /// ask on it parked first — a late fail-closed answer would refuse the
    /// wrong asker while its dialog was still on screen.
    AskAnswered {
        id: AskId,
        port: u16,
        answer: AskEnd,
    },
    /// Test-only inspection: an `Arc` clone of the held [`Composition`]
    /// (`None` in `Draft`, or `Active` without one post-restart). Lets tests
    /// assert composition contents without disturbing the lifecycle.
    #[cfg(test)]
    PeekComposition(oneshot::Sender<Option<Arc<Composition>>>),
    /// Test-only inspection: the ids of the runtime port-publish asks still
    /// parked on a human (NET-045), in route order, paired with their ports.
    /// Lets tests name the asks they answer out of band — the interleaving a
    /// racy hand-off failure can produce in production, reconstructed
    /// deterministically here — without disturbing the lifecycle.
    #[cfg(test)]
    PeekPendingAsks(oneshot::Sender<Vec<(AskId, u16)>>),
    /// Test-only inspection: clones of the box's shared runtime ingress cell
    /// and publication set, the two a spawn's end reaches without going
    /// through this actor — so a test can end the spawn while the actor is
    /// mid-turn, the way the spawn's guard does in production.
    #[cfg(test)]
    PeekIngressCells(
        oneshot::Sender<(
            crate::net::provider::RuntimeIngress,
            crate::net::listeners::BoxPublications,
        )>,
    ),
    /// Test-only: turn on the finalize package check that test builds leave
    /// off (see [`Session::check_packages_at_finalize`]), bounded by the
    /// carried deadline — [`PACKAGE_CHECK_DEADLINE`] for the production
    /// bound, shorter to exercise the expiry path. Acknowledged once set,
    /// so a finalize sent after the ack sees it.
    #[cfg(test)]
    CheckPackagesAtFinalize(std::time::Duration, oneshot::Sender<()>),
}

/// The key an ask parks under (NET-045): minted per request the session
/// routes, never derived from the port — two concurrent requests can share a
/// port. The ask's continuation ([`SessionMessage::AskAnswered`]) carries it
/// back, so an answer reaches the ask it answers even when another ask on the
/// same port is parked ahead of it, and a late fail-closed answer for an ask
/// that already ended does not pop its neighbour instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AskId(u64);

/// How a routed ask ended (NET-045): the continuation's input, the same
/// for an ask this daemon's binding rendered and one the VM host daemon
/// asked the human attached on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AskEnd {
    /// The attached human answered.
    Answered(session_host::AskAnswer),
    /// Nobody answered: on a native host no binding, or a dialog that ended
    /// without a pick; on a VM-backed host no client attached when the ask
    /// arrived. The typed nobody-is-attached refusal.
    Unanswered,
    /// The host's attached client could not show the prompt: treated as
    /// the human's no.
    HostNoTty,
    /// The VM host daemon cancelled the ask before an answer, by `cause`.
    HostCancelled(minimald_rpc::AskCancelCause),
    /// The VM host daemon refused the ask for a reason that is not about
    /// who is attached: its row's ask queue was full, or the row's grant
    /// did not admit the ask.
    HostRefused(minimald_rpc::AskRefused),
    /// The VM host daemon could not be asked or did not answer the ask.
    HostUnreachable(String),
}

/// The binding's answer, or its absence: the native dialog's own ends.
impl From<Option<session_host::AskAnswer>> for AskEnd {
    fn from(answer: Option<session_host::AskAnswer>) -> Self {
        answer.map_or(Self::Unanswered, Self::Answered)
    }
}

impl AskEnd {
    /// The end the VM host daemon's reply names: the human's yes or no as
    /// the human's answer, the ends nobody answered as unanswered, and the
    /// host's own refusals as such.
    fn from_host(outcome: minimald_rpc::AskAdmitOutcome) -> Self {
        use minimald_rpc::AskRefused;
        match outcome {
            minimald_rpc::AskAdmitOutcome::Admitted { .. } => {
                Self::Answered(session_host::AskAnswer::Allowed)
            }
            minimald_rpc::AskAdmitOutcome::Refused { reason, cause, .. } => match reason {
                AskRefused::Denied => Self::Answered(session_host::AskAnswer::Refused),
                AskRefused::NoClient => Self::Unanswered,
                AskRefused::NoTty => Self::HostNoTty,
                // A cancellation always names its cause; one that does not
                // is a daemon that predates causes, said as its own stop.
                AskRefused::Cancelled => Self::HostCancelled(
                    cause.unwrap_or(minimald_rpc::AskCancelCause::MinvmdStopping),
                ),
                AskRefused::QueueFull
                | AskRefused::NoRow
                | AskRefused::StanceNotAsk
                | AskRefused::OutsideGrant => Self::HostRefused(reason),
            },
        }
    }
}

/// What the expose's failure says when the attached client could not show
/// the prompt (NET-045): the human's no, by default.
const HOST_NO_TTY_REASON: &str = "the attached client could not show the prompt; treated as no";

/// A host cancellation as the expose's failure names it.
fn host_ask_cancel_text(cause: minimald_rpc::AskCancelCause) -> String {
    match cause {
        minimald_rpc::AskCancelCause::LastDetach => {
            format!("the port prompt was cancelled: {cause}; nobody is attached any more")
        }
        _ => format!("the port prompt was cancelled: {cause}"),
    }
}

/// A host refusal as the expose's failure names it.
fn host_ask_refusal_text(reason: minimald_rpc::AskRefused) -> &'static str {
    match reason {
        minimald_rpc::AskRefused::QueueFull => {
            "too many port prompts from this box are already waiting for an answer"
        }
        minimald_rpc::AskRefused::NoRow => {
            "this box's network addresses are not registered on the host"
        }
        minimald_rpc::AskRefused::StanceNotAsk => {
            "the host does not have this box's --dynamic-ingress set to ask"
        }
        minimald_rpc::AskRefused::OutsideGrant => "the port is outside this box's --dynamic-range",
        minimald_rpc::AskRefused::NoClient => "nobody is attached on the host to answer",
        minimald_rpc::AskRefused::Denied => "the person attached answered no",
        minimald_rpc::AskRefused::NoTty => "the attached terminal could not show the prompt",
        minimald_rpc::AskRefused::Cancelled => "the port prompt was cancelled before an answer",
    }
}

/// One runtime port-publish request this box decided `ask`, parked until the
/// attached human answers the dialog it was routed to (NET-045).
///
/// The caller's reply travels with it because the actor never answers the
/// request itself: it answers from [`Session::resume_ask`] once the human
/// has, or fail-closed from [`Session::stop_running`] when the session is
/// going away and nobody can. Keyed by [`AskId`] — the id the continuation
/// message carries back — so two asks for the same port each reach their own
/// asker however their answers arrive.
#[derive(Debug)]
struct PendingAsk {
    /// The ask's key: the id its continuation carries back.
    id: AskId,
    /// The port the box asked to publish.
    port: u16,
    /// The box's record as it stood when the ask was routed: the publish an
    /// allow ends up running needs the address pair the box's registration
    /// handed it, and it is the same record the decision was made against.
    record: Record,
    /// The box's name, resolved once at route time so the log line and the
    /// audit record (NET-046) name the same box the human's dialog named.
    box_name: String,
    /// The caller's reply, answered by whichever way the ask ended.
    reply: oneshot::Sender<Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>>,
    /// The task holding a VM host daemon ask open, aborted when the session
    /// answers the ask fail-closed on its way down: the abort closes the
    /// ask's connection, which the host takes as its withdrawal. `None` for
    /// an ask this daemon's binding renders.
    host_ask: Option<tokio::task::AbortHandle>,
}

/// Manages one session, from the moment its record is allocated: the create
/// flow (compose → `Draft` → verdict → `Active`) runs as the
/// [`SessionInner`] state machine, and the actor owns its record's writes
/// and deletion, its PTask hostname, its held composition, and its host.
///
/// Follows the actor pattern.
#[derive(Debug)]
pub struct Session {
    receiver: mpsc::Receiver<SessionMessage>,
    minimal_state_dir: DaemonAbsPath,
    minimal_cache_dir: DaemonAbsPath,
    daemon_ctx: Arc<mctx::DaemonContext>,

    /// Store-backed handle to this session's record.
    record: SessionRecordHandle,

    /// The daemon's shared PTask hostname registry (see
    /// [`SessionSeed::hostnames`]). The lock is only ever held for a
    /// synchronous register/deregister, never across an `.await`.
    #[cfg(target_os = "linux")]
    hostnames: Arc<RwLock<crate::net::dns::HostnameRegistry>>,

    /// The answerer's lease book for this host ([`SessionConfig::loopback`]):
    /// where the box's own host loopback address comes from at finalize and
    /// where it goes back at destroy. Every ask is a synchronous
    /// read-modify-write under the record's own lock file — never held across
    /// an `.await` — so the session needs no lock of its own around it and
    /// two daemons on one host cannot both be granted one address.
    #[cfg(target_os = "linux")]
    loopback: Arc<crate::net::dns::LoopbackLeaseBook>,

    /// The daemon-scoped gvproxy switch, injected into each `SandboxLauncher`
    /// this session mints so an `OwnIp` PTask attaches to the one per-host
    /// switch (R1.5). Read by the production `session_launcher`
    /// (`cfg(not(test))`), and by the runtime port-publish path, which drives
    /// the switch's forwarder through it (NET-043) in every build; the
    /// `cfg(test)` mock launcher ignores it for launches, so the
    /// unused-field lint is silenced under test rather than threaded through.
    #[cfg_attr(test, allow(dead_code))]
    net_switch: Arc<Mutex<crate::net::SwitchClient>>,

    /// The ports this box published at runtime with its own `min net expose`
    /// (NET-044): one entry per port the box's `dynamic_ingress` allowed and
    /// the switch accepted, held from the publish until the box stops, where
    /// [`Session::stop_running`] unbinds them — or until the spawn they
    /// deliver to ends, whose guard unbinds them beside its declared forwards
    /// (the cell is shared with it through the launch's
    /// [`crate::net::provider::OwnAddressReporter`]). A box that published
    /// none — and one that is not running — holds an empty list.
    live_ingress: crate::net::provider::RuntimeIngress,

    /// The switch address the VM host daemon admitted this box's runtime
    /// publishes under (T94), kept from the publish so the stop's withdrawal
    /// sweep reports against the row it admitted them in without re-reading
    /// the record — a read that fails there would skip the sweep and leave
    /// the host's row naming ports nothing publishes.
    reported_switch_address: Option<std::net::Ipv4Addr>,

    /// This box's runtime publications, whichever of the two runtime surfaces
    /// made them — the `min net expose` path or the listen watcher the
    /// launch's plan starts — each port with its owner. Built fresh by the
    /// session's launcher for the spawn it is about to run, so a respawn
    /// starts empty and the expose path below reads the same set the box's
    /// watcher does: a port the one published is answered by the other as
    /// published already, and never bound twice.
    publications: crate::net::listeners::BoxPublications,

    /// The runtime port-publish requests this box decided `ask`, parked until
    /// the attached human answers them (NET-045). Empty for a box with
    /// nothing waiting on a human; drained fail-closed by
    /// [`Session::stop_running`].
    pending_asks: Vec<PendingAsk>,

    /// The counter behind [`AskId`]: the actor mints one id per ask it parks,
    /// so ids are unique within the session and monotonic in route order —
    /// and carry no meaning beyond that.
    next_ask_id: u64,

    /// The root of this session's operation tree - tracks long-running
    /// operations for display.
    tracker: OpTracker,

    /// Session state machine.
    inner: SessionInner,

    /// Workspace baseline for the shell-exit prompt, armed once and reused
    /// across host rebuilds so a reattach after a "keep filesystem" exit still
    /// reports the changes made before that exit. See [`WorkspaceBaseline`].
    workspace_baseline: WorkspaceBaseline,

    /// Serializes `WorkspacePatchesTarZst` uploads for this session: two
    /// concurrent uploads would race on the single `<workspace>/patches/`
    /// tree and step on each other.
    patches_upload_lock: Arc<Mutex<()>>,

    /// The same, for `WorkspaceHookScriptsTarZst` uploads and the
    /// `<workspace>/hooks/` tree. A separate lock from the patches one:
    /// the two uploads target different trees and run back-to-back, so
    /// sharing a lock would serialize them against each other for no
    /// reason.
    hook_scripts_upload_lock: Arc<Mutex<()>>,

    /// How many `WorkspaceFilesTarZst` uploads are currently streaming into
    /// the workspace. A count rather than a flag so one upload finishing
    /// cannot re-admit attaches while another into the same session is
    /// still unpacking. While non-zero, an attach would run its Draft shortcut
    /// (`configure_loadout` with an empty contribution) against a
    /// half-populated tree, scaffolding a default `minimal.toml` that
    /// conflicts with the layout the upload is about to land — so the
    /// attach is refused instead, and the client retries once the upload
    /// completes.
    workspace_uploads_in_flight: usize,

    /// The liveness of the connection that created this session, while it
    /// is still open. That connection owns the activation — upload,
    /// `ConfigureLoadout`, `FinalizeSession` — from `CreateSession` until
    /// the session leaves `Draft`, so an attach from any other connection
    /// that finds the session unconfigured while its creator is live is
    /// refused rather than configured: the Draft shortcut would compose
    /// against a workspace the creator has not finished uploading (or has
    /// uploaded but not yet configured), and the creator's own
    /// `ConfigureLoadout` would then be refused. The creator's own attach
    /// is let through: it knows where its activation stands. This
    /// keeps upgrading after the creator's connection closes, until that
    /// connection's teardown has reaped the sessions it left unfinalized:
    /// the gate holds over a dying creator's `Draft` until the `Draft` is
    /// gone, and only then stops upgrading. So the shortcut is
    /// open to the creator's own connection, and otherwise only for a
    /// session with no live creator: one restored from disk or created
    /// in-process (`None`).
    creator: Option<std::sync::Weak<()>>,

    /// A non-owning handle to the [`Manager`](crate::sessions::Manager), used to
    /// build the [`SessionControl`] handed to each [`Binding`] so a shell-exit
    /// "delete" tears this session down through the manager (record removal and
    /// all), and to self-evict from the manager's running map on
    /// actor-initiated termination. Weak by design — see
    /// [`crate::sessions::Manager::weak_self`].
    manager: WeakManagerHandle,

    /// A non-owning handle to this session, handed to the runtime objects
    /// we spawns (e.g. build [`SideOp`]s) so they can reach back into
    /// the session.
    weak_self: WeakSessionHandle,

    /// What brought the currently held host up, which decides whether an
    /// interactive attach may respawn it. See [`HostOrigin`].
    host_origin: HostOrigin,

    /// Whether the host in the slot is the launch that bound this box's
    /// host-side row (NET-138): set by that launch, cleared by every later
    /// one. In memory only, so a restarted actor starts without it — the
    /// restart ended the PTask the row was tied to. See
    /// [`Self::host_row_lost`].
    slot_holds_row: bool,

    /// Whether the last [`Self::host_row_lost`] read found the binding
    /// launch's host gone and the VM host daemon's row still standing, so
    /// the launch that follows rejoins that row. The next attach or exec
    /// launch takes it and marks its host as holding the row; a hook launch,
    /// which reads nothing first, drops it.
    relaunch_row_confirmed: bool,

    /// Whether this daemon opted out of the deny-all egress default
    /// (NET-077), threaded from the server config: the launcher resolves
    /// this session's effective egress (NET-074) against it, and the task
    /// path reads it through the handle for the same resolution.
    deny_all_opt_out: bool,

    /// The live direct-tcpip forwards opened for this session: one abort
    /// handle per relay the connection layer spawned. Pruned as relays
    /// finish; every live one is aborted by [`Session::stop_running`], so a
    /// session that goes away takes its forwards down with it (NET-105).
    forwards: Vec<tokio::task::AbortHandle>,

    /// Whether [`Self::finalize`] resolves the composition's package names
    /// before promoting the record (see [`Self::check_composed_packages`]).
    /// On in every production build. Off by default under
    /// `test`/`test-support`, whose sessions run offline and compose names
    /// (the scaffolded `base`/`vim`, for one) that only an upstream declares;
    /// a test that wants the check turns it on through
    /// [`SessionHandle::check_packages_at_finalize`].
    check_packages_at_finalize: bool,

    /// The bound on [`Self::check_composed_packages`] —
    /// [`PACKAGE_CHECK_DEADLINE`] in every build; the test-only switch
    /// above carries a shorter one to drive the expiry path.
    package_check_deadline: std::time::Duration,
}

/// Why a session host was launched.
///
/// The sandbox and the interactive shell are one spawn — the shell *is* the
/// sandbox's session leader — so a launch that only wanted the sandbox still
/// creates the shell a user may later attach to, and that shell's `environ`
/// is fixed for its lifetime. This records which case a live host is in, so
/// an attach can tell "the shell was made for a terminal" from "the shell was
/// made for a hook, and no terminal has ever described itself to it".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostOrigin {
    /// Minted by an attach, from a client with a PTY. Its environment already
    /// describes a terminal.
    Interactive,
    /// Minted by [`Session::launch_host_for_hooks`] to run lifecycle hooks.
    /// Nothing of the user's runs in it: its shell waits at the launch's
    /// start gate, before it execs, until an attach releases it (see
    /// `session_host::Launched::start_gate`), so neither the shell nor its
    /// startup files have run when an attach arrives, and it is safe to
    /// replace. A host kept instead ([`replaces_host_for_terminal`]) starts
    /// its shell at that attach, after the activate hooks.
    Hooks,
    /// Minted by [`Session::ensure_host`] to serve an exec. The command is
    /// live inside that sandbox, so replacing the shell would kill it — this
    /// one is never respawned, and the attaching terminal's facts reach it
    /// through the per-attach environment instead.
    Exec,
}

/// Whether replacing a live host for an attaching terminal is safe for the
/// box it serves. A [`HostOrigin::Hooks`] host is replaceable — nothing of
/// the user's runs in it — unless the record holds a registered host-side
/// row: on a VM-backed host, ending that host's PTask ends the shuttle
/// connection the row is tied to, and the in-VM daemon cannot re-register
/// it, so a respawn would strand the box with no row. The guard is the
/// record's handed `box_addresses`, not a VM check, so any registered box is
/// kept, native ones included: keeping costs nothing, because the terminal
/// rides the per-attach environment the host republishes, exactly as it does
/// for an [`HostOrigin::Exec`] host.
fn replaces_host_for_terminal(
    origin: HostOrigin,
    declares_terminal: bool,
    holds_host_row: bool,
) -> bool {
    origin == HostOrigin::Hooks && declares_terminal && !holds_host_row
}

impl Session {
    /// Assembles the actor from its seed, mailbox, and initial state. The
    /// caller decides when to enter [`Self::mainloop`].
    fn assemble(
        seed: SessionConfig,
        receiver: mpsc::Receiver<SessionMessage>,
        inner: SessionInner,
        weak_self: WeakSessionHandle,
    ) -> Self {
        let SessionConfig {
            minimal_state_dir,
            minimal_cache_dir,
            daemon_ctx,
            record,
            net_switch,
            manager,
            deny_all_opt_out,
            creator,
            #[cfg(target_os = "linux")]
            hostnames,
            #[cfg(target_os = "linux")]
            loopback,
        } = seed;
        Self {
            receiver,
            record,
            minimal_state_dir,
            minimal_cache_dir,
            daemon_ctx,
            net_switch,
            deny_all_opt_out,
            tracker: OpTracker::new_root(),
            inner,
            workspace_baseline: WorkspaceBaseline::Unarmed,
            patches_upload_lock: Arc::new(Mutex::new(())),
            hook_scripts_upload_lock: Arc::new(Mutex::new(())),
            workspace_uploads_in_flight: 0,
            creator,
            manager,
            weak_self,
            // No host yet; the first launch sets this. `Interactive` is the
            // conservative default — it is the one value that never licenses
            // a respawn.
            host_origin: HostOrigin::Interactive,
            // No host yet, so none holds a row.
            slot_holds_row: false,
            relaunch_row_confirmed: false,
            // Forwards are registered as their channels open; a session
            // starts with none.
            forwards: Vec::new(),
            check_packages_at_finalize: !cfg!(any(test, feature = "test-support")),
            package_check_deadline: PACKAGE_CHECK_DEADLINE,
            // The same for the ports the box publishes at runtime: nothing is
            // live until a `min net expose` inside it lands (NET-044).
            live_ingress: Default::default(),
            // No runtime publish has been admitted at a VM host yet.
            reported_switch_address: None,
            // And for the publications every runtime surface reads: empty
            // until a launch hands its box one, and then whatever the spawn
            // it launched publishes.
            publications: Default::default(),
            // And for the asks routed to a human: nothing waits until a
            // request decided `ask` lands (NET-045), and the first of those
            // takes the first id.
            pending_asks: Vec::new(),
            next_ask_id: 0,
            #[cfg(target_os = "linux")]
            hostnames,
            #[cfg(target_os = "linux")]
            loopback,
        }
    }

    /// Create the session's backing directories (workspace, home, cache).
    fn create_dirs(object: &DiskSession) -> Result<(), std::io::Error> {
        std::fs::create_dir_all(object.workspace_path())?;
        std::fs::create_dir_all(object.home_path())?;
        std::fs::create_dir_all(object.cache_path())?;
        Ok(())
    }

    /// Launches the actor for a session — the one path onto which every
    /// session actor is spawned. The initial state machine state is derived
    /// from the record alone: an `Active` record comes up ready to attach
    /// with its composition restored from the snapshot sidecar (or, if the
    /// sidecar is missing or corrupt, with a logged warning and no
    /// composition so the launcher falls back to its baseline set), a
    /// `Pending` one as an unconfigured `Draft` awaiting `ConfigureLoadout`.
    pub(crate) async fn run(conf: SessionConfig) -> Result<SessionHandle, std::io::Error> {
        let obj = conf.record.object().await?;
        Self::create_dirs(&obj)?;

        let inner = match obj.record().status {
            SessionStatus::Active => {
                let composition = load_composition(&conf.record).await;
                SessionInner::Active {
                    composition,
                    host: None,
                    sops: vec![],
                }
            }
            SessionStatus::Pending => SessionInner::Draft { pending: None },
            // `Materializing` records are only meaningful across a
            // matching in-memory composition, which is lost on
            // daemon restart. `Manager::init` runs
            // `reap_unresumable_records` at startup to delete these
            // before any actor spawns.
            //
            // If we still see one here — spawn racing the reap,
            // reap's delete failing (permissions, EIO) and being
            // logged-and-skipped, or a future code path adding a
            // spawn that bypasses the reap — refuse to bring the
            // actor up. Every alternative gets a session into a
            // bad shape:
            //
            //   * `SessionInner::Draft { pending: None }` would let
            //     `configure_loadout` accept a fresh contribution
            //     while the on-disk status stays `Materializing`,
            //     drifting the two into inconsistency.
            //   * A stale `.patches_ready` from the prior upload
            //     could then satisfy the *new* composition's
            //     finalize marker check, materializing the wrong
            //     patches into the sandbox home.
            //   * `SessionInner::Active { composition: None }`
            //     would let attach reach a shell against a session
            //     that never actually finished materializing.
            //
            // Fail the spawn instead; the caller sees an error and
            // the operator can destroy the stuck record explicitly.
            SessionStatus::Materializing => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "session record is Materializing but has no in-memory composition \
                     (restart-orphaned actor); destroy the session and re-activate",
                ));
            }
        };

        let (sender, receiver) = mpsc::channel(8);
        // One line per session start (NET-074/NET-076/NET-077): the rollout
        // phase this build ships, the daemon's opt-out state, and the
        // effective egress they leave this box with. The declaration
        // travels on the record; these three are the facts a reader of a
        // diagnostics bundle's daemon-log tail needs to explain why a box
        // can — or cannot — reach anything, without the daemon's flags or
        // its source at hand. The ingress half of the same diagnosis
        // (NET-043): the dynamic stance and the range the record holds,
        // named as the box runs them — an absent stance is the deny the
        // policy module evaluates it as, the same reading `min session
        // policy` prints — so a bundle explains both why a box can reach
        // out and why the outside can reach in.
        {
            let record = obj.record();
            tracing::info!(
                session = %record.id,
                name = ?record.name,
                network = %record.network.word(),
                egress_default_phase = ?sessions::EGRESS_DEFAULT_PHASE,
                deny_all_opt_out = conf.deny_all_opt_out,
                effective_egress = ?sessions::effective_egress(
                    record.policy.egress.as_ref(),
                    record.network,
                    sessions::EGRESS_DEFAULT_PHASE,
                    conf.deny_all_opt_out,
                ),
                dynamic_ingress = %record
                    .policy
                    .ingress
                    .as_ref()
                    .and_then(|ingress| ingress.dynamic_ingress)
                    .unwrap_or(sessions::DynamicIngress::Deny),
                dynamic_allowed_range = ?record
                    .policy
                    .ingress
                    .as_ref()
                    .and_then(|ingress| ingress.dynamic_allowed_range),
                "session starts"
            );
        }
        // A weak self-handle so the actor can hand its own mailbox to the
        // runtime objects it spawns without a caller threading it in.
        let weak_self = WeakSessionHandle(sender.downgrade());
        let actor = Self::assemble(conf, receiver, inner, weak_self);

        // Register the PTask hostname before the actor goes live, so the
        // route exists by the time the caller can observe the session
        // (R3.1/R3.6). A `Draft` session has nothing to route to yet, so
        // `register_hostname` no-ops until its loadout finalizes.
        //
        // Never waiting on the range verdict (NET-123 §7.1): this runs
        // inside the manager's own message handling — the resume an RPC
        // naming the box brings up, the create, and the bring-up a destroy
        // makes to run its hooks — so a wait here would park every other
        // session's operation behind it. A resumed handed box the verdict
        // has not vouched for publishes at the `127.0.0.1` interim at once,
        // and the present landing's sweep moves it to its hand.
        #[cfg(target_os = "linux")]
        actor.register_hostname(obj.record(), false).await;

        tokio::spawn(actor.mainloop());
        Ok(SessionHandle(sender))
    }

    /// Register this session's PTask hostname (R3.1/R3.6). A HostNet PTask's
    /// listeners are on host loopback. An OwnIp PTask routes once the attach
    /// path has reported its lease — at spawn that report has not happened
    /// yet, so this registers nothing and the route appears when the box
    /// attaches (NET-001); on a rename or re-finalize the reported lease is
    /// already on file and the name re-registers against it, carrying the
    /// ports the session's ingress declaration publishes (NET-069) — an empty
    /// set, and so a deny-all gate, when the box declares no ingress: that is
    /// the posture its own relay gate gives a direct connection, and the
    /// proxy's must match on every host form (NET-071). A NoNet
    /// PTask exposes no services, so it is not registered — and neither is a
    /// `Draft` session, which has nothing to route to until its composition
    /// finalizes.
    ///
    /// An `OwnIp` PTask is also recorded as the *caller* a proxied request
    /// from it is checked against (NET-070): its egress declaration, over the
    /// switch its own relay is attached to, is kept until the box's lease
    /// joins onto it, and the rules built there are the ones its own outbound
    /// frames are decided by on the switch
    /// ([`crate::net::switch::compiled_egress`] over the switch's subnet, so
    /// the resolver carve-out matches too, and with the box's lease, so the
    /// verdict's source check does too — NET-084), so a request from the box
    /// through the hostname proxy meets its own declaration — exactly what a
    /// direct connection from it meets (NET-071).
    ///
    /// `wait_for_verdict` is whether a hand the range verdict has not
    /// vouched for may wait for it ([`Self::hand_or_interim`]): only the
    /// box's first finalize does, inside its own actor. Every other
    /// registration — the pre-live one [`Self::run`] makes from the
    /// manager's message handling, a rename — publishes such a hand at the
    /// `127.0.0.1` interim at once, and the present landing moves it.
    #[cfg(target_os = "linux")]
    async fn register_hostname(
        &self,
        record: &Record,
        wait_for_verdict: bool,
    ) -> Vec<crate::net::dns::SharedPortCollision> {
        if !self.owns_hostname_route(record) {
            return Vec::new();
        }
        let name = registry_name(record);
        // The hostname proxy's port for the box's own-address set (design
        // §7.1): resolved through the serving transition (see
        // [`crate::net::hostname_proxy_serving_port`]) so a registration
        // racing the proxy's detached startup cannot compile the seeded —
        // possibly relocated (NET-025) — port into the node's opening. Only a
        // registration that may wait (`wait_for_verdict`) waits for it: the
        // others run inside the manager's own message handling, where a
        // wait would park every other session's operation, so they read the
        // port only if it is already settled and fail closed otherwise. What
        // that withholds is the caller check's reach to the node address at
        // the proxy's own port — a proxied request back at the proxy — never
        // the box's relay opening, which the attach path resolves itself.
        // Scoped: the switch lock is dropped before the registry is taken, so
        // no path holds both.
        let (subnet, settled_port, unsettled) = {
            let switch = self.net_switch.lock().await;
            (
                switch.subnet(),
                switch.serving_hostname_proxy_port(),
                switch.hostname_proxy_unsettled(),
            )
        };
        // Only an `OwnIp` box carries the opening: a `HostNet` one never
        // waits for it. The wait does not count the box as stranded: this
        // is the caller check's copy, not the box's relay opening, which
        // the attach path resolves (and counts) itself.
        let hostname_proxy_port = match record.network {
            sessions::NetworkMode::OwnIp if wait_for_verdict => {
                crate::net::hostname_proxy_serving_port(&self.net_switch, None).await
            }
            sessions::NetworkMode::OwnIp if unsettled => {
                // Said, not silent: this registration keeps no opening at
                // the node address for the caller check until the session
                // re-registers (a rename, a re-finalize, a restart).
                tracing::info!(
                    session = %record.id,
                    "the hostname proxy is not serving yet; this session's \
                     caller check is registered with no node-address opening \
                     (design §7.1)"
                );
                settled_port
            }
            _ => settled_port,
        };
        let mut shared_port_collisions = Vec::new();
        match record.network {
            sessions::NetworkMode::OwnIp => {
                // NET-010/NET-011: finalize publishes the box's declaration
                // at a host loopback address of its own — the one the VM
                // host daemon handed the box's registration (T66), or one an
                // earlier finalize published and the registry kept by the
                // stable session id across a rename, a restart of the actor,
                // or a restart of the daemon — so the name answers from
                // here to destroy, whether or not a client ever attaches
                // (NET-013).
                //
                // A box nobody handed an address — a native launch, whose
                // creator is the daemon itself, or a VM lane whose client
                // spelled no provider to register with — is still owed a
                // publish (NET-040: a fresh install's `--network own_ip
                // --ingress` publishes on the host), so finalize asks the
                // answerer for one: the host-global allocation NET-010
                // names, arbitrated through the answerer's authenticated
                // channel, which no daemon self-assigns beside. The grant is
                // not the daemon choosing an address — the answerer's one
                // lease record chooses it, and the release at destroy hands
                // it back — and it is not a substitute either: it is asked
                // before any forwarder binds, so the binds and the name
                // answer at the one address it granted. A grant withheld for
                // a fault — a spent pool, an unreadable record — publishes
                // nothing and registers no name, and the attach of a box
                // that declared ingress fails with "no published address
                // handed" rather than binding forwards at an address nobody
                // granted; a grant withheld for the host's surface — an
                // absent range, a verdict still walking — publishes the box
                // on the `127.0.0.1` interim (NET-123), so the binds and
                // the name answer at the one address the host can listen
                // on.
                //
                // The address is asked for **before** the registry's write
                // lock, and never underneath it: the ask is a synchronous
                // read-modify-write of the answerer's record under its lock
                // file, and this daemon's registry is what every DNS answer
                // it serves reads — holding one across another daemon's
                // in-flight grant would stall the answers for the length of
                // the stall, and the registry is never held across the
                // record, so the two orders cannot cycle either way. A box
                // that already published one — a rename, a resume — is
                // answered from the registry alone, without asking, so no
                // ask is logged on its account — unless what it published is
                // one of the two publishes that are not the box's own
                // address: the `127.0.0.1` interim, and a reserved-range
                // address a landed verdict has since overruled. Those ask
                // again (the two filters below), so the interim cannot
                // outstay the window that made it and no box holds an
                // address the surface cannot bind; and two paths that both
                // miss and both ask are still safe, the ask idempotent by
                // namespace and answered with the address the first one
                // recorded.
                //
                // A VM-backed box publishes at the address the VM host
                // daemon handed its registration (T66) — the host's slice of
                // the reserved local range, not a grant this daemon's in-guest
                // book could hand out — so the handed address stands in for
                // the lease before the lease is ever asked for, and the
                // attach path's expose requests name exactly it as their
                // `local`. It is never drawn from the pool: the host-side
                // table's row owns it, so neither the grant's info line nor
                // the release at destroy runs for a handed box.
                //
                // The hand still goes through the verdict the host's publish
                // surface holds (NET-123 §7.1): the VM host daemon hands
                // slice addresses without measuring the loopback they bind
                // on — the root fix is the host daemon measuring before it
                // hands (#1818) — and on a host whose surface cannot bind
                // the range the hand names an address no bind will ever
                // hold. [`vouches_for`] is the gate, and only a **landed
                // present** verdict passes it: a pending one has measured
                // nothing, and the hand's own provenance (the host-side
                // row, which a resumed box keeps its address on, NET-013)
                // is a fact about who chose the address, not about the
                // surface it binds on. So a hand the verdict has not
                // vouched for is not published and not refused either —
                // the box's first finalize waits for the verdict to land,
                // bounded by the daemon's one verdict deadline
                // ([`Self::hand_or_interim`]), so the name publishes once
                // at its final address: at the hand when the walk lands
                // present inside the bound, at the interim when it lands
                // absent or never lands — and the present landing's sweep
                // upgrades an interim-standing handed box back to its own
                // hand when the verdict arrives late. Every other
                // registration publishes such a hand at the interim
                // without waiting. The recorded publish reads through the
                // same gate (the first filter above): a hand the landing
                // has since overruled does not survive in the registry
                // either.
                let (already_published, stood_on_interim) = {
                    let reg = self
                        .hostnames
                        .read()
                        .expect("hostname registry lock poisoned");
                    let standing = reg.published_own_address(record.id);
                    let kept = standing
                        // The verdict the book holds gates the recorded
                        // publish exactly as it gates the fresh hand below
                        // (NET-123): a publish that outlived the verdict
                        // that vouched for it — a landing has overruled it
                        // since — names an address the surface cannot bind,
                        // and the record's memory of it must not keep the
                        // box standing there. The ask below answers with
                        // the interim instead.
                        .filter(|address| self.loopback.vouches_for(*address))
                        // The `127.0.0.1` interim is the surface's answer,
                        // never an address the box owns, so a publish
                        // standing on it asks again: the walk's landing is
                        // the moment the ask upgrades to a grant — and a box
                        // the landing misses, because it was stopped across
                        // it, upgrades at this same ask — where a granted
                        // address is the box's own and keeps.
                        .filter(|address| *address != std::net::Ipv4Addr::LOCALHOST);
                    (kept, standing == Some(std::net::Ipv4Addr::LOCALHOST))
                };
                let handed = record
                    .box_addresses
                    .map(|addresses| addresses.loopback_address);
                let published = if already_published.is_some() {
                    already_published
                } else {
                    match handed {
                        // The hand goes through the verdict the host's
                        // publish surface holds (NET-123 §7.1) — under a
                        // verdict that has vouched for it, at the hand;
                        // under one that has not, at the interim, after the
                        // bounded wait a first finalize takes so the name
                        // does not publish twice. Never a grant: a hand is
                        // only ever replaced by `127.0.0.1`.
                        Some(hand) => Some(
                            self.hand_or_interim(
                                record,
                                &name,
                                hand,
                                wait_for_verdict,
                                stood_on_interim,
                            )
                            .await,
                        ),
                        None => self.lease_loopback_address(record, &name),
                    }
                };
                let mut reg = self
                    .hostnames
                    .write()
                    .expect("hostname registry lock poisoned");
                // The verdict re-read under the write lock: a present
                // landing that stored its verdict after the answer above
                // but before this lock may have run its sweep already —
                // which enumerated the registry without this publish — so a
                // handed box headed for the interim takes its hand here
                // instead of standing on the interim until its next
                // registration. The landing stores the verdict before its
                // sweep takes the registry, so either the sweep sees this
                // publish and moves it, or this re-read sees the verdict.
                // The box cannot have been destroyed under it: a destroy
                // runs through this session's own mailbox, after this
                // registration, and the hand is never released to a pool.
                let published = match promote_interim_to_hand(
                    &reg,
                    &self.loopback,
                    record.id,
                    &name,
                    published,
                    handed,
                ) {
                    Some(hand) => {
                        tracing::warn!(
                            session_id = %record.id,
                            session_name = &name,
                            from = %std::net::Ipv4Addr::LOCALHOST,
                            to = %hand,
                            action = "loopback-range-present-box",
                            "the verdict landed present while the box was \
                             registering; it publishes at its own hand, not \
                             the 127.0.0.1 interim"
                        );
                        Some(hand)
                    }
                    None => published,
                };
                reg.register_caller(
                    record.id,
                    &name,
                    &record.policy,
                    subnet,
                    hostname_proxy_port,
                );
                let declared = crate::net::switch::declared_request_ports(Some(&record.policy));
                if let Some(hand) = handed {
                    // The hand is the box's own address whether this
                    // publish lands at it or at the interim the wait's
                    // expiry stands it on: recorded so the present landing's
                    // sweep moves a handed box off the interim back to its
                    // own hand, never to a grant drawn from the pool.
                    reg.record_own_hand(record.id, hand);
                }
                if let Some(address) = published {
                    // One warn line per port another box at the same address
                    // already holds (NET-129): intrinsic to the shared-address
                    // mode, reported — here at finalize and at every later
                    // session start, since each re-registers — and never
                    // translated. First-come: the registry records the
                    // collisions on this box, the one that yields, so its
                    // attach skips those forwards instead of failing on a bind
                    // the forwarder refuses. The box activates and stays
                    // usable; its other forwards bind as usual. The list rides
                    // the finalize reply so the activating client can warn —
                    // the daemon log line is the only other trace, and a user
                    // reading exit 0 never sees it.
                    reg.restore_bound_ports(record.id, &record.bound_ports);
                    shared_port_collisions =
                        reg.publish_own_address(record.id, &name, address, declared.clone());
                }
                // A box whose grant was withheld registers no name: the
                // registry's own route is built only from a published
                // address, so `register_own_ip` leaves the name absent and
                // the attach path fails the box with the same fact.
                reg.register_own_ip(record.id, &name, declared);
            }
            sessions::NetworkMode::HostNet => {
                let mut reg = self
                    .hostnames
                    .write()
                    .expect("hostname registry lock poisoned");
                reg.register_host_net(record.id, &name);
                // NET-070: the hostname proxy decides a host-address box's
                // request by its own egress rules. The box holds no switch
                // lease, so the proxy finds these facts by the box that owns
                // the connecting socket (`caller_owning`).
                reg.register_caller(
                    record.id,
                    &name,
                    &record.policy,
                    subnet,
                    hostname_proxy_port,
                );
            }
            _ => {}
        }
        // The cross-record collision report, at the moment the design puts it
        // (NET-010, design §7.1: cross-node collisions are reported at session
        // start, like a port collision) — the same moment the port collision
        // report above fires at, and the half the daemon's own start report
        // cannot cover: a grant another state root's daemon makes after this
        // one booted is one no report this daemon ran at its start will ever
        // see again. Outside the registry's lock, like the lease ask above:
        // the report is a read of the record under its lock file beside a
        // read of the kernel's socket table, and no DNS answer this daemon
        // serves waits behind it.
        if matches!(record.network, sessions::NetworkMode::OwnIp) {
            self.report_unrecorded_publishes();
        }
        shared_port_collisions
    }

    /// Resolves a hand to the address the box publishes at (NET-123 §7.1):
    /// the hand itself when the verdict vouches for it, the `127.0.0.1`
    /// interim when it does not — and never anything else. A hand is only
    /// ever replaced by the interim, so no grant is asked for a handed box:
    /// the hand is the host-side table's row, and the attach path's forwards
    /// name it as their `local`.
    ///
    /// With `wait_for_verdict` — the box's first finalize — a verdict still
    /// pending is waited for, bounded by the daemon's one verdict deadline
    /// ([`crate::net::dns::LoopbackLeaseBook::await_vouch_for`]), so the
    /// name publishes **once** at its final address rather than moving
    /// under the clients a live session already has. A verdict that lands
    /// present inside the bound vouches for the hand; one that lands absent,
    /// or a deadline that passes first, answers "not vouched". Without it
    /// the verdict is read as it stands. An unvouched hand publishes the
    /// interim, with the hand→interim move said out loud in one warn line
    /// naming the box and both addresses — once, not again on a
    /// re-registration of a box already standing there
    /// (`stood_on_interim`). The present landing's sweep upgrades a handed
    /// box standing at the interim back to its own hand when the verdict
    /// finally vouches for it
    /// ([`crate::sessions::land_range_verdict`]'s present arm).
    ///
    /// Called outside every registry lock, since the wait is async.
    #[cfg(target_os = "linux")]
    async fn hand_or_interim(
        &self,
        record: &Record,
        name: &str,
        hand: std::net::Ipv4Addr,
        wait_for_verdict: bool,
        stood_on_interim: bool,
    ) -> std::net::Ipv4Addr {
        let vouched = if wait_for_verdict {
            self.loopback.await_vouch_for(hand).await
        } else {
            self.loopback.vouches_for(hand)
        };
        if vouched {
            return hand;
        }
        if !stood_on_interim {
            tracing::warn!(
                session_id = %record.id,
                session_name = name,
                from = %hand,
                to = %std::net::Ipv4Addr::LOCALHOST,
                action = "loopback-hand-to-interim",
                "the hand's range is not vouched for by a landed present \
                 verdict; the box's publish — name and route with it — \
                 moves to the 127.0.0.1 interim, and the present landing \
                 upgrades it to the hand once the verdict vouches"
            );
        }
        std::net::Ipv4Addr::LOCALHOST
    }

    /// One warn line per reserved-range address a live publish holds on this
    /// host that the answerer's record for this daemon's state root does not
    /// name — the cross-record collision report (NET-010), at session start
    /// like a port collision, through the one emitter the daemon's own start
    /// report shares
    /// ([`warn_publish_collision`](crate::net::dns::warn_publish_collision))
    /// so the two read as one report in a diagnostics bundle's log tail.
    ///
    /// A box that publishes on the shared-address interim — a spent pool, an
    /// absent range, an unreadable record — starts too, and still gets the
    /// report: the addresses it names are other roots' grants, not this
    /// box's, and the moment the design asks for is this session's start.
    #[cfg(target_os = "linux")]
    fn report_unrecorded_publishes(&self) {
        for address in self.loopback.unrecorded_publishes() {
            crate::net::dns::warn_publish_collision(address);
        }
    }

    /// Asks the answerer for this box's host loopback address (NET-010) — a
    /// grant of the reserved local range, arbitrated through the host's one
    /// lease record — with the one info line the observability contract asks
    /// for per lease, naming the box and the address (the diagnostics
    /// bundle's log tail carries these beside each release).
    ///
    /// This is the ask a box nobody handed an address takes (NET-040: the
    /// daemon is the creator of its own native boxes, and a VM lane whose
    /// client spelled no provider to register with has no host-side creator
    /// either), and it is not the daemon choosing an address: the answerer's
    /// record is the host-global allocation NET-010 binds, the one
    /// authenticated channel every daemon on the host asks through.
    ///
    /// `None` — with the warn line that says why — for the two answers that
    /// are faults rather than facts about the host's surface: a spent pool
    /// and an unreadable record. The box then publishes nothing and registers
    /// no name, and the attach of a box that declared ingress fails with
    /// "no published address handed" rather than binding forwards at an
    /// address nobody granted — reported, never substituted.
    ///
    /// The two answers that are facts about the surface — the range absent,
    /// the verdict still walking its deferred window — publish the box on the
    /// `127.0.0.1` interim (NET-123's absent arm): the host can listen there
    /// whatever its `lo0` carries, so the box's declared ports are published
    /// and reachable instead of failing at an address the surface cannot
    /// bind. The interim is recorded as the box's own publish — the name
    /// routes at it and the attach binds its forwards at it — but it is the
    /// surface's answer, never an address the box owns, so it cannot outstay
    /// the window that made it: the walk's landing re-points the boxes
    /// standing on it when its verdict lands, and a finalize that finds one
    /// asks again rather than answering from the record. A grant the box
    /// already holds — a resumed session asking again after a restart —
    /// answers with the recorded address once a present verdict has landed,
    /// which is how a box's address stays stable across a daemon restart
    /// (NET-013); inside a restarted daemon's pending window it answers the
    /// interim, and the present landing restores the recorded address — no
    /// reserved-range address publishes under anything but a landed present.
    #[cfg(target_os = "linux")]
    fn lease_loopback_address(&self, record: &Record, name: &str) -> Option<std::net::Ipv4Addr> {
        let namespace = crate::net::dns::LeaseNamespace::Box { session: record.id };
        let granted = self.loopback.grant(namespace);
        match granted {
            crate::net::dns::LoopbackGrant::Granted(address) => {
                tracing::info!(
                    session_id = %record.id,
                    session_name = name,
                    ip = %address,
                    action = "loopback-lease",
                    "leased a host loopback address for the box's published ports"
                );
            }
            crate::net::dns::LoopbackGrant::PoolSpent => {
                tracing::warn!(
                    session_id = %record.id,
                    session_name = name,
                    action = "loopback-pool-spent",
                    "the host's reserved local range is spent; the box's \
                     declared ingress has no address to publish at"
                );
            }
            crate::net::dns::LoopbackGrant::RangePending => {
                tracing::warn!(
                    session_id = %record.id,
                    session_name = name,
                    action = "loopback-range-pending",
                    "the verdict over the reserved local range is still pending; \
                     the box's declared ingress publishes on the 127.0.0.1 interim \
                     until the publish-surface walk lands"
                );
            }
            crate::net::dns::LoopbackGrant::RangeAbsent => {
                tracing::warn!(
                    session_id = %record.id,
                    session_name = name,
                    action = "loopback-range-absent",
                    "the reserved local range is absent on this host's publish \
                     surface; the box's declared ingress publishes on the \
                     127.0.0.1 interim"
                );
            }
            crate::net::dns::LoopbackGrant::RecordUnavailable => {
                tracing::warn!(
                    session_id = %record.id,
                    session_name = name,
                    action = "loopback-record-unavailable",
                    "the answerer's lease record could not be read or written; \
                     the box's declared ingress has no address to publish at"
                );
            }
        }
        granted.publishable_address()
    }

    /// Returns a destroyed box's host loopback address to the host's pool
    /// (NET-010) — the publish's other half, at the same
    /// [`Self::lease_loopback_address`] that named the grant — with the one
    /// info line per release naming the box and the address.
    ///
    /// The answer is the record's, not the registry's: a box that holds a
    /// grant gets exactly that address back — even a box whose publish was
    /// lost to a restart leaves its grant here, so the record never outlives
    /// the session it names. No line at all — and no change — for a
    /// namespace the record does not name. A box whose address was handed
    /// from the host side (T66) never drew from this pool, so its record
    /// names no namespace and this is the no-op half for it.
    #[cfg(target_os = "linux")]
    fn release_loopback_address(&self, record: &Record, name: &str) {
        let namespace = crate::net::dns::LeaseNamespace::Box { session: record.id };
        if let Some(address) = self.loopback.release(namespace) {
            tracing::info!(
                session_id = %record.id,
                session_name = name,
                ip = %address,
                action = "loopback-release",
                "released a destroyed box's host loopback address back into the pool"
            );
        }
    }

    /// Whether this session currently owns a PTask hostname route: `Active`
    /// with a routable network mode — exactly the condition under which
    /// [`Self::register_hostname`] registered one.
    #[cfg(target_os = "linux")]
    fn owns_hostname_route(&self, record: &Record) -> bool {
        matches!(self.inner, SessionInner::Active { .. })
            && matches!(
                record.network,
                sessions::NetworkMode::HostNet | sessions::NetworkMode::OwnIp
            )
    }

    /// Withdraw this session's PTask hostname (R3.5), and — when the session
    /// is ending for good — drop its publish and its grant, so neither the
    /// registry nor the answerer's record outlives the box they pointed at:
    /// the address returns to the host's pool (NET-010) and every later
    /// lookup of the name answers NXDOMAIN (NET-012).
    ///
    /// `for_good` is the destroy paths' alone; `for_good = false` is the
    /// rename path, which withdraws the route and re-registers it against
    /// the same lease. A stop does not come here: a stopped box still
    /// exists — its session record survives, and a resume brings the same
    /// box back — so the Stop arm keeps the name's route and both halves of
    /// the publish, the registry's row and the answerer's grant, and marks
    /// the box stopped (NET-013: the box's address is its own from finalize
    /// to destroy, and a stopped box that resumes must find the same
    /// address waiting, whether the same daemon or a restarted one answers;
    /// NET-128: the name stays held, answering NODATA while a
    /// shared-address box is stopped). Shutdown stops every session the
    /// same way, which is how the grant a restarted daemon re-derives from
    /// the answerer's record is the very one the box held before the
    /// restart.
    ///
    /// Gated on [`Self::owns_hostname_route`] rather than relying on the
    /// registry's no-op behavior: the registry is keyed by name alone, so an
    /// ungated deregister from a session that never registered (`Draft`, or
    /// a non-routable mode) could withdraw an *unrelated* session's route
    /// that happens to share the same derived name. A rename withdraws with
    /// the grant and the publish kept: the re-register that follows it routes
    /// at the same box, on the same address (NET-001).
    ///
    /// The registry's lock is never held across the answerer's record — the
    /// same rule the grant path's [`Self::lease_loopback_address`] ask
    /// follows: the release is
    /// a synchronous read-modify-write of the record under its lock file,
    /// and this daemon's registry is what every DNS answer it serves reads,
    /// so no answer waits behind a destroyed box's release. The registry's
    /// rows go first, under the write lock alone, and the release runs after
    /// it is dropped — which is also the safe half of that order: while the
    /// record still names the grant, no other box can be handed the
    /// address, so there is no moment where the registry answers an address
    /// the pool already holds free.
    #[cfg(target_os = "linux")]
    async fn deregister_hostname(&self, for_good: bool) {
        let record = self.record.record().await.unwrap();
        if for_good {
            // NET-010: the destroyed box's publish is withdrawn first, and the
            // grant it held returns to the host's pool — the grant the
            // finalize made, released here so the next box may publish on it.
            // NET-012: the name goes with the publish, so every later lookup
            // answers NXDOMAIN rather than a stale address.
            {
                let mut reg = self
                    .hostnames
                    .write()
                    .expect("hostname registry lock poisoned");
                let (_, hand_overs) = reg.unpublish_own_address(record.id);
                reg.forget_own_address(record.id);
                // NET-129: each shared-address port this box held has a new
                // holder of record — a running box before a stopped one. The
                // registry sends each hand-over to the sessions manager,
                // which has the new holder bind its forward if its box is
                // running ([`Self::bind_handed_port`]); a box that is not
                // binds it at its next attach.
                for hand_over in hand_overs {
                    tracing::info!(
                        session_id = %hand_over.holder,
                        address = %hand_over.address,
                        port = hand_over.port,
                        from = %record.id,
                        action = "shared-address-port-hand-over",
                        "a shared-address port passes to the earliest-created box still publishing it"
                    );
                }
            }
            self.release_loopback_address(&record, &registry_name(&record));
        }
        if !self.owns_hostname_route(&record) {
            return;
        }
        let mut reg = self
            .hostnames
            .write()
            .expect("hostname registry lock poisoned");
        reg.deregister(&registry_name(&record));
    }

    /// The async task which handles interactions with the session.
    ///
    /// On an actor-initiated termination (abort, failed verdict resume) the
    /// mailbox is closed *before* the manager is told to drop its `running`
    /// entry, so a manager concurrently awaiting this actor errors out
    /// instead of deadlocking against a full manager mailbox.
    async fn mainloop(mut self) {
        let mut teardown = Teardown::ManagerInitiated;
        while let Some(msg) = self.receiver.recv().await {
            if let ControlFlow::Break(t) = self.handle_message(msg).await {
                teardown = t;
                break;
            }
        }
        if matches!(teardown, Teardown::SelfInitiated) {
            let session_id = *self.record.id();
            let manager = self.manager.clone();
            // Close the mailbox first (see above), then notify the manager.
            drop(self);
            if let Some(manager) = manager.upgrade() {
                manager.evict(session_id).await;
            }
        }
    }

    /// Handles a specific message recieved by the session.
    ///
    /// Returns [`ControlFlow::Break`] when the session has terminated and
    /// the actor loop should exit.
    async fn handle_message(&mut self, msg: SessionMessage) -> ControlFlow<Teardown> {
        match msg {
            SessionMessage::GetPaths(r) => {
                let _ = r.send(self.paths().await);
            }
            SessionMessage::MakeContext(r) => {
                let _ = r.send(self.context(false).await);
            }
            SessionMessage::Attach(r, session_hnd, conn_username, channel, config, attacher) => {
                let _ = r.send(
                    self.attach(session_hnd, conn_username, channel, config, attacher)
                        .await,
                );
            }
            SessionMessage::EnsureHost(r, session_hnd, conn_username) => {
                let _ = r.send(self.ensure_host(session_hnd, conn_username).await);
            }
            SessionMessage::GetHostAttrs(r) => match &self.inner {
                SessionInner::Active {
                    host: Some((h, _)), ..
                } => {
                    // Forwarded off-actor for the same reason as
                    // `GetWorkspaceDelta`: the host loop can be mid-attach or
                    // mid-teardown, and awaiting it from here parks this
                    // actor — which the manager awaits in turn, from its own
                    // mainloop, where a park costs every session RPC.
                    //
                    // Bounded *inside* the task: dropping the caller's
                    // receiver does not cancel a spawned future, so an
                    // unbounded probe would strand one task per poll against
                    // a host that never answers.
                    let h = h.clone();
                    tokio::spawn(async move {
                        let _ = r.send(probe_host(h.get_attrs()).await);
                    });
                }
                _ => {
                    let _ = r.send(None);
                }
            },
            SessionMessage::GetWorkspaceDelta(r) => match &self.inner {
                SessionInner::Active {
                    host: Some((h, _)), ..
                } => {
                    // Forwarded off-actor: the host answers via bounded git
                    // commands / a workspace re-walk that can take seconds,
                    // and this actor must stay responsive while they run.
                    let h = h.clone();
                    tokio::spawn(async move {
                        let _ = r.send(h.at_risk().await);
                    });
                }
                _ => {
                    let _ = r.send(minimald_rpc::SessionDeltaResponse::Unavailable);
                }
            },
            SessionMessage::GetHostScreen(r) => match &self.inner {
                SessionInner::Active {
                    host: Some((h, _)), ..
                } => {
                    // Off-actor and bounded for the same reasons as
                    // `GetHostAttrs`.
                    let h = h.clone();
                    tokio::spawn(async move {
                        let _ = r.send(probe_host(h.get_screen()).await);
                    });
                }
                _ => {
                    let _ = r.send(None);
                }
            },
            SessionMessage::ConfigureLoadout(contribution, r) => {
                // Honour what the user chose at `min session activate`.
                let hooks_enabled = match self.record.record().await {
                    Ok(rec) => rec.hooks_enabled,
                    // Unreadable record: compose without hooks. Failing
                    // closed is the only safe default for a domain whose
                    // approval grants code execution.
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "reading hooks_enabled failed; composing without lifecycle hooks",
                        );
                        false
                    }
                };
                let _ = r.send(self.configure_loadout(contribution, hooks_enabled).await);
            }
            SessionMessage::SubmitVerdict(msg) => {
                let (verdict, r) = *msg;
                let _ = r.send(self.handle_verdict(verdict).await);
            }
            SessionMessage::Finalize(r) => {
                let _ = r.send(self.finalize().await);
            }
            SessionMessage::Abort(r) => match &self.inner {
                // Abort is Draft-only: delete the record, then stop. The
                // record delete happens before the reply so a post-reply
                // store read never sees the aborted session.
                SessionInner::Draft { .. } => {
                    let _ = r.send(self.record.clone().delete().await);
                    return ControlFlow::Break(Teardown::SelfInitiated);
                }
                SessionInner::Active { .. } => {
                    let _ = r.send(Err({
                        match self.record.record().await {
                            Ok(record) => std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                format!(
                                    "cannot abort session `{}`: status is {:?}, expected Pending",
                                    record.id.as_ref(),
                                    record.status,
                                ),
                            ),
                            Err(e) => e,
                        }
                    }));
                }
            },
            SessionMessage::Rename(new_name, r) => {
                let _ = r.send(self.rename(new_name).await);
            }
            SessionMessage::IsBusy(r) => {
                let _ = r.send(match &self.inner {
                    // Awaiting a verdict: a client is mid create flow.
                    SessionInner::Draft { pending } => pending.is_some(),
                    // A *live* host, not merely a held one: the slot outlives
                    // the process (see `launch_host_for_hooks`), so a session
                    // whose shell has exited still holds a handle to a host
                    // that runs nothing — and nothing is what an unforced
                    // shutdown would interrupt there.
                    SessionInner::Active { host, .. } => {
                        host.as_ref().is_some_and(|(h, _)| h.is_alive())
                    }
                });
            }
            SessionMessage::Stop(r) => {
                self.stop_running(true).await;
                // NET-013: a stop keeps the grant and the registry's publish
                // row — the session still exists, a resume brings the same
                // box back, and its address is its own until destroy.
                // NET-128: the name stays held but a shared-address box
                // answers NODATA while stopped, so the node's own listener
                // at that port is not spoken for by a dead box. The marker
                // is cleared on resume when the host starts.
                #[cfg(target_os = "linux")]
                {
                    // An unreadable record must not panic the Stop arm, and it
                    // must not fail open either: the box is stopped whether or
                    // not its record reads, and a shared-address name left
                    // answering would let a dead box speak for the node's own
                    // listener. The marker is keyed by the session id, which
                    // the actor holds without the record, so when the network
                    // mode cannot be read the name is marked stopped on the
                    // `Active` half of the route gate alone.
                    let owns_route = match self.record.record().await {
                        Ok(record) => self.owns_hostname_route(&record),
                        Err(e) => {
                            tracing::warn!(
                                session_id = %self.record.id(),
                                error = %e,
                                "reading the session record failed while stopping; \
                                 marking the box's name stopped by its id",
                            );
                            matches!(self.inner, SessionInner::Active { .. })
                        }
                    };
                    if owns_route {
                        self.hostnames
                            .write()
                            .expect("hostname registry lock poisoned")
                            .mark_stopped(*self.record.id());
                    }
                }
                let _ = r.send(());
                return ControlFlow::Break(Teardown::ManagerInitiated);
            }
            SessionMessage::RunDetachHooks(r) => {
                self.run_hooks_headless(crate::hooks::HookEvent::Detach)
                    .await;
                let _ = r.send(());
            }
            SessionMessage::Destroy(r) => {
                // Before `stop_running`: a destroy hook runs *inside* the
                // session, so the sandbox it joins has to still exist — or
                // be minted, which is what this does when the session's
                // shell has already gone. Failures are reported back to the
                // destroying client, never obeyed: a session must stay
                // destroyable whatever its hooks do.
                let hook_failures: Vec<String> = self
                    .run_hooks_headless(crate::hooks::HookEvent::Destroy)
                    .await
                    .iter()
                    .filter(|o| o.failed())
                    .map(|o| {
                        let mut line = format!("{}: {}", o.declared_by, o.status);
                        if !o.output.is_empty() {
                            line.push('\n');
                            line.push_str(&o.output);
                        }
                        line
                    })
                    .collect();
                self.stop_running(false).await;
                // Withdraw the hostname before the fallible record delete, so
                // a delete failure leaves a stale on-disk record (repairable
                // on restart) but never a stale routing entry pointing at a
                // destroyed session (R3.5). The session is ending for good, so
                // its lease fact goes with it.
                #[cfg(target_os = "linux")]
                self.deregister_hostname(true).await;
                let deleted = self.record.clone().delete().await;
                let _ = r.send(deleted.map(|()| hook_failures));
                return ControlFlow::Break(Teardown::ManagerInitiated);
            }
            SessionMessage::GetPatchesUploadLock(r) => {
                let _ = r.send(Arc::clone(&self.patches_upload_lock));
            }
            SessionMessage::GetHookScriptsUploadLock(r) => {
                let _ = r.send(Arc::clone(&self.hook_scripts_upload_lock));
            }
            SessionMessage::SetWorkspaceUploadInFlight(in_flight, r) => {
                let applied = if !in_flight {
                    self.workspace_uploads_in_flight =
                        self.workspace_uploads_in_flight.saturating_sub(1);
                    true
                } else if matches!(self.inner, SessionInner::Draft { pending: None }) {
                    self.workspace_uploads_in_flight += 1;
                    true
                } else {
                    false
                };
                let _ = r.send(applied);
            }
            SessionMessage::TrackForward(forward) => {
                // Prune the ones that have finished on their own, so the
                // list holds the live forwards and nothing else.
                self.forwards.retain(|h| !h.is_finished());
                self.forwards.push(forward);
            }
            SessionMessage::StartBuild {
                rebuild,
                pkgs,
                reply,
            } => {
                let _ = reply.send(self.start_build(rebuild, pkgs).await);
            }
            SessionMessage::StartCheck { opts, reply } => {
                let _ = reply.send(self.start_check(opts).await);
            }
            SessionMessage::StartMaterialize { opts, reply } => {
                let _ = reply.send(self.start_materialize(opts).await);
            }
            SessionMessage::GetComposition(r) => {
                let _ = r.send(self.composition());
            }
            SessionMessage::ExposeDynamic { port, reply } => {
                // Answers the reply itself, or parks it with the ask it
                // routed to the attached human (NET-045) — either way this
                // handler is done with it.
                self.expose_dynamic(port, reply).await;
            }
            #[cfg(target_os = "linux")]
            SessionMessage::BindHandedPort { address, port } => {
                self.bind_handed_port(address, port).await;
            }
            #[cfg(target_os = "linux")]
            SessionMessage::PublishMoved { from, to, ports } => {
                for port in ports {
                    self.bind_handed_port(to, port).await;
                    self.release_moved_declared(from, to, port).await;
                }
                self.move_exposed_ports(from, to).await;
            }
            SessionMessage::LiveIngress(r) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send(self.live_ingress_snapshot());
            }
            SessionMessage::AskAnswered { id, port, answer } => {
                self.resume_ask(id, port, answer).await;
            }
            SessionMessage::GetRecord(r) => {
                let _ = r.send(self.record.record().await.unwrap());
            }
            SessionMessage::GetNetSwitch(r) => {
                let _ = r.send(Arc::clone(&self.net_switch));
            }
            SessionMessage::GetDenyAllOptOut(r) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send(self.deny_all_opt_out);
            }
            #[cfg(test)]
            SessionMessage::PeekComposition(r) => {
                let _ = r.send(match &self.inner {
                    SessionInner::Active { composition, .. } => composition.clone(),
                    SessionInner::Draft { .. } => None,
                });
            }
            #[cfg(test)]
            SessionMessage::PeekPendingAsks(r) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send(
                    self.pending_asks
                        .iter()
                        .map(|ask| (ask.id, ask.port))
                        .collect(),
                );
            }
            #[cfg(test)]
            SessionMessage::PeekIngressCells(r) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send((self.live_ingress.clone(), self.publications.clone()));
            }
            #[cfg(test)]
            SessionMessage::CheckPackagesAtFinalize(deadline, r) => {
                self.check_packages_at_finalize = true;
                self.package_check_deadline = deadline;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send(());
            }
        }
        ControlFlow::Continue(())
    }

    /// Watches for the range verdict to land, for a box that finalized at
    /// the shared `127.0.0.1` fallback under a pending verdict while another
    /// box there held one of its declared ports (NET-144). Under a pending
    /// verdict the box yields the port, because a present landing moves it
    /// to its own address. When the verdict lands absent, the box stays at
    /// the fallback with the port unbound. The box is `Active` by then, so
    /// the watcher reports the held port in one warn line with the same
    /// fields as a refused activation, and does not destroy the box. A box
    /// that moved off the fallback, or no longer publishes, is not reported.
    #[cfg(target_os = "linux")]
    fn watch_fallback_landing(&self, record: &Record, ingress: &sessions::IngressPolicy) {
        let book = Arc::clone(&self.loopback);
        let hostnames = Arc::clone(&self.hostnames);
        let session = record.id;
        let mappings = ingress.port_mappings.clone();
        drop(tokio::spawn(tracing::Instrument::instrument(
            async move {
                if book.await_landing().await != crate::net::dns::RangeVerdict::Absent {
                    return;
                }
                let held = hostnames
                    .read()
                    .expect("hostname registry lock poisoned")
                    .fallback_port_refusal(session);
                let Some((port, holder)) = held else {
                    return;
                };
                let box_port = mappings
                    .iter()
                    .find(|mapping| mapping.external_port == port)
                    .map_or(port, |mapping| mapping.internal_port);
                let refusal = minimald_rpc::PortInUseRefusal {
                    port,
                    box_port,
                    holder: minimald_rpc::PortHolder::Box(holder),
                };
                tracing::warn!(
                    session = %session,
                    port = refusal.port,
                    address = %std::net::Ipv4Addr::LOCALHOST,
                    holder = %refusal.holder.log_label(),
                    action = "host-port-in-use",
                    "the range verdict landed absent, so this active box stays at the \
                     127.0.0.1 fallback, where another box holds its declared ingress \
                     port; the port is not bound for this box"
                );
            },
            tracing::info_span!(parent: None, "session.fallback_port_watch", session = %session),
        )));
    }

    /// Compose this session's loadout from its project config and the
    /// client's wire contribution, then either finalize it (`Ok(None)`, the
    /// session is now `Active`) or park it in `Draft` holding the resume
    /// state until the client gates the returned items (`Ok(Some(response))`).
    ///
    /// Every failure leaves the actor alive and `Draft`: the caller decides
    /// whether to retry with a different contribution or tear the session
    /// down, so a compose error can't strand a half-built session.
    ///
    /// A re-`ConfigureLoadout` against a session that already holds
    /// `Draft{pending: Some(_)}` is refused with `WouldBlock`: overwriting
    /// the stashed [`PendingComposeState`] would invalidate every
    /// `PendingId` the first caller received (they were valid moments ago,
    /// but a fresh stash starts numbering from 0 again). The client must
    /// `AbortSession` and create a new session to retry rather than
    /// silently strand its outstanding verdict submission.
    /// `hooks_enabled` is passed rather than read from the record
    /// because the two callers disagree: the `ConfigureLoadout` RPC
    /// honours what the user chose at activation, while the attach
    /// shortcut always composes with hooks off (see its call site).
    async fn configure_loadout(
        &mut self,
        contribution: WireContribution,
        hooks_enabled: bool,
    ) -> Result<Option<ContributionResponse>, std::io::Error> {
        match &self.inner {
            SessionInner::Active { .. } => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "session loadout is already configured",
                ));
            }
            SessionInner::Draft { pending: Some(_) } => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "session already has a pending contribution awaiting its verdict; \
                     abort it and create a new session to retry",
                ));
            }
            SessionInner::Draft { pending: None } => {}
        }
        // Composing mid-upload would scaffold and resolve against a
        // half-populated tree, and the session could then go `Active` with
        // the upload still streaming into it.
        if self.workspace_uploads_in_flight > 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                "session is still receiving its workspace upload; retry once \
                 the upload completes",
            ));
        }
        let object = self.record.object().await?;
        let workspace_path = object.workspace_path();

        // Scaffold before composing, not after: the launcher's package set is
        // its baseline unioned with the composition's packages (see the note
        // on `SessionInner::Active::composition`), so a default written any
        // later never reaches the sandbox. Propagated, not logged — an
        // activation that hands back a session id must hand back a usable
        // session, and a box with no blueprint can't run anything.
        //
        // Fenced: the scaffold resolves the default package repo over the
        // network and runs inline on the session actor, so an unfenced call
        // would pin a worker for the whole fetch. The compose shares the
        // fence: it resolves the graph through the checkouts cache, whose
        // lock may block for up to the lock timeout, and that wait must not
        // park a tokio worker. Flavor-guarded because `block_in_place`
        // panics on a current-thread runtime.
        let declared_path = self.record.record().await?.project_path;
        let scaffold_and_compose = || {
            self.scaffold_mfile_if_missing(&workspace_path)
                .map_err(|e| std::io::Error::other(format!("scaffolding a default mfile: {e}")))?;
            // Phase 1+2: resolve the project and drive the composer. Kept
            // fully synchronous — its non-`Send` intermediaries must not
            // cross an `.await`; `block_in_place` keeps them on this thread.
            // A session activated with `--no-hooks` drops the project's
            // hooks here, the same way the client already dropped its
            // loadouts' before sending. Both ends honour the flag, so the
            // composition — and the snapshot persisted from it — records
            // that the session has no hooks at all, rather than carrying
            // hooks that every later transition has to remember to skip.
            composables::run_compose(
                &self.daemon_ctx,
                &workspace_path,
                &declared_path,
                contribution,
                hooks_enabled,
            )
        };
        let outcome = match tokio::runtime::Handle::current().runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(scaffold_and_compose)
            }
            _ => scaffold_and_compose(),
        }?;

        match outcome {
            // The composition is complete: promote the record
            // `Pending → Active` and hold the composition for the launcher.
            ComposeOutcome::Ready(composition) => {
                // Compose finalized in one shot — the record is now
                // `Materializing`, not yet `Active`. `Active` waits
                // for `FinalizeSession` after the client has
                // uploaded the composition's patches. Hostname
                // registration is deferred to the same transition
                // (a session isn't attachable until then, so
                // publishing the route would let something reach a
                // launcher that can't materialize its patches).
                //
                // Persist the composition snapshot before the record
                // write so a crash at any point leaves either a
                // reaped session (Pending/Materializing records are
                // reaped at startup) or an Active session with its
                // sidecar intact.
                self.record.store_composition(&composition).await?;
                let mut record = object.record().clone();
                record.status = SessionStatus::Materializing;
                self.record.write(record.clone()).await?;
                self.inner = SessionInner::Active {
                    composition: Some(Arc::new(composition)),
                    host: None,
                    sops: vec![],
                };
                Ok(None)
            }
            // The client must gate items before the composition completes.
            // Park in `Draft` with the daemon-side resume state; the record
            // is already `Pending` on disk, so nothing to write.
            ComposeOutcome::Pending {
                mut response,
                state,
            } => {
                // The composer ran before the allocated id was known to it.
                response.session_id = *self.record.id();
                self.inner = SessionInner::Draft {
                    pending: Some(Box::new(state)),
                };
                Ok(Some(response))
            }
        }
    }

    /// Resume a `Draft` session with the client's verdict: finalize the
    /// composition and transition to `Active`.
    ///
    /// Structured refusals — a session that is already `Active` or was never
    /// configured, and a verdict the composer can't apply — come back as a
    /// [`SessionStep::Fault`] and leave the session `Draft` and resumable, so
    /// a client that mis-gated an item can correct it and re-submit rather
    /// than lose the session.
    async fn handle_verdict(
        &mut self,
        verdict: ContributionVerdict,
    ) -> Result<SessionStep, std::io::Error> {
        let wrong_state = |what: &str| {
            Ok(SessionStep::Fault {
                error: sessions::wire::errors::WireError::WrongState {
                    what: what.to_string(),
                },
            })
        };
        let pending = match &self.inner {
            SessionInner::Active { .. } => return wrong_state("expected Pending, found Active"),
            SessionInner::Draft { pending: None } => {
                return wrong_state(
                    "expected Pending, found a session with no composition to resume",
                );
            }
            SessionInner::Draft {
                pending: Some(state),
            } => state,
        };

        // Clone rather than take: `resume_from_verdict` consumes the state,
        // and a rejected verdict has to leave the session resumable.
        let composition = match resume_from_verdict((**pending).clone(), verdict) {
            Ok(c) => c,
            Err(e) => return Ok(SessionStep::Fault { error: e.into() }),
        };

        // Promote the on-disk record `Pending → Materializing`. A
        // write failure leaves both the record and the actor
        // `Draft`, so the client can re-submit the same verdict
        // once the store recovers. `Active` waits for a follow-up
        // `FinalizeSession` after patches upload — see
        // [`Self::finalize`] for the transition and its
        // preconditions.
        //
        // Persist the composition snapshot before the record write
        // (same crash-safety reasoning as the Materialized fast
        // path above).
        self.record.store_composition(&composition).await?;
        let mut record = self.record.record().await?;
        record.status = SessionStatus::Materializing;
        self.record.write(record.clone()).await?;
        self.inner = SessionInner::Active {
            composition: Some(Arc::new(composition)),
            host: None,
            sops: vec![],
        };
        Ok(SessionStep::Materialized { id: record.id })
    }

    /// Finalize a `Materializing` session: verify that the client
    /// has uploaded its composition patches (marker present under
    /// `<workspace>/patches/`), promote the record
    /// `Materializing → Active`, and publish the PTask route so
    /// the session becomes attachable.
    ///
    /// Idempotent: a session already in `Active` (client retried
    /// after a network blip that lost the ack) returns success
    /// without side effects. Refuses `Pending` or `Draft` sessions
    /// with `WrongState`; refuses `Materializing` sessions without
    /// a patches-ready marker with a "patches upload never
    /// finished" fault.
    async fn finalize(&mut self) -> Result<minimald_rpc::FinalizeSessionResponse, std::io::Error> {
        let record = self.record.record().await?;
        match record.status {
            SessionStatus::Active => {
                // Already finalized — retry is a no-op, and its hooks ran
                // on the finalize that did the work. Like the hooks, a
                // skipped package check is reported only by that first
                // finalize; a retry does not re-report it.
                Ok(minimald_rpc::FinalizeSessionResponse::default())
            }
            SessionStatus::Materializing => {
                // Guard against a `Materializing` record whose
                // actor didn't carry compose state through — the
                // only path there is `Session::run` spawning from
                // an on-disk `Materializing` record after a
                // restart survived the reap in `Manager::init`
                // (delete failed, log-and-skip). Without the
                // in-memory composition we can't tell whether the
                // patches were uploaded; `has_patches` below would
                // trivially match `false` and skip the marker
                // check, then `materialize_patches_into_home`
                // would iterate an empty composition and no-op —
                // silently promoting the session to `Active` with
                // an empty home. Fault the finalize so the client
                // sees the problem instead of the user attaching
                // to a broken shell.
                if !matches!(
                    &self.inner,
                    SessionInner::Active {
                        composition: Some(_),
                        ..
                    }
                ) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "session is Materializing but has no in-memory composition \
                         (restart-orphaned actor); destroy the session and re-activate",
                    ));
                }

                // Precondition: patches marker present on disk. The
                // marker is the last thing the patches unpacker
                // writes, so its presence proves every patch is
                // staged. Without this check a client-side bug
                // that skipped the patches upload would silently
                // yield an Active session with a broken sandbox
                // rootfs.
                //
                // Short-circuit: a composition with no patches has
                // nothing for the client to upload, so the marker
                // isn't required. Callers with empty compositions
                // (internal ones — sftp/exec/session-recovery — and
                // any project with no fs mappings) go straight
                // through here.
                let paths_obj = self.record.object().await?;
                let patches_dir = paths_obj.patches_path();
                let has_patches = matches!(
                    &self.inner,
                    SessionInner::Active {
                        composition: Some(c),
                        ..
                    } if !c.patches().is_empty()
                );
                if has_patches {
                    let marker = patches_dir
                        .as_utf8_path()
                        .join(crate::rpc::PATCHES_READY_MARKER);
                    // Distinguish "marker absent" (client forgot the
                    // upload; retry the upload + FinalizeSession)
                    // from "we couldn't tell" (permissions, filesystem
                    // I/O). Collapsing the latter into the former
                    // sends the operator chasing an upload that
                    // already succeeded when the real fault is a
                    // broken workspace dir.
                    let marker_present = tokio::fs::try_exists(&marker).await.map_err(|e| {
                        std::io::Error::new(
                            e.kind(),
                            format!("checking patches-ready marker at {}: {e}", marker.as_str()),
                        )
                    })?;
                    if !marker_present {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "patches upload never completed; cannot finalize \
                             (upload patches, then retry the activation)",
                        ));
                    }
                }

                // Same precondition for hook scripts that arrive by
                // upload. Without it, a client that skipped that upload
                // would produce an `Active` session whose hooks name
                // files that were never staged — and the first symptom
                // would be an activation hook failing at some later
                // point, far from the cause. Which hooks those are is
                // narrower than "any external script": see
                // [`composition_needs_staged_scripts`].
                let needs_staged_scripts = matches!(
                    &self.inner,
                    SessionInner::Active {
                        composition: Some(c),
                        ..
                    } if composition_needs_staged_scripts(c)
                );
                if needs_staged_scripts {
                    let marker = paths_obj
                        .hooks_path()
                        .as_utf8_path()
                        .join(crate::rpc::HOOKS_READY_MARKER);
                    let marker_present = tokio::fs::try_exists(&marker).await.map_err(|e| {
                        std::io::Error::new(
                            e.kind(),
                            format!("checking hooks-ready marker at {}: {e}", marker.as_str()),
                        )
                    })?;
                    if !marker_present {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "hook-script upload never completed; cannot finalize \
                             (upload hook scripts, then retry the activation)",
                        ));
                    }
                }

                // Every composed package name has to resolve before the
                // record is promoted: otherwise activate hands back an id
                // for a session whose first spawn fails with `no such
                // package`. Refusing here leaves the record unpromoted,
                // and the client's activate cleanup removes it.
                let mut package_check_skipped = false;
                if self.check_packages_at_finalize
                    && let SessionInner::Active {
                        composition: Some(comp),
                        ..
                    } = &self.inner
                {
                    package_check_skipped = self.check_composed_packages(comp).await?;
                }

                // Materialize the composition's patches into the
                // session's home dir. Done here — once — rather
                // than on every attach so the sandbox home is
                // populated exactly at the point the session
                // becomes attachable, and subsequent attaches see
                // the same tree without re-copying (which would
                // clobber any in-sandbox modifications the user
                // made in prior attaches). If the composition has
                // no patches, this is a no-op.
                if let SessionInner::Active {
                    composition: Some(comp),
                    ..
                } = &self.inner
                {
                    let home = paths_obj.home_path();
                    materialize_patches_into_home(&patches_dir, &home, comp).await?;
                }

                // Activate hooks run here — after the patches are in the
                // sandbox home, before the session becomes attachable —
                // so setup work and its failures land at
                // `min session activate` rather than at some later
                // attach.
                //
                // A hook runs *inside* the session, which means a shell
                // has to exist for its namespaces to be joined. Nothing
                // launches one this early, so this does, and keeps it:
                // the next attach reuses it, and whatever the hooks put
                // in `/tmp` survives into the session instead of dying
                // with a throwaway sandbox. Gated on there actually
                // being activate hooks, so a session without them pays
                // nothing and comes up exactly as before.
                //
                // The box's name and publish come first (NET-010/NET-011):
                // the box's first finalize, the one registration that may
                // wait for the range verdict (NET-123 §7.1), runs before
                // the hook launch below, because that launch is the box's
                // first attach. An own-address box that declared ingress
                // binds its forwards at the address this registration
                // publishes, and an attach that finds none fails with "no
                // published address handed" by design (NET-121) — so a box
                // with an activate hook and a static ingress could never
                // activate if the hooks launched first (#2070). The
                // registration reads only the record's identity, network
                // mode and policy, which the `Active` write below does not
                // change. A finalize that fails after this point — an
                // activate hook that fails, a launch that cannot start, the
                // record write — leaves the publish standing on a
                // `Materializing` record, and the client's activate cleanup
                // destroys the session, whose destroy withdraws the publish,
                // the name and any grant for good
                // ([`Self::deregister_hostname`]). A retried finalize
                // registers again, which is idempotent for one session id.
                #[cfg(target_os = "linux")]
                let yielded_ports = self.register_hostname(&record, true).await;
                #[cfg(target_os = "linux")]
                let shared_port_collisions: Vec<minimald_rpc::SharedPortCollision> = yielded_ports
                    .iter()
                    .map(|c| minimald_rpc::SharedPortCollision {
                        port: c.port,
                        held_by: c.other.clone(),
                    })
                    .collect();
                #[cfg(not(target_os = "linux"))]
                let shared_port_collisions: Vec<minimald_rpc::SharedPortCollision> = Vec::new();

                // A declared host port that something else already holds
                // fails the finalize before the `Active` write (NET-121,
                // NET-144, design §7.1: the bind succeeds before the box is
                // active, and a failed bind is an error). The refusal names
                // the port and its holder, and the client's activate cleanup
                // destroys the box, so no record stays behind. The checks need
                // the address the registration above publishes, so they run
                // here.
                //
                // Another box that holds the port at the shared `127.0.0.1`
                // fallback refuses the box: nobody chose to share that
                // address. Only a landed range verdict keeps a box there.
                // Under a pending verdict the interim is a waypoint, the box
                // moves to its hand when the verdict lands present, and the
                // port is yielded as before. If the verdict then lands absent,
                // the box stays at the fallback, and a watcher reports the
                // held port in the daemon log ([`Self::watch_fallback_landing`]).
                // At a node's shared address the port is yielded too
                // (NET-129). Then the daemon checks the ports that something
                // outside the registry holds. On a native host the forwarder
                // binds in the daemon's own network namespace, so the daemon
                // probes. On a VM-backed host the forwarder binds on the host
                // OS, so a probe here proves nothing: the daemon binds the
                // forwards at publish instead, toward the switch address the
                // host handed the box, and a held port fails that bind with
                // the same refusal. The check is skipped when activate hooks
                // run: their launch binds the forwards, and a taken port
                // fails that apply with the same refusal.
                #[cfg(target_os = "linux")]
                if let (sessions::NetworkMode::OwnIp, Some(ingress)) =
                    (&record.network, record.policy.ingress.as_ref())
                {
                    let (published, fallback_refusal) = {
                        let hostnames = self
                            .hostnames
                            .read()
                            .expect("hostname registry lock poisoned");
                        (
                            hostnames.published_own_address(record.id),
                            hostnames.fallback_port_refusal(record.id),
                        )
                    };
                    let fallback_refusal = if fallback_refusal.is_some()
                        && self.loopback.range_verdict() == crate::net::dns::RangeVerdict::Pending
                    {
                        self.watch_fallback_landing(&record, ingress);
                        None
                    } else {
                        fallback_refusal
                    };
                    let box_port = |port: u16| {
                        ingress
                            .port_mappings
                            .iter()
                            .find(|mapping| mapping.external_port == port)
                            .map_or(port, |mapping| mapping.internal_port)
                    };
                    let mut refusal =
                        fallback_refusal.map(|(port, holder)| minimald_rpc::PortInUseRefusal {
                            port,
                            box_port: box_port(port),
                            holder: minimald_rpc::PortHolder::Box(holder),
                        });
                    if refusal.is_none()
                        && !self.has_hooks_for(crate::hooks::HookEvent::Activate)
                        && let Some(published) = published
                    {
                        let control = self.switch_control().await;
                        let own_name = registry_name(&record);
                        let holder_of = |port: u16| {
                            crate::net::policy::port_holder(
                                &self.hostnames,
                                &own_name,
                                published,
                                port,
                            )
                        };
                        let switch_address = record
                            .box_addresses
                            .map(|addresses| addresses.switch_address);
                        match (control.host_unbinds_declared_forwards(), switch_address) {
                            // A VM-backed host: bind at publish.
                            (true, Some(switch_address)) => {
                                if let Err(e) = crate::net::policy::bind_declared_at_publish(
                                    &control,
                                    published,
                                    switch_address,
                                    ingress,
                                    &yielded_ports,
                                    &holder_of,
                                )
                                .await
                                {
                                    match crate::net::policy::port_in_use_refusal(&e) {
                                        Some(held) => refusal = Some(held),
                                        // Any other failed bind fails the
                                        // finalize as it is (NET-121).
                                        None => return Err(e),
                                    }
                                }
                            }
                            // A VM-backed box the host handed no switch
                            // address has no forward to bind yet. Its
                            // first attach binds the forwards.
                            (true, None) => {}
                            (false, _) => {
                                let yielded: Vec<u16> =
                                    yielded_ports.iter().map(|c| c.port).collect();
                                // The probe binds each port and pauses between
                                // binds of a held one, so on the blocking pool.
                                let in_use = {
                                    let control = control.clone();
                                    let ingress = ingress.clone();
                                    tokio::task::spawn_blocking(move || {
                                        crate::net::policy::host_ports_in_use(
                                            &control, published, &ingress, &yielded,
                                        )
                                    })
                                    .await
                                    .map_err(std::io::Error::other)?
                                };
                                if let Some(&port) = in_use.first() {
                                    refusal = Some(minimald_rpc::PortInUseRefusal {
                                        port,
                                        box_port: box_port(port),
                                        holder: holder_of(port),
                                    });
                                }
                            }
                        }
                    }
                    if let Some(refusal) = refusal {
                        warn_port_refusal(&record, published, &refusal);
                        return Err(crate::net::policy::address_in_use_error(refusal));
                    }
                }

                let mut ran: Vec<minimald_rpc::RanHook> = Vec::new();
                if self.has_hooks_for(crate::hooks::HookEvent::Activate) {
                    self.launch_host_for_hooks(LaunchPhase::Activating)
                        .await
                        .inspect_err(|e| {
                            // The launch's attach binds the declared forwards.
                            // A taken port fails it with the typed refusal,
                            // which this finalize logs like its own (NET-144).
                            #[cfg(target_os = "linux")]
                            if let Some(refusal) = crate::net::policy::port_in_use_refusal(e) {
                                let published = self
                                    .hostnames
                                    .read()
                                    .expect("hostname registry lock poisoned")
                                    .published_own_address(record.id);
                                warn_port_refusal(&record, published, &refusal);
                            }
                        })?;
                    let outcomes = run_session_hooks(
                        &self.inner,
                        &self.record,
                        crate::hooks::HookEvent::Activate,
                    )
                    .await;
                    // Unlike every other transition, an activate failure
                    // aborts: a development environment whose setup
                    // script failed is not the environment the user
                    // asked for, and handing back a quietly-wrong
                    // session is worse than refusing.
                    if let Some(failed) = outcomes.iter().find(|o| o.failed()) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "activation hook from {} {}; the session was not \
                                 activated{}",
                                failed.declared_by,
                                failed.status,
                                if failed.output.is_empty() {
                                    String::new()
                                } else {
                                    format!(":\n{}", failed.output)
                                },
                            ),
                        ));
                    }
                    // Nothing failed, so every outcome here is a hook that
                    // ran. Reported back so the client can say what it did
                    // — an activate hook is headless, and without this the
                    // only trace is the daemon log.
                    ran.extend(outcomes.iter().map(|o| minimald_rpc::RanHook {
                        declared_by: o.declared_by.clone(),
                        description: o.description.clone(),
                        output: o.output.clone(),
                    }));
                }

                // Re-read rather than reuse the record read above: the
                // activate-hook launch wrote its own facts to it (the
                // placement outcome, the host-row binding), and promoting a
                // stale copy would erase them.
                let mut record = self.record.record().await?;
                record.status = SessionStatus::Active;
                self.record.write(record.clone()).await?;
                Ok(minimald_rpc::FinalizeSessionResponse {
                    activate_hooks: ran,
                    package_check_skipped,
                    shared_port_collisions,
                })
            }
            SessionStatus::Pending => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "session is Pending; configure the loadout first",
            )),
        }
    }

    /// Where this box's package builds run (NET-155): the box's own
    /// classifier leaf, so its egress verdict decides what the builds can
    /// reach. A box whose launch placed it in a leaf never builds outside it,
    /// so a missing leaf refuses the build.
    async fn build_placement(&self) -> Result<crate::session_sop::BuildPlacement, std::io::Error> {
        let record = self.record.record().await?;
        let box_id = record.id.to_string();
        let box_name = record.name.clone().unwrap_or_else(|| box_id.clone());
        let placed = record.host_ip_enforcement == Some(sessions::HostIpEnforcement::PerBox);
        let leaf = box_build_leaf(
            std::path::Path::new(sandbox2::classifier::TREE_ROOT),
            &box_id,
            &box_name,
            placed,
        )
        .map_err(|refusal| {
            tracing::warn!(
                box_name = %box_name,
                "refusing a package build for a placed box whose classifier leaf is missing",
            );
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, refusal)
        })?;
        let network = match leaf {
            Some(_) => None,
            None => box_build_network(&record, &self.net_switch, self.deny_all_opt_out),
        };
        Ok(crate::session_sop::BuildPlacement {
            box_name,
            leaf,
            network,
        })
    }

    /// Kicks off a background package build as a side-op and registers it on
    /// this session, returning the receiver end of its event stream. The build
    /// runs against a fresh workspace-rooted context (rebuilt per call so it
    /// tracks `minimal.toml` edits).
    ///
    /// The returned receiver closes when the build ends.
    async fn start_build(
        &mut self,
        rebuild: bool,
        pkgs: Vec<String>,
    ) -> Result<mpsc::Receiver<BuildUpdate>, std::io::Error> {
        let ctx = self.context(false).await.map_err(std::io::Error::other)?;
        let placement = self.build_placement().await?;
        let (sop, rx) =
            SideOp::spawn_build(self.weak_self.clone(), rebuild, pkgs, ctx, placement, 64).await?;
        match &mut self.inner {
            SessionInner::Active { sops, .. } => sops.push(sop),
            SessionInner::Draft { .. } => {
                sop.shutdown().await;
                unreachable!("`context()` already rejected a `Draft`");
            }
        }
        Ok(rx)
    }

    /// Kicks off a background check run as a side-op and registers it on this
    /// session, returning the receiver end of its result stream. Like
    /// [`start_build`](Self::start_build) it runs against a fresh
    /// workspace-rooted context, so it sees `minimal.toml` edits made since the
    /// session came up.
    ///
    /// The returned receiver closes when the run ends.
    async fn start_check(
        &mut self,
        opts: CheckOpts,
    ) -> Result<mpsc::Receiver<CheckUpdate>, std::io::Error> {
        let ctx = self.context(false).await.map_err(std::io::Error::other)?;
        // NET-155: a check's package builds follow the box's egress verdict.
        // A placed box whose leaf is gone is refused, the same as a task, so
        // its builds never run in the daemon's own cgroup. No relaunch asks
        // for a check, so the refusal cannot block a launch.
        let record = self.record.record().await?;
        let box_name = record.name.clone().unwrap_or_else(|| record.id.to_string());
        crate::exec::task_build_refusal(
            record.host_ip_enforcement,
            &box_name,
            ctx.classifier_leaf().is_some(),
        )?;
        let (sop, rx) = SideOp::spawn_check(self.weak_self.clone(), opts, ctx, 64).await?;
        match &mut self.inner {
            SessionInner::Active { sops, .. } => sops.push(sop),
            SessionInner::Draft { .. } => {
                sop.shutdown().await;
                unreachable!("`context()` already rejected a `Draft`");
            }
        }
        Ok(rx)
    }

    /// Kicks off a background materialize run as a side-op and registers it on
    /// this session, returning the receiver end of its stream. Like
    /// [`start_build`](Self::start_build) it runs against a fresh
    /// workspace-rooted context, so it sees outputs declared since the session
    /// came up. The receiver closes when the run ends.
    async fn start_materialize(
        &mut self,
        opts: MaterializeOpts,
    ) -> Result<mpsc::Receiver<MaterializeUpdate>, std::io::Error> {
        let ctx = self.context(false).await.map_err(std::io::Error::other)?;
        // NET-155: the package builds a materialize starts run in the box's
        // leaf, the same as a build side-op's.
        let placement = self.build_placement().await?;
        let ctx = match (placement.leaf.clone(), placement.network.clone()) {
            (Some(leaf), _) => {
                tracing::info!(
                    box_name = %placement.box_name,
                    leaf = %leaf.dir().display(),
                    "starting a materialize for a box in the box's classifier leaf",
                );
                ctx.with_classifier_leaf(leaf)
            }
            (None, Some(network)) => {
                tracing::info!(
                    box_name = %placement.box_name,
                    leaf = "none",
                    "starting a materialize for a box on the box's own network, \
                     under the box's egress rules",
                );
                ctx.with_box_network(network)
            }
            (None, None) => {
                tracing::info!(
                    box_name = %placement.box_name,
                    leaf = "none",
                    "starting a materialize for a box in the daemon's own cgroup, with no \
                     per-box egress enforcement, because the box has none",
                );
                ctx
            }
        };
        let (sop, rx) =
            SideOp::spawn_materialize(self.weak_self.clone(), opts, ctx, placement, 64).await?;
        match &mut self.inner {
            SessionInner::Active { sops, .. } => sops.push(sop),
            SessionInner::Draft { .. } => {
                sop.shutdown().await;
                unreachable!("`context()` already rejected a `Draft`");
            }
        }
        Ok(rx)
    }

    /// Kills `host` and stops its runtime loop `task`, bounded so a wedged
    /// host cannot park the caller. Both the kill and the wait for the loop to
    /// act on it are bounded: `HostHandle::kill`'s `send_timeout` only bounds
    /// the wait for mailbox *capacity*, so a loop parked mid-`step()` (mailbox
    /// nearly empty) queues the kill yet never processes it, and awaiting that
    /// loop unbounded would park the caller behind it forever.
    ///
    /// When the kill cannot be queued the loop is aborted. When the kill
    /// landed but the loop does not finish within `HOST_PROBE_TIMEOUT`, the
    /// task is detached rather than aborted so the `NetGuard` teardown at the
    /// end of `Host::mainloop` can still run once the loop drains.
    async fn kill_and_stop_loop(
        host: &session_host::HostHandle,
        task: &mut JoinHandle<Result<i32, std::io::Error>>,
        for_shutdown: bool,
    ) {
        let killed = host.kill(for_shutdown).await.is_ok();
        if !killed {
            // The kill could not be queued — the host is wedged past the
            // mailbox-capacity deadline. Abort the loop; the NetGuard
            // teardown in mainloop is skipped, but the host was already
            // unreachable.
            task.abort();
        } else if tokio::time::timeout(HOST_PROBE_TIMEOUT, &mut *task)
            .await
            .is_err()
        {
            // The kill landed but the loop did not finish within the
            // deadline. Detach rather than abort: the task continues
            // running and will run the NetGuard teardown at the end of
            // mainloop once it drains. Dropping the JoinHandle (when the
            // caller's `task` binding goes out of scope) detaches it.
            //
            // worker-iterate: declined CodeRabbit's "keep timed-out hosts
            // owned until cleanup is coordinated" finding. The suggested
            // change — retain the timed-out JoinHandle under supervision and
            // coordinate sandbox/NetGuard teardown before Destroy deletes the
            // session or terminal-triggered replacement mints a second host —
            // is a heavy architectural lift, not a behavior-preserving patch.
            // It would restructure `SessionInner` to hold and later await the
            // detached task and thread teardown coordination through both the
            // Destroy and replacement paths, a change that cannot be validated
            // here (the wedged-host scenario is not reproducible in this
            // environment) and that risks regressing the bounded-caller
            // response (`HOST_PROBE_TIMEOUT`) this function exists to
            // preserve. The detach-on-timeout trade-off is deliberate and
            // documented; full reclamation is a tracked follow-up.
        }
    }

    /// Publishes `port` for this box at runtime (NET-043): the request a
    /// process inside the box sends with its own `min net expose`, decided
    /// against the box's `dynamic_ingress` setting and — when it allows —
    /// bound on the switch and recorded as a live mapping (NET-044), which is
    /// what `min session policy` lists beside the declaration.
    ///
    /// Takes the caller's reply by value because it does not always answer it:
    /// a request the box decided `ask` is routed to the attached human
    /// (NET-045) and parked — with the reply — until they have answered, and
    /// the actor must not park with it, or every probe, read, and shutdown
    /// behind this one would wait on a human. The parked request comes back
    /// through [`SessionMessage::AskAnswered`]. Everything else is finished
    /// here, through [`Self::answer_expose`], which writes the one info line
    /// every request logs and the decision's own audit record (NET-046)
    /// beside it.
    ///
    /// The one path this actor cannot name a box on is a record that does not
    /// read — the box's name lives in it — so that path answers its own typed
    /// failure, and the env channel, which knows the name without the record,
    /// writes the info line that request owes the log.
    async fn expose_dynamic(
        &mut self,
        port: u16,
        reply: oneshot::Sender<
            Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>,
        >,
    ) {
        use crate::net::policy::ExposeFailure;

        let record = match self.record.record().await {
            Ok(record) => record,
            // The request could not be read back to be decided, so no
            // decision was made and there is nothing to audit (NET-046): the
            // typed failure is the whole answer, and the env channel writes
            // the info line, naming the box from its own copy of the name.
            Err(e) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = reply.send(Err(ExposeFailure::RecordUnreadable { port, source: e }));
                return;
            }
        };
        let box_name = record.name.clone().unwrap_or_else(|| record.id.to_string());
        // A host-address box is answered before its stance is read: it
        // shares the host's network, so the port already answers there, and
        // its record can carry no `dynamic_ingress` (the policy validation
        // refuses one), so the stance check could only ever deny it — true
        // of the setting, and wrong about the port. No decision is made, so
        // nothing is audited (NET-046); the request's one info line says
        // what became of it.
        if record.network == sessions::NetworkMode::HostNet {
            // Where the port answers: the name always; the host's loopback
            // only natively, since on a VM-backed host the loopback the box
            // shares is the guest's (NET-129).
            let host_loopback =
                !crate::net::listeners::reports_to_vm_host(&self.switch_control().await);
            let refusal = crate::net::policy::ExposeRefusal::NeedsNoExposing {
                port,
                host_loopback,
            };
            tracing::info!(
                name = %box_name,
                port,
                network_mode = record.network.word(),
                outcome = "needs no exposing",
                reason = %refusal,
                "dynamic ingress expose"
            );
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the asker may already be gone; there is nothing to answer then"
            )]
            let _ = reply.send(Err(ExposeFailure::Refused(refusal)));
            return;
        }
        // The setting the request is evaluated against (NET-043), spelled the
        // way the record carries it: the deny-all default for a box that
        // declared nothing.
        let decision = record
            .policy
            .ingress
            .as_ref()
            .and_then(|ingress| ingress.dynamic_ingress)
            .unwrap_or(sessions::DynamicIngress::Deny);
        // The box's own setting decides first (NET-043), whatever asked: the
        // deny-all default when nothing was declared, the range gate under an
        // `allow` or an `ask`, and an in-range `ask` handed to whoever is
        // attached (NET-045). A port outside an `ask` box's range is refused
        // here, so no prompt is routed for it (NET-047).
        match crate::net::policy::dynamic_ingress_decision(record.policy.ingress.as_ref(), port) {
            Err(crate::net::policy::ExposeRefusal::AskNeedsAnswer) => {
                self.route_ask(record, box_name, port, reply).await;
            }
            decided => {
                // The only decision that passes the gate is the box's own
                // `allow`, so an `Ok` here is one; every other refusal was
                // made with the switch asked nothing (NET-047).
                let outcome = match decided {
                    Ok(_) => {
                        self.publish_exposed_port(
                            &record,
                            port,
                            minimald_rpc::PortReportSource::Expose,
                        )
                        .await
                    }
                    Err(refusal) => Err(ExposeFailure::Refused(refusal)),
                };
                self.answer_expose(
                    &box_name,
                    port,
                    decision,
                    crate::audit::DecidedBy::BoxPolicy,
                    outcome,
                    reply,
                )
                .await;
            }
        }
    }

    /// Routes a runtime port-publish request the box decided `ask` to whoever
    /// is attached (NET-045): the host's binding renders the exit prompt's own
    /// dialog, and the human's answer decides the request.
    ///
    /// The ask itself runs off the actor, on a spawned task: the human's
    /// answer is the only bound it has, and parking the actor on it would
    /// hang `min session policy` reads, manager probes, and a daemon shutdown
    /// behind a dialog nobody may be looking at. It comes back as
    /// [`SessionMessage::AskAnswered`], which answers the parked reply.
    ///
    /// Nobody attached is not an error to route — it is the ask's own
    /// fail-closed answer, decided by the daemon, and it goes through the
    /// same continuation ([`Self::resume_ask`]) so every ask ends on the one
    /// path that writes the log line and the audit record (NET-046).
    ///
    /// On a VM-backed host the binding renders nothing: the human who
    /// answers is the one attached on the host, so the ask goes to the VM
    /// host daemon over the report door ([`crate::net::listeners::report_ask`])
    /// and its reply is the answer, with no deadline. A yes there was
    /// recorded in the box's host row, so the publish that follows reports
    /// nothing again. The native path is unchanged.
    async fn route_ask(
        &mut self,
        record: Record,
        box_name: String,
        port: u16,
        reply: oneshot::Sender<
            Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>,
        >,
    ) {
        // The dialog needs a host with somebody attached to render it. No
        // host running means the same thing as nobody attached — there is no
        // human to ask — so it is answered fail-closed right here rather than
        // routed to a continuation that would only come back with the same
        // answer.
        let host = match &self.inner {
            SessionInner::Active {
                host: Some((host, _)),
                ..
            } => host.clone(),
            _ => {
                self.answer_expose(
                    &box_name,
                    port,
                    sessions::DynamicIngress::Ask,
                    crate::audit::DecidedBy::Daemon,
                    Err(crate::net::policy::ExposeFailure::Refused(
                        crate::net::policy::ExposeRefusal::AskNeedsAnswer,
                    )),
                    reply,
                )
                .await;
                return;
            }
        };
        // On a VM-backed host the human who answers is the one attached on
        // the host, and the VM host daemon asks them (NET-045): this
        // daemon's binding renders nothing, and the ask crosses the report
        // door as the row key, the port and the protocol. The row key is
        // the switch address the host handed the box; a box the host never
        // handed one holds no row there to ask about.
        let control = self.switch_control().await;
        let host_switch_address = if crate::net::listeners::reports_to_vm_host(&control) {
            let Some(addresses) = record.box_addresses else {
                self.answer_expose(
                    &box_name,
                    port,
                    sessions::DynamicIngress::Ask,
                    crate::audit::DecidedBy::Daemon,
                    Err(crate::net::policy::ExposeFailure::Refused(
                        crate::net::policy::ExposeRefusal::NotAttached,
                    )),
                    reply,
                )
                .await;
                return;
            };
            Some(addresses.switch_address)
        } else {
            None
        };
        // Minted before the park, not derived from the port: two asks can
        // share a port, and the continuation below keys on this so each
        // answer reaches the ask it answers however their answers arrive.
        let id = AskId(self.next_ask_id);
        self.next_ask_id += 1;
        let weak = self.weak_self.clone();
        let host_ask = match host_switch_address {
            Some(switch_address) => {
                let task = tokio::spawn(async move {
                    let end =
                        match crate::net::listeners::report_ask(&control, switch_address, port)
                            .await
                        {
                            Ok(outcome) => AskEnd::from_host(outcome),
                            Err(error) => {
                                tracing::warn!(
                                    port,
                                    reason = %error,
                                    "the VM host daemon did not answer the ask; it fails closed"
                                );
                                AskEnd::HostUnreachable(error.to_string())
                            }
                        };
                    if let Some(handle) = weak.upgrade() {
                        handle.ask_answered(id, port, end).await;
                    }
                });
                Some(task.abort_handle())
            }
            None => {
                tokio::spawn(async move {
                    let answer = host.ask_expose(port).await;
                    // A session that already went away has already answered
                    // its pending asks fail-closed (`stop_running`), so a
                    // handle that will not promote is the normal end of a
                    // late answer.
                    if let Some(handle) = weak.upgrade() {
                        handle.ask_answered(id, port, answer).await;
                    }
                });
                None
            }
        };
        // Parked after the spawn: the continuation arrives through this
        // actor's own mailbox, which this turn is still holding.
        self.pending_asks.push(PendingAsk {
            id,
            port,
            record,
            box_name,
            reply,
            host_ask,
        });
    }

    /// Continues a parked runtime port-publish ask (NET-045) with the attached
    /// human's answer — or its absence, which is the ask's own fail-closed
    /// refusal. The ask is found by its [`AskId`], not its port: two asks can
    /// share a port, and the answer is whatever the task the *ask* routed
    /// came back with. The pending request's reply is answered here and its
    /// decision audited (NET-046), whichever way it went: an allow runs the
    /// publish half against the record the ask was routed with, a deny is the
    /// box's own deny answer in the human's hand, and nobody attached is the
    /// typed nobody-is-attached refusal the request ends with.
    async fn resume_ask(&mut self, id: AskId, port: u16, answer: AskEnd) {
        let Some(position) = self.pending_asks.iter().position(|ask| ask.id == id) else {
            // The ask already ended another way — the session answered it
            // fail-closed on its way down — or the asker went away. Nothing
            // is waiting on this answer, and no decision changes: said at
            // info like the answer it failed to be, because an answer the
            // audit cannot account for is the line that explains the port
            // that did not publish.
            tracing::info!(
                id = id.0,
                port,
                "a runtime port-publish answer arrived with no ask waiting for it"
            );
            return;
        };
        let ask = self.pending_asks.remove(position);
        let outcome = match &answer {
            // The human said allow: run the publish half. Everything that can
            // still refuse it runs there — a duplicate publish, a missing
            // address pair, a switch that would not bind — so even an
            // allowed ask can end refused, with the switch asked only now
            // (NET-047).
            AskEnd::Answered(session_host::AskAnswer::Allowed) => {
                let published = self
                    .publish_exposed_port(
                        &ask.record,
                        ask.port,
                        minimald_rpc::PortReportSource::Ask,
                    )
                    .await;
                // A VM host recorded the yes in the row before the publish
                // ran, so a publish refused before its bind gives the port
                // back there, leaving no partial mapping — unless the port
                // stands published already, whose admission the row's entry
                // is.
                if ask.host_ask.is_some()
                    && let Err(crate::net::policy::ExposeFailure::Refused(refusal)) = &published
                    && !matches!(
                        refusal,
                        crate::net::policy::ExposeRefusal::AlreadyPublished { .. }
                    )
                    && let Some(addresses) = ask.record.box_addresses
                {
                    let control = self.switch_control().await;
                    crate::net::listeners::unreport_port(
                        &control,
                        addresses.switch_address,
                        ask.port,
                        minimald_rpc::PortReportSource::Ask,
                    )
                    .await;
                }
                published
            }
            // The human said deny — or keyed a cancel (Ctrl-C, `q`, Escape),
            // which means the same thing: the box's own deny answer, now in
            // the human's hand. An input EOF is not this — a client that
            // went away did not answer — so it lands on the `None` below.
            AskEnd::Answered(session_host::AskAnswer::Refused) => {
                Err(crate::net::policy::ExposeFailure::Refused(
                    crate::net::policy::ExposeRefusal::DeniedByHuman,
                ))
            }
            // Nobody was attached to answer (NET-045's unwanted branch) — no
            // binding to render the dialog, or one that ended mid-dialog
            // without the human choosing, its reply sender dropped unsent: a
            // shed, a teardown, the host going away, an input EOF (the
            // client's channel going away with the dialog standing). The
            // typed refusal, decided by the daemon, because there was no
            // human deciding.
            AskEnd::Unanswered => Err(crate::net::policy::ExposeFailure::Refused(
                crate::net::policy::ExposeRefusal::AskNeedsAnswer,
            )),
            // The host's attached client could not show the prompt: the
            // deny an unanswerable dialog defaults to, said as such.
            AskEnd::HostNoTty => {
                tracing::info!(
                    port = ask.port,
                    reason = HOST_NO_TTY_REASON,
                    "the VM host daemon's ask ended without a prompt"
                );
                Err(crate::net::policy::ExposeFailure::Refused(
                    crate::net::policy::ExposeRefusal::AskNoTerminal,
                ))
            }
            // Cancelled at the host before an answer: nothing was recorded
            // and nothing is published; the cause says why.
            AskEnd::HostCancelled(cause) => Err(crate::net::policy::ExposeFailure::Publish {
                port: ask.port,
                source: std::io::Error::other(host_ask_cancel_text(*cause)),
            }),
            // The VM host daemon refused the ask before any human saw it:
            // nothing was recorded at the host and nothing is published.
            AskEnd::HostRefused(reason) => Err(crate::net::policy::ExposeFailure::Publish {
                port: ask.port,
                source: std::io::Error::other(format!(
                    "the port prompt was refused: {}",
                    host_ask_refusal_text(*reason)
                )),
            }),
            AskEnd::HostUnreachable(error) => Err(crate::net::policy::ExposeFailure::Publish {
                port: ask.port,
                source: std::io::Error::other(error.clone()),
            }),
        };
        let decided_by = match &answer {
            AskEnd::Answered(_) => crate::audit::DecidedBy::AttachedHuman,
            AskEnd::Unanswered
            | AskEnd::HostNoTty
            | AskEnd::HostCancelled(_)
            | AskEnd::HostRefused(_)
            | AskEnd::HostUnreachable(_) => crate::audit::DecidedBy::Daemon,
        };
        let because = matches!(answer, AskEnd::HostNoTty).then_some(HOST_NO_TTY_REASON);
        self.answer_expose_because(
            &ask.box_name,
            ask.port,
            sessions::DynamicIngress::Ask,
            decided_by,
            outcome,
            because,
            ask.reply,
        )
        .await;
    }

    /// Finishes one runtime port-publish request (or one parked ask now
    /// answered): one info line naming the box, the port, the decision the
    /// box's `dynamic_ingress` setting made, who actually decided it, the
    /// outcome, and — where the request met a publication, made or held —
    /// the publication's owner — the line a diagnostics bundle's daemon
    /// log tail carries every request with — and the decision's own audit
    /// record (NET-046) written beside it, then the caller's answer.
    async fn answer_expose(
        &mut self,
        box_name: &str,
        port: u16,
        decision: sessions::DynamicIngress,
        decided_by: crate::audit::DecidedBy,
        outcome: Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>,
        reply: oneshot::Sender<
            Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>,
        >,
    ) {
        self.answer_expose_because(box_name, port, decision, decided_by, outcome, None, reply)
            .await;
    }

    /// [`Self::answer_expose`], with the audit record's reason said in
    /// `because`'s words when the refusal's own text would hide why: a
    /// VM host's no-tty end refuses with the plain deny, and its record
    /// says the client could not show the prompt.
    #[expect(
        clippy::too_many_arguments,
        reason = "answer_expose's arguments plus the one reason override"
    )]
    async fn answer_expose_because(
        &mut self,
        box_name: &str,
        port: u16,
        decision: sessions::DynamicIngress,
        decided_by: crate::audit::DecidedBy,
        outcome: Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>,
        because: Option<&'static str>,
        reply: oneshot::Sender<
            Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>,
        >,
    ) {
        let state_dir = self
            .minimal_state_dir
            .as_utf8_path()
            .as_std_path()
            .to_path_buf();
        // An allow that stands is recorded before anything else is said
        // about it, and only a recorded one is answered as published
        // (NET-046): an allow whose record cannot be written is withdrawn and
        // answered as a failed publish, which the arms below then log and —
        // best-effort, like every refusal — audit like any other.
        let (outcome, recorded) = match outcome {
            Ok(mapping) => {
                let record = crate::audit::DecisionRecord {
                    ts: chrono::Utc::now().to_rfc3339(),
                    box_name: box_name.to_string(),
                    port,
                    decision,
                    decided_by,
                    outcome: crate::audit::DecisionOutcome::Published,
                    reason: None,
                };
                match crate::audit::try_append(&state_dir, &record).await {
                    Ok(()) => {
                        // The record is written, so the box's relay gate
                        // admits the port now, before the caller hears the
                        // publish (NET-044): an answered publish is
                        // reachable, never a bound forward the gate
                        // refuses. Nothing listening yet is answered by the
                        // box's own kernel with a reset, so no gate state
                        // waits on a listener, and a listener closing later
                        // never withdraws this admission — the box's stop
                        // does. A box with no relay gate (no switch
                        // attached) has nothing in front of it to admit
                        // through.
                        if let Some(gate) = self
                            .reported_switch_address
                            .and_then(crate::net::switch::live_gate)
                        {
                            gate.admit_exposed(port);
                        }
                        (Ok(mapping), true)
                    }
                    Err(error) => (
                        Err(self
                            .withdraw_unaudited(box_name, port, decision, error)
                            .await),
                        false,
                    ),
                }
            }
            refused => (refused, false),
        };
        let (audited, reason) = match &outcome {
            Ok(mapping) => {
                tracing::info!(
                    name = %box_name,
                    port,
                    decision = %decision,
                    decided_by = %decided_by,
                    outcome = "published",
                    local = %mapping.local,
                    owner = %crate::net::listeners::PublicationOwner::Expose.as_str(),
                    "dynamic ingress expose"
                );
                (crate::audit::DecisionOutcome::Published, None)
            }
            // The one refusal that names a publication: the port is held,
            // live, by one of the box's two runtime surfaces, and the
            // reservation that refused the request carried whose — this
            // surface's own on a true duplicate, the listen watcher's when
            // the box's process published first — so the line a diagnostics
            // bundle's log tail reads tells the two apart, without reading
            // the set back after the fact: the owner the refusal was
            // refused with is the owner that held the port at the refusal,
            // whoever holds it by the time this line is written.
            Err(crate::net::policy::ExposeFailure::Refused(
                refusal @ crate::net::policy::ExposeRefusal::AlreadyPublished { .. },
            )) => {
                let crate::net::policy::ExposeRefusal::AlreadyPublished { owner, .. } = refusal
                else {
                    unreachable!("matched AlreadyPublished above")
                };
                tracing::info!(
                    name = %box_name,
                    port,
                    decision = %decision,
                    decided_by = %decided_by,
                    outcome = "refused",
                    reason = %refusal,
                    owner = %owner.as_str(),
                    "dynamic ingress expose"
                );
                (
                    crate::audit::DecisionOutcome::Refused,
                    Some(refusal.to_string()),
                )
            }
            Err(crate::net::policy::ExposeFailure::Refused(refusal)) => {
                // A port outside the box's range says so in the outcome, so
                // the log tail tells it apart from a stance refusal.
                let outcome = if matches!(
                    refusal,
                    crate::net::policy::ExposeRefusal::OutOfRange { .. }
                ) {
                    "refused: out of range"
                } else {
                    "refused"
                };
                tracing::info!(
                    name = %box_name,
                    port,
                    decision = %decision,
                    decided_by = %decided_by,
                    outcome,
                    reason = %refusal,
                    "dynamic ingress expose"
                );
                (
                    crate::audit::DecisionOutcome::Refused,
                    Some(refusal.to_string()),
                )
            }
            Err(crate::net::policy::ExposeFailure::Publish { source, .. }) => {
                tracing::info!(
                    name = %box_name,
                    port,
                    decision = %decision,
                    decided_by = %decided_by,
                    outcome = "publish failed",
                    reason = %source,
                    owner = %crate::net::listeners::PublicationOwner::Expose.as_str(),
                    "dynamic ingress expose"
                );
                (
                    crate::audit::DecisionOutcome::PublishFailed,
                    Some(source.to_string()),
                )
            }
            // Neither reaches this path: the record-read failure is answered
            // in [`Self::expose_dynamic`] before a decision exists, and
            // `ActorGone` is what the asker's handle answers when this actor
            // dropped before replying. Logged and audited all the same, so
            // the one-line-per-request promise holds whatever calls this.
            Err(
                failure @ (crate::net::policy::ExposeFailure::RecordUnreadable { .. }
                | crate::net::policy::ExposeFailure::ActorGone { .. }),
            ) => {
                tracing::info!(
                    name = %box_name,
                    port,
                    decision = %decision,
                    decided_by = %decided_by,
                    outcome = "refused",
                    reason = %failure,
                    "dynamic ingress expose"
                );
                (
                    crate::audit::DecisionOutcome::Refused,
                    Some(failure.to_string()),
                )
            }
        };
        // A refusal is recorded best-effort: it already refused, and a record
        // that cannot be written must not undo it — that would open the port.
        if !recorded {
            let reason = because.map(str::to_string).or(reason);
            crate::audit::append(
                &state_dir,
                &crate::audit::DecisionRecord {
                    ts: chrono::Utc::now().to_rfc3339(),
                    box_name: box_name.to_string(),
                    port,
                    decision,
                    decided_by,
                    outcome: audited,
                    reason,
                },
            )
            .await;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the asker may already be gone; there is nothing to answer then"
        )]
        let _ = reply.send(outcome);
    }

    /// Fails an allow closed whose audit record could not be written
    /// (NET-046): the publish that stood is withdrawn — the gate's admission
    /// taken first, then the forward unbound, then the port given back in
    /// the box's publication set, then the VM host daemon's row withdrawn,
    /// because the host's gate retracts
    /// a runtime port only while the row still holds it — and the caller
    /// hears a failed publish that says why. The warn line is the refusal's
    /// record of last resort: the audit log that refused the allow may
    /// refuse the refusal too.
    ///
    /// The withdrawal is fallible, and the forward is *retained* until it
    /// takes: an unexpose the switch refuses leaves a forward standing that
    /// nothing else names, so taking it out of the set here would leave the
    /// switch exposing a port whose allow was never recorded and nothing
    /// able to unexpose it again — the box's stop sweep
    /// ([`Self::stop_running`]) and the spawn's teardown both draw their
    /// retries from [`Self::live_ingress`]. The box's publication-set entry
    /// and the VM host daemon's row entry are held back with it: a row
    /// withdrawn while its forward still stands leaves the host holding a
    /// port its retraction rule can no longer reach, so the withdrawal
    /// follows the unexpose the way it does everywhere else. The one forward
    /// that cannot be kept is one whose spawn ended mid-unbind: the cell
    /// refuses it back, so it is unbound once more, best-effort, and the
    /// port is given back like every detached publish's.
    async fn withdraw_unaudited(
        &mut self,
        box_name: &str,
        port: u16,
        decision: sessions::DynamicIngress,
        error: std::io::Error,
    ) -> crate::net::policy::ExposeFailure {
        tracing::warn!(
            name = %box_name,
            port,
            decision = %decision,
            error = %error,
            "the dynamic ingress allow could not be audited; the publish is \
             withdrawn and the request refused"
        );
        // The surface the publish reported under: an answered ask was
        // recorded at the host as one (NET-045), every other allow is the
        // box's own expose.
        let source = if decision == sessions::DynamicIngress::Ask {
            minimald_rpc::PortReportSource::Ask
        } else {
            minimald_rpc::PortReportSource::Expose
        };
        let control = self.switch_control().await;
        let live = self.live_ingress.take(port);
        // The gate refuses the port before the forward comes down (NET-044),
        // the same order the box's stop takes every publication in. The
        // publish admits only after its record is written, so an unaudited
        // allow was never admitted and this is a no-op kept as the
        // fail-closed backstop: an allow refused cannot be crossed while
        // its forward unbinds. A relay already gone took its gate with it.
        if let Some(gate) = self
            .reported_switch_address
            .and_then(crate::net::switch::live_gate)
        {
            gate.withdraw_exposed(port);
        }
        let mut unbound = true;
        if let Some(mut live) = live {
            match crate::net::policy::unexpose_forwarder(&control, &live.forwarder).await {
                // Unbound: the switch holds no forward at its `local` any
                // more, so the row entry and the publication-set entry go
                // with it below.
                Ok(()) => {}
                Err(unexpose) => {
                    tracing::warn!(
                        name = %box_name,
                        port,
                        error = %unexpose,
                        "the unaudited publish's forward could not be unbound; \
                         it stays recorded for the box's stop to unbind again"
                    );
                    unbound = false;
                    // The forward stays recorded, and the row entry with
                    // it: the host's gate retracts a runtime port only while
                    // the row still holds it, so a withdrawal that ran
                    // first would strand the forward — bound, and
                    // retractable by nothing. Recorded back, mapping and
                    // all, rather than never taken, because the sweep that
                    // would retry the unexpose — [`Self::stop_running`] —
                    // draws from the same cell. The gate refuses the port,
                    // so the row it lists reads pending, never reachable:
                    // `min session policy` must not show a refused port as
                    // admitted (NET-044).
                    live.mapping.pending = Some(true);
                    if let Err(unrecorded) = self.live_ingress.record(live) {
                        // The spawn ended while this withdrawal was in
                        // flight, so the cell refuses the record and the
                        // guard that emptied it cannot unbind this one —
                        // we still hold it. Best-effort, like every other
                        // unwind's unexpose; then the port is given back
                        // below, as every detached publish's is: no sweep
                        // is left to retry it, so holding the publication
                        // and the row back would only strand them.
                        crate::net::policy::remove_ingress(
                            &control,
                            std::slice::from_ref(&unrecorded.forwarder),
                        )
                        .await;
                        unbound = true;
                    }
                }
            }
        }
        if unbound {
            self.publications
                .withdraw(port, crate::net::listeners::PublicationOwner::Expose);
            if let Some(switch_address) = self.reported_switch_address {
                crate::net::listeners::unreport_port(&control, switch_address, port, source).await;
            }
        }
        crate::net::policy::ExposeFailure::Publish {
            port,
            source: std::io::Error::new(
                error.kind(),
                format!("the decision could not be recorded in the audit log: {error}"),
            ),
        }
    }

    /// The actor's own answer to "is a box running behind this session": an
    /// `active` session holding a live host. A stopped box's record still
    /// reads `active`, but the actor resurrected for it holds no host — so
    /// this, not the record's status, is what a publish must consult (and
    /// what `IsBusy` consults for the same reason).
    fn has_live_host(&self) -> bool {
        matches!(
            &self.inner,
            SessionInner::Active { host: Some((h, _)), .. } if h.is_alive()
        )
    }

    /// The publish half of a runtime port-publish request (NET-043): the
    /// live-box check, the box-detached check, the address pair the publish
    /// needs, and the switch bind — the port *reserved* in the box's shared
    /// publication set before the bind and *recorded* once it stood, so the
    /// duplicate check the set answers is atomic with the hold it makes.
    /// The set names a port published by this surface or by the listen
    /// watcher the launch started, whichever got there first. Everything
    /// the box can refuse without asking the switch runs first, so a
    /// refused request is refused with nothing bound and nothing asked
    /// (NET-047). On a VM-backed host the VM host daemon's grant is asked
    /// next (T94, NET-138): `source` names the runtime surface the report
    /// carries — the expose request, an answered ask — and a publish its
    /// grant refuses asks the switch nothing, because the egress gate in
    /// front of the switch admits a bind only for a port the grant holds.
    /// Only then is the switch asked to bind, and the forwarder is recorded
    /// only once it accepted; a publish that does not stand from there
    /// withdraws its report again.
    async fn publish_exposed_port(
        &mut self,
        record: &Record,
        port: u16,
        source: minimald_rpc::PortReportSource,
    ) -> Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure> {
        use crate::net::policy::{ExposeFailure, ExposeRefusal, expose_dynamic};

        // A publish needs a box standing behind it. A stopped box's record
        // still reads `active` — Stop keeps the grant, the publish row and
        // the record (NET-013) — but the actor this request reached holds no
        // host, and a forward bound for its lease would name an address
        // nothing answers for. Refused here, before the registry is read or
        // the switch asked anything, so a stopped box asks nothing and
        // holds nothing (NET-047); starting the box again is what fixes it.
        if !self.has_live_host() {
            return Err(ExposeFailure::Refused(ExposeRefusal::NotRunning));
        }

        // The lease is per-spawn: the registry keeps the last one reported
        // until the box is destroyed, so a spawn that has ended leaves it
        // behind. The runtime cell knows the spawn ended — its guard's
        // teardown detached it — and a forward to the dead lease would
        // deliver wherever the switch hands that address next. This runs
        // *before* the publication set is read, not after: between a
        // spawn's end and the next launch the actor still holds the ended
        // spawn's set, and an entry standing in it is stale the way the
        // lease is — a publish in that window must answer what detached
        // it, not the duplicate a dead spawn's entry claims.
        if self.live_ingress.is_detached() {
            return Err(ExposeFailure::Refused(ExposeRefusal::NotAttached));
        }

        // The publish rides the address the box's declared ports bind at and
        // its name answers at (NET-010): the hostname registry's published
        // own address, the one source the declared path reads too, through
        // `OwnAddressReporter::published_address`. Never the raw handed
        // loopback address: a hand the loopback verdict has not vouched for
        // publishes at the `127.0.0.1` interim (NET-123 §7.1), and a hand a
        // landed verdict overrules is moved off by the landing's sweep — the
        // registry row is the address that actually binds, so the runtime
        // publish and the declaration answer at the one address a connection
        // reaches. The hand's `switch_address` (T66) — or, for a native
        // host's self-allocated box, the lease its running PTask reported
        // (design §7.1) — is what the forward delivers to, and it is taken
        // from the record and the registry without preference between the
        // two ways a box came by it.
        //
        // The two halves are refused apart, so the box's `min net expose`
        // says which one is missing: nothing published is a capability gap —
        // the daemon has no default of its own to stand in with (NET-010),
        // so the request is refused rather than bound at an address nobody
        // chose for this box — while no lease is a box not attached yet,
        // which starting it fixes.
        let (loopback_address, switch_address) = {
            let registry = self
                .hostnames
                .read()
                .expect("hostname registry lock poisoned");
            let Some(published) = registry.published_own_address(record.id) else {
                return Err(ExposeFailure::Refused(ExposeRefusal::NoPublishedAddress));
            };
            let switch_address = match record.box_addresses {
                Some(addresses) => addresses.switch_address,
                None => {
                    let Some(lease) = registry.own_lease(record.id) else {
                        return Err(ExposeFailure::Refused(ExposeRefusal::NotAttached));
                    };
                    lease
                }
            };
            (published, switch_address)
        };

        let control = self.switch_control().await;
        // The port is reserved in the box's publication set — the check and
        // the hold in one step — *before* the switch is asked to bind: the
        // set is the one both runtime surfaces read, and the other surface,
        // the listen watcher this box's launch started (NET-016), can be
        // binding this very port across the await below. Whichever surface
        // reserves second is refused here, naming the owner that holds the
        // port — pending or published — so it never asks the switch at all:
        // the port is bound once, by whichever reservation won, and a
        // second forward never doubles the box's own address. The guard
        // gives the port back on every end but `record` — a bind that
        // fails, a box that stopped under the bind, a request cancelled
        // mid-publish — each by the guard's own token, so a release never
        // touches whatever holds the port since.
        let reservation = match self
            .publications
            .reserve(port, crate::net::listeners::PublicationOwner::Expose)
        {
            Ok(reservation) => reservation,
            Err(held) => {
                return Err(ExposeFailure::Refused(ExposeRefusal::AlreadyPublished {
                    port,
                    owner: held.owner,
                }));
            }
        };
        // The VM host daemon's grant decides the publish before the switch
        // is asked to bind it (T94, NET-138): on a VM-backed host the egress
        // gate in front of the switch admits a forward only for a port the
        // box's host-side row holds, and the report is what puts a runtime
        // port in that row — so a bind asked first is refused at the gate
        // with no reply at all. A report the grant refuses — or a door that
        // never answers it, fail-closed, because a publish the host never
        // vouched for is not one to stand against its grant either —
        // publishes nothing: the reservation releases itself, the switch was
        // asked nothing, and the caller hears the publish failed, carrying
        // the reason it failed. A reply lost after the host recorded the port
        // is withdrawn again by the report itself before it answers,
        // best-effort. A native host has no report channel and reports
        // nothing: its publish stands, admitted by the switch alone, exactly
        // as it always did. Every end below that leaves the port unpublished
        // withdraws the report again once the forward is down — the gate
        // applies a runtime port's retraction only while the row holds it.
        //
        // An answered ask is the exception: on a VM-backed host the human's
        // yes was recorded in the row by the VM host daemon, and the ask's
        // own reply was the one admit it is consumed by (NET-045), so it is
        // not reported again — a guest's own admit report under `ask` is
        // refused by the grant. Its unwinds below still withdraw the port.
        let host_recorded = source == minimald_rpc::PortReportSource::Ask;
        if !host_recorded
            && let Err(report) =
                crate::net::listeners::report_admitted_port(&control, switch_address, port, source)
                    .await
        {
            tracing::warn!(
                session_id = %record.id,
                name = ?record.name,
                port,
                source = ?source,
                reason = %report,
                "the VM host daemon did not admit the port report; the \
                 publish unwound"
            );
            return Err(ExposeFailure::Publish {
                port,
                source: report,
            });
        }
        self.reported_switch_address = Some(switch_address);
        let forwarder = match expose_dynamic(
            &control,
            loopback_address,
            switch_address,
            port,
            sessions::IpProto::Tcp,
            None,
        )
        .await
        {
            Ok(forwarder) => forwarder,
            // The reservation releases itself on the guard's drop here,
            // so a publish that failed leaves the port free and the set
            // empty of it: nothing was published, and the watcher's next
            // observation of the port publishes it normally (NET-047).
            Err(source_error) => {
                crate::net::listeners::unreport_port(&control, switch_address, port, source).await;
                return Err(ExposeFailure::Publish {
                    port,
                    source: source_error,
                });
            }
        };
        // Recorded only now, with the switch's acceptance in hand: a publish
        // that failed leaves nothing in the list (NET-047), so the rows the
        // policy surfaces read never name a port the switch is not holding.
        // The liveness read and the record push are one synchronous step —
        // nothing is awaited between them — so the stopped-box answer and the
        // push cannot disagree, and `stop_running`'s unexpose sweep (which
        // runs in this actor's own turn, over `take_all`) stays complete: a
        // box that went down in the window the bind was in flight has its
        // just-bound forward unbound here instead of recorded, so nothing
        // outlives the lease it delivers to. The reservation releases
        // itself with the forward: its entry was pending, so the set never
        // named the port as a mapping.
        let mapping = minimald_rpc::LiveMapping {
            local: forwarder.local().to_string(),
            internal_port: forwarder.internal_port(),
            proto: sessions::IpProto::Tcp,
            // Never pending: the box's relay gate admits the port in the
            // same turn the mapping is recorded (NET-044, below). `Some`,
            // never the unknown `None` that a reply from a daemon older
            // than the field decodes as.
            pending: Some(false),
        };
        if !self.has_live_host() {
            // Unexpose first, then withdraw the report: the host's gate
            // applies a runtime port's retraction only while the box's row
            // still holds the port, so a withdrawal that ran first would leave
            // the forward bound and unretractable.
            crate::net::policy::remove_ingress(&control, &[forwarder]).await;
            crate::net::listeners::unreport_port(&control, switch_address, port, source).await;
            return Err(ExposeFailure::Refused(ExposeRefusal::NotRunning));
        }
        // The bind stood, so the reservation commits as this surface's own
        // publication — a mapping from here, listed by the policy surfaces,
        // withdrawable by its publisher — and the watcher reading the same
        // set is answered with it on its next poll, so the port is never
        // asked of the switch again while this publication stands.
        if !reservation.record() {
            // A revocation cleared the reservation while the bind was in
            // flight, so it never saw this forward: this surface unbinds
            // the one it holds (design §7.1), and the caller hears the
            // box's spawn is gone, the answer a revoked publish shares with
            // the stale-spawn arm below.
            // Unexpose first, then withdraw the report: the host's gate
            // applies a runtime port's retraction only while the box's row
            // still holds the port, so a withdrawal that ran first would leave
            // the forward bound and unretractable.
            crate::net::policy::remove_ingress(&control, &[forwarder]).await;
            crate::net::listeners::unreport_port(&control, switch_address, port, source).await;
            return Err(ExposeFailure::Refused(ExposeRefusal::NotAttached));
        }
        if let Err(stale) = self
            .live_ingress
            .record(crate::net::provider::LiveIngressForward {
                forwarder,
                mapping: mapping.clone(),
            })
        {
            // The spawn ended while the bind was in flight, so the entry
            // this publish just committed names a forward that is coming
            // down: the set gives the port back with the forward it named.
            self.publications
                .withdraw(port, crate::net::listeners::PublicationOwner::Expose);
            crate::net::policy::remove_ingress(&control, &[stale.forwarder]).await;
            // The withdrawal follows the unexpose for the same reason as above:
            // the gate retracts a runtime port only while the row holds it.
            // The host admitted this port a moment ago, so the box's spawn
            // ending takes the admission with it: the row the report put in
            // names a forward that is gone, and the withdrawal report clears
            // it — best-effort, like the unexpose beside it, because there
            // is no caller left to propagate a failure to.
            crate::net::listeners::unreport_port(&control, switch_address, port, source).await;
            return Err(ExposeFailure::Refused(ExposeRefusal::NotAttached));
        }
        // The publish stands, but the box's relay gate does not admit the
        // port here: an allow is admitted only once its `Published` record
        // is written (NET-046), so the admission is
        // [`Self::answer_expose_because`]'s, made right after the record —
        // every caller that gets this mapping ends there. Until then the
        // forward is bound and the gate refuses it, so nothing crosses an
        // allow the audit log has not taken.
        //
        // The gate's sets are keyed by the box's internal port. The answer
        // admits `port`, and the stop withdraws `forwarder.internal_port()`;
        // the two agree only because an expose binds the same number on
        // both sides. A host-port remap would split them and leave the
        // admission behind, so the assert pins them to the one
        // internal-port space.
        debug_assert_eq!(
            mapping.internal_port, port,
            "the admitted port must be the forward's internal port, the one the stop withdraws"
        );
        Ok(mapping)
    }

    /// Binds the forward of a shared-address port this box took over while
    /// it runs (NET-129): the port's holder was destroyed, moved off the
    /// address or stopped naming the port, and the registry elected this
    /// box. Its attach skipped the port while it yielded, so nothing is
    /// bound for it until this, or until its next attach. The present
    /// landing sends the same hand-over to a box it moved off the
    /// `127.0.0.1` interim (NET-123 §7.1): its attach bound the forward at
    /// the interim, and this binds it at the address its name now answers
    /// at.
    ///
    /// Nothing is asked for a box with no host running or whose spawn has
    /// ended: that box holds the port of record and its next attach binds
    /// it. Nothing is asked either when the registry no longer names this
    /// box the port's holder at `address`, since the hand-over is read
    /// after other changes may have landed.
    ///
    /// A bind that fails is logged and changes nothing: the box still holds
    /// the port of record, no forward is tracked, and the box's next attach
    /// binds the port as it would have without the hand-over. A bind that
    /// stands is tracked with the spawn it delivers to, so the box's stop
    /// or its spawn's end releases it as it releases the forwards the
    /// attach bound, and the port is recorded as one this box bound.
    #[cfg(target_os = "linux")]
    async fn bind_handed_port(&mut self, address: std::net::Ipv4Addr, port: u16) {
        use crate::net::policy::HandedBind;

        if !self.has_live_host() || self.live_ingress.is_detached() {
            return;
        }
        let Ok(record) = self.record.record().await else {
            return;
        };
        let mappings: Vec<sessions::PortMapping> = record
            .policy
            .ingress
            .iter()
            .flat_map(|ingress| &ingress.port_mappings)
            .filter(|mapping| mapping.external_port == port)
            .cloned()
            .collect();
        let switch_address = {
            let registry = self
                .hostnames
                .read()
                .expect("hostname registry lock poisoned");
            if !registry.holds_shared_port(record.id, address, port) {
                return;
            }
            match record.box_addresses {
                Some(addresses) => Some(addresses.switch_address),
                None => registry.own_lease(record.id),
            }
        };
        let Some(switch_address) = switch_address else {
            return;
        };
        let control = self.switch_control().await;
        let gate = crate::net::switch::live_gate(switch_address);
        let mut bound_any = false;
        let mut refused_any = false;
        for mapping in &mappings {
            let local = format!("{address}:{port}");
            if self.live_ingress.holds_handed(address, mapping) {
                continue;
            }
            let bind = crate::net::policy::bind_handed_port(
                &control,
                address,
                switch_address,
                mapping,
                gate.as_ref(),
            )
            .await;
            let (forwarder, held_by_host) = match bind {
                Ok(HandedBind::Bound(forwarder)) => (forwarder, false),
                Ok(HandedBind::HeldByHost(forwarder)) => (forwarder, true),
                Err(error) => {
                    tracing::warn!(
                        session_id = %record.id,
                        name = ?record.name,
                        %local,
                        %error,
                        action = "shared-address-port-hand-over",
                        "binding the shared-address port this box took over failed; \
                         the box still holds it, and its next attach binds it"
                    );
                    refused_any = true;
                    continue;
                }
            };
            if let Err(stale) = self.live_ingress.record_handed(forwarder) {
                // The spawn ended while the bind was in flight: the forward
                // delivers to a lease that is gone, so it comes down here.
                crate::net::policy::release_declared_ingress(&control, &[stale]).await;
                return;
            }
            bound_any = true;
            tracing::info!(
                session_id = %record.id,
                name = ?record.name,
                %local,
                held_by_host,
                action = "shared-address-port-hand-over",
                "bound the shared-address port this box took over while it runs"
            );
        }
        // A port one of whose forwards was refused is not recorded as
        // bound: the box's next attach binds it whole.
        if !bound_any || refused_any {
            return;
        }
        // The box bound the port, so a restarted daemon gives it back to
        // this box ([`Self::record_bound_ports`]). A write that fails costs
        // only that memory.
        let bound_ports = self
            .hostnames
            .write()
            .expect("hostname registry lock poisoned")
            .mark_held_ports_bound(record.id);
        if let Err(error) = self.record_bound_ports(bound_ports).await {
            tracing::warn!(
                session_id = %record.id,
                %error,
                "the hand-over could not record the shared-address port it bound; \
                 a daemon restart may hand it to another box"
            );
        }
    }

    /// Unbinds the declared forward of `port` still bound at `from` once the
    /// move's hand-over bound it at `to` (#2748). Without this the box keeps
    /// a listener at the old address: the `127.0.0.1` interim is shared, and
    /// the registry may give the port there to another box, whose bind would
    /// meet it. The old forward is unbound only after the new one stands, so
    /// the port is served the whole way through. A bind at `to` that failed
    /// leaves the old forward as it is.
    ///
    /// On a VM-backed host the host refuses a declared port's withdrawal and
    /// unbinds the box's declared forwards itself
    /// ([`crate::net::policy::ControlChannel::host_unbinds_declared_forwards`]),
    /// so nothing is asked there. An unbind that fails is logged, and the
    /// spawn's end unbinds the forward as it would have.
    #[cfg(target_os = "linux")]
    async fn release_moved_declared(
        &mut self,
        from: std::net::Ipv4Addr,
        to: std::net::Ipv4Addr,
        port: u16,
    ) {
        if !self.has_live_host() || !self.live_ingress.holds_handed_at(to, port) {
            return;
        }
        let stale = self.live_ingress.declared_at(from, port);
        if stale.is_empty() {
            return;
        }
        let control = self.switch_control().await;
        if control.host_unbinds_declared_forwards() {
            return;
        }
        for forwarder in stale {
            match forwarder.unbind_moved(&control).await {
                Ok(()) => tracing::info!(
                    port,
                    %from,
                    %to,
                    "unbound a declared port at the box's old address after its move"
                ),
                Err(error) => tracing::warn!(
                    port,
                    %from,
                    %error,
                    "unbinding a declared port at the box's old address failed; \
                     it is unbound when the box's spawn ends"
                ),
            }
        }
    }

    /// Moves the forwards this box's `min net expose` bound at `from` to
    /// `to`, the address its publish moved to (#2748). The present landing
    /// moves a box off the `127.0.0.1` interim while it runs, and a runtime
    /// publish binds at the address the box published at when it was asked,
    /// so without this the name would answer at `to` while the exposed port
    /// listens at `from`.
    ///
    /// Each forward is bound at `to` first, toward the same lease, and only
    /// then is the one at `from` unbound, so the port is served the whole
    /// way through. The box's gate and the VM host daemon's row name the port,
    /// not the address, so neither changes. A bind that fails is logged and
    /// leaves the forward at `from`. An unbind that fails keeps the old
    /// forward for the box's stop or its spawn's end to unbind.
    ///
    /// Nothing is moved for a box with no host running or whose spawn has
    /// ended, or when the registry no longer publishes the box at `to`,
    /// since the move is read after other changes may have landed.
    #[cfg(target_os = "linux")]
    async fn move_exposed_ports(&mut self, from: std::net::Ipv4Addr, to: std::net::Ipv4Addr) {
        if !self.has_live_host() || self.live_ingress.is_detached() {
            return;
        }
        let moving = self.live_ingress.bound_at(from);
        if moving.is_empty() {
            return;
        }
        let Ok(record) = self.record.record().await else {
            return;
        };
        let switch_address = {
            let registry = self
                .hostnames
                .read()
                .expect("hostname registry lock poisoned");
            if registry.published_own_address(record.id) != Some(to) {
                return;
            }
            match record.box_addresses {
                Some(addresses) => Some(addresses.switch_address),
                None => registry.own_lease(record.id),
            }
        };
        let Some(switch_address) = switch_address else {
            return;
        };
        let session_name = record
            .name
            .as_deref()
            .unwrap_or(crate::rpc::ANONYMOUS_SESSION);
        let control = self.switch_control().await;
        for (port, proto) in moving {
            let forwarder = match crate::net::policy::expose_dynamic(
                &control,
                to,
                switch_address,
                port,
                proto,
                None,
            )
            .await
            {
                Ok(forwarder) => forwarder,
                Err(error) => {
                    tracing::warn!(
                        session_id = %record.id,
                        session_name,
                        port,
                        %from,
                        %to,
                        %error,
                        owner = %crate::net::listeners::PublicationOwner::Expose.as_str(),
                        "binding an exposed port at the box's new address failed; \
                         it stays at the old address until the box stops"
                    );
                    continue;
                }
            };
            let mapping = minimald_rpc::LiveMapping {
                local: forwarder.local().to_string(),
                internal_port: forwarder.internal_port(),
                proto,
                pending: None,
            };
            let moved = crate::net::provider::LiveIngressForward { forwarder, mapping };
            let old = match self.live_ingress.rebind(from, moved) {
                Ok(old) => old,
                Err(moved) => {
                    // The spawn ended, or the port was withdrawn, while the
                    // bind was in flight: the new forward comes down here.
                    crate::net::policy::remove_ingress(&control, &[moved.forwarder]).await;
                    continue;
                }
            };
            if let Err(error) =
                crate::net::policy::unexpose_forwarder(&control, &old.forwarder).await
            {
                tracing::warn!(
                    session_id = %record.id,
                    session_name,
                    port,
                    %from,
                    %error,
                    "unbinding an exposed port at the box's old address failed; \
                     it is unbound again when the box stops"
                );
                if let Err(stale) = self.live_ingress.retire(old.forwarder) {
                    crate::net::policy::remove_ingress(&control, &[stale]).await;
                }
            }
            tracing::info!(
                session_id = %record.id,
                session_name,
                port,
                %from,
                %to,
                owner = %crate::net::listeners::PublicationOwner::Expose.as_str(),
                "moved an exposed port to the box's new address"
            );
        }
    }

    /// The switch's control channel, read off the daemon's shared switch under
    /// a lock held only for the two sync reads — never across the publish it
    /// feeds.
    async fn switch_control(&self) -> crate::net::policy::ControlChannel {
        switch_control_of(&self.net_switch).await
    }

    /// The live dynamic-ingress mappings — the rows `min session policy`
    /// lists beside the declaration (NET-044): the runtime exposes in
    /// publish order, from the runtime-ingress table that holds their
    /// forwarders, and the listen watcher's in-range publications in port
    /// order, from the publication set its watcher commits them to and
    /// withdraws them from.
    fn live_ingress_snapshot(&self) -> LiveIngressRows {
        LiveIngressRows {
            exposed: self.live_ingress.snapshot(),
            listened: self.publications.listen_rows(),
            unaudited_listen_ports: self.publications.audit_refused(),
        }
    }

    /// Tears down any runtime objects, such as the host or side ops. Shutdown
    /// of these objects is complete once awaited.
    ///
    /// `for_shutdown` is threaded to the host's kill so attached clients get
    /// the daemon-shutdown message (and a terminal reset) rather than a bare
    /// disconnect when the session dies because the daemon is going away.
    async fn stop_running(&mut self, for_shutdown: bool) {
        // The session's forwards relay into its box: a session that is going
        // away takes them with it, rather than leaving live relays pointed at
        // a box that is being torn down. Both teardown paths — `Stop` and
        // `Destroy` — come through here.
        for forward in std::mem::take(&mut self.forwards) {
            forward.abort();
        }

        // The ports the box published at runtime go with it too (NET-044):
        // unbind each forward the switch accepted, so a box that stops leaves
        // no live publish behind. Best-effort, like the declared forwards'
        // teardown — `remove_ingress` logs a failed unexpose and moves on,
        // since there is no caller left to propagate to. This is the box's
        // one ingress *revocation*: it takes every runtime publication down
        // whoever published it — the expose surface's request-published
        // forwards above, the watcher's listener-published forwards in the
        // stop the host runs beside this — and the box's shared publication
        // set is revoked with them, without asking who owns what: the set
        // stops naming ports the revocation unbound, in the same turn, so a
        // publish asked in the window between this stop and the next launch
        // answers what stopped the box, not an entry whose publication came
        // down with it.
        let forwarders = self.live_ingress.take_all();
        self.publications.revoke_all();
        // A declared port bound for this box at a shared-address port's
        // hand-over (NET-129) goes the way the forwards its attach bound
        // go: unbound here on a native host, left for the host on a
        // VM-backed one.
        let handed = self.live_ingress.take_handed();
        if !handed.is_empty() {
            let control = self.switch_control().await;
            crate::net::policy::release_declared_ingress(&control, &handed).await;
        }
        if !forwarders.is_empty() {
            // The expose's revocation withdraws its admission at the box's
            // gate first (NET-044), so no new connection crosses the gap
            // between a port the gate still admits and a forward that is
            // coming down. A relay already gone took its gate with it.
            if let Some(gate) = self
                .reported_switch_address
                .and_then(crate::net::switch::live_gate)
            {
                for forwarder in &forwarders {
                    gate.withdraw_exposed(forwarder.internal_port());
                }
            }
            let control = self.switch_control().await;
            crate::net::policy::remove_ingress(&control, &forwarders).await;
            // The VM host daemon's row entries go with the forwards (T94,
            // NET-138): each port this box admitted against the host-held
            // grant is withdrawn once its forward is down — best-effort like
            // the unexpose beside it, because a report that fails leaves a
            // stale row entry, never a live forward, and the box's own
            // destroy clears the row whole. The revocation takes both runtime
            // surfaces' publishes down in one sweep and the runtime cell does
            // not keep which surface published what, so every withdrawal
            // rides the expose label: a withdrawal is never refused, and the
            // host removes the port whatever the label says — it is the
            // log's word, not the row's key.
            // The address the publishes were admitted under, kept from the
            // publish; the record's handed address only when no publish of
            // this surface was admitted (a listen-published port's watcher
            // withdraws its own).
            let switch_address = match self.reported_switch_address {
                Some(address) => Some(address),
                None => self.record.record().await.ok().and_then(|record| {
                    record
                        .box_addresses
                        .map(|addresses| addresses.switch_address)
                }),
            };
            if switch_address.is_none()
                && matches!(control, crate::net::policy::ControlChannel::Vsock { .. })
            {
                tracing::warn!(
                    session_id = %self.record.id(),
                    ports = forwarders.len(),
                    "no switch address to withdraw a stopped box's runtime ports from the \
                     VM host daemon; the host's row keeps them until the box is destroyed \
                     (see gominimal/inbox#914)"
                );
            }
            // The withdrawals run side by side under one shared bound: the
            // guest report door serves one connection at a time, so a door
            // that accepts and never answers would otherwise hold each
            // withdrawal's own deadline in turn. Past the bound the rest are
            // abandoned, best-effort like every withdrawal here.
            if let Some(switch_address) = switch_address {
                let withdrawals = forwarders.iter().map(|forwarder| {
                    let control = &control;
                    async move {
                        let port = forwarder.internal_port();
                        if let Err(error) = crate::net::listeners::report_withdrawn_port(
                            control,
                            switch_address,
                            port,
                            minimald_rpc::PortReportSource::Expose,
                        )
                        .await
                        {
                            tracing::warn!(
                                port,
                                reason = %error,
                                "reporting a stopped box's port withdrawal to the \
                                 VM host daemon failed; the host's row still names it"
                            );
                        }
                    }
                });
                if tokio::time::timeout(
                    crate::net::listeners::WITHDRAW_REPORT_DEADLINE,
                    futures::future::join_all(withdrawals),
                )
                .await
                .is_err()
                {
                    tracing::warn!(
                        ports = forwarders.len(),
                        "the stopped box's port withdrawals did not finish inside \
                         their shared deadline; the host's row may still name some"
                    );
                }
            }
        }

        // Runtime port-publish asks still waiting on a human (NET-045) fail
        // closed with the typed nobody-is-attached refusal: a session that is
        // going away has no attached human to answer them, and no caller can
        // be left parked on a reply that will never come. The decision is
        // audited like every other (NET-046) — and a late answer from the
        // task the ask routed through finds no ask left to answer.
        for ask in std::mem::take(&mut self.pending_asks) {
            if let Some(host_ask) = &ask.host_ask {
                host_ask.abort();
            }
            self.answer_expose(
                &ask.box_name,
                ask.port,
                sessions::DynamicIngress::Ask,
                crate::audit::DecidedBy::Daemon,
                Err(crate::net::policy::ExposeFailure::Refused(
                    crate::net::policy::ExposeRefusal::AskNeedsAnswer,
                )),
                ask.reply,
            )
            .await;
        }

        let inner = match &mut self.inner {
            SessionInner::Active { host, sops, .. } => Some((host.take(), std::mem::take(sops))),
            SessionInner::Draft { .. } => None,
        };
        if let Some((host, mut sops)) = inner {
            for s in sops.drain(..) {
                s.shutdown().await;
            }
            if let Some((host, mut task)) = host {
                // Signal the process to die, then stop its runtime loop so the
                // sandbox files backing its rootfs are released before the
                // caller removes the session's directory tree. The wait is
                // bounded and aborts a wedged loop rather than parking shutdown
                // behind it — see [`Session::kill_and_stop_loop`].
                Self::kill_and_stop_loop(&host, &mut task, for_shutdown).await;
            }
        }
    }

    /// Renames the session: persists the new name through the record handle
    /// (a name collision surfaces as the store's `AlreadyExists`), relinks
    /// the PTask hostname so `<new>.min.internal` routes and the old name
    /// stops (R3.6).
    async fn rename(&mut self, new_name: String) -> Result<(), std::io::Error> {
        let record = self.record.record().await?;

        // Renaming to the name the session already has is an error, not a
        // no-op: `save` deliberately treats same-id same-name as a no-op (a
        // status promotion re-saves an unchanged name), so without this guard
        // a rename-to-self would silently succeed and report a rename that
        // did not happen.
        if record.name.as_deref() == Some(new_name.as_str()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("session is already named `{new_name}`"),
            ));
        }

        // Withdraw the route under the pre-rename name before the record
        // mutates; re-register under the new name afterwards. Both calls
        // gate on this session actually owning a route, so a Draft/NoNet
        // rename never touches the registry. The lease fact stays: the
        // re-register routes at the same box (NET-001).
        #[cfg(target_os = "linux")]
        self.deregister_hostname(false).await;
        let mut new_record = record.clone();
        new_record.name = Some(new_name.clone());
        let written = self.record.write(new_record.clone()).await;

        // Re-register whichever name stuck (the new one on success, the old
        // one if the write was refused) so a failed rename never strands the
        // session without a route.
        #[cfg(target_os = "linux")]
        self.register_hostname(
            match &written {
                Ok(_) => &new_record,
                Err(_) => &record,
            },
            false,
        )
        .await;

        // Forward the new name to the running host so the shell's
        // `$MINIMAL_SESSION_NAME` is republished through the per-attach
        // environment channel. Best-effort: the record-side rename has
        // already succeeded, and a dead host drops the message silently.
        if written.is_ok()
            && let SessionInner::Active {
                host: Some((host, _)),
                ..
            } = &self.inner
        {
            host.rename(new_name).await;
        }

        written
    }

    async fn attach(
        &mut self,
        session_hnd: SessionHandle,
        conn_username: String,
        channel: Channel<Msg>,
        config: ChannelConfig,
        attacher: Option<std::sync::Weak<()>>,
    ) -> Result<(), AttachError> {
        let sz = WinSize::from(match config.pty.as_ref() {
            Some(pty) => pty,
            None => return Err(AttachError::NoPty),
        });

        // Capture the environment this attach contributes to the shell it may
        // mint: the locale/timezone vars the client forwarded (folded as
        // defaults below the composition) and the per-connection facts folded
        // above it — `TERM` from the client's PTY request, and the banner's
        // detach hint derived from the negotiated keys below.
        //
        // `SSH_TTY` and `SSH_CONNECTION`/`SSH_CLIENT` are intentionally omitted:
        // the session sandbox has no host `/dev/pts` and the transport is a
        // local Unix socket (no peer IP/port), so any value would name something
        // that doesn't exist in-session and would only mislead audit logs,
        // source-IP checks, or `$SSH_TTY` consumers.
        // The negotiated session keys: the leader chord and detach/forward
        // subcommand keys the client sent on this channel, re-validated here as
        // a silent safety backstop (a bad chord falls back to the default,
        // never garbling the screen). Per-channel: two clients with different
        // configs on the same session each get their own chord.
        let session_keys = SessionKeys::from_env(&config.env_vars).validated_or_default();

        let attach_env = {
            let inherited = inherited_session_env(&config.env_vars);
            let mut connection = Vec::new();
            match config.pty.as_ref().map(|pty| pty.term.as_str()) {
                Some(term) if !term.is_empty() => {
                    tracing::info!(term, "attach carries a terminal");
                    connection.push(("TERM".to_string(), term.to_string()));
                }
                // The client had nothing to say about its terminal — OpenSSH
                // sends an empty pty-req term string when its own `TERM` is
                // unset. The session keeps whatever the last attach published,
                // which is right (an absent value is not an assertion that
                // there is no terminal) but indistinguishable from "nothing
                // changed" unless it is said out loud. Logged because the
                // silence here has already cost one debugging session: the
                // symptom is a session whose `TERM` never follows the client,
                // and this line is the difference between reading it off and
                // guessing at it.
                _ => tracing::info!(
                    "attach carries no terminal (client sent an empty pty-req term); \
                     keeping the last published TERM"
                ),
            }
            // The orientation banner's detach hint: derived from the negotiated
            // keys so a remapped leader/detach chord advertises itself. Seeded
            // daemon-side (like MINIMAL_SESSION_NAME), never forwarded from the
            // client — the client sends raw key names, the daemon builds the
            // display string. The MOTD template interpolates this with a
            // `${VAR:-fallback}` so an unset var (no negotiation) still renders.
            connection.push((
                "MINIMAL_DETACH_HINT".to_string(),
                format!(
                    "{} then {}",
                    session_keys.leader.as_config_str(),
                    session_keys.detach_key.as_config_str(),
                ),
            ));
            session_host::AttachEnv {
                inherited,
                connection,
            }
        };

        // A session that was created but never had its loadout configured has
        // nothing in flight, so attaching to it shouldn't be an error: set it
        // up now, with an empty contribution, and carry on into the attach.
        // Composition that comes back `Pending` is the one case we can't
        // resolve here — items need a client-side gate — and falls through to
        // the refusal below.
        //
        // The shortcut only works when the composition ends up with
        // no patches. Patches require the client to run the
        // `WorkspacePatchesTarZst` upload + `FinalizeSession`
        // sequence, and this attach path has no way to obtain those
        // files — nothing on the daemon side reaches back to the
        // client to solicit an upload. If we ran `configure_loadout`
        // and it produced patches, the record would be stuck at
        // `Materializing` with no path to `Active` and every
        // subsequent attach would hit the `SessionPending` refusal.
        // So: run the configure, and if patches surfaced, roll the
        // in-memory state back to `Draft { pending: None }` (the
        // record's on-disk `Materializing` status still leaves it
        // reachable for `DestroySession`) and refuse the attach with
        // an actionable error naming the required explicit flow.
        if let SessionInner::Draft { pending: None } = &self.inner {
            // Refuse the shortcut while the workspace upload is still
            // streaming: it configures against whatever the tree holds
            // right now, and mid-upload that is a half-populated workspace
            // whose scaffolded default would conflict with the layout the
            // upload is about to land. The client retries once the upload
            // completes.
            if self.workspace_uploads_in_flight > 0 {
                return Err(AttachError::WorkspaceUploadInFlight);
            }
            // Refuse it too while the creating connection is live, unless
            // that connection is the one attaching: it is mid-activation —
            // before its upload, or after it and before its
            // `ConfigureLoadout` — and configuring the session from elsewhere
            // would compose an empty contribution against a workspace it has
            // not finished with, then refuse the creator's own configure.
            if self.creator.as_ref().is_some_and(|creator| {
                creator.strong_count() > 0
                    && !attacher
                        .as_ref()
                        .is_some_and(|attacher| std::sync::Weak::ptr_eq(attacher, creator))
            }) {
                return Err(AttachError::SessionPending);
            }
            // Hooks are forced off on this path regardless of the
            // record. The shortcut composes with no client in the loop,
            // and a project hook needs a client-side policy decision it
            // has no way to obtain — composing with hooks on would
            // return `Pending`, which this path cannot resolve, and
            // every attach to a hook-declaring project would fail.
            // A session that wants its project's hooks has to come up
            // through `min session activate`, where the user is present
            // to answer for them.
            self.configure_loadout(WireContribution::default(), false)
                .await
                .map_err(AttachError::LoadoutFailed)?;
            let has_patches = matches!(
                &self.inner,
                SessionInner::Active {
                    composition: Some(c),
                    ..
                } if !c.patches().is_empty()
            );
            if has_patches {
                // Refuse: this attach path can't run the
                // upload + FinalizeSession sequence the composition
                // requires. `finalize`'s per-op guard will refuse
                // any later attempt against this Materializing
                // record, so the operator has to destroy it and
                // re-activate through `min session activate`, which drives
                // the full flow.
                return Err(AttachError::LoadoutFailed(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "this session's configuration includes patches that only \
                     `min session activate` can apply; destroy it with \
                     `min session destroy <session>`, then run \
                     `min session activate` again",
                )));
            }
            // No patches: finalize inline so the shortcut still
            // yields an attachable session. The marker check inside
            // `finalize` is gated on `!composition.patches().is_empty()`,
            // so an empty composition doesn't need the dir + marker
            // to exist: `finalize` skips the check, `materialize`
            // iterates zero patches, and the record is written as
            // `Active`.
            self.finalize().await.map_err(AttachError::LoadoutFailed)?;
        }

        // Attach is gated on `Active` — a Materializing session has
        // a composition but its patches may not be on disk yet,
        // and materializing without them would produce a broken
        // sandbox rootfs. See [`Session::finalize`] for the
        // transition.
        let record = self
            .record
            .record()
            .await
            .map_err(AttachError::LoadoutFailed)?;
        if record.status != SessionStatus::Active {
            return Err(AttachError::SessionPending);
        }
        // Before any respawn or re-mint below: a registered box whose row is
        // gone must not be handed a rowless host, whichever way the slot came
        // to be without its binding launch — the shell exited, a hook run
        // relaunched over a dead host, or the daemon restarted.
        if self.host_row_lost(&record).await {
            return Err(AttachError::BoxHostRowEnded);
        }
        let holds_host_row = record.box_addresses.is_some();

        // A host minted to run hooks has an environment that describes no
        // terminal, because there was none — and the shell's `environ` cannot
        // be revised in place. Nothing of the user's is running in it (its
        // shell is still held at the launch's start gate, and the activation
        // hooks it was launched for have completed by the time an attach can
        // arrive), so replace it with one minted for the terminal that is
        // actually here. An `Exec`-minted host is deliberately not
        // replaced: a command is live inside that sandbox, and killing it to
        // improve `TERM` is a bad trade. A box the host registered is not
        // replaced either, because ending its PTask ends the shuttle
        // connection the host-side row is tied to. Both cases ride on the
        // per-attach environment the host republishes instead; a kept hook
        // host's shell starts only now, when this attach releases its start
        // gate, so its startup still runs after the activate hooks (#2118).
        let declares_terminal = attach_env.declares_terminal();
        let respawn_for_terminal =
            replaces_host_for_terminal(self.host_origin, declares_terminal, holds_host_row);
        // Kept only for its row: the same host would be replaced without one.
        let kept_for_host_row = !respawn_for_terminal
            && replaces_host_for_terminal(self.host_origin, declares_terminal, false);
        if respawn_for_terminal
            && let SessionInner::Active {
                host: slot @ Some(_),
                ..
            } = &mut self.inner
        {
            tracing::info!(
                "replacing the hook-launched session shell with one minted for the attaching terminal"
            );
            let (handle, mut join) = slot.take().expect("matched on Some");
            // Bound the wait for the hook host to wind down, aborting a wedged
            // loop rather than parking the attach behind it. Same bounded
            // kill-and-stop as shutdown; see [`Session::kill_and_stop_loop`].
            Self::kill_and_stop_loop(&handle, &mut join, false).await;
        } else if kept_for_host_row {
            tracing::info!(
                "kept the hook-launched session shell: replacing it would end the box's \
                 host-side row; the terminal's environment rides the per-attach republish"
            );
        }

        let host = match &mut self.inner {
            // Awaiting a verdict: a client is mid create flow, and composing
            // over it here would discard the items it is still gating.
            SessionInner::Draft { .. } => return Err(AttachError::SessionPending),
            SessionInner::Active { host, .. } => host,
        };
        match host {
            None => {
                self.mint_session_host(
                    session_hnd,
                    conn_username,
                    channel,
                    sz,
                    attach_env,
                    session_keys,
                )
                .await
            }
            Some((h, _)) => {
                // Every attach carries the connection facts, not just the one
                // that mints the shell: `TERM` describes whichever terminal is
                // on the other end of *this* channel.
                match h
                    .attach(channel, sz, attach_env.connection_env(), session_keys)
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(session_host::HostAttachError::Closed(channel, sz)) => {
                        // A registered box's row ended with this loop
                        // (NET-138); re-minting would re-attach it rowless.
                        // The check at the top of this attach normally
                        // refuses first, but the loop can end between that
                        // check and this send, so ask again.
                        if self.host_row_lost(&record).await {
                            return Err(AttachError::BoxHostRowEnded);
                        }
                        // The host's loop has ended; mint a fresh one from the
                        // channel it handed back.
                        self.mint_session_host(
                            session_hnd,
                            conn_username,
                            channel,
                            sz,
                            attach_env,
                            session_keys,
                        )
                        .await
                    }
                    Err(session_host::HostAttachError::Timeout) => {
                        // The host is alive but its mailbox stayed full past
                        // the attach deadline. Re-minting here would abort a
                        // busy-but-healthy shell, orphaning its processes and
                        // skipping its NetGuard teardown. Refuse instead: the
                        // client can retry once the host drains.
                        Err(AttachError::SessionBusy)
                    }
                }
            }
        }
    }

    /// Launches a host for this session.
    ///
    /// The one path all callers take: [`Self::attach`], which has a client
    /// channel and passes it in as `progress` so the sandbox coming up is
    /// rendered on the client's terminal, [`Self::ensure_host`], which has
    /// no channel at all, and [`Self::launch_host_for_hooks`], which
    /// runs before the session is `Active` (hence `phase`). The channel goes
    /// in and comes back out because progress rendering borrows it for the
    /// duration; storing the result is left to the caller, since attach only
    /// keeps a host it could bind to.
    ///
    /// `for_hooks` says what the launch is *for*, which `phase` cannot say:
    /// the phase records the status-gate posture (an attach and a teardown
    /// hook launch are both `Attached`; finalize's activation launch is
    /// `Activating`), while this flag marks the launches minted only for
    /// lifecycle hooks, whose pty nobody reads. It is the launcher's to
    /// carry, so the launch-scoped decisions downstream (the
    /// unenforced-placement advisory) can tell a session start from a hook
    /// run.
    // Left positional: three call sites, each naming every argument it means,
    // so a struct would be ceremony rather than clarity.
    #[expect(
        clippy::too_many_arguments,
        reason = "three call sites, each naming every argument it means"
    )]
    async fn launch_host(
        &mut self,
        session_hnd: SessionHandle,
        conn_username: String,
        sz: WinSize,
        attach_env: session_host::AttachEnv,
        progress: Option<ChannelProgress>,
        phase: LaunchPhase,
        for_hooks: bool,
    ) -> Result<(Option<Channel<Msg>>, LaunchedHost), AttachError> {
        // Taken first, so a confirmation never outlives the launch it was
        // read for, whichever way that launch ends.
        let rejoins_row = std::mem::take(&mut self.relaunch_row_confirmed) && !for_hooks;
        let record = self.record.record().await.unwrap();
        let paths = self.paths().await;
        // Kept before the launcher consumes `attach_env`: the launch folds
        // these into the shell's environment, and the host keeps them so it
        // can layer them onto everything it later runs in the session and
        // republish them for the shell to re-read.
        let connection_env = attach_env.connection_env();
        let launcher = self
            .session_launcher(session_hnd, &record, attach_env, phase, for_hooks)
            .await?;
        // Where the shell-exit prompt's save-then-delete lane archives the
        // changed files. Daemon-side and session-independent; created on
        // demand at save time.
        let archives_dir = self
            .minimal_state_dir
            .as_utf8_path()
            .as_std_path()
            .join("archives");
        // Arm the workspace baseline once, before this session's first host
        // launches; a host rebuilt on reattach reuses it rather than
        // re-snapshotting the already-modified workspace. See
        // [`WorkspaceBaseline`].
        let delta = match &self.workspace_baseline {
            WorkspaceBaseline::Armed(delta) => delta.clone(),
            WorkspaceBaseline::Unarmed => {
                let workspace_root = paths.working.as_utf8_path().as_std_path().to_path_buf();
                let delta = self.load_or_arm_baseline(workspace_root).await;
                self.workspace_baseline = WorkspaceBaseline::Armed(delta.clone());
                delta
            }
        };
        // NET-129: the shared-address ports this box holds are the ones
        // this launch binds forwards for. Marked before the spawn binds
        // them, so no publish takes one from under the bind, and recorded
        // below so a restarted daemon gives them back to this box.
        #[cfg(target_os = "linux")]
        let bound_ports = matches!(record.network, sessions::NetworkMode::OwnIp).then(|| {
            self.hostnames
                .write()
                .expect("hostname registry lock poisoned")
                .mark_held_ports_bound(record.id)
        });
        // NET-070: a resumed box stays `stopped` until its host's loop calls
        // `mark_running`, and the launch can start its processes before that.
        // The launch mark counts the box as live from here, so the hostname
        // proxy looks up who owns a connection from the node's address.
        // The launch number guards the stop mark: a host loop that this
        // launch replaces cannot mark this launch's box stopped.
        let host_launch = self
            .hostnames
            .write()
            .expect("hostname registry lock poisoned")
            .begin_host_launch(record.id);
        let spawn = Box::pin(session_host::Host::spawn(
            launcher,
            session_host::HostParams {
                name: registry_name(&record),
                username: conn_username,
                paths,
                sz,
                channel: None,
                // Mint a handle to this session ID in the sessions actor/manager.
                control: Some(SessionControl::new(self.manager.clone(), record.id)),
                delta,
                archives_dir,
                // A registered box: its shell-exit prompt says a kept session's
                // network registration is restored on its next attach or exec
                // (NET-138).
                holds_host_row: record.box_addresses.is_some(),
                session_id: record.id,
                // The host runs attach and detach itself: it owns the terminal
                // they write to and the process whose namespaces they join.
                composition: self.composition(),
                connection_env,
                // The host owns the box's name-lifecycle half (NET-128): its
                // `mainloop` marks the name running on the way in and stopped
                // on the way out, so a shared-address name answers NODATA while
                // no host is alive to answer it.
                #[cfg(target_os = "linux")]
                name_marker: Some(session_host::NameMarker::new(
                    Arc::clone(&self.hostnames),
                    record.id,
                    host_launch,
                )),
            },
        ));

        let (channel, spawned) = match progress {
            Some(progress) => {
                let (channel, spawned) = progress.run(spawn).await;
                (Some(channel), spawned)
            }
            None => (None, spawn.await),
        };
        let (host, task, host_ip_enforcement) = spawned.map_err(|e| {
            // A failed spawn reaches no host loop, so nothing else ends the
            // launch mark (NET-070).
            self.hostnames
                .write()
                .expect("hostname registry lock poisoned")
                .end_host_launch(record.id);
            AttachError::SpawnFailed(with_userns_hint(e, userns_spawn_hint().as_deref()))
        })?;
        // The confirmation was a read, not a reservation: the VM host daemon
        // may have withdrawn the row at its grace's end between that read
        // and this launch (NET-138). Read it again now the new host is up,
        // before the slot is marked as holding it; a row gone in between
        // ends the launch as the read before it would have.
        if rejoins_row && !self.host_row_stands(&record).await {
            let _ = host.kill(false).await;
            return Err(AttachError::BoxHostRowEnded);
        }
        // Whatever this launch replaces, the slot it goes into no longer
        // holds the launch that bound the box's host-side row; only the
        // binding launch itself, below, sets this again — or a relaunch the
        // VM host daemon just confirmed its standing row for, which rejoins
        // the switch under that row.
        self.slot_holds_row =
            record.box_addresses.is_some() && record.host_row_bound && rejoins_row;
        // The first launch of a registered box binds its host-side row
        // (NET-138). Recorded on the record, so a restarted daemon knows the
        // row is gone, before anything else can fail the launch: the kill
        // below ends the switch attachment, and with it the row, so a
        // binding not yet recorded by then would let a later launch run
        // rowless. A binding that cannot be recorded fails the launch the
        // same way.
        if record.box_addresses.is_some()
            && !record.host_row_bound
            && let Err(e) = self.record_host_row_bound().await
        {
            let _ = host.kill(false).await;
            return Err(AttachError::LaunchRecordUnwritable(e));
        }
        // NET-079: the launch that just ran records its own outcome for
        // this session's box on the box's record here — the one path every
        // launch takes, so an attach, an exec, an activation and a hook run
        // all record the placement they each made. A launch that cannot
        // record its outcome does not hand its box back: the reads would
        // answer the host's state for a box that did launch, which is what
        // a record exists to outrank, so the box is killed here and the
        // attach fails — and a record with no outcome keeps meaning "never
        // launched", the state a created session's reads answer.
        if let Err(e) = self.record_launch_outcome(host_ip_enforcement).await {
            let _ = host.kill(false).await;
            return Err(AttachError::LaunchRecordUnwritable(e));
        }
        // A write that fails costs only the restart's memory of who bound
        // the port, never this launch: said, and the box is handed back.
        #[cfg(target_os = "linux")]
        if let Some(bound_ports) = bound_ports
            && let Err(error) = self.record_bound_ports(bound_ports).await
        {
            tracing::warn!(
                session_id = %record.id,
                %error,
                "the launch could not record the shared-address ports it bound; \
                 a daemon restart may hand them to another box"
            );
        }
        Ok((channel, (host, task)))
    }

    /// Records on this session's record the published ports this launch
    /// bound forwards for (NET-129), when they differ from what the last
    /// launch recorded.
    #[cfg(target_os = "linux")]
    async fn record_bound_ports(
        &self,
        bound_ports: std::collections::BTreeSet<std::net::SocketAddrV4>,
    ) -> Result<(), std::io::Error> {
        let mut record = self.record.record().await?;
        if record.bound_ports == bound_ports {
            return Ok(());
        }
        record.bound_ports = bound_ports;
        self.record.write(record).await
    }

    /// Records on this session's record that a launch bound the box's
    /// host-side row, and marks the slot's coming host as that launch. See
    /// [`Self::host_row_lost`].
    async fn record_host_row_bound(&mut self) -> Result<(), std::io::Error> {
        let mut record = self.record.record().await?;
        record.host_row_bound = true;
        self.record.write(record).await?;
        self.slot_holds_row = true;
        Ok(())
    }

    /// Whether this registered box's host-side row is gone (NET-138): the
    /// record says a launch bound it, and the slot does not hold that
    /// launch's host alive. The row lives exactly as long as the binding
    /// launch's switch attachment and the daemon never registers it again,
    /// so a box in this state must not be handed a host — every one would
    /// be rowless, and the host gate silently drops a rowless box's frames.
    /// False for a box that carries no host-handed addresses, and for a
    /// registered box no launch has bound yet: its first launch binds it.
    ///
    /// When the binding launch's host is gone, the VM host daemon is asked
    /// whether its row still stands ([`crate::net::listeners::host_row_standing`]):
    /// the host detaches a row at the end of its box's attachment and
    /// withdraws it only after a grace, and the box's creator may resume a
    /// withdrawn one, so a row that stands is the host's own word that a
    /// relaunch rejoins the switch under it. The answer is the host's
    /// table, never a fact this daemon asserts; a host that cannot be asked
    /// — a native host, or a door that does not answer — reads as no row.
    ///
    /// A row the host confirms while the slot holds no live host is left
    /// for the relaunch that follows ([`Self::relaunch_row_confirmed`]), so
    /// later attaches and execs reuse that host without asking again.
    async fn host_row_lost(&mut self, record: &Record) -> bool {
        self.relaunch_row_confirmed = false;
        let slot_alive = matches!(
            &self.inner,
            SessionInner::Active { host: Some((h, _)), .. } if h.is_alive()
        );
        if record.box_addresses.is_none()
            || !record.host_row_bound
            || (self.slot_holds_row && slot_alive)
        {
            return false;
        }
        let standing = self.host_row_stands(record).await;
        self.relaunch_row_confirmed = standing && !slot_alive;
        !standing
    }

    /// Whether the VM host daemon says this registered box's row stands
    /// ([`crate::net::listeners::host_row_standing`]), read for the box id
    /// the record names. A record naming no box id cannot be told from
    /// another box handed its address, so it reads as no row without
    /// asking: fail-closed. A host that cannot be asked reads as no row.
    async fn host_row_stands(&mut self, record: &Record) -> bool {
        let (Some(addresses), Some(box_id)) = (record.box_addresses, record.box_id) else {
            return false;
        };
        let control = self.switch_control().await;
        crate::net::listeners::host_row_standing(&control, addresses.switch_address, box_id).await
            == Some(true)
    }

    /// Records the launch's own placement outcome on this session's record
    /// (NET-079): `per_box` when the launch placed this session's
    /// host-address box in a classifier leaf of the host's tree, `none` when
    /// it did not. The box's record of its own launch, in the daemon-owned
    /// field the read surfaces show, rather than the host's state as it
    /// stands now — so a box launched unenforced stays `none` for its life,
    /// whatever a later launch of another box decided.
    ///
    /// The write is not best-effort: the box is running by the time this
    /// runs, but a box whose outcome cannot be recorded must not run as
    /// though it had one, so the caller kills the box this launch minted
    /// and fails the launch on `Err`. That is what keeps a record with no
    /// outcome meaning "never launched", which is the state the reads'
    /// fall-back answers for a created session
    /// (`displayed_host_ip_enforcement`).
    async fn record_launch_outcome(
        &self,
        host_ip_enforcement: Option<minimald_rpc::HostIpEnforcement>,
    ) -> Result<(), std::io::Error> {
        let Some(enforcement) = host_ip_enforcement else {
            // Not a host-address box: its verdict is decided on address
            // leases, never on the host's cgroup tree, so there is no
            // per-box outcome to record and nothing to lower it by.
            return Ok(());
        };
        let mut record = self.record.record().await?;
        record.host_ip_enforcement = Some(enforcement);
        #[cfg(test)]
        if launch_record_seam::write_fails(self.record.id()) {
            return Err(std::io::Error::other(
                "the test seam failed this session's launch-record write",
            ));
        }
        self.record.write(record).await?;
        // NET-079's observability: one info line per host-address box launch,
        // carrying what this launch recorded in the machine spelling every
        // surface and log line share — so the bundle's tail says each box's
        // own outcome beside the launch lines that decided it. Said after
        // the write it describes, so the line's presence says the record
        // carries the outcome it names.
        tracing::info!(
            session_id = %self.record.id(),
            host_ip_enforcement = %enforcement.machine_str(),
            "the launch recorded its host-address box's egress \
             enforcement on the session record",
        );
        Ok(())
    }

    /// Produces this session's arm result for [`WorkspaceBaseline`]: the
    /// persisted sidecar when one is readable — so a daemon restart keeps
    /// the activation-time baseline — and a fresh walk otherwise, persisted
    /// best-effort so the next restart finds it. Every failure degrades to
    /// the fresh walk or to skipping persistence with a warning: change
    /// detection is a courtesy and never blocks a launch.
    async fn load_or_arm_baseline(
        &self,
        workspace_root: std::path::PathBuf,
    ) -> Option<Arc<DeltaSource>> {
        match self.record.load_delta_baseline().await {
            Ok(Some(bytes)) => {
                match session_delta::from_sidecar_bytes(&bytes, workspace_root.clone()) {
                    Ok(delta) => return delta,
                    Err(e) => {
                        tracing::warn!(
                            session_id = %self.record.id(),
                            error = %e,
                            "unreadable delta-baseline sidecar; arming afresh",
                        );
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    session_id = %self.record.id(),
                    error = %e,
                    "failed to read delta-baseline sidecar; arming afresh",
                );
            }
        }
        let delta = DeltaSource::arm(workspace_root).await;
        // Persist the arm result — a failed arm included, so a restart
        // honors "change detection disabled" instead of re-snapshotting a
        // tree the session may already have modified.
        match session_delta::to_sidecar_bytes(delta.as_ref()) {
            Ok(bytes) => {
                if let Err(e) = self.record.store_delta_baseline(bytes).await {
                    tracing::warn!(
                        session_id = %self.record.id(),
                        error = %e,
                        "failed to persist the delta baseline; a daemon restart will re-arm",
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    session_id = %self.record.id(),
                    error = %e,
                    "unserializable delta baseline; a daemon restart will re-arm",
                );
            }
        }
        delta
    }

    /// Hands back this session's host, launching one if none is running.
    ///
    /// Unlike [`Self::attach`] there is no channel: the host is minted with
    /// nothing bound to it, because the caller wants the *sandbox* — to run a
    /// command inside it — not a terminal. A client that attaches later reuses
    /// this host and resizes its PTY, so the placeholder size is only ever what
    /// an unattached session's shell sees.
    ///
    /// Gated on the same `Active` record status as `attach`, without its
    /// draft-session shortcut: composing a loadout is a client-driven flow, and
    /// an exec request is not the place to start one.
    async fn ensure_host(
        &mut self,
        session_hnd: SessionHandle,
        conn_username: String,
    ) -> Result<session_host::HostHandle, AttachError> {
        {
            let record = self
                .record
                .record()
                .await
                .map_err(AttachError::LoadoutFailed)?;
            if record.status != SessionStatus::Active {
                return Err(AttachError::SessionPending);
            }
            // Attach's refusal, for the same reason: neither the host a
            // later launch left in the slot nor a fresh one would hold the
            // registered box's host-side row.
            if self.host_row_lost(&record).await {
                return Err(AttachError::BoxHostRowEnded);
            }
        }

        let running = match &self.inner {
            SessionInner::Draft { .. } => return Err(AttachError::SessionPending),
            SessionInner::Active {
                host: Some((h, _)), ..
            } if h.is_alive() => Some(h.clone()),
            SessionInner::Active { .. } => None,
        };
        if let Some(host) = running {
            // Same claim as the launch below, for a host this call did not
            // mint: an exec is about to run in this sandbox, so a later
            // attach must not replace the shell out from under it. Without
            // this, a host minted for lifecycle hooks stays `Hooks` through
            // every exec that reuses it, and the first interactive attach
            // would respawn it — killing a command that is still running.
            self.host_origin = HostOrigin::Exec;
            return Ok(host);
        }

        let (_, launched) = self
            .launch_host(
                session_hnd,
                conn_username,
                UNATTACHED_WIN_SIZE,
                session_host::AttachEnv::default(),
                None,
                LaunchPhase::Attached,
                false,
            )
            .await?;

        let host = launched.0.clone();
        let SessionInner::Active { host: slot, .. } = &mut self.inner else {
            unreachable!("ensure_host returns early on a Draft session");
        };
        *slot = Some(launched);
        // Minted for an exec: a command is about to run in this sandbox, so a
        // later attach must not replace it. See [`HostOrigin::Exec`].
        self.host_origin = HostOrigin::Exec;
        Ok(host)
    }

    async fn mint_session_host(
        &mut self,
        session_hnd: SessionHandle,
        conn_username: String,
        channel: Channel<Msg>,
        sz: WinSize,
        attach_env: session_host::AttachEnv,
        session_keys: SessionKeys,
    ) -> Result<(), AttachError> {
        let progress = ChannelProgress::new(channel, self.tracker.clone(), (sz.cols, sz.rows));
        let (channel, launched) = self
            .launch_host(
                session_hnd,
                conn_username,
                sz,
                attach_env,
                Some(progress),
                LaunchPhase::Attached,
                false,
            )
            .await?;
        let channel = channel.expect("progress hands back the channel it was given");

        #[cfg(test)]
        let launched = mint_attach_seam::apply(*self.record.id(), launched).await;

        // Wire the channel to the freshly launched host. A failure here is
        // one of two things: the host died in the window between launch and
        // attach, or it is alive but wedged and its mailbox stayed full past
        // the attach deadline. The first is surfaced as a spawn failure rather
        // than leaving a dead, channel-less host — which is why a host whose
        // loop already ended is never stored. The second must not read as
        // death: it is the same wedged case the re-attach path refuses with
        // `SessionBusy`, and the host is stored before refusing, so a retry
        // reaches it through that path instead of minting a second host over
        // it, and teardown stops it instead of a dropped `JoinHandle`
        // detaching a live loop.
        //
        // The launch already folded this attach's connection facts into the
        // shell's environment, so nothing new is passed here: the host holds
        // them, and an empty map means "no revision", not "no terminal".
        let outcome = match launched
            .0
            .attach(
                channel,
                sz,
                session_host::ConnectionEnv::new(),
                session_keys,
            )
            .await
        {
            Ok(()) => Ok(()),
            // The host's loop ended before the attach could be delivered.
            Err(session_host::HostAttachError::Closed(..)) => {
                return Err(AttachError::SpawnFailed(spawn_failed_error(
                    userns_spawn_hint().as_deref(),
                )));
            }
            // The host is alive but its mailbox stayed full past the attach
            // deadline: the same wedged case the re-attach path refuses with
            // `SessionBusy`, and for the same reason — re-minting would abort
            // a busy-but-healthy shell. The host is still stored below.
            Err(session_host::HostAttachError::Timeout) => Err(AttachError::SessionBusy),
        };
        let SessionInner::Active { host, .. } = &mut self.inner else {
            unreachable!("mint_session_host is only reachable from the Active state");
        };
        // A wedged-but-alive host can reach here via attach's re-mint branch
        // (`session_host.rs` `SendTimeoutError::Timeout`): its loop task is
        // still running. Dropping the replaced `(HostHandle, JoinHandle)`
        // would detach that task, leaking the old sandbox process, pty master,
        // and `NetGuard` for the daemon's lifetime — one leak per attach to the
        // same wedged host. Abort the task being replaced, mirroring
        // `stop_running` (a no-op when the old loop had already exited).
        if let Some((_, task)) = host.replace(launched) {
            task.abort();
        }
        // Minted by an attach: its environment describes the terminal that is
        // here, so nothing may replace it out from under that client.
        self.host_origin = HostOrigin::Interactive;
        outcome
    }

    /// True when this session's composition declares at least one script for
    /// `event`. Gates the headless host launches ([`Self::finalize`]'s and
    /// [`Self::run_detach_hooks`]'s): without it, a transition would pay for
    /// a sandbox no hook is going to use.
    fn has_hooks_for(&self, event: crate::hooks::HookEvent) -> bool {
        let SessionInner::Active {
            composition: Some(c),
            ..
        } = &self.inner
        else {
            return false;
        };
        c.lifecycle_hooks()
            .iter()
            .any(|ph| event.script_of(ph.hook()).is_some())
    }

    /// Runs this session's hooks for `event` headlessly, minting a host
    /// first when none is running.
    ///
    /// The launch is what makes this reliable. A hook runs *inside* the
    /// session, so it needs a process whose namespaces it can join, and
    /// neither teardown transition is guaranteed one: the host slot outlives
    /// the host process, so a session whose shell has exited still holds a
    /// handle to a host that can no longer run anything, and a session that
    /// was never attached may have no host at all. Minting here — the same
    /// launch [`Self::finalize`] does for activation — covers both, and a
    /// session whose shell is still up (the ctrl-w detach, a destroy from a
    /// second terminal) reuses it rather than starting a second one.
    ///
    /// Best effort, and *bounded*: a teardown that cannot run its hooks
    /// still happens, so every failure is logged, none is propagated, and
    /// nothing here may block indefinitely — see [`HOOK_LAUNCH_TIMEOUT`].
    /// Activation is the exception and keeps its own path in
    /// [`Self::finalize`] — a failed activate hook aborts the activation
    /// rather than being logged past.
    ///
    /// Returns the outcomes of the hooks that ran, for a caller that
    /// reports them (destroy does); empty when none could.
    async fn run_hooks_headless(
        &mut self,
        event: crate::hooks::HookEvent,
    ) -> Vec<crate::hooks::HookOutcome> {
        if !self.has_hooks_for(event) {
            return Vec::new();
        }
        // `Attached`, not `Activating`: both transitions only happen once the
        // session is `Active`, so neither has reason to skip the status gate.
        // A session torn down before it activated (an aborted finalize leaves
        // it `Materializing`) is refused here and skips its hooks — teardown
        // for setup that never completed.
        //
        // Timed out rather than simply awaited: this runs on the destroy
        // path, and building a sandbox reaches the filesystem, the package
        // cache, and (for an own-IP session) the network switch. A session
        // must always be destroyable, so a launch that wedges has to cost
        // its hooks rather than the whole teardown.
        match tokio::time::timeout(
            HOOK_LAUNCH_TIMEOUT,
            self.launch_host_for_hooks(LaunchPhase::Attached),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(
                    event = event.as_str(),
                    error = %e,
                    "launching the session to run its hooks failed; skipping them",
                );
                return Vec::new();
            }
            Err(_elapsed) => {
                tracing::warn!(
                    event = event.as_str(),
                    timeout_secs = HOOK_LAUNCH_TIMEOUT.as_secs(),
                    "launching the session to run its hooks timed out; skipping them",
                );
                return Vec::new();
            }
        }
        run_session_hooks(&self.inner, &self.record, event).await
    }

    /// Launch the session host so lifecycle hooks have namespaces to
    /// join, and keep it as the session's host.
    ///
    /// Headless: there is no client channel, no PTY negotiated, and no
    /// forwarded locale — neither the activating RPC nor a departing
    /// binding is an attach. The window size is a placeholder the first
    /// real attach replaces.
    ///
    /// A host that is still *running* (an attach raced the finalize; a
    /// ctrl-w detach left the shell up) is left alone. A dead one is
    /// replaced rather than reused: the slot outlives the process, so a
    /// session whose shell exited still holds a handle to a host that can no
    /// longer run anything — which is exactly the state a detach hook meets
    /// on the shell-exit path. Mirrors [`Self::ensure_host`]'s liveness
    /// check for the same reason.
    async fn launch_host_for_hooks(&mut self, phase: LaunchPhase) -> Result<(), std::io::Error> {
        if matches!(
            &self.inner,
            SessionInner::Active { host: Some((h, _)), .. } if h.is_alive()
        ) {
            return Ok(());
        }
        let session_hnd = self.weak_self.upgrade().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is shutting down; cannot run lifecycle hooks",
            )
        })?;
        let username = self
            .record
            .record()
            .await?
            .username
            .unwrap_or_else(|| "user".to_string());
        let launched = self
            .launch_host(
                session_hnd,
                username,
                WinSize {
                    rows: 24,
                    cols: 80,
                    xpixel: 0,
                    ypixel: 0,
                },
                session_host::AttachEnv::default(),
                None,
                phase,
                // This launch exists only so the hooks have namespaces to
                // join — a hook run, not a session start. See
                // [`Session::launch_host`].
                true,
            )
            .await
            .map_err(|e| {
                std::io::Error::other(format!("launching the session to run its hooks: {e}"))
            })?
            .1;
        let SessionInner::Active { host, .. } = &mut self.inner else {
            unreachable!("a headless hook launch only reaches here from the Active state");
        };
        *host = Some(launched);
        // Minted for hooks, with no terminal to describe: an interactive
        // attach may replace this shell rather than inherit its blank `TERM`.
        // See [`HostOrigin::Hooks`].
        self.host_origin = HostOrigin::Hooks;
        Ok(())
    }

    /// The held [`Composition`], if any — `None` in `Draft` or for an actor
    /// spawned from disk after a daemon restart.
    #[cfg_attr(test, allow(dead_code))]
    fn composition(&self) -> Option<Arc<Composition>> {
        match &self.inner {
            SessionInner::Active { composition, .. } => composition.clone(),
            SessionInner::Draft { .. } => None,
        }
    }

    /// Builds the session launcher used to mint a session host: the real
    /// sandboxed shell in production.
    #[cfg(not(test))]
    async fn session_launcher(
        &mut self,
        session: SessionHandle,
        record: &Record,
        attach_env: session_host::AttachEnv,
        phase: LaunchPhase,
        for_hooks: bool,
    ) -> Result<session_host::SandboxLauncher, AttachError> {
        // R2.1: reject a policy that is incompatible with the network mode
        // (e.g. ingress forwards on a non-`OwnIp` PTask) before launching the
        // host.
        record
            .validate_policy()
            .map_err(AttachError::InvalidPolicy)?;
        let network_mode = record.network;
        // Only an `OwnIp` PTask attaches to the switch, so the policy's relay
        // halves — egress verdict and ingress forwards — are only consumed in
        // that mode. `validate_policy` rejects egress rules only on `NoNet`: a
        // host-address box may carry them (NET-120), and such a box never
        // reaches the relay. Only the ingress half is own-address-only, and
        // `validate_policy` has already rejected it on any other mode.
        //
        // NET-074: the gate enforces the *effective* egress — an absent
        // section on an own-address box is the deny-all section once the
        // default is in force, this daemon's opt-out excepted (NET-077) —
        // while the record keeps the declaration untouched for the strict
        // `GetSessionPolicy` reply.
        let policy = effective_session_policy(
            &record.policy,
            record.network,
            sessions::EGRESS_DEFAULT_PHASE,
            self.deny_all_opt_out,
        );
        // One publication set for the spawn this launch is about to run:
        // the runtime expose path reads it in this actor, and the listen
        // plan the launcher gathers shares it with the watcher the host it
        // launches starts — so the box's two runtime publishing surfaces
        // never bind one port twice, whichever reaches the switch first.
        // Built here, per launch, so a respawn starts from an empty set and
        // nothing a dead spawn published can answer for its successor.
        self.publications = Default::default();
        Ok(session_host::SandboxLauncher {
            ctx: match phase {
                LaunchPhase::Attached => self.context(true).await,
                // The activation launch runs inside `finalize`, before the
                // record is promoted, so the status gate in `context` would
                // reject it — see [`LaunchPhase::Activating`]. Everything
                // that gate protects has already been established by the
                // time finalize gets here: the session is composed (checked
                // before any of this runs) and its patches are materialized
                // into the home dir.
                LaunchPhase::Activating => self.build_context(true).await,
            }
            .map_err(AttachError::ContextCreationFailed)?,
            attach_env,
            network_mode,
            net_switch: Arc::clone(&self.net_switch),
            policy,
            // The attach reports the lease through this, so the box's
            // `<name>.min.internal` proxy route exists exactly while the box
            // does (NET-001).
            // It carries the box's runtime-publish cell too, so the spawn's
            // guard unbinds those forwards with its declared ones (NET-044).
            own_address: Some(
                crate::net::provider::OwnAddressReporter::new(
                    Arc::clone(&self.hostnames),
                    record.id,
                )
                .with_runtime_ingress(self.live_ingress.clone()),
            ),
            // The addresses the VM host daemon handed this box's registration
            // (T66), persisted on the record: the `OwnIp` attach reuses the
            // handed switch address instead of drawing one the host-side row
            // would not match — including on a re-attach after a restart,
            // where the record is the only thing that still knows it.
            box_addresses: record.box_addresses,
            composition: self.composition(),
            // A weak handle so in-sandbox `min build` can drive session
            // side-ops without keeping the actor alive past teardown.
            session: session.downgrade(),
            // What this launch is for; see [`Session::launch_host`].
            for_hooks,
            // The classifier tree the privileged step installs natively and
            // the guest's own boot mounts; see the field's doc.
            classifier_root: std::path::PathBuf::from(sandbox2::classifier::TREE_ROOT),
            // The mount table the launch's classifier facts answer over is
            // the daemon's own, read live on every launch; see the field's
            // doc.
            classifier_mountinfo: None,
            // The spawn's publication set, shared with the listen plan the
            // launch gathers; see the assignment above.
            publications: self.publications.clone(),
            // Where the listen plan's watcher audits the listens it
            // publishes: the log this actor audits its exposes in (NET-046).
            state_dir: self
                .minimal_state_dir
                .as_utf8_path()
                .as_std_path()
                .to_path_buf(),
        })
    }

    /// Under test, swap in a mock launcher that runs a plain host process wired
    /// to the pty, exercising the session-host runtime without building a real
    /// sandbox (which needs packages unavailable in the unit-test tempdir).
    ///
    /// Kept separate from the production launcher: the two return *different*
    /// launcher types (`SandboxLauncher` vs `MockLauncher`), each with its own
    /// `SessionProcess`/`SessionGuard` associated types, and `SessionLauncher`
    /// is not object-safe — merging them would force a boxed/dyn launcher
    /// through the production spawn path.
    #[cfg(test)]
    async fn session_launcher(
        &mut self,
        _session: SessionHandle,
        record: &Record,
        _attach_env: session_host::AttachEnv,
        _phase: LaunchPhase,
        _for_hooks: bool,
    ) -> Result<session_host::MockLauncher, AttachError> {
        // Mirror the production R2.1 gate so test launches reject a
        // policy/network-mode mismatch the same way production does.
        record
            .validate_policy()
            .map_err(AttachError::InvalidPolicy)?;
        // One publication set per launch, built the way the production
        // launcher builds one, so a test's runtime exposes and the watcher
        // its launch carries read the same set the way the real box's two
        // surfaces do.
        self.publications = Default::default();
        // Mirror the production classifier half too, as the placement's
        // outcome alone: a mock launch records what its own placement would
        // — `per_box` when the fact's cause says this host has the step's
        // tree to place a leaf in (the same inference the reads make over a
        // launch that cannot tell them, `fact_places_a_leaf`), `none` when
        // it does not — over the fact a test's injected reading sets, so
        // the launches a test drives record each box's own outcome over the
        // same fact the real launcher's per-launch read produces. The mock
        // has no sandbox, so it models the placement's outcome, not the
        // placement: which box a leaf goes to, and the mapping from a
        // placement to the state it leaves the box in, are the production
        // launcher's, pinned in session_host's launch proofs. A session
        // that is not host-address keeps the plain mock — its verdict is
        // decided on address leases, never on the host's cgroup tree, so
        // there is no per-box outcome for its launches to record.
        let mut launcher = if record.network == sessions::NetworkMode::HostNet {
            let fact = crate::session_host::host_ip_enforcement_fact();
            let placement = if crate::session_host::fact_places_a_leaf(fact.cause) {
                minimald_rpc::HostIpEnforcement::PerBox
            } else {
                minimald_rpc::HostIpEnforcement::None
            };
            session_host::MockLauncher::with_host_ip_enforcement(placement)
        } else {
            session_host::MockLauncher::default()
        };
        // A listen plan a test seeded ([`listen_plan_seam`]) rides the
        // mock's `Launched` the way the launch's own gathered plan rides a
        // real one — and a launch a test seeded no plan for starts no
        // watcher at all, the way a launch that could gather none does.
        if let Some(seeded) = listen_plan_seam::take(record.id) {
            launcher = launcher.and_listen_plan(crate::net::listeners::ListenPlan::new(
                record.name.clone().unwrap_or_else(|| record.id.to_string()),
                seeded.lease,
                seeded.published,
                seeded.control,
                seeded.gate,
                self.publications.clone(),
                self.minimal_state_dir
                    .as_utf8_path()
                    .as_std_path()
                    .to_path_buf(),
                Some(Arc::clone(&self.hostnames)),
                record.id,
            ));
            // The set this launch is running on, handed back so a test can
            // contend with its two real surfaces over the real port — a
            // reservation held in it is the reservation the actor's own
            // publish would hold.
            listen_plan_seam::hand_back(record.id, self.publications.clone());
        }
        // What the launch's own-address attach would read as the box's
        // published address (NET-010), read through the reporter the
        // production launcher hands its attach, at the moment of the launch:
        // the mock attaches nothing, so this is how a test sees whether a
        // launch found the box's publish already standing (#2070).
        #[cfg(target_os = "linux")]
        if record.network == sessions::NetworkMode::OwnIp {
            launch_publish_seam::observe(
                record.id,
                crate::net::provider::OwnAddressReporter::new(
                    Arc::clone(&self.hostnames),
                    record.id,
                )
                .published_address(),
            );
        }
        // A session whose launch-record write a test fails also carries
        // the guard that test watches, so the box's teardown is
        // observable after the launch kills it.
        Ok(match launch_record_seam::teardown_guard(record.id) {
            Some(guard) => launcher.and_net_guard(guard),
            None => launcher,
        })
    }

    /// Return this session's workspace-rooted [`mctx::Context`].
    ///
    /// This is NOT cached to enable session execution to change as the
    /// `minimal.toml` file changes.
    ///
    /// Gated on the same lifecycle status as [`Session::attach`]:
    /// the on-disk record must be `Active`. `SessionInner::Active`
    /// alone doesn't distinguish `Materializing` (composition done,
    /// patches not yet uploaded and not yet materialized into the
    /// sandbox home) from `Active` (fully ready). Building a
    /// context and running a task against a `Materializing`
    /// session would execute against an unpopulated home dir —
    /// the exact lifecycle escape the `Materializing` state was
    /// added to prevent.
    ///
    /// The one caller that legitimately runs before the promotion —
    /// [`Session::finalize`]'s activation-hook launch — reaches
    /// [`Self::build_context`] directly instead, via
    /// [`LaunchPhase::Activating`]. It materializes the home dir first, so
    /// it satisfies the invariant this gate protects without being able to
    /// satisfy the gate itself.
    async fn context(&mut self, scaffold_if_missing: bool) -> Result<mctx::Context, String> {
        if matches!(&self.inner, SessionInner::Draft { .. }) {
            return Err("session is pending composition".to_string());
        }
        let record = self
            .record
            .record()
            .await
            .map_err(|e| format!("reading session record: {e}"))?;
        if record.status != SessionStatus::Active {
            return Err(format!(
                "session isn't attachable yet (status is {:?}, need Active — \
             finish the activation first)",
                record.status,
            ));
        }

        let ctx = self.build_context(scaffold_if_missing).await?;
        // NET-155: every context the box hands out places the package builds
        // it starts in the box's leaf while the box has one, so a task run,
        // a check or a launch's builds follow the box's egress verdict. The
        // lookup does not refuse here: a relaunch asks for this context
        // before its launch creates the leaf again, and the launch then
        // places the env's builds in that leaf itself (`Env::build`). The
        // build and materialize side operations refuse a placed box whose
        // leaf is gone (`build_placement`).
        let box_id = record.id.to_string();
        let box_name = record.name.clone().unwrap_or_else(|| box_id.clone());
        let leaf = box_build_leaf(
            std::path::Path::new(sandbox2::classifier::TREE_ROOT),
            &box_id,
            &box_name,
            false,
        )?;
        // An own-address box has no leaf: `build_context` gave its context
        // the box's own network instead.
        Ok(match leaf {
            Some(leaf) => ctx.with_classifier_leaf(leaf),
            None => ctx,
        })
    }

    /// The mctx [`Config`] rooted at this session's workspace, shared by the
    /// scaffold and context-construction paths so both see one session.
    ///
    /// [`Config`]: mctx::Config
    fn workspace_config(&self, wsp: &DaemonAbsPath) -> Result<mctx::Config, String> {
        ConfigBuilder::new()
            .with_repo_dir(wsp.as_utf8_path())
            .with_cache_dir(self.minimal_cache_dir.as_utf8_path())
            .with_state_dir(self.minimal_state_dir.as_utf8_path())
            // Every context this session builds reports into its operation tree.
            // The host-mint path renders that tree onto the SSH channel; the
            // task-exec path (via `MakeContext`) also feeds it, so task builds
            // surface on the same tracker even though only a mint renders it.
            .with_operation_tracker(self.tracker.clone())
            .with_daemon_id(self.daemon_ctx.daemon_id().unwrap()) // always set under minimald
            // The session's links are judged as the daemon judges every session's.
            .with_box_local_links(self.daemon_ctx.config().box_local_links())
            .build()
            .map_err(|e| mctx::Error::from(e).to_string())
    }

    /// TEMPORARY: write a default shell-stack `minimal.toml` into the
    /// session's workspace if it has none, so [`mctx::Context::new`] can
    /// succeed and the session gets a usable set of packages. A workspace
    /// that already holds an uploaded `minimal.toml` is left alone.
    ///
    /// Runs from [`Self::configure_loadout`], ahead of the composition that
    /// decides the launcher's packages; [`Self::build_context`] repeats it as
    /// an idempotent backstop for sessions brought up from disk.
    fn scaffold_mfile_if_missing(&self, wsp: &DaemonAbsPath) -> Result<(), String> {
        // Looked up beneath the workspace only: the box controls it, so a
        // look-up by plain path would follow a link there out of it
        // (inbox#1258).
        match mfile::File::from_dir_within(wsp.as_utf8_path()) {
            Ok(_) => Ok(()), // it exists
            Err(mfile::Error::NotFound) => {
                let (toml_path, content) = self.default_mfile_plan(wsp)?;
                write_default_mfile(wsp.as_utf8_path().as_std_path(), &toml_path, content)
            }
            // A file is there and the read refused it: no scaffold. The
            // compose reads it again and reports the refusal.
            Err(_) => Ok(()),
        }
    }

    /// The default `minimal.toml` [`Self::scaffold_mfile_if_missing`] writes.
    ///
    /// Production: `op::InitProject` detects the workspace's stack against the
    /// default package repo, whose branch head it resolves over the network.
    ///
    /// Under `test`/`test-support`: stand in for that network round-trip. Tests
    /// run offline, and what they need from the scaffold is that it lands before
    /// the composition — not what stack detection would have picked. The two
    /// packages are what `op::InitProject` falls back to when nothing matches.
    fn default_mfile_plan(
        &self,
        wsp: &DaemonAbsPath,
    ) -> Result<(std::path::PathBuf, String), String> {
        #[cfg(any(test, feature = "test-support"))]
        {
            Ok((
                wsp.as_utf8_path()
                    .join(mfile::MFILE_NAME)
                    .into_std_path_buf(),
                "[session]\npackages = [\"base\", \"vim\"]\n".to_string(),
            ))
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            let config = self.workspace_config(wsp)?;

            use op::ProjectOp as _;
            let root = wsp.as_utf8_path().as_std_path().to_path_buf();
            let mut env =
                mctx::ProjectSetup::for_init_within(config, root).map_err(|e| e.to_string())?;
            let plan = op::InitProject.run(&mut env).map_err(|e| e.to_string())?;

            Ok((plan.toml_path, plan.content))
        }
    }

    /// Do the actual context construction: run [`mctx::Context::new`] against
    /// a session-rooted [`Config`]. Called at most once per actor lifetime by
    /// [`Self::context`].
    ///
    /// The workspace mfile it parses is either the client's uploaded one or
    /// the default [`Self::configure_loadout`] scaffolded. The scaffold is
    /// repeated here as a backstop — it early-returns when the mfile exists,
    /// so it only fires for a session whose compose predates it.
    ///
    /// [`Config`]: mctx::Config
    async fn build_context(&self, scaffold_if_missing: bool) -> Result<mctx::Context, String> {
        let wsp = self.record.object().await.unwrap().workspace_path();
        if scaffold_if_missing {
            // Fenced: the scaffold updates the default package checkout,
            // whose checkouts cache lock may block for up to the lock
            // timeout, and that wait must not park a tokio worker.
            // Flavor-guarded because `block_in_place` panics on a
            // current-thread runtime.
            let scaffold = || self.scaffold_mfile_if_missing(&wsp);
            match tokio::runtime::Handle::current().runtime_flavor() {
                tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(scaffold),
                _ => scaffold(),
            }?;
        }
        // inbox#1245: the box controls everything under its workspace, so a
        // read of its minimal.toml, here and on every reload, and an edit of
        // it (`min add` in the box) must not follow a link there to a file
        // outside the workspace.
        let root = wsp.as_utf8_path().as_std_path().to_path_buf();
        let mut ctx = mctx::Context::new_with_strategy(
            self.workspace_config(&wsp)?,
            mctx::MFileSearchStrategy::Within(root.clone()),
        )
        .map_err(|e| e.to_string())?;
        ctx.confine_mfile_edits_to(root);
        // NET-155: an own-address box has no classifier leaf. Every package
        // build its context starts, the activation launch's among them,
        // attaches to a network of the box's own, under the box's egress
        // rules. A box with no network has none to give them.
        let record = self
            .record
            .record()
            .await
            .map_err(|e| format!("reading session record: {e}"))?;
        Ok(
            match box_build_network(&record, &self.net_switch, self.deny_all_opt_out) {
                Some(network) => ctx.with_box_network(network),
                None => ctx,
            },
        )
    }

    /// Refuse a composition that names a package the session's graph does
    /// not declare, naming each such package and who declared it (the
    /// project or a loadout).
    ///
    /// Resolves names only, through the lookup the launch uses
    /// ([`crate::env::session_package`]): nothing is built, and the graph is
    /// dropped here, since the launch evaluates its own. A context or graph
    /// that cannot be evaluated at all (an upstream that does not resolve)
    /// is not judged here; the launch reports it, as it did before this
    /// check existed — and so is one that does not resolve within
    /// [`PACKAGE_CHECK_DEADLINE`]: the daemon bounds the work the check
    /// adds to the `FinalizeSession` round-trip itself, because the
    /// round-trip's other deadline is the client's, and its expiry does not
    /// cancel the daemon-side finalize. An expired check steps aside,
    /// warned, and the launch resolves the names at first exec, as it
    /// always has.
    ///
    /// Returns `Ok(true)` when the check stepped aside (expired deadline,
    /// no session context, or no package graph) so the client can warn the
    /// operator; `Ok(false)` when it ran to a verdict (nothing unknown, or
    /// an unknown package refused via `Err`).
    async fn check_composed_packages(&self, comp: &Composition) -> Result<bool, std::io::Error> {
        if comp.packages().is_empty() {
            return Ok(false);
        }
        let checked: Result<Result<bool, std::io::Error>, _> =
            tokio::time::timeout(self.package_check_deadline, async {
                let ctx = match self.build_context(true).await {
                    Ok(ctx) => ctx,
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            "package check skipped at finalize: no session context"
                        );
                        return Ok(true);
                    }
                };
                // CPU-heavy (nickel evaluation), so on the blocking pool, as the
                // launch runs it.
                let graph = tokio::task::spawn_blocking(move || {
                    let mut ctx = ctx;
                    ctx.graph_from_all_packages().map_err(|e| e.to_string())
                })
                .await
                .map_err(std::io::Error::other)?;
                let graph = match graph {
                    Ok(graph) => graph,
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            "package check skipped at finalize: no package graph"
                        );
                        return Ok(true);
                    }
                };
                let unknown: Vec<String> = comp
                    .packages()
                    .iter()
                    .filter_map(|p| {
                        crate::env::session_package(&graph, p.package())
                            .err()
                            .map(|e| {
                                format!(
                                    "{e} (declared by {})",
                                    sessions::core::source::Provenanced::source(p)
                                )
                            })
                    })
                    .collect();
                if unknown.is_empty() {
                    return Ok(false);
                }
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{}; the session was not activated", unknown.join("; ")),
                ))
            })
            .await;
        match checked {
            Ok(result) => result,
            Err(_expired) => {
                // Stepping aside, not failing: a graph this slow is one the
                // launch tolerates — it evaluates its own, unbounded, at
                // first exec — so the check tolerates it too. The evaluation
                // the timeout detached keeps running on the blocking pool and
                // warms the cache that launch reads.
                tracing::warn!(
                    deadline = ?self.package_check_deadline,
                    "package check skipped at finalize: the session graph did not \
                     resolve within its deadline; unknown package names will surface \
                     at first exec, as before this check existed",
                );
                Ok(true)
            }
        }
    }

    async fn paths(&self) -> SessionPaths {
        let obj = self.record.object().await.unwrap();

        SessionPaths {
            working: obj.workspace_path(),
            cache: obj.cache_path(),
            home: obj.home_path(),
            patches: obj.patches_path(),
            hooks: obj.hooks_path(),
        }
    }
}

/// The handle to the session.
#[derive(Debug, Clone)]
pub struct SessionHandle(mpsc::Sender<SessionMessage>);

impl SessionHandle {
    /// Returns a non-owning handle to this session.
    #[must_use]
    pub fn downgrade(&self) -> WeakSessionHandle {
        WeakSessionHandle(self.0.downgrade())
    }

    /// The session's composition, if it has one. See
    /// [`SessionMessage::GetComposition`].
    pub async fn composition(&self) -> Result<Option<Arc<Composition>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(SessionMessage::GetComposition(send)).await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Handle to the per-session patches-upload lock, owned by the session
    /// actor.
    ///
    /// Workspace patches are accumulated in a fixed per-session directory,
    /// so this lock is used to serialize `WorkspacePatchesTarZst` RPCs so
    /// they dont race and stomp each other.
    pub async fn patches_upload_lock(&self) -> Result<Arc<Mutex<()>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::GetPatchesUploadLock(send))
            .await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Handle to the per-session hook-scripts-upload lock, owned by the
    /// session actor. Serializes `WorkspaceHookScriptsTarZst` RPCs the
    /// same way [`Self::patches_upload_lock`] serializes patch uploads.
    pub async fn hook_scripts_upload_lock(&self) -> Result<Arc<Mutex<()>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::GetHookScriptsUploadLock(send))
            .await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Marks one `WorkspaceFilesTarZst` upload into the session as started
    /// (true) or finished (false); every accepted `true` must be paired with
    /// exactly one `false`. The reply is awaited — the actor's ack fires
    /// once the change is applied, so a `true` returns only once an attach
    /// racing the upload will see it. A dead actor maps to `NotConnected`;
    /// a `true` into a session that is no longer unconfigured maps to
    /// `PermissionDenied` and marks nothing.
    pub async fn set_workspace_upload_in_flight(
        &self,
        in_flight: bool,
    ) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::SetWorkspaceUploadInFlight(in_flight, send))
            .await;
        match recv.await {
            Ok(true) => Ok(()),
            Ok(false) => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "session is already configured; a workspace upload is accepted \
                 only while the session is being created",
            )),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            )),
        }
    }

    /// The `false` half of [`Self::set_workspace_upload_in_flight`] for a
    /// caller that cannot await, such as a `Drop`. The message is enqueued
    /// synchronously when the mailbox has room, so it is ordered ahead of
    /// anything sent after this returns; a full mailbox hands it to a
    /// detached task instead. A dead actor needs no clear and is ignored.
    pub fn end_workspace_upload_detached(&self) {
        let (send, _) = oneshot::channel();
        let msg = SessionMessage::SetWorkspaceUploadInFlight(false, send);
        if let Err(mpsc::error::TrySendError::Full(msg)) = self.0.try_send(msg)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let sender = self.0.clone();
            runtime.spawn(async move {
                let _ = sender.send(msg).await;
            });
        }
    }

    /// Kicks off a background package build as a session side-op, returning the
    /// receiver end of the build's event stream. Events flow until the build
    /// finishes (success or cancellation), at which point the channel closes.
    /// A `Draft` session is refused with `InvalidInput`; a dead actor maps to
    /// `NotConnected`.
    pub async fn start_build(
        &self,
        rebuild: bool,
        pkgs: Vec<String>,
    ) -> Result<mpsc::Receiver<BuildUpdate>, std::io::Error> {
        let (reply, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::StartBuild {
                rebuild,
                pkgs,
                reply,
            })
            .await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })?
    }

    /// Kicks off a background check run as a session side-op, returning the
    /// receiver end of the run's result stream. Results flow until the run
    /// finishes (completion, failure, or cancellation), at which point the
    /// channel closes. A `Draft` session is refused with `InvalidInput`; a dead
    /// actor maps to `NotConnected`.
    pub(crate) async fn start_check(
        &self,
        opts: CheckOpts,
    ) -> Result<mpsc::Receiver<CheckUpdate>, std::io::Error> {
        let (reply, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::StartCheck { opts, reply })
            .await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })?
    }

    /// Kicks off a background materialize run as a session side-op, returning
    /// the receiver end of the run's stream. An unknown output name is refused
    /// with `NotFound`; a `Draft` session with `InvalidInput`; a dead actor
    /// maps to `NotConnected`.
    pub async fn start_materialize(
        &self,
        opts: MaterializeOpts,
    ) -> Result<mpsc::Receiver<MaterializeUpdate>, std::io::Error> {
        let (reply, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::StartMaterialize { opts, reply })
            .await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })?
    }

    /// Returns paths on the daemon backing various internals of the session.
    /// A dead actor (self-terminated abort/failed-verdict/create-failure, or
    /// mid-teardown) maps to `NotConnected` — callers race actor death.
    pub async fn paths(&self) -> Result<SessionPaths, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::GetPaths(send)).await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }
    /// Returns the host attributes of the running session, if any. A dead
    /// actor (self-terminated or mid-teardown) reads as `None` rather than a
    /// panic — the manager polls this while actors come and go.
    pub async fn get_attrs(&self) -> Option<HostAttrs> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::GetHostAttrs(send)).await;
        recv.await.ok().flatten()
    }

    /// Returns the workspace's at-risk report (what a destroy would lose),
    /// or `Unavailable` when it cannot be computed — no running host, no
    /// baseline, failed bounded computation, or a dead actor. Never an
    /// error: the destroy confirm renders with or without the listing.
    pub async fn workspace_at_risk(&self) -> minimald_rpc::SessionDeltaResponse {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::GetWorkspaceDelta(send)).await;
        recv.await
            .unwrap_or(minimald_rpc::SessionDeltaResponse::Unavailable)
    }
    /// Returns a snapshot of the running session's terminal screen, if any.
    /// Same dead-actor semantics as [`Self::get_attrs`].
    pub async fn get_screen(&self) -> Option<minimald_rpc::ScreenSnapshot> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::GetHostScreen(send)).await;
        recv.await.ok().flatten()
    }

    /// Runs this session's `on_detach` hooks, awaiting them so a departing
    /// binding doesn't race its own teardown. A dead actor means there is
    /// no session to run them against, which is not an error worth raising
    /// on a path whose whole job is leaving.
    pub async fn run_detach_hooks(&self) {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::RunDetachHooks(send)).await;
        let _ = recv.await;
    }

    /// Returns a minimal context initialized on this sessions' worktree.
    pub async fn context(&self) -> Result<mctx::Context, String> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::MakeContext(send)).await;
        recv.await
            .unwrap_or_else(|_| Err("session actor is gone".to_string()))
    }

    /// The spec hash of every package this session's project needs: its tasks,
    /// its stack, and its `[session]` block.
    ///
    /// Resolved through this session's own workspace context, so the answer
    /// reflects the `minimal.toml` currently in its worktree. Spec hashes
    /// rather than `BuildSpecRef`s because a ref only means something against
    /// the graph it was resolved in — see [`mctx::Context::needed_packages`].
    ///
    /// Runs off the actor: the resolve is nickel evaluation plus a graph
    /// build, which has no business sitting in the session's mainloop, so it
    /// goes to the blocking pool like every other graph build in the daemon.
    pub async fn needed_packages(&self) -> Result<HashSet<SpecHash>, String> {
        let mut ctx = self.context().await?;
        // `mctx::Error` isn't `Send` (it carries nickel-language types), so it
        // is rendered to a string inside the task.
        tokio::task::spawn_blocking(move || ctx.needed_packages().map_err(|e| e.to_string()))
            .await
            .map_err(|e| format!("resolving needed packages: {e}"))?
    }

    /// Returns the session record currently held by the live session actor
    /// (the in-memory copy, not the on-disk record). Used by the task-exec path
    /// to read the session's network mode, and by tests to assert propagation.
    /// A dead actor maps to `NotConnected`.
    pub(crate) async fn record(&self) -> Result<Record, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::GetRecord(send)).await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// The daemon's shared gvproxy switch, for the task path's network
    /// provider. A dead actor maps to `NotConnected`.
    pub(crate) async fn net_switch(
        &self,
    ) -> Result<Arc<Mutex<crate::net::SwitchClient>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::GetNetSwitch(send)).await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Publishes `port` for this box at runtime (NET-043) — the request the
    /// in-box `min net expose` sends, decided against the box's
    /// `dynamic_ingress` setting. Answers with the published mapping, or the
    /// typed reason the request was refused. A dead actor is its own typed
    /// failure — `ActorGone`, not `Publish` — because it never reached the
    /// bind: the box that would own the mapping is gone, so no publish was
    /// attempted and none could be reported as failed.
    pub(crate) async fn expose_dynamic(
        &self,
        port: u16,
    ) -> Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; the recv below reports that"
        )]
        let _ = self
            .0
            .send(SessionMessage::ExposeDynamic { port, reply: send })
            .await;
        match recv.await {
            Ok(reply) => reply,
            Err(_) => Err(crate::net::policy::ExposeFailure::ActorGone { port }),
        }
    }

    /// Tells the session's actor it took a shared-address port over
    /// (NET-129), so it binds the port's forward if its box is running. Not
    /// answered: a box that is gone, stopped or no longer the holder binds
    /// nothing, and the port is bound at the holder's next attach.
    #[cfg(target_os = "linux")]
    pub(crate) async fn bind_handed_port(&self, address: std::net::Ipv4Addr, port: u16) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "an actor that is gone has no box to bind the port for"
        )]
        let _ = self
            .0
            .send(SessionMessage::BindHandedPort { address, port })
            .await;
    }

    /// Tells the session's actor its publish moved from `from` to `to`
    /// (#2748), so it binds `ports`, the declared ports it holds at `to`,
    /// unbinds their forwards at `from`, and moves the forwards its
    /// `min net expose` bound at `from`, if its box is running. Not
    /// answered: a box that is gone or stopped has no forward to move.
    #[cfg(target_os = "linux")]
    pub(crate) async fn publish_moved(
        &self,
        from: std::net::Ipv4Addr,
        to: std::net::Ipv4Addr,
        ports: Vec<u16>,
    ) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "an actor that is gone has no box to move the forwards for"
        )]
        let _ = self
            .0
            .send(SessionMessage::PublishMoved { from, to, ports })
            .await;
    }

    /// Continues a parked runtime port-publish ask (NET-045) with the attached
    /// human's answer, or its absence — sent by the task
    /// [`Session::route_ask`] spawned, never by the actor itself. Keyed by the
    /// ask's [`AskId`] so the answer reaches the ask it answers. Best-effort
    /// by shape: a session that has already stopped has answered its asks
    /// fail-closed, so a message that does not land is the normal end of a
    /// late answer, not a loss.
    pub(crate) async fn ask_answered(&self, id: AskId, port: u16, answer: impl Into<AskEnd>) {
        let answer = answer.into();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the session may already be gone; its asks were answered fail-closed then"
        )]
        let _ = self
            .0
            .send(SessionMessage::AskAnswered { id, port, answer })
            .await;
    }

    /// Test-only: the ids of the runtime port-publish asks still parked on a
    /// human (NET-045), in route order, paired with their ports. Lets a test
    /// answer a specific ask through [`Self::ask_answered`] — the same path
    /// the routed task's answer takes — without guessing which park it
    /// reached.
    #[cfg(test)]
    pub(crate) async fn pending_ask_ids(&self) -> Vec<(AskId, u16)> {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; an empty peek is the honest answer then"
        )]
        let _ = self.0.send(SessionMessage::PeekPendingAsks(send)).await;
        // A dead actor has no asks parked, and `Vec`'s default says exactly
        // that — which is also the truth about a session that stopped, since
        // `stop_running` answered them all fail-closed first.
        recv.await.unwrap_or_default()
    }

    /// Test-only: clones of the box's shared runtime ingress cell and
    /// publication set (see [`SessionMessage::PeekIngressCells`]). `None` once
    /// the actor is gone.
    #[cfg(test)]
    pub(crate) async fn ingress_cells(
        &self,
    ) -> Option<(
        crate::net::provider::RuntimeIngress,
        crate::net::listeners::BoxPublications,
    )> {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; the recv below reports that"
        )]
        let _ = self.0.send(SessionMessage::PeekIngressCells(send)).await;
        recv.await.ok()
    }

    /// The live dynamic-ingress mappings this box published at runtime
    /// (NET-044) — the rows `min session policy` lists. Empty for a box that
    /// published none. A dead actor maps to `NotConnected`.
    pub(crate) async fn live_ingress(&self) -> Result<LiveIngressRows, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; the recv below reports that"
        )]
        let _ = self.0.send(SessionMessage::LiveIngress(send)).await;
        #[expect(
            clippy::map_err_ignore,
            reason = "a closed oneshot carries no cause beyond the actor being gone"
        )]
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Whether this daemon opted out of the deny-all egress default
    /// (NET-077), for the task path's effective-egress resolution. A dead
    /// actor maps to `NotConnected`.
    pub(crate) async fn deny_all_opt_out(&self) -> Result<bool, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; the recv below reports that"
        )]
        let _ = self.0.send(SessionMessage::GetDenyAllOptOut(send)).await;
        #[expect(
            clippy::map_err_ignore,
            reason = "a closed oneshot carries no cause beyond the actor being gone"
        )]
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Configure the session's loadout from the client's wire contribution:
    /// `Ok(None)` means the composition finalized and the session is now
    /// `Active`; `Ok(Some(response))` means the client must gate the returned
    /// items and come back with a verdict. `AlreadyExists` if the loadout is
    /// already configured; a dead actor maps to `NotConnected`.
    pub(crate) async fn configure_loadout(
        &self,
        contribution: WireContribution,
    ) -> Result<Option<ContributionResponse>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::ConfigureLoadout(contribution, send))
            .await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    /// Submit the client's contribution verdict against a `Draft` session.
    /// On success the actor promotes its record from `Pending` to
    /// `Materializing` and replies with [`SessionStep::Materialized`]; the
    /// client still has to upload patches and call `FinalizeSession`
    /// before the session becomes attachable. Structured failures
    /// (wrong state, an unresumable verdict) come back as
    /// [`SessionStep::Fault`]. A dead actor maps to `NotConnected`
    /// (the caller reads it as unknown-session).
    pub(crate) async fn submit_verdict(
        &self,
        verdict: ContributionVerdict,
    ) -> Result<SessionStep, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::SubmitVerdict(Box::new((verdict, send))))
            .await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    /// Promote a `Materializing` session to `Active`, gating on the
    /// patches-ready marker having been written by a completed
    /// `WorkspacePatchesTarZst` upload. Idempotent on already-Active
    /// sessions. See [`Session::finalize`] for the state-machine
    /// contract.
    pub(crate) async fn finalize(
        &self,
    ) -> Result<minimald_rpc::FinalizeSessionResponse, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::Finalize(send)).await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    /// Abort a `Draft` session: the actor deletes its on-disk record and
    /// stops. `InvalidInput` if the session is `Active` (use destroy);
    /// a dead actor maps to `NotConnected`.
    pub(crate) async fn abort(&self) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::Abort(send)).await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    /// Whether this session blocks an unforced daemon shutdown: awaiting a
    /// contribution verdict mid create flow, or hosting a live shell. A dead
    /// actor is not busy.
    pub(crate) async fn is_busy(&self) -> bool {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::IsBusy(send)).await;
        recv.await.unwrap_or(false)
    }

    /// Test-only: turn on the finalize package check for this session,
    /// bounded by `deadline` (see [`SessionMessage::CheckPackagesAtFinalize`]
    /// and [`PACKAGE_CHECK_DEADLINE`]).
    #[cfg(test)]
    pub(crate) async fn check_packages_at_finalize(&self, deadline: std::time::Duration) {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a dead actor fails the recv below"
        )]
        let _ = self
            .0
            .send(SessionMessage::CheckPackagesAtFinalize(deadline, send))
            .await;
        recv.await.expect("the session actor should ack the switch");
    }

    /// Test-only peek at the actor's held [`Composition`]. Bumps the
    /// refcount rather than moving it, so the caller can assert on contents
    /// without disturbing the lifecycle.
    #[cfg(test)]
    pub(crate) async fn peek_composition(&self) -> Option<Arc<Composition>> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(SessionMessage::PeekComposition(send)).await;
        recv.await.ok().flatten()
    }

    /// Renames the session: the actor persists the new name through its
    /// record handle (name collision → `AlreadyExists`) and relinks its PTask
    /// hostname. A dead actor maps to `NotConnected`.
    pub(crate) async fn rename(&self, new_name: String) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::Rename(new_name, send)).await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    /// Shutdown-stop: kills the host (if any), withdraws the hostname, and
    /// stops the actor — the on-disk record is kept. A dead actor is already
    /// stopped, so send/recv failures read as success.
    pub(crate) async fn stop(&self) {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::Stop(send)).await;
        // If the actor died before acking, it is stopped all the same.
        let _ = recv.await;
    }

    /// Tears down the session: kills its host (if any), waits for teardown,
    /// deletes the on-disk record, and stops the actor. The handle is dead
    /// once this returns. A dead actor reads as `Ok` — whatever terminated it
    /// already ran its teardown.
    ///
    /// On success, returns one line per `on_destroy` hook that failed.
    pub(crate) async fn destroy(&self) -> Result<Vec<String>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.0.send(SessionMessage::Destroy(send)).await;
        recv.await.unwrap_or(Ok(Vec::new()))
    }

    /// This session's host, launching one with nothing bound to it if the
    /// session has none running.
    ///
    /// For callers that need the session's *sandbox* rather than its terminal —
    /// an SSH exec request runs its command inside the sandbox, which means the
    /// session process whose namespaces it joins has to exist.
    ///
    /// # Errors
    ///
    /// [`AttachError::SessionPending`] on a session that is not yet `Active`,
    /// and [`AttachError::SpawnFailed`] if the host cannot be launched or the
    /// session actor is gone.
    pub async fn ensure_host(
        &self,
        conn_username: String,
    ) -> Result<session_host::HostHandle, AttachError> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::EnsureHost(
                send,
                self.clone(),
                conn_username,
            ))
            .await;
        match recv.await {
            Ok(result) => result,
            Err(_) => Err(AttachError::SpawnFailed(std::io::Error::other(
                "session actor terminated before the host could be launched",
            ))),
        }
    }

    /// Registers a forward relay with the session it forwards for, so the
    /// session aborts it at teardown.
    ///
    /// Best-effort by design: a send error means the session actor is
    /// already gone, in which case the relay is about to learn the same
    /// thing its client does — there is no session to outlive. The
    /// connection layer ignores the outcome.
    pub async fn track_forward(&self, forward: tokio::task::AbortHandle) {
        // Ignore send errors - a session that is gone has nothing left to
        // track, and the forward ends with it.
        let _ = self.0.send(SessionMessage::TrackForward(forward)).await;
    }

    /// `attacher` is the attaching connection's liveness: while the session
    /// is still unconfigured, only its creating connection may attach.
    pub async fn attach(
        &self,
        conn_username: String,
        channel: Channel<Msg>,
        config: ChannelConfig,
        attacher: Option<std::sync::Weak<()>>,
    ) -> Result<(), AttachError> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .0
            .send(SessionMessage::Attach(
                send,
                self.clone(),
                conn_username,
                channel,
                config,
                attacher,
            ))
            .await;
        // A dead session actor (it panicked or was dropped mid-attach) drops the
        // reply sender. Surface that as an attach error rather than panicking the
        // daemon worker — the SSH layer reports it to the client and closes.
        match recv.await {
            Ok(result) => result,
            Err(_) => Err(AttachError::SpawnFailed(std::io::Error::other(
                "session actor terminated before the attach completed",
            ))),
        }
    }
}

/// A non-owning handle to the [`Session`] actor.
#[derive(Debug, Clone)]
pub struct WeakSessionHandle(WeakSender<SessionMessage>);

impl WeakSessionHandle {
    /// Promotes to a strong [`SessionHandle`], or `None` if the session actor
    /// has already shut down (all strong senders dropped).
    #[must_use]
    pub fn upgrade(&self) -> Option<SessionHandle> {
        Some(SessionHandle(self.0.upgrade()?))
    }

    /// A dangling handle whose actor is already gone (`upgrade` always yields
    /// `None`). Test-only: lets fixtures that never exercise the session
    /// round-trip satisfy an `EnvArgs`/`SessionChannel` that now requires a
    /// handle, without standing up a live actor.
    #[cfg(test)]
    pub(crate) fn dangling() -> Self {
        let (tx, _rx) = mpsc::channel::<SessionMessage>(1);
        let weak = tx.downgrade();
        // Drop the only strong sender so `upgrade()` returns `None`.
        drop(tx);
        Self(weak)
    }

    /// A handle to a stand-in "actor" that answers each expose request with
    /// the next of `answers`, and drops the reply channel for any request
    /// past them — the dead-actor path no live actor can be made to take on
    /// demand. Test-only: lets the env channel's tests drive the typed
    /// failures [`SessionHandle::expose_dynamic`] hands back, without
    /// standing up a session whose publish genuinely fails. The stand-in
    /// keeps its strong sender alive for the test's runtime, so `upgrade()`
    /// holds; only messages it answers reach a reply.
    #[cfg(test)]
    pub(crate) fn answering(
        answers: Vec<Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>>,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<SessionMessage>(1);
        let weak = tx.downgrade();
        tokio::spawn(async move {
            // Hold the strong sender for the runtime the test lives in:
            // without a live sender the channel closes and the asker's
            // `upgrade()` fails before any answer is reached.
            let _hold = tx;
            let mut answers = answers.into_iter();
            while let Some(message) = rx.recv().await {
                // Past the script, no answer is sent: `reply` drops
                // unanswered, which the asker types as the actor being gone.
                if let SessionMessage::ExposeDynamic { reply, .. } = message
                    && let Some(answer) = answers.next()
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the asker whose request was answered is the env \
                                  channel, which has no use for a send receipt"
                    )]
                    let _ = reply.send(answer);
                }
            }
        });
        Self(weak)
    }
}

/// The write-lock promotion of a registration headed for the interim: the
/// hand to publish instead of `127.0.0.1` when the verdict now vouches for
/// it, or `None` to keep `published` as it stands. Called under the
/// registry's write lock, so the verdict and the name are read together
/// with the publish that follows. Only a publish standing at the interim
/// with a hand behind it moves, and never over a name another session holds.
fn promote_interim_to_hand(
    reg: &crate::net::dns::HostnameRegistry,
    book: &crate::net::dns::LoopbackLeaseBook,
    session_id: sessions::SessionId,
    name: &str,
    published: Option<std::net::Ipv4Addr>,
    handed: Option<std::net::Ipv4Addr>,
) -> Option<std::net::Ipv4Addr> {
    match (published, handed) {
        (Some(std::net::Ipv4Addr::LOCALHOST), Some(hand))
            if book.vouches_for(hand) && !reg.name_held_by_another(session_id, name) =>
        {
            Some(hand)
        }
        _ => None,
    }
}

/// The test seam for what an own-address box's launch found published: the
/// test launcher records, per launch, the address the production attach
/// would bind the box's declared forwards at
/// ([`crate::net::provider::OwnAddressReporter::published_address`]), so a
/// test can prove the publish precedes the launch — the order finalize's
/// activate-hook launch depends on (#2070). Keyed by session id, like the
/// seams below, so tests running beside each other in one process never
/// read each other's launches.
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod launch_publish_seam {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    use sessions::SessionId;

    /// What each launch of one session found published, in launch order.
    type Launches = Vec<Option<Ipv4Addr>>;

    static OBSERVED: Mutex<Option<HashMap<SessionId, Launches>>> = Mutex::new(None);

    /// The launcher's half: one launch of `id` found `published`.
    pub(super) fn observe(id: SessionId, published: Option<Ipv4Addr>) {
        OBSERVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .entry(id)
            .or_default()
            .push(published);
    }

    /// What each launch of `id` found published, in launch order; empty
    /// when nothing launched it.
    pub(crate) fn observed(id: SessionId) -> Launches {
        OBSERVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|observed| observed.get(&id).cloned())
            .unwrap_or_default()
    }
}

/// The test seam for a launch whose outcome cannot be recorded (NET-079):
/// a test names a session whose launch-record write fails, and gets back
/// the flag the session's box's network teardown sets — the observable
/// that the launch killed the box it could not record. Keyed by session
/// id, so tests running beside each other in one process never fail each
/// other's writes.
#[cfg(test)]
pub(crate) mod launch_record_seam {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use sessions::SessionId;

    static FAILING: Mutex<Option<HashMap<SessionId, Arc<AtomicBool>>>> = Mutex::new(None);

    /// Makes every launch-record write for `id` fail, and returns the flag
    /// its box's network teardown sets.
    pub(crate) fn fail_writes_for(id: SessionId) -> Arc<AtomicBool> {
        let torn_down = Arc::new(AtomicBool::new(false));
        FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, Arc::clone(&torn_down));
        torn_down
    }

    pub(super) fn write_fails(id: &SessionId) -> bool {
        FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|failing| failing.contains_key(id))
    }

    pub(super) fn teardown_guard(id: SessionId) -> Option<Box<dyn sandbox2::NetGuard>> {
        let failing = FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let torn_down = Arc::clone(failing.as_ref()?.get(&id)?);
        Some(Box::new(TeardownFlag(torn_down)))
    }

    struct TeardownFlag(Arc<AtomicBool>);

    impl sandbox2::NetGuard for TeardownFlag {
        fn teardown(
            self: Box<Self>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
            self.0.store(true, Ordering::SeqCst);
            Box::pin(async {})
        }
    }
}

/// The test seam for the window between a mint's launch and its attach: a
/// test seeds the failure that lands there for one session id, and the mint
/// applies it to the host it just launched before wiring the channel. The
/// take is once: a failure belongs to the mint that reads it, and a session a
/// test seeded nothing for mints an ordinary host. Keyed by session id, like
/// the launch-record seam, so tests running beside each other in one process
/// never answer each other's mints.
///
/// The seam never fabricates the error itself — it only puts the freshly
/// launched host into the state that produces it, so what the mint's own
/// `attach` call returns, and how that maps onto the refusal the client sees,
/// is exactly what production runs.
#[cfg(test)]
pub(crate) mod mint_attach_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use sessions::SessionId;

    use crate::session_host::{HOST_MAILBOX_CAPACITY, HostHandle, WedgedMailbox};

    /// The failure a seeded mint must hit: the host's loop ending before the
    /// attach could be delivered, or a wedged loop whose mailbox stays full.
    pub(crate) enum Failure {
        HostDiedBeforeAttach,
        HostWedged,
    }

    static SEEDED: Mutex<Option<HashMap<SessionId, Failure>>> = Mutex::new(None);
    // Held for the daemon's lifetime so a wedged handle's mailbox never
    // drains: an undrained mailbox is what keeps it wedged. Keyed by session
    // id, like SEEDED, so tests running beside each other in one process keep
    // their own stand-in's mailbox.
    static WEDGED_MAILBOXES: Mutex<Option<HashMap<SessionId, WedgedMailbox>>> = Mutex::new(None);

    /// Makes the next mint of `id` hit `failure` between its launch and its
    /// attach.
    pub(crate) fn seed(id: SessionId, failure: Failure) {
        SEEDED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, failure);
    }

    /// Applies the failure seeded for `id`, if any, to the host this mint
    /// just launched. Once: the seeded failure is taken, not borrowed, so a
    /// later mint of the same session mints an ordinary host. Takes the
    /// launched pair and hands it back so the mint's binding needs no
    /// mutation the non-test build would flag as unused.
    pub(crate) async fn apply(
        id: SessionId,
        mut launched: super::LaunchedHost,
    ) -> super::LaunchedHost {
        let seeded = SEEDED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .and_then(|seeded| seeded.remove(&id));
        match seeded {
            None => {}
            Some(Failure::HostDiedBeforeAttach) => {
                // End the host's loop now, and wait for the end so the host
                // (and its mailbox) is gone before the mint's attach sends:
                // the send finds the channel closed rather than racing a
                // loop that might still drain it.
                launched.1.abort();
                let _ = (&mut launched.1).await;
            }
            Some(Failure::HostWedged) => {
                // End the real host's loop, as above, so nothing of it
                // outlives the swap. Then swap in a wedged stand-in, paired
                // with a task that stays pending like a live wedged loop, so
                // the stored (handle, task) pair describes one host. Fill the
                // stand-in's mailbox to capacity through the production
                // sender, so the mint's own attach send cannot queue and runs
                // out its deadline.
                launched.1.abort();
                let _ = (&mut launched.1).await;
                let (wedged, mailbox) = HostHandle::wedged();
                launched = (wedged, tokio::spawn(std::future::pending()));
                WEDGED_MAILBOXES
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_or_insert_with(HashMap::new)
                    .insert(id, mailbox);
                for i in 0..HOST_MAILBOX_CAPACITY {
                    launched.0.rename(format!("mint-attach-seam-{i}")).await;
                }
            }
        }
        launched
    }
}

/// The test seam for a launch that carries a listen plan: a test seeds the
/// facts a real launch gathers for one — the box's lease, its published
/// address (NET-010), the switch's control channel and its ingress gate —
/// and the session's test launcher builds the plan from them for the spawn
/// it is about to run, sharing the box's publication set the way a real
/// launch's plan does. The take is once: a plan belongs to the launch that
/// reads it, and a session a test seeded nothing for launches with no
/// watcher at all, the way a launch that could gather no plan does. Keyed
/// by session id, like the launch-record seam, so tests running beside each
/// other in one process never answer each other's launches.
#[cfg(test)]
pub(crate) mod listen_plan_seam {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    use sessions::SessionId;

    use crate::net::listeners::BoxPublications;
    use crate::net::policy::ControlChannel;
    use crate::net::switch::SessionGate;

    /// The facts a test hands the mock launch it seeds.
    pub(crate) struct Seeded {
        /// The box's lease on the switch — where a publication's forward
        /// delivers.
        pub(crate) lease: Ipv4Addr,
        /// The box's published address (NET-010) — where a publication
        /// binds.
        pub(crate) published: Ipv4Addr,
        /// The gvproxy control channel the watcher's forwarder verbs ride.
        pub(crate) control: ControlChannel,
        /// The box's session gate: the permit decision and the admission.
        pub(crate) gate: Arc<SessionGate>,
    }

    static SEEDED: Mutex<Option<HashMap<SessionId, Seeded>>> = Mutex::new(None);

    /// The publication sets the seeded launches handed back, keyed by the
    /// session whose launch built them: the same set the launch's plan
    /// carried and its actor reads, so a test can hold a reservation in it
    /// the way the actor's own publish would.
    static HANDED_BACK: Mutex<Option<HashMap<SessionId, BoxPublications>>> = Mutex::new(None);

    /// Seeds `id`'s next launch with these plan facts, taken by that launch
    /// alone.
    pub(crate) fn seed(id: SessionId, seeded: Seeded) {
        SEEDED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, seeded);
    }

    pub(super) fn take(id: SessionId) -> Option<Seeded> {
        SEEDED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .and_then(|seeded| seeded.remove(&id))
    }

    /// The launcher's half of the hand-back: a seeded launch records the
    /// publication set it built — the one its plan carries and its session's
    /// actor reads — under the session's id, so [`publications_of`] answers
    /// with the real set the launch is running on, not a parallel fixture
    /// of it.
    pub(super) fn hand_back(id: SessionId, publications: BoxPublications) {
        HANDED_BACK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, publications);
    }

    /// The publication set `id`'s last seeded launch is running on — the set
    /// its watcher reads and its actor reserves in, so a test holding a
    /// reservation in it contends with the box's real surfaces over the
    /// real port.
    pub(crate) fn publications_of(id: SessionId) -> Option<BoxPublications> {
        HANDED_BACK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|sets| sets.get(&id).cloned())
    }
}

// `pub(crate)`: the env channel's tests reach the stand-in forwarder and the
// session fixtures this module owns, so a reply's honesty is read against a
// real session's publish rather than a parallel fixture of it; and the
// session-host tests, which host the runtime port-publish ask tests (NET-045)
// and drive them through the session actor's own flow, reuse them too.
#[cfg(test)]
pub(crate) mod tests;
