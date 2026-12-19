use crate::box_ops::{
    BuildUpdate, CheckOpts, CheckUpdate, MaterializeOpts, MaterializeUpdate, SideOp,
};
use crate::channel_progress::ChannelProgress;

use crate::box_manager::{BoxControl, WeakBoxManagerHandle, composables};
use crate::store::BoxRecordHandle;
use crate::{
    ChannelConfig,
    box_runtime::{self, HostAttrs, WinSize},
    workspace_delta::{self, DeltaSource},
};
use boxes::keys::SessionKeys;
use boxes::wire::request::ContributionResponse;
use boxes::{
    BoxState, Record,
    core::compose::Composition,
    daemon::composer::{ComposeOutcome, PendingComposeState, resume_from_verdict},
    store::{BoxObject, DiskBox},
    wire::request::{BoxStep, ContributionVerdict, WireContribution},
};
use common::SpecHash;
use ot::OpTracker;
use paths::DaemonAbsPath;
use russh::{Channel, server::Msg};
use std::collections::HashSet;
use std::fmt::{self};
use std::ops::ControlFlow;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::RwLock;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod helpers;

/// How many sessions may run their `on_destroy` hooks at once, daemon-wide.
/// A destroy used to run on the session manager's loop, one at a time; off
/// it (inbox#710) nothing else bounds how many sandboxed hook runs a caller
/// that destroys many sessions at once can drive. Past this a destroy waits
/// for a slot, its session still in the manager's tearing-down set.
const DESTROY_HOOK_RUNS_MAX: usize = 4;

/// The slots [`DESTROY_HOOK_RUNS_MAX`] counts.
static DESTROY_HOOK_RUNS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(DESTROY_HOOK_RUNS_MAX);

// The per-message span names: a file of its own, because the daemon's refusal guard scans the
// string literals of this module's files for RPC names (crates/minimal/src/tests.rs), and span
// names are not refusals. The guard skips kind.rs.
mod kind;

// The actor's concerns, one file each. The actor type, its loop and its
// messages stay here.
mod attach;
// BEP-015: the git credential helper a GitHub grant box carries.
pub(crate) mod bep_git_helper;
mod handle;
mod host;
mod launcher;
mod naming;
mod ports;
mod setup;

pub(crate) use attach::*;
pub(crate) use handle::*;
pub(crate) use helpers::*;
pub(crate) use host::*;
use launcher::*;
pub(crate) use ports::*;
pub(crate) use setup::*;

/// The paths on the daemon relevant to a session's internals.
#[derive(Debug)]
pub struct BoxPaths {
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

/// Everything a [`BoxActor`] actor needs at spawn time. Every session actor
/// is spawned through [`BoxActor::run`] with one of these, whether it is
/// backed by a freshly allocated record (the `CreateSession` path) or an
/// existing one being brought up from disk (the `GetSession` path); what the
/// session *is* comes from its record, not from the spawn site.
pub(crate) struct BoxActorConfig {
    pub minimal_state_dir: DaemonAbsPath,
    pub minimal_cache_dir: DaemonAbsPath,
    pub daemon_ctx: Arc<mctx::DaemonContext>,

    /// Handle to this session's record.
    pub record: BoxRecordHandle,
    /// Handle to the session manager, powers operations initiated within the session.
    pub manager: WeakBoxManagerHandle,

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
    /// (from disk, or by an in-process caller). See `BoxActor::creator`.
    pub creator: Option<std::sync::Weak<()>>,
    /// Whether [`BoxActor::run`] registers the box's name route before the
    /// actor goes live. `true` for every bring-up but the restart resume's
    /// teardown of a box that ends with its run (NET-131): that actor
    /// lives only to run its destroy hooks, so it must never take over a
    /// name that another box already routes.
    pub registers_name: bool,
}

/// A resume that set the record to `running` and waits for its launch:
/// [`BoxActor::finish_resume`] records the `resumed` event, or writes the
/// record it read before the resume back when the launch fails.
pub(super) struct PendingResume {
    from: boxes::core::record::RecordState,
    /// The record as the resume read it, before it took the stored spec's
    /// settings and the `running` state.
    before: Record,
    span: tracing::Span,
    restarted_from_stored_spec: bool,
    /// The resume launched the host itself, to run `on_activate` again
    /// (BOX-028). A launch that fails after it stops that host, so the box
    /// does not stay running on the hook host alone.
    minted_host: bool,
}

/// Lifecycle-dependent state of a session actor: the multi-step create flow
/// as a state machine. Session-lifetime state (record snapshot, dirs,
/// tracker, handles) lives on [`BoxActor`] itself.
#[derive(Debug)]
enum BoxInner {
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

/// What woke the actor's mainloop: a message, or the end of the watched
/// host's runtime loop (`None` when the loop ended with no exit to read).
enum Next<M> {
    Message(Option<M>),
    Exit(Option<box_runtime::HostExit>),
    /// The box ran past its `timeout` (BOX-037).
    Timeout,
}

/// When an `until_complete` box runs past its `timeout` (BOX-037). Armed at
/// each start of the box's entrypoint, so a resumed box gets its full
/// timeout again.
#[derive(Debug, Clone, Copy)]
struct TimeoutDeadline {
    /// The instant the box runs past its timeout.
    at: tokio::time::Instant,
    /// The spec's timeout, in whole seconds, for the log and the span.
    secs: u64,
}

/// Completes when `deadline` passes, or never when no deadline is armed.
async fn next_timeout(deadline: Option<TimeoutDeadline>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline.at).await,
        None => std::future::pending().await,
    }
}

/// Whether `msg` is handled ahead of an entrypoint exit that is already in.
/// A stop or a destroy ends the box as it asked, so the exit is then
/// nobody's. Every other message waits for the exit to end the box first,
/// so an attach or an exec queued beside it never relaunches the entrypoint
/// (BOX-038).
fn goes_before_exit(msg: &BoxMessage) -> bool {
    matches!(
        msg,
        BoxMessage::Stop(_) | BoxMessage::StopBox { .. } | BoxMessage::Destroy(_)
    )
}

/// A start of a box from its stored spec (BOX-025, BOX-176), for the checks
/// the two share and the words their refusals and logs use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartOp {
    /// An attach resumes a stopped or exited box.
    Resume,
    /// `min box resume --detach` resumes a stopped or exited box with no
    /// client attached.
    ResumeDetached,
    /// A restart starts a box again, stopping it first when it runs.
    Restart,
}

impl StartOp {
    /// The start's name, as the daemon log spells it.
    fn name(self) -> &'static str {
        match self {
            Self::Resume | Self::ResumeDetached => "resume",
            Self::Restart => "restart",
        }
    }
}

/// Why the name check of a start from a stored spec did not pass.
pub(super) enum NameCheck {
    /// The manager is gone: the daemon shuts down.
    Unreachable(std::io::Error),
    /// The manager did not answer in time.
    Busy,
    /// The check refuses with exit 2, for this reason.
    Refused(std::io::ErrorKind, String),
}

/// How a restart did not end with the box running again (BOX-176).
#[derive(Debug)]
pub(crate) enum RestartError {
    /// A check refused the restart before it stopped anything. The box is
    /// as it was.
    Refused(minimald_rpc::RestartRefusal),
    /// The restart failed: the box was not found, the daemon shuts down, or
    /// the start failed and left the box `stopped`.
    Failed(std::io::Error),
}

impl fmt::Display for RestartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Failed(error) => error.fmt(f),
        }
    }
}

/// The text a detached resume (`min box resume --detach`) answers for an
/// error that is not a refusal of its checks. A refusal the attach words
/// for an attach is worded for the detached resume, and a failure with no
/// cause of its own prints bare.
/// The retry commands name the box `id`.
pub(crate) fn detached_resume_failure(error: &AttachError, id: &boxes::SessionId) -> String {
    match error {
        AttachError::SessionPending => format!(
            "The box has not finished starting, so it cannot resume yet. \
             Run `min box resume --detach {id}` again once it has started."
        ),
        AttachError::WorkspaceUploadInFlight => format!(
            "An upload into the box's workspace is still in progress. \
             Run `min box resume --detach {id}` again once it completes."
        ),
        AttachError::SessionBusy => {
            format!("The box is busy. Run `min box resume --detach {id}` again in a moment.")
        }
        error if host::RestartBehindHookShell::is(error) => {
            host::RESTART_BEHIND_HOOK_SHELL.to_string()
        }
        AttachError::LoadoutFailed(error) => error.to_string(),
        other => other.to_string(),
    }
}

/// The reason a refusal of a stored spec this daemon cannot start from
/// gives, with the next step.
fn unsatisfiable_why(error: &std::io::Error, name: &str) -> String {
    format!(
        "{error} Remove it with `min box rm --force {name}`, then start a new one with \
         `min session start`."
    )
}

/// Whether a box's stored spec sets `lifetime = "until_stopped"`
/// (BOX-176). Read on its own, so a spec this daemon cannot start from
/// still passes this check and meets the spec check after the name check.
/// A box filed with no spec runs until its entrypoint returns, as
/// [`ends_with_entrypoint`] reads it.
fn stored_spec_runs_until_stopped(stored: Option<&[u8]>) -> bool {
    stored
        .and_then(|bytes| serde_json_lenient::from_slice::<serde_json_lenient::Value>(bytes).ok())
        .and_then(|spec| {
            spec.get("box")?
                .get("lifetime")?
                .as_str()
                .map(|lifetime| lifetime == "until_stopped")
        })
        .unwrap_or(false)
}

/// Whether the last of the box's `started`, `exited` and `resumed` events
/// is `started` (BOX-040): the record has not left `running` since its last
/// start was written. An events file that cannot be read answers `false`,
/// so the start writes its event.
fn last_start_recorded(object: &boxes::store::DiskBox) -> bool {
    use boxes::events::BoxEventType;

    match object.read_events_from(0) {
        Ok(read) => read
            .events
            .iter()
            .rev()
            .find(|event| {
                matches!(
                    event.kind,
                    BoxEventType::Started | BoxEventType::Exited | BoxEventType::Resumed
                )
            })
            .is_some_and(|event| event.kind == BoxEventType::Started),
        Err(error) => {
            tracing::warn!(%error, "could not read the events file to check for a started event");
            false
        }
    }
}

/// The exit that `watch` already holds, taking the watch: `Some(None)` when
/// the loop ended with no exit to read, `None` when the loop still runs or
/// nothing is watched.
fn ready_entrypoint_exit(
    watch: &mut Option<EntrypointWatch>,
) -> Option<Option<box_runtime::HostExit>> {
    let ready = match watch.as_mut()?.try_recv() {
        Ok(exit) => Some(exit),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed) => None,
        Err(tokio::sync::oneshot::error::TryRecvError::Empty) => return None,
    };
    *watch = None;
    Some(ready)
}

/// How long the actor waits for the exit of a host whose mailbox is already
/// closed. The loop drops its mailbox a moment before its task returns.
const EXIT_SETTLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The exit `watch` receives, or never when nothing is watched.
async fn next_entrypoint_exit(
    watch: &mut Option<EntrypointWatch>,
) -> Option<box_runtime::HostExit> {
    match watch {
        Some(watch) => watch.await.ok(),
        None => std::future::pending().await,
    }
}

enum BoxMessage {
    GetPaths(oneshot::Sender<BoxPaths>),
    MakeContext(oneshot::Sender<Result<mctx::Context, String>>),
    Attach(
        oneshot::Sender<Result<(), AttachError>>,
        BoxHandle,
        String,
        Channel<Msg>,
        ChannelConfig,
        /// The attaching connection's liveness, see [`BoxActor::creator`].
        Option<std::sync::Weak<()>>,
    ),
    /// Hand back this session's host, minting one — with no channel bound to
    /// it — if the session has none running. Used by the exec path, which runs
    /// a command inside the session's sandbox and so needs the sandbox up, but
    /// has no terminal to attach and nothing to render progress to.
    EnsureHost(
        oneshot::Sender<Result<box_runtime::HostHandle, AttachError>>,
        BoxHandle,
        String,
    ),
    /// The workspace's at-risk report (what a destroy would lose), served
    /// to the `SessionDelta` RPC for the removal gate. A box without a
    /// running host is read from its kept tree. `Unchecked` when it cannot
    /// be computed, and `Unavailable` for a `Draft`.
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
    /// Take what `min` prepared for this box's builds (NET-165).
    PrepareBuildBoxes(
        minimald_rpc::PrepareBuildBoxesRequest,
        oneshot::Sender<Result<minimald_rpc::PrepareBuildBoxesResponse, String>>,
    ),
    /// Resume a `Draft` session with the client's verdict, promoting it to
    /// `Active`. Boxed so the variant doesn't dominate the enum's size.
    /// Answered with a `WrongState` fault on an `Active` or unconfigured
    /// session, and with a composer fault on an unresumable verdict — none
    /// of which are terminal for the actor.
    SubmitVerdict(
        Box<(
            ContributionVerdict,
            oneshot::Sender<Result<BoxStep, std::io::Error>>,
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
    /// Test-only: park the actor for the duration, holding its mailbox the
    /// way a long inline message does. The sender is answered as the park
    /// begins, so a test knows every earlier message, and the publish that
    /// follows it, is done.
    #[cfg(test)]
    Park(std::time::Duration, oneshot::Sender<()>),
    /// Shutdown-stop: kill the host (if any), withdraw the hostname, and stop
    /// the actor — the on-disk record is kept.
    Stop(oneshot::Sender<()>),
    /// Stop the box and keep its record (BOX-013): signal every process in
    /// it, set the record to `stopped`, record an `exited` event, and end the
    /// actor. Answered with how the box ended.
    StopBox {
        force: bool,
        grace: std::time::Duration,
        reply: oneshot::Sender<Result<boxes::core::record::StopEnding, std::io::Error>>,
    },
    /// Restart a box that runs until it is stopped (BOX-176): check it,
    /// stop it when it runs, and start it again from its stored spec with
    /// no client attached. Answered with whether the box was running. The
    /// actor ends when the box ends `stopped` or `exited`.
    RestartBox {
        session_hnd: BoxHandle,
        conn_username: String,
        grace: std::time::Duration,
        reply: oneshot::Sender<Result<bool, RestartError>>,
    },
    /// Resume a stopped or exited box with no client attached (BOX-030,
    /// BCLI-007): the checks and the events of an attach's resume, and the
    /// start of a restart. Answered with whether the box resumed: `false`
    /// for a box that was running already. The actor ends when the box is
    /// still `stopped` or `exited` after it.
    ResumeDetached {
        session_hnd: BoxHandle,
        conn_username: String,
        reply: oneshot::Sender<Result<bool, AttachError>>,
    },
    /// Full teardown: like [`Stop`](Self::Stop), but also deletes the on-disk
    /// record.
    Destroy(oneshot::Sender<Result<Vec<String>, std::io::Error>>),
    /// [`Self::Destroy`] for a session that has not finished activating:
    /// `Ok(None)` and nothing done when the record is past activation
    /// (see [`survives_conditional_destroy`]). Decided here,
    /// in mailbox order, so a finalize ahead of it ends first (inbox#690).
    DestroyIfUnfinalized(oneshot::Sender<Result<Option<Vec<String>>, std::io::Error>>),
    GetRecord(oneshot::Sender<Record>),
    /// The daemon's shared gvproxy switch, reached through the session because
    /// that is the handle the task path holds.
    GetNetSwitch(oneshot::Sender<Arc<Mutex<crate::net::SwitchClient>>>),
    /// Whether this daemon opted out of the deny-all egress default
    /// (NET-077), read by the task path so a task resolves its session's
    /// effective egress (NET-074) the same way the launcher does.
    GetDenyAllOptOut(oneshot::Sender<bool>),
    /// Hand back the session's composition, if it has one. Sourced from
    /// the persisted snapshot: `BoxActor::run` loads it at spawn, so this
    /// answers for an actor brought up from disk after a restart.
    GetComposition(oneshot::Sender<Option<Arc<Composition>>>),
    /// Hand back an `Arc` clone of this session's patches-upload lock, see
    /// [`BoxActor::patches_upload_lock`].
    GetPatchesUploadLock(oneshot::Sender<Arc<Mutex<()>>>),
    /// Hand back an `Arc` clone of this session's hook-scripts-upload lock,
    /// see [`BoxActor::hook_scripts_upload_lock`].
    GetHookScriptsUploadLock(oneshot::Sender<Arc<Mutex<()>>>),
    /// Mark one `WorkspaceFilesTarZst` upload into this session as
    /// started (true) or finished (false), see
    /// [`BoxActor::workspace_uploads_in_flight`]. The ack fires once the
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
    /// them (NET-045), sent by the task [`BoxActor::route_ask`] spawned —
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
    /// off (see [`BoxActor::check_packages_at_finalize`]), bounded by the
    /// carried deadline — [`PACKAGE_CHECK_DEADLINE`] for the production
    /// bound, shorter to exercise the expiry path. Acknowledged once set,
    /// so a finalize sent after the ack sees it.
    #[cfg(test)]
    CheckPackagesAtFinalize(std::time::Duration, oneshot::Sender<()>),
    /// Test-only: drop the compose-time graph names, as an actor restored
    /// from disk lacks them, so the finalize check takes its fallback and
    /// evaluates the graph itself. Acknowledged once dropped.
    #[cfg(test)]
    ForgetComposedGraphNames(oneshot::Sender<()>),
    /// Test-only: acknowledge on the first sender, then hold the actor in
    /// this message until the receiver fires or its sender drops, so a test
    /// can queue messages behind it in a known order.
    #[cfg(test)]
    HoldUntil(oneshot::Sender<()>, oneshot::Receiver<()>),
}

/// How a stop of the box ended, as its caller is answered.
type StopResult = Result<boxes::core::record::StopEnding, std::io::Error>;

/// The answer to the message that ended the actor, with the channel it goes back on.
#[derive(Debug)]
enum EndingReply {
    Stop(oneshot::Sender<StopResult>, StopResult),
    Restart(
        oneshot::Sender<Result<bool, RestartError>>,
        Result<bool, RestartError>,
    ),
    Resume(
        oneshot::Sender<Result<bool, AttachError>>,
        Result<bool, AttachError>,
    ),
}

impl EndingReply {
    fn send(self) {
        match self {
            Self::Stop(reply, stopped) => {
                let _ = reply.send(stopped);
            }
            Self::Restart(reply, restarted) => {
                let _ = reply.send(restarted);
            }
            Self::Resume(reply, resumed) => {
                let _ = reply.send(resumed);
            }
        }
    }
}

/// Manages one session, from the moment its record is allocated: the create
/// flow (compose → `Draft` → verdict → `Active`) runs as the
/// [`BoxInner`] state machine, and the actor owns its record's writes
/// and deletion, its PTask hostname, its held composition, and its host.
///
/// Follows the actor pattern.
#[derive(Debug)]
pub struct BoxActor {
    receiver: crate::traced::Receiver<BoxMessage>,
    /// The slot this actor's handle reads its host from; see [`HostSlot`].
    host_slot: HostSlot,
    minimal_state_dir: DaemonAbsPath,
    minimal_cache_dir: DaemonAbsPath,
    daemon_ctx: Arc<mctx::DaemonContext>,

    /// Store-backed handle to this session's record.
    record: BoxRecordHandle,

    /// The daemon's shared PTask hostname registry (see
    /// [`SessionSeed::hostnames`]). The lock is only ever held for a
    /// synchronous register/deregister, never across an `.await`.
    #[cfg(target_os = "linux")]
    hostnames: Arc<RwLock<crate::net::dns::HostnameRegistry>>,

    /// The answerer's lease book for this host ([`BoxActorConfig::loopback`]):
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
    /// [`BoxActor::stop_running`] unbinds them — or until the spawn they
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
    /// [`BoxActor::stop_running`].
    pending_asks: Vec<PendingAsk>,

    /// The counter behind [`AskId`]: the actor mints one id per ask it parks,
    /// so ids are unique within the session and monotonic in route order —
    /// and carry no meaning beyond that.
    next_ask_id: u64,

    /// The root of this session's operation tree - tracks long-running
    /// operations for display.
    tracker: OpTracker,

    /// Session state machine.
    inner: BoxInner,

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

    /// A non-owning handle to the [`BoxManager`](crate::box_manager::BoxManager), used to
    /// build the [`BoxControl`] handed to each [`Binding`] so a shell-exit
    /// "delete" tears this session down through the manager (record removal and
    /// all), and to self-evict from the manager's running map on
    /// actor-initiated termination. Weak by design — see
    /// [`crate::box_manager::BoxManager::weak_self`].
    manager: WeakBoxManagerHandle,

    /// A non-owning handle to this session, handed to the runtime objects
    /// we spawns (e.g. build [`SideOp`]s) so they can reach back into
    /// the session.
    weak_self: WeakBoxHandle,

    /// Cancelled once a destroy of this session proceeds, before the destroy
    /// stops the host. Shared with every [`BoxHandle`], so a command the
    /// destroy ends can tell (see [`BoxHandle::is_destroying`]).
    destroying: CancellationToken,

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
    /// the launch that follows rejoins that row. A task run that replaces a
    /// hook shell sets it too, when the VM host daemon confirms the row
    /// stands before the shell ends (#3077). The next attach or exec launch
    /// takes it and marks its host as holding the row; a hook launch, which
    /// reads nothing first, drops it.
    relaunch_row_confirmed: bool,

    /// BOX-245: whether the host in the slot holds a command on its terminal
    /// at its program gate for the attach that launched it. Set by that
    /// launch ([`Self::launch_host`]), which leaves the gate shut, and
    /// cleared by every other launch and by the one release
    /// ([`Self::release_held_program`]) that the attach, a later attach or
    /// an exec sends. Only while it is set does an attach or an exec send the
    /// host a release, so every other host sees no message it did not see
    /// before.
    program_held_for_attach: bool,

    /// The spec stored beside this box's record (BOX-068), as the first
    /// launch read it: `None` until then, `Some(None)` for a box filed with
    /// no spec. The actor keeps this hold and hands a clone to every
    /// launcher, so each launch starts the box from the same spec. A resume
    /// replaces it with the spec it restarts from.
    held_spec: Option<Option<Arc<mfile::spec::BoxSpec>>>,

    /// How the latest launch's runtime loop ends, read by the mainloop
    /// (BOX-038). Each launch replaces it, so only the host in the slot can
    /// end the box. `None` before the first launch and after the watch fired.
    entrypoint_watch: Option<EntrypointWatch>,

    /// Set while a message runs whose wait for the entrypoint's exit did
    /// not settle: the closed host's exit did not come within
    /// [`EXIT_SETTLE_TIMEOUT`], or its loop ended with no exit to read.
    /// The box may be ending, so [`Self::ensure_host`] refuses and launches
    /// nothing: a launch could run an `until_complete` entrypoint a second
    /// time (BOX-038).
    exit_unsettled: bool,
    /// The answer to the stop, restart or resume that ends this actor, sent once the manager has
    /// been told to evict it.
    ending_reply: Option<EndingReply>,
    /// Set by [`Self::end_on_failed_start`] once it set the record to
    /// `stopped`, for the `EnsureHost` arm to end the actor.
    start_failed_recorded: bool,

    /// Set from a [`Self::resume`] that set the record to `running` until
    /// its [`Self::finish_resume`]. The attach's launch then writes no
    /// `started` event, because `finish_resume` writes it after `resumed`
    /// (BOX-040).
    resume_in_flight: bool,

    /// Set when an attach mints a host while [`Self::resume_in_flight`] is
    /// set, whether or not the attach to that host then succeeds. The
    /// [`Self::finish_resume`] that reads it writes `started` (BOX-040).
    resume_attach_minted: bool,

    /// Set when the box's last start already wrote its `started` event, so
    /// a host minted while the record stays `running` writes no second one
    /// (BOX-040). A write of `exited` or `resumed`, and the restart's start,
    /// clear it. An actor restored from disk starts with it clear, and
    /// [`Self::record_started`] then reads the events file to decide.
    started_recorded: bool,

    /// When the box runs past its `timeout` (BOX-037): armed by each launch
    /// that starts the entrypoint of an `until_complete` box with a timeout,
    /// and disarmed when the box stops, is destroyed or ends on its own.
    timeout_deadline: Option<TimeoutDeadline>,

    /// Whether this daemon opted out of the deny-all egress default
    /// (NET-077), threaded from the server config: the launcher resolves
    /// this session's effective egress (NET-074) against it, and the task
    /// path reads it through the handle for the same resolution.
    deny_all_opt_out: bool,

    /// The live direct-tcpip forwards opened for this session: one abort
    /// handle per relay the connection layer spawned. Pruned as relays
    /// finish; every live one is aborted by [`BoxActor::stop_running`], so a
    /// session that goes away takes its forwards down with it (NET-105).
    forwards: Vec<tokio::task::AbortHandle>,

    /// Whether [`Self::finalize`] resolves the composition's package names
    /// before promoting the record (see [`Self::check_composed_packages`]).
    /// On in every production build. Off by default under
    /// `test`/`test-support`, whose sessions run offline and compose names
    /// (the scaffolded `base`/`vim`, for one) that only an upstream declares;
    /// a test that wants the check turns it on through
    /// [`BoxHandle::check_packages_at_finalize`].
    check_packages_at_finalize: bool,

    /// The bound on [`Self::check_composed_packages`] —
    /// [`PACKAGE_CHECK_DEADLINE`] in every build; the test-only switch
    /// above carries a shorter one to drive the expiry path.
    package_check_deadline: std::time::Duration,

    /// Package names the compose-time graph declared, captured by
    /// [`Self::configure_loadout`] so [`Self::check_composed_packages`]
    /// can judge the composition's names without re-evaluating the
    /// project graph — the most expensive step of a compose. `None`
    /// when compose saw no mfile (or the actor was rebuilt from disk),
    /// where the check falls back to evaluating the graph itself.
    composed_graph_names: Option<HashSet<String>>,

    /// The project's `[upstream]` pin as compose read it, beside
    /// [`Self::composed_graph_names`] and set and cleared with it, so the
    /// fast-path refusal names the commit those names came from.
    composed_upstream_pin: Option<crate::env::UpstreamPin>,

    /// How the box ended, kept when a stop killed its processes but could
    /// not write the `stopped` record. The actor then keeps hosting the box,
    /// and a retried stop writes this ending, not one it has no process
    /// left to observe.
    unrecorded_stop: Option<boxes::core::record::StopEnding>,

    /// How the box ended, kept when its timeout (BOX-037) ended its
    /// processes but could not write the `exited` record. While it is set,
    /// [`Self::launch_host`] refuses, and a stop writes this ending.
    unrecorded_exit: Option<boxes::core::record::ExitEnding>,
}

impl BoxActor {
    /// Assembles the actor from its seed, mailbox, and initial state. The
    /// caller decides when to enter [`Self::mainloop`].
    fn assemble(
        seed: BoxActorConfig,
        receiver: crate::traced::Receiver<BoxMessage>,
        inner: BoxInner,
        weak_self: WeakBoxHandle,
        destroying: CancellationToken,
    ) -> Self {
        let BoxActorConfig {
            minimal_state_dir,
            minimal_cache_dir,
            daemon_ctx,
            record,
            net_switch,
            manager,
            deny_all_opt_out,
            creator,
            // Read by `run` before the actor is assembled.
            registers_name: _,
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
            host_slot: Arc::clone(&weak_self.2),
            weak_self,
            destroying,
            // No host yet; the first launch sets this. `Interactive` is the
            // conservative default — it is the one value that never licenses
            // a respawn.
            host_origin: HostOrigin::Interactive,
            // No host yet, so none holds a row.
            slot_holds_row: false,
            relaunch_row_confirmed: false,
            // No host yet, so none is held at its gate.
            program_held_for_attach: false,
            // Read from the store by the first launch.
            held_spec: None,
            // No launch yet, so no loop to watch.
            entrypoint_watch: None,
            exit_unsettled: false,
            ending_reply: None,
            start_failed_recorded: false,
            resume_in_flight: false,
            resume_attach_minted: false,
            // Read from the events file by the first `record_started`.
            started_recorded: false,
            // Armed by the launch that starts the entrypoint.
            timeout_deadline: None,
            // Forwards are registered as their channels open; a session
            // starts with none.
            forwards: Vec::new(),
            check_packages_at_finalize: !cfg!(any(test, feature = "test-support")),
            package_check_deadline: PACKAGE_CHECK_DEADLINE,
            // Filled by `configure_loadout` from the graph it evaluates;
            // `None` until then (and forever for an actor restored from
            // disk, whose compose predates this process).
            composed_graph_names: None,
            composed_upstream_pin: None,
            // No stop has run yet.
            unrecorded_stop: None,
            // No timeout has ended the box yet.
            unrecorded_exit: None,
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
    fn create_dirs(object: &DiskBox) -> Result<(), std::io::Error> {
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
    pub(crate) async fn run(conf: BoxActorConfig) -> Result<BoxHandle, std::io::Error> {
        let obj = conf.record.object().await?;
        Self::create_dirs(&obj)?;
        // BEP-015: a GitHub grant box carries a git credential helper that
        // answers with its sealed value, and a box with no grant a hint
        // helper that says how a box gets one. Written on every start, so a
        // box from before the helper gets it too. A failed write removes a
        // helper from an earlier start. The box still starts: git then
        // sends no credential for the grant hosts, and a clone fails.
        // A store reference's sealed value is a delivery too, so only the
        // GitHub grants choose the helper.
        let home = obj.home_path();
        let record = obj.record();
        let github = bep_git_helper::github_deliveries(
            &record.sealed_deliveries,
            record
                .policy
                .credentialed_upstream
                .as_ref()
                .map(|upstream| &upstream.secrets),
        );
        if let Err(error) = bep_git_helper::install(std::path::Path::new(home.as_str()), &github) {
            tracing::warn!(%error, home = %home, "writing the git credential helper");
        }

        // BOX-025: an ended box comes up hosted, with no host. Only the
        // attach that resumes it starts its processes again.
        let ended = matches!(obj.record().status, BoxState::Stopped | BoxState::Exited);
        let inner = match obj.record().status {
            BoxState::Active | BoxState::Stopped | BoxState::Exited => {
                let composition = load_composition(&conf.record).await;
                BoxInner::Active {
                    composition,
                    host: None,
                    sops: vec![],
                }
            }
            BoxState::Pending => BoxInner::Draft { pending: None },
            // `Materializing` records are only meaningful across a
            // matching in-memory composition, which is lost on
            // daemon restart. `BoxManager::init` runs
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
            //   * `BoxInner::Draft { pending: None }` would let
            //     `configure_loadout` accept a fresh contribution
            //     while the on-disk status stays `Materializing`,
            //     drifting the two into inconsistency.
            //   * A stale `.patches_ready` from the prior upload
            //     could then satisfy the *new* composition's
            //     finalize marker check, materializing the wrong
            //     patches into the sandbox home.
            //   * `BoxInner::Active { composition: None }`
            //     would let attach reach a shell against a session
            //     that never actually finished materializing.
            //
            // Fail the spawn instead; the caller sees an error and
            // the operator can destroy the stuck record explicitly.
            BoxState::Materializing => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "session record is Materializing but has no in-memory composition \
                     (restart-orphaned actor); destroy the session and re-activate",
                ));
            }
        };

        let (sender, receiver) = crate::traced::channel(8);
        let destroying = CancellationToken::new();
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
                session_name = record.name.as_deref().unwrap_or(crate::rpc::ANONYMOUS_SESSION),
                network = %record.network.word(),
                egress_default_phase = ?boxes::EGRESS_DEFAULT_PHASE,
                deny_all_opt_out = conf.deny_all_opt_out,
                effective_egress = ?boxes::effective_egress(
                    record.policy.egress.as_ref(),
                    record.network,
                    boxes::EGRESS_DEFAULT_PHASE,
                    conf.deny_all_opt_out,
                ),
                dynamic_ingress = %record
                    .policy
                    .ingress
                    .as_ref()
                    .and_then(|ingress| ingress.dynamic_ingress)
                    .unwrap_or(boxes::DynamicIngress::Deny),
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
        let host_slot = HostSlot::default();
        let stop_force = StopForce::default();
        let weak_self = WeakBoxHandle(
            sender.downgrade(),
            destroying.clone(),
            Arc::clone(&host_slot),
            Arc::clone(&stop_force),
        );
        #[cfg(target_os = "linux")]
        let registers_name = conf.registers_name;
        let actor = Self::assemble(conf, receiver, inner, weak_self, destroying.clone());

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
        //
        // A teardown-only bring-up (`registers_name: false`) skips this:
        // the box is about to be destroyed, and a registration here would
        // take over a name another box already routes.
        #[cfg(target_os = "linux")]
        if registers_name {
            // An ended box comes up for an RPC that names it, such as the
            // attach that resumes it. It does not take over a name another
            // box routes: a stopped box never moves a running box's name
            // (BOX-025). Its resume registers the name if the resume starts.
            let name_routed_elsewhere = ended
                && actor
                    .hostnames
                    .read()
                    .expect("hostname registry lock poisoned")
                    .hostname_held_by_another(*actor.record.id(), &registry_name(obj.record()))
                    .is_some();
            if name_routed_elsewhere {
                tracing::info!(
                    session_id = %actor.record.id(),
                    "an ended box's name routes to another box; its name is not registered",
                );
            } else {
                actor.register_hostname(obj.record(), false).await;
                // NET-128: an ended box holds its name and answers as stopped
                // until a resume starts it again.
                if ended {
                    actor.mark_name_stopped().await;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = ended;

        // The actor outlives the message that brought it up (a create, the
        // resume an RPC naming the box makes): its own root, linked to that
        // request, so the request's span ends with the request.
        let root = tracing::info_span!(
            parent: None,
            "session.actor",
            session_id = %actor.record.id(),
        );
        crate::traced::spawn_detached(root, actor.mainloop());
        Ok(BoxHandle(sender, destroying, host_slot, stop_force))
    }

    /// Publishes the host this actor holds to the slot its handle reads
    /// ([`HostSlot`]). Called after every message, so between messages, and
    /// for as long as one parks the actor, the slot holds the host the actor
    /// last had, and a listing's probe never waits on this mailbox. Also
    /// called where a host is installed ([`Self::ensure_host`],
    /// [`Self::mint_session_host`], [`Self::launch_host_for_hooks`]), which
    /// is before the message that launched it replies: a caller that awaits
    /// an attach or `ensure_host` and then reads attrs sees the new host.
    pub(super) fn publish_host(&self) {
        let host = match &self.inner {
            BoxInner::Active {
                host: Some((h, _)), ..
            } => Some(AttrsProbe(h.clone())),
            _ => None,
        };
        *self
            .host_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = host;
    }

    /// Tears the session down for good: its `on_destroy` hooks (failures
    /// reported, never obeyed), its host, its hostname, its record. Returns
    /// one line per hook that failed.
    async fn destroy_now(&mut self) -> Result<Vec<String>, std::io::Error> {
        // A destroyed box never reaches its timeout.
        self.timeout_deadline = None;
        // NET-165: a box's build table ends with the box, whatever else the
        // destroy finds.
        if let Ok(record) = self.record.record().await {
            crate::build_boxes::drop_table(
                self.minimal_state_dir.as_utf8_path().as_std_path(),
                record.id,
                &self.net_switch,
            )
            .await;
        }
        // Before `stop_running`: a destroy hook runs *inside* the
        // session, so the sandbox it joins has to still exist — or
        // be minted, which is what this does when the session's
        // shell has already gone. Failures are reported back to the
        // destroying client, never obeyed: a session must stay
        // destroyable whatever its hooks do.
        //
        // A slot of [`DESTROY_HOOK_RUNS`] is held across the hook run
        // only, and only when there are hooks to run.
        let hook_slot = if self.has_hooks_for(crate::hooks::HookEvent::Destroy) {
            DESTROY_HOOK_RUNS.acquire().await.ok()
        } else {
            None
        };
        // An ended box whose hook launch failed skips the hooks here, so
        // the destroy does not wait on a second launch that also fails.
        let hooks_can_run = hook_slot.is_none() || self.launch_ended_box_for_destroy_hooks().await;
        let hook_outcomes = if hooks_can_run {
            self.run_hooks_headless(crate::hooks::HookEvent::Destroy)
                .await
        } else {
            Vec::new()
        };
        let hook_failures: Vec<String> = hook_outcomes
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
        // Cancelled immediately before `stop_running`, which is what
        // ends the session's commands, so a command that ends there
        // can see why. Not before the hooks: they can take seconds,
        // and a command that finishes on its own meanwhile was not
        // stopped by the destroy.
        self.destroying.cancel();
        drop(hook_slot);
        self.stop_running(false).await;
        // The box's entrypoint has ended for good, so no in-box run reads
        // its recorded names again.
        entrypoint_env::forget(self.record.id());
        // Withdraw the hostname before the fallible record delete, so
        // a delete failure leaves a stale on-disk record (repairable
        // on restart) but never a stale routing entry pointing at a
        // destroyed session (R3.5). The session is ending for good, so
        // its lease fact goes with it.
        #[cfg(target_os = "linux")]
        self.deregister_hostname(true).await;
        let deleted = self.record.clone().delete().await;
        deleted.map(|()| hook_failures)
    }

    /// Mints the hook-only host for a stopped or exited box, so that its
    /// destroy runs the `on_destroy` hooks from the stored composition.
    ///
    /// After a restart a composed box reads `stopped` (BOX-154). The
    /// `Attached` launch that [`Self::run_hooks_headless`] makes is gated on
    /// an `Active` record, so it refuses that box and its hooks never run.
    /// This launch skips the gate, as the activation launch does. The box
    /// was `Active` once, so its home is already materialized. The record
    /// stays as it is: this is not a resume. The launch holds the shell at
    /// its start gate, so the box's entrypoint does not start. The hooks
    /// then join this host, with their usual environment and directory.
    ///
    /// Best effort and bounded, as every teardown hook launch is: a failure
    /// is logged, and the destroy goes on without the hooks. Answers false
    /// only then. A box that has not ended needs no launch here and answers
    /// true.
    async fn launch_ended_box_for_destroy_hooks(&mut self) -> bool {
        let status = match self.record.record().await {
            Ok(record) => record.status,
            Err(error) => {
                tracing::warn!(
                    box_id = %self.record.id(),
                    %error,
                    "destroy: reading the record before its hooks failed",
                );
                return true;
            }
        };
        if !matches!(status, BoxState::Stopped | BoxState::Exited) {
            return true;
        }
        let outcome = tokio::time::timeout(
            HOOK_LAUNCH_TIMEOUT,
            self.launch_host_for_hooks(LaunchPhase::Activating),
        )
        .await;
        match outcome {
            Ok(Ok(())) => {
                tracing::info!(
                box_id = %self.record.id(),
                ?status,
                    "destroy: launched the ended box to run its on_destroy hooks",
                );
                true
            }
            Ok(Err(error)) => {
                tracing::warn!(
                box_id = %self.record.id(),
                ?status,
                %error,
                    "destroy: launching the ended box for its on_destroy hooks failed; \
                     skipping them",
                );
                false
            }
            Err(_elapsed) => {
                tracing::warn!(
                box_id = %self.record.id(),
                ?status,
                timeout_secs = HOOK_LAUNCH_TIMEOUT.as_secs(),
                    "destroy: launching the ended box for its on_destroy hooks timed out; \
                     skipping them",
                );
                false
            }
        }
    }

    /// Marks the box's name stopped after a stop: the name stays held, and
    /// a shared-address box answers NODATA until it runs again.
    async fn mark_name_stopped(&self) {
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
                    matches!(self.inner, BoxInner::Active { .. })
                }
            };
            if owns_route {
                self.hostnames
                    .write()
                    .expect("hostname registry lock poisoned")
                    .mark_stopped(*self.record.id());
            }
        }
    }

    /// Resumes a stopped or exited box before an attach (BOX-025, BOX-030):
    /// sets its record to `running` from the spec stored at its creation.
    /// The attach that follows starts its processes from its retained
    /// filesystem, under the same id and name, and then hands the answer
    /// to [`Self::finish_resume`]. Answers `Ok(None)` for a box that has not
    /// ended.
    ///
    /// The refusals run in a fixed order, and the first that applies
    /// decides: the terminal, the name, the spec, an upload in flight, then
    /// the volumes. Each leaves the record as it was. One `box.resume` span
    /// covers the resume and its launch, and carries its outcome.
    /// `op` is the resume an attach makes, or a detached resume, and
    /// chooses the next step a refusal names.
    pub(super) async fn resume(
        &mut self,
        op: StartOp,
    ) -> Result<Option<PendingResume>, AttachError> {
        use boxes::core::record::RecordState;

        let record = self
            .record
            .record()
            .await
            .map_err(AttachError::LoadoutFailed)?;
        let from = match record.state() {
            Ok(state @ (RecordState::Stopped(_) | RecordState::Exited(_))) => state,
            Ok(_) => return Ok(None),
            Err(error) => {
                return Err(AttachError::LoadoutFailed(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    error.to_string(),
                )));
            }
        };
        let span = tracing::info_span!(
            "box.resume",
            box_id = %self.record.id(),
            from = from.name(),
            outcome = tracing::field::Empty,
            hooks_on_resume = tracing::field::Empty,
            activate_hooks = tracing::field::Empty,
        );
        let before = record.clone();
        let had_host = matches!(self.inner, BoxInner::Active { host: Some(_), .. });
        let resumed =
            tracing::Instrument::instrument(self.resume_ended(record, from, op), span.clone())
                .await;
        match resumed {
            Ok(restarted_from_stored_spec) => {
                self.resume_in_flight = true;
                self.resume_attach_minted = false;
                Ok(Some(PendingResume {
                    from,
                    before,
                    span,
                    restarted_from_stored_spec,
                    minted_host: !had_host
                        && matches!(self.inner, BoxInner::Active { host: Some(_), .. }),
                }))
            }
            Err(error) => {
                span.record("outcome", "refused");
                span.in_scope(
                    || tracing::info!(%error, "resume refused; the box state is unchanged"),
                );
                Err(error)
            }
        }
    }

    /// Completes a [`Self::resume`] once the attach's launch answered
    /// `launched`. A box that now has a host is running again: it records
    /// the `resumed` event. A launch that failed and left no host writes
    /// back the whole record the resume read, so the box does not read as
    /// running with no processes and keeps the settings it had, and marks
    /// its name stopped again. A launch that failed beside a host the resume
    /// launched for `on_activate` stops that host first, and then does the
    /// same.
    pub(super) async fn finish_resume(
        &mut self,
        pending: PendingResume,
        launched: &Result<(), AttachError>,
    ) {
        let PendingResume {
            from,
            before,
            span,
            restarted_from_stored_spec,
            minted_host,
        } = pending;
        self.resume_in_flight = false;
        let attach_minted = std::mem::take(&mut self.resume_attach_minted);
        let outcome_span = span.clone();
        let finish = async {
            let has_host = matches!(self.inner, BoxInner::Active { host: Some(_), .. });
            if let Err(error) = launched
                && (!has_host || minted_host)
            {
                span.record("outcome", "launch failed");
                // The host is the one the resume launched for `on_activate`.
                // The attach did not take it, so it stops with the resume.
                if has_host {
                    tracing::info!(
                        %error,
                        "resume: the launch failed, and the host started for on_activate is stopping"
                    );
                    self.stop_running(false).await;
                }
                let restored = self.record.write(before).await;
                match restored {
                    Ok(()) => tracing::info!(
                        %error,
                        to = from.name(),
                        "resume: the launch failed, and the box is back in the state it resumed from"
                    ),
                    Err(restore_error) => tracing::warn!(
                        %error,
                        %restore_error,
                        to = from.name(),
                        "resume: the launch failed, and the record could not be put back"
                    ),
                }
                self.mark_name_stopped().await;
                return;
            }
            span.record("outcome", "resumed");
            // BOX-040: the resume takes the record into `running` again, so
            // its start writes `started` after `resumed`.
            self.started_recorded = false;
            match self.record.object().await {
                Ok(object) => {
                    if let Err(error) = crate::box_manager::write_box_event(
                        &object,
                        boxes::events::BoxEventType::Resumed,
                        crate::box_manager::resumed_event_data(&from),
                    ) {
                        // The record says running, and the attach went on: a
                        // missing event must not strand a box that resumed.
                        tracing::warn!(%error, "resume: could not write the resumed event");
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "resume: could not open the box to write the resumed event");
                }
            }
            // BOX-040: the resume started the entrypoint again, so `started`
            // follows `resumed`. An attach that minted a host and then timed
            // out stored that host, so its entrypoint started too. A launch
            // that failed beside a host that was already there started
            // nothing.
            if launched.is_ok() || attach_minted {
                self.record_started("resume").await;
            }
            // BOX-027: the resume runs no hook itself. The attach's launch
            // ran `on_attach`, and logs what its hooks did there.
            tracing::info!(
                from = from.name(),
                restarted_from_stored_spec,
                "resume: the box is running again"
            );
        };
        tracing::Instrument::instrument(finish, outcome_span).await;
    }

    /// [`Self::resume`] for a box whose record says it ended `from`.
    async fn resume_ended(
        &mut self,
        record: Record,
        from: boxes::core::record::RecordState,
        op: StartOp,
    ) -> Result<bool, AttachError> {
        use boxes::core::record::RecordState;

        let name = registry_name(&record);
        // The exit status is 2 for the terminal and the name refusals, and
        // 3 for a stored-spec refusal.
        let refused = |kind: std::io::ErrorKind, code: u32, why: String| {
            AttachError::ResumeRefused(
                std::io::Error::new(
                    kind,
                    format!(
                        "session `{name}` cannot resume, and it stays {}. {why}",
                        from.name()
                    ),
                ),
                code,
            )
        };
        let object = self
            .record
            .object()
            .await
            .map_err(AttachError::LoadoutFailed)?;
        let stored = object.load_spec().map_err(AttachError::LoadoutFailed)?;

        // A task box stored before 0.7.0 names no command. Refused before
        // the terminal check, whose text does not say how to clear it.
        let unstartable = stored
            .as_deref()
            .and_then(|bytes| box_runtime::stored_spec(bytes).ok())
            .is_some_and(|spec| spec.entrypoint == mfile::spec::Entrypoint::Unstartable);
        if unstartable {
            tracing::info!(
                refusal = "unstartable",
                "resume: the stored spec names no command this release can start"
            );
            return Err(refused(
                std::io::ErrorKind::InvalidInput,
                3,
                box_runtime::unstartable_why(&format!("min box rm {name}")),
            ));
        }

        // BOX-030: only a box whose spec sets `pty_enabled` resumes. A box
        // filed with no spec (a client that predates it, the dashboard
        // create) has only its Box Type to go by, and a session has a
        // terminal.
        if !crate::box_manager::record_has_pty(&record, stored.as_deref()) {
            tracing::info!(
                refusal = "terminal",
                "resume: the box spec sets no terminal"
            );
            return Err(refused(
                std::io::ErrorKind::InvalidInput,
                2,
                "It runs without a terminal, and only a session with a terminal can resume."
                    .to_string(),
            ));
        }

        // BOX-025: a running box that holds this box's name keeps it, and so
        // does a box whose resume claimed the name first. A check that finds
        // no holder claims the name for this box, and every path below
        // releases the claim. The manager answers from the store and its
        // claims alone, bounded so a manager that waits on this actor cannot
        // wedge the attach.
        let manager = self.manager.upgrade().ok_or_else(|| {
            AttachError::LoadoutFailed(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            ))
        })?;
        let id = *self.record.id();
        let check_name = || async {
            self.check_start_name(&manager, &name, op)
                .await
                .map_err(|refusal| match refusal {
                    NameCheck::Unreachable(error) => AttachError::LoadoutFailed(error),
                    NameCheck::Busy => AttachError::SessionBusy,
                    NameCheck::Refused(kind, why) => refused(kind, 2, why),
                })
        };
        if let Err(error) = check_name().await {
            // A check that timed out can still have claimed the name.
            manager.release_name_claim(id).await;
            return Err(error);
        }
        let outcome: Result<bool, AttachError> = async {
        // BOX-025: the box restarts from the spec stored at its creation
        // (BOX-068), refused as a create of that spec would be refused.
        let mut resumed = record.clone();
        let spec = self
            .checked_stored_spec(&record, stored.as_deref())
            .map_err(|error| {
                tracing::info!(refusal = "spec", %error, "resume: the stored spec cannot be satisfied");
                refused(error.kind(), 3, unsatisfiable_why(&error, &name))
            })?;
        let hooks_on_resume = spec.as_ref().is_some_and(|spec| spec.hooks_on_resume);
        if let Some(spec) = &spec {
            box_runtime::restart_from_stored_spec(&mut resumed, spec);
        }

        // An upload into the workspace changes the filesystem the box
        // resumes from, so the resume waits for it to land.
        if self.workspace_uploads_in_flight > 0 {
            tracing::info!(
                refusal = "upload",
                "resume: a workspace upload is in flight"
            );
            return Err(AttachError::WorkspaceUploadInFlight);
        }

        // BVOL-013's volume-hold check comes last. A box has no volumes in
        // this build, so no volume holds it.

        resumed.set_state(RecordState::Running);
        let registered = resumed.clone();
        self.record
            .write(resumed)
            .await
            .map_err(AttachError::LaunchRecordUnwritable)?;
        self.mark_name_running(&registered, &name).await;
        // BOX-028: a spec that sets `hooks_on_resume` runs `on_activate`
        // again, before the attach's launch runs `on_attach`. A hook that
        // fails refuses the resume as a failed activation does, and the
        // box goes back to the state it resumed from.
        tracing::Span::current().record("hooks_on_resume", hooks_on_resume);
        if hooks_on_resume
            && let Err(why) = self.rerun_activate_hooks(&name, op).await
        {
            self.stop_running(false).await;
            if let Err(restore_error) = self.record.write(record.clone()).await {
                tracing::warn!(
                    %restore_error,
                    to = from.name(),
                    "resume: on_activate failed, and the record could not be put back"
                );
            }
            self.mark_name_stopped().await;
            return Err(refused(std::io::ErrorKind::InvalidInput, 1, why));
        }
        Ok(stored.is_some())
        }
        .await;
        // The record reads `running` now, or the resume was refused: the
        // record holds the name from here, or nothing does.
        manager.release_name_claim(id).await;
        outcome
    }

    /// The name check of a start from a stored spec (BOX-025, BOX-176): a
    /// running box that holds this box's name keeps it, and so does a box
    /// whose resume claimed the name first. The box's own name never trips
    /// it. A check that finds no holder claims the name for this box, and
    /// the caller releases the claim. The manager answers from the store
    /// and its claims alone, bounded so a manager that waits on this actor
    /// cannot wedge the caller.
    async fn check_start_name(
        &self,
        manager: &crate::box_manager::BoxManagerHandle,
        name: &str,
        op: StartOp,
    ) -> Result<(), NameCheck> {
        let verb = op.name();
        let holder = tokio::time::timeout(
            HOST_PROBE_TIMEOUT,
            manager.running_name_holder(*self.record.id(), name.to_string()),
        )
        .await
        .map_err(|_| NameCheck::Busy)?
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::ConnectionRefused {
                return NameCheck::Unreachable(error);
            }
            tracing::info!(refusal = "name", %error, "{verb}: the name check failed");
            NameCheck::Refused(error.kind(), error.to_string())
        })?;
        let Some(crate::box_manager::NameHolder {
            name: holder,
            id: holder_id,
            resuming,
        }) = holder
        else {
            return Ok(());
        };
        if resuming {
            tracing::info!(
                refusal = "name",
                holder = %holder,
                holder_id = %holder_id,
                "{verb}: another box resuming now claimed the name"
            );
            let then = match op {
                StartOp::Resume => " Attach again when that resume ends.".to_string(),
                StartOp::ResumeDetached => format!(
                    " Run `min box resume --detach {}` again when that resume ends.",
                    self.record.id()
                ),
                StartOp::Restart => String::new(),
            };
            return Err(NameCheck::Refused(
                std::io::ErrorKind::AlreadyExists,
                format!("Session `{holder_id}` is resuming now with the name `{name}`.{then}"),
            ));
        }
        tracing::info!(
            refusal = "name",
            holder = %holder,
            holder_id = %holder_id,
            "{verb}: a running box holds the name"
        );
        let then = match op {
            StartOp::Resume => ", then attach again".to_string(),
            StartOp::ResumeDetached => format!(
                ", then run `min box resume --detach {}` again",
                self.record.id()
            ),
            StartOp::Restart => String::new(),
        };
        Err(NameCheck::Refused(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "The running session `{holder}` holds the name `{name}`. Rename it \
                 with `min box rename {holder_id} <new-name>`{then}."
            ),
        ))
    }

    /// The spec stored at the box's creation (BOX-068), checked as a create
    /// of it would be checked, for a start from it (BOX-025, BOX-176).
    /// `Ok(None)` for a box filed with no spec. The launches that follow
    /// start the box from the spec this answers.
    ///
    /// # Errors
    ///
    /// The reason this daemon cannot start the box from its stored spec.
    fn checked_stored_spec(
        &mut self,
        record: &Record,
        stored: Option<&[u8]>,
    ) -> Result<Option<mfile::spec::BoxSpec>, std::io::Error> {
        let Some(bytes) = stored else {
            return Ok(None);
        };
        let spec = box_runtime::stored_spec(bytes)?;
        // BOX-160 at admission: the spec meets its type's built-in root as
        // a create of it would, under the type the record is filed under.
        // A record filed with no type has only the spec's own to go by. The
        // check reads the spec parsed above, in the shape it was stored in.
        let record_type = record.box_type.as_deref().unwrap_or(spec.box_type.as_str());
        let spec_value = serde_json_lenient::to_value(&spec).map_err(std::io::Error::other)?;
        crate::box_manager::stored_spec_root_refusal(&spec_value, record_type)?;
        let mut started = record.clone();
        box_runtime::restart_from_stored_spec(&mut started, &spec);
        // The start's launches start the box from this spec.
        self.held_spec = Some(Some(Arc::new(spec.clone())));
        started.validate_policy().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Its network settings are not valid: {error}."),
            )
        })?;
        if let Some(rules) = crate::net::classifier::refuses_unenforceable_declaration(
            started.network,
            box_runtime::host_ip_enforcement_fact().can_decide_per_box(),
            started.policy.egress.as_ref(),
        ) {
            return Err(crate::net::classifier::unenforceable_declaration_refusal(
                &rules,
            ));
        }
        Ok(Some(spec))
    }

    /// Marks the box's name running after a start from its stored spec set
    /// the record to `running`. The box came up without its name when
    /// another box routed it. That box no longer runs with the name, so this
    /// box takes it.
    async fn mark_name_running(&self, registered: &Record, name: &str) {
        #[cfg(target_os = "linux")]
        {
            let id = *self.record.id();
            let held = self
                .hostnames
                .read()
                .expect("hostname registry lock poisoned")
                .name_held_by(id, name);
            if !held {
                self.register_hostname(registered, false).await;
            }
            self.hostnames
                .write()
                .expect("hostname registry lock poisoned")
                .mark_running(id);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (registered, name);
    }

    /// Resumes a stopped or exited box with no client attached (BOX-030,
    /// BCLI-007): `min box resume --detach`. The resume runs the checks of
    /// an attach's resume ([`Self::resume`]), in their order, and records
    /// its `resumed` and `started` events ([`Self::finish_resume`]). The
    /// start is a restart's ([`Self::restart_launch`]), since no client
    /// attaches. Answers `Ok(false)` and changes nothing for a box that
    /// runs already.
    ///
    /// # Errors
    ///
    /// [`AttachError::ResumeRefused`] when a check refused the resume, and
    /// the box is as it was. [`AttachError::SessionPending`] for a box that
    /// has not started yet. The start's error when the start failed, which
    /// leaves the box in the state it resumed from.
    pub(super) async fn resume_detached(
        &mut self,
        session_hnd: BoxHandle,
        conn_username: String,
    ) -> Result<bool, AttachError> {
        use boxes::core::record::RecordState;

        let record = self
            .record
            .record()
            .await
            .map_err(AttachError::LoadoutFailed)?;
        match record.state() {
            Ok(RecordState::Running) => {
                tracing::info!(
                    box_id = %self.record.id(),
                    "resume: the box runs already, so the detached resume changes nothing"
                );
                return Ok(false);
            }
            Ok(RecordState::Stopped(_) | RecordState::Exited(_)) => {}
            Ok(other) => {
                tracing::info!(
                    box_id = %self.record.id(),
                    state = other.name(),
                    "resume: the box has not started yet"
                );
                return Err(AttachError::SessionPending);
            }
            Err(error) => {
                return Err(AttachError::LoadoutFailed(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    error.to_string(),
                )));
            }
        }
        let Some(pending) = self.resume(StartOp::ResumeDetached).await? else {
            return Ok(false);
        };
        let launched = self.restart_launch(session_hnd, conn_username).await;
        self.finish_resume(pending, &launched).await;
        launched.map(|()| true)
    }

    /// Restarts a box whose spec sets `lifetime = "until_stopped"`
    /// (BOX-176): stops its processes as a stop does when they run, then
    /// starts them again from the spec stored at its creation, under the
    /// same id and name, with no client attached. Answers whether the box
    /// was running.
    ///
    /// The refusals run before anything stops, in a fixed order, and the
    /// first that applies decides: the lifetime, the name, the spec, an
    /// upload in flight, then the volumes. Each leaves the record as it was.
    /// A start that fails leaves the box `stopped`. One `box.restart` span
    /// covers the restart and carries its refusal and its outcome.
    pub(super) async fn restart(
        &mut self,
        session_hnd: BoxHandle,
        conn_username: String,
        grace: std::time::Duration,
    ) -> Result<bool, RestartError> {
        use boxes::core::record::RecordState;

        let record = self.record.record().await.map_err(RestartError::Failed)?;
        let state = record.state().map_err(|error| {
            RestartError::Failed(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            ))
        })?;
        let was_running = match state {
            RecordState::Running => true,
            RecordState::Stopped(_) | RecordState::Exited(_) => false,
            other => {
                tracing::info!(
                    box_id = %self.record.id(),
                    state = other.name(),
                    "restart: the box has not started yet"
                );
                return Err(RestartError::Failed(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Session `{}` is still starting, so it cannot restart.",
                        registry_name(&record)
                    ),
                )));
            }
        };
        let span = tracing::info_span!(
            "box.restart",
            box_id = %self.record.id(),
            was_running,
            refusal = tracing::field::Empty,
            outcome = tracing::field::Empty,
            hooks_on_resume = tracing::field::Empty,
            activate_hooks = tracing::field::Empty,
        );
        let restarted = tracing::Instrument::instrument(
            self.restart_from(record, state, session_hnd, conn_username, grace),
            span.clone(),
        )
        .await;
        span.in_scope(|| match &restarted {
            Ok(()) => {
                span.record("outcome", "restarted");
                tracing::info!("restart: the box is running again");
            }
            Err(RestartError::Refused(refusal)) => {
                span.record("outcome", "refused");
                span.record("refusal", refusal.kind.name());
                tracing::info!(%refusal, "restart refused; the box state is unchanged");
            }
            Err(RestartError::Failed(error)) => {
                span.record("outcome", "failed");
                tracing::info!(%error, "restart failed");
            }
        });
        restarted.map(|()| was_running)
    }

    /// [`Self::restart`] for a box whose record is in `state`.
    async fn restart_from(
        &mut self,
        record: Record,
        state: boxes::core::record::RecordState,
        session_hnd: BoxHandle,
        conn_username: String,
        grace: std::time::Duration,
    ) -> Result<(), RestartError> {
        use minimald_rpc::RestartRefusalKind;

        let name = registry_name(&record);
        let refused = |kind: RestartRefusalKind, exit_code: u8, why: &str| {
            RestartError::Refused(minimald_rpc::RestartRefusal {
                kind,
                exit_code,
                message: format!(
                    "Session `{name}` cannot restart. It stays {}. {why}",
                    state.name()
                ),
            })
        };
        let object = self.record.object().await.map_err(RestartError::Failed)?;
        let stored = object.load_spec().map_err(RestartError::Failed)?;

        // BOX-176: only a box that runs until it is stopped restarts. The
        // terminal check of a resume (BOX-030) does not apply.
        if !stored_spec_runs_until_stopped(stored.as_deref()) {
            tracing::info!(
                refusal = "lifetime",
                "restart: the box spec does not set lifetime = \"until_stopped\""
            );
            return Err(refused(
                RestartRefusalKind::Lifetime,
                2,
                "Only a session whose `[box] lifetime` is `until_stopped` can restart.",
            ));
        }

        let manager = self.manager.upgrade().ok_or_else(|| {
            RestartError::Failed(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                minimald_rpc::SHUTDOWN_REFUSAL,
            ))
        })?;
        let id = *self.record.id();
        if let Err(check) = self
            .check_start_name(&manager, &name, StartOp::Restart)
            .await
        {
            // A check that timed out can still have claimed the name.
            manager.release_name_claim(id).await;
            return Err(match check {
                NameCheck::Unreachable(error) => RestartError::Failed(error),
                NameCheck::Busy => RestartError::Failed(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "The daemon is busy and did not check the session's name in time. \
                     The session is unchanged.",
                )),
                NameCheck::Refused(_, why) => refused(RestartRefusalKind::Name, 2, &why),
            });
        }
        let outcome = self
            .restart_named(
                record,
                stored,
                &name,
                refused,
                session_hnd,
                conn_username,
                grace,
            )
            .await;
        // The record reads `running` now, or the restart ended: the record
        // holds the name from here, or nothing does.
        manager.release_name_claim(id).await;
        outcome
    }

    /// [`Self::restart_from`] past the name check, which claimed the name.
    #[expect(
        clippy::too_many_arguments,
        reason = "one call site, which names every argument it means"
    )]
    async fn restart_named(
        &mut self,
        record: Record,
        stored: Option<Vec<u8>>,
        name: &str,
        refused: impl Fn(minimald_rpc::RestartRefusalKind, u8, &str) -> RestartError,
        session_hnd: BoxHandle,
        conn_username: String,
        grace: std::time::Duration,
    ) -> Result<(), RestartError> {
        use boxes::core::record::RecordState;
        use minimald_rpc::RestartRefusalKind;

        let was_running = matches!(record.state(), Ok(RecordState::Running));
        // BOX-176: the box starts again from the spec stored at its creation
        // (BOX-068), refused as a create of that spec would be refused.
        let spec = self
            .checked_stored_spec(&record, stored.as_deref())
            .map_err(|error| {
                tracing::info!(refusal = "spec", %error, "restart: the stored spec cannot be satisfied");
                refused(
                    RestartRefusalKind::Spec,
                    3,
                    &unsatisfiable_why(&error, name),
                )
            })?;

        // An upload into the workspace changes the filesystem the box
        // starts from, so the restart waits for it to land.
        if self.workspace_uploads_in_flight > 0 {
            tracing::info!(
                refusal = "upload",
                "restart: a workspace upload is in flight"
            );
            return Err(refused(
                RestartRefusalKind::Upload,
                2,
                "An upload into its workspace is still in progress.",
            ));
        }

        // BVOL-013's volume-hold check comes last. A box has no volumes in
        // this build, so no volume holds it.

        // BOX-013, BOX-178: a running box stops first, and the stop records
        // its `exited` event and each exec's `exec_exited` event.
        if was_running {
            self.timeout_deadline = None;
            let stopped = self.stop_box_for_restart(grace).await;
            // NET-128 fail-closed, as a stop: the processes are dead whether
            // or not the record write succeeded.
            self.mark_name_stopped().await;
            match stopped {
                Ok(ending) => tracing::info!(?ending, "restart: stopped the box's processes"),
                Err(error) => {
                    tracing::warn!(%error, "restart: the stop could not set the record to stopped");
                    return Err(RestartError::Failed(error));
                }
            }
        }

        // The record as the stop left it, or as the box ended before.
        let before = self.record.record().await.map_err(RestartError::Failed)?;
        let ended = before.state().map_or("stopped", |state| state.name());
        let mut started = before.clone();
        if let Some(spec) = &spec {
            box_runtime::restart_from_stored_spec(&mut started, spec);
        }
        started.set_state(RecordState::Running);
        // BOX-040: the restart takes the record into `running`, so its start
        // writes `started`.
        self.started_recorded = false;
        let registered = started.clone();
        self.record
            .write(started)
            .await
            .map_err(RestartError::Failed)?;
        self.mark_name_running(&registered, name).await;

        // BOX-177: the restart runs only the hooks a resume runs. No client
        // attaches, so `on_attach` does not run. A spec that sets
        // `hooks_on_resume` runs `on_activate` again (BOX-028).
        let hooks_on_resume = spec.as_ref().is_some_and(|spec| spec.hooks_on_resume);
        tracing::Span::current().record("hooks_on_resume", hooks_on_resume);
        let launched = async {
            if hooks_on_resume {
                self.rerun_activate_hooks(name, StartOp::Restart).await?;
            }
            self.restart_launch(session_hnd, conn_username)
                .await
                .map_err(|error| {
                    // The restart's own refusal prints bare, without the
                    // spawn-failure prefix.
                    if host::RestartBehindHookShell::is(&error) {
                        host::RESTART_BEHIND_HOOK_SHELL.to_string()
                    } else {
                        error.to_string()
                    }
                })
        }
        .await;
        if let Err(why) = launched {
            // The start failed: the box is `stopped` as the stop left it, or
            // in the state it ended in, and records no `started` event.
            self.stop_running(false).await;
            if let Err(restore_error) = self.record.write(before).await {
                tracing::warn!(
                    %restore_error,
                    to = ended,
                    "restart: the start failed, and the record could not be put back"
                );
            }
            self.mark_name_stopped().await;
            tracing::info!(error = %why, to = ended, "restart: the start failed");
            return Err(RestartError::Failed(std::io::Error::other(format!(
                "Session `{name}` did not start again. It is {ended} now. {why}"
            ))));
        }

        // BOX-040, BOX-178: the entrypoint started again. The restart records
        // no event type of its own.
        self.record_started("restart").await;
        Ok(())
    }

    /// Writes the box's `started` event (BOX-040): its entrypoint started
    /// on a new host, and the record entered `running`. A host minted while
    /// the record stays `running` writes nothing: the last of the box's
    /// `started`, `exited` and `resumed` events is already `started`. An
    /// attach that keeps a hooks host (a host kept for its
    /// host-side row, or an attach that declares no terminal) releases the
    /// shell without a `started` event yet. Issue #3604 tracks that gap.
    /// `op` names the operation that started it in the log.
    /// A failed write is logged and does not stop the box, which runs.
    pub(super) async fn record_started(&mut self, op: &'static str) {
        if self.started_recorded {
            tracing::debug!(op, "the box's start already wrote its started event");
            return;
        }
        match self.record.object().await {
            Ok(object) => {
                if last_start_recorded(&object) {
                    // An actor restored from disk, for a record that stayed
                    // `running` across a daemon restart.
                    tracing::debug!(op, "the events file already ends this start with started");
                    self.started_recorded = true;
                    return;
                }
                self.started_recorded = true;
                if let Err(error) = crate::box_manager::write_box_event(
                    &object,
                    boxes::events::BoxEventType::Started,
                    boxes::events::EventData::new(),
                ) {
                    tracing::warn!(%error, op, "could not write the started event");
                }
            }
            Err(error) => {
                tracing::warn!(%error, op, "could not open the box to write the started event");
            }
        }
    }

    /// Runs the box's `on_activate` hooks again for a resume or a restart
    /// whose spec sets `hooks_on_resume` (BOX-028, BOX-177), on a host
    /// launched for them. The attach or the restart launch that follows
    /// reuses that host, or replaces it. Each run and its outcome is logged,
    /// and the `box.resume` or `box.restart` span records how many ran.
    /// Answers the refusal text when the launch or a hook fails, and when
    /// the box has no composition to read its hooks from.
    async fn rerun_activate_hooks(&mut self, name: &str, op: StartOp) -> Result<(), String> {
        let event = crate::hooks::HookEvent::Activate;
        // A box with no composition (its sidecar is missing or unreadable)
        // can declare an `on_activate` the daemon cannot see. A resume
        // without it breaks the spec's promise, so it is refused.
        if let BoxInner::Active {
            composition: None, ..
        } = &self.inner
        {
            tracing::info!(
                refusal = "hooks",
                "resume: hooks_on_resume is set, and the box has no composition to read its hooks from"
            );
            return Err(format!(
                "The daemon cannot read its hook settings. Remove it with \
                 `min box rm --force {name}`, then start a new one with \
                 `min session start`."
            ));
        }
        if !self.has_hooks_for(event) {
            tracing::Span::current().record("activate_hooks", 0);
            tracing::info!("resume: hooks_on_resume is set, and the box has no on_activate hook");
            return Ok(());
        }
        // Bounded as the destroy's hook launches are: a wedged sandbox build
        // must not stall the actor and the resume forever. A launch cut off
        // here is reaped by the launcher's drop guard.
        let box_id = *self.record.id();
        let limit = HOOK_LAUNCH_TIMEOUT;
        #[cfg(test)]
        let limit = resume_launch_seam::timeout(&box_id).unwrap_or(limit);
        let launch = async {
            #[cfg(test)]
            if let Some(hold) = resume_launch_seam::held(&box_id) {
                tokio::time::sleep(hold).await;
            }
            self.launch_host_for_hooks(LaunchPhase::Attached).await
        };
        match tokio::time::timeout(limit, launch).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::info!(%error, "resume: launching the box for its on_activate hooks failed");
                return Err(format!(
                    "It could not start to run its activation hooks: {error}."
                ));
            }
            Err(_elapsed) => {
                tracing::warn!(
                    %box_id,
                    timeout_secs = limit.as_secs_f64(),
                    "resume: launching the box for its on_activate hooks timed out"
                );
                return Err(match op {
                    StartOp::Resume => format!(
                        "Its activation hooks did not start in time. \
                         Run `min session attach {name}` to try the resume again."
                    ),
                    StartOp::ResumeDetached => format!(
                        "Its activation hooks did not start in time. \
                         Run `min box resume --detach {name}` to try the resume again."
                    ),
                    StartOp::Restart => "Its activation hooks did not start in time.".to_string(),
                });
            }
        }
        let outcomes = run_session_hooks(&self.inner, &self.record, event).await;
        tracing::Span::current().record("activate_hooks", outcomes.len());
        for outcome in &outcomes {
            tracing::info!(
                declared_by = %outcome.declared_by,
                status = %outcome.status,
                "resume: ran on_activate again"
            );
        }
        match outcomes.iter().find(|o| o.failed()) {
            Some(failed) => Err(format!(
                "Its activation hook from {} {}.{}",
                failed.declared_by,
                failed.status,
                if failed.output.is_empty() {
                    String::new()
                } else {
                    format!("\n{}", failed.output)
                },
            )),
            None => Ok(()),
        }
    }

    /// The exit the watch holds before a message runs, as
    /// [`ready_entrypoint_exit`] reads it. When the watched host already
    /// closed its mailbox, its loop is about to return, so this waits for
    /// that exit (bounded by [`EXIT_SETTLE_TIMEOUT`]). Otherwise an exec
    /// queued beside the exit finds no live host and launches the
    /// entrypoint again (BOX-038).
    ///
    /// A wait that does not settle sets [`Self::exit_unsettled`]: on a
    /// timeout, which keeps the watch for the mainloop to read the exit
    /// later, and on a loop that ended with no exit to read.
    async fn settled_entrypoint_exit(&mut self) -> Option<Option<box_runtime::HostExit>> {
        if let Some(exit) = ready_entrypoint_exit(&mut self.entrypoint_watch) {
            self.exit_unsettled = exit.is_none();
            return Some(exit);
        }
        if self.has_live_host() {
            return None;
        }
        let watch = self.entrypoint_watch.as_mut()?;
        let settle = EXIT_SETTLE_TIMEOUT;
        #[cfg(test)]
        let settle = exit_settle_seam::settle_timeout(self.record.id()).unwrap_or(settle);
        let Ok(exit) = tokio::time::timeout(settle, watch).await else {
            tracing::warn!(
                box_id = %self.record.id(),
                "the closed host's exit did not come in time; a launch for this message is refused"
            );
            self.exit_unsettled = true;
            return None;
        };
        self.entrypoint_watch = None;
        self.exit_unsettled = exit.is_err();
        Some(exit.ok())
    }

    /// The async task which handles interactions with the session.
    ///
    /// On an actor-initiated termination (abort, failed verdict resume) the
    /// mailbox is closed *before* the manager is told to drop its `running`
    /// entry, so a manager concurrently awaiting this actor errors out
    /// instead of deadlocking against a full manager mailbox.
    async fn mainloop(mut self) {
        let mut teardown = Teardown::ManagerInitiated;
        let _clear_slot = ClearSlotOnExit(Arc::clone(&self.host_slot));
        self.publish_host();
        loop {
            // Messages first: a stop or a destroy queued beside an exit
            // ends the box as it asked, and the exit is then nobody's.
            let next = tokio::select! {
                biased;
                msg = self.receiver.recv() => Next::Message(msg),
                exit = next_entrypoint_exit(&mut self.entrypoint_watch) => Next::Exit(exit),
                () = next_timeout(self.timeout_deadline) => Next::Timeout,
            };
            let ((msg, caller), ended) = match next {
                Next::Message(Some(queued)) => {
                    // An exit already in ends the box before any message
                    // that is not a stop or a destroy. The message then
                    // finds the box exited: an attach resumes it, and an
                    // exec is refused.
                    let mut ended = None;
                    self.exit_unsettled = false;
                    if !goes_before_exit(&queued.0)
                        && let Some(exit) = self.settled_entrypoint_exit().await
                    {
                        if let Some(exit) = exit
                            && let ControlFlow::Break(t) = self.end_on_entrypoint_return(exit).await
                        {
                            ended = Some(t);
                        }
                        self.publish_host();
                    }
                    // A box past its timeout ends before the message runs,
                    // as an exit already in does (BOX-037).
                    if ended.is_none()
                        && !goes_before_exit(&queued.0)
                        && self
                            .timeout_deadline
                            .is_some_and(|d| d.at <= tokio::time::Instant::now())
                    {
                        if let ControlFlow::Break(t) = self.end_on_timeout().await {
                            ended = Some(t);
                        }
                        self.publish_host();
                    }
                    (queued, ended)
                }
                Next::Message(None) => break,
                Next::Exit(exit) => {
                    self.entrypoint_watch = None;
                    let Some(exit) = exit else { continue };
                    if let ControlFlow::Break(t) = self.end_on_entrypoint_return(exit).await {
                        teardown = t;
                        break;
                    }
                    self.publish_host();
                    continue;
                }
                Next::Timeout => {
                    if let ControlFlow::Break(t) = self.end_on_timeout().await {
                        teardown = t;
                        break;
                    }
                    self.publish_host();
                    continue;
                }
            };
            // Opened now, a child of the sender's ids (see
            // `traced::Receiver::recv`), so compose, graph resolution and
            // checkouts nest under the RPC that asked for them.
            let span = tracing::info_span!(
                parent: None,
                "session.message",
                kind = msg.kind(),
                trace_id = tracing::field::Empty,
                span_id = tracing::field::Empty,
                parent_span_id = tracing::field::Empty,
            );
            crate::exec::adopt_trace(&span, caller);
            let handled = tracing::Instrument::instrument(self.handle_message(msg), span).await;
            // The refusal holds for the one message that found the wait
            // unsettled.
            self.exit_unsettled = false;
            if let ControlFlow::Break(t) = handled {
                teardown = t;
                break;
            }
            self.publish_host();
            // The box ended before the message. Unless the message resumed
            // it, no actor hosts an ended box (#2393).
            if let Some(t) = ended
                && !self.has_live_host()
            {
                teardown = t;
                break;
            }
        }
        if matches!(teardown, Teardown::SelfInitiated) {
            let session_id = *self.record.id();
            let manager = self.manager.clone();
            let ending_reply = self.ending_reply.take();
            // Close the mailbox first (see above), then notify the manager.
            drop(self);
            if let Some(manager) = manager.upgrade() {
                manager.evict(session_id).await;
            }
            // After the eviction: the request the caller sends next is not given the handle of this
            // actor.
            if let Some(reply) = ending_reply {
                reply.send();
            }
        }
    }

    /// Ends the box when its entrypoint returned on its own (BOX-038): sets
    /// the record to `exited` with the entrypoint's exit code, records an
    /// `exited` event with `reason = "exit"`, and ends the actor. The daemon
    /// does this whether or not a client is attached.
    ///
    /// Changes nothing when a kill from the daemon ended the loop, when the
    /// spec keeps the box until it is stopped, or when the record is not
    /// running: a hook-only host of an ended box is one.
    async fn end_on_entrypoint_return(
        &mut self,
        exit: box_runtime::HostExit,
    ) -> ControlFlow<Teardown> {
        let box_id = *self.record.id();
        let exit_code = exit
            .reason
            .as_ref()
            .and_then(|r| r.exit_code)
            .unwrap_or(exit.code);
        if exit.requested {
            tracing::debug!(box_id = %box_id, "the host ended on a kill; the box is not ended here");
            return ControlFlow::Continue(());
        }
        if self.has_live_host() || self.unrecorded_stop.is_some() || self.unrecorded_exit.is_some()
        {
            return ControlFlow::Continue(());
        }
        let ends = match self.held_spec().await {
            Ok(spec) => host::ends_with_entrypoint(spec.as_deref()),
            Err(error) => {
                tracing::warn!(
                    box_id = %box_id,
                    %error,
                    "the entrypoint returned, but the box's spec could not be read; the box is not ended"
                );
                false
            }
        };
        if !ends {
            tracing::info!(
                box_id = %box_id,
                exit_code,
                "the entrypoint returned; the box runs until it is stopped"
            );
            return ControlFlow::Continue(());
        }
        match self.record.record().await {
            Ok(record) if record.status == BoxState::Active => {}
            Ok(_) => return ControlFlow::Continue(()),
            Err(error) => {
                tracing::warn!(
                    box_id = %box_id,
                    %error,
                    "the entrypoint returned, but the record could not be read; the box is not ended"
                );
                return ControlFlow::Continue(());
            }
        }

        // The box ends on its own, so it never reaches its timeout.
        self.timeout_deadline = None;
        // The loop already ended: what is left of the host goes, and what
        // ran beside it comes down as a stop takes it down.
        if let BoxInner::Active { host, .. } = &mut self.inner {
            drop(host.take());
        }
        self.publish_host();
        self.stop_running(false).await;
        self.mark_name_stopped().await;

        // The host is gone and the watch is cleared, so this is the one
        // chance to record the exit.
        let ending = boxes::core::record::ExitEnding::Exit { exit_code };
        if self.write_exited_record(ending).await.is_err() {
            // The record stays running with no host. The actor keeps hosting
            // the box, as a failed stop does, so a `min stop` can still set
            // the record and end the actor.
            return ControlFlow::Continue(());
        }
        tracing::info!(
            box_id = %box_id,
            exit_code,
            reason = boxes::core::record::EndReason::Exit.name(),
            "box exited: its entrypoint returned"
        );
        self.write_exited_event(ending).await;
        self.revoke_ended_run().await;
        // No actor hosts an ended box (#2393), as after a stop.
        ControlFlow::Break(Teardown::SelfInitiated)
    }

    /// Sets the record to `exited` with `ending`. A failed write is retried
    /// with a short backoff, because nothing else records the end: the host
    /// is gone and the watch is cleared.
    async fn write_exited_record(
        &self,
        ending: boxes::core::record::ExitEnding,
    ) -> Result<(), std::io::Error> {
        let box_id = *self.record.id();
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let written = async {
                #[cfg(test)]
                if exit_record_seam::fail_this_write(&box_id) {
                    return Err(std::io::Error::other("injected exit-record write failure"));
                }
                let mut record = self.record.record().await?;
                record.set_state(boxes::core::record::RecordState::Exited(ending));
                self.record.write(record).await
            }
            .await;
            match written {
                Ok(()) => return Ok(()),
                Err(error) if attempt < EXIT_RECORD_WRITE_ATTEMPTS => {
                    tracing::warn!(
                        box_id = %box_id,
                        ending = ?ending,
                        attempt,
                        %error,
                        "the box ended, but the record could not be set to exited; retrying"
                    );
                    tokio::time::sleep(EXIT_RECORD_RETRY_BACKOFF * attempt).await;
                }
                Err(error) => {
                    tracing::error!(
                        box_id = %box_id,
                        ending = ?ending,
                        attempts = attempt,
                        %error,
                        "the box ended, but the record could not be set to exited"
                    );
                    return Err(error);
                }
            }
        }
    }

    /// Records the `exited` event for `ending` (BOX-040): its `reason`, and
    /// the exit code when the record keeps one. The record already says
    /// `exited`, so a failed write is logged.
    async fn write_exited_event(&mut self, ending: boxes::core::record::ExitEnding) {
        self.started_recorded = false;
        let state = boxes::core::record::RecordState::Exited(ending);
        let mut data = boxes::events::EventData::new();
        if let Some(reason) = state.reason() {
            data.insert("reason".to_string(), reason.name().into());
        }
        if let Some(code) = state.exit_code() {
            data.insert("exit_code".to_string(), code.into());
        }
        let event = match self.record.object().await {
            Ok(object) => crate::box_manager::write_box_event(
                &object,
                boxes::events::BoxEventType::Exited,
                data,
            )
            .map(drop),
            Err(error) => Err(error),
        };
        if let Err(error) = event {
            tracing::warn!(
                box_id = %self.record.id(),
                %error,
                "the record is exited, but its exited event could not be written"
            );
        }
    }

    /// Ends an `until_complete` box that ran past its `timeout` (BOX-037):
    /// signals every process in the box, execs included, as a stop does,
    /// sets the record to `exited` with `reason = "timeout"` and no exit
    /// code, records an `exited` event, and ends the actor. One
    /// `box.timeout` span covers the ending and carries the signals sent.
    ///
    /// Changes nothing when no deadline is armed or the record is not
    /// running.
    async fn end_on_timeout(&mut self) -> ControlFlow<Teardown> {
        let Some(deadline) = self.timeout_deadline.take() else {
            return ControlFlow::Continue(());
        };
        let box_id = *self.record.id();
        #[cfg(test)]
        let read = if timeout_read_seam::fail_this_read(&box_id) {
            Err(std::io::Error::other(
                "injected timeout record-read failure",
            ))
        } else {
            self.record.record().await
        };
        #[cfg(not(test))]
        let read = self.record.record().await;
        match read {
            Ok(record) if record.status == BoxState::Active => {}
            Ok(_) => return ControlFlow::Continue(()),
            // The actor's own host runs, so the entrypoint runs: the box ends.
            Err(error) if self.has_live_host() => {
                tracing::warn!(
                    box_id = %box_id,
                    timeout_secs = deadline.secs,
                    %error,
                    "the box ran past its timeout and the record could not be read; its host runs, so the box ends"
                );
            }
            Err(error) => {
                self.timeout_deadline = Some(TimeoutDeadline {
                    at: tokio::time::Instant::now() + EXIT_RECORD_RETRY_BACKOFF,
                    secs: deadline.secs,
                });
                tracing::warn!(
                    box_id = %box_id,
                    timeout_secs = deadline.secs,
                    %error,
                    "the box ran past its timeout and the record could not be read; the timeout is tried again"
                );
                return ControlFlow::Continue(());
            }
        }
        let span = tracing::info_span!(
            "box.timeout",
            box_id = %box_id,
            timeout_secs = deadline.secs,
            signals = tracing::field::Empty,
            ending = tracing::field::Empty,
        );
        let ended =
            tracing::Instrument::instrument(self.time_out_box(deadline.secs), span.clone()).await;
        match ended {
            Ok(sent) => {
                span.record("signals", tracing::field::debug(host::signal_names(&sent)));
                span.record("ending", "exited:timeout");
                // No actor hosts an ended box (#2393), as after a stop.
                ControlFlow::Break(Teardown::SelfInitiated)
            }
            Err(_) => {
                span.record("ending", "unrecorded");
                ControlFlow::Continue(())
            }
        }
    }

    /// Handles a specific message recieved by the session.
    ///
    /// Returns [`ControlFlow::Break`] when the session has terminated and
    /// the actor loop should exit.
    async fn handle_message(&mut self, msg: BoxMessage) -> ControlFlow<Teardown> {
        match msg {
            BoxMessage::GetPaths(r) => {
                let _ = r.send(self.paths().await);
            }
            BoxMessage::MakeContext(r) => {
                let _ = r.send(self.context(false).await);
            }
            BoxMessage::Attach(r, session_hnd, conn_username, channel, config, attacher) => {
                let _ = r.send(
                    self.attach(session_hnd, conn_username, channel, config, attacher)
                        .await,
                );
            }
            BoxMessage::EnsureHost(r, session_hnd, conn_username) => {
                let ensured = self.ensure_host(session_hnd, conn_username).await;
                let start_failed = ensured.is_err() && self.start_failed_recorded;
                self.start_failed_recorded = false;
                let _ = r.send(ensured);
                if start_failed {
                    // The run's start failed and the record says `stopped`:
                    // no actor hosts an ended box (#2393).
                    return ControlFlow::Break(Teardown::SelfInitiated);
                }
            }
            BoxMessage::GetWorkspaceDelta(r) => match &self.inner {
                BoxInner::Active {
                    host: Some((h, _)), ..
                } => {
                    // Forwarded off-actor: the host answers via bounded git
                    // commands / a workspace re-walk that can take seconds,
                    // and this actor must stay responsive while they run.
                    let h = h.clone();
                    crate::traced::spawn(async move {
                        let _ = r.send(h.at_risk().await);
                    });
                }
                // A stopped or exited box keeps its tree until it is
                // removed, so the daemon reads it here, against the
                // baseline armed when the box was finalized. A box this
                // actor did not arm reads the persisted baseline. It never
                // arms one now: a baseline of a tree the box has changed
                // would call those changes clean.
                BoxInner::Active { host: None, .. } => {
                    let root = self
                        .paths()
                        .await
                        .working
                        .as_utf8_path()
                        .as_std_path()
                        .to_path_buf();
                    let armed = match &self.workspace_baseline {
                        WorkspaceBaseline::Armed(delta) => Some(delta.clone()),
                        WorkspaceBaseline::Unarmed => None,
                    };
                    let record = self.record.clone();
                    crate::traced::spawn(async move {
                        let delta = match armed {
                            Some(delta) => delta,
                            None => persisted_baseline(&record, &root).await,
                        };
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "a caller that gave up on the answer needs no reply"
                        )]
                        let _ = r.send(workspace_delta::assess_baseline_first(root, delta).await);
                    });
                }
                BoxInner::Draft { .. } => {
                    let _ = r.send(minimald_rpc::SessionDeltaResponse::Unavailable);
                }
            },
            BoxMessage::GetHostScreen(r) => match &self.inner {
                BoxInner::Active {
                    host: Some((h, _)), ..
                } => {
                    // Off-actor and bounded for the same reasons as
                    // `GetWorkspaceDelta`.
                    let h = h.clone();
                    crate::traced::spawn(async move {
                        let _ = r.send(probe_host(h.get_screen()).await);
                    });
                }
                _ => {
                    let _ = r.send(None);
                }
            },
            BoxMessage::ConfigureLoadout(contribution, r) => {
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
            BoxMessage::PrepareBuildBoxes(request, r) => {
                drop(r.send(self.prepare_build_boxes(request).await));
            }
            BoxMessage::SubmitVerdict(msg) => {
                let (verdict, r) = *msg;
                let _ = r.send(self.handle_verdict(verdict).await);
            }
            BoxMessage::Finalize(r) => {
                let _ = r.send(self.finalize().await);
            }
            BoxMessage::Abort(r) => match &self.inner {
                // Abort is Draft-only: delete the record, then stop. The
                // record delete happens before the reply so a post-reply
                // store read never sees the aborted session.
                BoxInner::Draft { .. } => {
                    let _ = r.send(self.record.clone().delete().await);
                    return ControlFlow::Break(Teardown::SelfInitiated);
                }
                BoxInner::Active { .. } => {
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
            BoxMessage::Rename(new_name, r) => {
                let _ = r.send(self.rename(new_name).await);
            }
            #[cfg(test)]
            BoxMessage::Park(d, entered) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the parker may already be gone; the park still runs"
                )]
                let _ = entered.send(());
                tokio::time::sleep(d).await;
            }
            BoxMessage::IsBusy(r) => {
                let _ = r.send(match &self.inner {
                    // Awaiting a verdict: a client is mid create flow.
                    BoxInner::Draft { pending } => pending.is_some(),
                    // A *live* host, not merely a held one: the slot outlives
                    // the process (see `launch_host_for_hooks`), so a session
                    // whose shell has exited still holds a handle to a host
                    // that runs nothing — and nothing is what an unforced
                    // shutdown would interrupt there.
                    BoxInner::Active { host, .. } => {
                        host.as_ref().is_some_and(|(h, _)| h.is_alive())
                    }
                });
            }
            BoxMessage::Stop(r) => {
                self.timeout_deadline = None;
                self.stop_running(true).await;
                self.mark_name_stopped().await;
                let _ = r.send(());
                return ControlFlow::Break(Teardown::ManagerInitiated);
            }
            BoxMessage::StopBox {
                force,
                grace,
                reply,
            } => {
                // BOX-013: a stop of the box itself. The record stays, set
                // to `stopped`, and the name is held as a shutdown stop
                // holds it.
                //
                // The stop runs inside the message loop on purpose: no
                // attach, exec or second stop runs on the box while its
                // processes end. A forced stop sent during a graceful one
                // sets the handle's force flag before it queues, and the
                // graceful stop then sends SIGKILL at once (design: `--force`
                // kills at once). A stop that waited answers with the first
                // stop's ending (`BoxManagerHandle::stop_box_with_grace`).
                // A box stopped before its timeout ends `stopped`, never
                // `exited` with `reason = "timeout"`.
                self.timeout_deadline = None;
                let kept_exit = self.unrecorded_exit.is_some();
                let stopped = self.stop_box(force, grace).await;
                // NET-128 fail-closed, as the `Stop` arm: the processes are
                // dead whether or not the record write succeeded, so the
                // name no longer answers for the box.
                self.mark_name_stopped().await;
                if stopped.is_err() && kept_exit && self.unrecorded_exit.is_none() {
                    // The stop wrote the kept timeout ending (BOX-037). The
                    // box is `exited`, and the manager answers from its
                    // record. No actor hosts an ended box (#2393).
                    self.ending_reply = Some(EndingReply::Stop(reply, stopped));
                    return ControlFlow::Break(Teardown::SelfInitiated);
                }
                if stopped.is_err() {
                    // The record is not `stopped` yet. The actor keeps
                    // hosting the box, so a retried stop can finish it.
                    let _ = reply.send(stopped);
                    return ControlFlow::Continue(());
                }
                self.ending_reply = Some(EndingReply::Stop(reply, stopped));
                // The actor ends with the box, and evicts itself: no actor
                // hosts a stopped box (#2393).
                return ControlFlow::Break(Teardown::SelfInitiated);
            }
            BoxMessage::RestartBox {
                session_hnd,
                conn_username,
                grace,
                reply,
            } => {
                // In the message loop, as a stop: no attach, exec or stop
                // runs on the box while the restart stops and starts it.
                let restarted = self.restart(session_hnd, conn_username, grace).await;
                // No actor hosts an ended box (#2393): a restart that left
                // the box `stopped` or `exited` ends the actor, unless a stop
                // could not write its record and a retried stop must finish
                // it.
                let ended = matches!(
                    self.record.record().await.map(|record| record.state()),
                    Ok(Ok(boxes::core::record::RecordState::Stopped(_)
                        | boxes::core::record::RecordState::Exited(_)))
                ) && self.unrecorded_stop.is_none()
                    && !self.has_live_host();
                if ended {
                    // Answered by the teardown, after the eviction, as a stop is.
                    self.ending_reply = Some(EndingReply::Restart(reply, restarted));
                    return ControlFlow::Break(Teardown::SelfInitiated);
                }
                let _ = reply.send(restarted);
            }
            BoxMessage::ResumeDetached {
                session_hnd,
                conn_username,
                reply,
            } => {
                // In the message loop, as a restart: no attach, exec or stop
                // runs on the box while the resume starts it.
                let resumed = self.resume_detached(session_hnd, conn_username).await;
                // No actor hosts an ended box (#2393): a refused or failed
                // resume leaves the box `stopped` or `exited`, and ends the
                // actor.
                let ended = matches!(
                    self.record.record().await.map(|record| record.state()),
                    Ok(Ok(boxes::core::record::RecordState::Stopped(_)
                        | boxes::core::record::RecordState::Exited(_)))
                ) && self.unrecorded_stop.is_none()
                    && !self.has_live_host();
                if ended {
                    // Answered by the teardown, after the eviction, as a stop is.
                    self.ending_reply = Some(EndingReply::Resume(reply, resumed));
                    return ControlFlow::Break(Teardown::SelfInitiated);
                }
                let _ = reply.send(resumed);
            }
            BoxMessage::RunDetachHooks(r) => {
                self.run_hooks_headless(crate::hooks::HookEvent::Detach)
                    .await;
                let _ = r.send(());
            }
            BoxMessage::Destroy(r) => {
                let _ = r.send(self.destroy_now().await);
                return ControlFlow::Break(Teardown::ManagerInitiated);
            }
            BoxMessage::DestroyIfUnfinalized(r) => {
                // A record that cannot be read is destroyed, as an
                // unconditional destroy would: keeping is the exception.
                let finished = matches!(
                    self.record.record().await,
                    Ok(record) if survives_conditional_destroy(record.status)
                );
                if finished {
                    tracing::info!(
                        session_id = %self.record.id(),
                        "kept a session a cleanup destroy was sent for: it is past activation"
                    );
                    let _ = r.send(Ok(None));
                } else {
                    let _ = r.send(self.destroy_now().await.map(Some));
                    // The manager did not claim this actor (its entry stays
                    // in `running` for a conditional destroy), so it evicts
                    // itself.
                    return ControlFlow::Break(Teardown::SelfInitiated);
                }
            }
            BoxMessage::GetPatchesUploadLock(r) => {
                let _ = r.send(Arc::clone(&self.patches_upload_lock));
            }
            BoxMessage::GetHookScriptsUploadLock(r) => {
                let _ = r.send(Arc::clone(&self.hook_scripts_upload_lock));
            }
            BoxMessage::SetWorkspaceUploadInFlight(in_flight, r) => {
                let applied = if !in_flight {
                    self.workspace_uploads_in_flight =
                        self.workspace_uploads_in_flight.saturating_sub(1);
                    true
                } else if matches!(self.inner, BoxInner::Draft { pending: None }) {
                    self.workspace_uploads_in_flight += 1;
                    true
                } else {
                    false
                };
                let _ = r.send(applied);
            }
            BoxMessage::TrackForward(forward) => {
                // Prune the ones that have finished on their own, so the
                // list holds the live forwards and nothing else.
                self.forwards.retain(|h| !h.is_finished());
                self.forwards.push(forward);
            }
            BoxMessage::StartBuild {
                rebuild,
                pkgs,
                reply,
            } => {
                let _ = reply.send(self.start_build(rebuild, pkgs).await);
            }
            BoxMessage::StartCheck { opts, reply } => {
                let _ = reply.send(self.start_check(opts).await);
            }
            BoxMessage::StartMaterialize { opts, reply } => {
                let _ = reply.send(self.start_materialize(opts).await);
            }
            BoxMessage::GetComposition(r) => {
                let _ = r.send(self.composition());
            }
            BoxMessage::ExposeDynamic { port, reply } => {
                // Answers the reply itself, or parks it with the ask it
                // routed to the attached human (NET-045) — either way this
                // handler is done with it.
                self.expose_dynamic(port, reply).await;
            }
            #[cfg(target_os = "linux")]
            BoxMessage::BindHandedPort { address, port } => {
                self.bind_handed_port(address, port).await;
            }
            #[cfg(target_os = "linux")]
            BoxMessage::PublishMoved { from, to, ports } => {
                for port in ports {
                    self.bind_handed_port(to, port).await;
                    self.release_moved_declared(from, to, port).await;
                }
                self.move_exposed_ports(from, to).await;
            }
            BoxMessage::LiveIngress(r) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send(self.live_ingress_snapshot());
            }
            BoxMessage::AskAnswered { id, port, answer } => {
                self.resume_ask(id, port, answer).await;
            }
            BoxMessage::GetRecord(r) => {
                let _ = r.send(self.record.record().await.unwrap());
            }
            BoxMessage::GetNetSwitch(r) => {
                let _ = r.send(Arc::clone(&self.net_switch));
            }
            BoxMessage::GetDenyAllOptOut(r) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send(self.deny_all_opt_out);
            }
            #[cfg(test)]
            BoxMessage::PeekComposition(r) => {
                let _ = r.send(match &self.inner {
                    BoxInner::Active { composition, .. } => composition.clone(),
                    BoxInner::Draft { .. } => None,
                });
            }
            #[cfg(test)]
            BoxMessage::PeekPendingAsks(r) => {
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
            BoxMessage::PeekIngressCells(r) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send((self.live_ingress.clone(), self.publications.clone()));
            }
            #[cfg(test)]
            BoxMessage::CheckPackagesAtFinalize(deadline, r) => {
                self.check_packages_at_finalize = true;
                self.package_check_deadline = deadline;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send(());
            }
            #[cfg(test)]
            BoxMessage::HoldUntil(entered, release) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the holder may already be gone; the hold still ends on its release"
                )]
                let _ = entered.send(());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a dropped release ends the hold as a sent one does"
                )]
                let _ = release.await;
            }
            #[cfg(test)]
            BoxMessage::ForgetComposedGraphNames(r) => {
                self.composed_graph_names = None;
                self.composed_upstream_pin = None;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the asker may already be gone; there is nothing to answer then"
                )]
                let _ = r.send(());
            }
        }
        ControlFlow::Continue(())
    }

    async fn paths(&self) -> BoxPaths {
        let obj = self.record.object().await.unwrap();

        BoxPaths {
            working: obj.workspace_path(),
            cache: obj.cache_path(),
            home: obj.home_path(),
            patches: obj.patches_path(),
            hooks: obj.hooks_path(),
        }
    }
}

/// The test seam for the spec each launch was handed: the test launcher
/// records, per launch, the [`box_runtime::LaunchSpec`] the actor handed
/// it, so a test can prove the actor hands over the stored spec and keeps
/// its hold for the next launch. Keyed by session id, like the seams below.
#[cfg(test)]
pub(crate) mod launch_spec_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use boxes::SessionId;

    use crate::box_runtime::LaunchSpec;

    static OBSERVED: Mutex<Option<HashMap<SessionId, Vec<LaunchSpec>>>> = Mutex::new(None);

    /// The launcher's half: one launch of `id` was handed `spec`.
    pub(super) fn observe(id: SessionId, spec: LaunchSpec) {
        OBSERVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .entry(id)
            .or_default()
            .push(spec);
    }

    /// The spec each launch of `id` was handed, in launch order.
    pub(crate) fn observed(id: SessionId) -> Vec<LaunchSpec> {
        OBSERVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|observed| observed.get(&id).cloned())
            .unwrap_or_default()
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

    use boxes::SessionId;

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

/// How many times the end of a box tries to write its `exited` record.
const EXIT_RECORD_WRITE_ATTEMPTS: u32 = 5;
/// The wait before the next exited-record write, multiplied by the attempt.
const EXIT_RECORD_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

/// Fails the next `n` exited-record writes of one box, so a test can pin the
/// retry in `end_on_entrypoint_return`. Keyed by box id, as
/// [`launch_record_seam`] is.
#[cfg(test)]
pub(crate) mod exit_record_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use boxes::SessionId;

    static FAILING: Mutex<Option<HashMap<SessionId, u32>>> = Mutex::new(None);

    /// Makes the next `n` exited-record writes for `id` fail.
    pub(crate) fn fail_next_writes(id: SessionId, n: u32) {
        FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, n);
    }

    /// Whether this write for `id` fails, using up one injected failure.
    pub(super) fn fail_this_write(id: &SessionId) -> bool {
        let mut failing = FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match failing.as_mut().and_then(|f| f.get_mut(id)) {
            Some(left) if *left > 0 => {
                *left -= 1;
                true
            }
            _ => false,
        }
    }
}

/// The test seam for the record read of a timeout (BOX-037): a test makes
/// the next reads for a box fail, as [`exit_record_seam`] fails a write.
#[cfg(test)]
pub(crate) mod timeout_read_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use boxes::SessionId;

    static FAILING: Mutex<Option<HashMap<SessionId, u32>>> = Mutex::new(None);

    /// Makes the next `n` timeout record reads for `id` fail.
    pub(crate) fn fail_next_reads(id: SessionId, n: u32) {
        FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, n);
    }

    /// Whether this read for `id` fails, using up one injected failure.
    pub(super) fn fail_this_read(id: &SessionId) -> bool {
        let mut failing = FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match failing.as_mut().and_then(|f| f.get_mut(id)) {
            Some(left) if *left > 0 => {
                *left -= 1;
                true
            }
            _ => false,
        }
    }
}

/// The test seam for the grace period of a timeout (BOX-037): a test names
/// a box whose timeout waits `grace` between SIGTERM and SIGKILL, not the
/// stop's ten seconds. Keyed by box id, as [`exit_settle_seam`] is.
#[cfg(test)]
pub(crate) mod timeout_grace_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use boxes::SessionId;

    static GRACE: Mutex<Option<HashMap<SessionId, Duration>>> = Mutex::new(None);

    /// Makes the timeout of box `id` wait `grace` before SIGKILL.
    pub(crate) fn set(id: SessionId, grace: Duration) {
        GRACE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, grace);
    }

    /// The grace a test set for box `id`, if any.
    pub(super) fn grace(id: &SessionId) -> Option<Duration> {
        GRACE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|graces| graces.get(id).copied())
    }
}

/// The test seam for an exit that does not settle (BOX-038): a test names
/// a box whose watched host loop holds its exit back for a while, and
/// whose actor waits a short time for that exit. Keyed by box id, so tests
/// running beside each other never hold each other's exits.
#[cfg(test)]
pub(crate) mod exit_settle_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use boxes::SessionId;

    /// For each box: how long its exit is held, and how long its actor
    /// waits for the exit.
    static HELD: Mutex<Option<HashMap<SessionId, (Duration, Duration)>>> = Mutex::new(None);

    /// Holds the exit of every host loop of box `id` for `hold`, and makes
    /// its actor wait `settle` for it.
    pub(crate) fn hold_exit(id: SessionId, hold: Duration, settle: Duration) {
        HELD.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, (hold, settle));
    }

    fn get(id: &SessionId) -> Option<(Duration, Duration)> {
        HELD.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|held| held.get(id).copied())
    }

    /// How long the exit of box `id` is held.
    pub(super) fn held(id: &SessionId) -> Option<Duration> {
        get(id).map(|(hold, _)| hold)
    }

    /// How long the actor of box `id` waits for a closed host's exit.
    pub(super) fn settle_timeout(id: &SessionId) -> Option<Duration> {
        get(id).map(|(_, settle)| settle)
    }
}

/// The test seam for a resume whose `on_activate` launch does not start in
/// time (BOX-028): a test names a box whose hook launch on resume waits
/// `hold` first, and whose actor waits only `timeout` for that launch.
/// Keyed by box id, so tests running beside each other never slow each
/// other's launches.
#[cfg(test)]
pub(crate) mod resume_launch_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use boxes::SessionId;

    /// For each box: how long its launch waits, and how long its actor
    /// waits for the launch.
    static HELD: Mutex<Option<HashMap<SessionId, (Duration, Duration)>>> = Mutex::new(None);

    /// Makes the resume's hook launch of box `id` wait `hold`, and makes
    /// its actor give up on it after `timeout`.
    pub(crate) fn stall(id: SessionId, hold: Duration, timeout: Duration) {
        HELD.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, (hold, timeout));
    }

    fn get(id: &SessionId) -> Option<(Duration, Duration)> {
        HELD.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|held| held.get(id).copied())
    }

    /// How long the resume's hook launch of box `id` waits.
    pub(super) fn held(id: &SessionId) -> Option<Duration> {
        get(id).map(|(hold, _)| hold)
    }

    /// How long the actor of box `id` waits for the resume's hook launch.
    pub(super) fn timeout(id: &SessionId) -> Option<Duration> {
        get(id).map(|(_, timeout)| timeout)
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

    use boxes::SessionId;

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

    pub(super) fn teardown_guard(id: SessionId) -> Option<Box<dyn sandbox::NetGuard>> {
        let failing = FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let torn_down = Arc::clone(failing.as_ref()?.get(&id)?);
        Some(Box::new(TeardownFlag(torn_down)))
    }

    struct TeardownFlag(Arc<AtomicBool>);

    impl sandbox::NetGuard for TeardownFlag {
        fn teardown(
            self: Box<Self>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
            self.0.store(true, Ordering::SeqCst);
            Box::pin(async {})
        }
    }
}

/// The test seam for a slow record write after a task run's launch: a test
/// names a box whose run launch waits `delay` before it writes the box's
/// `started` event, as a loaded machine's writes can. The run takes the
/// entrypoint's streams only after that write. Keyed by box id, so tests
/// running beside each other never slow each other's launches.
#[cfg(test)]
pub(crate) mod run_record_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use boxes::SessionId;

    static DELAYED: Mutex<Option<HashMap<SessionId, Duration>>> = Mutex::new(None);

    /// Makes every run launch of box `id` wait `delay` before it writes
    /// the box's `started` event.
    pub(crate) fn delay(id: SessionId, delay: Duration) {
        DELAYED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, delay);
    }

    /// How long a run launch of box `id` waits, if a test set a delay.
    pub(super) fn delay_for(id: &SessionId) -> Option<Duration> {
        DELAYED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|delayed| delayed.get(id).copied())
    }
}

/// The test seam for a launch that runs late right after it released the
/// program, as an actor or a host loop on a loaded machine can: a test
/// names a box whose every launch waits `delay` after the release, before
/// it returns. Keyed by box id, so tests running beside each other never
/// slow each other's launches.
#[cfg(test)]
pub(crate) mod after_release_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use boxes::SessionId;

    static DELAYED: Mutex<Option<HashMap<SessionId, Duration>>> = Mutex::new(None);

    /// Makes every launch of box `id` wait `delay` after the release.
    pub(crate) fn delay(id: SessionId, delay: Duration) {
        DELAYED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(id, delay);
    }

    /// How long a launch of box `id` waits after the release, if a test set
    /// a delay.
    pub(super) fn delay_for(id: &SessionId) -> Option<Duration> {
        DELAYED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|delayed| delayed.get(id).copied())
    }
}

/// The test seam that counts, per session id, the releases the box actor
/// sends a held command's host ([`BoxActor::release_held_program`],
/// BOX-245). A test reads how many an attach or an exec sent: one for a
/// command on the terminal that an attach launched, none for any other host.
#[cfg(test)]
pub(crate) mod held_release_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use boxes::SessionId;

    static SENT: Mutex<Option<HashMap<SessionId, usize>>> = Mutex::new(None);

    /// Counts one release sent to the host of `id`.
    pub(crate) fn note(id: SessionId) {
        *SENT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .entry(id)
            .or_default() += 1;
    }

    /// The releases sent to the hosts of `id` so far.
    pub(crate) fn sent(id: SessionId) -> usize {
        SENT.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|sent| sent.get(&id).copied())
            .unwrap_or(0)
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test seam: plain tokio tasks are fine here; the traced-spawn rule is for request handling"
)]
pub(crate) mod mint_attach_seam {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use boxes::SessionId;

    use crate::box_runtime::{HOST_MAILBOX_CAPACITY, HostHandle, WedgedMailbox};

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
                // loop that might still drain it. The task can be the
                // watcher a `host_ip` box's loop runs under, whose abort
                // only asks the loop to abort, so wait on the mailbox
                // itself.
                launched.1.abort();
                let _ = (&mut launched.1).await;
                launched.0.closed().await;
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
                launched.0.closed().await;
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

    use boxes::SessionId;

    use crate::net::listeners::BoxPublications;
    use crate::net::policy::ControlChannel;
    use crate::net::switch::BoxGate;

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
        pub(crate) gate: Arc<BoxGate>,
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

impl BoxHandle {
    /// Stops the box and keeps its record (BOX-013): SIGTERM to every
    /// process, `grace` to end, then SIGKILL to the rest, or SIGKILL at once
    /// with `force`. Answers how the box ended. The actor ends with the box.
    pub(crate) async fn stop_box(
        &self,
        force: bool,
        grace: std::time::Duration,
    ) -> Result<boxes::core::record::StopEnding, std::io::Error> {
        let (reply, recv) = oneshot::channel();
        if force {
            // Before the queue: a graceful stop that the actor runs now
            // reads it in its grace period and sends SIGKILL at once.
            self.3.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        // A send error means the actor is gone: the recv fails as well.
        let _ = self
            .0
            .send(BoxMessage::StopBox {
                force,
                grace,
                reply,
            })
            .await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::other(
                "the session ended before its stop finished",
            ))
        })
    }

    /// Resumes a stopped or exited box with no client attached (BOX-030,
    /// BCLI-007). Answers whether the box resumed: `false` for a box that
    /// was running already.
    pub(crate) async fn resume_detached(&self, conn_username: String) -> Result<bool, AttachError> {
        let (reply, recv) = oneshot::channel();
        // A send error means the actor is gone: the recv fails as well.
        let _ = self
            .0
            .send(BoxMessage::ResumeDetached {
                session_hnd: self.clone(),
                conn_username,
                reply,
            })
            .await;
        recv.await.unwrap_or_else(|_| {
            Err(AttachError::LoadoutFailed(std::io::Error::other(
                "The box ended before its resume finished.",
            )))
        })
    }

    /// Restarts a box that runs until it is stopped (BOX-176), with `grace`
    /// between SIGTERM and SIGKILL when it stops a running box. Answers
    /// whether the box was running.
    pub(crate) async fn restart_box(
        &self,
        conn_username: String,
        grace: std::time::Duration,
    ) -> Result<bool, RestartError> {
        let (reply, recv) = oneshot::channel();
        // A send error means the actor is gone: the recv fails as well.
        let _ = self
            .0
            .send(BoxMessage::RestartBox {
                session_hnd: self.clone(),
                conn_username,
                grace,
                reply,
            })
            .await;
        recv.await.unwrap_or_else(|_| {
            Err(RestartError::Failed(std::io::Error::other(
                "The session ended before its restart finished.",
            )))
        })
    }
}

// `pub(crate)`: the env channel's tests reach the stand-in forwarder and the
// session fixtures this module owns, so a reply's honesty is read against a
// real session's publish rather than a parallel fixture of it; and the
// session-host tests, which host the runtime port-publish ask tests (NET-045)
// and drive them through the session actor's own flow, reuse them too.
/// Whether a record in `status` is kept by
/// [`BoxMessage::DestroyIfUnfinalized`]. Only a box that has not finished
/// activating (`Pending`, `Materializing`) is destroyed. An `Active` box and
/// an ended one (`Stopped`, `Exited`, whose record BOX-018 retains) are kept.
/// The match is exhaustive so a new state needs a decision here.
fn survives_conditional_destroy(status: BoxState) -> bool {
    match status {
        BoxState::Pending | BoxState::Materializing => false,
        BoxState::Active | BoxState::Stopped | BoxState::Exited => true,
    }
}

#[cfg(test)]
mod destroy_if_unfinalized_tests {
    use super::{BoxState, survives_conditional_destroy};

    #[test]
    fn destroy_if_unfinalized_keeps_a_stopped_or_exited_record() {
        assert!(survives_conditional_destroy(BoxState::Stopped));
        assert!(survives_conditional_destroy(BoxState::Exited));
        assert!(survives_conditional_destroy(BoxState::Active));
    }

    #[test]
    fn destroy_if_unfinalized_destroys_a_pending_or_materializing_record() {
        assert!(!survives_conditional_destroy(BoxState::Pending));
        assert!(!survives_conditional_destroy(BoxState::Materializing));
    }
}

#[cfg(test)]
pub(crate) mod tests;
