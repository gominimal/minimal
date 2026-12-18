//! Listen-published ingress: polls the box's listening sockets through its leader's `/proc` entry,
//! publishes each new port the shared verdict permits ([`BoxGate::listen_verdict`]) and withdraws
//! it when the listener closes. Only runtime-published ports are touched, never declared ones. A
//! port is reserved in [`BoxPublications`] before the switch is asked to bind, so the watcher and
//! `min net expose` never bind it twice. Polling is the only way to learn of a listener:
//! `/proc/<pid>/net/tcp` emits no change notification.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::LazyLock;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::sync::watch;

use boxes::IpProto;
use boxes::core::egress::ListenVerdict;

use super::policy::{
    ControlChannel, ExposedMapping, expose_mapping, log_withdrawal, unexpose_mapping,
};
use super::switch::BoxGate;

const LISTEN_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Passes the stop's withdrawal ([`WatchState::withdraw_all`]) makes at forwards still standing.
/// Bounded so a control channel that is down outright cannot hang the stop.
const WITHDRAW_PASSES: usize = 3;

/// The longest wait between attempts to publish a permitted port.
/// The backoff doubles off the poll interval once per refusal.
const PUBLISH_RETRY_CAP: Duration = Duration::from_secs(30);

/// The deadline shared by every attempt of an admitted-port report. The publish holds the box's
/// actor while it waits, so the bound covers the dials, reply waits and backoffs, and each attempt
/// gets an equal share ([`attempt_deadline`]).
const REPORT_DEADLINE: Duration = Duration::from_secs(10);

/// One attempt only, because a second could open a second grant.
const BUILD_GRANT_DEADLINE: Duration = minimald_rpc::BUILD_GRANT_ASK_DEADLINE;

/// The deadline shared by every attempt of a withdrawn-port report. Shorter than a publish's
/// because withdrawal is teardown.
pub(crate) const WITHDRAW_REPORT_DEADLINE: Duration = Duration::from_secs(5);

/// The host's admit is idempotent per port and protocol, so a lost reply is retried and never
/// re-decided. A report the host refused is answered, not retried.
const REPORT_ATTEMPTS: usize = 5;

const REPORT_BACKOFF: Duration = Duration::from_millis(100);

/// Fewer than a publish: a withdrawal the host never recorded leaves a stale row entry, never a
/// live forward.
const WITHDRAW_REPORT_ATTEMPTS: usize = 3;

/// The VM host daemon's report door. A native host has none.
#[derive(Debug, Clone)]
enum BoxReportChannel {
    /// The VM host daemon's report door, over the shuttle at this host CID.
    Vsock { cid: u32 },
    #[cfg(test)]
    Unix(std::path::PathBuf),
}

/// Stand-in report doors for tests, keyed by the switch control socket the session's reports ride.
/// Consulted on every call so the watcher's repeated polls reach it.
#[cfg(test)]
static VM_REPORT_SEAM: LazyLock<Mutex<HashMap<std::path::PathBuf, std::path::PathBuf>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
pub(crate) fn seed_vm_report_door_for_tests(
    control_socket: &Path,
    door: impl Into<std::path::PathBuf>,
) {
    VM_REPORT_SEAM
        .lock()
        .expect("the vm report seam lock poisoned")
        .insert(control_socket.to_path_buf(), door.into());
}

#[cfg(test)]
pub(crate) fn clear_vm_report_door_for_tests(control_socket: &Path) {
    VM_REPORT_SEAM
        .lock()
        .expect("the vm report seam lock poisoned")
        .remove(control_socket);
}

/// The report channel for the switch at `control`, or `None` on a native host.
fn box_report_channel(control: &ControlChannel) -> Option<BoxReportChannel> {
    #[cfg(test)]
    if let ControlChannel::Unix(sock) = control {
        let seam = VM_REPORT_SEAM
            .lock()
            .expect("the vm report seam lock poisoned");
        if let Some(door) = seam.get(sock) {
            return Some(BoxReportChannel::Unix(door.clone()));
        }
    }
    match control {
        ControlChannel::Vsock { cid, .. } => Some(BoxReportChannel::Vsock { cid: *cid }),
        ControlChannel::Unix(_) => None,
    }
}

/// One JSON request line in, one JSON reply line back.
///
/// The write is not followed by a shutdown: on the KVM libkrun `add_vsock_port2(listen=false)`
/// shuttle a close started from either end drops that end's still-buffered bytes. This side waits
/// for the reply and the door holds its end open until this side drops the stream.
async fn report_round<S>(
    stream: S,
    request: &minimald_rpc::BoxControlRequest,
) -> io::Result<minimald_rpc::BoxControlReply>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use minimald_rpc::lines::{MAX_REPLY_LINE_BYTES, read_line, write_json_line};
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
    let mut line = Vec::new();
    write_json_line(&mut line, request)
        .map_err(|error| io::Error::other(format!("the port report did not serialize: {error}")))?;
    let mut stream = stream;
    stream.write_all(&line).await?;
    // One byte past the bound lets the shared reader tell a long line from a full one.
    let mut raw = Vec::new();
    tokio::io::BufReader::new((&mut stream).take(MAX_REPLY_LINE_BYTES as u64 + 1))
        .read_until(b'\n', &mut raw)
        .await?;
    let reply = read_line(&mut raw.as_slice(), MAX_REPLY_LINE_BYTES)?.unwrap_or_default();
    if reply.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the VM host daemon closed the connection without answering",
        ));
    }
    serde_json_lenient::from_str(reply.trim()).map_err(|error| {
        io::Error::other(format!("the port report's reply did not parse: {error}"))
    })
}

/// An equal share of `total` across `attempts`, capped at `deadline`.
/// A reply that never arrives then costs one share, so the later attempts still run.
fn attempt_deadline(
    deadline: tokio::time::Instant,
    total: Duration,
    attempts: usize,
) -> tokio::time::Instant {
    let share = total / u32::try_from(attempts).unwrap_or(u32::MAX).max(1);
    deadline.min(tokio::time::Instant::now() + share)
}

/// Times out the dial and exchange as a whole at `deadline`, so a door that accepts and then stalls
/// cannot hang the caller.
async fn report_exchange(
    channel: &BoxReportChannel,
    request: &minimald_rpc::BoxControlRequest,
    deadline: tokio::time::Instant,
) -> io::Result<minimald_rpc::BoxControlReply> {
    tokio::time::timeout_at(deadline, async {
        match channel {
            BoxReportChannel::Vsock { cid } => {
                let stream = crate::cloexec_vsock::connect(tokio_vsock::VsockAddr::new(
                    *cid,
                    minimald_rpc::VM_HOST_BOX_REPORT_PORT,
                ))
                .await?;
                report_round(stream, request).await
            }
            #[cfg(test)]
            BoxReportChannel::Unix(door) => {
                let stream = tokio::net::UnixStream::connect(door).await?;
                report_round(stream, request).await
            }
        }
    })
    .await
    .map_err(|_elapsed| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "the VM host daemon's answer did not arrive before its deadline",
        )
    })?
}

/// Whether the box's row and grant are held outside the VM, on the VM host daemon.
/// A native host keeps every decision in this daemon, its ask dialog included.
pub(crate) fn reports_to_vm_host(control: &ControlChannel) -> bool {
    box_report_channel(control).is_some()
}

pub(crate) enum BuildGrantAnswer {
    Opened(minimald_rpc::OpenedBuildGrant),
    NoGrant,
    NoDoor,
}

/// A failed ask opens nothing, so the build follows the box's own rules, the narrower reach.
pub(crate) async fn open_build_grant(
    control: &ControlChannel,
    box_id: boxes::BoxId,
    spec_hash: &str,
) -> BuildGrantAnswer {
    let Some(channel) = box_report_channel(control) else {
        return BuildGrantAnswer::NoDoor;
    };
    let request =
        minimald_rpc::BoxControlRequest::OpenBuildGrant(minimald_rpc::OpenBuildGrantRequest {
            session_id: box_id,
            spec_hash: spec_hash.to_string(),
        });
    let deadline = tokio::time::Instant::now() + BUILD_GRANT_DEADLINE;
    match report_exchange(&channel, &request, deadline).await {
        Ok(minimald_rpc::BoxControlReply::BuildGrantOpened(opened)) => {
            BuildGrantAnswer::Opened(*opened)
        }
        Ok(minimald_rpc::BoxControlReply::NoBuildGrant { .. }) => BuildGrantAnswer::NoGrant,
        Ok(other) => {
            tracing::warn!(reply = ?other, "the VM host daemon opened no build grant");
            BuildGrantAnswer::NoGrant
        }
        Err(error) => {
            tracing::warn!(%error, "the build grant ask was not answered");
            BuildGrantAnswer::NoGrant
        }
    }
}

/// A failed signal leaves the grant to its host-side deadline.
pub(crate) async fn close_build_grant(control: &ControlChannel, grant_row: &str) {
    let request =
        minimald_rpc::BoxControlRequest::CloseBuildGrant(minimald_rpc::CloseBuildGrantRequest {
            grant_row: grant_row.to_string(),
        });
    signal_build_grants(control, &request).await;
}

pub(crate) async fn drop_build_table(control: &ControlChannel, box_id: boxes::BoxId) {
    let request =
        minimald_rpc::BoxControlRequest::DropBuildTable(minimald_rpc::DropBuildTableRequest {
            session_id: box_id,
        });
    signal_build_grants(control, &request).await;
}

/// A native host runs no Box Egress Proxy, so nothing is sent there.
/// A report the host does not answer is logged, and the box's destroy revokes the lane later.
pub(crate) async fn revoke_ended_run(control: &ControlChannel, box_id: minimald_rpc::BoxId) {
    let Some(channel) = box_report_channel(control) else {
        return;
    };
    let request =
        minimald_rpc::BoxControlRequest::RevokeEndedRun(minimald_rpc::RevokeEndedRunRequest {
            box_id,
        });
    let deadline = tokio::time::Instant::now() + REPORT_DEADLINE;
    match report_exchange(&channel, &request, deadline).await {
        Ok(minimald_rpc::BoxControlReply::RunRevoked { run_revoked }) => {
            tracing::info!(%box_id, run_revoked, "reported the ended run to the VM host daemon");
        }
        Ok(other) => tracing::warn!(
            %box_id,
            reply = ?other,
            "the VM host daemon did not revoke the ended run's lane; its destroy revokes it"
        ),
        Err(error) => tracing::warn!(
            %box_id,
            %error,
            "the ended run was not reported to the VM host daemon; its destroy revokes its lane"
        ),
    }
}

async fn signal_build_grants(control: &ControlChannel, request: &minimald_rpc::BoxControlRequest) {
    let Some(channel) = box_report_channel(control) else {
        return;
    };
    let deadline = tokio::time::Instant::now() + REPORT_DEADLINE;
    if let Err(error) = report_exchange(&channel, request, deadline).await {
        tracing::warn!(%error, "a build grant signal was not answered");
    }
}

/// `None` when the host could not be asked: a native host, or no answer within [`REPORT_DEADLINE`].
/// The caller reads `None` as no row, fail-closed. The host answers for `box_id` alone: a row it
/// handed another box at the address is not this box's.
pub(crate) async fn host_row_standing(
    control: &ControlChannel,
    switch_address: Ipv4Addr,
    box_id: minimald_rpc::BoxId,
) -> Option<bool> {
    row_standing_read(
        control,
        minimald_rpc::RowStandingRequest {
            switch_address,
            box_id: Some(box_id),
            build_row_of: None,
        },
    )
    .await
}

/// `None` when the host cannot be asked.
pub(crate) async fn build_row_standing(
    control: &ControlChannel,
    task_address: Ipv4Addr,
    box_id: boxes::BoxId,
) -> Option<bool> {
    row_standing_read(
        control,
        minimald_rpc::RowStandingRequest {
            switch_address: task_address,
            box_id: None,
            build_row_of: Some(box_id),
        },
    )
    .await
}

async fn row_standing_read(
    control: &ControlChannel,
    request: minimald_rpc::RowStandingRequest,
) -> Option<bool> {
    let switch_address = request.switch_address;
    let channel = box_report_channel(control)?;
    let request = minimald_rpc::BoxControlRequest::RowStanding(request);
    let deadline = tokio::time::Instant::now() + REPORT_DEADLINE;
    for attempt in 1..=REPORT_ATTEMPTS {
        let bound = attempt_deadline(deadline, REPORT_DEADLINE, REPORT_ATTEMPTS);
        match report_exchange(&channel, &request, bound).await {
            Ok(minimald_rpc::BoxControlReply::RowStanding { row_standing, .. }) => {
                return Some(row_standing);
            }
            Ok(other) => {
                tracing::warn!(
                    %switch_address,
                    reply = ?other,
                    "the VM host daemon answered the row read with another verb's reply"
                );
                return None;
            }
            Err(error) => {
                tracing::debug!(%switch_address, attempt, %error, "the row read was not answered");
            }
        }
        if attempt < REPORT_ATTEMPTS {
            if tokio::time::Instant::now() + REPORT_BACKOFF >= deadline {
                break;
            }
            tokio::time::sleep(REPORT_BACKOFF).await;
        }
    }
    None
}

/// `None` on a native host, where this daemon's own store mints the id. An error when the door
/// refused or did not answer within [`REPORT_DEADLINE`]: the caller refuses the create, because no
/// other source may name the box's id. One token is made per call and sent on every attempt, so a
/// retry after a lost reply gets the same id, and a create for an already claimed row is refused.
/// `host_ip_name` is the creation name of a `host_ip` box, which has no row: the host answers with
/// the id the box's registration minted under that name, or a fresh id.
pub(crate) async fn mint_box_id(
    control: &ControlChannel,
    switch_address: Option<Ipv4Addr>,
    host_ip_name: Option<String>,
) -> Option<io::Result<minimald_rpc::BoxId>> {
    let channel = box_report_channel(control)?;
    let request = minimald_rpc::BoxControlRequest::MintBoxId(minimald_rpc::MintBoxIdRequest {
        switch_address,
        create_token: Some(uuid::Uuid::new_v4().simple().to_string()),
        host_ip_name,
    });
    let deadline = tokio::time::Instant::now() + REPORT_DEADLINE;
    let mut last = io::Error::new(io::ErrorKind::TimedOut, "the deadline passed");
    for attempt in 1..=REPORT_ATTEMPTS {
        let bound = attempt_deadline(deadline, REPORT_DEADLINE, REPORT_ATTEMPTS);
        match report_exchange(&channel, &request, bound).await {
            Ok(minimald_rpc::BoxControlReply::BoxIdMinted { minted_box_id }) => {
                return Some(Ok(minted_box_id));
            }
            Ok(minimald_rpc::BoxControlReply::Error { error }) => {
                tracing::warn!(?switch_address, %error, "the VM host daemon refused the box id mint");
                return Some(Err(io::Error::other(error)));
            }
            Ok(other) => {
                tracing::warn!(
                    ?switch_address,
                    reply = ?other,
                    "the VM host daemon answered the box id mint with another verb's reply"
                );
                return Some(Err(io::Error::other(
                    "the VM host daemon answered with something other than a box id",
                )));
            }
            Err(error) => {
                tracing::debug!(?switch_address, attempt, %error, "the box id mint was not answered");
                last = error;
            }
        }
        if attempt < REPORT_ATTEMPTS {
            if tokio::time::Instant::now() + REPORT_BACKOFF >= deadline {
                break;
            }
            tokio::time::sleep(REPORT_BACKOFF).await;
        }
    }
    // The caller refuses the create with this text as its reply, so it is worded for the client.
    tracing::warn!(?switch_address, error = %last, "the box id mint was never answered");
    // The kind marks "no answer" for the caller. The transport's error goes to the log, not the
    // client.
    Some(Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "it did not answer in time",
    )))
}

/// `None` when the host could not be asked: a native host, which runs no proxy, or no answer within
/// [`REPORT_DEADLINE`]. The caller reads `None` as not live, so a steered name fails closed with
/// SERVFAIL.
pub(crate) async fn proxy_listening(control: &ControlChannel) -> Option<bool> {
    let channel = box_report_channel(control)?;
    let request = minimald_rpc::BoxControlRequest::ProxyListening;
    let deadline = tokio::time::Instant::now() + REPORT_DEADLINE;
    for attempt in 1..=REPORT_ATTEMPTS {
        let bound = attempt_deadline(deadline, REPORT_DEADLINE, REPORT_ATTEMPTS);
        match report_exchange(&channel, &request, bound).await {
            Ok(minimald_rpc::BoxControlReply::ProxyListening { listening }) => {
                return Some(listening);
            }
            Ok(other) => {
                tracing::warn!(
                    reply = ?other,
                    "the VM host daemon answered the proxy-listening read with another \
                     verb's reply"
                );
                return None;
            }
            Err(error) => {
                tracing::debug!(attempt, %error, "the proxy-listening read was not answered");
            }
        }
        if attempt < REPORT_ATTEMPTS {
            if tokio::time::Instant::now() + REPORT_BACKOFF >= deadline {
                break;
            }
            tokio::time::sleep(REPORT_BACKOFF).await;
        }
    }
    None
}

/// Raises one ask with the VM host daemon, because an expose decided `ask` on a VM-backed host is
/// answered by the human on the host. Only the row key, port and protocol cross, since the guest
/// can raise a question but neither phrase nor answer it.
///
/// The dial is bounded by [`REPORT_DEADLINE`], the reply is not: the connection is held until the
/// ask ends. Dropping the future closes the connection, which the host takes as this ask's
/// withdrawal.
///
/// # Errors
///
/// The door could not be dialled, closed without answering, or answered with something other than
/// the ask's end. A native host has no door at all. Each is an ask nobody answered, and the caller
/// fails it closed.
pub(crate) async fn report_ask(
    control: &ControlChannel,
    switch_address: Ipv4Addr,
    port: u16,
) -> io::Result<minimald_rpc::AskAdmitOutcome> {
    let Some(channel) = box_report_channel(control) else {
        return Err(io::Error::other(
            "a native host has no VM host daemon to raise an ask with",
        ));
    };
    let request = minimald_rpc::BoxControlRequest::AdmitAsk(minimald_rpc::AdmitAskRequest {
        switch_address,
        port,
        proto: IpProto::Tcp,
    });
    let dial_timeout = |_elapsed| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "the port prompt did not get an answer in time",
        )
    };
    let reply = match &channel {
        BoxReportChannel::Vsock { cid } => {
            let stream = tokio::time::timeout(
                REPORT_DEADLINE,
                crate::cloexec_vsock::connect(tokio_vsock::VsockAddr::new(
                    *cid,
                    minimald_rpc::VM_HOST_BOX_REPORT_PORT,
                )),
            )
            .await
            .map_err(dial_timeout)??;
            report_round(stream, &request).await?
        }
        #[cfg(test)]
        BoxReportChannel::Unix(door) => {
            let stream =
                tokio::time::timeout(REPORT_DEADLINE, tokio::net::UnixStream::connect(door))
                    .await
                    .map_err(dial_timeout)??;
            report_round(stream, &request).await?
        }
    };
    match reply {
        minimald_rpc::BoxControlReply::AskAdmit(outcome) => Ok(outcome),
        minimald_rpc::BoxControlReply::Error { error } => Err(io::Error::other(format!(
            "the port prompt was refused: {error}"
        ))),
        other => {
            // The reply itself goes to the log, not to the person.
            tracing::warn!(reply = ?other, "the port prompt got an unexpected reply");
            Err(io::Error::other(
                "the port prompt got an answer it could not read",
            ))
        }
    }
}

/// Reports one runtime-published port as admitted to the VM host daemon.
/// A refusal comes back as [`io::Error`] carrying the grant's reason.
///
/// A lost reply is retried within [`REPORT_ATTEMPTS`] under the one [`REPORT_DEADLINE`].
/// A transport failure that outlives the attempts fails closed, and because the host may have
/// recorded the port before its reply was lost, a best-effort withdrawal is reported first.
/// A native host reports nowhere: [`Ok`] without a round trip.
pub(crate) async fn report_admitted_port(
    control: &ControlChannel,
    switch_address: Ipv4Addr,
    port: u16,
    source: minimald_rpc::PortReportSource,
) -> io::Result<()> {
    let Some(channel) = box_report_channel(control) else {
        return Ok(());
    };
    let request = minimald_rpc::BoxControlRequest::AdmitPort(minimald_rpc::AdmitPortRequest {
        switch_address,
        port,
        proto: IpProto::Tcp,
        source,
    });
    let deadline = tokio::time::Instant::now() + REPORT_DEADLINE;
    let mut unanswered = None;
    for attempt in 1..=REPORT_ATTEMPTS {
        let bound = attempt_deadline(deadline, REPORT_DEADLINE, REPORT_ATTEMPTS);
        match report_exchange(&channel, &request, bound).await {
            Ok(minimald_rpc::BoxControlReply::PortRecorded { .. }) => return Ok(()),
            Ok(minimald_rpc::BoxControlReply::Error { error }) => {
                // The grant's refusal is not retried: the next attempt would draw the same one.
                return Err(io::Error::other(format!(
                    "the request to open the port was refused: {error}"
                )));
            }
            Ok(other) => {
                // Not the admit's own answer, so not a decision: the host's row may name the port,
                // and the unwind below withdraws it.
                tracing::warn!(reply = ?other, "the request to open the port got an unexpected reply");
                unanswered = Some(io::Error::other(
                    "the request to open the port got an answer it could not read",
                ));
                break;
            }
            // No reply: retried, since the host's admit is idempotent.
            Err(error) => unanswered = Some(error),
        }
        if attempt < REPORT_ATTEMPTS {
            if tokio::time::Instant::now() + REPORT_BACKOFF >= deadline {
                break;
            }
            tokio::time::sleep(REPORT_BACKOFF).await;
        }
    }
    let unanswered = unanswered.expect("the loop ran at least once without deciding");
    let unanswered = if unanswered.kind() == io::ErrorKind::TimedOut {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "the request to open the port did not get an answer in time",
        )
    } else {
        unanswered
    };
    // The host may have recorded the port before its reply was lost, so the unwind withdraws it
    // there. Best-effort, because a withdrawal the door never answers leaves only a stale row
    // entry.
    if let Err(error) = withdraw_report(&channel, switch_address, port, source).await {
        tracing::warn!(
            port,
            reason = %error,
            "withdrawing an unconfirmed port report from the VM host daemon \
             failed; the host's row may still name it"
        );
    }
    Err(unanswered)
}

/// Reports one runtime-published port as withdrawn to the VM host daemon, so the host's row stops
/// naming a port nothing publishes. The host never refuses a withdrawal, so any reply ends the
/// report. A reply that never arrives is retried fewer times than a publish's, under
/// [`WITHDRAW_REPORT_DEADLINE`].
pub(crate) async fn report_withdrawn_port(
    control: &ControlChannel,
    switch_address: Ipv4Addr,
    port: u16,
    source: minimald_rpc::PortReportSource,
) -> io::Result<()> {
    let Some(channel) = box_report_channel(control) else {
        return Ok(());
    };
    withdraw_report(&channel, switch_address, port, source).await
}

/// [`report_withdrawn_port`] for an unwind with no caller to hand a failure to. A withdrawal the
/// door does not answer is logged and left as a stale row entry, cleared at the box's destroy.
pub(crate) async fn unreport_port(
    control: &ControlChannel,
    switch_address: Ipv4Addr,
    port: u16,
    source: minimald_rpc::PortReportSource,
) {
    if let Err(error) = report_withdrawn_port(control, switch_address, port, source).await {
        tracing::warn!(
            port,
            source = ?source,
            reason = %error,
            "withdrawing a port report from the VM host daemon after its publish \
             unwound failed; the host's row may still name it"
        );
    }
}

/// Where one box's audit reports go. Registered only on a VM host, while the box's listen watcher
/// runs.
#[derive(Debug, Clone)]
struct HostAuditRoute {
    box_name: String,
    channel: BoxReportChannel,
}

/// Live audit routes by the box's switch address. The relay's drop line knows the box by its lease
/// and the expose decision record by its name, so both look here.
static HOST_AUDIT_ROUTES: std::sync::LazyLock<Mutex<HashMap<Ipv4Addr, HostAuditRoute>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// The most audit reports in flight at once. A report past it is not sent, so a box that refuses
/// frames in a loop cannot grow the daemon's tasks.
const HOST_AUDIT_IN_FLIGHT: usize = 64;

static HOST_AUDIT_SENDING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A native host's control channel has no door, so nothing is registered there.
fn register_host_audit_route(box_name: &str, switch_address: Ipv4Addr, control: &ControlChannel) {
    let channel = match control {
        ControlChannel::Vsock { cid, .. } => BoxReportChannel::Vsock { cid: *cid },
        ControlChannel::Unix(_) => return,
    };
    HOST_AUDIT_ROUTES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            switch_address,
            HostAuditRoute {
                box_name: box_name.to_string(),
                channel,
            },
        );
}

fn deregister_host_audit_route(box_name: &str, switch_address: Ipv4Addr) {
    let mut routes = HOST_AUDIT_ROUTES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if routes
        .get(&switch_address)
        .is_some_and(|route| route.box_name == box_name)
    {
        routes.remove(&switch_address);
    }
}

/// The harness runs boxes on a native-shaped switch, which registers no route of its own.
#[cfg(test)]
pub(crate) fn seed_host_audit_route_for_tests(
    box_name: &str,
    switch_address: Ipv4Addr,
    door: impl Into<std::path::PathBuf>,
) {
    HOST_AUDIT_ROUTES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            switch_address,
            HostAuditRoute {
                box_name: box_name.to_string(),
                channel: BoxReportChannel::Unix(door.into()),
            },
        );
}

#[cfg(test)]
pub(crate) fn clear_host_audit_route_for_tests(box_name: &str, switch_address: Ipv4Addr) {
    deregister_host_audit_route(box_name, switch_address);
}

/// Best-effort: the in-VM record is already written or has failed on its own, so an unreachable
/// host costs only the host's copy.
fn send_host_audit(channel: BoxReportChannel, request: minimald_rpc::BoxControlRequest) {
    use std::sync::atomic::Ordering;
    if HOST_AUDIT_SENDING.fetch_add(1, Ordering::AcqRel) >= HOST_AUDIT_IN_FLIGHT {
        HOST_AUDIT_SENDING.fetch_sub(1, Ordering::AcqRel);
        tracing::debug!(
            request = ?request,
            "too many audit reports are in flight; the host keeps no copy of this one"
        );
        return;
    }
    // A caller off a runtime (a sync test) has nothing to send on.
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        HOST_AUDIT_SENDING.fetch_sub(1, Ordering::AcqRel);
        return;
    };
    runtime.spawn(async move {
        let deadline = tokio::time::Instant::now() + REPORT_DEADLINE;
        match report_exchange(&channel, &request, deadline).await {
            Ok(minimald_rpc::BoxControlReply::Audited { .. }) => {}
            Ok(other) => tracing::debug!(
                reply = ?other,
                "the VM host daemon did not take an audit report"
            ),
            Err(error) => tracing::debug!(
                %error,
                "an audit report did not reach the VM host daemon"
            ),
        }
        HOST_AUDIT_SENDING.fetch_sub(1, Ordering::AcqRel);
    });
}

/// A box with an audit route is named by its switch address, otherwise by `box_id` over the VM host
/// door of `control`. Nothing is sent on a native host, or when neither key is known.
pub(crate) fn report_expose_decision(
    record: &crate::audit::DecisionRecord,
    box_id: Option<boxes::BoxId>,
    control: Option<&ControlChannel>,
) {
    let box_name = record.box_name.as_str();
    let route = HOST_AUDIT_ROUTES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(_, route)| route.box_name == box_name)
        .map(|(switch_address, route)| (*switch_address, route.channel.clone()));
    let (switch_address, box_id, channel) = match route {
        Some((switch_address, channel)) => (Some(switch_address), None, channel),
        None => {
            let Some(box_id) = box_id else {
                return;
            };
            let Some(channel) = control.and_then(box_report_channel) else {
                return;
            };
            (None, Some(box_id), channel)
        }
    };
    send_host_audit(
        channel,
        minimald_rpc::BoxControlRequest::ReportExposeDecision(minimald_rpc::ExposeDecisionReport {
            switch_address,
            box_id,
            port: record.port,
            decision: record.decision,
            decided_by: match record.decided_by {
                crate::audit::DecidedBy::BoxPolicy => minimald_rpc::ExposeDecidedBy::BoxPolicy,
                crate::audit::DecidedBy::AttachedHuman => {
                    minimald_rpc::ExposeDecidedBy::AttachedHuman
                }
                crate::audit::DecidedBy::Daemon => minimald_rpc::ExposeDecidedBy::Daemon,
            },
            outcome: match record.outcome {
                crate::audit::DecisionOutcome::Published => {
                    minimald_rpc::ExposeDecisionOutcome::Published
                }
                crate::audit::DecisionOutcome::Refused => {
                    minimald_rpc::ExposeDecisionOutcome::Refused
                }
                crate::audit::DecisionOutcome::PublishFailed => {
                    minimald_rpc::ExposeDecisionOutcome::PublishFailed
                }
            },
        }),
    );
}

/// Called when the relay's rate-limited drop line fires, so the report shares that limit.
/// Nothing is sent for a box with no audit route.
pub(crate) fn report_refused_egress(
    switch_address: Ipv4Addr,
    destination: Option<std::net::SocketAddrV4>,
    proto: &str,
    rule: &str,
) {
    let channel = HOST_AUDIT_ROUTES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&switch_address)
        .map(|route| route.channel.clone());
    let Some(channel) = channel else {
        return;
    };
    let clamp = |text: &str| {
        let mut end = text.len().min(minimald_rpc::REFUSED_EGRESS_TEXT_MAX);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text[..end].to_string()
    };
    send_host_audit(
        channel,
        minimald_rpc::BoxControlRequest::ReportRefusedEgress(minimald_rpc::RefusedEgressReport {
            switch_address,
            destination,
            proto: clamp(proto),
            rule: clamp(rule),
            name: None,
        }),
    );
}

pub(crate) const REFUSED_NAME_RULE: &str = "allow_dns_hosts";

/// Called when the DNS gate's rate-limited refusal line fires, so the report shares that limit.
/// `query_type` rides as the report's protocol.
/// Nothing is sent for a box with no audit route, which is every box on a native host.
pub(crate) fn report_refused_name(switch_address: Ipv4Addr, name: &str, query_type: &str) {
    let channel = HOST_AUDIT_ROUTES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&switch_address)
        .map(|route| route.channel.clone());
    let Some(channel) = channel else {
        return;
    };
    let clamp = |text: &str, max: usize| {
        let mut end = text.len().min(max);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.get(..end).unwrap_or_default().to_string()
    };
    send_host_audit(
        channel,
        minimald_rpc::BoxControlRequest::ReportRefusedEgress(minimald_rpc::RefusedEgressReport {
            switch_address,
            destination: None,
            proto: clamp(query_type, minimald_rpc::REFUSED_EGRESS_TEXT_MAX),
            rule: REFUSED_NAME_RULE.to_string(),
            name: Some(clamp(name, minimald_rpc::REFUSED_NAME_MAX)),
        }),
    );
}

/// Shared by [`report_withdrawn_port`] and the unwind of an admit whose reply never arrived.
async fn withdraw_report(
    channel: &BoxReportChannel,
    switch_address: Ipv4Addr,
    port: u16,
    source: minimald_rpc::PortReportSource,
) -> io::Result<()> {
    let request =
        minimald_rpc::BoxControlRequest::WithdrawPort(minimald_rpc::WithdrawPortRequest {
            switch_address,
            port,
            proto: IpProto::Tcp,
            source,
        });
    let deadline = tokio::time::Instant::now() + WITHDRAW_REPORT_DEADLINE;
    let mut unanswered = None;
    for attempt in 1..=WITHDRAW_REPORT_ATTEMPTS {
        let bound = attempt_deadline(deadline, WITHDRAW_REPORT_DEADLINE, WITHDRAW_REPORT_ATTEMPTS);
        match report_exchange(channel, &request, bound).await {
            // The host never refuses a withdrawal, and a row that held nothing is the goal state,
            // so any reply ends it.
            Ok(_) => return Ok(()),
            Err(error) => unanswered = Some(error),
        }
        if attempt < WITHDRAW_REPORT_ATTEMPTS {
            if tokio::time::Instant::now() + REPORT_BACKOFF >= deadline {
                break;
            }
            tokio::time::sleep(REPORT_BACKOFF).await;
        }
    }
    Err(unanswered.expect("the loop ran at least once without deciding"))
}

/// Everything a box's listener watcher needs, gathered by the launch that attached the box.
pub struct ListenPlan {
    box_name: String,
    /// Where a publication's forward delivers.
    lease: Ipv4Addr,
    /// Where a publication binds.
    published: Ipv4Addr,
    control: ControlChannel,
    gate: Arc<BoxGate>,
    publications: BoxPublications,
    state_dir: PathBuf,
    /// Records each published port as held by this box's session id, so a declared publish of the
    /// same port elsewhere sees the holder and yields. `None` when the launch carried no registry.
    hostnames: Option<Arc<RwLock<crate::net::dns::HostnameRegistry>>>,
    box_id: boxes::BoxId,
}

impl ListenPlan {
    /// Assembles the plan from the facts its launch holds. The gate must be the one the box's relay
    /// registered, and the publication set the one the runtime expose surface reads, so the two
    /// surfaces never bind the same port. `state_dir` is the one the expose path audits under, so
    /// both surfaces' records land in one log.
    #[expect(
        clippy::too_many_arguments,
        reason = "the plan is built once per launch from facts only the launch holds; \
                  a builder would add a type for one call site"
    )]
    #[must_use]
    pub fn new(
        box_name: String,
        lease: Ipv4Addr,
        published: Ipv4Addr,
        control: ControlChannel,
        gate: Arc<BoxGate>,
        publications: BoxPublications,
        state_dir: PathBuf,
        hostnames: Option<Arc<RwLock<crate::net::dns::HostnameRegistry>>>,
        box_id: boxes::BoxId,
    ) -> Self {
        Self {
            box_name,
            lease,
            published,
            control,
            gate,
            publications,
            state_dir,
            hostnames,
            box_id,
        }
    }

    /// Records `port` as held by this box at `address`, so another box's declaration of it yields
    /// instead of failing on a bind. A port another box already holds is left alone.
    fn record_dynamic_hold(&self, address: Ipv4Addr, port: u16) {
        let Some(registry) = self.hostnames.as_ref() else {
            return;
        };
        registry
            .write()
            .expect("hostname registry lock poisoned")
            .record_dynamic_hold(self.box_id, address, port);
    }

    /// Releases the hold [`Self::record_dynamic_hold`] recorded, returning the hand-overs the
    /// release elected. A port the box still declares keeps its record. `address` is where the
    /// forward was bound: after the box's address moved, a forward whose move failed is still bound
    /// at the old one.
    fn release_dynamic_hold(
        &self,
        address: Ipv4Addr,
        port: u16,
    ) -> Vec<crate::net::dns::PortHandOver> {
        let Some(registry) = self.hostnames.as_ref() else {
            return Vec::new();
        };
        registry
            .write()
            .expect("hostname registry lock poisoned")
            .release_dynamic_hold(self.box_id, address, port)
    }

    /// The address the hostname registry publishes the box at now.
    /// `None` when the launch carried no registry, or the box publishes nowhere any more.
    fn registry_published(&self) -> Option<Ipv4Addr> {
        self.hostnames.as_ref().and_then(|registry| {
            registry
                .read()
                .expect("hostname registry lock poisoned")
                .published_own_address(self.box_id)
        })
    }

    /// The box holding `port` at the plan's published address, declared or dynamic.
    fn holder_at_published(&self, port: u16) -> Option<boxes::BoxId> {
        self.hostnames.as_ref().and_then(|registry| {
            registry
                .read()
                .expect("hostname registry lock poisoned")
                .shared_port_holder(self.published, port)
        })
    }

    /// Moves the hold recorded at `from` to the box's published address, because the forward moved
    /// there. Returns the hand-overs as [`Self::release_dynamic_hold`] does.
    fn move_dynamic_hold(&self, from: Ipv4Addr, port: u16) -> Vec<crate::net::dns::PortHandOver> {
        let Some(registry) = self.hostnames.as_ref() else {
            return Vec::new();
        };
        let mut registry = registry.write().expect("hostname registry lock poisoned");
        let hand_overs = registry.release_dynamic_hold(self.box_id, from, port);
        registry.record_dynamic_hold(self.box_id, self.published, port);
        hand_overs
    }
}

/// Which runtime ingress surface owns a publication: `min net expose` or the listen watcher.
/// Only the owner withdraws it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationOwner {
    /// A publication the user asked for with `min net expose`.
    Expose,
    /// A publication the box's own listening process earned.
    Listen,
}

impl PublicationOwner {
    /// The owner's name as its publication and refusal lines print it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Expose => "expose",
            Self::Listen => "listen",
        }
    }
}

/// Why a reservation was refused: which surface holds the port and whether its publication stands
/// yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub owner: PublicationOwner,
    /// `false` while the holder's bind is in flight, when it may still lose the port to a failed
    /// bind.
    pub published: bool,
}

#[derive(Debug)]
struct PublicationEntry {
    owner: PublicationOwner,
    /// The reservation that wrote this entry. Rollbacks are checked against it, so a release only
    /// takes down its own reservation.
    token: u64,
    /// `false` while the holder's bind is in flight: the port is held but no mapping stands.
    published: bool,
    /// The row listed in `min session policy` for the listen watcher's publications. `None` for a
    /// pending entry and for the expose path's publications, whose rows the session's
    /// runtime-ingress table holds.
    listed: Option<minimald_rpc::LiveMapping>,
}

/// The box's runtime publications, one entry per port held by the expose path or the listen
/// watcher. Both reserve here before asking the switch for anything, so neither binds a port the
/// other holds. The set belongs to one launch: the launcher builds a fresh one per spawn, so a
/// respawn starts empty.
#[derive(Debug, Default, Clone)]
pub struct BoxPublications {
    /// The lock is held for map reads and writes only, never across a switch round trip.
    set: Arc<Mutex<PublicationSet>>,
}

#[derive(Debug, Default)]
struct PublicationSet {
    /// Ordered by port, so listed rows read the same on every call.
    ports: BTreeMap<u16, PublicationEntry>,
    next_token: u64,
    /// Permitted listening ports the watcher could not publish because their `Published` audit
    /// record could not be written. `min session policy` reads them from here.
    audit_refused: BTreeSet<u16>,
}

impl BoxPublications {
    /// Reserves `port` for `owner` before any bind. The check and the hold are one step under the
    /// lock, so two surfaces reaching the same port together cannot both ask the switch to bind.
    /// The entry is pending until [`Reservation::record`] commits it. Dropping the guard without
    /// `record` releases it by its own token.
    pub fn reserve(&self, port: u16, owner: PublicationOwner) -> Result<Reservation, Held> {
        let mut set = self.set.lock().expect("box publications lock poisoned");
        match set.ports.get(&port) {
            Some(held) => Err(Held {
                owner: held.owner,
                published: held.published,
            }),
            None => {
                set.next_token += 1;
                let token = set.next_token;
                set.ports.insert(
                    port,
                    PublicationEntry {
                        owner,
                        token,
                        published: false,
                        listed: None,
                    },
                );
                Ok(Reservation {
                    set: self.clone(),
                    port,
                    token,
                    recorded: false,
                })
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn held_by(&self, port: u16) -> Option<PublicationOwner> {
        self.set
            .lock()
            .expect("box publications lock poisoned")
            .ports
            .get(&port)
            .map(|entry| entry.owner)
    }

    /// Rows of the listen watcher's standing publications, in port order.
    /// A pending reservation and an expose publication list nothing here.
    pub fn listen_rows(&self) -> Vec<minimald_rpc::LiveMapping> {
        self.set
            .lock()
            .expect("box publications lock poisoned")
            .ports
            .values()
            .filter(|entry| entry.owner == PublicationOwner::Listen && entry.published)
            .filter_map(|entry| entry.listed.clone())
            .collect()
    }

    /// The row of the watcher's standing publication of `port`. `None` for a port the watcher does
    /// not hold, a pending reservation, and a publication committed unlisted because its record was
    /// refused.
    pub fn listen_row(&self, port: u16) -> Option<minimald_rpc::LiveMapping> {
        self.set
            .lock()
            .expect("box publications lock poisoned")
            .ports
            .get(&port)
            .filter(|entry| entry.owner == PublicationOwner::Listen && entry.published)
            .and_then(|entry| entry.listed.clone())
    }

    /// Withdraws `port` from the set, `owner`'s own publication only: the publisher is the one who
    /// withdraws.
    pub fn withdraw(&self, port: u16, owner: PublicationOwner) {
        let mut set = self.set.lock().expect("box publications lock poisoned");
        if set
            .ports
            .get(&port)
            .is_some_and(|held| held.owner == owner && held.published)
        {
            set.ports.remove(&port);
        }
    }

    /// Revokes every entry without asking who owns it: an ingress revocation unbinds a port whoever
    /// published it. [`Self::withdraw`] stays owner-checked.
    pub fn revoke_all(&self) {
        let mut set = self.set.lock().expect("box publications lock poisoned");
        set.ports.clear();
        set.audit_refused.clear();
    }

    /// Lists the watcher's committed publication of `port` as `row` in `min session policy`. A
    /// publication committed unadmitted (its allow's record refused) is listed only once its gate
    /// admits the port. `owner`'s own published entry only.
    pub fn list(&self, port: u16, owner: PublicationOwner, row: minimald_rpc::LiveMapping) {
        let mut set = self.set.lock().expect("box publications lock poisoned");
        if let Some(entry) = set
            .ports
            .get_mut(&port)
            .filter(|entry| entry.owner == owner && entry.published)
        {
            entry.listed = Some(row);
        }
    }

    /// Re-points the listed row at `local`, the forward's new `host:port` after the box's published
    /// address moved. A publication with no row stays unlisted.
    pub fn relist_local(&self, port: u16, owner: PublicationOwner, local: &str) {
        let mut set = self.set.lock().expect("box publications lock poisoned");
        if let Some(row) = set
            .ports
            .get_mut(&port)
            .filter(|entry| entry.owner == owner && entry.published)
            .and_then(|entry| entry.listed.as_mut())
        {
            row.local = local.to_string();
        }
    }

    /// Marks `port` as a permitted listen left unpublished because the audit log refused its
    /// record, or clears the mark.
    pub fn mark_audit_refused(&self, port: u16, refused: bool) {
        let mut set = self.set.lock().expect("box publications lock poisoned");
        if refused {
            set.audit_refused.insert(port);
        } else {
            set.audit_refused.remove(&port);
        }
    }

    /// Keeps the audit-refused marks only for the ports `keep` still names.
    pub fn retain_audit_refused(&self, keep: impl Fn(u16) -> bool) {
        self.set
            .lock()
            .expect("box publications lock poisoned")
            .audit_refused
            .retain(|port| keep(*port));
    }

    /// Ports left unpublished because their audit record could not be written, in port order.
    pub fn audit_refused(&self) -> Vec<u16> {
        self.set
            .lock()
            .expect("box publications lock poisoned")
            .audit_refused
            .iter()
            .copied()
            .collect()
    }
}

/// One port reserved in a [`BoxPublications`] before its bind, so the loser never reaches the
/// switch. Only [`Self::record`] turns it into a publication. Every other end (a failed bind, a
/// stopped box, a cancelled future) drops the guard, which releases the pending entry by its token
/// and never touches an entry another reservation has since put there.
pub struct Reservation {
    set: BoxPublications,
    port: u16,
    token: u64,
    /// Set only by [`Self::record`]: the drop releases nothing that was committed.
    recorded: bool,
}

impl Reservation {
    /// Commits the reservation as a publication and disarms the guard.
    ///
    /// Returns whether the reservation was still standing. `false` means a revocation cleared it
    /// under the bind: nothing is committed and the caller must unbind the forward it just bound,
    /// because nothing else names it.
    #[must_use = "a `false` record leaves a bound forward only its caller can unbind"]
    pub fn record(self) -> bool {
        self.commit(None)
    }

    /// [`Self::record`], keeping `row` on the entry for a surface that lists its publications from
    /// this set. The row stands as long as the entry does.
    #[must_use = "a `false` record leaves a bound forward only its caller can unbind"]
    pub fn record_listed(self, row: minimald_rpc::LiveMapping) -> bool {
        self.commit(Some(row))
    }

    fn commit(mut self, listed: Option<minimald_rpc::LiveMapping>) -> bool {
        self.recorded = true;
        let mut set = self.set.set.lock().expect("box publications lock poisoned");
        match set
            .ports
            .get_mut(&self.port)
            .filter(|e| e.token == self.token)
        {
            Some(entry) => {
                entry.published = true;
                entry.listed = listed;
                true
            }
            None => false,
        }
    }
}

/// Admits the port through the box's gate first, and only then commits the reservation with its
/// row, so a policy read never lists a port the gate does not yet admit.
///
/// Returns [`Reservation::record_listed`]'s answer: `false` means a revocation cleared the
/// reservation, nothing was listed, and the caller takes back the admission.
fn admit_then_list(
    reservation: Reservation,
    row: minimald_rpc::LiveMapping,
    admit: impl FnOnce(),
) -> bool {
    admit();
    reservation.record_listed(row)
}

impl Drop for Reservation {
    /// Releases the pending entry by token, on every path that is not a record. A token that is no
    /// longer the entry's (the set was cleared and the port re-reserved) releases nothing. Never
    /// unbinds: an unrecorded reservation has no bind of its own.
    fn drop(&mut self) {
        if self.recorded {
            return;
        }
        // Never `expect` here: a drop can run during an unwind, and a second panic there aborts.
        let mut set = self
            .set
            .set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if set
            .ports
            .get(&self.port)
            .is_some_and(|entry| entry.token == self.token)
        {
            set.ports.remove(&self.port);
        }
    }
}

/// The box's leader as the watcher holds it: the PID whose `/proc` entry reads the box's whole
/// network namespace, or the container PID it is still to be resolved from. Resolution can be
/// refused for reasons that pass (a shell mid-spawn, a `/proc` whose `children` file cannot
/// answer), so the watcher starts without a leader and asks again on every poll
/// ([`WatchState::resolve_leader`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leader {
    /// Pinned once resolved: a leader that has gone is the box ending, and the host's stop ends the
    /// watcher.
    Resolved(u32),
    /// The container PID [`crate::nsenter::session_leader_pid`] resolves the leader from:
    /// `hakoniwa`'s supervisor, whose sole child is the box's program.
    Pending {
        /// The container supervisor the leader is resolved from.
        container_pid: u32,
    },
}

/// The running watcher, stopped by [`Self::stop`]. Everything it published comes down before `stop`
/// returns.
pub struct ListenWatcher {
    stop: watch::Sender<bool>,
    /// The loop ends after withdrawing everything, so awaiting it awaits the withdrawal.
    task: tokio::task::JoinHandle<()>,
}

impl ListenWatcher {
    /// Starts the loop over the listening sockets of the process tree `leader` names. The first
    /// poll is immediate. `leader` may still be owed ([`Leader::Pending`]), in which case a later
    /// poll resolves it.
    #[must_use]
    pub fn start(plan: ListenPlan, leader: Leader) -> Self {
        let (stop, mut stop_rx) = watch::channel(false);
        tracing::debug!(
            session = %plan.box_name,
            lease = %plan.lease,
            published = %plan.published,
            leader = ?leader,
            "listen watcher started"
        );
        // Detached: spawned in the caller's span, the watcher would hold the host-launch message's
        // span open for the box's whole life. Its own root links back to the launch
        // (`traced::spawn_detached`).
        let root = tracing::info_span!(
            parent: None,
            "net.listen_watcher",
            session = %plan.box_name,
            lease = %plan.lease,
        );
        register_host_audit_route(&plan.box_name, plan.lease, &plan.control);
        let route = (plan.box_name.clone(), plan.lease);
        let task = crate::traced::spawn_detached(root, async move {
            let mut state = WatchState::new(plan, leader);
            loop {
                state.poll().await;
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(LISTEN_POLL_INTERVAL) => {}
                }
            }
            state.withdraw_all().await;
            deregister_host_audit_route(&route.0, route.1);
        });
        Self { stop, task }
    }

    /// Stops the watcher and withdraws every port it still publishes.
    /// Declared forwards come down with the attachment's own teardown.
    pub async fn stop(mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the loop may already have ended; the join below is what reports that"
        )]
        let _ = self.stop.send(true);
        // Awaited by reference so the [`Drop`] below finds a finished loop.
        if let Err(join) = (&mut self.task).await {
            tracing::warn!(
                error = %join,
                "the listen-publication watcher ended without withdrawing everything"
            );
        }
    }
}

impl Drop for ListenWatcher {
    /// Dropping signals the loop to stop, which runs the same withdrawal a stop runs. The task is
    /// not aborted: the withdrawal is the loop's last act and the loop owns the forwards map, so an
    /// abort mid-withdrawal would leave forwards standing on the switch. Dropping the handle
    /// detaches the task, so it finishes its epilogue.
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the loop may already have ended, and nothing here awaits its \
                      join to report that — the drop's caller is gone"
        )]
        let _ = self.stop.send(true);
    }
}

/// What the box's processes were listening on at the last read, and which of those the watcher
/// published. `forwards` is exactly the runtime-published set: a declared port is never in it, and
/// neither is a port the rules did not permit.
struct WatchState {
    plan: ListenPlan,
    leader: Leader,
    /// Whether the current streak of failed leader resolutions has been logged: the first refusal
    /// is the line.
    reported_leader_refusal: bool,
    /// Whether the current streak of failed table reads has been logged.
    reported_read_failure: bool,
    /// The listening ports the last table read named, so a poll that sees the same set logs
    /// nothing.
    last_seen: HashSet<u16>,
    /// The listening ports the last read settled. A port whose bind failed and a port another
    /// surface is still binding are held out, so the next poll reads them as appeared again.
    listening: HashSet<u16>,
    /// Forwards standing for the ports the watcher published, including one whose unexpose failed
    /// and whose withdrawal is still owed.
    forwards: HashMap<u16, ExposedMapping>,
    /// Per permitted port whose publish the switch refused: when the next attempt may run and how
    /// many attempts the streak has refused.
    backoff: HashMap<u16, PublishBackoff>,
    /// Ports whose contention has been logged: a port another surface is binding is read on every
    /// poll until its holder's bind resolves.
    reported_contention: HashSet<u16>,
    /// Ports whose failed unexpose has been logged once. The withdrawal's own line ends the streak.
    reported_withdrawal_failures: HashSet<u16>,
    /// Ports whose standing forward was never recorded: the `Published` append failed and the
    /// unwind's unexpose failed too ([`Self::unpublish_unaudited`]), so the forward stands while
    /// the gate refuses it. The poll retries the record, and a returning listener is not
    /// re-admitted until it is written. The entry goes when the forward comes down.
    unrecorded: HashSet<u16>,
    /// Forwards left at the box's old published address after a move because their unexpose failed.
    /// Each poll and each stop pass asks again.
    retired: Vec<ExposedMapping>,
    /// Ports whose failed move has been logged once.
    reported_move_failures: HashSet<u16>,
}

fn bound_address(mapping: &ExposedMapping) -> Option<Ipv4Addr> {
    mapping.host_port().and_then(|(host, _)| host.parse().ok())
}

struct PublishBackoff {
    retry_at: std::time::Instant,
    /// The streak's count, carried by the publication that ends it and used for the doubling.
    refusals: u32,
}

/// The poll interval doubled once per refusal already in the streak, capped at
/// [`PUBLISH_RETRY_CAP`].
fn retry_after(refusals: u32) -> Duration {
    let mut delay = LISTEN_POLL_INTERVAL;
    for _ in 1..refusals {
        delay = delay.saturating_mul(2).min(PUBLISH_RETRY_CAP);
    }
    delay
}

/// What one appearance of a listening port came to. Only a settled appearance enters
/// [`WatchState::listening`], so every other is read as appeared again by the next poll.
enum Appearance {
    /// Decided: published, re-admitted after a failed withdrawal, declined by the rules,
    /// a declaration's own, or another surface's standing publication.
    Settled,
    /// The switch refused this watcher's bind. Retried on the backoff the refusals have earned.
    Owing,
    /// Another surface holds the port with a bind still in flight. Nothing was asked of the switch
    /// and nothing failed, and the holder's bind can still fail, so no line is written, no backoff
    /// is earned and the next poll reads the port again.
    Contended,
}

impl WatchState {
    fn new(plan: ListenPlan, leader: Leader) -> Self {
        Self {
            plan,
            leader,
            reported_leader_refusal: false,
            reported_read_failure: false,
            last_seen: HashSet::new(),
            listening: HashSet::new(),
            forwards: HashMap::new(),
            backoff: HashMap::new(),
            reported_contention: HashSet::new(),
            reported_withdrawal_failures: HashSet::new(),
            unrecorded: HashSet::new(),
            retired: Vec::new(),
            reported_move_failures: HashSet::new(),
        }
    }

    /// The address the forward of `port` is bound at: the plan's published address,
    /// unless the box's address moved and the forward's move has not stood yet.
    fn bound_address(&self, port: u16) -> Ipv4Addr {
        self.forwards
            .get(&port)
            .and_then(bound_address)
            .unwrap_or(self.plan.published)
    }

    /// Follows the box's published address when the hostname registry reports it moved. Each
    /// forward bound at another address is bound again at the new one before the old one is
    /// unbound, so the port is served throughout. The gate and the host's row name the port, not
    /// the address, so neither changes. A failed bind leaves the forward where it is, and a failed
    /// unexpose at the old address is asked again on every poll and at the stop.
    async fn follow_published_address(&mut self) {
        if let Some(moved) = self.plan.registry_published()
            && moved != self.plan.published
        {
            tracing::info!(
                session = %self.plan.box_name,
                from = %self.plan.published,
                to = %moved,
                "the box's published address moved; its listening ports follow"
            );
            self.plan.published = moved;
        }
        let host = self.plan.published.to_string();
        let mut stray: Vec<u16> = self
            .forwards
            .iter()
            .filter(|(_, mapping)| mapping.host_port().is_none_or(|(bound, _)| bound != host))
            .map(|(port, _)| *port)
            .collect();
        stray.sort_unstable();
        for port in stray {
            self.move_forward(port).await;
        }
        self.unbind_retired().await;
    }

    async fn move_forward(&mut self, port: u16) {
        let Some(old) = self.forwards.get(&port).cloned() else {
            return;
        };
        let from = bound_address(&old);
        // Another box holding the port at the new address keeps it (first-come).
        // The forward stays where it is and a later poll moves it once that box gives the port up.
        if let Some(holder) = self.plan.holder_at_published(port)
            && holder != self.plan.box_id
        {
            if self.reported_move_failures.insert(port) {
                tracing::info!(
                    session = %self.plan.box_name,
                    host = %self.plan.published,
                    port,
                    from = old.local(),
                    other = %holder,
                    owner = %PublicationOwner::Listen.as_str(),
                    "another box holds the listening port at the box's new address; \
                     it stays at the old address until that box gives it up"
                );
            }
            return;
        }
        let moved = match expose_mapping(
            &self.plan.control,
            self.plan.published,
            self.plan.lease,
            port,
        )
        .await
        {
            Ok(moved) => moved,
            Err(error) => {
                if self.reported_move_failures.insert(port) {
                    tracing::warn!(
                        session = %self.plan.box_name,
                        host = %self.plan.published,
                        port,
                        from = old.local(),
                        owner = %PublicationOwner::Listen.as_str(),
                        %error,
                        "binding a listening port at the box's new address failed; \
                         retrying on every poll"
                    );
                }
                return;
            }
        };
        self.reported_move_failures.remove(&port);
        self.plan
            .publications
            .relist_local(port, PublicationOwner::Listen, moved.local());
        self.forwards.insert(port, moved);
        if let Some(from) = from {
            for hand_over in self.plan.move_dynamic_hold(from, port) {
                tracing::info!(
                    session_id = %hand_over.holder,
                    address = %hand_over.address,
                    port = hand_over.port,
                    from = %self.plan.box_name,
                    action = "shared-address-port-hand-over",
                    "a shared-address port passes to the earliest-created box still publishing it"
                );
            }
        }
        tracing::info!(
            session = %self.plan.box_name,
            host = %self.plan.published,
            port,
            from = old.local(),
            owner = %PublicationOwner::Listen.as_str(),
            "moved a listening port to the box's new address"
        );
        match unexpose_mapping(&self.plan.control, &old).await {
            Ok(closed) => tracing::info!(
                session = %self.plan.box_name,
                port,
                from = old.local(),
                owner = %PublicationOwner::Listen.as_str(),
                closed_connections = %closed,
                "unbound a listening port at the box's old address after its move"
            ),
            Err(error) => {
                tracing::warn!(
                    session = %self.plan.box_name,
                    port,
                    from = old.local(),
                    owner = %PublicationOwner::Listen.as_str(),
                    %error,
                    "unbinding a listening port at the box's old address failed; \
                     retrying on every poll"
                );
                self.retired.push(old);
            }
        }
    }

    async fn unbind_retired(&mut self) {
        let mut still = Vec::new();
        for mapping in std::mem::take(&mut self.retired) {
            match unexpose_mapping(&self.plan.control, &mapping).await {
                Ok(closed) => tracing::info!(
                    session = %self.plan.box_name,
                    from = mapping.local(),
                    owner = %PublicationOwner::Listen.as_str(),
                    closed_connections = %closed,
                    "unbound a listening port at the box's old address after its move"
                ),
                Err(_) => still.push(mapping),
            }
        }
        self.retired = still;
    }

    /// The PID this poll reads the box's table through, resolving the leader first when it is still
    /// owed. `None` while it is owed, with the refusal logged once per streak.
    fn resolve_leader(&mut self) -> Option<u32> {
        match self.leader {
            Leader::Resolved(leader) => Some(leader),
            Leader::Pending { container_pid } => {
                match crate::nsenter::session_leader_pid(container_pid) {
                    Ok(leader) => {
                        self.reported_leader_refusal = false;
                        tracing::debug!(
                            session = %self.plan.box_name,
                            container_pid,
                            leader,
                            "resolved the box's leader for its listening sockets"
                        );
                        self.leader = Leader::Resolved(leader);
                        Some(leader)
                    }
                    Err(e) => {
                        if !self.reported_leader_refusal {
                            self.reported_leader_refusal = true;
                            tracing::warn!(
                                session = %self.plan.box_name,
                                container_pid,
                                error = %e,
                                "resolving the box's leader to read its listening sockets, \
                                 retrying on every poll"
                            );
                        }
                        None
                    }
                }
            }
        }
    }

    /// One poll: resolve the leader, read the listening sockets, publish what appeared, withdraw
    /// what closed, and retry what a refusal left owed. Without a leader there is no table to diff,
    /// so nothing is published or withdrawn. A port whose bind failed, or that another surface is
    /// reserving, stays out of [`Self::listening`], so the next poll reads it as appeared again.
    async fn poll(&mut self) {
        // A move needs no table read, only the forwards already standing.
        self.follow_published_address().await;
        let Some(leader) = self.resolve_leader() else {
            return;
        };
        let listening = match box_listening_ports(leader, self.plan.lease) {
            Ok(listening) => listening,
            Err(e) => {
                // The leader's entry is gone or unreadable: the box's shell exited and the host
                // stops the watcher with the session. Keep the last diff instead of publishing or
                // withdrawing on an unreadable table, since the stop withdraws everything standing.
                if !self.reported_read_failure {
                    self.reported_read_failure = true;
                    tracing::warn!(
                        session = %self.plan.box_name,
                        leader,
                        error = %e,
                        "reading the box's listening sockets failed; retrying on every poll"
                    );
                }
                return;
            }
        };
        self.reported_read_failure = false;
        if listening != self.last_seen {
            let mut ports: Vec<u16> = listening.iter().copied().collect();
            ports.sort_unstable();
            tracing::debug!(
                session = %self.plan.box_name,
                leader,
                lease = %self.plan.lease,
                ports = ?ports,
                "the box's listening sockets that a forward to its lease can reach"
            );
            self.last_seen = listening.clone();
        }
        // The diff is taken before anything mutates, so a publication made
        // here cannot be seen by the withdrawal beside it.
        let appeared: Vec<u16> = listening.difference(&self.listening).copied().collect();
        let disappeared: HashSet<u16> = self.listening.difference(&listening).copied().collect();
        // Appearances this poll could not decide because another surface is binding the port.
        let mut contended: HashSet<u16> = HashSet::new();
        for port in appeared {
            if matches!(self.publish(port).await, Appearance::Contended) {
                contended.insert(port);
            }
        }
        for port in &disappeared {
            self.close(*port, "listener closed").await;
        }
        // A forward whose unexpose failed still stands on the switch, and its port left the
        // listening book the poll its listener closed in, so the diff above never reads it as
        // disappeared twice. Every forward whose port this table does not name is a withdrawal
        // still owed, except one the diff above just tried.
        let owed: Vec<u16> = self
            .forwards
            .keys()
            .copied()
            .filter(|port| !listening.contains(port) && !disappeared.contains(port))
            .collect();
        for port in owed {
            self.close(port, "the listener had closed and its unexpose failed")
                .await;
        }
        // A closed listener takes its backoff and contention streaks with it, or the next server
        // bound to that port would inherit a wait it did not earn. An entry survives only while a
        // process in the box still listens on its port.
        self.backoff.retain(|port, _| listening.contains(port));
        self.plan
            .publications
            .retain_audit_refused(|port| listening.contains(&port));
        self.reported_contention
            .retain(|port| listening.contains(port));
        self.listening = listening;
        // A port with a backoff entry, and a contended port, stay out of the book,
        // so the next poll that may retry reads them as appeared again.
        self.listening
            .retain(|port| !self.backoff.contains_key(port) && !contended.contains(port));
    }

    /// A port whose last attempt failed waits out its backoff first, keeping the appearance owed.
    /// A port another surface is binding earns no backoff and is read again on the next poll.
    async fn publish(&mut self, port: u16) -> Appearance {
        let refusals = match self.backoff.get(&port) {
            // The streak's backoff has not elapsed, so this poll does not ask.
            Some(wait) if wait.retry_at > std::time::Instant::now() => return Appearance::Owing,
            Some(wait) => wait.refusals,
            None => 0,
        };
        match self.open(port, refusals).await {
            // The streak ends here: the port is published.
            Appearance::Settled => {
                self.backoff.remove(&port);
                Appearance::Settled
            }
            Appearance::Owing => {
                let refusals = refusals + 1;
                self.backoff.insert(
                    port,
                    PublishBackoff {
                        retry_at: std::time::Instant::now() + retry_after(refusals),
                        refusals,
                    },
                );
                Appearance::Owing
            }
            // A pending reservation is not a failed publish (the switch was never asked), so no
            // backoff is earned.
            contended => contended,
        }
    }

    /// The shared verdict and the box's publication set decide what the appearance is worth before
    /// anything is bound. A port the runtime expose already published is settled like one the rules
    /// do not permit: never bound, withdrawn or retried. A port the expose is still binding is
    /// contended.
    ///
    /// `refusals` counts the attempts this port's streak has been refused, so a failure is logged
    /// once per streak.
    async fn open(&mut self, port: u16, refusals: u32) -> Appearance {
        // TCP is the transport the watcher knows a listener in: the kernel tables name TCP sockets
        // and the forward answers TCP. A declaration naming the port on UDP alone is not a
        // publication of this listener, so the verdict must fall to the rules rather than answer
        // `Declared` transport-blind.
        let verdict = self.plan.gate.listen_verdict(IpProto::Tcp, port);
        tracing::debug!(
            session = %self.plan.box_name,
            port,
            verdict = ?verdict,
            "listen verdict for a port that appeared"
        );
        match verdict {
            ListenVerdict::Publish => {
                if self.forwards.contains_key(&port) {
                    if self.unrecorded.contains(&port) {
                        // The forward never came down after its allow could not be recorded, so the
                        // gate stays refusing until the record is written. If the log takes it, the
                        // forward already held is the published one. The stop's withdrawal passes
                        // bring it down when the box ends.
                        if let Err(error) = crate::audit::try_append(
                            &self.plan.state_dir,
                            &self.listen_record(
                                port,
                                crate::audit::DecisionOutcome::Published,
                                None,
                            ),
                            &crate::audit::HostReportKey::<ControlChannel>::default(),
                        )
                        .await
                        {
                            if refusals == 0 {
                                tracing::warn!(
                                    session = %self.plan.box_name,
                                    host = %self.plan.published,
                                    port,
                                    verdict = "permitted",
                                    owner = %PublicationOwner::Listen.as_str(),
                                    retry_in = ?retry_after(refusals + 1),
                                    error = %error,
                                    "the standing listening port's allow is still unaudited; \
                                     it stays withdrawn"
                                );
                            }
                            return Appearance::Owing;
                        }
                        self.unrecorded.remove(&port);
                        self.reported_withdrawal_failures.remove(&port);
                        self.reported_contention.remove(&port);
                        self.plan.publications.mark_audit_refused(port, false);
                        // Admitted first, listed after: the entry was committed unlisted, so the
                        // row appears only once the gate admits.
                        self.plan.gate.admit_published(port);
                        self.plan
                            .record_dynamic_hold(self.bound_address(port), port);
                        if let Some(mapping) = self.forwards.get(&port) {
                            self.plan.publications.list(
                                port,
                                PublicationOwner::Listen,
                                minimald_rpc::LiveMapping {
                                    local: mapping.local().to_string(),
                                    internal_port: port,
                                    proto: IpProto::Tcp,
                                    pending: Some(false),
                                },
                            );
                        }
                        tracing::info!(
                            session = %self.plan.box_name,
                            host = %self.plan.published,
                            port,
                            verdict = "permitted",
                            reason = "the audit log took the standing forward's record",
                            "re-admitted a listening port on the box's address"
                        );
                        return Appearance::Settled;
                    }
                    // The listener closed, the withdrawal's unexpose failed, and the listener is
                    // back: the forward still stands and delivers. Re-admit it instead of binding a
                    // second forward onto the bind it still holds.
                    self.reported_withdrawal_failures.remove(&port);
                    self.reported_contention.remove(&port);
                    self.plan.gate.admit_published(port);
                    tracing::info!(
                        session = %self.plan.box_name,
                        host = %self.plan.published,
                        port,
                        verdict = "permitted",
                        reason = "the listener returned while its withdrawal had failed",
                        "re-admitted a listening port on the box's address"
                    );
                    return Appearance::Settled;
                }
                // Reserve before asking the switch for anything: the other runtime surface can be
                // binding this port across the await, and the second to reserve is answered here,
                // so the port is bound once.
                match self
                    .plan
                    .publications
                    .reserve(port, PublicationOwner::Listen)
                {
                    Err(held) if held.published => {
                        // A `min net expose` publication stands, and a second bind would
                        // double-bind the box's own address. Settled like a port the rules do not
                        // permit: logged once, never bound, withdrawn or retried. The port is not
                        // admitted here, since that admission is the expose's to withdraw.
                        self.reported_contention.remove(&port);
                        tracing::info!(
                            session = %self.plan.box_name,
                            host = %self.plan.published,
                            port,
                            verdict = "permitted",
                            owner = %held.owner.as_str(),
                            "left a listening port the runtime expose already published"
                        );
                        Appearance::Settled
                    }
                    Err(held) => {
                        // The other surface's bind is still in flight and can fail and give the
                        // port back, so this is settled neither way. Nothing was asked of the
                        // switch, so no backoff is earned. The port stays out of the poll's book so
                        // the next poll reads it again.
                        if self.reported_contention.insert(port) {
                            tracing::info!(
                                session = %self.plan.box_name,
                                host = %self.plan.published,
                                port,
                                verdict = "permitted",
                                owner = %held.owner.as_str(),
                                "left a listening port the runtime expose is publishing"
                            );
                        }
                        Appearance::Contended
                    }
                    Ok(reservation) => {
                        // On a VM host the egress gate admits a forward only for a port the box's
                        // host-side row holds, and the report puts a runtime port there, so the
                        // port is reported before the switch is asked to bind it. A refused report
                        // publishes nothing: the reservation releases itself and the port is owed
                        // again on the backoff.
                        if let Err(error) = report_admitted_port(
                            &self.plan.control,
                            self.plan.lease,
                            port,
                            minimald_rpc::PortReportSource::Listen,
                        )
                        .await
                        {
                            if refusals == 0 {
                                // One line per streak: the backoff's retries are the same refusal.
                                tracing::warn!(
                                    session = %self.plan.box_name,
                                    host = %self.plan.published,
                                    port,
                                    verdict = "permitted",
                                    owner = %PublicationOwner::Listen.as_str(),
                                    retry_in = ?retry_after(refusals + 1),
                                    error = %error,
                                    "the VM host daemon did not admit the \
                                     listening port's report; the publish unwound"
                                );
                            }
                            drop(reservation);
                            if refusals == 0 {
                                // The streak's one decision record, once the port is free again.
                                self.audit_listen(
                                    port,
                                    crate::audit::DecisionOutcome::PublishFailed,
                                    Some(error.to_string()),
                                )
                                .await;
                            }
                            return Appearance::Owing;
                        }
                        // The forward binds before the gate admits, so a port is never admitted
                        // while nothing answers for it. A failed bind admits nothing and the poll
                        // retries on the backoff. The reservation releases itself by its token on
                        // every end but `record`, and every end that leaves the port unpublished
                        // also withdraws the report above, after the forward is down.
                        match expose_mapping(
                            &self.plan.control,
                            self.plan.published,
                            self.plan.lease,
                            port,
                        )
                        .await
                        {
                            Ok(mapping) => {
                                self.reported_contention.remove(&port);
                                tracing::debug!(
                                    session = %self.plan.box_name,
                                    port,
                                    lease = %self.plan.lease,
                                    gate = ?Arc::as_ptr(&self.plan.gate),
                                    is_live_gate = crate::net::switch::live_gate(self.plan.lease)
                                        .is_some_and(|live| Arc::ptr_eq(&live, &self.plan.gate)),
                                    "admitting a listen-published port at the box's gate"
                                );
                                let row = minimald_rpc::LiveMapping {
                                    local: mapping.local().to_string(),
                                    internal_port: port,
                                    proto: IpProto::Tcp,
                                    pending: Some(false),
                                };
                                // Fail closed: the allow's `Published` record is written while the
                                // forward is bound but the gate still refuses the port, so nothing
                                // reaches the box through a publish the log could not take. A
                                // refused record commits the reservation unadmitted and unlisted,
                                // only so [`Self::close`] owns the unwind. A forward whose unexpose
                                // fails stays held with its `unrecorded` mark, and the port is
                                // retried on the backoff until the log takes the record or the
                                // listener closes.
                                if let Err(error) = crate::audit::try_append(
                                    &self.plan.state_dir,
                                    &self.listen_record(
                                        port,
                                        crate::audit::DecisionOutcome::Published,
                                        None,
                                    ),
                                    &crate::audit::HostReportKey::<ControlChannel>::default(),
                                )
                                .await
                                {
                                    if !reservation.record() {
                                        // Revoked under the bind as well: nothing was admitted, so
                                        // the unbind is the whole unwind.
                                        self.unbind_revoked(port, &mapping).await;
                                        unreport_port(
                                            &self.plan.control,
                                            self.plan.lease,
                                            port,
                                            minimald_rpc::PortReportSource::Listen,
                                        )
                                        .await;
                                        return Appearance::Settled;
                                    }
                                    self.forwards.insert(port, mapping);
                                    self.unpublish_unaudited(port, refusals, error).await;
                                    return Appearance::Owing;
                                }
                                // The bind stood and its record is written: the gate admits the
                                // port, and only then does the reservation commit with its row
                                // ([`admit_then_list`]).
                                if !admit_then_list(reservation, row, || {
                                    self.plan.gate.admit_published(port);
                                }) {
                                    // A revocation cleared the reservation under the bind and never
                                    // saw this forward: take the admission back, unbind it and
                                    // settle. A revoked port is not retried and was never listed.
                                    self.plan.gate.withdraw_published(port);
                                    self.unbind_revoked(port, &mapping).await;
                                    // Unbind first, then withdraw the report: the host's gate
                                    // retracts a runtime port only while the row still holds it.
                                    unreport_port(
                                        &self.plan.control,
                                        self.plan.lease,
                                        port,
                                        minimald_rpc::PortReportSource::Listen,
                                    )
                                    .await;
                                    // The `Published` record is already written but the publish
                                    // never stood, so the log must not claim it did. Best-effort.
                                    self.audit_listen(
                                        port,
                                        crate::audit::DecisionOutcome::PublishFailed,
                                        Some(
                                            "the publication was revoked before it stood"
                                                .to_string(),
                                        ),
                                    )
                                    .await;
                                    return Appearance::Settled;
                                }
                                self.forwards.insert(port, mapping);
                                // Record the box as the port's holder as soon as the forward is
                                // bound and admitted, so a declared publish of the same port
                                // elsewhere yields instead of failing on it.
                                self.plan
                                    .record_dynamic_hold(self.bound_address(port), port);
                                self.plan.publications.mark_audit_refused(port, false);
                                tracing::info!(
                                    session = %self.plan.box_name,
                                    host = %self.plan.published,
                                    port,
                                    verdict = "permitted",
                                    owner = %PublicationOwner::Listen.as_str(),
                                    refusals,
                                    "published a listening port on the box's address"
                                );
                                Appearance::Settled
                            }
                            Err(e) => {
                                if refusals == 0 {
                                    // One line per streak: the refusals after this one are the same
                                    // failure, waited out.
                                    tracing::warn!(
                                        session = %self.plan.box_name,
                                        host = %self.plan.published,
                                        port,
                                        verdict = "permitted",
                                        owner = %PublicationOwner::Listen.as_str(),
                                        retry_in = ?retry_after(refusals + 1),
                                        error = %e,
                                        "publishing a listening port on the switch failed"
                                    );
                                }
                                // The bind failed, so the reservation releases itself by its token
                                // and the port is free again. The host's row gives the reported
                                // port back too.
                                drop(reservation);
                                unreport_port(
                                    &self.plan.control,
                                    self.plan.lease,
                                    port,
                                    minimald_rpc::PortReportSource::Listen,
                                )
                                .await;
                                if refusals == 0 {
                                    // The streak's one decision record. The retries write none,
                                    // and the publish that ends the streak writes its own.
                                    self.audit_listen(
                                        port,
                                        crate::audit::DecisionOutcome::PublishFailed,
                                        Some(e.to_string()),
                                    )
                                    .await;
                                }
                                Appearance::Owing
                            }
                        }
                    }
                }
            }
            // A declaration's forward was bound at publish and is held until the box stops,
            // so there is nothing to publish and nothing to withdraw when the listener closes.
            ListenVerdict::Declared => Appearance::Settled,
            ListenVerdict::Deny => {
                let reason = match self.plan.gate.dynamic_verdict(port) {
                    boxes::core::egress::DynamicPortVerdict::Deny => {
                        "the box's dynamic ingress stance is deny".to_string()
                    }
                    boxes::core::egress::DynamicPortVerdict::Ask => {
                        "the box's dynamic ingress stance is ask; a listen cannot answer it"
                            .to_string()
                    }
                    boxes::core::egress::DynamicPortVerdict::NoRange => {
                        "the box declared no dynamic allowed range".to_string()
                    }
                    boxes::core::egress::DynamicPortVerdict::OutOfRange { .. } => {
                        "the port is outside the box's dynamic allowed range".to_string()
                    }
                    // Not reached: an allowed port is a `Publish` verdict.
                    boxes::core::egress::DynamicPortVerdict::Allow => {
                        "the stance allows it but the verdict did not".to_string()
                    }
                };
                // Out of range is logged at warn, so a listen the box's declaration could have
                // published is never quiet.
                if matches!(
                    self.plan.gate.dynamic_verdict(port),
                    boxes::core::egress::DynamicPortVerdict::OutOfRange { .. }
                ) {
                    tracing::warn!(
                        session = %self.plan.box_name,
                        port,
                        verdict = "not permitted",
                        reason = %reason,
                        "left a listening port unpublished"
                    );
                } else {
                    tracing::info!(
                        session = %self.plan.box_name,
                        port,
                        verdict = "not permitted",
                        reason = %reason,
                        "left a listening port unpublished"
                    );
                }
                Appearance::Settled
            }
        }
    }

    /// Appends the decision record for a listen the watcher publishes: an in-range port under the
    /// box's `allow` stance, so the box policy is the decider, as for the runtime expose path.
    /// `outcome` is `Published` once the publish stands, or `PublishFailed` on the first refusal of
    /// a streak. Best-effort.
    async fn audit_listen(
        &self,
        port: u16,
        outcome: crate::audit::DecisionOutcome,
        reason: Option<String>,
    ) {
        crate::audit::append(
            &self.plan.state_dir,
            &self.listen_record(port, outcome, reason),
            // A watched box reports through the route its watcher registered by switch address, so
            // it needs no box id.
            &crate::audit::HostReportKey::<ControlChannel>::default(),
        )
        .await;
    }

    /// Kept apart from [`Self::audit_listen`] because the `Published` record is appended through
    /// [`crate::audit::try_append`], which fails closed on a record that could not be written.
    fn listen_record(
        &self,
        port: u16,
        outcome: crate::audit::DecisionOutcome,
        reason: Option<String>,
    ) -> crate::audit::DecisionRecord {
        crate::audit::DecisionRecord {
            ts: chrono::Utc::now().to_rfc3339(),
            box_name: self.plan.box_name.clone(),
            port,
            decision: boxes::DynamicIngress::Allow,
            decided_by: crate::audit::DecidedBy::BoxPolicy,
            outcome,
            reason,
        }
    }

    /// Withdraws an allow whose `Published` record could not be written, in the order a listener's
    /// close takes ([`Self::close`]): the gate refuses the port first, then the forward comes down,
    /// then the report and the entry go. The port stays owed and the poll retries it on the
    /// backoff. `refusals` gates the line and the record to the streak's first refusal.
    async fn unpublish_unaudited(&mut self, port: u16, refusals: u32, error: std::io::Error) {
        if refusals == 0 {
            // One line per streak: the backoff's retries are the same refusal.
            tracing::warn!(
                session = %self.plan.box_name,
                host = %self.plan.published,
                port,
                verdict = "permitted",
                owner = %PublicationOwner::Listen.as_str(),
                retry_in = ?retry_after(refusals + 1),
                error = %error,
                "the listening port's allow could not be audited; the publish unwound"
            );
        }
        self.close(port, "its allow could not be audited").await;
        // The mark rides only a forward that outlived the unwind. Otherwise every retry's close
        // would write a second `PublishFailed` the streak already wrote.
        if self.forwards.contains_key(&port) {
            self.unrecorded.insert(port);
            // The forward still occupies the box's published address:port on the switch, so the box
            // holds the port of record while it stands, and another box's declared publish yields
            // instead of binding onto it.
            self.plan
                .record_dynamic_hold(self.bound_address(port), port);
        }
        // The failure reaches `min session policy` as a warning row while the box listens and the
        // log refuses: a watcher-driven publish has no caller to answer.
        self.plan.publications.mark_audit_refused(port, true);
        if refusals == 0 {
            // The streak's one decision record. Best-effort.
            self.audit_listen(
                port,
                crate::audit::DecisionOutcome::PublishFailed,
                Some(format!(
                    "the decision could not be recorded in the audit log: {error}"
                )),
            )
            .await;
        }
    }

    /// Unbinds the forward a publish bound under a reservation a revocation cleared mid-bind.
    /// The revocation never saw the forward and the gate never admitted the port.
    /// A failed unexpose is logged and left, since the revocation's pass has already run.
    async fn unbind_revoked(&mut self, port: u16, mapping: &ExposedMapping) {
        match unexpose_mapping(&self.plan.control, mapping).await {
            Ok(closed) => tracing::info!(
                session = %self.plan.box_name,
                host = %self.plan.published,
                port,
                owner = %PublicationOwner::Listen.as_str(),
                closed_connections = %closed,
                "unbound a listening port whose publication was revoked mid-bind"
            ),
            Err(e) => tracing::warn!(
                session = %self.plan.box_name,
                host = %self.plan.published,
                port,
                owner = %PublicationOwner::Listen.as_str(),
                error = %e,
                "unbinding a listening port revoked mid-bind failed"
            ),
        }
    }

    /// One published listening port closed, or the box stopped. The gate refuses the port first,
    /// terminating the connections the publication held, so no new connection crosses the gap
    /// between the gone listener and the bound forward. Then the forward comes down. `reason` names
    /// what ended the publication. A port the runtime expose published is not in the watcher's
    /// forwards, so it is never unexposed here.
    async fn close(&mut self, port: u16, reason: &'static str) {
        let was_unrecorded = self.unrecorded.remove(&port);
        let Some(mapping) = self.forwards.remove(&port) else {
            // Not published by the watcher: a declared port, one the rules did not permit,
            // or one the runtime expose holds, whose withdrawal is the expose path's alone.
            return;
        };
        // The gate withdraws before the forward comes down: in between, the listener is gone and
        // the forward still bound, and a connection arriving then would be accepted at the box's
        // address and delivered to nothing.
        let terminated = self.plan.gate.withdraw_published(port);
        match unexpose_mapping(&self.plan.control, &mapping).await {
            Ok(closed) => {
                log_withdrawal(&mapping, closed);
                // The set gives the port back, so the next surface that wants it finds it free.
                self.plan
                    .publications
                    .withdraw(port, PublicationOwner::Listen);
                // The box's hold of record ends with the forward: the port passes to the
                // earliest-created box still publishing it.
                let bound = bound_address(&mapping).unwrap_or(self.plan.published);
                for hand_over in self.plan.release_dynamic_hold(bound, port) {
                    tracing::info!(
                        session_id = %hand_over.holder,
                        address = %hand_over.address,
                        port = hand_over.port,
                        from = %self.plan.box_name,
                        action = "shared-address-port-hand-over",
                        "a shared-address port passes to the earliest-created box still publishing it"
                    );
                }
                // The host's row stops naming the port. Best-effort: the forward is already down
                // and the gate already refuses the port, so an unanswered report leaves a stale row
                // entry, cleared at the box's destroy.
                if let Err(error) = report_withdrawn_port(
                    &self.plan.control,
                    self.plan.lease,
                    port,
                    minimald_rpc::PortReportSource::Listen,
                )
                .await
                {
                    tracing::warn!(
                        session = %self.plan.box_name,
                        host = %self.plan.published,
                        port,
                        owner = %PublicationOwner::Listen.as_str(),
                        error = %error,
                        "reporting the listening port's withdrawal to the VM host daemon \
                         failed; the host's row still names it"
                    );
                }
                self.reported_withdrawal_failures.remove(&port);
                tracing::info!(
                    session = %self.plan.box_name,
                    host = %self.plan.published,
                    port,
                    verdict = "permitted",
                    owner = %PublicationOwner::Listen.as_str(),
                    terminated,
                    reason,
                    "withdrew a listening port from the box's address"
                );
                if was_unrecorded {
                    // The allow's `Published` record could not be written and now never can be,
                    // so write the record the forward's life owed. Best-effort.
                    self.audit_listen(
                        port,
                        crate::audit::DecisionOutcome::PublishFailed,
                        Some(
                            "the decision could not be recorded in the audit log; \
                             the publish was withdrawn before it stood"
                                .to_string(),
                        ),
                    )
                    .await;
                }
            }
            Err(e) => {
                // One line per streak: the retries the poll and the stop's passes make are the same
                // failure.
                if self.reported_withdrawal_failures.insert(port) {
                    tracing::warn!(
                        session = %self.plan.box_name,
                        host = %self.plan.published,
                        port,
                        verdict = "permitted",
                        owner = %PublicationOwner::Listen.as_str(),
                        error = %e,
                        "unpublishing a listening port on the switch failed"
                    );
                }
                // The gate already refuses the port, so nothing reaches the box through the forward
                // left standing. Keep it in the published set and the publication set so no second
                // surface binds the port, the next poll and the stop's passes retry it, and a
                // returning listener re-admits it.
                self.forwards.insert(port, mapping);
                if was_unrecorded {
                    // The mark this close took must return with a forward that outlives its unwind,
                    // so the next poll's re-admit retries the record.
                    self.unrecorded.insert(port);
                }
            }
        }
    }

    /// Withdraws every forward still standing, in a listener's close order.
    /// A failed unexpose is retried on the next pass, one poll interval apart.
    /// The passes are bounded so a control channel that is down outright ends the stop.
    /// Whatever still stands when they are spent is logged.
    async fn withdraw_all(&mut self) {
        for attempt in 0..WITHDRAW_PASSES {
            self.unbind_retired().await;
            if self.forwards.is_empty() && self.retired.is_empty() {
                return;
            }
            if attempt > 0 {
                // A moment between passes, so a forwarder refusing mid-restart can answer the
                // retry.
                tokio::time::sleep(LISTEN_POLL_INTERVAL).await;
            }
            let ports: Vec<u16> = self.forwards.keys().copied().collect();
            for port in ports {
                self.close(port, "box stopped").await;
            }
        }
        if self.forwards.is_empty() && self.retired.is_empty() {
            return;
        }
        let still: Vec<&str> = self
            .forwards
            .values()
            .chain(&self.retired)
            .map(ExposedMapping::local)
            .collect();
        tracing::warn!(
            session = %self.plan.box_name,
            still_published = ?still,
            "the box stopped with listening ports its watcher could not withdraw"
        );
    }
}

/// The TCP ports of the listening sockets named by the network namespace of `leader`'s `/proc`
/// entry that a forward to `lease` can reach ([`binds_for_the_lease`]). The socket tables are per
/// network namespace, so one process's entry names every listening socket in the box. Both tables
/// are read because a server bound on the IPv6 any address accepts IPv4 connections and its row
/// lives in `tcp6`. A kernel built without IPv6 (the microVM guest's) has no `tcp6` table, which
/// reads as no v6 listeners.
///
/// # Errors
///
/// Any other read failure.
fn listening_ports(leader: u32, lease: Ipv4Addr) -> io::Result<HashSet<u16>> {
    listening_ports_in(&Path::new("/proc").join(leader.to_string()), lease)
}

#[cfg(not(test))]
fn box_listening_ports(leader: u32, lease: Ipv4Addr) -> io::Result<HashSet<u16>> {
    listening_ports(leader, lease)
}

/// Under test, the leader's table kept to the listeners this process holds itself. A unit test's
/// box has no network namespace of its own, so the leader's table is the host's, and a listener
/// another process opens in the test's port range (another daemon, or another test under nextest)
/// would otherwise count as the box's. The read is by process, not by test: under plain
/// `cargo test` sibling tests share this process's `/proc/self/fd`. A test whose box listener is
/// held by another process sees none through this read and must read [`listening_ports`] directly.
#[cfg(test)]
fn box_listening_ports(leader: u32, lease: Ipv4Addr) -> io::Result<HashSet<u16>> {
    let own = listening_ports_held_by(Path::new("/proc/self"), lease)?;
    Ok(listening_ports(leader, lease)?
        .into_iter()
        .filter(|port| own.contains(port))
        .collect())
}

/// Every row of the `net/tcp` and `net/tcp6` tables under `dir` that a forward dialing `lease` can
/// deliver to ([`listen_port`]), keyed by the socket's inode (the table's tenth column). A missing
/// `tcp6` table reads as no v6 listeners.
fn listening_inodes(dir: &Path, lease: Ipv4Addr) -> io::Result<HashMap<u64, u16>> {
    let mut by_inode = HashMap::new();
    for (table, v6) in [("net/tcp", false), ("net/tcp6", true)] {
        let text = match std::fs::read_to_string(dir.join(table)) {
            Ok(text) => text,
            Err(error) if v6 && error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for line in text.lines().skip(1) {
            let inode = line
                .split_whitespace()
                .nth(9)
                .and_then(|word| word.parse().ok());
            if let (Some(port), Some(inode)) = (listen_port(line, v6, lease), inode) {
                by_inode.insert(inode, port);
            }
        }
    }
    Ok(by_inode)
}

/// The socket inodes of the `socket:[<inode>]` links under a process's `fd` directory.
/// Fails only when the directory cannot be read.
fn socket_inodes(fd_dir: &Path) -> io::Result<Vec<u64>> {
    Ok(std::fs::read_dir(fd_dir)?
        .flatten()
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .filter_map(|target| {
            target
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse()
                .ok()
        })
        .collect())
}

/// The listening ports of `entry`'s network namespace whose socket `entry`'s own process holds a
/// descriptor for.
#[cfg(test)]
fn listening_ports_held_by(entry: &Path, lease: Ipv4Addr) -> io::Result<HashSet<u16>> {
    let held = socket_inodes(&entry.join("fd"))?;
    let listening = listening_inodes(entry, lease)?;
    Ok(held
        .iter()
        .filter_map(|inode| listening.get(inode).copied())
        .collect())
}

fn listening_ports_in(entry: &Path, lease: Ipv4Addr) -> io::Result<HashSet<u16>> {
    let mut ports = read_listening(&entry.join("net/tcp"), false, lease)?;
    match read_listening(&entry.join("net/tcp6"), true, lease) {
        Ok(v6) => ports.extend(v6),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(ports)
}

/// Every row in state `0A` (`TCP_LISTEN`) whose local address a forward dialing the lease can
/// reach. The first line is the header.
fn read_listening(table: &Path, v6: bool, lease: Ipv4Addr) -> io::Result<HashSet<u16>> {
    let text = std::fs::read_to_string(table)?;
    Ok(text
        .lines()
        .skip(1)
        .filter_map(|line| listen_port(line, v6, lease))
        .collect())
}

/// `None` for the header, a truncated row, a socket not in `TCP_LISTEN` (an established socket is a
/// connection), or a listener the forward's dial cannot reach.
fn listen_port(line: &str, v6: bool, lease: Ipv4Addr) -> Option<u16> {
    let mut fields = line.split_whitespace();
    // `sl:` is the index column.
    fields.next()?;
    let local = fields.next()?;
    // Skip `rem_address`, then read `st`.
    fields.next()?;
    if fields.next()? != "0A" {
        return None;
    }
    let (address, port) = local.rsplit_once(':')?;
    if !binds_for_the_lease(address, v6, lease) {
        return None;
    }
    u16::from_str_radix(port, 16).ok()
}

/// Whether a listening row's local address can answer the forward's dial. The forward dials
/// `lease:port` only, so only a socket bound to the any address or to the lease hears it. A socket
/// bound elsewhere, such as the box's loopback where a dev server binds by default, would leave a
/// phantom publication: the box's address accepts the connection and the dial is refused at the
/// lease, a reset where a refusal is owed. Such a row is left unpublished.
///
/// For a `tcp6` row the same rule reads the IPv4 address the v6 socket can serve: the dual-stack
/// any (`::`), or a mapped address (`::ffff:a.b.c.d`) whose v4 part is the any or the lease. A
/// listener on any other v6 address cannot be reached at the box's IPv4 lease.
fn binds_for_the_lease(address: &str, v6: bool, lease: Ipv4Addr) -> bool {
    if !v6 {
        return match v4_word(address) {
            Some(bound) => bound.is_unspecified() || bound == lease,
            None => false,
        };
    }
    if address.len() != 32 {
        return false;
    }
    // The kernel prints each 32-bit word little-endian, so the mapped
    // marker reads `FFFF0000` and the dual-stack any as four zero words.
    if address.bytes().all(|b| b == b'0') {
        return true;
    }
    address.starts_with("0000000000000000FFFF0000")
        && match address.get(24..32).and_then(v4_word) {
            Some(bound) => bound.is_unspecified() || bound == lease,
            None => false,
        }
}

/// One word of the kernel's address column as the IPv4 address it names.
/// The table prints each 32-bit word little-endian (`127.0.0.1` reads
/// `0100007F`), so the eight hex digits are byte-swapped back into network
/// order. `None` for anything that is not exactly that.
fn v4_word(word: &str) -> Option<Ipv4Addr> {
    if word.len() != 8 || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(word, 16)
        .ok()
        .map(|word| Ipv4Addr::from(word.swap_bytes()))
}

/// Whether the cgroup v2 path `cgroup` (the part after `0::` in `/proc/<pid>/cgroup`) is in
/// the boxes subtree, matched as the classifier's packet filter matches it: the ancestor at
/// level 2 is `<tree root>/boxes`. The daemon's own leaf is a sibling, so its sockets never match.
pub(crate) fn in_boxes_subtree(cgroup: &str) -> bool {
    let tree = Path::new(sandbox::classifier::TREE_ROOT)
        .file_name()
        .and_then(|name| name.to_str());
    let mut levels = cgroup.trim().trim_start_matches('/').split('/');
    tree.is_some_and(|tree| levels.next() == Some(tree))
        && levels.next() == Some(sandbox::classifier::BOXES_DIR)
}

/// The TCP ports of the node's own network namespace that box processes listen on, read from
/// `proc_root`. A listener counts only when a dial to `lease` can reach it
/// ([`binds_for_the_lease`]). A socket also held by `own_pid` or by a process outside the boxes
/// subtree is never counted.
pub(crate) fn host_address_listening_ports(
    proc_root: &Path,
    own_pid: u32,
    lease: Ipv4Addr,
) -> io::Result<BTreeSet<u16>> {
    let by_inode = listening_inodes(proc_root, lease)?;
    // Per listening socket: whether a box process holds it, and whether
    // anything that is not a box process holds it too.
    let mut held: HashMap<u64, (bool, bool)> = HashMap::new();
    for entry in std::fs::read_dir(proc_root)?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(inodes) = socket_inodes(&entry.path().join("fd")) else {
            continue;
        };
        let inodes: Vec<u64> = inodes
            .into_iter()
            .filter(|inode| by_inode.contains_key(inode))
            .collect();
        if inodes.is_empty() {
            continue;
        }
        let in_boxes = pid != own_pid
            && std::fs::read_to_string(entry.path().join("cgroup"))
                .ok()
                .and_then(|text| {
                    text.lines()
                        .find_map(|line| line.strip_prefix("0::").map(in_boxes_subtree))
                })
                .unwrap_or(false);
        for inode in inodes {
            let holders = held.entry(inode).or_default();
            if in_boxes {
                holders.0 = true;
            } else {
                holders.1 = true;
            }
        }
    }
    Ok(held
        .into_iter()
        .filter(|(_, (box_holds, other_holds))| *box_holds && !*other_holds)
        .filter_map(|(inode, _)| by_inode.get(&inode).copied())
        .collect())
}

/// The longest wait before a refused or unanswered listen notice is sent again.
const LISTEN_NOTICE_RETRY_MAX: Duration = Duration::from_secs(30);

/// The listen notices the in-VM daemon owes the VM host daemon: the diff of the listening ports
/// against the ports the host holds. A port moves in or out of that set only on a holding answer
/// from the host. A refused or unanswered notice stays owed and is sent again after a per-port
/// wait that doubles up to [`LISTEN_NOTICE_RETRY_MAX`].
#[derive(Debug, Default)]
pub(crate) struct HostAddressListens {
    /// The ports the host answered a listening notice for and no stopped
    /// notice since.
    noticed: BTreeSet<u16>,
    /// The ports whose last listening notice the host did not hold. The host can still record such
    /// a port, so one that stops listening owes a stopped notice too.
    refused: BTreeSet<u16>,
    /// Per port with a notice the host did not hold: when it is owed
    /// again, and the wait the next failure earns.
    retry: HashMap<u16, (std::time::Instant, Duration)>,
}

impl HostAddressListens {
    /// The notices owed at `at` to move the host's ports to `now`: one
    /// listening notice per new port and one stopped notice per closed
    /// port, held or refused, less each port still in its retry wait. It
    /// commits nothing.
    pub(crate) fn notices(
        &mut self,
        now: &BTreeSet<u16>,
        at: std::time::Instant,
    ) -> Vec<minimald_rpc::ListenNotice> {
        let stopped = self
            .noticed
            .union(&self.refused)
            .filter(|port| !now.contains(port))
            .map(|port| minimald_rpc::ListenNotice {
                port: *port,
                state: minimald_rpc::ListenState::Stopped,
            });
        let listening = now
            .difference(&self.noticed)
            .map(|port| minimald_rpc::ListenNotice {
                port: *port,
                state: minimald_rpc::ListenState::Listening,
            });
        let owed: Vec<_> = stopped.chain(listening).collect();
        self.retry
            .retain(|port, _| owed.iter().any(|notice| notice.port == *port));
        owed.into_iter()
            .filter(|notice| {
                self.retry
                    .get(&notice.port)
                    .is_none_or(|(due, _)| *due <= at)
            })
            .collect()
    }

    /// Records the host's answer to `notice` at `at`. `held` is whether
    /// the host holds the notice: a listening port is then the host's, and
    /// a stopped one is not. Any other answer leaves the port owed, and
    /// sends it again after its wait.
    pub(crate) fn answered(
        &mut self,
        notice: minimald_rpc::ListenNotice,
        held: bool,
        at: std::time::Instant,
    ) {
        if held {
            self.retry.remove(&notice.port);
            self.refused.remove(&notice.port);
            match notice.state {
                minimald_rpc::ListenState::Listening => self.noticed.insert(notice.port),
                minimald_rpc::ListenState::Stopped => self.noticed.remove(&notice.port),
            };
            return;
        }
        if notice.state == minimald_rpc::ListenState::Listening {
            self.refused.insert(notice.port);
        }
        let wait = self
            .retry
            .get(&notice.port)
            .map_or(LISTEN_POLL_INTERVAL, |(_, wait)| *wait);
        let next = (wait * 2).min(LISTEN_NOTICE_RETRY_MAX);
        self.retry.insert(notice.port, (at + wait, next));
    }
}

/// Sends the host-address boxes' listen notices to the VM host daemon until `stop` turns true.
/// Every [`LISTEN_POLL_INTERVAL`] it reads [`host_address_listening_ports`] for `lease` and
/// sends one notice per change ([`HostAddressListens`]). Failed reads and refused or unanswered
/// notices are logged and retried. Returns at once on a native host, which has no report door.
pub(crate) async fn watch_host_address_listens(
    control: ControlChannel,
    lease: Ipv4Addr,
    mut stop: watch::Receiver<bool>,
) {
    if box_report_channel(&control).is_none() {
        return;
    }
    let own_pid = std::process::id();
    let mut listens = HostAddressListens::default();
    while !*stop.borrow() {
        match host_address_listening_ports(Path::new("/proc"), own_pid, lease) {
            Ok(ports) => {
                for notice in listens.notices(&ports, std::time::Instant::now()) {
                    let answer = send_listen_notice(&control, notice).await;
                    let held = matches!(
                        answer,
                        Ok(Some(minimald_rpc::BoxControlReply::PortRecorded { .. }))
                    );
                    match answer {
                        Ok(Some(minimald_rpc::BoxControlReply::Error { error })) => {
                            tracing::warn!(
                                port = notice.port,
                                state = ?notice.state,
                                reason = %error,
                                "the VM host daemon refused a host-address box's listen notice"
                            );
                        }
                        Ok(Some(minimald_rpc::BoxControlReply::PortRecorded { .. })) => {
                            tracing::debug!(
                                port = notice.port,
                                state = ?notice.state,
                                "the VM host daemon holds a host-address box's listen notice"
                            );
                        }
                        Ok(other) => tracing::warn!(
                            port = notice.port,
                            state = ?notice.state,
                            answer = ?other,
                            "the VM host daemon answered a host-address box's listen notice \
                             with an unexpected reply"
                        ),
                        Err(error) => tracing::warn!(
                            port = notice.port,
                            state = ?notice.state,
                            reason = %error,
                            "a host-address box's listen notice got no answer"
                        ),
                    }
                    listens.answered(notice, held, std::time::Instant::now());
                }
            }
            Err(error) => tracing::warn!(
                reason = %error,
                "could not read the node's listening sockets for the host-address boxes"
            ),
        }
        tokio::select! {
            () = tokio::time::sleep(LISTEN_POLL_INTERVAL) => {}
            changed = stop.changed() => if changed.is_err() { return; },
        }
    }
}

/// Sends one listen notice to the VM host daemon's report door and returns its answer.
/// `Ok(None)` without a round trip on a native host, which has no door.
///
/// # Errors
///
/// The exchange's error when no answer arrived before [`REPORT_DEADLINE`].
pub(crate) async fn send_listen_notice(
    control: &ControlChannel,
    notice: minimald_rpc::ListenNotice,
) -> io::Result<Option<minimald_rpc::BoxControlReply>> {
    let Some(channel) = box_report_channel(control) else {
        return Ok(None);
    };
    let request = minimald_rpc::BoxControlRequest::ListenNotice(notice);
    let deadline = tokio::time::Instant::now() + REPORT_DEADLINE;
    report_exchange(&channel, &request, deadline)
        .await
        .map(Some)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::mpsc;

    use crate::net::SwitchSubnet;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Served {
        path: String,
        local: String,
        remote: String,
        protocol: String,
    }

    fn field_of(body: &[u8], name: &str) -> String {
        let text = String::from_utf8_lossy(body);
        text.split(&format!("\"{name}\":\""))
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_default()
            .to_string()
    }

    /// Reads one control request: the head up to the blank line, then exactly `Content-Length`
    /// bytes of body, so the fake never blocks reading past what the watcher sent.
    async fn read_request(sock: &mut UnixStream) -> (String, Vec<u8>) {
        let mut buf = Vec::with_capacity(256);
        let mut scratch = [0u8; 512];
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) {
                break i;
            }
            let n = sock
                .read(&mut scratch)
                .await
                .expect("the fake forwarder must receive the request head");
            assert!(n > 0, "the watcher closed before sending its head");
            buf.extend_from_slice(&scratch[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let path = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or_default()
            .to_string();
        let len: usize = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        while buf.len() < head_end + len {
            let n = sock
                .read(&mut scratch)
                .await
                .expect("the fake forwarder must receive the request body");
            assert!(n > 0, "the watcher closed mid-body");
            buf.extend_from_slice(&scratch[..n]);
        }
        (path, buf[head_end..head_end + len].to_vec())
    }

    /// A gvproxy-shaped control channel at `path`: each request is read in full, answered with the
    /// status `decide` picks, and recorded. Binds are recorded, not performed. The server ends when
    /// the test drops its receiver.
    fn spawn_forwarder_deciding(
        path: PathBuf,
        decide: impl Fn(&Served) -> u16 + Send + Sync + 'static,
    ) -> (tokio::task::JoinHandle<()>, mpsc::Receiver<Served>) {
        let listener = UnixListener::bind(&path).expect("the control socket binds");
        let (tx, rx) = mpsc::channel(64);
        let decide = std::sync::Arc::new(decide);
        let handle = crate::traced::spawn(async move {
            // The watcher awaits one request at a time, so one connection at a time is enough.
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let (path, body) = read_request(&mut sock).await;
                let served = Served {
                    path,
                    local: field_of(&body, "local"),
                    remote: field_of(&body, "remote"),
                    protocol: field_of(&body, "protocol"),
                };
                let status = decide(&served);
                let reason = if status == 200 {
                    "OK"
                } else {
                    "Internal Server Error"
                };
                sock.write_all(
                    format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                )
                .await
                .expect("the fake forwarder must answer");
                if tx.send(served).await.is_err() {
                    return;
                }
            }
        });
        (handle, rx)
    }

    fn spawn_forwarder(path: PathBuf) -> (tokio::task::JoinHandle<()>, mpsc::Receiver<Served>) {
        spawn_forwarder_deciding(path, |_| 200)
    }

    /// A listening TCP socket in this process. It binds the any address, the one bind a dial can
    /// always reach at the box's lease, so the watcher publishes it.
    fn listening_socket() -> TcpListener {
        TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
            .expect("an ephemeral port binds on the any address")
    }

    fn port_of(listener: &TcpListener) -> u16 {
        listener
            .local_addr()
            .expect("a bound socket has an address")
            .port()
    }

    /// A loopback-bound and an any-bound listener on adjacent ports, so a range spanning both holds
    /// only ports this test owns and no other process's listener can race the publication. Tries up
    /// to 64 ephemeral pairs.
    fn adjacent_listeners() -> (TcpListener, TcpListener) {
        const ATTEMPTS: usize = 64;
        for _ in 0..ATTEMPTS {
            let loopback = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .expect("an ephemeral port binds on the loopback alone");
            let Some(next) = port_of(&loopback).checked_add(1) else {
                continue;
            };
            match TcpListener::bind((Ipv4Addr::UNSPECIFIED, next)) {
                Ok(any) => return (loopback, any),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("binding the adjacent any-address listener failed: {error}"),
            }
        }
        panic!(
            "no adjacent loopback/any port pair after {ATTEMPTS} tries; the ephemeral range is crowded"
        );
    }

    /// Two any-bound listeners on adjacent ports, for the reason given on [`adjacent_listeners`].
    fn adjacent_any_listeners() -> (TcpListener, TcpListener) {
        const ATTEMPTS: usize = 64;
        for _ in 0..ATTEMPTS {
            let first = listening_socket();
            let Some(next) = port_of(&first).checked_add(1) else {
                continue;
            };
            match TcpListener::bind((Ipv4Addr::UNSPECIFIED, next)) {
                Ok(second) => return (first, second),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("binding the adjacent any-address listener failed: {error}"),
            }
        }
        panic!(
            "no adjacent any/any port pair after {ATTEMPTS} tries; the ephemeral range is crowded"
        );
    }

    const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
    const PUBLISHED: Ipv4Addr = Ipv4Addr::new(127, 64, 0, 9);

    /// A policy with a permit range of exactly `port` and dynamic ingress allowed.
    fn permit_policy(port: u16) -> boxes::BoxPolicy {
        permit_range_policy(port, port)
    }

    /// [`permit_policy`] over `low..=high`, for a proof that holds every port in the range.
    fn permit_range_policy(low: u16, high: u16) -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: Vec::new(),
                dynamic_allowed_range: Some((low, high)),
                dynamic_ingress: Some(boxes::DynamicIngress::Allow),
            }),
            egress: None,
            // No credentialed upstream, so the compiled egress is the rules' alone.
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// A watcher against the fake forwarder bound at `sock`, with an empty publication set because
    /// no expose surface shares it in these proofs.
    fn watcher_with(
        sock: PathBuf,
        policy: &boxes::BoxPolicy,
        leader: Leader,
    ) -> (ListenWatcher, Arc<BoxGate>) {
        let gate = Arc::new(BoxGate::for_box(
            "listen-box".into(),
            LEASE,
            policy,
            SwitchSubnet::default(),
            None,
        ));
        let state_dir = state_dir_beside(&sock);
        let plan = ListenPlan::new(
            "listen-box".into(),
            LEASE,
            PUBLISHED,
            ControlChannel::Unix(sock),
            Arc::clone(&gate),
            BoxPublications::default(),
            state_dir,
            None,
            boxes::BoxId::nil(),
        );
        (ListenWatcher::start(plan, leader), gate)
    }

    /// The test's own temporary directory, where the fake forwarder's socket sits, so each test
    /// reads only its own decision records.
    fn state_dir_beside(sock: &Path) -> PathBuf {
        sock.parent()
            .expect("the forwarder's socket sits in the test's directory")
            .to_path_buf()
    }

    /// A watcher whose leader is this process, so its own `/proc` entry is the table it reads.
    fn watcher_at(sock: PathBuf, policy: &boxes::BoxPolicy) -> (ListenWatcher, Arc<BoxGate>) {
        watcher_with(sock, policy, Leader::Resolved(std::process::id()))
    }

    /// A watcher against a fake control channel at a fresh socket. Returns the watcher, the gate,
    /// the server and its served-request receiver.
    fn started_watcher(
        dir: &tempfile::TempDir,
        policy: &boxes::BoxPolicy,
    ) -> (
        ListenWatcher,
        Arc<BoxGate>,
        tokio::task::JoinHandle<()>,
        mpsc::Receiver<Served>,
    ) {
        let sock = dir.path().join("gvproxy.sock");
        let (server, served) = spawn_forwarder(sock.clone());
        let (watcher, gate) = watcher_at(sock, policy);
        (watcher, gate, server, served)
    }

    /// [`started_watcher`] with the publication set seeded by `seed` before the watcher starts.
    fn started_watcher_with_publications(
        dir: &tempfile::TempDir,
        policy: &boxes::BoxPolicy,
        seed: impl FnOnce(&BoxPublications),
    ) -> (
        ListenWatcher,
        Arc<BoxGate>,
        tokio::task::JoinHandle<()>,
        mpsc::Receiver<Served>,
    ) {
        let sock = dir.path().join("gvproxy.sock");
        let (server, served) = spawn_forwarder(sock.clone());
        let publications = BoxPublications::default();
        seed(&publications);
        let gate = Arc::new(BoxGate::for_box(
            "listen-box".into(),
            LEASE,
            policy,
            SwitchSubnet::default(),
            None,
        ));
        let plan = ListenPlan::new(
            "listen-box".into(),
            LEASE,
            PUBLISHED,
            ControlChannel::Unix(sock),
            Arc::clone(&gate),
            publications,
            dir.path().to_path_buf(),
            None,
            boxes::BoxId::nil(),
        );
        let watcher = ListenWatcher::start(plan, Leader::Resolved(std::process::id()));
        (watcher, gate, server, served)
    }

    /// Awaits the fake forwarder's next record, failing after 10 seconds.
    async fn next_served(served: &mut mpsc::Receiver<Served>) -> Served {
        tokio::time::timeout(Duration::from_secs(10), served.recv())
            .await
            .expect("the watcher acts within the bound")
            .expect("the fake forwarder stays alive")
    }

    /// Awaits `what` until it holds. The fake serves its record before the watcher takes the step
    /// the proof reads next, so a served record alone does not order them.
    async fn soon(mut what: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !what() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the watcher did not reach the awaited state in the bound"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Every unread record the fake holds. Call it after the watcher has stopped.
    fn drained(served: &mut mpsc::Receiver<Served>) -> Vec<Served> {
        let mut records = Vec::new();
        while let Ok(served) = served.try_recv() {
            records.push(served);
        }
        records
    }

    #[tokio::test]
    async fn listen_publishes_permitted_port() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let (watcher, gate, server, mut served) = started_watcher(&dir, &permit_policy(port));

        assert!(
            !gate.admits_tcp(port),
            "nothing is published before the listener is seen"
        );
        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        assert_eq!(published.local, format!("{PUBLISHED}:{port}"));
        assert_eq!(
            published.remote,
            format!("{LEASE}:{port}"),
            "the port is published at its own number, delivered at its own number"
        );
        soon(|| gate.admits_tcp(port)).await;

        watcher.stop().await;
        let withdrawn = next_served(&mut served).await;
        assert_eq!(withdrawn.path, "/services/forwarder/unexpose");
        assert_eq!(withdrawn.local, format!("{PUBLISHED}:{port}"));
        assert!(!gate.admits_tcp(port));
        server.abort();
    }

    #[tokio::test]
    async fn listen_publishes_a_tcp_port_the_declaration_names_only_on_udp() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        // The declaration maps the port for UDP alone, so the TCP listener falls to the rules.
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: port,
                    internal_port: port,
                    proto: boxes::IpProto::Udp,
                }],
                dynamic_allowed_range: Some((port, port)),
                dynamic_ingress: Some(boxes::DynamicIngress::Allow),
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let (watcher, gate, server, mut served) = started_watcher(&dir, &policy);

        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        assert_eq!(
            published.protocol, "tcp",
            "the publication is bound for the transport the listener holds"
        );
        assert_eq!(published.local, format!("{PUBLISHED}:{port}"));
        assert_eq!(published.remote, format!("{LEASE}:{port}"));
        soon(|| gate.admits_tcp(port)).await;

        watcher.stop().await;
        let withdrawn = next_served(&mut served).await;
        assert_eq!(withdrawn.path, "/services/forwarder/unexpose");
        assert_eq!(withdrawn.protocol, "tcp");
        assert_eq!(withdrawn.local, format!("{PUBLISHED}:{port}"));
        server.abort();
    }

    #[tokio::test]
    async fn listen_on_undeclared_port_not_published() {
        let permitted = listening_socket();
        let port = port_of(&permitted);
        let declined = listening_socket();
        let other = port_of(&declined);
        assert_ne!(port, other, "two bound sockets hold two ports");
        let dir = tempfile::tempdir().unwrap();
        let (watcher, gate, server, mut served) = started_watcher(&dir, &permit_policy(port));

        // The permitted listener publishing shows the poll ran and read both sockets.
        let published = next_served(&mut served).await;
        assert_eq!(published.local, format!("{PUBLISHED}:{port}"));
        soon(|| gate.admits_tcp(port)).await;
        assert!(
            !gate.admits_tcp(other),
            "a port the rules do not permit is never admitted"
        );

        watcher.stop().await;
        let records = drained(&mut served);
        assert!(
            records
                .iter()
                .all(|served| served.local != format!("{PUBLISHED}:{other}")),
            "no request ever names the port the rules do not permit: {records:?}"
        );
        server.abort();
    }

    /// The watcher outlives the host launch's span, so it runs in a root span of its own.
    #[tokio::test]
    async fn a_watcher_does_not_hold_its_launch_span_open() {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::registry::LookupSpan as _;
        // Layered: a bare `Registry` never frees a closed span's slot (the
        // close is `Layered::try_close`'s), so every span would read open.
        let _g = tracing::subscriber::set_default(
            tracing_subscriber::registry().with(tracing_subscriber::layer::Identity::new()),
        );
        let is_open = |id: &tracing::Id| {
            tracing::dispatcher::get_default(|d| {
                d.downcast_ref::<tracing_subscriber::Registry>()
                    .unwrap()
                    .span(id)
                    .is_some()
            })
        };
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let (server, _served) = spawn_forwarder(sock.clone());
        let gate = Arc::new(BoxGate::for_box(
            "listen-box".into(),
            LEASE,
            &permit_policy(1),
            SwitchSubnet::default(),
            None,
        ));
        let state_dir = state_dir_beside(&sock);
        let plan = ListenPlan::new(
            "listen-box".into(),
            LEASE,
            PUBLISHED,
            ControlChannel::Unix(sock),
            gate,
            BoxPublications::default(),
            state_dir,
            None,
            boxes::BoxId::nil(),
        );
        let launch = tracing::info_span!("session.host.message");
        let launch_id = launch.id().unwrap();
        let watcher =
            launch.in_scope(|| ListenWatcher::start(plan, Leader::Resolved(std::process::id())));
        drop(launch);
        tokio::task::yield_now().await;
        assert!(
            !is_open(&launch_id),
            "the launch's span closed while the watcher runs"
        );
        watcher.stop().await;
        server.abort();
    }

    #[tokio::test]
    async fn listener_close_withdraws_publication() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let (watcher, gate, server, mut served) = started_watcher(&dir, &permit_policy(port));

        let published = next_served(&mut served).await;
        assert_eq!(published.local, format!("{PUBLISHED}:{port}"));
        soon(|| gate.admits_tcp(port)).await;

        drop(listener);
        let withdrawn = next_served(&mut served).await;
        assert_eq!(withdrawn.path, "/services/forwarder/unexpose");
        assert_eq!(withdrawn.local, format!("{PUBLISHED}:{port}"));
        assert!(
            !gate.admits_tcp(port),
            "the port's admission went with its listener"
        );

        let restarted = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
            .expect("a closed listener leaves its port free to rebind");
        let republished = next_served(&mut served).await;
        assert_eq!(republished.path, "/services/forwarder/expose");
        assert_eq!(republished.local, format!("{PUBLISHED}:{port}"));
        soon(|| gate.admits_tcp(port)).await;

        drop(restarted);
        watcher.stop().await;
        let last = next_served(&mut served).await;
        assert_eq!(last.path, "/services/forwarder/unexpose");
        server.abort();
    }

    #[tokio::test]
    async fn a_listen_publication_is_listed_until_its_listener_closes() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let mut shared = None;
        let (watcher, gate, server, mut served) =
            started_watcher_with_publications(&dir, &permit_policy(port), |publications| {
                shared = Some(publications.clone());
            });
        let publications = shared.expect("the seed hands back the box's set");

        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        soon(|| gate.admits_tcp(port)).await;
        assert_eq!(
            publications.listen_rows(),
            vec![minimald_rpc::LiveMapping {
                local: format!("{PUBLISHED}:{port}"),
                internal_port: port,
                proto: IpProto::Tcp,
                pending: Some(false),
            }],
            "the published listen is listed as the box's live ingress"
        );

        drop(listener);
        let withdrawn = next_served(&mut served).await;
        assert_eq!(withdrawn.path, "/services/forwarder/unexpose");
        soon(|| publications.listen_rows().is_empty()).await;

        watcher.stop().await;
        server.abort();
    }

    #[tokio::test]
    async fn a_listen_publication_is_audited() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let (watcher, gate, server, mut served) = started_watcher(&dir, &permit_policy(port));

        next_served(&mut served).await;
        soon(|| gate.admits_tcp(port)).await;
        // The record is the publish's last step and the stop comes only between polls, so once the
        // stop returns the record is on disk.
        watcher.stop().await;
        server.abort();
        drop(listener);

        let text = tokio::fs::read_to_string(crate::audit::log_path(dir.path()))
            .await
            .expect("the audit log was written");
        let records: Vec<serde_json_lenient::Value> = text
            .lines()
            .map(|line| serde_json_lenient::from_str(line).expect("each line is one JSON record"))
            .collect();
        assert_eq!(records.len(), 1, "one publish, one record: {text}");
        let record = &records[0];
        assert_eq!(record["box"], "listen-box");
        assert_eq!(record["port"], port);
        assert_eq!(record["decision"], "allow");
        assert_eq!(record["decided_by"], "box-policy");
        assert_eq!(record["outcome"], "published");
        assert!(record.get("reason").is_none(), "{record}");
    }

    #[tokio::test]
    async fn an_unpublished_listen_is_not_audited() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let other = if port == u16::MAX { port - 1 } else { port + 1 };
        let (watcher, _gate, server, _served) = started_watcher(&dir, &permit_policy(other));
        tokio::time::sleep(LISTEN_POLL_INTERVAL * 3).await;
        watcher.stop().await;
        server.abort();
        drop(listener);
        assert!(
            !tokio::fs::try_exists(crate::audit::log_path(dir.path()))
                .await
                .expect("the test's directory reads"),
            "a listen nothing published leaves no decision record"
        );
    }

    /// The decision records under `dir`, one JSON value per line in write order. Empty while the
    /// log does not exist.
    fn audit_records(dir: &Path) -> Vec<serde_json_lenient::Value> {
        let text = std::fs::read_to_string(crate::audit::log_path(dir)).unwrap_or_default();
        text.lines()
            .map(|line| serde_json_lenient::from_str(line).expect("each line is one JSON record"))
            .collect()
    }

    #[test]
    fn a_listen_row_is_listed_only_after_its_admission() {
        let publications = BoxPublications::default();
        let row = |port: u16| minimald_rpc::LiveMapping {
            local: format!("{PUBLISHED}:{port}"),
            internal_port: port,
            proto: IpProto::Tcp,
            pending: Some(false),
        };

        let reservation = publications
            .reserve(8080, PublicationOwner::Listen)
            .expect("nothing holds the port yet");
        let mut listed_at_admission = None;
        assert!(
            admit_then_list(reservation, row(8080), || {
                listed_at_admission = Some(publications.listen_rows());
            }),
            "nothing revoked the reservation"
        );
        assert_eq!(
            listed_at_admission,
            Some(Vec::new()),
            "no row is listed while the gate is still admitting the port"
        );
        assert_eq!(
            publications.listen_rows(),
            vec![row(8080)],
            "the row stands once the admission is done"
        );

        let reservation = publications
            .reserve(8081, PublicationOwner::Listen)
            .expect("nothing holds the port yet");
        publications.revoke_all();
        let mut admitted = false;
        assert!(
            !admit_then_list(reservation, row(8081), || admitted = true),
            "a revoked reservation does not commit"
        );
        assert!(admitted, "the gate was asked before the commit was tried");
        assert!(
            publications.listen_rows().is_empty(),
            "a revoked publish lists nothing"
        );
    }

    #[tokio::test]
    async fn a_refused_listen_publish_is_audited_once_per_streak() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let refusing = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&refusing);
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/expose") && flag.load(Ordering::SeqCst) {
                500
            } else {
                200
            }
        });
        let publications = BoxPublications::default();
        let gate = Arc::new(BoxGate::for_box(
            "listen-box".into(),
            LEASE,
            &permit_policy(port),
            SwitchSubnet::default(),
            None,
        ));
        let watcher = ListenWatcher::start(
            ListenPlan::new(
                "listen-box".into(),
                LEASE,
                PUBLISHED,
                ControlChannel::Unix(sock),
                Arc::clone(&gate),
                publications.clone(),
                dir.path().to_path_buf(),
                None,
                boxes::BoxId::nil(),
            ),
            Leader::Resolved(std::process::id()),
        );

        for _ in 0..3 {
            let attempt = next_served(&mut served).await;
            assert_eq!(attempt.path, "/services/forwarder/expose");
            assert!(
                publications.listen_rows().is_empty(),
                "a refused publish lists nothing"
            );
            assert!(!gate.admits_tcp(port), "a refused publish admits nothing");
        }
        // A wrongly written record would follow the served request, so give it time to appear.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let records = audit_records(dir.path());
        assert_eq!(
            records.len(),
            1,
            "one record for the streak, none for its retries: {records:?}"
        );
        let refused = &records[0];
        assert_eq!(refused["box"], "listen-box");
        assert_eq!(refused["port"], port);
        assert_eq!(refused["decision"], "allow");
        assert_eq!(refused["decided_by"], "box-policy");
        assert_eq!(refused["outcome"], "publish-failed");
        assert!(
            refused["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "the record carries the bind failure's reason: {refused}"
        );

        refusing.store(false, Ordering::SeqCst);
        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        soon(|| audit_records(dir.path()).len() == 2).await;
        assert!(gate.admits_tcp(port));
        assert_eq!(publications.listen_rows().len(), 1);
        let records = audit_records(dir.path());
        assert_eq!(records[1]["port"], port);
        assert_eq!(records[1]["decision"], "allow");
        assert_eq!(records[1]["outcome"], "published");
        assert!(records[1].get("reason").is_none(), "{}", records[1]);

        watcher.stop().await;
        server.abort();
        drop(listener);
        assert_eq!(
            audit_records(dir.path()).len(),
            2,
            "the streak's refusal and its publish, nothing else"
        );
    }

    #[tokio::test]
    async fn a_listen_publish_that_cannot_be_audited_is_unwound_and_refused() {
        let (lines, _guard) = captured_lines();
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        // The audit append opens the state dir's `audit` with `O_NOFOLLOW`, so a planted directory
        // symlink makes the open fail.
        let planted = dir.path().join("planted");
        std::fs::create_dir_all(&planted).unwrap();
        std::os::unix::fs::symlink(&planted, dir.path().join("audit")).unwrap();
        let refusing_unexpose = Arc::new(AtomicBool::new(true));
        let unexpose_flag = Arc::clone(&refusing_unexpose);
        let sock = dir.path().join("gvproxy.sock");
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/unexpose") && unexpose_flag.load(Ordering::SeqCst) {
                500
            } else {
                200
            }
        });
        let (watcher, gate) = watcher_at(sock, &permit_policy(port));

        let bound = next_served(&mut served).await;
        assert_eq!(bound.path, "/services/forwarder/expose");
        assert_eq!(bound.local, format!("{PUBLISHED}:{port}"));
        let unwound = next_served(&mut served).await;
        assert_eq!(unwound.path, "/services/forwarder/unexpose");
        assert_eq!(unwound.local, format!("{PUBLISHED}:{port}"));
        soon(|| !gate.admits_tcp(port)).await;
        // The warn lands in the same poll as the gate's withdrawal, so read it once the poll wrote
        // it.
        soon(|| {
            lines_saying(
                &lines.contents(),
                "unpublishing a listening port on the switch failed",
            )
            .len()
                == 1
        })
        .await;
        assert!(
            audit_records(dir.path()).is_empty(),
            "no record was written for the unwound publish"
        );
        assert!(
            !planted.join("decisions.log").exists(),
            "the planted link's target is untouched"
        );
        let log = lines.contents();
        assert_eq!(
            lines_saying(&log, "could not be audited; the publish unwound").len(),
            1,
            "the unwind is said once, for the streak's first refusal: {log}"
        );
        assert_eq!(
            lines_saying(&log, "unpublishing a listening port on the switch failed").len(),
            1,
            "the failed unexpose is said once, not once per retry: {log}"
        );

        std::fs::remove_file(dir.path().join("audit")).unwrap();
        refusing_unexpose.store(false, Ordering::SeqCst);
        soon(|| gate.admits_tcp(port)).await;
        assert!(
            served.try_recv().is_err(),
            "the standing forward is re-admitted, never bound a second time"
        );
        let records = audit_records(dir.path());
        assert_eq!(records.len(), 1, "the settled publish wrote its record");
        assert_eq!(records[0]["port"], port);
        assert_eq!(records[0]["decision"], "allow");
        assert_eq!(records[0]["outcome"], "published");

        drop(listener);
        let closed = next_served(&mut served).await;
        assert_eq!(closed.path, "/services/forwarder/unexpose");
        soon(|| !gate.admits_tcp(port)).await;
        watcher.stop().await;
        server.abort();
        assert_eq!(
            audit_records(dir.path()).len(),
            1,
            "the record the retry wrote is the publication's whole audit: {:?}",
            audit_records(dir.path())
        );
    }

    #[tokio::test]
    async fn a_re_admitted_unaudited_forward_records_its_dynamic_hold() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let planted = dir.path().join("planted");
        std::fs::create_dir_all(&planted).unwrap();
        std::os::unix::fs::symlink(&planted, dir.path().join("audit")).unwrap();
        let refusing_unexpose = Arc::new(AtomicBool::new(true));
        let unexpose_flag = Arc::clone(&refusing_unexpose);
        let sock = dir.path().join("gvproxy.sock");
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/unexpose") && unexpose_flag.load(Ordering::SeqCst) {
                500
            } else {
                200
            }
        });
        let gate = Arc::new(BoxGate::for_box(
            "listen-box".into(),
            LEASE,
            &permit_policy(port),
            SwitchSubnet::default(),
            None,
        ));
        let registry = Arc::new(RwLock::new(crate::net::dns::HostnameRegistry::new(
            "dev", false,
        )));
        let holder = boxes::BoxId::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let declared = boxes::BoxId::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
        let watcher = ListenWatcher::start(
            ListenPlan::new(
                "listen-box".into(),
                LEASE,
                PUBLISHED,
                ControlChannel::Unix(sock),
                Arc::clone(&gate),
                BoxPublications::default(),
                dir.path().to_path_buf(),
                Some(Arc::clone(&registry)),
                holder,
            ),
            Leader::Resolved(std::process::id()),
        );

        assert_eq!(
            next_served(&mut served).await.path,
            "/services/forwarder/expose"
        );
        assert_eq!(
            next_served(&mut served).await.path,
            "/services/forwarder/unexpose"
        );
        soon(|| registry.read().unwrap().shared_port_holder(PUBLISHED, port) == Some(holder)).await;
        assert!(
            !gate.admits_tcp(port),
            "the unaudited forward stays refused"
        );

        std::fs::remove_file(dir.path().join("audit")).unwrap();
        refusing_unexpose.store(false, Ordering::SeqCst);
        soon(|| gate.admits_tcp(port)).await;
        assert!(
            registry.read().unwrap().shared_port_holder(PUBLISHED, port) == Some(holder),
            "the re-admitted forward's box holds its port of record"
        );
        let collisions = registry.write().unwrap().publish_own_address(
            declared,
            "declared",
            PUBLISHED,
            BTreeSet::from([port]),
        );
        assert_eq!(
            collisions.iter().map(|c| c.port).collect::<Vec<_>>(),
            vec![port],
            "the declared publish yields to the re-admitted forward's hold"
        );

        drop(listener);
        assert_eq!(
            next_served(&mut served).await.path,
            "/services/forwarder/unexpose"
        );
        soon(|| {
            registry
                .read()
                .unwrap()
                .holds_shared_port(declared, PUBLISHED, port)
        })
        .await;
        watcher.stop().await;
        server.abort();
    }

    /// A watcher publishing `port` under `holder` into `registry`, against a forwarder that accepts
    /// everything and an audit log that takes every record.
    fn watcher_recording_into(
        dir: &tempfile::TempDir,
        port: u16,
        registry: &Arc<RwLock<crate::net::dns::HostnameRegistry>>,
        holder: boxes::BoxId,
    ) -> (
        ListenWatcher,
        tokio::task::JoinHandle<()>,
        mpsc::Receiver<Served>,
    ) {
        let sock = dir.path().join("gvproxy.sock");
        let (server, served) = spawn_forwarder(sock.clone());
        let gate = Arc::new(BoxGate::for_box(
            "listen-box".into(),
            LEASE,
            &permit_policy(port),
            SwitchSubnet::default(),
            None,
        ));
        let watcher = ListenWatcher::start(
            ListenPlan::new(
                "listen-box".into(),
                LEASE,
                PUBLISHED,
                ControlChannel::Unix(sock),
                gate,
                BoxPublications::default(),
                dir.path().to_path_buf(),
                Some(Arc::clone(registry)),
                holder,
            ),
            Leader::Resolved(std::process::id()),
        );
        (watcher, server, served)
    }

    #[tokio::test]
    async fn a_fresh_listen_publish_records_its_hold_and_the_close_hands_it_over() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(crate::net::dns::HostnameRegistry::new(
            "dev", false,
        )));
        let holder = boxes::BoxId::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let declared = boxes::BoxId::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
        let (watcher, server, mut served) = watcher_recording_into(&dir, port, &registry, holder);

        assert_eq!(
            next_served(&mut served).await.path,
            "/services/forwarder/expose"
        );
        soon(|| registry.read().unwrap().shared_port_holder(PUBLISHED, port) == Some(holder)).await;
        let collisions = registry.write().unwrap().publish_own_address(
            declared,
            "declared",
            PUBLISHED,
            BTreeSet::from([port]),
        );
        assert_eq!(
            collisions.iter().map(|c| c.port).collect::<Vec<_>>(),
            vec![port],
            "the declared publish yields to the listen-published port's hold"
        );

        drop(listener);
        assert_eq!(
            next_served(&mut served).await.path,
            "/services/forwarder/unexpose"
        );
        soon(|| {
            registry
                .read()
                .unwrap()
                .holds_shared_port(declared, PUBLISHED, port)
        })
        .await;
        watcher.stop().await;
        server.abort();
    }

    #[tokio::test]
    async fn the_watchers_stop_hands_its_listen_holds_over() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(crate::net::dns::HostnameRegistry::new(
            "dev", false,
        )));
        let holder = boxes::BoxId::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let declared = boxes::BoxId::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
        let (watcher, server, mut served) = watcher_recording_into(&dir, port, &registry, holder);

        assert_eq!(
            next_served(&mut served).await.path,
            "/services/forwarder/expose"
        );
        soon(|| registry.read().unwrap().shared_port_holder(PUBLISHED, port) == Some(holder)).await;
        let collisions = registry.write().unwrap().publish_own_address(
            declared,
            "declared",
            PUBLISHED,
            BTreeSet::from([port]),
        );
        assert_eq!(
            collisions.iter().map(|c| c.port).collect::<Vec<_>>(),
            vec![port]
        );

        watcher.stop().await;
        assert_eq!(
            next_served(&mut served).await.path,
            "/services/forwarder/unexpose"
        );
        assert!(
            registry
                .read()
                .unwrap()
                .holds_shared_port(declared, PUBLISHED, port),
            "the stop hands the listen-held port to the declared publisher"
        );
        drop(listener);
        server.abort();
    }

    #[tokio::test]
    async fn an_unauditable_listen_publish_is_never_admitted_and_publishes_afresh_once_healed() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let planted = dir.path().join("planted");
        std::fs::create_dir_all(&planted).unwrap();
        std::os::unix::fs::symlink(&planted, dir.path().join("audit")).unwrap();
        let mut shared = None;
        let (watcher, gate, server, mut served) =
            started_watcher_with_publications(&dir, &permit_policy(port), |seed| {
                shared = Some(seed.clone());
            });
        let publications = shared.expect("the seed hands over the watcher's set");
        // A sampler that reads the gate while the log refuses, to catch an admission that stood
        // even for the audit write's length.
        let ever_admitted = Arc::new(AtomicBool::new(false));
        let sampling = Arc::new(AtomicBool::new(true));
        let sampler = {
            let gate = Arc::clone(&gate);
            let ever_admitted = Arc::clone(&ever_admitted);
            let sampling = Arc::clone(&sampling);
            crate::traced::spawn(async move {
                while sampling.load(Ordering::SeqCst) {
                    if gate.admits_tcp(port) {
                        ever_admitted.store(true, Ordering::SeqCst);
                    }
                    tokio::task::yield_now().await;
                }
            })
        };

        let bound = next_served(&mut served).await;
        assert_eq!(bound.path, "/services/forwarder/expose");
        let unwound = next_served(&mut served).await;
        assert_eq!(unwound.path, "/services/forwarder/unexpose");
        assert_eq!(unwound.local, format!("{PUBLISHED}:{port}"));
        sampling.store(false, Ordering::SeqCst);
        sampler.await.unwrap();
        assert!(
            !ever_admitted.load(Ordering::SeqCst),
            "a publish whose record the log refused is never admitted at the gate"
        );
        assert!(!gate.admits_tcp(port));
        // The unwind gives the row back after the switch answered the unexpose, so read the set
        // after it.
        soon(|| publications.listen_rows().is_empty()).await;
        assert!(
            audit_records(dir.path()).is_empty(),
            "no record was written through the planted link"
        );
        soon(|| publications.audit_refused() == vec![port]).await;

        std::fs::remove_file(dir.path().join("audit")).unwrap();
        let rebound = next_served(&mut served).await;
        assert_eq!(rebound.path, "/services/forwarder/expose");
        assert_eq!(rebound.local, format!("{PUBLISHED}:{port}"));
        soon(|| gate.admits_tcp(port)).await;
        let records = audit_records(dir.path());
        let failed = records
            .iter()
            .filter(|record| record["outcome"] == "publish_failed")
            .count();
        assert!(
            failed <= 1,
            "one publish_failed record per streak at most: {records:?}"
        );
        let published: Vec<_> = records
            .iter()
            .filter(|record| record["outcome"] == "published")
            .collect();
        assert_eq!(published.len(), 1, "the healed publish wrote its record");
        assert_eq!(published[0]["port"], port);
        assert_eq!(publications.listen_rows().len(), 1);
        assert!(
            publications.audit_refused().is_empty(),
            "the healed publish clears the policy warning"
        );

        drop(listener);
        watcher.stop().await;
        server.abort();
    }

    #[tokio::test]
    async fn a_declared_port_is_never_listed_or_audited_by_the_watcher() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: port,
                    internal_port: port,
                    proto: boxes::IpProto::Tcp,
                }],
                dynamic_allowed_range: Some((port, port)),
                dynamic_ingress: Some(boxes::DynamicIngress::Allow),
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let mut shared = None;
        let (watcher, _gate, server, mut served) =
            started_watcher_with_publications(&dir, &policy, |publications| {
                shared = Some(publications.clone());
            });
        let publications = shared.expect("the seed hands back the box's set");

        tokio::time::sleep(LISTEN_POLL_INTERVAL * 3).await;
        assert!(publications.listen_rows().is_empty());
        drop(listener);
        tokio::time::sleep(LISTEN_POLL_INTERVAL * 3).await;
        watcher.stop().await;
        server.abort();
        assert!(
            publications.listen_rows().is_empty(),
            "a declared port is never a listen row"
        );
        assert!(
            drained(&mut served).is_empty(),
            "the watcher asked the switch nothing"
        );
        assert!(
            audit_records(dir.path()).is_empty(),
            "a declared port writes no listen decision record"
        );
    }

    #[tokio::test]
    async fn a_watcher_whose_leader_was_not_yet_findable_publishes_when_it_is() {
        use std::io::Write as _;
        use std::os::unix::process::CommandExt as _;
        use std::process::Stdio;

        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let (server, mut served) = spawn_forwarder(sock.clone());
        // `/bin/sh` stands in for the box's container supervisor: it waits on `read`, a builtin, so
        // it forks nothing, and forks `sleep` once its stdin gets a line. The `& wait` is needed
        // because bash exec-optimizes a `-c` script's last external command, which would replace
        // the supervisor with its program. Both run in their own process group so the proof kills
        // them together.
        let mut supervisor = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("read line; sleep 60 & wait")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawning the box's container supervisor");
        let (lines, _guard) = captured_lines();
        let (watcher, gate) = watcher_with(
            sock,
            &permit_policy(port),
            Leader::Pending {
                container_pid: supervisor.id(),
            },
        );

        soon(|| !lines_saying(&lines.contents(), "resolving the box's leader").is_empty()).await;
        assert!(
            served.try_recv().is_err(),
            "nothing is published while the box's leader is still to be found"
        );
        assert!(!gate.admits_tcp(port));

        let mut stdin = supervisor
            .stdin
            .take()
            .expect("the supervisor reads the line that forks its program");
        writeln!(stdin, "go").expect("the supervisor takes the line it forks its program on");
        drop(stdin);
        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        assert_eq!(published.local, format!("{PUBLISHED}:{port}"));
        assert_eq!(
            published.remote,
            format!("{LEASE}:{port}"),
            "the publication is the one the rules permit, at its own number"
        );
        soon(|| gate.admits_tcp(port)).await;

        assert_eq!(
            lines_saying(&lines.contents(), "resolving the box's leader").len(),
            1,
            "the refused resolution is said once, not once per poll"
        );

        watcher.stop().await;
        let withdrawn = next_served(&mut served).await;
        assert_eq!(withdrawn.path, "/services/forwarder/unexpose");
        assert_eq!(withdrawn.local, format!("{PUBLISHED}:{port}"));
        assert!(!gate.admits_tcp(port));
        // SAFETY: `kill` takes a signal number and a process-group id, both
        // plain integers, and reads no user memory; the id is the group
        // `process_group` gave this launch, and nothing else signals it.
        let _ = unsafe { libc::kill(-(supervisor.id() as libc::pid_t), libc::SIGKILL) };
        supervisor
            .wait()
            .expect("the box's supervisor reaps after its group is killed");
        server.abort();
    }

    #[tokio::test]
    async fn a_failed_publish_is_retried_on_the_next_poll() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let refused = AtomicBool::new(true);
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/expose") && refused.swap(false, Ordering::SeqCst) {
                500
            } else {
                200
            }
        });
        let (watcher, gate) = watcher_at(sock, &permit_policy(port));

        let first = next_served(&mut served).await;
        assert_eq!(first.path, "/services/forwarder/expose");
        assert_eq!(first.local, format!("{PUBLISHED}:{port}"));
        assert!(!gate.admits_tcp(port));

        let retried = next_served(&mut served).await;
        assert_eq!(
            retried,
            Served {
                path: "/services/forwarder/expose".into(),
                local: format!("{PUBLISHED}:{port}"),
                remote: format!("{LEASE}:{port}"),
                protocol: "tcp".into(),
            },
            "the retry is the same publication the refusal turned away"
        );
        soon(|| gate.admits_tcp(port)).await;

        watcher.stop().await;
        let withdrawn = next_served(&mut served).await;
        assert_eq!(withdrawn.path, "/services/forwarder/unexpose");
        server.abort();
    }

    #[tokio::test]
    async fn a_failed_withdrawal_is_retried_before_the_stop_returns() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let refused = AtomicBool::new(true);
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/unexpose") && refused.swap(false, Ordering::SeqCst) {
                500
            } else {
                200
            }
        });
        let (watcher, gate) = watcher_at(sock, &permit_policy(port));

        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        soon(|| gate.admits_tcp(port)).await;

        watcher.stop().await;
        let records = drained(&mut served);
        let withdrawals: Vec<&Served> = records
            .iter()
            .filter(|served| served.path == "/services/forwarder/unexpose")
            .collect();
        assert_eq!(
            withdrawals.len(),
            2,
            "the refused withdrawal was retried before the stop returned: {records:?}"
        );
        assert!(
            withdrawals
                .iter()
                .all(|served| served.local == format!("{PUBLISHED}:{port}")),
            "both passes named the same publication: {records:?}"
        );
        assert!(!gate.admits_tcp(port), "the publication ended with the box");
        server.abort();
    }

    #[tokio::test]
    async fn a_loopback_bound_listener_is_not_published() {
        let (loopback, any) = adjacent_listeners();
        let loop_port = port_of(&loopback);
        let any_port = port_of(&any);
        let dir = tempfile::tempdir().unwrap();
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: Vec::new(),
                dynamic_allowed_range: Some((loop_port.min(any_port), loop_port.max(any_port))),
                dynamic_ingress: Some(boxes::DynamicIngress::Allow),
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let (watcher, gate, server, mut served) = started_watcher(&dir, &policy);

        let published = next_served(&mut served).await;
        assert_eq!(published.local, format!("{PUBLISHED}:{any_port}"));
        soon(|| gate.admits_tcp(any_port)).await;
        assert!(
            !gate.admits_tcp(loop_port),
            "a bind the forward's dial cannot reach is never admitted"
        );

        watcher.stop().await;
        let records = drained(&mut served);
        assert!(
            records
                .iter()
                .all(|served| served.local != format!("{PUBLISHED}:{loop_port}")),
            "no request ever names the loopback-bound port: {records:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_listener_back_before_its_failed_withdrawal_keeps_the_publication() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), |served| {
            if served.path.ends_with("/unexpose") {
                500
            } else {
                200
            }
        });
        let (watcher, gate) = watcher_at(sock, &permit_policy(port));

        let mut requests = Vec::new();
        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        requests.push(published);
        soon(|| gate.admits_tcp(port)).await;

        // The refused unexpose is awaited so the rebind below cannot race the poll that must see
        // the closure first.
        drop(listener);
        let refused = next_served(&mut served).await;
        assert_eq!(refused.path, "/services/forwarder/unexpose");
        requests.push(refused);
        soon(|| !gate.admits_tcp(port)).await;

        let restarted = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
            .expect("a closed listener leaves its port free to rebind");
        soon(|| gate.admits_tcp(port)).await;

        watcher.stop().await;
        requests.extend(drained(&mut served));
        let exposes = requests
            .iter()
            .filter(|served| served.path == "/services/forwarder/expose")
            .count();
        assert_eq!(
            exposes, 1,
            "the returning listener was served by the forward still standing, never re-bound: {requests:?}"
        );
        let withdrawals = requests
            .iter()
            .filter(|served| served.path == "/services/forwarder/unexpose")
            .count();
        assert!(
            withdrawals > WITHDRAW_PASSES,
            "the refused withdrawal is asked for again — once mid-life, then on every one \
             of the stop's {} passes: {} requests, {requests:?}",
            WITHDRAW_PASSES,
            withdrawals
        );
        assert!(!gate.admits_tcp(port), "the publication ended with the box");
        drop(restarted);
        server.abort();
    }

    #[tokio::test]
    async fn a_failed_withdrawal_is_retried_while_the_box_runs() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let refused = AtomicBool::new(true);
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/unexpose") && refused.swap(false, Ordering::SeqCst) {
                500
            } else {
                200
            }
        });
        let (watcher, gate) = watcher_at(sock, &permit_policy(port));

        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        soon(|| gate.admits_tcp(port)).await;

        drop(listener);
        let first = next_served(&mut served).await;
        assert_eq!(first.path, "/services/forwarder/unexpose");
        assert_eq!(first.local, format!("{PUBLISHED}:{port}"));
        soon(|| !gate.admits_tcp(port)).await;

        let retried = next_served(&mut served).await;
        assert_eq!(
            retried,
            Served {
                path: "/services/forwarder/unexpose".into(),
                local: format!("{PUBLISHED}:{port}"),
                remote: String::new(),
                protocol: "tcp".into(),
            },
            "the failed withdrawal is retried while the box runs"
        );

        watcher.stop().await;
        let records = drained(&mut served);
        assert!(
            records.is_empty(),
            "the withdrawal was already made while the box ran: {records:?}"
        );
        assert!(
            !gate.admits_tcp(port),
            "the publication ended with its listener"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_persistently_refused_publish_backs_off() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let refusing = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&refusing);
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/expose") && flag.load(Ordering::SeqCst) {
                500
            } else {
                200
            }
        });
        let (watcher, gate) = watcher_at(sock, &permit_policy(port));

        let started = std::time::Instant::now();
        let mut attempts = 0;
        while started.elapsed() < Duration::from_secs(3) {
            match served.try_recv() {
                Ok(attempt) => {
                    assert_eq!(
                        attempt.path, "/services/forwarder/expose",
                        "only the port's publish is asked for: {attempt:?}"
                    );
                    assert_eq!(attempt.local, format!("{PUBLISHED}:{port}"));
                    attempts += 1;
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    panic!("the fake forwarder ended before the backoff was read")
                }
            }
        }
        assert!(
            attempts <= 6,
            "a forwarder that refuses every publish is waited for, not asked \
             on every poll: {attempts} attempts in three seconds"
        );
        assert!(
            !gate.admits_tcp(port),
            "nothing is published while the switch refuses the bind"
        );

        refusing.store(false, Ordering::SeqCst);
        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        assert_eq!(published.local, format!("{PUBLISHED}:{port}"));
        soon(|| gate.admits_tcp(port)).await;

        watcher.stop().await;
        let withdrawn = next_served(&mut served).await;
        assert_eq!(withdrawn.path, "/services/forwarder/unexpose");
        assert_eq!(withdrawn.local, format!("{PUBLISHED}:{port}"));
        assert!(!gate.admits_tcp(port));
        server.abort();
    }

    /// The poll that drops the port's backoff entry writes no line of its own, so the proof holds a
    /// witness beside the port: an any-bound listener at the next port up that closes with it. The
    /// witness's withdrawal line is written after the unexpose and before the poll drops the
    /// entries for ports the table no longer names, so reading it proves the table was read. A
    /// fixed wait does not, because a stalled test can rebind before the table is read.
    #[tokio::test]
    async fn a_backed_off_port_that_closes_starts_a_fresh_streak() {
        let (listener, witness) = adjacent_any_listeners();
        let port = port_of(&listener);
        let witness_port = port_of(&witness);
        let port_local = format!("{PUBLISHED}:{port}");
        let witness_local = format!("{PUBLISHED}:{witness_port}");
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let refusing = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&refusing);
        let refused = port_local.clone();
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/expose")
                && served.local == refused
                && flag.load(Ordering::SeqCst)
            {
                500
            } else {
                200
            }
        });
        let (lines, _guard) = captured_lines();
        let (watcher, gate) = watcher_at(sock, &permit_range_policy(port, witness_port));

        let asked = [
            next_served(&mut served).await,
            next_served(&mut served).await,
        ];
        for attempt in &asked {
            assert_eq!(
                attempt.path, "/services/forwarder/expose",
                "the first poll only publishes: {attempt:?}"
            );
        }
        let mut asked_for = [asked[0].local.as_str(), asked[1].local.as_str()];
        asked_for.sort_unstable();
        let mut held = [port_local.as_str(), witness_local.as_str()];
        held.sort_unstable();
        assert_eq!(
            asked_for, held,
            "the first poll asks for the port and its witness, nothing else"
        );
        soon(|| gate.admits_tcp(witness_port)).await;
        soon(|| {
            !lines_saying(
                &lines.contents(),
                "publishing a listening port on the switch failed",
            )
            .is_empty()
        })
        .await;
        assert!(
            !gate.admits_tcp(port),
            "nothing is published while the switch refuses the bind"
        );

        drop(listener);
        drop(witness);
        // If this process stalled past the poll interval, the port's retried expose is served
        // before the witness's withdrawal, so anything served before it can only be that retry.
        let withdrawn = loop {
            let next = next_served(&mut served).await;
            if next.path == "/services/forwarder/unexpose" {
                break next;
            }
            assert_eq!(next.path, "/services/forwarder/expose", "{next:?}");
            assert_eq!(
                next.local, port_local,
                "only the refused port retries: {next:?}"
            );
        };
        assert_eq!(withdrawn.local, witness_local);
        soon(|| {
            !lines_saying(
                &lines.contents(),
                "withdrew a listening port from the box's address",
            )
            .is_empty()
        })
        .await;
        assert_eq!(
            lines_saying(
                &lines.contents(),
                "publishing a listening port on the switch failed"
            )
            .len(),
            1,
            "the closed listener's streak said its one failure and no more"
        );

        let second = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
            .expect("the box's next server binds the port its old one held");
        let second_attempt = next_served(&mut served).await;
        assert_eq!(
            second_attempt,
            Served {
                path: "/services/forwarder/expose".into(),
                local: port_local.clone(),
                remote: format!("{LEASE}:{port}"),
                protocol: "tcp".into(),
            },
            "the new server's publish is asked for like any fresh appearance"
        );
        soon(|| {
            lines_saying(
                &lines.contents(),
                "publishing a listening port on the switch failed",
            )
            .len()
                == 2
        })
        .await;
        let log = lines.contents();
        let failed = lines_saying(&log, "publishing a listening port on the switch failed");
        assert_eq!(failed.len(), 2, "two streaks, one line each: {failed:?}");
        for line in failed {
            assert!(
                line.contains("retry_in=250ms"),
                "each streak's first failure waits one poll, not the count \
                 an earlier listener earned: {line}"
            );
        }
        assert!(
            !gate.admits_tcp(port),
            "nothing is published while the switch refuses the binds"
        );

        refusing.store(false, Ordering::SeqCst);
        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        assert_eq!(published.local, port_local);
        soon(|| gate.admits_tcp(port)).await;

        drop(second);
        watcher.stop().await;
        let withdrawn = next_served(&mut served).await;
        assert_eq!(withdrawn.path, "/services/forwarder/unexpose");
        assert_eq!(withdrawn.local, port_local);
        assert!(!gate.admits_tcp(port));
        server.abort();
    }

    /// Everything the watcher wrote on this thread. Its task shares a current-thread runtime with
    /// the test, so `set_default` reaches it.
    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl CaptureWriter {
        fn contents(&self) -> String {
            let kept = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            String::from_utf8(kept.clone()).unwrap()
        }
    }

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            // A poisoned buffer still holds the lines the proof reads, so recover it rather than
            // drop the write.
            let mut kept = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            kept.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for CaptureWriter {
        type Writer = CaptureWriter;
        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    /// The guard holds this thread's default subscriber for as long as the proof does.
    fn captured_lines() -> (CaptureWriter, tracing::subscriber::DefaultGuard) {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        (buf, guard)
    }

    fn lines_saying<'a>(log: &'a str, what: &str) -> Vec<&'a str> {
        log.lines().filter(|line| line.contains(what)).collect()
    }

    #[tokio::test]
    async fn the_withdrawal_lines_carry_the_box_port_and_verdict() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let refused = AtomicBool::new(true);
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/unexpose") && refused.swap(false, Ordering::SeqCst) {
                500
            } else {
                200
            }
        });
        let (lines, _guard) = captured_lines();
        let (watcher, gate) = watcher_at(sock, &permit_policy(port));

        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        soon(|| gate.admits_tcp(port)).await;

        drop(listener);
        let first = next_served(&mut served).await;
        assert_eq!(first.path, "/services/forwarder/unexpose");
        let retried = next_served(&mut served).await;
        assert_eq!(retried.path, "/services/forwarder/unexpose");
        soon(|| !gate.admits_tcp(port)).await;
        watcher.stop().await;
        let log = lines.contents();

        let withdrew = lines_saying(&log, "withdrew a listening port from the box's address");
        assert_eq!(withdrew.len(), 1, "one withdrawal line, got: {log}");
        assert!(
            withdrew[0].contains("session=listen-box"),
            "{}",
            withdrew[0]
        );
        assert!(
            withdrew[0].contains(&format!("port={port}")),
            "{}",
            withdrew[0]
        );
        assert!(
            withdrew[0].contains("verdict=\"permitted\""),
            "the withdrawal names its verdict as the publication does: {}",
            withdrew[0]
        );

        let failed = lines_saying(&log, "unpublishing a listening port on the switch failed");
        assert_eq!(
            failed.len(),
            1,
            "the failed unexpose is said once, not once per attempt, got: {log}"
        );
        assert!(failed[0].contains("session=listen-box"), "{}", failed[0]);
        assert!(failed[0].contains(&format!("port={port}")), "{}", failed[0]);
        assert!(
            failed[0].contains("verdict=\"permitted\""),
            "the failure names its verdict as the publication does: {}",
            failed[0]
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_withdrawal_that_succeeds_on_the_last_pass_warns_of_nothing() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");
        let refused = AtomicU32::new(2);
        let (server, mut served) = spawn_forwarder_deciding(sock.clone(), move |served| {
            if served.path.ends_with("/unexpose")
                && refused.load(Ordering::SeqCst) > 0
                && refused.fetch_sub(1, Ordering::SeqCst) > 0
            {
                500
            } else {
                200
            }
        });
        let (lines, _guard) = captured_lines();
        let (watcher, gate) = watcher_at(sock, &permit_policy(port));

        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        soon(|| gate.admits_tcp(port)).await;

        watcher.stop().await;
        let records = drained(&mut served);
        let withdrawals = records
            .iter()
            .filter(|served| served.path == "/services/forwarder/unexpose")
            .count();
        assert_eq!(
            withdrawals, 3,
            "two refused passes and the one that came down: {records:?}"
        );
        assert!(!gate.admits_tcp(port), "the publication ended with the box");
        let log = lines.contents();
        assert!(
            lines_saying(&log, "could not withdraw").is_empty(),
            "a stop whose last pass withdrew everything warns of nothing: {log}"
        );
        assert_eq!(
            lines_saying(&log, "unpublishing a listening port on the switch failed").len(),
            1,
            "the refusal is said once across the passes, got: {log}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn dropping_a_watcher_stops_its_poll() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let (watcher, gate, server, mut served) = started_watcher(&dir, &permit_policy(port));

        let published = next_served(&mut served).await;
        assert_eq!(published.path, "/services/forwarder/expose");
        assert_eq!(published.local, format!("{PUBLISHED}:{port}"));
        soon(|| gate.admits_tcp(port)).await;

        drop(watcher);

        soon(|| !gate.admits_tcp(port)).await;
        let withdrawn = next_served(&mut served).await;
        assert_eq!(withdrawn.path, "/services/forwarder/unexpose");
        assert_eq!(withdrawn.local, format!("{PUBLISHED}:{port}"));

        drop(listener);
        tokio::time::sleep(Duration::from_millis(700)).await;
        let again = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
            .expect("the box's server restarts on its own port");
        tokio::time::sleep(Duration::from_millis(700)).await;
        let records = drained(&mut served);
        assert!(
            records.is_empty(),
            "a dropped watcher never polls again: {records:?}"
        );
        drop(again);
        server.abort();
    }

    #[tokio::test]
    async fn a_port_the_runtime_expose_published_is_never_bound_or_withdrawn() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let (_watcher, gate, server, mut served) = started_watcher_with_publications(
            &dir,
            &permit_policy(port),
            // The expose surface holds the port before the watcher first polls.
            |publications| {
                let reservation = publications
                    .reserve(port, PublicationOwner::Expose)
                    .expect("nothing holds the port yet");
                assert!(reservation.record(), "nothing revoked the reservation");
            },
        );
        gate.admit_exposed(port);
        let (lines, _guard) = captured_lines();

        tokio::time::sleep(Duration::from_millis(900)).await;
        let log = lines.contents();
        let skipped = lines_saying(
            &log,
            "left a listening port the runtime expose already published",
        );
        assert_eq!(
            skipped.len(),
            1,
            "the skip is said once, never retried under backoff: {log}"
        );
        assert!(
            skipped[0].contains("owner=expose"),
            "the refusal line names whose publication holds the port: {}",
            skipped[0]
        );
        assert!(
            skipped[0].contains(&format!("port={port}")),
            "the refusal line names the port the other surface holds: {}",
            skipped[0]
        );

        drop(listener);
        tokio::time::sleep(Duration::from_millis(900)).await;
        let records = drained(&mut served);
        assert!(
            records.is_empty(),
            "the watcher neither published the port nor withdrew the expose \
             surface's publication: {records:?}"
        );
        let log = lines.contents();
        assert_eq!(
            lines_saying(
                &log,
                "left a listening port the runtime expose already published"
            )
            .len(),
            1,
            "the settlement is one line, not one per poll: {log}"
        );
        assert!(
            lines_saying(&log, "published a listening port on the box's address").is_empty(),
            "the port the expose surface holds is never bound by the watcher: {log}"
        );
        assert!(
            gate.admits_tcp(port),
            "a listener closing never withdraws an exposed port's admission"
        );
        server.abort();
    }

    #[test]
    fn publications_withdraw_with_their_owner_only() {
        let publications = BoxPublications::default();
        assert!(
            publications.held_by(8080).is_none(),
            "a fresh box's set holds nothing"
        );
        for (holder, other) in [
            (PublicationOwner::Listen, PublicationOwner::Expose),
            (PublicationOwner::Expose, PublicationOwner::Listen),
        ] {
            let reservation = publications
                .reserve(8080, holder)
                .expect("the first surface to reserve wins the port");
            assert!(reservation.record(), "nothing revoked the reservation");
            match publications.reserve(8080, other) {
                Err(held) => assert_eq!(
                    held,
                    Held {
                        owner: holder,
                        published: true,
                    },
                    "the other surface's reservation names the owner that holds the port"
                ),
                Ok(_) => panic!("a published port is not free to reserve twice"),
            }
            assert_eq!(publications.held_by(8080), Some(holder));
            publications.withdraw(8080, other);
            assert_eq!(
                publications.held_by(8080),
                Some(holder),
                "the other surface's withdrawal leaves the publication standing"
            );
            publications.withdraw(8080, holder);
            assert!(
                publications.held_by(8080).is_none(),
                "the publisher's withdrawal gives the port back"
            );
        }
    }

    #[test]
    fn reservations_release_the_port_they_never_recorded() {
        let publications = BoxPublications::default();
        let held = publications
            .reserve(8080, PublicationOwner::Expose)
            .expect("nothing holds the port yet");
        match publications.reserve(8080, PublicationOwner::Listen) {
            Err(held) => assert_eq!(
                held,
                Held {
                    owner: PublicationOwner::Expose,
                    published: false,
                },
                "a pending reservation holds the port against the other surface"
            ),
            Ok(_) => panic!("a reserved port is not free to reserve twice"),
        }
        drop(held);
        let published = publications
            .reserve(8080, PublicationOwner::Listen)
            .expect("the failed reservation gave the port back");
        assert!(published.record(), "nothing revoked the reservation");
        assert_eq!(
            publications.held_by(8080),
            Some(PublicationOwner::Listen),
            "the recorded reservation is the publication that stands"
        );
        // A release is keyed by the reservation that wrote it, not by the port alone, so a later
        // reservation is not released by an earlier one's remains, and a revocation that emptied
        // the set is not undone by a late record.
        let stale = publications
            .reserve(8081, PublicationOwner::Expose)
            .expect("nothing holds the other port yet");
        publications.revoke_all();
        assert!(
            !stale.record(),
            "a record after a revocation reports the reservation gone"
        );
        assert!(
            publications.held_by(8081).is_none(),
            "a record after a revocation writes nothing back"
        );
    }

    #[test]
    fn socket_rows_read_their_listening_port() {
        // The v4 table: a listener on the any address, one on the box's lease (`09004064`, the
        // little-endian word for 100.64.0.9), a loopback listener (`0100007F:1F92`) that no dial at
        // the lease reaches, an established socket, and a row too short to read.
        let v4 = "  sl  local_address  rem_address   st\n\
                  0: 00000000:1F90 00000000:0000 0A 00000000:00000000\n\
                  1: 09004064:1F91 00000000:0000 0A 00000000:00000000\n\
                  2: 0100007F:1F92 00000000:0000 0A 00000000:00000000\n\
                  3: 0100007F:1F90 0100007F:9C4A 01 00000000:00000000\n\
                  4: 0100007F";
        let ports: HashSet<u16> = v4
            .lines()
            .skip(1)
            .filter_map(|line| listen_port(line, false, LEASE))
            .collect();
        assert_eq!(ports, HashSet::from([8080, 8081]));

        // The v6 table: the dual-stack any, a v4-mapped bind on the lease, a v4-mapped loopback
        // bind and a pure v6 address. The last two answer no IPv4 dial at the lease.
        let v6 = "  sl  local_address  rem_address   st\n\
                  0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A\n\
                  1: 0000000000000000FFFF000009004064:2328 00000000000000000000000000000000:0000 0A\n\
                  2: 0000000000000000FFFF00000100007F:2329 00000000000000000000000000000000:0000 0A\n\
                  3: 00000000000000000000000100000000:2329 00000000000000000000000000000000:0000 0A\n";
        let ports: HashSet<u16> = v6
            .lines()
            .skip(1)
            .filter_map(|line| listen_port(line, true, LEASE))
            .collect();
        assert_eq!(ports, HashSet::from([8080, 9000]));
        assert!(
            binds_for_the_lease("00000000000000000000000000000000", true, LEASE),
            "the dual-stack any"
        );
        assert!(
            binds_for_the_lease("0000000000000000FFFF000009004064", true, LEASE),
            "a mapped bind on the lease"
        );
        assert!(
            !binds_for_the_lease("0000000000000000FFFF00000100007F", true, LEASE),
            "a mapped loopback bind"
        );
        assert!(
            !binds_for_the_lease("00000000000000000000000100000000", true, LEASE),
            "a pure v6 address"
        );
        assert!(binds_for_the_lease("00000000", false, LEASE), "the v4 any");
        assert!(binds_for_the_lease("09004064", false, LEASE), "the lease");
        assert!(
            !binds_for_the_lease("0100007F", false, LEASE),
            "the box's loopback"
        );
    }

    #[test]
    fn the_leader_entry_names_its_own_listeners() {
        let reachable = listening_socket();
        let reachable_port = port_of(&reachable);
        let loopback = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("an ephemeral port binds on the loopback alone");
        let loop_port = port_of(&loopback);
        let ports =
            listening_ports(std::process::id(), LEASE).expect("this process's entry is readable");
        assert!(
            ports.contains(&reachable_port),
            "a listener bound to the any address is in the leader's table"
        );
        assert!(
            !ports.contains(&loop_port),
            "a loopback-bound listener is no publication: a forward dials the lease"
        );
        drop(reachable);
        let ports =
            listening_ports(std::process::id(), LEASE).expect("this process's entry is readable");
        assert!(
            !ports.contains(&reachable_port),
            "a closed listener leaves the leader's table"
        );
    }

    /// A kernel without IPv6 has no `tcp6` table: the entry's v4 listeners
    /// still read, while a missing `tcp` table stays a failure.
    #[test]
    fn an_entry_without_a_v6_table_reads_its_v4_listeners() {
        let entry = tempfile::tempdir().expect("a scratch /proc entry");
        std::fs::create_dir(entry.path().join("net")).expect("its net directory");
        assert_eq!(
            listening_ports_in(entry.path(), LEASE)
                .expect_err("no tcp table is a failure")
                .kind(),
            io::ErrorKind::NotFound
        );
        std::fs::write(
            entry.path().join("net/tcp"),
            "  sl  local_address  rem_address   st\n\
             0: 00000000:1F90 00000000:0000 0A 00000000:00000000\n",
        )
        .expect("its tcp table");
        assert_eq!(
            listening_ports_in(entry.path(), LEASE).expect("no tcp6 table reads as empty"),
            HashSet::from([8080])
        );
    }

    #[test]
    fn under_test_the_box_reads_only_the_listeners_its_test_holds() {
        let entry = tempfile::tempdir().expect("a scratch /proc entry");
        std::fs::create_dir_all(entry.path().join("net")).expect("its net directory");
        std::fs::create_dir_all(entry.path().join("fd")).expect("its fd directory");
        std::fs::write(
            entry.path().join("net/tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   \
             uid  timeout inode\n\
             0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  \
             1000        0 123 1 0000000000000000 100 0 0 10 0\n\
             1: 00000000:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000  \
             1000        0 456 1 0000000000000000 100 0 0 10 0\n",
        )
        .expect("its tcp table");
        std::os::unix::fs::symlink("socket:[123]", entry.path().join("fd/3"))
            .expect("a fake socket fd");
        std::os::unix::fs::symlink("/dev/null", entry.path().join("fd/4"))
            .expect("a fake non-socket fd");
        assert_eq!(
            listening_ports_held_by(entry.path(), LEASE).expect("the fake entry reads"),
            HashSet::from([8080]),
            "only the listener the entry's process holds is read; 8081 is another's"
        );

        let own = listening_socket();
        let own_port = port_of(&own);
        assert!(
            listening_ports_held_by(Path::new("/proc/self"), LEASE)
                .expect("this process's entry is readable")
                .contains(&own_port),
            "a listener this process binds is one it holds"
        );
        drop(own);
        assert!(
            !listening_ports_held_by(Path::new("/proc/self"), LEASE)
                .expect("this process's entry is readable")
                .contains(&own_port),
            "a closed listener is held no longer"
        );
    }

    /// Runs the watcher against the real gvproxy, gated on `GVPROXY_BIN`
    /// (`scripts/fetch-gvproxy.sh` fetches the pinned binary). Run as
    /// `GVPROXY_BIN=./gvproxy cargo nextest run -p minimald --run-ignored only a_published_listener_is_reachable_and_refused_on_the_real_switch`.
    #[ignore = "needs the real gvproxy binary; gated on GVPROXY_BIN (scripts/fetch-gvproxy.sh fetches the pinned one)"]
    #[tokio::test]
    async fn a_published_listener_is_reachable_and_refused_on_the_real_switch() {
        let Some(bin) = std::env::var_os("GVPROXY_BIN") else {
            eprintln!(
                "skipping real-switch listen proof: GVPROXY_BIN not set \
                 (scripts/fetch-gvproxy.sh fetches the pinned binary)"
            );
            return;
        };
        // The stand-in box's lease is this process's own loopback, so the forwarder's dial reaches
        // the test's listener.
        const STANDIN_LEASE: Ipv4Addr = Ipv4Addr::LOCALHOST;
        // A wildcard bind answers at every local address, the published one included, so the
        // connect would reach the listener without the forward. A bind at the lease answers only
        // the forward's dial.
        let listener = TcpListener::bind((STANDIN_LEASE, 0))
            .expect("the stand-in box's listener binds at its lease");
        let port = port_of(&listener);
        listener
            .set_nonblocking(true)
            .expect("the listener can go nonblocking");
        let listener = tokio::net::TcpListener::from_std(listener)
            .expect("the listener joins the runtime that awaits it");
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gvproxy.sock");

        // The real switch, brought up as the daemon brings it up. `kill_on_drop` takes it with the
        // handle, so no gvproxy outlives the proof.
        let config = dir.path().join("switch.yml");
        std::fs::write(
            &config,
            crate::net::render_gvproxy_config(SwitchSubnet::default(), &[]),
        )
        .expect("the switch config writes");
        let gvproxy = tokio::process::Command::new(&bin)
            .arg("-config")
            .arg(&config)
            .arg("-listen")
            .arg(format!("unix://{}", sock.display()))
            .arg("-pid-file")
            .arg(dir.path().join("gvproxy.pid"))
            .arg("-ssh-port")
            .arg("-1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("GVPROXY_BIN spawns the real gvproxy");
        // Waited for with a real connect: the socket's file appears before its listen does.
        soon(|| std::os::unix::net::UnixStream::connect(&sock).is_ok()).await;

        let gate = Arc::new(BoxGate::for_box(
            "listen-box".into(),
            STANDIN_LEASE,
            &permit_policy(port),
            SwitchSubnet::default(),
            None,
        ));
        let watcher = ListenWatcher::start(
            ListenPlan::new(
                "listen-box".into(),
                STANDIN_LEASE,
                PUBLISHED,
                ControlChannel::Unix(sock.clone()),
                Arc::clone(&gate),
                BoxPublications::default(),
                dir.path().to_path_buf(),
                None,
                boxes::BoxId::nil(),
            ),
            Leader::Resolved(std::process::id()),
        );

        // Until the bind lands, a connect at the published address is refused, so the probe retries
        // within the bound. The stand-in's listener answers at its lease alone, so only the forward
        // can answer at `PUBLISHED`.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut last_probe = String::new();
        let published = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the listener's port never published at the box's own \
                 address (last probe: {last_probe})"
            );
            match tokio::net::TcpStream::connect((std::net::IpAddr::from(PUBLISHED), port)).await {
                Ok(client) => break client,
                Err(e) => last_probe = e.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        drop(published);

        drop(listener);
        soon(|| !gate.admits_tcp(port)).await;

        // The refusal is waited for within the bound, because the unbind follows the gate's
        // withdrawal by a control round trip.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut last_probe = String::new();
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the port is still published after its listener closed \
                 (last probe: {last_probe})"
            );
            match tokio::net::TcpStream::connect((std::net::IpAddr::from(PUBLISHED), port)).await {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => break,
                Ok(_) => last_probe = "still connected".into(),
                Err(e) => last_probe = e.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        watcher.stop().await;
        drop(gvproxy);
    }

    /// A report door stand-in that answers every withdrawal and either refuses each admit
    /// (`refuse_admits`) or reads it and hangs up without a reply. It hands every request to the
    /// test.
    async fn admit_failing_door(
        door: PathBuf,
        refuse_admits: bool,
    ) -> (
        tokio::task::JoinHandle<()>,
        mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>,
    ) {
        use tokio::io::AsyncBufReadExt as _;
        let listener = UnixListener::bind(&door).expect("bind the report door stand-in");
        let (seen_tx, seen) = mpsc::unbounded_channel();
        let task = crate::traced::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (read, mut write) = stream.into_split();
                let mut line = String::new();
                if tokio::io::BufReader::new(read)
                    .read_line(&mut line)
                    .await
                    .is_err()
                {
                    continue;
                }
                let request =
                    serde_json_lenient::from_str::<minimald_rpc::BoxControlRequest>(line.trim())
                        .expect("the report door's request line parses");
                let reply = match &request {
                    minimald_rpc::BoxControlRequest::AdmitPort(_) if refuse_admits => {
                        Some(minimald_rpc::BoxControlReply::Error {
                            error: "the grant does not admit this port".to_string(),
                        })
                    }
                    minimald_rpc::BoxControlRequest::AdmitPort(_) => None,
                    _ => Some(minimald_rpc::BoxControlReply::PortRecorded {
                        port: 3000,
                        proto: IpProto::Tcp,
                    }),
                };
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the test may drop its receiver once it has its answer"
                )]
                let _ = seen_tx.send(request);
                if let Some(reply) = reply {
                    let mut reply_line =
                        serde_json_lenient::to_string(&reply).expect("the reply serialises");
                    reply_line.push('\n');
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "a reporter that already hung up needs no reply"
                    )]
                    let _ = write.write_all(reply_line.as_bytes()).await;
                }
            }
        });
        (task, seen)
    }

    /// A port report reads the door's reply through the shared line reader: a door that closes
    /// first gives the same message as before, and a cut or overlong reply is refused.
    #[tokio::test]
    async fn port_watcher_reads_lines_through_the_shared_reader() {
        use tokio::io::AsyncBufReadExt as _;
        let recorded =
            serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::PortRecorded {
                port: 3000,
                proto: IpProto::Tcp,
            })
            .expect("the reply serialises");
        let whole = format!("{recorded}\n").into_bytes();
        let overlong = vec![b'x'; minimald_rpc::lines::MAX_REPLY_LINE_BYTES + 1];
        /// The error kind and words of a refused reply.
        type Expected = Result<(), (io::ErrorKind, &'static str)>;
        let cases: [(&[u8], Expected); 4] = [
            (&whole, Ok(())),
            (
                b"",
                Err((
                    io::ErrorKind::UnexpectedEof,
                    "the VM host daemon closed the connection without answering",
                )),
            ),
            (
                b"{\"PortRecorded\":",
                Err((
                    io::ErrorKind::UnexpectedEof,
                    "the connection closed after 16 bytes of a line and before its newline",
                )),
            ),
            (
                &overlong,
                Err((
                    io::ErrorKind::InvalidData,
                    "the line passed 1048576 bytes without a newline",
                )),
            ),
        ];
        for (sent, expected) in cases {
            let (client, door) = tokio::io::duplex(4 * 1024 * 1024);
            let sent = sent.to_vec();
            let door = crate::traced::spawn(async move {
                let mut door = tokio::io::BufReader::new(door);
                let mut line = String::new();
                door.read_line(&mut line)
                    .await
                    .expect("the request line reads");
                door.get_mut()
                    .write_all(&sent)
                    .await
                    .expect("the reply writes");
                line
            });
            let replied = report_round(
                client,
                &minimald_rpc::BoxControlRequest::ReadRow(minimald_rpc::ReadRowRequest {
                    name: "dev".to_string(),
                }),
            )
            .await;
            let request = door.await.expect("the door task ends");
            assert!(
                request.ends_with('\n') && request.contains("dev"),
                "{request}"
            );
            match (replied, expected) {
                (Ok(reply), Ok(())) => assert!(
                    matches!(
                        reply,
                        minimald_rpc::BoxControlReply::PortRecorded { port: 3000, .. }
                    ),
                    "{reply:?}"
                ),
                (Err(error), Err((kind, said))) => {
                    assert_eq!(error.kind(), kind, "{error}");
                    assert!(error.to_string().contains(said), "{error}");
                }
                (replied, expected) => panic!("got {replied:?}, expected {expected:?}"),
            }
        }
    }

    /// A door that reads each admit and holds the connection open, as a lost reply on the KVM
    /// shuttle does, still sees every attempt: each waits out its own share of the report's
    /// deadline.
    #[tokio::test]
    async fn held_admit_report_is_retried_within_the_deadline() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let dir = tempfile::tempdir().unwrap();
        let control_sock = dir.path().join("control.sock");
        let door = dir.path().join("report-door.sock");
        let listener = UnixListener::bind(&door).expect("bind the report door stand-in");
        let (seen_tx, mut seen) = mpsc::unbounded_channel();
        let task = crate::traced::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                let (read, mut write) = stream.into_split();
                let mut reader = tokio::io::BufReader::new(read);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() {
                    continue;
                }
                let request =
                    serde_json_lenient::from_str::<minimald_rpc::BoxControlRequest>(line.trim())
                        .expect("the report door's request line parses");
                let admit = matches!(request, minimald_rpc::BoxControlRequest::AdmitPort(_));
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the test may drop its receiver once it has its answer"
                )]
                let _ = seen_tx.send(request);
                if admit {
                    held.push((reader, write));
                    continue;
                }
                let mut reply_line =
                    serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::PortRecorded {
                        port: 3000,
                        proto: IpProto::Tcp,
                    })
                    .expect("the reply serialises");
                reply_line.push('\n');
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the client may already have given up on the reply"
                )]
                let _ = write.write_all(reply_line.as_bytes()).await;
            }
        });
        seed_vm_report_door_for_tests(&control_sock, &door);

        let started = std::time::Instant::now();
        let reported = report_admitted_port(
            &ControlChannel::Unix(control_sock.clone()),
            Ipv4Addr::new(100, 64, 128, 22),
            3000,
            minimald_rpc::PortReportSource::Listen,
        )
        .await;
        let elapsed = started.elapsed();
        clear_vm_report_door_for_tests(&control_sock);
        task.abort();

        assert!(
            reported.is_err(),
            "an admit the host never answered fails closed"
        );
        let mut admits = 0;
        while let Ok(request) = seen.try_recv() {
            if matches!(request, minimald_rpc::BoxControlRequest::AdmitPort(_)) {
                admits += 1;
            }
        }
        assert_eq!(
            admits, REPORT_ATTEMPTS,
            "a held reply is retried within the attempts, not spent on the first"
        );
        assert!(
            elapsed < REPORT_DEADLINE + WITHDRAW_REPORT_DEADLINE,
            "the attempts stay under the report's deadline: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn unanswered_admit_report_withdraws_before_failing() {
        let dir = tempfile::tempdir().unwrap();
        let control_sock = dir.path().join("control.sock");
        let door = dir.path().join("report-door.sock");
        let (task, mut seen) = admit_failing_door(door.clone(), false).await;
        seed_vm_report_door_for_tests(&control_sock, &door);
        let lease = Ipv4Addr::new(100, 64, 128, 21);

        let reported = report_admitted_port(
            &ControlChannel::Unix(control_sock.clone()),
            lease,
            3000,
            minimald_rpc::PortReportSource::Listen,
        )
        .await;
        clear_vm_report_door_for_tests(&control_sock);
        task.abort();

        assert!(
            reported.is_err(),
            "an admit the host never answered is not a publish that stands"
        );
        let mut requests = Vec::new();
        while let Ok(request) = seen.try_recv() {
            requests.push(request);
        }
        let (admits, rest): (Vec<_>, Vec<_>) = requests
            .iter()
            .partition(|request| matches!(request, minimald_rpc::BoxControlRequest::AdmitPort(_)));
        assert_eq!(
            admits.len(),
            REPORT_ATTEMPTS,
            "a lost reply is retried within the attempts: {requests:?}"
        );
        assert_eq!(
            rest,
            vec![&minimald_rpc::BoxControlRequest::WithdrawPort(
                minimald_rpc::WithdrawPortRequest {
                    switch_address: lease,
                    port: 3000,
                    proto: IpProto::Tcp,
                    source: minimald_rpc::PortReportSource::Listen,
                }
            )],
            "the unanswered admit withdraws its port once, after the admits: {requests:?}"
        );
        assert!(
            matches!(
                requests.last(),
                Some(minimald_rpc::BoxControlRequest::WithdrawPort(_))
            ),
            "the withdrawal follows every admit attempt: {requests:?}"
        );
    }

    #[tokio::test]
    async fn refused_admit_report_withdraws_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let control_sock = dir.path().join("control.sock");
        let door = dir.path().join("report-door.sock");
        let (task, mut seen) = admit_failing_door(door.clone(), true).await;
        seed_vm_report_door_for_tests(&control_sock, &door);

        let reported = report_admitted_port(
            &ControlChannel::Unix(control_sock.clone()),
            Ipv4Addr::new(100, 64, 128, 22),
            3000,
            minimald_rpc::PortReportSource::Listen,
        )
        .await;
        clear_vm_report_door_for_tests(&control_sock);
        task.abort();

        let error = reported.expect_err("a refused admit fails the publish");
        assert!(
            error
                .to_string()
                .contains("the grant does not admit this port"),
            "the refusal carries the grant's reason: {error}"
        );
        let mut requests = Vec::new();
        while let Ok(request) = seen.try_recv() {
            requests.push(request);
        }
        assert_eq!(
            requests.len(),
            1,
            "a refusal is answered once and withdraws nothing: {requests:?}"
        );
    }

    #[tokio::test]
    async fn a_refused_listen_report_asks_the_switch_nothing() {
        let listener = listening_socket();
        let port = port_of(&listener);
        let dir = tempfile::tempdir().unwrap();
        let control_sock = dir.path().join("gvproxy.sock");
        let door = dir.path().join("report-door.sock");
        let (door_task, mut seen) = admit_failing_door(door.clone(), true).await;
        seed_vm_report_door_for_tests(&control_sock, &door);
        let (watcher, gate, server, mut served) = started_watcher(&dir, &permit_policy(port));

        let first = tokio::time::timeout(Duration::from_secs(10), seen.recv())
            .await
            .expect("the watcher reports the listening port within the bound")
            .expect("the report door stand-in lives");
        assert!(
            matches!(
                first,
                minimald_rpc::BoxControlRequest::AdmitPort(minimald_rpc::AdmitPortRequest {
                    port: reported,
                    ..
                }) if reported == port
            ),
            "the watcher's first word is the admit report: {first:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(500), served.recv())
                .await
                .is_err(),
            "a port the grant refused is never asked of the switch"
        );
        assert!(
            !gate.admits_tcp(port),
            "a port the grant refused admits nothing at the gate"
        );

        watcher.stop().await;
        clear_vm_report_door_for_tests(&control_sock);
        door_task.abort();
        server.abort();
        drop(listener);
    }

    /// One fake `/proc` entry: `pid` with `cgroup` and fds onto `inodes`.
    fn fake_process(root: &Path, pid: u32, cgroup: &str, inodes: &[u64]) {
        let entry = root.join(pid.to_string());
        std::fs::create_dir_all(entry.join("fd")).expect("a fake fd dir");
        std::fs::write(entry.join("cgroup"), format!("0::{cgroup}\n")).expect("a fake cgroup");
        for (n, inode) in inodes.iter().enumerate() {
            std::os::unix::fs::symlink(
                format!("socket:[{inode}]"),
                entry.join("fd").join(n.to_string()),
            )
            .expect("a fake socket fd");
        }
    }

    #[test]
    fn listen_notice_only_for_box_cgroup_sockets() {
        assert!(in_boxes_subtree("/minimald.slice/boxes/allow/web"));
        assert!(in_boxes_subtree("/minimald.slice/boxes/deny/db\n"));
        assert!(!in_boxes_subtree("/minimald.slice/daemon"));
        assert!(!in_boxes_subtree("/minimald.slice"));
        assert!(!in_boxes_subtree("/boxes/allow/web"));
        assert!(!in_boxes_subtree(
            "/other.slice/minimald.slice/boxes/allow/web"
        ));
        assert!(!in_boxes_subtree("/"));

        let dir = tempfile::tempdir().expect("a temp dir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("net")).expect("a fake net dir");
        // Listeners on the any address, ports 0x1F90 (8080), 0x0BB8
        // (3000), 0x1A0A (6666), 0x1E61 (7777) and 0x08AE (2222), and one
        // established socket on 0x2328 (9000).
        let row = |sl: u32, port: &str, state: &str, inode: u64| {
            format!(
                "{sl:4}: 00000000:{port} 00000000:0000 {state} 00000000:00000000 00:00000000 \
                 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0"
            )
        };
        let table = [
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode".to_string(),
            row(0, "1F90", "0A", 101),
            row(1, "0BB8", "0A", 102),
            row(2, "1A0A", "0A", 103),
            row(3, "1E61", "0A", 104),
            row(4, "08AE", "0A", 105),
            row(5, "2328", "01", 106),
        ]
        .join("\n");
        std::fs::write(root.join("net/tcp"), table).expect("a fake tcp table");
        let own_pid = 10;
        fake_process(
            root,
            20,
            "/minimald.slice/boxes/allow/web",
            &[101, 102, 106],
        );
        // The daemon's own listener, in its own leaf.
        fake_process(root, own_pid, "/minimald.slice/daemon", &[105]);
        // A box process inherited the daemon's 6666 listener: still the
        // daemon's own.
        fake_process(root, 21, "/minimald.slice/boxes/deny/db", &[103]);
        fake_process(root, own_pid + 1, "/minimald.slice/daemon", &[103]);
        // A process outside the minimald tree listens on 7777.
        fake_process(root, 30, "/init.scope", &[104]);

        let lease = Ipv4Addr::new(192, 168, 127, 2);
        let ports =
            host_address_listening_ports(root, own_pid, lease).expect("the fake proc reads");
        assert_eq!(ports, BTreeSet::from([3000, 8080]));

        let mut listens = HostAddressListens::default();
        let at = std::time::Instant::now();
        let notices = listens.notices(&ports, at);
        assert_eq!(
            notices,
            vec![
                minimald_rpc::ListenNotice {
                    port: 3000,
                    state: minimald_rpc::ListenState::Listening
                },
                minimald_rpc::ListenNotice {
                    port: 8080,
                    state: minimald_rpc::ListenState::Listening
                },
            ]
        );
        listens.answered(notices[0], true, at);
        listens.answered(notices[1], false, at);
        assert!(
            listens.notices(&ports, at).is_empty(),
            "a held port owes nothing, and a refused one waits"
        );
        assert_eq!(
            listens.notices(&ports, at + LISTEN_POLL_INTERVAL),
            vec![notices[1]],
            "a refused notice is sent again after its wait"
        );
        listens.answered(notices[1], true, at + LISTEN_POLL_INTERVAL);
        assert!(
            listens
                .notices(&ports, at + LISTEN_NOTICE_RETRY_MAX)
                .is_empty(),
            "an unchanged read owes nothing"
        );
        let stop_3000 = minimald_rpc::ListenNotice {
            port: 3000,
            state: minimald_rpc::ListenState::Stopped,
        };
        assert_eq!(
            listens.notices(&BTreeSet::from([8080]), at),
            vec![stop_3000]
        );
        listens.answered(stop_3000, false, at);
        assert!(listens.notices(&BTreeSet::from([8080]), at).is_empty());
        assert_eq!(
            listens.notices(&BTreeSet::from([8080]), at + LISTEN_POLL_INTERVAL),
            vec![stop_3000]
        );
        listens.answered(stop_3000, true, at + LISTEN_POLL_INTERVAL);
        assert!(
            listens
                .notices(&BTreeSet::from([8080]), at + LISTEN_NOTICE_RETRY_MAX)
                .is_empty()
        );
        let stop_8080 = minimald_rpc::ListenNotice {
            port: 8080,
            state: minimald_rpc::ListenState::Stopped,
        };
        let mut refused = HostAddressListens::default();
        refused.answered(notices[1], false, at);
        let later = at + LISTEN_NOTICE_RETRY_MAX;
        assert_eq!(
            refused.notices(&BTreeSet::new(), later),
            vec![stop_8080],
            "a refused port that closes owes a stopped notice"
        );
        refused.answered(stop_8080, true, later);
        assert!(
            refused.notices(&BTreeSet::new(), later).is_empty(),
            "a held stopped notice clears the refused port"
        );
        let line = serde_json_lenient::to_string(&minimald_rpc::BoxControlRequest::ListenNotice(
            notices[0],
        ))
        .expect("the notice serializes");
        assert_eq!(
            line,
            r#"{"verb":"listen_notice","port":3000,"state":"listening"}"#
        );
        assert!(line.len() <= minimald_rpc::ListenNotice::MAX_LINE_BYTES);
    }
}
