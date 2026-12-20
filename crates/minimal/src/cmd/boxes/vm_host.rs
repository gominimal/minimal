//! The session commands' exchange with the VM host daemon: its control
//! socket, the box row and the held box name.

use super::*;
pub(crate) use minimal_client::attach::HostIpBoxChange;
pub(crate) use minimald_rpc::HostIpBoxEnd;

pub(crate) use minimal_client::box_registration::withdraw_box_row;
use minimal_client::box_registration::{BOX_CONTROL_TIMEOUT, control_request_with_vm_host};
#[cfg(test)]
use minimal_client::box_registration::{
    register_box_for_activation, register_box_with_vm_host, resume_box_row,
};

/// The host kind this invocation's daemon connection resolves through. Every gate that decides
/// whether the host is VM-backed keys on this and never on `use_minvmd()`, because macOS has no
/// native backend and is minvmd-backed without the flag.
pub(crate) fn daemon_host_kind(global: &GlobalArgs) -> paths::HostKind {
    client::client_host_kind(global.use_minvmd())
}

/// The VM host daemon's control socket, when the daemon this invocation talks to is
/// minvmd-backed. It sits beside the ssh socket in the host dir the daemon connection resolves
/// through, and the resolution reads the process-global VM name, so named VMs are included.
///
/// Keyed on [`daemon_host_kind`], not `use_minvmd()`: macOS reaches the VM host with no flag, and
/// a flag-keyed lookup would leave a macOS box's row published after its session goes.
///
/// Returns `None` without a warning when there is no VM host or the dir does not resolve. The
/// withdrawal's own warning names a row left published.
pub(crate) fn vm_host_control_sock(
    kind: paths::HostKind,
    minimal_dir: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    if kind != paths::HostKind::Minvmd {
        return None;
    }
    let ssh_sock = client::resolve_socket_path(minimal_dir, true).ok()?;
    control_sock_beside(&ssh_sock)
}

/// The control socket beside an ssh socket a client already resolved. The VM host daemon serves
/// both from the same host dir. A native minimald serves its answerer control socket
/// (`rpc::ANSWERER_CONTROL_SOCK_FILE`, the same file name) beside its ssh socket too.
pub(crate) fn control_sock_beside(ssh_sock: &std::path::Path) -> Option<std::path::PathBuf> {
    ssh_sock
        .parent()
        .map(|dir| dir.join(minvmd::control::CONTROL_SOCK_FILE))
}

/// The control sockets of this state dir's running VM host daemons, for the release the
/// finalize-install script asks each daemon for. A stopped VM's socket files stay behind after
/// its daemon exits, so a socket is kept only when a connection to it succeeds. A refused or
/// missing socket is a daemon that cannot hold the hook port. Each connection is bounded by
/// [`client::PROBE_TIMEOUT`].
///
/// The probe runs when the script is rendered, not when it runs. A VM started in between is not
/// in the list, so if its daemon then holds the hook port, the service start reports that it
/// cannot take the port and prints the remedy. Listing every enumerated VM instead would make the
/// release fail on a stopped VM's unreachable control socket.
pub(crate) async fn running_vm_controls(minimal_dir: Option<&std::path::Path>) -> Vec<String> {
    let mut running = Vec::new();
    let vms = client::enumerate_vm_sockets(minimal_dir, true).unwrap_or_default();
    for control in vms.iter().filter_map(|vm| control_sock_beside(&vm.sock)) {
        let probe = tokio::net::UnixStream::connect(&control);
        if let Ok(Ok(_)) = tokio::time::timeout(client::PROBE_TIMEOUT, probe).await {
            running.push(control.display().to_string());
        }
    }
    running
}

/// The host reads `min finalize-install` renders its script from: resolver detection and the
/// answerer service step. Records the control sockets the step asks to release the hook port.
pub(crate) async fn advisory_host_reads(
    global: &GlobalArgs,
) -> (
    (
        crate::resolver::Hook,
        Option<String>,
        crate::resolver::RangeStep,
    ),
    crate::resolver::AnswererStep,
) {
    let (detection, answerer_step) = tokio::join!(
        crate::resolver::session_detection(),
        crate::resolver::read_answerer_step()
    );
    // Only this CLI's own state dir's daemons are asked to release the hook port.
    let controls = match daemon_host_kind(global) {
        paths::HostKind::Minvmd => running_vm_controls(global.minimal_dir.as_deref()).await,
        paths::HostKind::Minimald => {
            client::resolve_socket_path(global.minimal_dir.as_deref(), false)
                .ok()
                .and_then(|sock| control_sock_beside(&sock))
                .into_iter()
                .map(|sock| sock.display().to_string())
                .collect()
        }
    };
    crate::resolver::set_handover_controls(controls);
    (detection, answerer_step)
}

/// The machine's zone-answerer state, read from the VM host daemon's control socket with the
/// read-only status verb.
///
/// Never read through the in-VM daemon: a guest relaying a host fact is forgeable from inside
/// the escape boundary. Returns `None` when [`daemon_host_kind`] is not VM-backed, the socket is
/// missing, the deadline passes, or the daemon predates the verb and refuses the line.
pub(crate) async fn vm_host_answerer_status(
    global: &GlobalArgs,
) -> Option<minimald_rpc::AnswererStatusReply> {
    vm_host_answerer_status_at(vm_host_control_sock(
        daemon_host_kind(global),
        global.minimal_dir.as_deref(),
    ))
    .await
}

/// [`vm_host_answerer_status`]'s read over one control socket the caller resolved itself. The
/// socket is a VM host daemon's or a native minimald's answerer control socket, which answers the
/// same status verb.
pub(crate) async fn vm_host_answerer_status_at(
    sock_path: Option<std::path::PathBuf>,
) -> Option<minimald_rpc::AnswererStatusReply> {
    let sock_path = sock_path?;
    let read = tokio::time::timeout(
        BOX_CONTROL_TIMEOUT,
        control_request_with_vm_host(&sock_path, minimald_rpc::BoxControlRequest::AnswererStatus),
    )
    .await;
    match read {
        Ok(Ok(minimald_rpc::BoxControlReply::Status(status))) => Some(status),
        // A refusal or an unparsable reply means the daemon cannot answer, so report nothing.
        Ok(Ok(_)) | Ok(Err(_)) | Err(_) => None,
    }
}

/// The session start line naming who answers this VM's box zone. It has the same wording as the
/// `min ls` line ([`crate::resolver::vm_host_answerer_line_beside`]), including a failing DNS
/// service. The service state is read only when the service's port is held with no channel.
///
/// `None` for the pre-acquisition state, where a daemon still bringing its answerer up has
/// nothing to name yet.
#[must_use]
pub(crate) fn vm_host_answerer_start_line(
    status: minimald_rpc::ZoneAnswererStatus,
) -> Option<String> {
    let service = if crate::resolver::port_held_by_service_job(&status) {
        dns_service_state_blocking(&status)
    } else {
        crate::resolver::DnsServiceState::default()
    };
    vm_host_answerer_start_line_beside(status, service)
}

/// [`vm_host_answerer_start_line`] over a DNS service state already read.
/// Pure, so the test asserts the wording without capturing stderr.
#[must_use]
pub(crate) fn vm_host_answerer_start_line_beside(
    status: minimald_rpc::ZoneAnswererStatus,
    service: crate::resolver::DnsServiceState,
) -> Option<String> {
    crate::resolver::vm_host_answerer_line_beside(status, service)
        .map(|line| format!("DNS service: {line}"))
}

/// [`crate::resolver::dns_service_state_on_this_host`] for the one status
/// the session start prints, from a synchronous caller. The read runs on a
/// thread of its own with its own runtime, so it works whether or not the
/// caller runs inside one. A read that does not run claims nothing.
fn dns_service_state_blocking(
    status: &minimald_rpc::ZoneAnswererStatus,
) -> crate::resolver::DnsServiceState {
    let status = status.clone();
    std::thread::Builder::new()
        .name("dns-service-state".to_string())
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map(|runtime| {
                    runtime.block_on(crate::resolver::dns_service_state_on_this_host([&status]))
                })
                .unwrap_or_default()
        })
        .ok()
        .and_then(|thread| thread.join().ok())
        .unwrap_or_default()
}

/// Releases the zone hold a destroyed session's activation made, when the session registered no
/// row (`box_addresses` is `None`, since a `host_ip` box holds its name in place of a row).
/// Best-effort and warn-only. The release names the session `id`, so it never frees a newer
/// session's hold under the same name.
pub(crate) async fn release_held_box_name(
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
    name: Option<&str>,
    box_addresses: Option<boxes::BoxAddresses>,
) {
    if box_addresses.is_some() {
        return;
    }
    // A `host_ip` box's egress goes with its session, named or not. A box of another mode
    // admitted none.
    retire_host_ip_box_with_vm_host(control_sock.clone(), id, HostIpBoxEnd::Destroyed).await;
    let Some(name) = name else { return };
    hold_box_name_with_vm_host(control_sock, name, Some(id), false).await;
}

/// Moves the zone hold of renamed session `id` from `old_name` to `new_name`. The box stays live
/// under the same id, so its egress rules stay and its id is not revoked. The old name's
/// registration is withdrawn by the box's id, which the VM host daemon serves by name alone,
/// retiring and revoking nothing. Then the old name's hold is released. Best-effort.
///
/// With no control socket (a native host) nothing is sent and nothing is logged.
pub(crate) async fn move_held_box_name(
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
    old_name: Option<&str>,
    new_name: &str,
) {
    if control_sock.is_none() {
        return;
    }
    if let Some(old_name) = old_name {
        withdraw_box_row(
            control_sock.clone(),
            Some(old_name),
            None,
            Some(minimald_rpc::BoxId::from_bytes(id.to_bytes())),
        )
        .await;
        hold_box_name_with_vm_host(control_sock.clone(), old_name, Some(id), false).await;
    }
    hold_box_name_with_vm_host(control_sock, new_name, Some(id), true).await;
}

/// Moves renamed session `record`'s box on the VM host daemon to `new_name`, once the in-VM
/// daemon has renamed the session. A box that holds its name ([`holds_name`]) has its zone hold
/// moved ([`move_held_box_name`]) and an own-address box has its host row moved
/// ([`rename_box_row_with_vm_host`]). `record` was read before the rename, so its name is the
/// old one. Best-effort.
pub(crate) async fn rename_box_with_vm_host(
    control_sock: Option<std::path::PathBuf>,
    record: &boxes::Record,
    new_name: &str,
) {
    if holds_name(record) {
        move_held_box_name(control_sock, record.id, record.name.as_deref(), new_name).await;
    } else {
        rename_box_row_with_vm_host(control_sock, record, new_name).await;
    }
}

/// Moves an own-address box's host row to `new_name` on the VM host daemon. A rename reaches only
/// the in-VM daemon, so without this the box keeps answering under its old name and the new one
/// answers NXDOMAIN until the box is destroyed. The request presents the address pair and box id
/// from the session record. A record missing either sends nothing, because the box id is the
/// rename's proof.
/// Best-effort and warn-only, bounded by [`BOX_CONTROL_TIMEOUT`]. Returns whether the VM host
/// daemon moved the row (or held nothing to move).
pub(crate) async fn rename_box_row_with_vm_host(
    control_sock: Option<std::path::PathBuf>,
    record: &boxes::Record,
    new_name: &str,
) -> bool {
    let (Some(addresses), Some(box_id)) = (record.box_addresses, record.box_id) else {
        return false;
    };
    let old_name = record.name.clone().unwrap_or_default();
    let Some(sock_path) = control_sock else {
        tracing::warn!(
            box = %old_name,
            new_name,
            "cannot resolve the VM host daemon's control socket; the box answers under its \
             old name until it is destroyed"
        );
        return false;
    };
    let request = minimald_rpc::BoxControlRequest::RenameBox(minimald_rpc::RenameBoxRequest {
        name: old_name.clone(),
        new_name: new_name.to_string(),
        switch_address: addresses.switch_address,
        loopback_address: addresses.loopback_address,
        box_id,
    });
    let sent = tokio::time::timeout(
        BOX_CONTROL_TIMEOUT,
        control_request_with_vm_host(&sock_path, request),
    )
    .await;
    let failure = match sent {
        Ok(Ok(minimald_rpc::BoxControlReply::Addresses(_))) => None,
        Ok(Ok(minimald_rpc::BoxControlReply::Error { error })) => Some(error),
        Ok(Ok(other)) => Some(format!("another verb's reply: {other:?}")),
        Ok(Err(error)) => Some(format!("{error:#}")),
        Err(_) => Some(format!("no answer within {BOX_CONTROL_TIMEOUT:?}")),
    };
    if let Some(reason) = &failure {
        tracing::warn!(
            box = %old_name,
            new_name,
            "the VM host daemon could not move the box's host row to its new name \
             ({reason}); the box answers under its old name until it is destroyed"
        );
    }
    failure.is_none()
}

/// Retires stopped box `id`'s `host_ip` egress rules on the VM host daemon. A restart brings the
/// box back under the same id, so the retire says the box stopped and its id is not revoked.
/// Best-effort.
pub(crate) async fn retire_stopped_box_with_vm_host(
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
) {
    host_ip_box_with_vm_host(
        control_sock,
        id,
        None,
        HostIpBoxChange::Retire(HostIpBoxEnd::Stopped),
    )
    .await;
}

/// A session's record by its `id`, bounded by [`BOX_CONTROL_TIMEOUT`]: `None` once the session
/// is gone.
pub(crate) async fn attached_box_record(
    sock: &std::path::Path,
    id: boxes::SessionId,
) -> anyhow::Result<Option<boxes::Record>> {
    box_record_by(sock, minimald_rpc::GetSessionRecordRequest::Id(id)).await
}

/// A session's record by `request`, bounded by [`BOX_CONTROL_TIMEOUT`]:
/// `None` when no session answers to it.
async fn box_record_by(
    sock: &std::path::Path,
    request: minimald_rpc::GetSessionRecordRequest,
) -> anyhow::Result<Option<boxes::Record>> {
    use minimald_rpc::GetSessionRecord;
    tokio::time::timeout(BOX_CONTROL_TIMEOUT, async {
        let mut client = client::Client::connect(sock).await?;
        let resp = client
            .oneshot_rpc::<GetSessionRecord>(request)
            .await
            .context("GetSessionRecord RPC failed")?;
        anyhow::Ok(resp.record)
    })
    .await
    .map_err(|_| anyhow::anyhow!("no session lookup answer within {BOX_CONTROL_TIMEOUT:?}"))?
}

/// Releases what a session held on the VM host daemon once an interactive attach on a VM-backed
/// host has ended with the session gone. The shell-exit prompt's Delete destroys the session
/// daemon-side, so no box removal runs and this makes its release: the row's withdrawal for a box
/// that registered one (`box_row` is its pair and box id, read before the attach), otherwise the
/// name hold's release. The box id proves a session renamed since its registration, whose row the
/// host keeps under the old name. The lookup and the release are both by `id`, so a session still
/// there keeps its row and hold, and a newer session under the name keeps its own.
/// Best-effort: a lookup that fails or times out releases nothing.
///
/// A destroy no client of this host issues, the daemon's own reap, releases nothing because the
/// in-VM daemon sends no hold verb. That hold stands until the VM host daemon's next restart,
/// which drops it unless an attach or exec re-makes it. It blocks no registration, and only keeps
/// the name answering NODATA instead of NXDOMAIN.
pub(crate) async fn release_held_name_after_attach(
    sock: &std::path::Path,
    id: boxes::SessionId,
    name: &str,
    box_row: Option<(boxes::BoxAddresses, Option<boxes::BoxId>)>,
) {
    match attached_box_record(sock, id).await {
        Ok(None) => match box_row {
            // The record is gone, so the pair (and the id beside it) is the
            // proof.
            Some((addresses, box_id)) => {
                withdraw_box_row_with_vm_host(sock, name, addresses, box_id).await
            }
            None => {
                retire_host_ip_box_with_vm_host(
                    control_sock_beside(sock),
                    id,
                    HostIpBoxEnd::Destroyed,
                )
                .await;
                hold_box_name_with_vm_host(control_sock_beside(sock), name, Some(id), false).await;
            }
        },
        Ok(Some(_)) => {}
        Err(error) => tracing::debug!(
            box = %name,
            error = %format!("{error:#}"),
            "could not tell whether the attached session is gone; its row and name hold stay"
        ),
    }
}

/// Re-sends the name hold an interactive attach or exec on a VM-backed host depends on,
/// best-effort, before the attach or exec passes. The VM host daemon may have restarted or failed
/// to persist the hold, so it may be gone when the attach lands. The re-hold is idempotent. Only a
/// named `host_ip` or `none` session without a box row needs it: a box with a row owns its name
/// through the row, which `resume_box_row` re-sends, and an `own_ip` session holds nothing. A
/// `none` box's hold is the host's record of its box id, and without it the host refuses its
/// expose decision reports. Only a `host_ip` box has egress to re-admit.
///
/// The record was read before the hold, so a destroy by another client in between can release
/// the session's holds first and leave this one standing for a gone session. The session is
/// looked up again after the hold, and a gone session has the hold undone. A destroy that lands
/// after that lookup releases it itself. If a live session took the name over in between, the
/// undo hands the hold back to it, otherwise the hold is released by the gone session's id. A
/// failed name lookup undoes nothing. A hold the VM host daemon did not make (it predates the
/// verbs, or did not answer) leaves nothing to undo, so neither the second lookup nor the release
/// is made.
///
/// Only a VM host daemon holds names, so this is for `Minvmd` alone. The native daemon's control
/// socket answers only the answerer verbs and would refuse the request.
pub(crate) async fn rehold_held_name_before_attach(
    kind: paths::HostKind,
    sock: &std::path::Path,
    id: boxes::SessionId,
    record: Option<&boxes::Record>,
) {
    if kind != paths::HostKind::Minvmd {
        return;
    }
    let Some(record) = record else {
        return;
    };
    let host_net = record.network == boxes::NetworkMode::HostNet;
    if !host_net && !holds_name(record) {
        return;
    }
    // The egress is re-admitted for the same reason the name is re-held: a restarted VM host
    // daemon holds no `host_ip` box's policy, and its gate then drops every frame the box sends
    // outside the VM. Idempotent.
    //
    // The record was read before the admit, so a destroy in between can leave the rules standing
    // for a gone session. The session is looked up again after the admit, and a gone session has
    // its rules retired. A `none` box has no egress to admit, so only its name is re-held.
    if host_net
        && host_ip_box_with_vm_host_declaring(
            control_sock_beside(sock),
            id,
            record.policy.egress.clone(),
            record.policy.credentialed_upstream.is_some(),
            HostIpBoxChange::Admit,
        )
        .await
    {
        match attached_box_record(sock, id).await {
            Ok(None) => {
                retire_host_ip_box_with_vm_host(
                    control_sock_beside(sock),
                    id,
                    HostIpBoxEnd::Destroyed,
                )
                .await;
            }
            // This runs on every attach and exec, not only after a resume, so the log claims no
            // resume.
            Ok(Some(_)) => tracing::info!(
                session = %id,
                box = record.name.as_deref().unwrap_or("<unnamed>"),
                "admitted the host_ip box's egress on the VM host daemon"
            ),
            Err(_) => {}
        }
    }
    if record.box_addresses.is_some() {
        return;
    }
    let Some(name) = record.name.as_deref() else {
        return;
    };
    if !hold_box_name_with_vm_host(control_sock_beside(sock), name, Some(id), true).await {
        return;
    }
    if let Ok(None) = attached_box_record(sock, id).await {
        let by_name = box_record_by(
            sock,
            minimald_rpc::GetSessionRecordRequest::Name(name.to_string()),
        )
        .await;
        match rehold_undo(id, by_name) {
            Some((holder, hold)) => {
                hold_box_name_with_vm_host(control_sock_beside(sock), name, Some(holder), hold)
                    .await;
            }
            None => tracing::debug!(
                box = %name,
                "could not tell who answers to the name now; the re-hold stays"
            ),
        }
    }
}

/// The undo of a re-hold made for session `id`, found gone since, from the lookup of its name
/// (`by_name`): the session to send the verb for and whether the verb is a hold. A live session
/// that holds its name ([`holds_name`]) and answers to the name now is handed the hold back,
/// otherwise the hold is released by `id`. A failed lookup returns `None`, because a release
/// could take the name from a live session.
fn rehold_undo(
    id: boxes::SessionId,
    by_name: anyhow::Result<Option<boxes::Record>>,
) -> Option<(boxes::SessionId, bool)> {
    let taken_over_by = by_name
        .ok()?
        .filter(|other| other.id != id && holds_name(other));
    Some(taken_over_by.map_or((id, false), |other| (other.id, true)))
}

/// Whether this box holds its name at the VM host instead of registering an address there. A
/// `host_ip` box uses the host's own address, so the host only reserves the name and the record
/// carries no `box_addresses`. A `none` box holds its name too, because the hold is the host's
/// record of its box id, which the in-VM daemon's expose decision report names.
pub(crate) fn holds_name(record: &boxes::Record) -> bool {
    matches!(
        record.network,
        boxes::NetworkMode::HostNet | boxes::NetworkMode::NoNet
    ) && record.box_addresses.is_none()
}

/// Withdraws a box's host row on the VM host daemon beside `sock`, off the async worker because
/// the control exchange is a blocking socket call. The pair comes off the session record, and so
/// does the box id where the caller holds the record: the id proves a session renamed since its
/// registration, whose row the host keeps under the old name. `None` keeps the pair proof alone.
pub(crate) async fn withdraw_box_row_with_vm_host(
    sock: &std::path::Path,
    name: &str,
    addresses: boxes::BoxAddresses,
    box_id: Option<boxes::BoxId>,
) {
    let (sock, name) = (sock.to_path_buf(), name.to_string());
    if let Err(error) = tokio::task::spawn_blocking(move || {
        minimal_client::attach::withdraw_box_row_beside(&sock, &name, addresses, box_id);
    })
    .await
    {
        tracing::warn!(%error, "the box row withdrawal's thread failed");
    }
}

/// Admits ([`HostIpBoxChange::Admit`]) or retires a `host_ip` box's egress
/// policy on the VM host daemon, off the async worker and bounded by
/// [`BOX_CONTROL_TIMEOUT`]. The host gate decides each frame a `host_ip` box sends by the
/// policies admitted there, so a box is admitted before it runs anything and retired once it is
/// gone. Returns whether the VM host daemon answered: `false` for no VM host daemon to ask, a
/// refusal, or no answer (each warned on).
pub(crate) async fn host_ip_box_with_vm_host(
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
    egress: Option<boxes::EgressPolicy>,
    change: HostIpBoxChange,
) -> bool {
    host_ip_box_with_vm_host_declaring(control_sock, id, egress, false, change).await
}

/// [`host_ip_box_with_vm_host`] for a box that says whether it declares a
/// credentialed upstream, which the admit carries to the host
/// gate.
pub(crate) async fn host_ip_box_with_vm_host_declaring(
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
    egress: Option<boxes::EgressPolicy>,
    credentialed_upstream: bool,
    change: HostIpBoxChange,
) -> bool {
    let Some(sock_path) = control_sock else {
        return false;
    };
    let exchange = tokio::task::spawn_blocking(move || {
        minimal_client::attach::host_ip_box_at(
            &sock_path,
            id,
            egress.as_ref(),
            credentialed_upstream,
            change,
        )
    });
    match tokio::time::timeout(BOX_CONTROL_TIMEOUT, exchange).await {
        Ok(Ok(answered)) => answered,
        Ok(Err(error)) => {
            tracing::warn!(%error, "the host_ip box's egress exchange thread failed");
            false
        }
        Err(_) => {
            tracing::warn!(
                session = %id,
                "the host_ip box's egress exchange had no answer within {BOX_CONTROL_TIMEOUT:?}"
            );
            false
        }
    }
}

/// The `host_ip` box an activation admitted on the VM host daemon,
/// retired when the activation ends without the session: drop
/// it without [`Self::keep`] and the box's policy is retired, so a session
/// the activation's cleanup destroyed widens no gate. Retiring is blocking
/// and best-effort, as the admit is.
pub(crate) struct HostIpResidency {
    control_sock: std::path::PathBuf,
    id: boxes::SessionId,
    kept: bool,
}

impl HostIpResidency {
    /// Admits the box's `egress` for session `id` on the VM host daemon
    /// whose control socket is `control_sock`, when the box is a `host_ip`
    /// box. `control_sock` is `None` on a host that is not VM-backed. The
    /// guard is `None` there, for another network mode, and when the admit
    /// was not answered, since then nothing needs retiring.
    pub(crate) async fn admit(
        control_sock: Option<std::path::PathBuf>,
        id: boxes::SessionId,
        network: boxes::NetworkMode,
        egress: Option<&boxes::EgressPolicy>,
    ) -> Option<Self> {
        Self::admit_declaring(control_sock, id, network, egress, false).await
    }

    /// [`Self::admit`] for a box that says whether it declares a
    /// credentialed upstream: the host gate opens the `host_ip`
    /// cohort's lane to the Box Egress Proxy's listener while it is
    /// resident.
    pub(crate) async fn admit_declaring(
        control_sock: Option<std::path::PathBuf>,
        id: boxes::SessionId,
        network: boxes::NetworkMode,
        egress: Option<&boxes::EgressPolicy>,
        credentialed_upstream: bool,
    ) -> Option<Self> {
        if network != boxes::NetworkMode::HostNet {
            return None;
        }
        let control_sock = control_sock?;
        host_ip_box_with_vm_host_declaring(
            Some(control_sock.clone()),
            id,
            egress.cloned(),
            credentialed_upstream,
            HostIpBoxChange::Admit,
        )
        .await
        .then_some(Self {
            control_sock,
            id,
            kept: false,
        })
    }

    /// Keeps the admitted policy: the session stays, so its destroy retires
    /// it ([`release_held_box_name`]). While the box is `stopped` or
    /// `exited`, the VM host daemon's reconcile against the in-VM daemon's
    /// session list drops the box's rules from the gate's union. A resume
    /// that runs the box again restores them.
    pub(crate) fn keep(&mut self) {
        self.kept = true;
    }
}

impl Drop for HostIpResidency {
    fn drop(&mut self) {
        if !self.kept {
            retire_host_ip_box_retrying(
                &self.control_sock,
                self.id,
                HostIpBoxEnd::Destroyed,
                HOST_IP_RETIRE_BACKOFF,
                HOST_IP_RETIRE_DEADLINE,
            );
        }
    }
}

/// How many times a failed `host_ip` retire is sent again.
const HOST_IP_RETIRE_RETRIES: u32 = 3;

/// The wait before the first retry of a failed `host_ip` retire. Each
/// retry after it waits twice as long as the one before.
const HOST_IP_RETIRE_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

/// The bound on all the attempts of one `host_ip` retire together: a hung
/// VM host daemon costs one control timeout in total, never one for each
/// attempt.
const HOST_IP_RETIRE_DEADLINE: std::time::Duration = BOX_CONTROL_TIMEOUT;

/// Retires a `host_ip` box's egress policy on the VM host daemon beside
/// the client, off the async worker, with the retries of
/// [`retire_host_ip_box_retrying`]. `control_sock` is `None` on a host that is not VM-backed, and
/// then nothing is sent. Every retire of a gone box goes through this, so one lost exchange
/// leaves no gone box's rules in the gate's union. `end` says how the box ended. Only a destroyed
/// box has its id revoked at the Box Egress Proxy.
pub(crate) async fn retire_host_ip_box_with_vm_host(
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
    end: HostIpBoxEnd,
) {
    let Some(sock_path) = control_sock else {
        return;
    };
    if let Err(error) = tokio::task::spawn_blocking(move || {
        retire_host_ip_box_retrying(
            &sock_path,
            id,
            end,
            HOST_IP_RETIRE_BACKOFF,
            HOST_IP_RETIRE_DEADLINE,
        );
    })
    .await
    {
        tracing::warn!(%error, "the host_ip box's egress retire thread failed");
    }
}

/// Retires a `host_ip` box's egress policy on the VM host daemon whose
/// control socket is `control_sock`, and sends the retire again up to
/// [`HOST_IP_RETIRE_RETRIES`] times when an exchange fails, with a backoff
/// that starts at `backoff` and doubles. A retire that never
/// lands leaves the box's rules in the gate's union until the VM host
/// daemon restarts, so one lost exchange is not the last word.
///
/// All the attempts and waits together end at `deadline`. Each exchange
/// runs on its own thread, so an exchange with a hung VM host daemon holds
/// that thread and not the caller past the deadline. Blocking. Each failed
/// attempt is a warn line with its attempt number, and a retire given up
/// on is one more warn line. Returns whether a retire was answered. Every
/// attempt carries `end`, how the box ended.
fn retire_host_ip_box_retrying(
    control_sock: &std::path::Path,
    id: boxes::SessionId,
    end: HostIpBoxEnd,
    backoff: std::time::Duration,
    deadline: std::time::Duration,
) -> bool {
    let attempts = HOST_IP_RETIRE_RETRIES + 1;
    let until = std::time::Instant::now() + deadline;
    let mut wait = backoff;
    for attempt in 1..=attempts {
        let remaining = until.saturating_duration_since(std::time::Instant::now());
        let (answer_tx, answer_rx) = std::sync::mpsc::channel();
        let sock = control_sock.to_path_buf();
        let exchange = std::thread::Builder::new()
            .name("host-ip-retire".to_string())
            .spawn(move || {
                let _ = answer_tx.send(minimal_client::attach::host_ip_box_at(
                    &sock,
                    id,
                    None,
                    false,
                    HostIpBoxChange::Retire(end),
                ));
            });
        if let Err(error) = exchange {
            tracing::warn!(
                session = %id,
                %error,
                "gave up on the host_ip box's egress retire: no thread for the exchange"
            );
            return false;
        }
        match answer_rx.recv_timeout(remaining) {
            Ok(true) => return true,
            Ok(false) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                tracing::warn!(
                    session = %id,
                    attempt,
                    attempts,
                    "the host_ip box's egress retire failed on attempt {attempt} of {attempts}"
                );
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                tracing::warn!(
                    session = %id,
                    attempt,
                    attempts,
                    "gave up on the host_ip box's egress retire: attempt {attempt} of \
                     {attempts} had no answer within {deadline:?} in total"
                );
                return false;
            }
        }
        if attempt < attempts {
            if until.saturating_duration_since(std::time::Instant::now()) <= wait {
                tracing::warn!(
                    session = %id,
                    attempt,
                    attempts,
                    "gave up on the host_ip box's egress retire after attempt {attempt} \
                     of {attempts}: the next one falls past {deadline:?} in total"
                );
                return false;
            }
            std::thread::sleep(wait);
            wait = wait.saturating_mul(2);
        }
    }
    tracing::warn!(
        session = %id,
        attempts,
        "gave up on the host_ip box's egress retire after {attempts} attempts"
    );
    false
}

/// Holds or releases a name-holding box's name ([`holds_name`]) on the VM host daemon, by `hold`,
/// best-effort. A held name answers NODATA where an unheld name answers NXDOMAIN, and the release
/// ends that with the session. A daemon that predates the verbs refuses them and the name
/// answers NXDOMAIN, which never fails a session. Both carry the session `id`, so a release frees
/// only that session's hold. Returns whether the VM host daemon answered the verb: `false` for no
/// VM host daemon to ask, a refusal, or no answer.
pub(crate) async fn hold_box_name_with_vm_host(
    control_sock: Option<std::path::PathBuf>,
    name: &str,
    id: Option<boxes::SessionId>,
    hold: bool,
) -> bool {
    let request = minimald_rpc::HoldBoxNameRequest {
        name: name.to_string(),
        session_id: id,
    };
    let (verb, operation) = if hold {
        (
            minimald_rpc::BoxControlRequest::HoldBoxName(request),
            "hold",
        )
    } else {
        (
            minimald_rpc::BoxControlRequest::ReleaseBoxName(request),
            "release",
        )
    };
    let Some(sock_path) = control_sock else {
        return false;
    };
    let sent = tokio::time::timeout(
        BOX_CONTROL_TIMEOUT,
        control_request_with_vm_host(&sock_path, verb),
    )
    .await;
    // The reply's fields are not checked against the request: minvmd builds `NameHeld` from the
    // request itself, unconditionally, so a mismatched reply is a minvmd bug that a client-side
    // check would not repair. Any other verb's reply, a refusal, or no answer is reported as a
    // failure below.
    let failure = match sent {
        Ok(Ok(minimald_rpc::BoxControlReply::NameHeld { .. })) => None,
        Ok(Ok(other)) => Some(format!("another verb's reply: {other:?}")),
        Ok(Err(error)) => Some(error.to_string()),
        Err(_) => Some(format!("no answer within {BOX_CONTROL_TIMEOUT:?}")),
    };
    if let Some(reason) = &failure {
        tracing::warn!(
            box = %name,
            operation,
            "the box name {operation} could not be made ({reason}); the name \
             answers as it did before"
        );
    }
    failure.is_none()
}

/// Puts what the box's registration handed back on its create request: the box's addresses and
/// task addresses. The id the host minted stays with the client, and the create relays no box id
/// because the in-VM daemon takes the id from the VM host daemon alone. A box that registered
/// nothing carries no addresses and no id.
pub(crate) fn carry_registration(
    config: &mut minimald_rpc::BoxConfig,
    registered: Option<&minimal_client::box_registration::RegisteredWithVmHost>,
) {
    config.box_addresses = registered.map(|registration| registration.addresses);
    config.task_addresses = registered
        .map(|registration| registration.task_addresses.clone())
        .unwrap_or_default();
    config.box_id = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxes::{IngressPolicy, IpProto, NetworkMode, PortMapping};

    #[tokio::test]
    async fn running_vm_controls_skip_a_stopped_named_vm() {
        let base = tempfile::tempdir().unwrap();
        let host_dir = base.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let alpha = host_dir.join("alpha");
        std::fs::create_dir_all(&alpha).unwrap();
        let _alpha_bridge = std::os::unix::net::UnixListener::bind(alpha.join("ssh.sock")).unwrap();
        let _alpha_control =
            std::os::unix::net::UnixListener::bind(alpha.join("control.sock")).unwrap();
        let beta = host_dir.join("beta");
        std::fs::create_dir_all(&beta).unwrap();
        drop(std::os::unix::net::UnixListener::bind(beta.join("ssh.sock")).unwrap());
        drop(std::os::unix::net::UnixListener::bind(beta.join("control.sock")).unwrap());
        assert!(beta.join("ssh.sock").exists() && beta.join("control.sock").exists());
        assert_eq!(
            running_vm_controls(Some(base.path())).await,
            vec![alpha.join("control.sock").display().to_string()]
        );
    }

    #[tokio::test]
    async fn running_vm_controls_skip_a_stopped_default_vm() {
        let base = tempfile::tempdir().unwrap();
        let host_dir = base.path().join("providers").join("local-minvmd0");
        let gamma = host_dir.join("gamma");
        std::fs::create_dir_all(&gamma).unwrap();
        let _gamma_bridge = std::os::unix::net::UnixListener::bind(gamma.join("ssh.sock")).unwrap();
        let _gamma_control =
            std::os::unix::net::UnixListener::bind(gamma.join("control.sock")).unwrap();
        drop(std::os::unix::net::UnixListener::bind(host_dir.join("ssh.sock")).unwrap());
        drop(std::os::unix::net::UnixListener::bind(host_dir.join("control.sock")).unwrap());
        assert_eq!(
            running_vm_controls(Some(base.path())).await,
            vec![gamma.join("control.sock").display().to_string()]
        );
    }

    /// Spawns a stand-in VM host control server at `sock_path` that answers every registration
    /// with `reply` (one JSON line, newline appended) and records each request line.
    async fn fake_vm_host(
        sock_path: std::path::PathBuf,
        reply: String,
    ) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
        fake_vm_host_with_residency(sock_path, reply).await.0
    }

    /// [`fake_vm_host`], with the `host_ip` box admits and retires kept in the second list, each
    /// answered with the residency reply. The first list holds every other verb in order.
    async fn fake_vm_host_with_residency(
        sock_path: std::path::PathBuf,
        reply: String,
    ) -> (
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        std::sync::Arc<std::sync::Mutex<Vec<minimald_rpc::BoxControlRequest>>>,
    ) {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let residency = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let seen = std::sync::Arc::clone(&requests);
        let seen_residency = std::sync::Arc::clone(&residency);
        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => return,
                };
                let mut lines = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                if lines.read_line(&mut line).await.is_err() {
                    return;
                }
                let mut writer = lines.into_inner();
                let parsed =
                    serde_json_lenient::from_str::<minimald_rpc::BoxControlRequest>(line.trim());
                let answer = match parsed {
                    Ok(
                        request @ (minimald_rpc::BoxControlRequest::AdmitHostIpBox(_)
                        | minimald_rpc::BoxControlRequest::RetireHostIpBox(_)),
                    ) => {
                        let (session_id, resident) = match &request {
                            minimald_rpc::BoxControlRequest::AdmitHostIpBox(admit) => {
                                (admit.session_id, true)
                            }
                            minimald_rpc::BoxControlRequest::RetireHostIpBox(retire) => {
                                (retire.session_id, false)
                            }
                            _ => unreachable!("matched above"),
                        };
                        seen_residency.lock().unwrap().push(request);
                        serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::HostIpBox {
                            session_id,
                            resident,
                        })
                        .unwrap()
                    }
                    _ => {
                        seen.lock().unwrap().push(line.trim().to_string());
                        reply.clone()
                    }
                };
                if writer.write_all(answer.as_bytes()).await.is_err() {
                    return;
                }
                if writer.write_all(b"\n").await.is_err() {
                    return;
                }
            }
        });
        (requests, residency)
    }

    #[tokio::test]
    async fn activate_registers_box_with_vm_host() {
        let policy = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                allow_dns_hosts: None,
                allow_protocols: Some(vec![IpProto::Tcp]),
                deny_subnets: None,
            }),
            ingress: Some(IngressPolicy {
                port_mappings: vec![
                    PortMapping {
                        external_port: 8080,
                        internal_port: 80,
                        proto: IpProto::Tcp,
                    },
                    PortMapping {
                        external_port: 5432,
                        internal_port: 5432,
                        proto: IpProto::Tcp,
                    },
                ],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            credentialed_upstream: None,
            quic443: None,
        };

        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let requests = fake_vm_host(
            sock_path.clone(),
            r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.0"}"#.to_string(),
        )
        .await;
        let global = GlobalArgs {
            provider: Some(Provider::LocalMinvmd),
            minimal_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let handed = register_box_for_activation(
            paths::HostKind::Minvmd,
            global.minimal_dir.as_deref(),
            NetworkMode::OwnIp,
            "web",
            &policy,
        )
        .await
        .expect("a registration that cannot be made is the activation's error")
        .expect("an own-address box on a VM-backed host registers");
        assert_eq!(
            handed.addresses.switch_address,
            std::net::Ipv4Addr::new(100, 64, 0, 2)
        );
        assert_eq!(
            handed.addresses.loopback_address,
            std::net::Ipv4Addr::new(127, 0, 64, 0)
        );
        {
            // Scoped so the std MutexGuard is not held across the awaits below.
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 1, "one registration, one request");
            let request: minimald_rpc::BoxControlRequest =
                serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type");
            let minimald_rpc::BoxControlRequest::Register(request) = request else {
                panic!("a registration is carried by the register verb");
            };
            assert_eq!(request.name, "web");
            assert!(
                request.hold,
                "the activation holds its registration as a lease"
            );
            assert_eq!(request.ingress_ports, vec![8080, 5432]);
            assert_eq!(request.egress.as_ref(), policy.egress.as_ref());
            assert!(
                !seen[0].contains("box_id"),
                "the client never presents a box id; the host mints it: {}",
                seen[0]
            );
        }

        assert!(
            register_box_for_activation(
                paths::HostKind::Minimald,
                None,
                NetworkMode::OwnIp,
                "web",
                &policy,
            )
            .await
            .expect("a native host answers the activation, not the control socket")
            .is_none(),
            "a native daemon hosts no box table to register on"
        );
        assert!(
            register_box_for_activation(
                paths::HostKind::Minvmd,
                global.minimal_dir.as_deref(),
                NetworkMode::HostNet,
                "web",
                &policy,
            )
            .await
            .expect("a host-ip box registers nothing, and that is no failure")
            .is_none(),
            "a host-ip box shares the node's own row and registers nothing"
        );

        let refused_dir = tempfile::TempDir::new().unwrap();
        let refused_path = refused_dir.path().join("control.sock");
        let _refused_requests = fake_vm_host(
            refused_path.clone(),
            r#"{"error":"the switch's address plan is exhausted; no box address remains"}"#
                .to_string(),
        )
        .await;
        let refused = register_box_with_vm_host(
            &refused_path,
            minimald_rpc::RegisterBoxRequest {
                name: "db".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
                hold: false,
                task_slots: 0,
                host_ip: false,
                stays_detached: false,
            },
        )
        .await
        .expect_err("a refused registration is an error");
        assert!(
            refused.to_string().contains("address plan is exhausted"),
            "the refusal surfaces with its reason: {refused}"
        );
    }

    #[tokio::test]
    async fn activation_registers_task_slots_for_own_ip_box() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let requests = fake_vm_host(
            host_dir.join("control.sock"),
            r#"{"switch_address":"100.64.128.0","loopback_address":"127.0.64.0","box_id":"0123456789abcdef0123456789abcdef","task_addresses":["100.64.128.1","100.64.128.2"]}"#
                .to_string(),
        )
        .await;
        let handed = register_box_for_activation(
            paths::HostKind::Minvmd,
            Some(dir.path()),
            NetworkMode::OwnIp,
            "web",
            &boxes::BoxPolicy::default(),
        )
        .await
        .expect("the registration is answered")
        .expect("an own-address box on a VM-backed host registers");
        assert_eq!(
            handed.task_addresses,
            vec![
                std::net::Ipv4Addr::new(100, 64, 128, 1),
                std::net::Ipv4Addr::new(100, 64, 128, 2),
            ],
            "the task addresses the host handed come back for the create"
        );
        let seen = requests.lock().unwrap();
        let request: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type");
        let minimald_rpc::BoxControlRequest::Register(request) = request else {
            panic!("a registration is carried by the register verb");
        };
        assert_eq!(
            request.task_slots,
            minimald_rpc::TASK_SLOTS_PER_BOX,
            "the activation asks for its box's task addresses"
        );
    }

    #[tokio::test]
    async fn cli_and_dash_register_through_one_exchange() {
        let policy = boxes::BoxPolicy {
            egress: None,
            ingress: Some(IngressPolicy {
                port_mappings: vec![PortMapping {
                    external_port: 8080,
                    internal_port: 80,
                    proto: IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            credentialed_upstream: None,
            quic443: None,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let requests = fake_vm_host(
            host_dir.join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.0"}"#.to_string(),
        )
        .await;
        let cli = register_box_for_activation(
            paths::HostKind::Minvmd,
            Some(dir.path()),
            NetworkMode::OwnIp,
            "web",
            &policy,
        )
        .await
        .expect("the CLI's registration is answered")
        .expect("an own-address box on a VM-backed host registers");
        let ssh_sock = client::resolve_socket_path(Some(dir.path()), true).unwrap();
        let dash = minimal_client::box_registration::register_box_beside(
            &ssh_sock,
            NetworkMode::OwnIp,
            "web",
            &policy,
        )
        .await
        .expect("the dashboard's registration is answered")
        .expect("the dashboard finds the control socket beside its ssh socket");
        assert_eq!(cli.addresses, dash.addresses);
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 2, "one registration from each front-end");
        assert_eq!(
            seen[0], seen[1],
            "both front-ends send the one request line"
        );
    }

    #[tokio::test]
    async fn cli_attach_resumes_the_box_through_the_shared_path() {
        let dir = tempfile::TempDir::new().unwrap();
        let requests = fake_vm_host(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.0","box_id":"07070707070707070707070707070707"}"#
                .to_string(),
        )
        .await;
        let addresses = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
        };
        let mut record = boxes::Record {
            id: boxes::SessionId::nil(),
            name: Some("web".to_string()),
            username: None,
            project_path: paths::HostAbsPath::try_new("/p").unwrap(),
            network: NetworkMode::OwnIp,
            policy: boxes::BoxPolicy {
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
            box_addresses: Some(addresses),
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
        };
        let ssh_sock = dir.path().join("ssh.sock");
        resume_box_row(&ssh_sock, Some(&record))
            .await
            .expect("the VM host answers the resume");
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 1, "one resume before the attach");
            let request: minimald_rpc::BoxControlRequest =
                serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type");
            let minimald_rpc::BoxControlRequest::ResumeBox(request) = request else {
                panic!("the row is asked back by the resume verb");
            };
            assert_eq!(request.name, "web");
            assert_eq!(request.switch_address, addresses.switch_address);
            assert_eq!(request.loopback_address, addresses.loopback_address);
        }

        record.box_addresses = None;
        resume_box_row(&ssh_sock, Some(&record))
            .await
            .expect("a session with no row asks nothing");
        assert_eq!(
            requests.lock().unwrap().len(),
            1,
            "a session with no row asks nothing"
        );
    }

    #[tokio::test]
    async fn resume_refused_by_vm_host_names_its_reason() {
        // minvmd's `NO_ANSWERER`, word for word.
        const REASON: &str = "the running VM cannot reach Minimal's DNS service for box names, \
                              so this box cannot be given an address; run `min \
                              finalize-install --show` to check the service's setup, or see \
                              minvmd.log for the cause (`min dirs` shows where logs are kept)";
        let dir = tempfile::TempDir::new().unwrap();
        let requests = fake_vm_host(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::Error {
                error: format!("could not give the box an address: {REASON}"),
            })
            .unwrap(),
        )
        .await;
        let record = boxes::Record {
            id: boxes::SessionId::nil(),
            name: Some("web".to_string()),
            username: None,
            project_path: paths::HostAbsPath::try_new("/p").unwrap(),
            network: NetworkMode::OwnIp,
            policy: boxes::BoxPolicy::default(),
            status: boxes::BoxState::default(),
            reason: None,
            exit_code: None,
            signal: None,
            hooks_enabled: true,
            task_addresses: Vec::new(),
            box_addresses: Some(boxes::BoxAddresses {
                switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
                loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
            }),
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
        };
        let error = resume_box_row(&dir.path().join("ssh.sock"), Some(&record))
            .await
            .expect_err("a refused resume fails the attach");
        assert_eq!(requests.lock().unwrap().len(), 1, "one resume was asked");
        let refusal = error
            .downcast_ref::<minimal_client::box_registration::HostRefusal>()
            .expect("the error carries the VM host's refusal");
        assert_eq!(refusal.reason(), REASON);
        assert_eq!(format!("{error:#}"), format!("box web: {REASON}"));
    }

    #[tokio::test]
    async fn registration_carries_dynamic_ingress_grant() {
        let granted = boxes::BoxPolicy {
            egress: None,
            ingress: Some(IngressPolicy {
                port_mappings: vec![PortMapping {
                    external_port: 8080,
                    internal_port: 80,
                    proto: IpProto::Tcp,
                }],
                dynamic_allowed_range: Some((3000, 3999)),
                dynamic_ingress: Some(boxes::DynamicIngress::Ask),
            }),
            credentialed_upstream: None,
            quic443: None,
        };
        let ungranted = boxes::BoxPolicy {
            egress: None,
            ingress: Some(IngressPolicy {
                port_mappings: Vec::new(),
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            credentialed_upstream: None,
            quic443: None,
        };

        for (policy, name) in [(granted, "granted"), (ungranted, "ungranted")] {
            let dir = tempfile::TempDir::new().unwrap();
            let host_dir = dir.path().join("providers").join("local-minvmd0");
            std::fs::create_dir_all(&host_dir).unwrap();
            let sock_path = host_dir.join("control.sock");
            let requests = fake_vm_host(
                sock_path.clone(),
                r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.0"}"#.to_string(),
            )
            .await;
            let global = GlobalArgs {
                provider: Some(Provider::LocalMinvmd),
                minimal_dir: Some(dir.path().to_path_buf()),
                ..Default::default()
            };
            register_box_for_activation(
                paths::HostKind::Minvmd,
                global.minimal_dir.as_deref(),
                NetworkMode::OwnIp,
                name,
                &policy,
            )
            .await
            .expect("the registration is answered")
            .expect("an own-address box on a VM-backed host registers");
            let seen = requests.lock().unwrap();
            let request: minimald_rpc::BoxControlRequest =
                serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type");
            let minimald_rpc::BoxControlRequest::Register(request) = request else {
                panic!("a registration is carried by the register verb");
            };
            assert_eq!(
                request.dynamic_ingress,
                policy.ingress.as_ref().unwrap().dynamic_ingress,
                "the registration carries the stance the create inputs hold"
            );
            assert_eq!(
                request.dynamic_allowed_range,
                policy.ingress.as_ref().unwrap().dynamic_allowed_range,
                "the registration carries the range the create inputs hold"
            );
        }
    }

    #[tokio::test]
    async fn attachment_carries_the_registered_box_id() {
        let policy = boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };

        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let subnet = switch::SwitchSubnet::default();
        let attachments = minvmd::bep_attach::Attachments::new();
        let registry = minvmd::box_registry::BoxRegistry::new(subnet)
            .feeding_proxy_attachments(attachments.clone());
        let _server = minvmd::control::spawn(
            sock_path.clone(),
            registry.clone(),
            minvmd::net::answerer::AnswererStatus::allocating_for_tests("session-test-node"),
            minvmd::control::ProxyPublishStatus::default(),
        )
        .expect("the control server binds its socket");
        let global = GlobalArgs {
            provider: Some(Provider::LocalMinvmd),
            minimal_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };

        let first = register_box_for_activation(
            paths::HostKind::Minvmd,
            global.minimal_dir.as_deref(),
            NetworkMode::OwnIp,
            "web",
            &policy,
        )
        .await
        .expect("the real control server answers the registration")
        .expect("an own-address box on a VM-backed host registers");
        let id = first
            .box_id
            .expect("the daemon's reply returned the box's own id");
        assert_ne!(
            id.to_bytes(),
            [0u8; 16],
            "the id is the box's own minted UUIDv7, never the all-zero non-id"
        );

        let attachment = attachments
            .by_source(first.addresses.switch_address.octets())
            .expect("the registration issued the box's attachment");
        assert_eq!(
            id,
            minimald_rpc::BoxId::from_bytes(attachment.box_id()),
            "the id the CLI holds is the id the attachment carries"
        );
        let row = registry
            .table()
            .by_source(first.addresses.switch_address.octets())
            .expect("the registration published the row the reply speaks for");
        assert_eq!(
            id,
            minimald_rpc::BoxId::from_bytes(row.box_id()),
            "the id the CLI holds is the id the row holds"
        );

        withdraw_box_row(
            Some(sock_path.clone()),
            Some("web"),
            Some(first.addresses),
            Some(id),
        )
        .await;
        let again = register_box_for_activation(
            paths::HostKind::Minvmd,
            global.minimal_dir.as_deref(),
            NetworkMode::OwnIp,
            "web-again",
            &policy,
        )
        .await
        .expect("the real control server answers the re-registration")
        .expect("the re-registration registers under the re-minted name");
        let new_id = again
            .box_id
            .expect("the daemon's reply returned the new box's own id");
        assert_ne!(
            new_id, id,
            "the re-registration is a new box with a new id: ids are never reused"
        );
        assert_ne!(
            again.addresses.switch_address, first.addresses.switch_address,
            "the recreation draws a never-drawn address before any returned one"
        );

        let reattached = attachments
            .by_source(again.addresses.switch_address.octets())
            .expect("the re-registration issued the box's attachment");
        assert_eq!(
            new_id,
            minimald_rpc::BoxId::from_bytes(reattached.box_id()),
            "the id the CLI records is the id the new attachment carries"
        );
        let new_row = registry
            .table()
            .by_source(again.addresses.switch_address.octets())
            .expect("the re-registration published the row the reply speaks for");
        assert_eq!(
            new_id,
            minimald_rpc::BoxId::from_bytes(new_row.box_id()),
            "the id the CLI records is the id the new row holds"
        );
        assert!(
            !attachments.holds_id(id.to_bytes()),
            "the withdrawn box's id is held by no attachment"
        );
    }

    #[tokio::test]
    async fn activation_relays_no_box_id() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let _requests = fake_vm_host(
            host_dir.join("control.sock"),
            r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.0","box_id":"07070707070707070707070707070707","task_addresses":["100.64.0.3"]}"#
                .to_string(),
        )
        .await;
        let registered = register_box_for_activation(
            paths::HostKind::Minvmd,
            Some(dir.path()),
            NetworkMode::OwnIp,
            "web",
            &boxes::BoxPolicy::default(),
        )
        .await
        .expect("the stand-in answers the registration")
        .expect("an own-address box on a VM-backed host registers");
        let minted = minimald_rpc::BoxId::from_bytes([7; 16]);
        assert_eq!(
            registered.box_id,
            Some(minted),
            "the client keeps the id the VM host daemon minted"
        );

        let mut config = minimald_rpc::CreateSessionRequest::new(
            "web".to_string(),
            paths::HostAbsPath::try_new(
                camino::Utf8PathBuf::from_path_buf(dir.path().join("web-app")).unwrap(),
            )
            .unwrap(),
            NetworkMode::OwnIp,
            boxes::BoxPolicy::default(),
        )
        .config;
        config.box_id = Some(minimald_rpc::BoxId::from_bytes([9; 16]));
        carry_registration(&mut config, Some(&registered));
        assert_eq!(config.box_id, None, "the create relays no box id");
        assert_eq!(
            config.box_addresses,
            Some(registered.addresses),
            "the create carries the handed addresses"
        );
        assert_eq!(
            config.task_addresses,
            vec![std::net::Ipv4Addr::new(100, 64, 0, 3)],
            "the create carries the handed task addresses"
        );
        let wire = serde_json_lenient::to_string(&config).expect("the config serialises");
        assert!(
            !wire.contains("07070707"),
            "the minted id never reaches the create request: {wire}"
        );
        assert_eq!(
            registered.box_id,
            Some(minted),
            "the registration still holds the minted id for the withdrawal"
        );

        carry_registration(&mut config, None);
        assert_eq!(config.box_id, None);
        assert_eq!(config.box_addresses, None);
        assert!(config.task_addresses.is_empty());
    }

    #[tokio::test]
    async fn registration_under_a_held_name_is_refused() {
        let policy = boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let registry = minvmd::box_registry::BoxRegistry::new(switch::SwitchSubnet::default());
        let _server = minvmd::control::spawn(
            sock_path,
            registry.clone(),
            minvmd::net::answerer::AnswererStatus::allocating_for_tests("session-test-node"),
            minvmd::control::ProxyPublishStatus::default(),
        )
        .expect("the control server binds its socket");
        let minimal_dir = Some(dir.path());

        // Bound for the test's life: the registration's lease holds the
        // row, and dropping it would withdraw the row.
        let _held_box = register_box_for_activation(
            paths::HostKind::Minvmd,
            minimal_dir,
            NetworkMode::OwnIp,
            "Proj",
            &policy,
        )
        .await
        .expect("the first box registers")
        .expect("an own-address box on a VM-backed host registers");

        let refused = register_box_for_activation(
            paths::HostKind::Minvmd,
            minimal_dir,
            NetworkMode::OwnIp,
            "PROJ",
            &policy,
        )
        .await
        .expect_err("a held name is refused");
        let refused = format!("{refused:#}");
        assert!(
            refused.contains("a box named Proj already exists"),
            "the refusal names the held spelling: {refused}"
        );
    }

    #[tokio::test]
    async fn activation_lease_withdraws_uncommitted_and_keeps_committed() {
        let policy = boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let registry = minvmd::box_registry::BoxRegistry::new(switch::SwitchSubnet::default());
        let _server = minvmd::control::spawn(
            sock_path,
            registry.clone(),
            minvmd::net::answerer::AnswererStatus::allocating_for_tests("session-test-node"),
            minvmd::control::ProxyPublishStatus::default(),
        )
        .expect("the control server binds its socket");
        let minimal_dir = Some(dir.path());
        let policy = &policy;
        let register = move || {
            register_box_for_activation(
                paths::HostKind::Minvmd,
                minimal_dir,
                NetworkMode::OwnIp,
                "web",
                policy,
            )
        };

        let dropped = register()
            .await
            .expect("the box registers")
            .expect("an own-address box on a VM-backed host registers");
        assert!(
            dropped.lease.is_some(),
            "the registration is held as a lease"
        );
        assert!(registry.row_by_name("web").is_some());
        drop(dropped);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while registry.row_by_name("web").is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "an uncommitted lease's close withdraws its row"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let mut kept = register()
            .await
            .expect("the withdrawn name registers again at once")
            .expect("an own-address box on a VM-backed host registers");
        kept.lease
            .take()
            .expect("the registration is held as a lease")
            .commit()
            .await;
        drop(kept);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            registry.row_by_name("web").is_some(),
            "a committed lease keeps its row past the close"
        );
    }

    #[tokio::test]
    async fn the_answerer_status_is_read_from_the_vm_host_alone() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let reply = serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::Status(
            minimald_rpc::AnswererStatusReply {
                answerer: minimald_rpc::ZoneAnswererStatus::Holder { port: 7_656 },
                proxy_down: None,
            },
        ))
        .expect("the status reply serializes");
        let requests = fake_vm_host(sock_path.clone(), reply).await;
        let global = GlobalArgs {
            provider: Some(Provider::LocalMinvmd),
            minimal_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert_eq!(
            vm_host_answerer_status(&global).await,
            Some(minimald_rpc::AnswererStatusReply {
                answerer: minimald_rpc::ZoneAnswererStatus::Holder { port: 7_656 },
                proxy_down: None,
            }),
            "the reply the daemon answered is the reply the read returns"
        );
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 1, "one status read, one request");
            let request: minimald_rpc::BoxControlRequest =
                serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type");
            assert!(
                matches!(request, minimald_rpc::BoxControlRequest::AnswererStatus),
                "the read is the read-only verb, naming no row: {}",
                seen[0]
            );
        }

        let native = GlobalArgs::default();
        assert_eq!(
            vm_host_answerer_status(&native).await,
            None,
            "a native host has no VM host daemon to ask"
        );

        let absent_dir = tempfile::TempDir::new().unwrap();
        let absent = GlobalArgs {
            provider: Some(Provider::LocalMinvmd),
            minimal_dir: Some(absent_dir.path().to_path_buf()),
            ..Default::default()
        };
        assert_eq!(
            vm_host_answerer_status(&absent).await,
            None,
            "no socket answers, so no state is claimed"
        );

        let old_dir = tempfile::TempDir::new().unwrap();
        let old_host = old_dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&old_host).unwrap();
        let _old_requests = fake_vm_host(
            old_host.join("control.sock"),
            r#"{"error":"unknown verb"}"#.to_string(),
        )
        .await;
        let old = GlobalArgs {
            provider: Some(Provider::LocalMinvmd),
            minimal_dir: Some(old_dir.path().to_path_buf()),
            ..Default::default()
        };
        assert_eq!(
            vm_host_answerer_status(&old).await,
            None,
            "a refusal from a daemon that predates the verb is silence, not a state"
        );
    }

    #[test]
    fn session_start_names_the_zone_answerer_at_every_start() {
        let holder =
            vm_host_answerer_start_line(minimald_rpc::ZoneAnswererStatus::Holder { port: 7_656 })
                .expect("a holder is a state to name");
        assert_eq!(
            holder,
            "DNS service: this VM's host daemon answers its box names on \
             127.0.0.1:7656 (UDP)",
            "the start line names this VM's host daemon as the holder"
        );
        let registered =
            vm_host_answerer_start_line(minimald_rpc::ZoneAnswererStatus::Registered {
                port: 7_656,
            })
            .expect("a registered table is a state to name");
        assert_eq!(
            registered,
            "DNS service: another VM host daemon answers this VM's box names \
             on 127.0.0.1:7656 (UDP)",
            "the start line names the holder this VM's table answers through"
        );
        assert_eq!(
            vm_host_answerer_start_line(minimald_rpc::ZoneAnswererStatus::Starting),
            None,
            "the pre-acquisition state prints nothing at session start"
        );
        let held = minimald_rpc::ZoneAnswererStatus::PortHeldNoChannel { port: 7_656 };
        for reinstall_offered in [true, false] {
            let service = crate::resolver::DnsServiceState {
                job: crate::resolver::AnswererJob::NotRunning,
                reinstall_offered,
            };
            assert_eq!(
                vm_host_answerer_start_line_beside(held.clone(), service),
                Some(format!(
                    "DNS service: {}",
                    crate::resolver::failing_dns_service_line(7_656, reinstall_offered)
                )),
            );
        }
    }

    #[tokio::test]
    async fn destroy_sends_the_withdraw() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let requests = fake_vm_host(
            sock_path.clone(),
            r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.0"}"#.to_string(),
        )
        .await;
        let global = GlobalArgs {
            provider: Some(Provider::LocalMinvmd),
            minimal_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let box_id = minimald_rpc::BoxId::from_bytes([7; 16]);
        let handed = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
        };
        withdraw_box_row(
            vm_host_control_sock(paths::HostKind::Minvmd, global.minimal_dir.as_deref()),
            Some("web"),
            Some(handed),
            Some(box_id),
        )
        .await;
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 1, "one withdrawal, one request");
            let request: minimald_rpc::BoxControlRequest =
                serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type");
            let minimald_rpc::BoxControlRequest::Withdraw(request) = request else {
                panic!("a withdrawal is carried by the withdraw verb");
            };
            assert_eq!(request.name, "web");
            assert_eq!(request.switch_address, handed.switch_address);
            assert_eq!(request.loopback_address, handed.loopback_address);
            assert_eq!(
                request.box_id,
                Some(box_id),
                "a withdrawal that holds the id names it"
            );
        }

        withdraw_box_row(
            vm_host_control_sock(paths::HostKind::Minvmd, global.minimal_dir.as_deref()),
            Some("web"),
            None,
            None,
        )
        .await;
        assert_eq!(
            requests.lock().unwrap().len(),
            1,
            "no pair on the record, no withdrawal"
        );
        withdraw_box_row(
            vm_host_control_sock(paths::HostKind::Minvmd, global.minimal_dir.as_deref()),
            None,
            Some(handed),
            None,
        )
        .await;
        assert_eq!(
            requests.lock().unwrap().len(),
            1,
            "no name on the record, no withdrawal"
        );
        withdraw_box_row(
            vm_host_control_sock(paths::HostKind::Minimald, None),
            Some("web"),
            Some(handed),
            None,
        )
        .await;
        assert_eq!(
            requests.lock().unwrap().len(),
            1,
            "no VM host to withdraw from, no withdrawal"
        );
    }

    #[tokio::test]
    async fn destroy_releases_a_held_name_and_a_failed_activation_does_not() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let requests = fake_vm_host(
            sock_path.clone(),
            r#"{"name":"web","held":false}"#.to_string(),
        )
        .await;
        let control_sock = || vm_host_control_sock(paths::HostKind::Minvmd, Some(dir.path()));
        let decode = |line: &str| -> minimald_rpc::BoxControlRequest {
            serde_json_lenient::from_str(line).expect("the request is the wire type")
        };

        withdraw_box_row(control_sock(), Some("web"), None, None).await;
        assert!(
            requests.lock().unwrap().is_empty(),
            "a row-less withdrawal never releases a name a live session may hold"
        );

        let id = boxes::SessionId::nil();
        hold_box_name_with_vm_host(control_sock(), "web", Some(id), true).await;
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 1, "one hold, one request");
            let minimald_rpc::BoxControlRequest::HoldBoxName(request) = decode(&seen[0]) else {
                panic!("a hold is carried by the hold verb");
            };
            assert_eq!(request.name, "web");
        }

        let handed = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
        };
        release_held_box_name(control_sock(), id, Some("web"), Some(handed)).await;
        assert_eq!(
            requests.lock().unwrap().len(),
            1,
            "a row's box holds no name"
        );

        release_held_box_name(control_sock(), id, Some("web"), None).await;
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 2, "one release, one request");
            let minimald_rpc::BoxControlRequest::ReleaseBoxName(request) = decode(&seen[1]) else {
                panic!("a held name's release is carried by the release verb");
            };
            assert_eq!(request.name, "web");
            assert_eq!(
                request.session_id,
                Some(id),
                "the release names its session"
            );
        }

        release_held_box_name(control_sock(), id, None, None).await;
        release_held_box_name(None, id, Some("web"), None).await;
        assert_eq!(requests.lock().unwrap().len(), 2, "nothing to release by");
    }

    #[tokio::test]
    async fn a_created_box_holds_its_name_unless_it_ends_with_its_run() {
        use boxes::NetworkMode::{HostNet, NoNet};
        use mfile::spec::Lifetime::{UntilComplete, UntilStopped};
        let dir = tempfile::TempDir::new().unwrap();
        let sock = dir.path().join(minvmd::control::CONTROL_SOCK_FILE);
        let requests =
            fake_vm_host(sock.clone(), r#"{"name":"web","held":true}"#.to_string()).await;
        let mut held = 0;
        for (pty_enabled, lifetime, network, holds) in [
            (false, UntilComplete, HostNet, false),
            (false, UntilComplete, NoNet, false),
            // A service box: nothing attaches to it to hold its name later.
            (false, UntilStopped, HostNet, true),
            (false, UntilStopped, NoNet, true),
            (true, UntilComplete, HostNet, true),
            (true, UntilStopped, NoNet, true),
        ] {
            crate::hold_created_box_name(
                crate::SpecIo {
                    pty_enabled,
                    lifetime,
                },
                paths::HostKind::Minvmd,
                network,
                Some(sock.clone()),
                Some("web"),
                boxes::SessionId::nil(),
            )
            .await;
            held += usize::from(holds);
            assert_eq!(
                requests.lock().unwrap().len(),
                held,
                "pty_enabled = {pty_enabled}, {lifetime:?}, {network:?}"
            );
        }
    }

    /// A finalize can complete although its caller saw an error. The box is
    /// then kept, unless only its creator could start its entrypoint.
    #[tokio::test]
    async fn a_failed_finalize_destroys_a_box_only_its_creator_starts() {
        use minimal_client::box_registration::CleanupOutcome;
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        let mut client = crate::client::Client::connect(&ssh_sock)
            .await
            .expect("connect");
        for (name, pty_enabled, expected) in [
            ("web", true, CleanupOutcome::Kept),
            ("build", false, CleanupOutcome::Destroyed),
        ] {
            let id = minimald::test_harness::create_configured_box(
                &mut daemon,
                name,
                project.path().to_str().unwrap(),
            )
            .await;
            let io = crate::SpecIo {
                pty_enabled,
                lifetime: mfile::spec::Lifetime::UntilComplete,
            };
            let outcome = crate::destroy_after_failed_finalize(&mut client, id, io).await;
            assert_eq!(outcome, expected, "{name}");
        }
    }

    #[tokio::test]
    async fn a_finished_task_run_releases_its_sessions_name_hold() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let (requests, residency) = fake_vm_host_with_residency(
            host_dir.join("control.sock"),
            r#"{"name":"task-build-9c1e","held":false}"#.to_string(),
        )
        .await;
        let control_sock = || vm_host_control_sock(paths::HostKind::Minvmd, Some(dir.path()));
        let id = boxes::SessionId::nil();

        crate::task::release_task_box_holds(
            crate::task::TaskBoxEnd::Keep,
            control_sock(),
            id,
            "task-build-9c1e",
        )
        .await;
        assert!(
            requests.lock().unwrap().is_empty(),
            "a kept box keeps its name hold"
        );
        assert!(
            residency.lock().unwrap().is_empty(),
            "a kept box keeps its egress"
        );

        crate::task::release_task_box_holds(
            crate::task::TaskBoxEnd::Remove,
            control_sock(),
            id,
            "task-build-9c1e",
        )
        .await;
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 1, "one release, one request");
        let minimald_rpc::BoxControlRequest::ReleaseBoxName(request) =
            serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type")
        else {
            panic!("the run's end is carried by the release verb");
        };
        assert_eq!(request.name, "task-build-9c1e");
        assert_eq!(
            request.session_id,
            Some(id),
            "the release names its session"
        );
        assert_eq!(
            *residency.lock().unwrap(),
            vec![minimald_rpc::BoxControlRequest::RetireHostIpBox(
                minimald_rpc::RetireHostIpBoxRequest {
                    session_id: id,
                    end: HostIpBoxEnd::Destroyed,
                }
            )],
            "the run's end retires the host_ip box's egress"
        );
    }

    #[tokio::test]
    async fn an_own_ip_rename_moves_its_host_row_by_pair_and_box_id() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let requests = fake_vm_host(
            host_dir.join("control.sock"),
            r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.3"}"#.to_string(),
        )
        .await;
        let control_sock = || vm_host_control_sock(paths::HostKind::Minvmd, Some(dir.path()));
        let addresses = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 3),
        };
        let row_id = minimald_rpc::BoxId::from_bytes([7; 16]);
        let mut record = boxes::Record {
            id: boxes::SessionId::mint(),
            name: Some("web".to_string()),
            username: None,
            project_path: paths::HostAbsPath::try_new("/p").unwrap(),
            network: NetworkMode::OwnIp,
            policy: boxes::BoxPolicy {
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
            box_addresses: Some(addresses),
            host_ip_enforcement: None,
            box_id: Some(row_id),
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
        assert!(
            !holds_name(&record),
            "an own-address box holds no zone name"
        );

        rename_box_with_vm_host(control_sock(), &record, "front").await;
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 1, "one rename, one request: {seen:?}");
            let minimald_rpc::BoxControlRequest::RenameBox(request) =
                serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type")
            else {
                panic!("the row is moved by the rename verb: {}", seen[0]);
            };
            assert_eq!(request.name, "web");
            assert_eq!(request.new_name, "front");
            assert_eq!(request.switch_address, addresses.switch_address);
            assert_eq!(request.loopback_address, addresses.loopback_address);
            assert_eq!(request.box_id, row_id, "the record's box id is the proof");
        }

        record.box_id = None;
        assert!(
            !rename_box_row_with_vm_host(control_sock(), &record, "back").await,
            "no id, no rename asked"
        );
        assert_eq!(requests.lock().unwrap().len(), 1, "nothing more was sent");
    }

    #[tokio::test]
    async fn a_rename_retires_nothing_and_a_stop_retires_as_stopped() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let (requests, residency) = fake_vm_host_with_residency(
            host_dir.join("control.sock"),
            r#"{"name":"web","held":true}"#.to_string(),
        )
        .await;
        let control_sock = || vm_host_control_sock(paths::HostKind::Minvmd, Some(dir.path()));
        let id = boxes::SessionId::mint();

        move_held_box_name(control_sock(), id, Some("web"), "api").await;
        assert!(
            residency.lock().unwrap().is_empty(),
            "a rename sends no retire"
        );
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 3, "one withdraw, one release, one hold");
            let minimald_rpc::BoxControlRequest::Withdraw(withdraw) =
                serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type")
            else {
                panic!("the old registration name is withdrawn by the withdraw verb");
            };
            assert_eq!(withdraw.name, "web");
            assert_eq!(
                withdraw.box_id,
                Some(minimald_rpc::BoxId::from_bytes(id.to_bytes())),
                "the withdraw carries the box's id"
            );
            assert_eq!(withdraw.switch_address, std::net::Ipv4Addr::UNSPECIFIED);
            let minimald_rpc::BoxControlRequest::ReleaseBoxName(release) =
                serde_json_lenient::from_str(&seen[1]).expect("the request is the wire type")
            else {
                panic!("the old name is released by the release verb");
            };
            assert_eq!(release.name, "web");
            assert_eq!(release.session_id, Some(id));
            let minimald_rpc::BoxControlRequest::HoldBoxName(hold) =
                serde_json_lenient::from_str(&seen[2]).expect("the request is the wire type")
            else {
                panic!("the new name is held by the hold verb");
            };
            assert_eq!(hold.name, "api");
        }

        retire_stopped_box_with_vm_host(control_sock(), id).await;
        assert_eq!(
            *residency.lock().unwrap(),
            vec![minimald_rpc::BoxControlRequest::RetireHostIpBox(
                minimald_rpc::RetireHostIpBoxRequest {
                    session_id: id,
                    end: HostIpBoxEnd::Stopped,
                }
            )],
            "a stop retires the box as stopped"
        );
    }

    #[tokio::test]
    async fn dashboard_rename_of_host_ip_box_retires_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let (requests, residency) = fake_vm_host_with_residency(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"name":"web","held":true}"#.to_string(),
        )
        .await;
        let id = boxes::SessionId::mint();
        let record = boxes::Record {
            id,
            name: Some("web".to_string()),
            username: None,
            project_path: paths::HostAbsPath::try_new("/p").unwrap(),
            network: NetworkMode::HostNet,
            policy: boxes::BoxPolicy {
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
            attrs: Default::default(),
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::Written,
            created_before_0_8: false,
        };
        assert!(holds_name(&record), "a host_ip box holds its name");

        let ssh_sock = dir.path().join("ssh.sock");
        rename_box_with_vm_host(control_sock_beside(&ssh_sock), &record, "api").await;

        assert!(
            residency.lock().unwrap().is_empty(),
            "the dashboard's rename sends no retire"
        );
        let seen = requests.lock().unwrap();
        assert_eq!(
            seen.len(),
            3,
            "one withdraw, one release, one hold: {seen:?}"
        );
        let minimald_rpc::BoxControlRequest::Withdraw(withdraw) =
            serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type")
        else {
            panic!(
                "the old name is withdrawn by the withdraw verb: {}",
                seen[0]
            );
        };
        assert_eq!(withdraw.name, "web");
        assert_eq!(
            withdraw.box_id,
            Some(minimald_rpc::BoxId::from_bytes(id.to_bytes())),
            "the withdraw carries the box's id"
        );
        let minimald_rpc::BoxControlRequest::ReleaseBoxName(release) =
            serde_json_lenient::from_str(&seen[1]).expect("the request is the wire type")
        else {
            panic!("the old name is released by the release verb: {}", seen[1]);
        };
        assert_eq!(release.name, "web");
        let minimald_rpc::BoxControlRequest::HoldBoxName(hold) =
            serde_json_lenient::from_str(&seen[2]).expect("the request is the wire type")
        else {
            panic!("the new name is held by the hold verb: {}", seen[2]);
        };
        assert_eq!(hold.name, "api");
        assert_eq!(hold.session_id, Some(id));
    }

    #[tokio::test]
    async fn an_attach_that_ends_with_the_session_gone_releases_its_held_name() {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let requests = fake_vm_host(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"name":"web","held":false}"#.to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        let id = minimald::test_harness::create_configured_box(
            &mut daemon,
            "web",
            project.path().to_str().unwrap(),
        )
        .await;

        release_held_name_after_attach(&ssh_sock, id, "web", None).await;
        assert!(
            requests.lock().unwrap().is_empty(),
            "a session still holding the name keeps its hold"
        );

        match daemon
            .call::<minimald_rpc::DestroySession>(&minimald_rpc::DestroySessionRequest {
                id,
                only_if_unfinalized: false,
            })
            .await
        {
            minimald_rpc::Errorable::Ok(_) => {}
            minimald_rpc::Errorable::Err { error } => panic!("the destroy failed: {error}"),
        }
        release_held_name_after_attach(&ssh_sock, id, "web", None).await;
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 1, "one release, one request");
        let minimald_rpc::BoxControlRequest::ReleaseBoxName(request) =
            serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type")
        else {
            panic!("a gone session's name is released by the release verb");
        };
        assert_eq!(request.name, "web");
        assert_eq!(
            request.session_id,
            Some(id),
            "the release names the session, so it frees only that session's hold"
        );
    }

    #[tokio::test]
    async fn an_attach_reholds_its_held_name_first() {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let requests = fake_vm_host(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"name":"web","held":false}"#.to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        let id = minimald::test_harness::create_configured_box(
            &mut daemon,
            "web",
            project.path().to_str().unwrap(),
        )
        .await;
        let record = attached_box_record(&ssh_sock, id)
            .await
            .expect("the lookup does not fail")
            .expect("the session's record is read");
        assert_eq!(record.name.as_deref(), Some("web"));
        assert_eq!(record.network, boxes::NetworkMode::HostNet);
        assert!(record.box_addresses.is_none());

        rehold_held_name_before_attach(paths::HostKind::Minvmd, &ssh_sock, id, None).await;
        assert!(
            requests.lock().unwrap().is_empty(),
            "no record read, no hold re-made"
        );

        rehold_held_name_before_attach(paths::HostKind::Minvmd, &ssh_sock, id, Some(&record)).await;
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 1, "one hold, one request");
            let minimald_rpc::BoxControlRequest::HoldBoxName(request) =
                serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type")
            else {
                panic!("the re-hold is carried by the hold verb");
            };
            assert_eq!(request.name, "web");
            assert_eq!(
                request.session_id,
                Some(id),
                "the re-hold names the session, so it frees only that session's hold"
            );
        }

        match daemon
            .call::<minimald_rpc::DestroySession>(&minimald_rpc::DestroySessionRequest {
                id,
                only_if_unfinalized: false,
            })
            .await
        {
            minimald_rpc::Errorable::Ok(_) => {}
            minimald_rpc::Errorable::Err { error } => panic!("the destroy failed: {error}"),
        }
        rehold_held_name_before_attach(paths::HostKind::Minvmd, &ssh_sock, id, Some(&record)).await;
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 3, "a hold, then its release");
        let minimald_rpc::BoxControlRequest::ReleaseBoxName(request) =
            serde_json_lenient::from_str(&seen[2]).expect("the request is the wire type")
        else {
            panic!("a gone session's re-hold is undone by the release verb");
        };
        assert_eq!(request.name, "web");
        assert_eq!(request.session_id, Some(id));
    }

    #[tokio::test]
    async fn an_attach_reholds_a_none_box_name_and_admits_no_egress() {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let (requests, residency) = fake_vm_host_with_residency(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"name":"web","held":false}"#.to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        let id = minimald::test_harness::create_configured_box(
            &mut daemon,
            "web",
            project.path().to_str().unwrap(),
        )
        .await;
        let mut record = attached_box_record(&ssh_sock, id)
            .await
            .expect("the lookup does not fail")
            .expect("the session's record is read");
        record.network = boxes::NetworkMode::NoNet;
        assert!(record.box_addresses.is_none());

        rehold_held_name_before_attach(paths::HostKind::Minvmd, &ssh_sock, id, Some(&record)).await;
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 1, "one hold, one request");
        let minimald_rpc::BoxControlRequest::HoldBoxName(request) =
            serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type")
        else {
            panic!("the re-hold is carried by the hold verb");
        };
        assert_eq!(request.name, "web");
        assert_eq!(request.session_id, Some(id));
        assert!(
            residency.lock().unwrap().is_empty(),
            "a `none` box has no egress to re-admit"
        );
    }

    /// A stand-in VM host daemon at `control_sock` that answers `host_ip`
    /// retires, and drops the first `unanswered` of them unanswered: their
    /// connection closes, so the exchange fails. Returns the count of
    /// retires it was sent.
    fn fake_vm_host_dropping_retires(
        control_sock: &std::path::Path,
        unanswered: u32,
    ) -> std::sync::Arc<std::sync::atomic::AtomicU32> {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::UnixListener::bind(control_sock).unwrap();
        let retires = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = std::sync::Arc::clone(&retires);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut lines = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                if lines.read_line(&mut line).await.is_err() {
                    continue;
                }
                let Ok(minimald_rpc::BoxControlRequest::RetireHostIpBox(retire)) =
                    serde_json_lenient::from_str(line.trim())
                else {
                    continue;
                };
                let attempt = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if attempt <= unanswered {
                    continue;
                }
                let answer =
                    serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::HostIpBox {
                        session_id: retire.session_id,
                        resident: false,
                    })
                    .unwrap();
                let mut writer = lines.into_inner();
                let _ = writer.write_all(format!("{answer}\n").as_bytes()).await;
            }
        });
        retires
    }

    #[tokio::test]
    async fn failed_host_ip_retire_is_retried() {
        let dir = tempfile::TempDir::new().unwrap();
        let control_sock = dir.path().join(minvmd::control::CONTROL_SOCK_FILE);
        let retires = fake_vm_host_dropping_retires(&control_sock, 2);

        let id = boxes::SessionId::nil();
        let residency = HostIpResidency {
            control_sock: control_sock.clone(),
            id,
            kept: false,
        };
        tokio::task::spawn_blocking(move || drop(residency))
            .await
            .unwrap();
        assert_eq!(
            retires.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "two failed retires, then the one that lands"
        );

        let gone = dir.path().join("gone.sock");
        let answered = tokio::task::spawn_blocking(move || {
            retire_host_ip_box_retrying(
                &gone,
                id,
                HostIpBoxEnd::Destroyed,
                std::time::Duration::from_millis(1),
                HOST_IP_RETIRE_DEADLINE,
            )
        })
        .await
        .unwrap();
        assert!(!answered, "no VM host daemon, no retire answered");
    }

    #[tokio::test]
    async fn failed_host_ip_retire_is_retried_on_destroy_and_after_attach() {
        let dir = tempfile::TempDir::new().unwrap();
        let control_sock = dir.path().join(minvmd::control::CONTROL_SOCK_FILE);
        let retires = fake_vm_host_dropping_retires(&control_sock, 1);
        let id = boxes::SessionId::nil();
        release_held_box_name(Some(control_sock), id, None, None).await;
        assert_eq!(
            retires.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the destroy's retire is sent again after the first is lost"
        );

        let dir = tempfile::TempDir::new().unwrap();
        let control_sock = dir.path().join(minvmd::control::CONTROL_SOCK_FILE);
        let retires = fake_vm_host_dropping_retires(&control_sock, 1);
        retire_host_ip_box_with_vm_host(Some(control_sock), id, HostIpBoxEnd::Destroyed).await;
        assert_eq!(retires.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failed_host_ip_retire_is_retried_within_one_deadline() {
        let dir = tempfile::TempDir::new().unwrap();
        let control_sock = dir.path().join(minvmd::control::CONTROL_SOCK_FILE);
        let listener = tokio::net::UnixListener::bind(&control_sock).unwrap();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = std::sync::Arc::clone(&accepted);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(stream);
            }
        });

        let deadline = std::time::Duration::from_millis(300);
        let started = std::time::Instant::now();
        let answered = tokio::task::spawn_blocking(move || {
            retire_host_ip_box_retrying(
                &control_sock,
                boxes::SessionId::nil(),
                HostIpBoxEnd::Destroyed,
                std::time::Duration::from_millis(1),
                deadline,
            )
        })
        .await
        .unwrap();
        let took = started.elapsed();
        assert!(!answered, "a hung VM host daemon answers no retire");
        assert!(
            took < std::time::Duration::from_secs(3),
            "the retire gave up at its deadline, not after each attempt's timeout: {took:?}"
        );
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the hung first attempt used the whole deadline"
        );
    }

    #[tokio::test]
    async fn resume_readmits_host_ip_box() {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let (_, residency) = fake_vm_host_with_residency(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"name":"web","held":true}"#.to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        let id = minimald::test_harness::create_configured_box(
            &mut daemon,
            "web",
            project.path().to_str().unwrap(),
        )
        .await;
        let record = attached_box_record(&ssh_sock, id)
            .await
            .expect("the lookup does not fail")
            .expect("the session's record is read");
        assert_eq!(record.network, boxes::NetworkMode::HostNet);

        resume_box_row(&ssh_sock, Some(&record))
            .await
            .expect("a host_ip box has no row to ask back");
        rehold_held_name_before_attach(paths::HostKind::Minvmd, &ssh_sock, id, Some(&record)).await;

        let residency = residency.lock().unwrap();
        assert!(
            matches!(
                residency.as_slice(),
                [minimald_rpc::BoxControlRequest::AdmitHostIpBox(admit)]
                    if admit.session_id == id && admit.egress == record.policy.egress
            ),
            "one admit for the resumed box, with its own rules: {residency:?}"
        );
    }

    #[tokio::test]
    async fn a_native_attach_reholds_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let requests = fake_vm_host(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"error":"the native daemon's control socket answers only the answerer verbs"}"#
                .to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        let id = minimald::test_harness::create_configured_box(
            &mut daemon,
            "web",
            project.path().to_str().unwrap(),
        )
        .await;
        let record = attached_box_record(&ssh_sock, id)
            .await
            .expect("the lookup does not fail")
            .expect("the session's record is read");
        assert_eq!(record.network, boxes::NetworkMode::HostNet);

        rehold_held_name_before_attach(paths::HostKind::Minimald, &ssh_sock, id, Some(&record))
            .await;
        assert!(
            requests.lock().unwrap().is_empty(),
            "the native daemon is asked for no hold"
        );
    }

    #[tokio::test]
    async fn a_gone_sessions_rehold_hands_the_name_back_to_its_new_holder() {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let (requests, residency) = fake_vm_host_with_residency(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"name":"web","held":true}"#.to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        let gone = minimald::test_harness::create_configured_box(
            &mut daemon,
            "web",
            project.path().to_str().unwrap(),
        )
        .await;
        let record = attached_box_record(&ssh_sock, gone)
            .await
            .expect("the lookup does not fail")
            .expect("the session's record is read");
        match daemon
            .call::<minimald_rpc::DestroySession>(&minimald_rpc::DestroySessionRequest {
                id: gone,
                only_if_unfinalized: false,
            })
            .await
        {
            minimald_rpc::Errorable::Ok(_) => {}
            minimald_rpc::Errorable::Err { error } => panic!("the destroy failed: {error}"),
        }
        let live = minimald::test_harness::create_configured_box(
            &mut daemon,
            "web",
            project.path().to_str().unwrap(),
        )
        .await;

        rehold_held_name_before_attach(paths::HostKind::Minvmd, &ssh_sock, gone, Some(&record))
            .await;
        let seen = requests.lock().unwrap();
        let holds: Vec<_> = seen
            .iter()
            .map(|line| {
                match serde_json_lenient::from_str::<minimald_rpc::BoxControlRequest>(line)
                    .expect("the request is the wire type")
                {
                    minimald_rpc::BoxControlRequest::HoldBoxName(request) => {
                        (request.name, request.session_id)
                    }
                    other => panic!("only holds are sent: {other:?}"),
                }
            })
            .collect();
        assert_eq!(
            holds,
            vec![
                ("web".to_string(), Some(gone)),
                ("web".to_string(), Some(live)),
            ],
            "the gone session's re-hold, then the name handed back to the live one"
        );
        let residency = residency.lock().unwrap();
        assert!(
            matches!(
                residency.as_slice(),
                [
                    minimald_rpc::BoxControlRequest::AdmitHostIpBox(admit),
                    minimald_rpc::BoxControlRequest::RetireHostIpBox(retire),
                ] if admit.session_id == gone && retire.session_id == gone
            ),
            "an admit for the gone session, then its retire: {residency:?}"
        );
    }

    #[test]
    fn a_failed_name_lookup_undoes_no_rehold() {
        let id = boxes::SessionId::nil();
        assert_eq!(rehold_undo(id, Ok(None)), Some((id, false)));
        assert_eq!(
            rehold_undo(id, Err(anyhow::anyhow!("no answer"))),
            None,
            "a lookup that failed releases nothing"
        );
    }

    #[tokio::test]
    async fn a_refused_rehold_is_not_undone() {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let requests = fake_vm_host(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"error":"unknown verb"}"#.to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        let id = minimald::test_harness::create_configured_box(
            &mut daemon,
            "web",
            project.path().to_str().unwrap(),
        )
        .await;
        let record = attached_box_record(&ssh_sock, id)
            .await
            .expect("the lookup does not fail")
            .expect("the session's record is read");
        match daemon
            .call::<minimald_rpc::DestroySession>(&minimald_rpc::DestroySessionRequest {
                id,
                only_if_unfinalized: false,
            })
            .await
        {
            minimald_rpc::Errorable::Ok(_) => {}
            minimald_rpc::Errorable::Err { error } => panic!("the destroy failed: {error}"),
        }

        rehold_held_name_before_attach(paths::HostKind::Minvmd, &ssh_sock, id, Some(&record)).await;
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 1, "the refused hold, and nothing after it");
        assert!(matches!(
            serde_json_lenient::from_str::<minimald_rpc::BoxControlRequest>(&seen[0])
                .expect("the request is the wire type"),
            minimald_rpc::BoxControlRequest::HoldBoxName(_)
        ));
    }

    #[tokio::test]
    async fn an_attach_that_ends_with_the_session_gone_withdraws_its_row() {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let requests = fake_vm_host(
            dir.path().join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.0"}"#.to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        let id = minimald::test_harness::create_configured_box(
            &mut daemon,
            "web",
            project.path().to_str().unwrap(),
        )
        .await;
        let handed = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
        };
        let row_id = minimald_rpc::BoxId::from_bytes([7; 16]);

        release_held_name_after_attach(&ssh_sock, id, "web", Some((handed, Some(row_id)))).await;
        assert!(
            requests.lock().unwrap().is_empty(),
            "a session still there keeps its row"
        );

        match daemon
            .call::<minimald_rpc::DestroySession>(&minimald_rpc::DestroySessionRequest {
                id,
                only_if_unfinalized: false,
            })
            .await
        {
            minimald_rpc::Errorable::Ok(_) => {}
            minimald_rpc::Errorable::Err { error } => panic!("the destroy failed: {error}"),
        }
        release_held_name_after_attach(&ssh_sock, id, "web", Some((handed, Some(row_id)))).await;
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 1, "one withdrawal, one request");
        let minimald_rpc::BoxControlRequest::Withdraw(request) =
            serde_json_lenient::from_str(&seen[0]).expect("the request is the wire type")
        else {
            panic!("a gone session's row is withdrawn by the withdraw verb");
        };
        assert_eq!(request.name, "web");
        assert_eq!(request.switch_address, handed.switch_address);
        assert_eq!(request.loopback_address, handed.loopback_address);
        assert_eq!(
            request.box_id,
            Some(row_id),
            "the id read before the attach is presented"
        );
    }

    #[tokio::test]
    async fn vm_backed_gates_key_on_the_host_kind_not_the_flag() {
        let flagless = GlobalArgs::default();
        assert!(
            !flagless.use_minvmd(),
            "no provider flag, no flag reading: the premise of the macOS shape"
        );
        let flagless_kind = if cfg!(target_os = "macos") {
            paths::HostKind::Minvmd
        } else {
            paths::HostKind::Minimald
        };
        assert_eq!(
            daemon_host_kind(&flagless),
            flagless_kind,
            "a flagless invocation is VM-backed exactly where minvmd is the \
             only backend"
        );
        let flagged = GlobalArgs {
            provider: Some(Provider::LocalMinvmd),
            ..Default::default()
        };
        assert!(
            flagged.use_minvmd(),
            "--provider local-minvmd is the flag's own reading"
        );
        assert_eq!(
            daemon_host_kind(&flagged),
            paths::HostKind::Minvmd,
            "--provider local-minvmd asks for the VM host by name"
        );

        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let requests = fake_vm_host(
            host_dir.join("control.sock"),
            r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.0"}"#.to_string(),
        )
        .await;
        let policy = boxes::BoxPolicy::default();
        let handed = register_box_for_activation(
            paths::HostKind::Minvmd,
            Some(dir.path()),
            NetworkMode::OwnIp,
            "web",
            &policy,
        )
        .await
        .expect("a minvmd-backed own-address box registers")
        .expect("the registration hands addresses back");
        assert_eq!(
            handed.addresses.switch_address,
            std::net::Ipv4Addr::new(100, 64, 0, 2)
        );
        assert!(
            register_box_for_activation(
                paths::HostKind::Minimald,
                Some(dir.path()),
                NetworkMode::OwnIp,
                "web",
                &policy,
            )
            .await
            .expect("the native kind registers nothing, and that is no failure")
            .is_none(),
            "the native backend hosts no box table to register on"
        );
        assert_eq!(
            requests.lock().unwrap().len(),
            1,
            "only the minvmd kind asked the VM host for a row"
        );

        assert_eq!(
            vm_host_control_sock(paths::HostKind::Minvmd, Some(dir.path())),
            Some(host_dir.join("control.sock")),
            "a minvmd-backed host's control socket sits beside its ssh socket"
        );
        assert!(
            vm_host_control_sock(paths::HostKind::Minimald, Some(dir.path())).is_none(),
            "the native backend has no control socket to withdraw through"
        );
        assert_eq!(
            hostname_proxy_vm(paths::HostKind::Minvmd),
            Some(client::vm_name()),
            "a minvmd-backed host names its VM on the start line"
        );
        assert_eq!(
            hostname_proxy_vm(paths::HostKind::Minimald),
            None,
            "the native backend hosts no VMs to name"
        );

        let state = tempfile::TempDir::new().unwrap();
        let vm_host_dir = client::resolve_host_dir(Some(state.path()), true).unwrap();
        std::fs::create_dir_all(&vm_host_dir).unwrap();
        let vm_state = minvmd::state::StateDir::new(vm_host_dir.clone()).unwrap();
        vm_state
            .write_state(&minvmd::state::State {
                lifecycle: minvmd::lifecycle::Lifecycle::Running,
                ..minvmd::state::State::stopped()
            })
            .unwrap();
        let _alive = vm_state.try_acquire_alive_lock().unwrap();
        let handed = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
        };
        let requests = fake_vm_host(
            vm_host_dir.join(minvmd::control::CONTROL_SOCK_FILE),
            r#"{"switch_address":"100.64.0.2","loopback_address":"127.0.64.0"}"#.to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        let ssh_sock =
            client::resolve_socket_path(Some(state.path()), flagless.use_minvmd()).unwrap();
        std::fs::create_dir_all(ssh_sock.parent().expect("the ssh socket has a parent")).unwrap();
        server.listen_on_uds(&ssh_sock).await;

        let project = tempfile::TempDir::new().unwrap();
        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            no_input: true,
            ..Default::default()
        };
        let args = ActivateArgs {
            name: Some("gate-web".to_string()),
            path: Some(project.path().to_str().unwrap().to_string()),
            network: Some(CliNetworkMode::OwnIp),
            skip_upload: true,
            no_loadouts: true,
            no_prompt: true,
            attach: false,
            ..bare_activate_args()
        };
        activate_box(&global, BoxCreate::session(args, false))
            .await
            .expect(
                "a flagless activation reaches a session on the backend its kind \
             resolves to",
            );

        assert_eq!(
            requests.lock().unwrap().len(),
            usize::from(flagless_kind == paths::HostKind::Minvmd),
            "the flagless activation asked the VM host for a row exactly when \
             its provider kind is minvmd"
        );
        let mut after = server.connect().await;
        let record = after
            .call::<minimald_rpc::GetSessionRecord>(&minimald_rpc::GetSessionRecordRequest::Name(
                "gate-web".to_string(),
            ))
            .await
            .record
            .expect("the flagless activation created the session");
        assert_eq!(
            record.box_addresses,
            (flagless_kind == paths::HostKind::Minvmd).then_some(handed),
            "the create carried the addresses the registration handed back, \
             or nothing when nothing was registered"
        );
    }

    #[tokio::test]
    async fn registration_failure_is_surfaced_at_session_start() {
        let state = tempfile::TempDir::new().unwrap();
        let host_dir = state.path().join("providers").join("local-minvmd0");
        let state_dir = minvmd::state::StateDir::new(host_dir.clone()).unwrap();
        state_dir
            .write_state(&minvmd::state::State {
                lifecycle: minvmd::lifecycle::Lifecycle::Running,
                ..minvmd::state::State::stopped()
            })
            .unwrap();
        // Held so the activation's autospawn sees a running VM host daemon and spawns nothing.
        let _alive = state_dir.try_acquire_alive_lock().unwrap();
        let requests = fake_vm_host(
            host_dir.join("control.sock"),
            r#"{"error":"the switch's address plan is exhausted; no box address remains"}"#
                .to_string(),
        )
        .await;
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&host_dir.join("ssh.sock")).await;

        let project = tempfile::TempDir::new().unwrap();
        let global = GlobalArgs {
            provider: Some(Provider::LocalMinvmd),
            minimal_dir: Some(state.path().to_path_buf()),
            config_dir: Some(state.path().join("config")),
            no_input: true,
            ..Default::default()
        };
        let args = ActivateArgs {
            name: Some("web".to_string()),
            path: Some(project.path().to_str().unwrap().to_string()),
            network: Some(CliNetworkMode::OwnIp),
            no_prompt: true,
            attach: false,
            ..bare_activate_args()
        };
        let error = activate_box(&global, BoxCreate::session(args, false))
            .await
            .expect_err("a refused registration ends the activation");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("registering the box with the VM host daemon failed"),
            "the error names what failed: {rendered}"
        );
        assert!(
            rendered.contains("address plan is exhausted"),
            "the error carries the daemon's cause: {rendered}"
        );
        assert_eq!(
            requests.lock().unwrap().len(),
            1,
            "the refusal answered exactly one registration"
        );

        let mut client = server.connect().await;
        let listed = client.call::<minimald_rpc::ListSessions>(&()).await;
        assert!(
            listed.sessions.is_empty(),
            "no session was created for the unregistered box"
        );
    }
}
