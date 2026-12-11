//! An own-address box's registration with the VM host daemon (T66,
//! NET-133, NET-138), shared by the `min` CLI and `min dash` so the two
//! front-ends register, hold, commit, withdraw and resume a box's host row
//! the same way: one control-socket exchange per verb, the registration's
//! lease held until the session is active, the creator's withdrawal on
//! every failure after the row exists, and the resume before an attach or
//! an exec. Prompts and rendering stay with the front-ends; every line this
//! module writes is a log line.

use std::path::{Path, PathBuf};

use anyhow::Context as _;

/// How long a box control request — a registration, or the withdrawal of
/// the row a registration bought — may take before this invocation gives
/// up on it. The control socket answers with map writes and an allocation,
/// so healthy is milliseconds; the bound exists so a hung VM host daemon
/// cannot hang the activation or destroy the user asked for.
pub const BOX_CONTROL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The VM host daemon could not be reached over its box control socket
/// (#1790): no host dir to find the socket in, a connect or an
/// exchange that failed, or no answer inside [`BOX_CONTROL_TIMEOUT`]. An
/// own-address box then has no host row, and under the in-force gate a box
/// with none reaches nothing, so the activation fails closed on it — `min`
/// exits 7 (provider/host unreachable, the architecture's exit codes), and
/// the dashboard shows the same message. A refusal the daemon answers is
/// never this: the host was reached.
#[derive(Debug)]
pub struct HostUnreachable(String);

impl HostUnreachable {
    /// `message`, with no cause beneath it: a deadline that passed.
    pub fn error(message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self(message.into()))
    }

    /// `message` over `cause`, the failure that left the host unreached;
    /// the chain reads as it did before the type carried it.
    pub fn over(cause: impl Into<anyhow::Error>, message: impl Into<String>) -> anyhow::Error {
        cause.into().context(Self(message.into()))
    }
}

impl std::fmt::Display for HostUnreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostUnreachable {}

/// The VM host daemon was reached and refused a box row request, with its
/// reason: for a resume, the reason the box cannot get its addresses back,
/// such as a VM that cannot reach the DNS service for box names. It
/// displays as the daemon's reason, word for word, so the person reads the
/// remedy the daemon names.
#[derive(Debug)]
pub struct HostRefusal(String);

impl HostRefusal {
    /// The daemon's refusal `reason`, as an error.
    pub fn error(reason: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self(reason.into()))
    }

    /// The daemon's reason, word for word.
    pub fn reason(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for HostRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostRefusal {}

/// The VM host daemon refused a registration for want of addresses: its
/// switch hand-out run, its loopback slice or the machine's zone answerer
/// has none left ([`minimald_rpc::is_address_capacity_refusal`]). The host
/// cannot hold one more box, so `min` exits 8 (insufficient resources, the
/// architecture's exit codes); every other refusal stays the unspecified
/// error.
#[derive(Debug)]
pub struct HostAddressesExhausted(String);

impl std::fmt::Display for HostAddressesExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostAddressesExhausted {}

/// The VM host daemon refused a registration because a live row already
/// holds the box's name, in some spelling (BOX-163). `held` is the spelling
/// the row holds. The activation reads the holder from the in-VM daemon and
/// ends with `min`'s held-name refusal, exit 2.
#[derive(Debug)]
pub struct NameAlreadyHeld {
    /// The name the live row holds, in its registered spelling.
    pub held: String,
    refusal: String,
}

impl NameAlreadyHeld {
    /// The opening and the close of the registry's refusal sentence,
    /// `a box named <held> already exists`.
    const OPENING: &'static str = "a box named ";
    const CLOSE: &'static str = " already exists";

    /// The held name a registration refusal names, or `None` when the
    /// refusal is any other one.
    #[must_use]
    pub fn held_in(error: &str) -> Option<String> {
        let rest = error.strip_prefix(Self::OPENING)?;
        let held = rest.strip_suffix(Self::CLOSE)?;
        (!held.is_empty() && !held.contains(char::is_whitespace)).then(|| held.to_string())
    }
}

impl std::fmt::Display for NameAlreadyHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.refusal)
    }
}

impl std::error::Error for NameAlreadyHeld {}

/// One control-socket exchange with the VM host daemon (T66): one JSON
/// line in — the verb's request — and one line out — the untagged reply
/// the verb is answered with.
///
/// The control socket lives beside the ssh socket in the minvmd
/// host dir — the dir the daemon connection resolves through.
/// A refusal (an exhausted address plan, a malformed declaration, a pair
/// that is not the row's) surfaces here as an error naming the reason; a
/// failed registration fails the activation it was for — the session does
/// not start with the box unregistered — while a failed withdrawal
/// degrades to a warning rather than failing the destroy it rides on.
pub async fn control_request_with_vm_host(
    sock_path: &Path,
    request: minimald_rpc::BoxControlRequest,
) -> anyhow::Result<minimald_rpc::BoxControlReply> {
    control_exchange_with_vm_host(sock_path, request)
        .await
        .map(|(reply, _stream)| reply)
}

/// [`control_request_with_vm_host`] that hands the connection back beside
/// the reply, for a verb whose connection outlives its one exchange — the
/// held registration's lease ([`BoxLease`]).
async fn control_exchange_with_vm_host(
    sock_path: &Path,
    request: minimald_rpc::BoxControlRequest,
) -> anyhow::Result<(minimald_rpc::BoxControlReply, tokio::net::UnixStream)> {
    use tokio::io::AsyncBufReadExt as _;
    use tokio::io::AsyncWriteExt as _;

    // A connect, a write, a read that fails, or a close with no answer is
    // the host unreached ([`HostUnreachable`]); a reply that does not parse
    // is a host that answered, and stays the unspecified error.
    let mut stream = tokio::net::UnixStream::connect(sock_path)
        .await
        .map_err(|error| {
            HostUnreachable::over(
                error,
                format!(
                    "connecting to the VM host daemon's box control socket at {}",
                    sock_path.display()
                ),
            )
        })?;
    let mut line =
        serde_json_lenient::to_string(&request).context("serializing the box control request")?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|error| HostUnreachable::over(error, "writing the box control request"))?;
    let mut reply = String::new();
    // The daemon writes nothing past its one reply line until the client
    // writes again, so the reader buffers nothing the connection still owes.
    tokio::io::BufReader::new(&mut stream)
        .read_line(&mut reply)
        .await
        .map_err(|error| HostUnreachable::over(error, "reading the box control reply"))?;
    if reply.trim().is_empty() {
        return Err(HostUnreachable::error(
            "the VM host daemon closed its control socket without answering the box control request",
        ));
    }
    let reply: minimald_rpc::BoxControlReply = serde_json_lenient::from_str(reply.trim())
        .with_context(|| {
            format!("the VM host daemon's box control reply did not parse: {reply}")
        })?;
    Ok((reply, stream))
}

/// A held registration's lease ([`minimald_rpc::RegisterBoxRequest::hold`]):
/// the connection the registration was answered on, kept open while the
/// activation runs. Dropping it uncommitted — an activation that fails, is
/// interrupted, or dies — closes the connection, and the VM host daemon
/// withdraws the row on that close, so a row whose activation never went
/// active does not hold its name until the daemon restarts. [`Self::commit`]
/// keeps the row once the session is active.
#[derive(Debug)]
pub struct BoxLease {
    stream: tokio::net::UnixStream,
}

impl BoxLease {
    /// Commit the lease: write the one commit line and close, so the row
    /// stays when the connection does. A commit that cannot be written is
    /// a daemon that already closed the lease — one that predates leases
    /// and answered one-shot, or one that went away — and is logged, not
    /// fatal: the session is already active.
    pub async fn commit(mut self) {
        use tokio::io::AsyncWriteExt as _;
        let line = format!("{}\n", minimald_rpc::REGISTRATION_COMMIT_LINE);
        match tokio::time::timeout(BOX_CONTROL_TIMEOUT, self.stream.write_all(line.as_bytes()))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::debug!(%error, "could not commit the box's registration lease");
            }
            Err(_) => tracing::debug!(
                "the box's registration lease commit did not complete in {BOX_CONTROL_TIMEOUT:?}"
            ),
        }
    }
}

/// Run `finalize` — the step that makes the session active — with the
/// registration's lease held across it, and commit the lease only when it
/// succeeds. A failure drops the lease uncommitted, so the VM host daemon
/// withdraws the row with the activation.
pub async fn finalize_holding_lease<T>(
    lease: Option<BoxLease>,
    finalize: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let finalized = finalize.await;
    if finalized.is_ok()
        && let Some(lease) = lease
    {
        lease.commit().await;
    }
    finalized
}

/// What a cleanup destroy did with a session whose finalize failed
/// (`DestroySessionRequest::only_if_unfinalized`, inbox#690).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupOutcome {
    /// The session was destroyed: nothing runs behind its row.
    Destroyed,
    /// The session finished activating first and was kept: it is live.
    Kept,
    /// The daemon did not say: the destroy failed, or the user stopped
    /// waiting while it was still in flight, so a box may be live.
    Unknown,
}

/// Settles a registration's lease once the cleanup destroy after a failed
/// finalize has answered, the lease having been held across both. A
/// destroyed session's lease is dropped uncommitted, and the VM host daemon
/// withdraws its row on the close. A kept session is live, and one whose
/// outcome is unknown may be, so their lease is committed and the row
/// stays: a row with no box behind it costs its addresses until the
/// session is destroyed, while a live box with no row has a name that does
/// not resolve and addresses the host may hand to another box. Returns
/// whether the row was kept.
pub async fn settle_lease_after_cleanup(lease: Option<BoxLease>, outcome: CleanupOutcome) -> bool {
    match outcome {
        CleanupOutcome::Destroyed => {
            drop(lease);
            false
        }
        CleanupOutcome::Kept | CleanupOutcome::Unknown => {
            if let Some(lease) = lease {
                lease.commit().await;
            }
            true
        }
    }
}

/// What a successful registration with the VM host daemon hands the
/// activating client back (T66, NET-133): the addresses the create request
/// carries, and the box's own id when the daemon's reply named one — the
/// id the host minted for this creation, which the published row holds and
/// its attachment carries. This is the client's record of that id; the
/// client never sends one. A reply that carries no id — from a daemon that
/// predates ids — is still a successful registration: the client simply
/// records no id, and the row and its attachment name the box host-side as
/// ever.
#[derive(Debug)]
pub struct RegisteredWithVmHost {
    /// The addresses the create request carries, so the in-VM daemon
    /// attaches with the handed switch address instead of drawing its own.
    /// Unspecified (`0.0.0.0`) for a `host_ip` box, which the host hands no
    /// address ([`Self::host_ip`]): read them through
    /// [`Self::row_addresses`].
    pub addresses: boxes::BoxAddresses,
    /// Whether the registration is a `host_ip` box's (BEP-082): the host
    /// minted its id and allocated no address, so it has no row. Its lease
    /// holds the registration name instead.
    pub host_ip: bool,
    /// The box's own id the reply returned — 32 hex digits on the wire,
    /// the one spelling the row, the attachment and a diagnostic all name
    /// it by — or `None` when the answering daemon predates ids.
    pub box_id: Option<minimald_rpc::BoxId>,
    /// The task addresses filed with the box (NET-138), which the create
    /// request carries so the package builds the box asks for attach at them
    /// instead of drawing; empty from a daemon that predates them.
    pub task_addresses: Vec<std::net::Ipv4Addr>,
    /// The registration's lease, held until the session is active and
    /// committed then. A `host_ip` registration's lease holds its name.
    /// `None` from a daemon that predates ids, which predates leases too
    /// and answered one-shot.
    pub lease: Option<BoxLease>,
}

impl RegisteredWithVmHost {
    /// The addresses of the box's row, or `None` for a `host_ip` box, which
    /// has no row.
    #[must_use]
    pub fn row_addresses(&self) -> Option<boxes::BoxAddresses> {
        (!self.host_ip).then_some(self.addresses)
    }
}

/// The refusal when the VM host daemon answers a `host_ip` registration
/// with an address row: that daemon is older than `host_ip` registration.
/// An older daemon takes the unheld path and publishes a row under the
/// box's name, and nothing here withdraws it, so the text says it may
/// remain. A VM restart starts a fresh VM host daemon with no rows.
const HOST_IP_REGISTRATION_UNSUPPORTED: &str = "the VM host daemon is older than this min, so \
     it cannot start a --network host_ip box with a credentialed upstream. It may keep a box \
     address under this box's name until the VM restarts. Run `min host stop <host>` and \
     `min ls` to restart the VM with the matching VM host daemon (with the same --vm or --provider flags, \
     if you use them)";

/// Registers an own-address box with the VM host daemon over its control
/// socket (T66), returning what it handed back.
pub async fn register_box_with_vm_host(
    sock_path: &Path,
    request: minimald_rpc::RegisterBoxRequest,
) -> anyhow::Result<RegisteredWithVmHost> {
    let host_ip = request.host_ip;
    let (reply, stream) = control_exchange_with_vm_host(
        sock_path,
        minimald_rpc::BoxControlRequest::Register(request),
    )
    .await?;
    match reply {
        // An older daemon answers a `host_ip` request as an own-address
        // registration: it allocated an address row and minted no box id
        // for the `host_ip` box. That registration is refused here, never
        // recorded as an own-address box.
        minimald_rpc::BoxControlReply::Registered(_)
        | minimald_rpc::BoxControlReply::Addresses(_)
            if host_ip =>
        {
            Err(anyhow::anyhow!(HOST_IP_REGISTRATION_UNSUPPORTED))
        }
        // The answer a daemon this build boots beside sends: the addresses
        // beside the id the published row holds, on the connection a held
        // registration keeps as its lease.
        minimald_rpc::BoxControlReply::Registered(web) => Ok(RegisteredWithVmHost {
            addresses: boxes::BoxAddresses {
                switch_address: web.switch_address,
                loopback_address: web.loopback_address,
            },
            host_ip: false,
            box_id: Some(web.box_id),
            task_addresses: web.task_addresses,
            lease: Some(BoxLease { stream }),
        }),
        // A `host_ip` registration's answer (BEP-082): the box's id and no
        // address, on the connection a held registration keeps as the
        // name's lease.
        minimald_rpc::BoxControlReply::BoxIdMinted { minted_box_id } if host_ip => {
            Ok(RegisteredWithVmHost {
                addresses: boxes::BoxAddresses {
                    switch_address: std::net::Ipv4Addr::UNSPECIFIED,
                    loopback_address: std::net::Ipv4Addr::UNSPECIFIED,
                },
                host_ip: true,
                box_id: Some(minted_box_id),
                task_addresses: Vec::new(),
                lease: Some(BoxLease { stream }),
            })
        }
        // A daemon that predates ids answers with the bare pair the
        // registration has always been answered with.
        minimald_rpc::BoxControlReply::Addresses(addresses) => Ok(RegisteredWithVmHost {
            addresses,
            host_ip: false,
            box_id: None,
            task_addresses: Vec::new(),
            lease: None,
        }),
        minimald_rpc::BoxControlReply::Error { error } => {
            let refusal = format!("the VM host daemon refused the box registration: {error}");
            if minimald_rpc::is_address_capacity_refusal(&error) {
                return Err(HostAddressesExhausted(refusal).into());
            }
            if let Some(held) = NameAlreadyHeld::held_in(&error) {
                return Err(NameAlreadyHeld { held, refusal }.into());
            }
            Err(anyhow::anyhow!(refusal))
        }
        // The reply shapes are disjoint, so this arm is a daemon speaking
        // another verb's answer to a register — not an address pair either
        // way, so the registration did not happen.
        minimald_rpc::BoxControlReply::Status(status) => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with its \
                 answerer status {status:?}; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::Row(row) => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with the box \
                 row {row:?}; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::NoRow { name, .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with the no-row \
                 marker for {name:?}; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::RowStanding { switch_address, .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with the row-standing \
                 read for {switch_address}; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::ProxyListening { .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with the proxy-listening \
                 read; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::ProxyPorts { .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with the hostname proxy's \
                 ports; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::HostIpBox { .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with the reply to another \
                 request; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::BoxIdMinted { .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with a minted box id; \
                 the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::Audited { .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with an audit report's \
                 answer; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::NameHeld { name, .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with the name-hold \
                 marker for {name:?}; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::PortRecorded { port, .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with the port \
                 report {port}; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::AnswererRelease { .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with an \
                 answerer release reply; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::BuildGrantOpened(_)
        | minimald_rpc::BoxControlReply::NoBuildGrant { .. }
        | minimald_rpc::BoxControlReply::BuildTable { .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with a build grant's \
                 reply; the registration did not happen"
            )
        }
        minimald_rpc::BoxControlReply::RunRevoked { .. } => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with an ended run's \
                 reply; the registration did not happen"
            )
        }
        other @ (minimald_rpc::BoxControlReply::AsksSubscribed { .. }
        | minimald_rpc::BoxControlReply::PendingAskOffer(_)
        | minimald_rpc::BoxControlReply::PendingAskDismissed { .. }
        | minimald_rpc::BoxControlReply::AskAnswerRecorded { .. }
        | minimald_rpc::BoxControlReply::AskAdmit(_)
        | minimald_rpc::BoxControlReply::AskAlreadyEnded { .. }) => {
            anyhow::bail!(
                "the VM host daemon answered the box registration with an ask \
                 verb's reply {other:?}; the registration did not happen"
            )
        }
    }
}

/// Withdraws the box's host row (T66) when the session that registered it
/// is gone — destroyed, or an activation that failed after registering:
/// the row has no holder left, so its creator presents the pair the
/// registration handed back and the daemon stops the pair's addresses
/// admitting anything.
///
/// Always quiet when it owes nothing: a session that registered no box — a
/// native host, a host-ip box sharing the node's own row, a refused
/// registration — withdraws nothing and says nothing. A `host_ip` box that
/// registered (BEP-082) has no row, but its creator passes the id the
/// registration handed back, and the withdrawal removes its registration
/// name. It never releases a held `host_ip` name: an activation that failed holds
/// none (the hold is made only once the session is active), and the name
/// may be a live session's — a refused held name is exactly that — so
/// only the destroy of the session that held it releases it. A withdrawal
/// that cannot be made — no control socket, a daemon that predates the
/// verb and refuses the line, the deadline — leaves the row published and
/// warns rather than failing the destroy or the activation error it rides
/// on; the daemon restarting between registration and withdrawal answers
/// the withdrawal as already gone, which is the goal state either way.
/// `box_id` is the id the registration handed back beside the pair, where
/// the caller still holds it — an activation failing after it registered,
/// or a destroy reading it off the session record — so the withdrawal
/// removes only that box. It also proves a session renamed since its
/// registration, whose row the host keeps under the old name (#1116).
pub async fn withdraw_box_row(
    control_sock: Option<PathBuf>,
    name: Option<&str>,
    box_addresses: Option<boxes::BoxAddresses>,
    box_id: Option<minimald_rpc::BoxId>,
) {
    let Some(name) = name else { return };
    // A `host_ip` registration has no address pair, only the id it handed
    // back (BEP-082). Its creator withdraws the registration name with the
    // unspecified pair and that id, so a later box under the name takes a
    // fresh id. With neither, there is nothing to withdraw.
    let addresses = match (box_addresses, box_id) {
        (Some(addresses), _) => addresses,
        (None, Some(_)) => boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::UNSPECIFIED,
            loopback_address: std::net::Ipv4Addr::UNSPECIFIED,
        },
        (None, None) => return,
    };
    let Some(sock_path) = control_sock else {
        tracing::warn!(
            box = %name,
            "cannot resolve the VM host daemon's control socket; the box's \
             host row stays published until the daemon next restarts"
        );
        return;
    };
    // The exchange itself is the client library's, shared with the
    // dashboard's destroy and the after-attach release; it blocks, so it
    // runs off the runtime under this side's own deadline.
    let box_name = name.to_string();
    let withdrawn = tokio::time::timeout(
        BOX_CONTROL_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            crate::attach::withdraw_box_row_at(&sock_path, &box_name, addresses, box_id)
        }),
    )
    .await;
    if withdrawn.is_err() {
        tracing::warn!(
            after = ?BOX_CONTROL_TIMEOUT,
            box = %name,
            "the VM host daemon did not answer the box row withdrawal in \
             time; the row stays published"
        );
    }
}

/// Asks the VM host daemon beside `sock` for the session's box row back
/// before an attach or an exec runs in the box (NET-138): the box's host
/// may have ended and stayed down past the daemon's detach grace, or the
/// daemon may have restarted under the session, and the in-VM daemon
/// relaunches a box's host only while the host's row stands for it. The
/// creator — this client, presenting the name and the pair `record`
/// carries — is the one side that may ask; the daemon reinstates the row
/// from its own record of the registration. Best-effort, bounded by
/// [`BOX_CONTROL_TIMEOUT`], and silent for a session with no box row (a
/// native host, a `host_ip` or `none` box).
///
/// # Errors
///
/// [`HostUnreachable`] when the VM host daemon cannot be reached — the
/// control socket cannot be connected to or exchanged with: the box's row
/// cannot be asked back, so the attach or the exec fails closed.
/// [`HostRefusal`] when the daemon refuses to give the box an address: the
/// attach or the exec fails with the daemon's reason, which names the
/// remedy, for example `min finalize-install --show` when the VM cannot
/// reach the DNS service for box names. Without it, the attach goes on and
/// the in-VM daemon refuses the launch with a text that hides the cause.
/// The daemon's other refusals, and the refusal of a daemon that predates
/// the resume, stay a warn line, and the attach or the exec goes on. A daemon that
/// answers nothing within [`BOX_CONTROL_TIMEOUT`] stays a warn line
/// (NET-138): this is a session that already exists, and the in-VM daemon's
/// own row check before it relaunches the box's host is the gate that fails
/// closed. Exit 7 stays with the registration a create makes.
pub async fn resume_box_row(sock: &Path, record: Option<&boxes::Record>) -> anyhow::Result<()> {
    let Some(control_sock) = control_sock_beside(sock) else {
        return Ok(());
    };
    let Some((name, addresses, box_id)) = record
        .and_then(|record| Some((record.name.clone()?, record.box_addresses?, record.box_id)))
    else {
        return Ok(());
    };
    let box_name = name.clone();
    // The id the registration handed back finds the box's creation on the
    // host whatever the session is named now (NET-138).
    let resumed = tokio::time::timeout(
        BOX_CONTROL_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            crate::attach::resume_box_row_at(&control_sock, &box_name, addresses, box_id)
        }),
    )
    .await;
    match resumed {
        Ok(Ok(Ok(_))) => Ok(()),
        // The daemon's reason is a whole sentence that names the remedy, so
        // the context adds only the box it is about.
        Ok(Ok(Err(error))) if error.downcast_ref::<HostRefusal>().is_some() => {
            Err(error.context(format!("box {name}")))
        }
        Ok(Ok(Err(error))) => Err(error.context(format!(
            "asking the VM host daemon for box {name}'s host row back failed"
        ))),
        Ok(Err(join)) => Err(anyhow::Error::new(join).context("the box row resume did not run")),
        // A slow daemon is not an unreachable one (NET-138): the row may well
        // stand, and the in-VM daemon's own row check before it relaunches
        // the box's host is the gate that fails closed, so the attach or
        // the exec goes on.
        Err(_) => {
            tracing::warn!(
                box = %name,
                after = ?BOX_CONTROL_TIMEOUT,
                "the VM host daemon did not answer the box row resume in time; \
                 going on, and the box's host relaunches only while its row stands"
            );
            Ok(())
        }
    }
}

/// What asking the VM host daemon for a box's row back gave, after the
/// in-VM daemon refused an attach because the row was withdrawn (NET-138,
/// [`minimald_rpc::ATTACH_ROW_ENDED_EXIT_STATUS`]):
/// [`resume_box_row_after_row_ended`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowEndedResume {
    /// There is no row to ask back: the host is not VM-backed, or the
    /// session's record names no box row.
    NothingToResume,
    /// The VM host daemon answered with the box's row, which it reinstated
    /// from its own record of the box's creation under the same box id, or
    /// which stands. The attach can run again.
    Back,
    /// A running box holds the box's name now, in the spelling `held`:
    /// the box's creation gave up its name while it had no row
    /// (BOX-004), and the host does not put two running boxes under one
    /// name.
    NameHeld {
        /// The name in the spelling the running box holds it.
        held: String,
    },
    /// The row did not come back for another reason, as a log clause.
    NotBack(String),
}

/// The words minvmd's refusal starts and ends with when a running box holds
/// the name the request asked for (`AllocationError::NameAlreadyHeld` in
/// `crates/minvmd/src/box_registry.rs`); the held name is between them.
/// This copies minvmd's literal, because minvmd's text is not in a crate
/// that this one shares. A test reads minvmd's source and fails when the
/// two drift apart.
pub const NAME_HELD_REFUSAL: (&str, &str) = ("a box named ", " already exists");

/// How long the resume after a row-ended attach may take
/// ([`resume_box_row_after_row_ended`]). A row that was just withdrawn
/// can still have its revocation in flight, and the VM host daemon waits
/// up to 5 s for it before it reinstates the row (`REVOCATION_WAIT` in
/// `crates/minvmd/src/box_registry.rs`). This bound is twice that wait, so
/// the client does not give up on a row the host is bringing back. A test
/// reads minvmd's source and fails when the wait grows past half of it.
pub const ROW_ENDED_RESUME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Asks the VM host daemon beside `sock` for the session's box row back
/// once more, after the in-VM daemon refused an interactive attach because
/// the row was withdrawn (NET-138). The resume before the attach can find
/// the row standing near the end of its detach grace, and the host can
/// withdraw it before the in-VM daemon reads it. This resume then finds the
/// box's creation dormant and reinstates its row from the host's own record
/// of that creation, under the same box id and at the same addresses, so
/// the record the client holds stays right, and no second creation is made
/// that would hold addresses of its own. Bounded by
/// [`ROW_ENDED_RESUME_TIMEOUT`].
///
/// # Errors
///
/// [`HostUnreachable`] when the VM host daemon cannot be reached, and
/// [`HostRefusal`] when it refuses to give the box an address, as for the
/// resume before an attach ([`resume_box_row`]).
pub async fn resume_box_row_after_row_ended(
    sock: &Path,
    record: Option<&boxes::Record>,
) -> anyhow::Result<RowEndedResume> {
    let Some(control_sock) = control_sock_beside(sock) else {
        return Ok(RowEndedResume::NothingToResume);
    };
    let Some((name, addresses, box_id)) = record
        .and_then(|record| Some((record.name.clone()?, record.box_addresses?, record.box_id)))
    else {
        return Ok(RowEndedResume::NothingToResume);
    };
    let box_name = name.clone();
    let answer = tokio::time::timeout(
        ROW_ENDED_RESUME_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            // One second past the caller's own deadline, so that deadline
            // is the one that answers.
            crate::attach::resume_box_row_answer(
                &control_sock,
                &box_name,
                addresses,
                box_id,
                ROW_ENDED_RESUME_TIMEOUT + std::time::Duration::from_secs(1),
            )
        }),
    )
    .await;
    let answer = match answer {
        Ok(Ok(Ok(answer))) => answer,
        Ok(Ok(Err(error))) if error.downcast_ref::<HostRefusal>().is_some() => {
            return Err(error.context(format!("box {name}")));
        }
        Ok(Ok(Err(error))) => return Err(error),
        Ok(Err(join)) => {
            return Err(anyhow::Error::new(join).context("the box row resume did not run"));
        }
        Err(_) => {
            return Ok(RowEndedResume::NotBack(format!(
                "the VM host daemon did not answer the resume in {ROW_ENDED_RESUME_TIMEOUT:?}"
            )));
        }
    };
    Ok(match answer {
        Ok(()) => {
            tracing::info!(
                box = %name,
                "the box's host row is back after its attach found it withdrawn"
            );
            RowEndedResume::Back
        }
        Err(crate::attach::RowNotResumed::Refused(error)) => {
            let (lead, tail) = NAME_HELD_REFUSAL;
            match error
                .strip_prefix(lead)
                .and_then(|rest| rest.strip_suffix(tail))
            {
                Some(held) => RowEndedResume::NameHeld {
                    held: held.to_string(),
                },
                None => RowEndedResume::NotBack(format!("the daemon refused it: {error}")),
            }
        }
        Err(crate::attach::RowNotResumed::Failed(failure)) => RowEndedResume::NotBack(failure),
    })
}

/// Whether the session's box row is gone from the VM host daemon beside
/// `sock`, read after an interactive attach ended with
/// [`minimald_rpc::ATTACH_ROW_ENDED_EXIT_STATUS`] (NET-138). The in-VM
/// daemon refuses an attach with that status only once the host holds no
/// row for the box, and a box's shell can exit with the same status by
/// itself while its row stands. So `true` only when the host holds no row
/// of this box's own ([`crate::attach::box_row_stands_at`]). `false` for a
/// host that is not VM-backed, a record that names no box row, a row that
/// stands, and an answer that says neither, which the caller reads as the
/// shell's own status. Bounded by [`BOX_CONTROL_TIMEOUT`]; a read that
/// does not finish in time, or that cannot reach the VM host daemon, is
/// `false` too.
///
/// # Errors
///
/// When the blocking row read cannot run.
pub async fn box_row_withdrawn(
    sock: &Path,
    record: Option<&boxes::Record>,
) -> anyhow::Result<bool> {
    let Some(control_sock) = control_sock_beside(sock).filter(|control| control.exists()) else {
        return Ok(false);
    };
    let Some((name, addresses, box_id)) = record
        .and_then(|record| Some((record.name.clone()?, record.box_addresses?, record.box_id)))
    else {
        return Ok(false);
    };
    let box_name = name.clone();
    let read = tokio::time::timeout(
        BOX_CONTROL_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            crate::attach::box_row_stands_at(&control_sock, &box_name, addresses, box_id)
        }),
    )
    .await;
    match read {
        Ok(Ok(Ok(stands))) => Ok(stands == Some(false)),
        Ok(Ok(Err(error))) => {
            tracing::warn!(
                box = %name,
                error = %format!("{error:#}"),
                "the row read did not reach the VM host daemon; \
                 the attach's exit status passes through unchecked"
            );
            Ok(false)
        }
        Ok(Err(join)) => Err(anyhow::Error::new(join).context("the box row read did not run")),
        Err(_) => {
            tracing::warn!(
                box = %name,
                "the VM host daemon did not answer the row read in {BOX_CONTROL_TIMEOUT:?}; \
                 the attach's exit status passes through unchecked"
            );
            Ok(false)
        }
    }
}

/// Registers this activation's box with the VM host daemon, when the daemon
/// this invocation talks to is minvmd-backed (T66), returning what it handed
/// back — `Ok(None)` when there is nothing to register.
///
/// The box this activation creates is registerable only when the daemon
/// connection resolves through minvmd — `kind`, the CLI's host kind, never
/// `use_minvmd()`: the flag is how Linux asks for the VM host, and macOS
/// reaches it with no flag at all, so keying on the flag would leave a macOS
/// box with no row and its declared egress applied nowhere — and only when
/// it is an own-address box: a `host_ip` box shares the node's own row in
/// the host table, and a `none` box has no switch address at all — both
/// register nothing and attach exactly as they always have. A `host_ip`
/// box's name is held in the zone instead (best-effort, NODATA rather than
/// NXDOMAIN), but only once its session is active.
///
/// One `host_ip` box registers (BEP-082): one whose spec declares a
/// credentialed upstream. The host mints its id and allocates no address,
/// so the registration carries an id and no row
/// ([`RegisteredWithVmHost::host_ip`]). The proxy serves the box's grants
/// under that id. A `host_ip` box that declares no upstream needs no id and
/// registers nothing.
///
/// The box's own id comes back with it (NET-133): the request carries no
/// id, the host mints one for this creation, and the reply returns the id
/// the published row holds, which the client records — so the CLI, the row
/// and the attachment all carry the one id per box: the id a delivered
/// connection is attributed by. Every registration is a new creation with a
/// new id, the autospawn retry's re-registration included. A daemon that
/// predates ids answers with the bare pair; that registration succeeded
/// too, and the client records no id.
///
/// A registration that cannot be made — an unresolvable host dir, a
/// refusal, the deadline — fails the activation with its cause rather than
/// degrading to a warning: a box that went on to create unregistered would
/// run with no host-side row holding it (NET-138), its frames unattributed
/// and its declared egress decided by no row the host gate (NET-081) reads,
/// so the session does not start half-admitted. The error is the one line
/// session start owes this failure.
///
/// `name` is the name the daemon will give the box (BOX-163): the one the
/// person typed, else the spec's. The client mints none. A registration
/// under a name a live row holds is refused with [`NameAlreadyHeld`],
/// which carries the spelling the row holds. The caller turns it into the
/// held-name refusal that names the holder and exits 2. Nothing
/// re-registers the box under another name.
pub async fn register_box_for_activation(
    kind: paths::HostKind,
    minimal_dir: Option<&Path>,
    network: boxes::NetworkMode,
    name: &str,
    policy: &boxes::BoxPolicy,
) -> anyhow::Result<Option<RegisteredWithVmHost>> {
    if kind != paths::HostKind::Minvmd {
        return Ok(None);
    }
    let host_ip = match network {
        boxes::NetworkMode::OwnIp => false,
        boxes::NetworkMode::HostNet if policy.credentialed_upstream.is_some() => true,
        _ => return Ok(None),
    };
    // The control socket sits beside the ssh socket in the host dir the
    // daemon connection resolves through, so the client finds both by the
    // same rule — named VMs included, since the resolution reads the same
    // process-global VM name.
    let ssh_sock = crate::resolve_socket_path(minimal_dir, true).map_err(|error| {
        HostUnreachable::over(
            error,
            "resolving the VM host provider dir to register the box's host row",
        )
    })?;
    let sock_path = control_sock_beside(&ssh_sock)
        .ok_or_else(|| HostUnreachable::error("no provider dir resolved for the ssh socket"))?;
    register_box_at(&sock_path, name, policy, host_ip)
        .await
        .map(Some)
}

/// Registers an own-address box under `name` with the VM host daemon whose
/// control socket a dashboard reached the daemon beside (T66): the
/// dashboard's half of [`register_box_for_activation`], keyed on the
/// host kind of the socket it already holds ([`vm_host_control_sock`]).
/// A native host keeps its own allocator — the `control.sock` beside its
/// ssh socket is its answerer door, which refuses a registration — and a
/// box that is not own-address has no row to register: both answer
/// `Ok(None)`, and the create goes ahead as it always has.
pub async fn register_box_beside(
    ssh_sock: &Path,
    network: boxes::NetworkMode,
    name: &str,
    policy: &boxes::BoxPolicy,
) -> anyhow::Result<Option<RegisteredWithVmHost>> {
    if network != boxes::NetworkMode::OwnIp {
        return Ok(None);
    }
    let Some(sock_path) = vm_host_control_sock(ssh_sock) else {
        return Ok(None);
    };
    register_box_at(&sock_path, name, policy, false)
        .await
        .map(Some)
}

/// The VM host daemon's control socket beside `ssh_sock`, when `ssh_sock`
/// is a VM host's — its host dir, or the default VM's dir a named VM
/// nests in, is a `local-minvmd<N>` dir — and the socket exists. Keyed on
/// the host kind, as the CLI keys its registration: a native minimald
/// binds its answerer door under the same file name in its own
/// `local-minimald<N>` dir, so the socket's existence alone cannot tell the
/// two apart.
pub fn vm_host_control_sock(ssh_sock: &Path) -> Option<PathBuf> {
    let minvmd = format!("local-{}", paths::HostKind::Minvmd.tag());
    let is_minvmd_dir = |dir: &Path| {
        dir.file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix(minvmd.as_str()))
            .is_some_and(|instance| {
                !instance.is_empty() && instance.bytes().all(|b| b.is_ascii_digit())
            })
    };
    let dir = ssh_sock.parent()?;
    if !(is_minvmd_dir(dir) || dir.parent().is_some_and(is_minvmd_dir)) {
        return None;
    }
    control_sock_beside(ssh_sock).filter(|sock| sock.exists())
}

/// The control socket beside an ssh socket a client already resolved (T66's
/// rule, one definition for every caller): the VM host daemon serves both
/// from the same host dir.
pub fn control_sock_beside(ssh_sock: &Path) -> Option<PathBuf> {
    ssh_sock
        .parent()
        .map(|dir| dir.join(crate::attach::VM_HOST_CONTROL_SOCK_FILE))
}

/// The registration exchange both front-ends make, on the control socket
/// `sock_path`: the box's declaration in, held as a lease, bounded by
/// [`BOX_CONTROL_TIMEOUT`], with the failure the activation ends with.
/// `host_ip` registers a `host_ip` box: the host mints its id and hands it
/// no address, so it asks for no task address. Its lease holds the name.
async fn register_box_at(
    sock_path: &Path,
    name: &str,
    policy: &boxes::BoxPolicy,
    host_ip: bool,
) -> anyhow::Result<RegisteredWithVmHost> {
    // The declaration, as this activation expanded it: the ingress rules
    // reduced to the external ports they admit — the shape the host row
    // holds — and the egress policy verbatim. No box id: the host mints
    // one for this creation (NET-133).
    let request = minimald_rpc::RegisterBoxRequest {
        name: name.to_string(),
        ingress_ports: policy
            .ingress
            .as_ref()
            .map(|ingress| {
                ingress
                    .port_mappings
                    .iter()
                    .map(|mapping| mapping.external_port)
                    .collect()
            })
            .unwrap_or_default(),
        egress: policy.egress.clone(),
        credentialed_upstream: policy.credentialed_upstream.clone(),
        // The dynamic-ingress grant (NET-045, NET-138), from the same
        // create inputs the session record holds: the stance and the range
        // the host-side row holds every runtime port report against — the
        // half of the grant the host decides by, never something the guest
        // could bring with its report. Absent fields carry the deny
        // default the host's row fills in: nothing is permitted.
        dynamic_ingress: policy
            .ingress
            .as_ref()
            .and_then(|ingress| ingress.dynamic_ingress),
        dynamic_allowed_range: policy
            .ingress
            .as_ref()
            .and_then(|ingress| ingress.dynamic_allowed_range),
        // The row is held as a lease until the session is active: an
        // activation that dies before then — an interrupt, a crash, a
        // withdrawal that never lands — leaves no row holding its name. A
        // `host_ip` registration has no row, and its lease holds its name
        // the same way.
        hold: true,
        // The task addresses the package builds the box asks for attach at,
        // filed with the box so the in-VM daemon draws nothing (NET-138).
        task_slots: if host_ip {
            0
        } else {
            minimald_rpc::TASK_SLOTS_PER_BOX
        },
        host_ip,
        stays_detached: false,
    };
    let registration = tokio::time::timeout(
        BOX_CONTROL_TIMEOUT,
        register_box_with_vm_host(sock_path, request),
    )
    .await;
    match registration {
        Ok(Ok(web)) if web.host_ip => {
            tracing::info!(
                box = %name,
                box_id = %web
                    .box_id
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
                network = "host_ip",
                switch_address_allocated = false,
                "registered the host_ip box with the VM host daemon; it has a box id and \
                 no address"
            );
            Ok(web)
        }
        Ok(Ok(web)) => {
            tracing::info!(
                box = %name,
                box_id = %web
                    .box_id
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
                network = "own_ip",
                switch_address_allocated = true,
                switch_address = %web.addresses.switch_address,
                loopback_address = %web.addresses.loopback_address,
                "registered the box with the VM host daemon; its addresses are \
                 the host table's to decide by"
            );
            // Task addresses are best-effort (NET-138): a nearly full
            // hand-out run registers the box with fewer, down to none.
            if web.task_addresses.len() < usize::from(minimald_rpc::TASK_SLOTS_PER_BOX) {
                tracing::warn!(
                    box = %name,
                    "the VM host registered {} of {} task addresses for this box: its \
                     address run is nearly full, so at most {} processes of the package \
                     builds it asks for may be attached at once",
                    web.task_addresses.len(),
                    minimald_rpc::TASK_SLOTS_PER_BOX,
                    web.task_addresses.len(),
                );
            }
            Ok(web)
        }
        Ok(Err(error)) => Err(error.context(
            "registering the box with the VM host daemon failed; the session \
             does not start with the box unregistered",
        )),
        Err(_) => Err(HostUnreachable::error(format!(
            "the VM host daemon did not answer the box registration in \
             {BOX_CONTROL_TIMEOUT:?}; the session does not start with the box \
             unregistered"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dashboard finds the VM host daemon's control socket by the
    /// host kind of the ssh socket it holds: a `local-minvmd<N>` dir,
    /// default or named VM, has one; a native `local-minimald<N>` dir's
    /// `control.sock` is the answerer door and never reads as one.
    #[test]
    fn vm_host_control_sock_keys_on_the_host_kind() {
        let dir = tempfile::TempDir::new().unwrap();
        let providers = dir.path().join("providers");
        let at = |rel: &str| {
            let host_dir = providers.join(rel);
            std::fs::create_dir_all(&host_dir).unwrap();
            std::fs::write(host_dir.join(crate::attach::VM_HOST_CONTROL_SOCK_FILE), "").unwrap();
            host_dir.join(paths::SSH_SOCK_FILE)
        };
        let native = at("local-minimald0");
        assert_eq!(
            vm_host_control_sock(&native),
            None,
            "a native host's answerer door is not a VM host's control socket"
        );
        let vm = at("local-minvmd0");
        assert_eq!(
            vm_host_control_sock(&vm),
            Some(providers.join("local-minvmd0").join("control.sock"))
        );
        let named = at("local-minvmd0/dev");
        assert_eq!(
            vm_host_control_sock(&named),
            Some(providers.join("local-minvmd0/dev").join("control.sock")),
            "a named VM nests in the VM host's provider dir"
        );
        let missing = providers.join("local-minvmd1").join(paths::SSH_SOCK_FILE);
        assert_eq!(
            vm_host_control_sock(&missing),
            None,
            "no socket, nothing to register with"
        );
    }

    /// A dashboard own-address create on a native host is the plain create:
    /// nothing is sent to the answerer door beside its ssh socket.
    #[tokio::test]
    async fn register_box_beside_skips_a_native_host() {
        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minimald0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let _door = std::os::unix::net::UnixListener::bind(
            host_dir.join(crate::attach::VM_HOST_CONTROL_SOCK_FILE),
        )
        .unwrap();
        let registered = register_box_beside(
            &host_dir.join(paths::SSH_SOCK_FILE),
            boxes::NetworkMode::OwnIp,
            "web",
            &boxes::BoxPolicy::default(),
        )
        .await
        .expect("a native host registers nothing");
        assert!(registered.is_none());
    }

    /// Accepts one connection on `listener` for a stand-in VM host daemon,
    /// and fails the test when none arrives within ten seconds, so a client
    /// that never connects fails the test instead of stalling it. The
    /// connection's reads are bounded the same way.
    fn accept_within_bound(
        listener: &std::os::unix::net::UnixListener,
    ) -> std::os::unix::net::UnixStream {
        const BOUND: std::time::Duration = std::time::Duration::from_secs(10);
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + BOUND;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(BOUND)).unwrap();
                    return stream;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the client did not connect within {BOUND:?}"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("accept: {error}"),
            }
        }
    }

    /// A control socket that never answers.
    fn silent_vm_host(dir: &tempfile::TempDir) -> (PathBuf, std::os::unix::net::UnixListener) {
        let sock = dir.path().join(crate::attach::VM_HOST_CONTROL_SOCK_FILE);
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        (sock, listener)
    }

    fn own_ip_record(addresses: boxes::BoxAddresses) -> boxes::Record {
        boxes::Record {
            id: boxes::SessionId::nil(),
            name: Some("web".to_string()),
            username: None,
            project_path: paths::HostAbsPath::try_new("/p").unwrap(),
            network: boxes::NetworkMode::OwnIp,
            policy: boxes::BoxPolicy::default(),
            status: boxes::BoxState::default(),
            reason: None,
            exit_code: None,
            signal: None,
            hooks_enabled: true,
            task_addresses: Vec::new(),
            box_addresses: Some(addresses),
            box_id: None,
            host_ip_enforcement: None,
            host_row_bound: false,
            bound_ports: std::collections::BTreeSet::new(),
            ends_with_run: false,
            sealed_deliveries: Vec::new(),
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

    const PAIR: boxes::BoxAddresses = boxes::BoxAddresses {
        switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
        loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
    };

    /// NET-138: a resume the VM host daemon does not answer in time, on an
    /// attach or an exec into a session that exists, warns and goes on —
    /// the in-VM daemon's row check is the gate — while a daemon that
    /// cannot be connected to at all still fails it as host-unreachable.
    #[tokio::test]
    async fn resume_timeout_goes_on_and_an_absent_host_fails_closed() {
        let dir = tempfile::TempDir::new().unwrap();
        let (_, _listener) = silent_vm_host(&dir);
        let ssh_sock = dir.path().join(paths::SSH_SOCK_FILE);
        resume_box_row(&ssh_sock, Some(&own_ip_record(PAIR)))
            .await
            .expect("a resume that times out warns and goes on");

        let absent = tempfile::TempDir::new().unwrap();
        let error = resume_box_row(
            &absent.path().join(paths::SSH_SOCK_FILE),
            Some(&own_ip_record(PAIR)),
        )
        .await
        .expect_err("no VM host daemon to ask fails the attach closed");
        assert!(
            error.downcast_ref::<HostUnreachable>().is_some(),
            "{error:#}"
        );
    }

    /// minvmd's refusal to give a box an address, as it crosses the wire:
    /// `allocate_box_address_keeping`'s prefix and minvmd's `NO_ANSWERER`.
    const NO_ANSWERER: &str = "the running VM cannot reach Minimal's DNS service for box names, \
                               so this box cannot be given an address; run `min \
                               finalize-install --show` to check the service's setup, or see \
                               minvmd.log for the cause (`min dirs` shows where logs are kept)";

    /// Runs `resume_box_row` against a VM host daemon that answers the
    /// resume with `reply`.
    async fn resume_answered_with(reply: minimald_rpc::BoxControlReply) -> anyhow::Result<()> {
        use std::io::{BufRead as _, Write as _};
        let dir = tempfile::TempDir::new().unwrap();
        let (_, listener) = silent_vm_host(&dir);
        let daemon = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let request: minimald_rpc::BoxControlRequest =
                serde_json_lenient::from_str(line.trim()).unwrap();
            assert!(
                matches!(request, minimald_rpc::BoxControlRequest::ResumeBox(_)),
                "{request:?}"
            );
            let mut reply = serde_json_lenient::to_string(&reply).unwrap();
            reply.push('\n');
            (&stream).write_all(reply.as_bytes()).unwrap();
        });
        let resumed = resume_box_row(
            &dir.path().join(paths::SSH_SOCK_FILE),
            Some(&own_ip_record(PAIR)),
        )
        .await;
        daemon.join().unwrap();
        resumed
    }

    /// A resume that the VM host daemon refuses because it cannot give the
    /// box an address fails the attach or the exec with the daemon's
    /// reason, once, not a warn line. Its other refusals, and the refusal
    /// of a daemon that cannot parse the resume, stay a warn line.
    #[tokio::test]
    async fn resume_refusal_carries_the_vm_host_reason() {
        let wire = format!("{}{NO_ANSWERER}", crate::attach::NO_ADDRESS_REFUSAL);
        assert!(wire.starts_with("could not give the box an address: the running VM"));
        let error = resume_answered_with(minimald_rpc::BoxControlReply::Error { error: wire })
            .await
            .expect_err("a refused resume fails the attach");
        let refusal = error
            .downcast_ref::<HostRefusal>()
            .expect("the error is the daemon's refusal");
        assert_eq!(refusal.reason(), NO_ANSWERER);
        assert!(error.downcast_ref::<HostUnreachable>().is_none());
        assert_eq!(format!("{error:#}"), format!("box web: {NO_ANSWERER}"));

        for other in [
            // minvmd's refusal when it holds no creation for the box.
            "no box \"web\" is registered on this host to resume",
            // A minvmd from before the resume cannot parse it.
            "unknown variant `ResumeBox`, expected one of `RegisterBox`",
        ] {
            resume_answered_with(minimald_rpc::BoxControlReply::Error {
                error: other.to_string(),
            })
            .await
            .unwrap_or_else(|error| panic!("{other}: the attach goes on, not {error:#}"));
        }
    }

    /// [`crate::attach::NO_ADDRESS_REFUSAL`] copies the prefix that minvmd
    /// writes on its no-address refusal. minvmd's source must still write
    /// that prefix, or a reworded refusal goes back to a warn line and the
    /// attach goes on without the reason (NET-138).
    #[test]
    fn resume_refusal_carries_the_vm_host_reason_prefix_minvmd_writes() {
        let control =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../minvmd/src/control.rs");
        let source = std::fs::read_to_string(&control)
            .unwrap_or_else(|error| panic!("read {}: {error}", control.display()));
        let written = format!(
            "error: format!(\"{}{{reason}}\")",
            crate::attach::NO_ADDRESS_REFUSAL
        );
        assert!(
            source.contains(&written),
            "{} no longer writes `{written}`: update NO_ADDRESS_REFUSAL to match",
            control.display()
        );
    }

    /// The blocking exchange behind a box row withdrawal ends with the
    /// caller's deadline, so a silent daemon cannot hold the runtime's
    /// shutdown — and `min`'s exit — for the ask bound past it.
    #[test]
    fn a_silent_daemon_does_not_hold_the_exit_past_the_deadline() {
        let dir = tempfile::TempDir::new().unwrap();
        let (sock, _listener) = silent_vm_host(&dir);
        let started = std::time::Instant::now();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(withdraw_box_row(Some(sock), Some("web"), Some(PAIR), None));
        drop(runtime);
        assert!(
            started.elapsed() < BOX_CONTROL_TIMEOUT + std::time::Duration::from_secs(3),
            "the runtime's shutdown waited {:?} on the abandoned exchange",
            started.elapsed()
        );
    }

    /// BEP-082: an activation that fails after a `host_ip` registration has
    /// no address pair, only the id the registration handed back. Its
    /// withdrawal sends the unspecified pair and that id, so the daemon
    /// withdraws the registration name.
    #[tokio::test]
    async fn a_failed_host_ip_activation_withdraws_its_registration_name() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let unspecified = boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::UNSPECIFIED,
            loopback_address: std::net::Ipv4Addr::UNSPECIFIED,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let sock_path = dir.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let line =
            serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::Addresses(unspecified))
                .unwrap();
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = tokio::io::BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).await.unwrap();
            stream
                .get_mut()
                .write_all(format!("{line}\n").as_bytes())
                .await
                .unwrap();
            request
        });
        let id = minimald_rpc::BoxId::from_bytes([9; 16]);
        withdraw_box_row(Some(sock_path), Some("grant"), None, Some(id)).await;
        let sent = daemon.await.unwrap();
        let request: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(sent.trim()).unwrap();
        match request {
            minimald_rpc::BoxControlRequest::Withdraw(withdrawal) => {
                assert_eq!(withdrawal.name, "grant");
                assert!(withdrawal.switch_address.is_unspecified());
                assert!(withdrawal.loopback_address.is_unspecified());
                assert_eq!(withdrawal.box_id, Some(id));
            }
            other => panic!("the activation withdraws its registration, got {other:?}"),
        }
    }

    /// The registration's lease is held across the finalize — the daemon
    /// sees neither a byte nor a close while it runs — and committed only
    /// when it succeeds: one commit line, then the close. A failed finalize
    /// closes the lease with no commit, the close the daemon withdraws on.
    #[tokio::test]
    async fn finalize_holding_lease_commits_only_on_success() {
        use tokio::io::AsyncReadExt as _;

        async fn lease_pair(
            listener: &tokio::net::UnixListener,
            sock_path: &std::path::Path,
        ) -> (BoxLease, tokio::net::UnixStream) {
            let (client, accepted) = tokio::join!(
                tokio::net::UnixStream::connect(sock_path),
                listener.accept()
            );
            (
                BoxLease {
                    stream: client.expect("the lease connects"),
                },
                accepted.expect("the daemon side accepts").0,
            )
        }

        /// Whether the daemon side has seen nothing — no byte, no close —
        /// within a short wait.
        async fn untouched(daemon: &mut tokio::net::UnixStream) -> bool {
            let mut buf = [0u8; 16];
            tokio::time::timeout(std::time::Duration::from_millis(50), daemon.read(&mut buf))
                .await
                .is_err()
        }

        let dir = tempfile::TempDir::new().unwrap();
        let sock_path = dir.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let (lease, mut daemon) = lease_pair(&listener, &sock_path).await;
        let finalized = finalize_holding_lease(Some(lease), async {
            assert!(
                untouched(&mut daemon).await,
                "the lease is held, uncommitted, while the finalize runs"
            );
            Ok(7)
        })
        .await
        .expect("the finalize succeeds");
        assert_eq!(finalized, 7);
        let mut seen = String::new();
        daemon.read_to_string(&mut seen).await.unwrap();
        assert_eq!(
            seen,
            format!("{}\n", minimald_rpc::REGISTRATION_COMMIT_LINE),
            "a finalized session commits its lease, then closes it"
        );

        let (lease, mut daemon) = lease_pair(&listener, &sock_path).await;
        let failed = finalize_holding_lease(Some(lease), async {
            assert!(
                untouched(&mut daemon).await,
                "the lease is held, uncommitted, while the finalize runs"
            );
            Err::<(), _>(anyhow::anyhow!("finalize failed"))
        })
        .await;
        assert!(failed.is_err(), "the finalize's failure surfaces unchanged");
        let mut seen = String::new();
        daemon.read_to_string(&mut seen).await.unwrap();
        assert!(
            seen.is_empty(),
            "a failed finalize closes the lease uncommitted, got {seen:?}"
        );

        finalize_holding_lease(None, async { Ok(()) })
            .await
            .expect("a registration with no lease finalizes as ever");
    }

    /// After a failed finalize, the lease follows the cleanup destroy's
    /// answer (inbox#690): a destroyed session's lease closes uncommitted,
    /// the close the daemon withdraws the row on; a kept session's lease,
    /// and one whose outcome is unknown, is committed, so a box that is or
    /// may be live keeps its row.
    #[tokio::test]
    async fn the_lease_follows_the_cleanup_destroys_answer() {
        use tokio::io::AsyncReadExt as _;

        let dir = tempfile::TempDir::new().unwrap();
        let sock_path = dir.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let commit = format!("{}\n", minimald_rpc::REGISTRATION_COMMIT_LINE);

        for (outcome, row_kept, seen_after) in [
            (CleanupOutcome::Destroyed, false, ""),
            (CleanupOutcome::Kept, true, commit.as_str()),
            (CleanupOutcome::Unknown, true, commit.as_str()),
        ] {
            let (client, accepted) = tokio::join!(
                tokio::net::UnixStream::connect(&sock_path),
                listener.accept()
            );
            let lease = BoxLease {
                stream: client.expect("the lease connects"),
            };
            let mut daemon = accepted.expect("the daemon side accepts").0;
            assert_eq!(
                settle_lease_after_cleanup(Some(lease), outcome).await,
                row_kept,
                "{outcome:?}: whether the row stays"
            );
            let mut seen = String::new();
            daemon.read_to_string(&mut seen).await.unwrap();
            assert_eq!(seen, seen_after, "{outcome:?}: what the daemon saw");
        }
        assert!(
            !settle_lease_after_cleanup(None, CleanupOutcome::Destroyed).await,
            "with no lease, a destroyed session's row is the caller's to withdraw"
        );
    }

    /// BOX-163: the VM host's refusal of a registration under a name a live
    /// row holds comes back typed, with the spelling the row holds, so the
    /// activation can name the holder and exit 2. Any other refusal stays
    /// untyped.
    #[tokio::test]
    async fn a_held_name_registration_refusal_carries_the_held_spelling() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        assert_eq!(
            NameAlreadyHeld::held_in("a box named Dev already exists").as_deref(),
            Some("Dev")
        );
        assert_eq!(
            NameAlreadyHeld::held_in("the switch's address plan is exhausted"),
            None
        );

        let dir = tempfile::TempDir::new().unwrap();
        let sock_path = dir.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let reply = serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::Error {
                error: "a box named Dev already exists".to_string(),
            })
            .unwrap();
            stream
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
        });
        let error = register_box_at(&sock_path, "dev", &boxes::BoxPolicy::default(), false)
            .await
            .expect_err("a held name refuses the registration");
        daemon.await.unwrap();
        let held = error
            .downcast_ref::<NameAlreadyHeld>()
            .expect("the refusal is typed through its context");
        assert_eq!(held.held, "Dev");
        assert!(format!("{error:#}").contains("a box named Dev already exists"));
    }

    /// A VM host daemon older than `host_ip` registration answers a
    /// `host_ip` request as an own-address one. The client refuses that
    /// answer and never records the box as an own-address box.
    #[tokio::test]
    async fn an_older_vm_host_reply_to_a_host_ip_registration_is_refused() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let replies = [
            minimald_rpc::BoxControlReply::Registered(minimald_rpc::RegisteredBox {
                switch_address: PAIR.switch_address,
                loopback_address: PAIR.loopback_address,
                box_id: minimald_rpc::BoxId::from_bytes([7; 16]),
                task_addresses: Vec::new(),
            }),
            minimald_rpc::BoxControlReply::Addresses(PAIR),
        ];
        for reply in replies {
            let dir = tempfile::TempDir::new().unwrap();
            let sock_path = dir.path().join("control.sock");
            let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
            let line = serde_json_lenient::to_string(&reply).unwrap();
            let daemon = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = tokio::io::BufReader::new(stream);
                let mut request = String::new();
                stream.read_line(&mut request).await.unwrap();
                stream
                    .get_mut()
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .unwrap();
            });
            let request = minimald_rpc::RegisterBoxRequest {
                name: "grant".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
                hold: false,
                task_slots: 0,
                host_ip: true,
                stays_detached: false,
            };
            let outcome = register_box_with_vm_host(&sock_path, request).await;
            daemon.await.unwrap();
            let error = match outcome {
                Ok(registered) => panic!(
                    "{reply:?}: an older daemon's answer is refused, got host_ip {}",
                    registered.host_ip
                ),
                Err(error) => error,
            };
            assert_eq!(
                format!("{error:#}"),
                "the VM host daemon is older than this min, so it cannot start a --network \
                 host_ip box with a credentialed upstream. It may keep a box address under this \
                 box's name until the VM restarts. Run `min host stop <host>` and `min ls` to \
                 restart the VM with the matching VM host daemon (with the same --vm or --provider flags, if \
                 you use them)",
                "{reply:?}"
            );
        }
    }

    /// Runs [`resume_box_row_after_row_ended`] for a record created as
    /// `box_id` against a VM host daemon that answers with `reply`, and
    /// returns what it gave with the one request the daemon read.
    async fn resume_after_row_ended_answered_with(
        box_id: Option<minimald_rpc::BoxId>,
        reply: minimald_rpc::BoxControlReply,
    ) -> (
        anyhow::Result<RowEndedResume>,
        minimald_rpc::BoxControlRequest,
    ) {
        resume_after_row_ended_answered_after(box_id, reply, std::time::Duration::ZERO).await
    }

    /// [`resume_after_row_ended_answered_with`], with the VM host daemon
    /// answering `delay` after it read the request.
    async fn resume_after_row_ended_answered_after(
        box_id: Option<minimald_rpc::BoxId>,
        reply: minimald_rpc::BoxControlReply,
        delay: std::time::Duration,
    ) -> (
        anyhow::Result<RowEndedResume>,
        minimald_rpc::BoxControlRequest,
    ) {
        use std::io::{BufRead as _, Read as _, Write as _};
        let dir = tempfile::TempDir::new().unwrap();
        let (_, listener) = silent_vm_host(&dir);
        let daemon = std::thread::spawn(move || {
            let stream = accept_within_bound(&listener);
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let request: minimald_rpc::BoxControlRequest =
                serde_json_lenient::from_str(line.trim()).unwrap();
            std::thread::sleep(delay);
            let mut reply = serde_json_lenient::to_string(&reply).unwrap();
            reply.push('\n');
            (&stream).write_all(reply.as_bytes()).unwrap();
            let mut rest = String::new();
            let _ = reader.read_to_string(&mut rest);
            assert!(rest.is_empty(), "one request only, got {rest:?} after it");
            request
        });
        let mut record = own_ip_record(PAIR);
        record.box_id = box_id;
        let resumed =
            resume_box_row_after_row_ended(&dir.path().join(paths::SSH_SOCK_FILE), Some(&record))
                .await;
        (resumed, daemon.join().unwrap())
    }

    /// NET-138: after an attach found the box's row withdrawn, the client
    /// asks for the row back with a resume, presenting the record's name,
    /// pair and box id, and nothing else. A row the host answers at that
    /// pair is back under the same box id, so the record stays right and
    /// no new creation holds addresses of its own.
    #[tokio::test]
    async fn resume_after_row_ended_asks_for_the_same_box_back() {
        let box_id = minimald_rpc::BoxId::from_bytes([5; 16]);
        let (resumed, request) = resume_after_row_ended_answered_with(
            Some(box_id),
            minimald_rpc::BoxControlReply::Registered(minimald_rpc::RegisteredBox {
                switch_address: PAIR.switch_address,
                loopback_address: PAIR.loopback_address,
                box_id,
                task_addresses: Vec::new(),
            }),
        )
        .await;
        assert_eq!(resumed.unwrap(), RowEndedResume::Back);
        assert_eq!(
            request,
            minimald_rpc::BoxControlRequest::ResumeBox(minimald_rpc::ResumeBoxRequest {
                name: "web".to_string(),
                switch_address: PAIR.switch_address,
                loopback_address: PAIR.loopback_address,
                box_id: Some(box_id),
            }),
            "the client resumes the box's own creation; it registers nothing new"
        );
    }

    /// The VM host daemon can wait for a withdrawn row's revocation before
    /// it reinstates the row, so the resume after a row-ended attach waits
    /// past [`BOX_CONTROL_TIMEOUT`] for its answer: a row the host brings
    /// back late is back, not a row that did not come back.
    #[tokio::test]
    async fn resume_after_row_ended_waits_for_a_late_answer() {
        let box_id = minimald_rpc::BoxId::from_bytes([5; 16]);
        let (resumed, _) = resume_after_row_ended_answered_after(
            Some(box_id),
            minimald_rpc::BoxControlReply::Registered(minimald_rpc::RegisteredBox {
                switch_address: PAIR.switch_address,
                loopback_address: PAIR.loopback_address,
                box_id,
                task_addresses: Vec::new(),
            }),
            BOX_CONTROL_TIMEOUT + std::time::Duration::from_secs(1),
        )
        .await;
        assert_eq!(resumed.unwrap(), RowEndedResume::Back);
    }

    /// [`ROW_ENDED_RESUME_TIMEOUT`] outlasts the revocation wait minvmd
    /// runs before it reinstates a withdrawn row, with room for the
    /// exchange around it. minvmd's source must still bound that wait at
    /// no more than half of it.
    #[test]
    fn row_ended_resume_outlasts_minvmds_revocation_wait() {
        let registry =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../minvmd/src/box_registry.rs");
        let source = std::fs::read_to_string(&registry)
            .unwrap_or_else(|error| panic!("read {}: {error}", registry.display()));
        let lead = "pub const REVOCATION_WAIT: Duration = Duration::from_secs(";
        let wait: u64 = source
            .split_once(lead)
            .and_then(|(_, rest)| rest.split_once(");"))
            .and_then(|(secs, _)| secs.parse().ok())
            .unwrap_or_else(|| {
                panic!(
                    "{} no longer writes `{lead}<secs>);`: update this test",
                    registry.display()
                )
            });
        assert!(
            std::time::Duration::from_secs(wait * 2) <= ROW_ENDED_RESUME_TIMEOUT,
            "minvmd waits {wait} s for a revocation; raise ROW_ENDED_RESUME_TIMEOUT to twice that"
        );
    }

    /// A resume refused because a running box holds the name says which
    /// spelling holds it. Any other refusal, and a row at another pair, is
    /// a row that did not come back. A record with no row, and a host that
    /// is not VM-backed, have nothing to ask back.
    #[tokio::test]
    async fn resume_after_row_ended_says_why_the_row_did_not_come_back() {
        let (resumed, _) = resume_after_row_ended_answered_with(
            None,
            minimald_rpc::BoxControlReply::Error {
                error: "a box named Web already exists".to_string(),
            },
        )
        .await;
        assert_eq!(
            resumed.unwrap(),
            RowEndedResume::NameHeld {
                held: "Web".to_string()
            }
        );

        let (resumed, _) = resume_after_row_ended_answered_with(
            None,
            minimald_rpc::BoxControlReply::Error {
                error: "no box \"web\" is registered on this host to resume".to_string(),
            },
        )
        .await;
        assert!(matches!(resumed.unwrap(), RowEndedResume::NotBack(why) if why.contains("no box")),);

        let (resumed, _) = resume_after_row_ended_answered_with(
            None,
            minimald_rpc::BoxControlReply::Registered(minimald_rpc::RegisteredBox {
                switch_address: std::net::Ipv4Addr::new(100, 64, 0, 9),
                loopback_address: PAIR.loopback_address,
                box_id: minimald_rpc::BoxId::from_bytes([5; 16]),
                task_addresses: Vec::new(),
            }),
        )
        .await;
        assert!(matches!(resumed.unwrap(), RowEndedResume::NotBack(_)));

        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join(paths::SSH_SOCK_FILE);
        let mut rowless = own_ip_record(PAIR);
        rowless.box_addresses = None;
        assert_eq!(
            resume_box_row_after_row_ended(&ssh_sock, Some(&rowless))
                .await
                .unwrap(),
            RowEndedResume::NothingToResume
        );
        assert_eq!(
            resume_box_row_after_row_ended(&ssh_sock, None)
                .await
                .unwrap(),
            RowEndedResume::NothingToResume
        );
    }

    /// NET-138: the row-ended status is the in-VM daemon's refusal only
    /// when the VM host holds no row of the box's own. A row of the box's
    /// id stands, so the status is the shell's own. A row another box holds
    /// under the name, and no row at all, mean the box's row is gone. A
    /// host that is not VM-backed has no row to read.
    #[tokio::test]
    async fn box_row_withdrawn_reads_the_boxs_own_row() {
        use std::io::{BufRead as _, Write as _};
        async fn read_answered_with(reply: minimald_rpc::BoxControlReply) -> bool {
            let dir = tempfile::TempDir::new().unwrap();
            let (_, listener) = silent_vm_host(&dir);
            let daemon = std::thread::spawn(move || {
                let stream = accept_within_bound(&listener);
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let request: minimald_rpc::BoxControlRequest =
                    serde_json_lenient::from_str(line.trim()).unwrap();
                assert_eq!(
                    request,
                    minimald_rpc::BoxControlRequest::ReadRow(minimald_rpc::ReadRowRequest {
                        name: "web".to_string()
                    })
                );
                let mut reply = serde_json_lenient::to_string(&reply).unwrap();
                reply.push('\n');
                (&stream).write_all(reply.as_bytes()).unwrap();
            });
            let mut record = own_ip_record(PAIR);
            record.box_id = Some(minimald_rpc::BoxId::from_bytes([5; 16]));
            let withdrawn =
                box_row_withdrawn(&dir.path().join(paths::SSH_SOCK_FILE), Some(&record))
                    .await
                    .unwrap();
            daemon.join().unwrap();
            withdrawn
        }
        let row = |box_id| {
            minimald_rpc::BoxControlReply::Row(minimald_rpc::BoxRow {
                name: "web".to_string(),
                box_id: minimald_rpc::BoxId::from_bytes(box_id),
                switch_address: PAIR.switch_address,
                egress_allow_list: Vec::new(),
                declared_ports: Vec::new(),
                runtime_ports: Vec::new(),
            })
        };
        assert!(
            !read_answered_with(row([5; 16])).await,
            "the box's own row stands"
        );
        assert!(
            read_answered_with(row([6; 16])).await,
            "another box holds the name"
        );
        assert!(
            read_answered_with(minimald_rpc::BoxControlReply::NoRow {
                name: "web".to_string(),
                no_row: true,
            })
            .await
        );

        let dir = tempfile::TempDir::new().unwrap();
        let native = dir.path().join("providers").join("local-minimald0");
        std::fs::create_dir_all(&native).unwrap();
        assert!(
            !box_row_withdrawn(
                &native.join(paths::SSH_SOCK_FILE),
                Some(&own_ip_record(PAIR))
            )
            .await
            .unwrap(),
            "a native host has no row to read"
        );
    }

    /// NET-138: a row read that cannot reach the VM host daemon says
    /// neither, so the row-ended status passes through as the shell's own.
    #[tokio::test]
    async fn box_row_withdrawn_reads_an_unreachable_host_as_the_shells_status() {
        let dir = tempfile::TempDir::new().unwrap();
        // The socket file stays, but nothing listens on it.
        drop(silent_vm_host(&dir));
        let mut record = own_ip_record(PAIR);
        record.box_id = Some(minimald_rpc::BoxId::from_bytes([5; 16]));
        assert!(
            !box_row_withdrawn(&dir.path().join(paths::SSH_SOCK_FILE), Some(&record))
                .await
                .expect("an unreachable host is the shell's own status, not an error"),
        );
    }

    /// [`NAME_HELD_REFUSAL`] copies the words minvmd's name-held refusal
    /// is made of. minvmd's source must still write them, or a reworded
    /// refusal reads as a row that did not come back for another reason.
    #[test]
    fn name_held_refusal_matches_the_words_minvmd_writes() {
        let registry =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../minvmd/src/box_registry.rs");
        let source = std::fs::read_to_string(&registry)
            .unwrap_or_else(|error| panic!("read {}: {error}", registry.display()));
        let (lead, tail) = NAME_HELD_REFUSAL;
        let written = format!("#[error(\"{lead}{{held}}{tail}\")]");
        assert!(
            source.contains(&written),
            "{} no longer writes `{written}`: update NAME_HELD_REFUSAL to match",
            registry.display()
        );
    }

    /// A `host_ip` registration asks to be held, and the connection its id
    /// came back on is the name's lease. A lease dropped uncommitted closes
    /// the connection with no commit line, the close the daemon withdraws
    /// the name on.
    #[tokio::test]
    async fn a_host_ip_registration_is_held_as_a_lease() {
        use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::TempDir::new().unwrap();
        let sock_path = dir.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let id = minimald_rpc::BoxId::from_bytes([5; 16]);
        let line = serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::BoxIdMinted {
            minted_box_id: id,
        })
        .unwrap();
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = tokio::io::BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).await.unwrap();
            stream
                .get_mut()
                .write_all(format!("{line}\n").as_bytes())
                .await
                .unwrap();
            let mut after = Vec::new();
            stream.read_to_end(&mut after).await.unwrap();
            (request, after)
        });
        let policy = boxes::BoxPolicy {
            credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
            ..boxes::BoxPolicy::default()
        };
        let mut registered = register_box_at(&sock_path, "grant", &policy, true)
            .await
            .expect("the registration is answered");
        assert!(registered.host_ip);
        assert_eq!(registered.box_id, Some(id));
        let lease = registered
            .lease
            .take()
            .expect("the host_ip registration's connection is its lease");
        drop(lease);
        let (request, after) = daemon.await.unwrap();
        match serde_json_lenient::from_str(request.trim()).unwrap() {
            minimald_rpc::BoxControlRequest::Register(register) => {
                assert!(register.host_ip);
                assert!(register.hold, "a host_ip registration is held");
            }
            other => panic!("the client registers the box, got {other:?}"),
        }
        assert!(
            after.is_empty(),
            "an uncommitted lease closes with no commit line"
        );
    }
}
