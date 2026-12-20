//! Registration of an own-address box with the VM host daemon, shared by `min` and `min dash`.
//! It registers, holds, commits, withdraws and resumes a box's host row. Every line this module
//! writes is a log line.

use std::path::{Path, PathBuf};

use anyhow::Context as _;

/// How long a box control request may take. A hung VM host daemon must not hang the activation
/// or destroy.
pub const BOX_CONTROL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The VM host daemon could not be reached over its box control socket: no host dir, a failed
/// connect or exchange, or no answer inside [`BOX_CONTROL_TIMEOUT`].
///
/// A box with no host row reaches nothing, so the activation fails closed and `min` exits 7. A
/// refusal the daemon answers is never this.
#[derive(Debug)]
pub struct HostUnreachable(String);

impl HostUnreachable {
    /// `message`, with no cause beneath it.
    pub fn error(message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self(message.into()))
    }

    /// `message` over `cause`, the failure that left the host unreached.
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

/// The VM host daemon was reached and refused a box row request. It displays as the daemon's
/// reason, word for word, because the reason names the remedy.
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

/// The VM host daemon refused a registration for want of addresses
/// ([`minimald_rpc::is_address_capacity_refusal`]). `min` exits 8. Every other refusal is a plain
/// error.
#[derive(Debug)]
pub struct HostAddressesExhausted(String);

impl std::fmt::Display for HostAddressesExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostAddressesExhausted {}

/// The VM host daemon refused a registration because a live row already holds the box's name,
/// in some spelling. `held` is the spelling the row holds. `min` ends the activation with its
/// held-name refusal, exit 2.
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

/// One control-socket exchange with the VM host daemon: one JSON request line in and one
/// untagged reply line out.
///
/// # Errors
///
/// [`HostUnreachable`] when the socket cannot be connected to, written, read or answers
/// nothing. A reply that does not parse is a plain error.
pub async fn control_request_with_vm_host(
    sock_path: &Path,
    request: minimald_rpc::BoxControlRequest,
) -> anyhow::Result<minimald_rpc::BoxControlReply> {
    control_exchange_with_vm_host(sock_path, request)
        .await
        .map(|(reply, _stream)| reply)
}

/// [`control_request_with_vm_host`] that also returns the connection, for a registration's
/// lease ([`BoxLease`]).
async fn control_exchange_with_vm_host(
    sock_path: &Path,
    request: minimald_rpc::BoxControlRequest,
) -> anyhow::Result<(minimald_rpc::BoxControlReply, tokio::net::UnixStream)> {
    use minimald_rpc::lines::{MAX_REPLY_LINE_BYTES, read_line, write_json_line};
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

    // A reply that does not parse means the host answered, so it stays a plain error and not
    // [`HostUnreachable`].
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
    let mut line = Vec::new();
    write_json_line(&mut line, &request).context("serializing the box control request")?;
    stream
        .write_all(&line)
        .await
        .map_err(|error| HostUnreachable::over(error, "writing the box control request"))?;
    // The daemon writes nothing past its one reply line until the client writes again, so the
    // reader buffers nothing the connection still owes. One byte past the bound lets the shared
    // reader tell a long line from a full one.
    let mut raw = Vec::new();
    tokio::io::BufReader::new((&mut stream).take(MAX_REPLY_LINE_BYTES as u64 + 1))
        .read_until(b'\n', &mut raw)
        .await
        .map_err(|error| HostUnreachable::over(error, "reading the box control reply"))?;
    let reply = read_line(&mut raw.as_slice(), MAX_REPLY_LINE_BYTES)
        .context("reading the box control reply")?
        .unwrap_or_default();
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

/// A held registration's lease ([`minimald_rpc::RegisterBoxRequest::hold`]): the connection the
/// registration was answered on. Dropping it uncommitted closes the connection, and the VM host
/// daemon withdraws the row on that close. [`Self::commit`] keeps the row.
#[derive(Debug)]
pub struct BoxLease {
    stream: tokio::net::UnixStream,
}

impl BoxLease {
    /// Writes the commit line and closes, so the row stays. A commit that cannot be written is
    /// logged and not fatal, because the session is already active.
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

/// Runs `finalize`, the step that makes the session active, with the lease held across it and
/// commits the lease only when it succeeds.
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
/// (`DestroySessionRequest::only_if_unfinalized`).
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

/// Settles a registration's lease once the cleanup destroy after a failed finalize has
/// answered. Returns whether the row was kept.
///
/// A destroyed session's lease is dropped uncommitted. A kept or unknown session may be live, so
/// its lease is committed. A row with no box behind it only costs addresses, while a live box
/// with no row has a name that does not resolve and addresses the host may hand to another box.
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

/// What a successful registration with the VM host daemon hands back. The client never sends a
/// box id. The host mints one.
#[derive(Debug)]
pub struct RegisteredWithVmHost {
    /// The addresses the create request carries. Unspecified (`0.0.0.0`) for a `host_ip` box, so
    /// read them through [`Self::row_addresses`].
    pub addresses: boxes::BoxAddresses,
    /// Whether this is a `host_ip` box's registration: it has an id and no row. Its lease holds
    /// the registration name instead.
    pub host_ip: bool,
    /// The box id the reply returned, or `None` when the daemon's reply carries none.
    pub box_id: Option<minimald_rpc::BoxId>,
    /// The task addresses filed with the box. Empty when the daemon returns none.
    pub task_addresses: Vec<std::net::Ipv4Addr>,
    /// The registration's lease, held until the session is active. `None` when the daemon
    /// answered one-shot, with no id.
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

/// The refusal for a daemon that answers a `host_ip` registration with an address row. That
/// daemon may keep a row under the box's name and nothing here withdraws it, so the text says it
/// may remain.
const HOST_IP_REGISTRATION_UNSUPPORTED: &str = "the VM host daemon is older than this min, so \
     it cannot start a --network host_ip box with a credentialed upstream. It may keep a box \
     address under this box's name until the VM restarts. Run `min host stop <host>` and \
     `min ls` to restart the VM with the matching VM host daemon (with the same --vm or --provider flags, \
     if you use them)";

/// Registers a box with the VM host daemon over its control socket and returns what it handed
/// back.
///
/// # Errors
///
/// Fails when the host is unreachable, when the daemon refuses ([`HostAddressesExhausted`],
/// [`NameAlreadyHeld`] or a plain error), or when it answers with another verb's reply.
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
        // An older daemon answers a `host_ip` request with an address row and no box id.
        // Refuse it. Never record it as an own-address box.
        minimald_rpc::BoxControlReply::Registered(_)
        | minimald_rpc::BoxControlReply::Addresses(_)
            if host_ip =>
        {
            Err(anyhow::anyhow!(HOST_IP_REGISTRATION_UNSUPPORTED))
        }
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
        // A daemon without box ids answers with the bare address pair.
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
        // The reply shapes are disjoint, so this is another verb's answer to a register.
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

/// Withdraws the box's host row when the session that registered it is gone, and does nothing
/// for a session that registered no box.
///
/// A `host_ip` box has no row, and the withdrawal removes its registration name by `box_id`. It
/// never releases a held `host_ip` name, because the name may be a live session's. Only the
/// destroy of the session that held it does. `box_id` makes the withdrawal remove only that
/// box, and it finds the row of a session renamed since registration. A withdrawal that cannot
/// be made leaves the row published and logs a warning, so it never fails the destroy or the
/// activation error it rides on.
pub async fn withdraw_box_row(
    control_sock: Option<PathBuf>,
    name: Option<&str>,
    box_addresses: Option<boxes::BoxAddresses>,
    box_id: Option<minimald_rpc::BoxId>,
) {
    let Some(name) = name else { return };
    // A `host_ip` registration has no address pair. Withdraw its registration name with the
    // unspecified pair and the id, so a later box under the name takes a fresh id.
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
    // The exchange blocks, so it runs off the runtime under its own deadline.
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

/// Asks the VM host daemon beside `sock` to reinstate the session's box row before an attach or
/// an exec.
///
/// The row can be gone when the box's host stayed down past the daemon's detach grace or the
/// daemon restarted, and the in-VM daemon relaunches a box's host only while its row stands.
/// This is best-effort, bounded by [`BOX_CONTROL_TIMEOUT`], and silent for a session with no
/// box row.
///
/// # Errors
///
/// [`HostUnreachable`] when the control socket cannot be reached, so the attach or the exec
/// fails closed. [`HostRefusal`] when the daemon refuses to give the box an address, so the
/// attach or the exec fails with the daemon's reason. Other refusals and a timeout are logged
/// and the caller goes on, because the in-VM daemon's own row check is the gate that fails
/// closed.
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
    // The id finds the box's creation on the host whatever the session is named now.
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
        // A slow daemon is not an unreachable one. The in-VM daemon's row check is the gate that
        // fails closed, so the caller goes on.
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

/// What [`resume_box_row_after_row_ended`] got from the VM host daemon after an attach ended
/// with [`minimald_rpc::ATTACH_ROW_ENDED_EXIT_STATUS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowEndedResume {
    /// There is no row to ask back: the host is not VM-backed, or the
    /// session's record names no box row.
    NothingToResume,
    /// The row was reinstated under the same box id, or stands. The attach can run again.
    Back,
    /// A running box holds the box's name now, in the spelling `held`. The host does not put two
    /// running boxes under one name.
    NameHeld {
        /// The name in the spelling the running box holds it.
        held: String,
    },
    /// The row did not come back for another reason, as a log clause.
    NotBack(String),
}

/// The words minvmd's refusal starts and ends with when a running box holds the name
/// (`AllocationError::NameAlreadyHeld` in `crates/minvmd/src/box_registry.rs`), with the held
/// name between them. Copied because minvmd's text is not in a shared crate. A test reads
/// minvmd's source and fails when the two drift apart.
pub const NAME_HELD_REFUSAL: (&str, &str) = ("a box named ", " already exists");

/// How long [`resume_box_row_after_row_ended`] may take. The VM host daemon waits up to 5 s for
/// an in-flight revocation before it reinstates the row (`REVOCATION_WAIT` in
/// `crates/minvmd/src/box_registry.rs`), and this bound is twice that. A test reads minvmd's
/// source and fails when the wait grows past half of it.
pub const ROW_ENDED_RESUME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Asks the VM host daemon beside `sock` for the box's row back after the in-VM daemon refused
/// an interactive attach because the row was withdrawn. Bounded by
/// [`ROW_ENDED_RESUME_TIMEOUT`].
///
/// The resume before the attach can find the row standing near the end of its detach grace, and
/// the host can withdraw it before the in-VM daemon reads it. The host reinstates the dormant creation's row under the same box id and addresses, so the
/// client's record stays right and no second creation takes addresses.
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
            // One second past the caller's deadline, so that deadline is the one that answers.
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

/// Whether the session's box row is gone from the VM host daemon beside `sock`, read after an
/// attach ended with [`minimald_rpc::ATTACH_ROW_ENDED_EXIT_STATUS`].
///
/// A box's shell can exit with that status while its row stands, so this is `true` only when
/// the host holds no row of this box's own ([`crate::attach::box_row_stands_at`]). It is `false`
/// for a host that is not VM-backed, a record with no box row, a standing row, an unclear
/// answer, a timeout and an unreachable daemon, and the caller reads the status as the shell's
/// own. Bounded by [`BOX_CONTROL_TIMEOUT`].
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

/// Registers this activation's box with the VM host daemon and returns what it handed back, or
/// `Ok(None)` when there is nothing to register.
///
/// Only `kind`, the CLI's host kind, decides whether the host is minvmd. It does not use
/// `use_minvmd()`, because macOS reaches the VM host with no flag and its box would get no row.
/// Only an own-address box registers, and a `host_ip` box registers only with a credentialed
/// upstream. That registration carries an id and no row ([`RegisteredWithVmHost::host_ip`]).
/// The host mints the id, and every registration, an autospawn retry included, gets a new one.
///
/// `name` is the name the daemon will give the box.
///
/// # Errors
///
/// A failed registration fails the activation with its cause, because a box created
/// unregistered would run with no host-side row deciding its egress. A name a live row holds
/// gives [`NameAlreadyHeld`], which carries the spelling the row holds.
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
    // The control socket sits beside the ssh socket, so both resolve by the same rule, named
    // VMs included.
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

/// The dashboard's half of [`register_box_for_activation`], keyed on the host kind of the socket
/// it holds ([`vm_host_control_sock`]).
///
/// A native host's `control.sock` is its answerer door, which refuses a registration. It and a
/// box that is not own-address answer `Ok(None)`.
///
/// # Errors
///
/// As [`register_box_for_activation`].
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

/// The VM host daemon's control socket beside `ssh_sock`, when `ssh_sock` is in a
/// `local-minvmd<N>` dir, or a named VM's dir nested in one, and the socket exists.
///
/// A native minimald binds its answerer door under the same file name in its own
/// `local-minimald<N>` dir, so the socket's existence alone cannot tell the two apart.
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

/// The control socket beside an ssh socket a client already resolved. The VM host daemon serves
/// both from the same host dir.
pub fn control_sock_beside(ssh_sock: &Path) -> Option<PathBuf> {
    ssh_sock
        .parent()
        .map(|dir| dir.join(crate::attach::VM_HOST_CONTROL_SOCK_FILE))
}

/// The registration exchange both front-ends make on `sock_path`, held as a lease and bounded by
/// [`BOX_CONTROL_TIMEOUT`]. `host_ip` registers a `host_ip` box, which has no task addresses and
/// whose lease holds its name.
async fn register_box_at(
    sock_path: &Path,
    name: &str,
    policy: &boxes::BoxPolicy,
    host_ip: bool,
) -> anyhow::Result<RegisteredWithVmHost> {
    // The ingress rules reduced to the external ports they admit, and the egress policy verbatim.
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
        // The host-side row checks every runtime port report against this grant, so the guest
        // cannot bring its own. Absent fields mean nothing is permitted.
        dynamic_ingress: policy
            .ingress
            .as_ref()
            .and_then(|ingress| ingress.dynamic_ingress),
        dynamic_allowed_range: policy
            .ingress
            .as_ref()
            .and_then(|ingress| ingress.dynamic_allowed_range),
        // An activation that dies before the session is active leaves no row holding its name.
        hold: true,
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
            // Task addresses are best-effort: a nearly full run registers fewer, down to none.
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

    /// Accepts one connection on `listener` for a stand-in VM host daemon. It fails the test when
    /// none arrives within ten seconds, and bounds the connection's reads the same way.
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

    const PAIR: boxes::BoxAddresses = boxes::BoxAddresses {
        switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
        loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 0),
    };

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

    /// minvmd's refusal to give a box an address, as it crosses the wire.
    const NO_ANSWERER: &str = "the running VM cannot reach Minimal's DNS service for box names, \
                               so this box cannot be given an address; run `min \
                               finalize-install --show` to check the service's setup, or see \
                               minvmd.log for the cause (`min dirs` shows where logs are kept)";

    /// Runs `resume_box_row` against a VM host daemon that answers with `reply`.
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
            "no box \"web\" is registered on this host to resume",
            "unknown variant `ResumeBox`, expected one of `RegisterBox`",
        ] {
            resume_answered_with(minimald_rpc::BoxControlReply::Error {
                error: other.to_string(),
            })
            .await
            .unwrap_or_else(|error| panic!("{other}: the attach goes on, not {error:#}"));
        }
    }

    /// minvmd's source must still write the prefix that [`crate::attach::NO_ADDRESS_REFUSAL`]
    /// copies.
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

        /// Whether the daemon side has seen no byte and no close within a short wait.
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

    /// A daemon that closes before its reply still reads as the host unreached, and a cut or
    /// overlong reply is refused with the shared line reader's words.
    #[tokio::test]
    async fn registration_reads_lines_through_the_shared_reader() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let overlong = vec![b'x'; minimald_rpc::lines::MAX_REPLY_LINE_BYTES + 1];
        let cases: [(&[u8], &str, bool); 3] = [
            (
                b"",
                "the VM host daemon closed its control socket without answering the box control request",
                true,
            ),
            (
                b"{\"Error\":",
                "the connection closed after 9 bytes of a line and before its newline",
                false,
            ),
            (
                &overlong,
                "the line passed 1048576 bytes without a newline",
                false,
            ),
        ];
        for (sent, said, unreachable) in cases {
            let dir = tempfile::TempDir::new().unwrap();
            let sock_path = dir.path().join("control.sock");
            let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
            let sent = sent.to_vec();
            let daemon = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the client stops reading at the bound and may close first"
                )]
                let _ = stream.get_mut().write_all(&sent).await;
            });
            let error = control_request_with_vm_host(
                &sock_path,
                minimald_rpc::BoxControlRequest::ReadRow(minimald_rpc::ReadRowRequest {
                    name: "dev".to_string(),
                }),
            )
            .await
            .expect_err("a reply with no whole line fails");
            daemon.await.unwrap();
            assert!(format!("{error:#}").contains(said), "{error:#}");
            assert_eq!(
                error.downcast_ref::<HostUnreachable>().is_some(),
                unreachable,
                "{error:#}"
            );
        }
    }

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

    /// Runs [`resume_box_row_after_row_ended`] for a record created as `box_id` against a VM
    /// host daemon that answers with `reply`. Returns the result and the one request it read.
    async fn resume_after_row_ended_answered_with(
        box_id: Option<minimald_rpc::BoxId>,
        reply: minimald_rpc::BoxControlReply,
    ) -> (
        anyhow::Result<RowEndedResume>,
        minimald_rpc::BoxControlRequest,
    ) {
        resume_after_row_ended_answered_after(box_id, reply, std::time::Duration::ZERO).await
    }

    /// [`resume_after_row_ended_answered_with`], with the daemon answering `delay` after it read
    /// the request.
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

    /// minvmd's source must still bound its revocation wait at no more than half of
    /// [`ROW_ENDED_RESUME_TIMEOUT`].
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

    /// minvmd's source must still write the words that [`NAME_HELD_REFUSAL`] copies.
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
