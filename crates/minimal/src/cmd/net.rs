//! `min net …` — bring a box's services to the laptop over the session.

use std::sync::Arc;

use nix::sys::signal::Signal;
use tokio::signal::unix::SignalKind;

use super::*;

/// The laptop-side listener is ours, so this poll is what ends the forward with its session
/// instead of outliving it.
const SESSION_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// `min net forward <SESSION> <LOCAL>:<PORT>` binds `localhost:<LOCAL>` and relays each accepted
/// connection over a `direct-tcpip` channel to `127.0.0.1:<PORT>` inside the box. The SSH username
/// of the session-scoped connection is the session's UUID, which tells the daemon which box's
/// loopback to dial.
///
/// The forward follows the session, not the box's process, because a session record outlives its
/// box after `min stop`. An isolated box that is not running is brought up for the dial. A
/// shared-namespace (`host_ip`) box is dialed from the daemon's namespaces, so a session nothing
/// has started answers with a refused connection. The forward ends when the session is destroyed,
/// the daemon goes away, or on Ctrl-C.
///
/// SIGTERM or SIGHUP closes the forward the same way and returns [`Handoff::Raise`], so [`run`]
/// ends and flushes the `cmd` span before dying of the signal.
pub async fn cmd_net_forward(
    global: &GlobalArgs,
    args: NetForwardArgs,
) -> Result<(), anyhow::Error> {
    let (local_port, box_port) = parse_forward_spec(&args.spec)?;
    ensure_daemon(global)?;
    let sock = client::resolve_socket_path(global.minimal_dir.as_deref(), global.use_minvmd())
        .context("Failed to resolve daemon socket path")?;
    let mut client = client::Client::connect(&sock)
        .await
        .context("Failed to connect to minimald")?;
    // The name alone decides where to look: a box on another VM is forwarded over that VM's
    // socket, with no global flag.
    let example = format!("net forward {} {}", args.session, args.spec);
    let selected = sock.clone();
    let (record, sock) = crate::cmd::resolve_named_box_version_gated(
        global,
        &mut client,
        sock,
        &args.session,
        "Forwarding to",
        &example,
    )
    .await?;
    // The session poll below asks the VM that holds the box, never the selected one, or a box on
    // another VM reads as gone on the first tick.
    let mut client = poll_client_for(client, &selected, &sock).await?;

    // Loopback only, so the service is not published to the laptop's network. Port 0 picks a free
    // port, which is read back so the announcements name the port that is listening.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", local_port))
        .await
        .with_context(|| format!("forward: cannot listen on localhost:{local_port}"))?;
    let local_port = listener
        .local_addr()
        .context("forward: cannot read the bound local port")?
        .port();

    // Shared behind a mutex because the SSH connection answers one channel open at a time.
    let box_conn = Arc::new(tokio::sync::Mutex::new(
        client::Client::connect_scoped(&sock, record.id)
            .await
            .context("Failed to open the session-scoped connection")?,
    ));

    // Before the announcement, so a caller that waits for it and then sends SIGTERM or SIGHUP
    // always reaches the handler.
    let mut sigterm = signal_stream(SignalKind::terminate());
    let mut sighup = signal_stream(SignalKind::hangup());

    let label = box_announce_label(&record.id, record.name.as_deref());
    eprintln!(
        "Forwarding localhost:{local_port} → 127.0.0.1:{box_port} in session {label}. \
         Ctrl-C to stop."
    );
    tracing::info!(
        session_id = %record.id,
        local_port,
        box_port,
        "net forward opened"
    );

    let session_id = record.id;
    let mut relays: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut poll = tokio::time::interval(SESSION_POLL_INTERVAL);
    // Registered once, outside the loop: a fresh `ctrl_c()` per iteration leaves a window between
    // arms where no listener is installed, so a SIGINT landing there is dropped.
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let end = loop {
        tokio::select! {
            _ = &mut ctrl_c => break ForwardEnd::Closed,

            () = next_signal(&mut sigterm) => break ForwardEnd::Terminated(Signal::SIGTERM),
            () = next_signal(&mut sighup) => break ForwardEnd::Terminated(Signal::SIGHUP),

            // The poll keys on the session record, which a destroy removes and a daemon stop keeps.
            _ = poll.tick() => {
                match list_sessions_version_gated(&mut client).await {
                    Ok(resp) if resp.sessions.iter().any(|s| s.id == session_id) => {}
                    Ok(_) => {
                        eprintln!("Session {label} is gone; closing the forward.");
                        break ForwardEnd::Closed;
                    }
                    // The list itself failed, so the daemon is gone. The console line says so
                    // instead of blaming the session, and the cause is in the log.
                    Err(e) => {
                        tracing::warn!(
                            local_port, box_port, error = %e,
                            "forward lost the daemon; closing the forward"
                        );
                        eprintln!(
                            "The daemon is no longer reachable; closing the forward."
                        );
                        break ForwardEnd::Closed;
                    }
                }
            }

            // The channel is opened in the connection's own task, because a slow open (a box that
            // has to come up first) would otherwise hold the accept arm and the session poll.
            accepted = listener.accept() => {
                let (downstream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        tracing::warn!(
                            local_port, box_port, error = %e,
                            "forward listener failed; closing the forward"
                        );
                        break ForwardEnd::Closed;
                    }
                };
                relays.retain(|relay| !relay.is_finished());
                let conn = Arc::clone(&box_conn);
                relays.push(tokio::spawn(open_and_relay(
                    conn, downstream, peer, local_port, box_port,
                )));
            }
        }
    };

    for relay in std::mem::take(&mut relays) {
        relay.abort();
    }
    tracing::info!(
        session_id = %session_id,
        local_port,
        box_port,
        terminated = matches!(end, ForwardEnd::Terminated(_)),
        "net forward closed"
    );
    finish_forward(end, local_port, box_port)
}

/// `client` when the `selected` VM holds the box, else a new version-gated connection to the
/// `owning` VM's socket.
pub(crate) async fn poll_client_for(
    client: client::Client,
    selected: &std::path::Path,
    owning: &std::path::Path,
) -> Result<client::Client, anyhow::Error> {
    if selected == owning {
        return Ok(client);
    }
    let mut owner = client::Client::connect(owning)
        .await
        .context("Failed to connect to the daemon of the VM that holds the box")?;
    client::ensure_version_match(&mut owner).await?;
    Ok(owner)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwardEnd {
    Closed,
    /// SIGTERM or SIGHUP. The process dies of it once the `cmd` span has been flushed
    /// ([`Handoff::Raise`]), with nothing more on the console.
    Terminated(Signal),
}

fn finish_forward(end: ForwardEnd, local_port: u16, box_port: u16) -> Result<(), anyhow::Error> {
    match end {
        ForwardEnd::Closed => {
            eprintln!("Forward localhost:{local_port} → 127.0.0.1:{box_port} closed.");
            Ok(())
        }
        ForwardEnd::Terminated(signal) => Err(Handoff::Raise(signal).into()),
    }
}

/// `None` when the handler cannot be installed, and the signal then keeps its default action.
fn signal_stream(kind: SignalKind) -> Option<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(kind).ok()
}

/// Never resolves without a listener or once it has shut down (`recv` returning `None`), so a
/// select arm on it cannot spin.
async fn next_signal(stream: &mut Option<tokio::signal::unix::Signal>) {
    if let Some(signal) = stream.as_mut()
        && signal.recv().await.is_some()
    {
        return;
    }
    std::future::pending::<()>().await;
}

async fn open_and_relay(
    conn: Arc<tokio::sync::Mutex<client::Client>>,
    downstream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    local_port: u16,
    box_port: u16,
) {
    // The lock is held for the open alone, so relays run beside each other.
    let channel = {
        let mut conn = conn.lock().await;
        conn.open_direct_tcpip("127.0.0.1", box_port).await
    };
    let channel = match channel {
        Ok(channel) => channel,
        // The box can refuse (its service not up yet). This one connection ends and the forward
        // stands. The poll arm decides the session-gone case.
        Err(e) => {
            tracing::warn!(
                local_port, box_port, %peer, error = %e,
                "forward connection refused by the box"
            );
            return;
        }
    };
    relay(
        downstream,
        channel.into_stream(),
        peer,
        local_port,
        box_port,
    )
    .await;
}

async fn relay(
    mut downstream: tokio::net::TcpStream,
    mut upstream: russh::ChannelStream<russh::client::Msg>,
    peer: std::net::SocketAddr,
    local_port: u16,
    box_port: u16,
) {
    tracing::info!(local_port, box_port, %peer, "forward connection opened");
    if let Err(e) = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await {
        tracing::warn!(local_port, box_port, %peer, error = %e, "forward connection failed");
    }
    tracing::info!(local_port, box_port, %peer, "forward connection closed");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closed_forward_succeeds() {
        finish_forward(ForwardEnd::Closed, 18769, 8769).unwrap();
    }

    #[test]
    fn a_terminated_forward_hands_off_its_signal() {
        for signal in [Signal::SIGTERM, Signal::SIGHUP] {
            let Err(err) = finish_forward(ForwardEnd::Terminated(signal), 18769, 8769) else {
                panic!("a forward ended by {signal} must not succeed");
            };
            assert!(
                matches!(err.downcast_ref::<Handoff>(), Some(Handoff::Raise(s)) if *s == signal),
                "{signal}: {err:?}"
            );
        }
    }
}
