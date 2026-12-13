use boxes::SessionId;
use russh::{
    Channel as RuChannel, ChannelId,
    server::{ChannelOpenHandle, Config as RuConfig, Msg, RunningSession, Session},
};
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{Mutex, MutexGuard},
};

use crate::{
    ChannelConfig, RequestedPty,
    box_manager::BoxKeyPredicate,
    exec,
    rpc::{self},
    server::ServerStateHandle,
    sftp,
};

static PROTOCOL_TRACE_ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var("PROTOCOL_TRACE").as_deref() == Ok("1"));

macro_rules! protocol_trace {
    ($($arg:tt)*) => {
        if *PROTOCOL_TRACE_ENABLED {
            tracing::info!($($arg)*);
        }
    };
}

#[derive(Debug, Default, PartialEq, Eq)]
pub enum Auth {
    #[default]
    Pending,
    Local,
}

#[derive(Debug)]
pub enum ChannelInner {
    Pending(RuChannel<Msg>, ChannelConfig),
    /// The channel handle was taken for writing from a different async context.
    Taken,
}

#[derive(Debug)]
pub struct Channel {
    pub id: ChannelId,
    pub inner: ChannelInner,
    closed: bool,
}

impl Channel {
    fn new_session(id: ChannelId, c: RuChannel<Msg>) -> Self {
        Channel {
            id,
            inner: ChannelInner::Pending(
                c,
                ChannelConfig {
                    env_vars: BTreeMap::new(),
                    pty: None,
                },
            ),
            closed: false,
        }
    }

    fn handle_channel_close(&mut self) {
        self.closed = true;
    }

    pub fn take(&mut self) -> Option<(RuChannel<Msg>, ChannelConfig)> {
        match std::mem::replace(&mut self.inner, ChannelInner::Taken) {
            ChannelInner::Pending(c, p) => Some((c, p)),
            other => {
                self.inner = other;
                None
            }
        }
    }

    pub fn pending_config_mut(&mut self) -> Option<&mut ChannelConfig> {
        if let ChannelInner::Pending(_, p) = &mut self.inner {
            Some(p)
        } else {
            None
        }
    }
}

#[derive(Debug)]
pub struct Connection {
    pub auth: Auth,
    pub ssh_username: Option<String>,

    channels: BTreeMap<ChannelId, Channel>,

    /// Sessions created over this connection, each with the trace context of its creating request.
    /// Any still `Pending` or `Materializing` when the connection closes are reaped. `Active`
    /// sessions outlive the connection.
    created_sessions: Vec<(SessionId, crate::traced::Caller)>,

    /// Every session created over this connection keeps a weak reference to this (see
    /// [`ConnectionHandle::liveness`]). While it upgrades, a session still activating refuses an
    /// attach from elsewhere. Released after the teardown reap
    /// ([`ConnectionHandle::release_liveness`]).
    liveness: Option<Arc<()>>,

    /// Set when the peer asks for the ssh-userauth service. `run_stream` returns while key exchange
    /// still runs in russh's own task, so this tells the accept loop a failed key exchange from a
    /// session that ended.
    past_kex: bool,

    /// Set when authentication succeeds. A peer can ask for ssh-userauth and hang up before it
    /// authenticates.
    authenticated: bool,

    serv: ServerStateHandle,
}

impl Connection {
    /// Drives a new SSH connection over any async stream: a `UnixStream` for the native daemon or a
    /// vsock stream for the in-VM guest. `is_local` marks the peer as pre-authenticated
    /// ([`Auth::Local`]). The UDS and the host-mediated vsock transports are trusted equally.
    pub(crate) async fn from_stream<S>(
        s: S,
        c: Arc<RuConfig>,
        serv: ServerStateHandle,
        is_local: bool,
    ) -> Result<(ConnectionHandle, RunningSession<ConnectionHandler>), ConnectionError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Reads ahead while a write is blocked, so this end and a client whose
        // session loop also writes before it reads cannot wait on each other.
        let s = common::read_while_writing::ReadWhileWriting::new(s);
        Self::over_transport(s, c, serv, is_local).await
    }

    /// [`Self::from_stream`] without the read-ahead wrapper. Tests call it as the control.
    async fn over_transport<S>(
        s: S,
        c: Arc<RuConfig>,
        serv: ServerStateHandle,
        is_local: bool,
    ) -> Result<(ConnectionHandle, RunningSession<ConnectionHandler>), ConnectionError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let h = ConnectionHandle(Arc::new(Mutex::new(Self {
            auth: if is_local { Auth::Local } else { Auth::Pending },
            ssh_username: None,
            channels: BTreeMap::new(),
            created_sessions: Vec::new(),
            liveness: Some(Arc::new(())),
            past_kex: false,
            authenticated: false,
            serv,
        })));

        // A handshake failure (e.g. a client that connects then drops) must not
        // propagate as a panic: in the guest, minimald is pid-1, so a panic here
        // kills init and takes down the whole VM. Surface the error so the accept
        // loop can drop the connection and keep serving.
        let session = russh::server::run_stream(c, s, ConnectionHandler(h.clone())).await?;
        Ok((h, session))
    }

    pub(crate) fn pending_config_mut(&mut self, id: ChannelId) -> Option<&mut ChannelConfig> {
        let c = self.channels.get_mut(&id)?;
        if c.closed {
            tracing::warn!("Client tried to update config on an already-closed channel {id}");
            return None;
        }
        c.pending_config_mut()
    }

    pub fn take(&mut self, id: ChannelId) -> Option<(RuChannel<Msg>, ChannelConfig)> {
        let c = self.channels.get_mut(&id)?;
        if c.closed {
            tracing::warn!("Client tried to take an already-closed channel {id}");
            return None;
        }
        c.take()
    }

    fn handle_channel_close(&mut self, id: ChannelId) -> Result<(), ConnectionError> {
        match self.channels.remove(&id) {
            None => tracing::warn!("request to close channel {id} which does not exist"),
            Some(mut c) => {
                c.handle_channel_close();
            }
        };
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct ConnectionHandle(Arc<Mutex<Connection>>);

impl ConnectionHandle {
    pub fn lock(&self) -> impl Future<Output = MutexGuard<'_, Connection>> {
        self.0.lock()
    }

    pub async fn record_created_session(&self, id: SessionId) {
        let creator = crate::traced::caller_context();
        self.0.lock().await.created_sessions.push((id, creator));
    }

    /// Drains the sessions created over this connection, for the teardown reap.
    ///
    /// Liveness stays held until [`Self::release_liveness`], so an attach from elsewhere cannot
    /// configure a half-built `Draft` before the reap deletes it.
    pub async fn take_created_sessions(&self) -> Vec<(SessionId, crate::traced::Caller)> {
        std::mem::take(&mut self.0.lock().await.created_sessions)
    }

    pub async fn past_kex(&self) -> bool {
        self.0.lock().await.past_kex
    }

    pub async fn authenticated(&self) -> bool {
        self.0.lock().await.authenticated
    }

    /// Called last at connection teardown, after the reap, so a dying connection's `Draft` stays
    /// creator-only until it is gone. Takes effect even if a stray handle clone outlives teardown.
    pub async fn release_liveness(&self) {
        self.0.lock().await.liveness = None;
    }

    /// Handed to each session created over this connection and with each attach, so a session can
    /// tell its creator's attach from anyone else's. `None` once teardown has finished.
    pub async fn liveness(&self) -> Option<std::sync::Weak<()>> {
        self.0.lock().await.liveness.as_ref().map(Arc::downgrade)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    #[error("Protocol error: {0}")]
    Protocol(#[from] russh::Error),
    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Serialization error: {0}")]
    Json(#[from] serde_json_lenient::Error),

    /// Channel configuration after the session launched, which RFC 4254 implies is invalid.
    #[error("Protocol error: Attempted channel configuration after initialization")]
    SetupAfterInitiation,
}

/// IMPORTANT: Handler methods must be fast to avoid blocking the
/// task which is servicing the socket. Handlers should reconfigure
/// state, spawn an async task for any potentially long-running task,
/// and return.
///
/// NOTE: channel_eof left at default impl, implementing channel_eof prevents propagation
/// to channel handle. Similarly, don't implement data().
pub struct ConnectionHandler(ConnectionHandle);

impl russh::server::Handler for ConnectionHandler {
    type Error = ConnectionError;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        self.0.lock().await.past_kex = true;
        Ok(None)
    }

    async fn auth_succeeded(&mut self, _: &mut Session) -> Result<(), Self::Error> {
        self.0.lock().await.authenticated = true;
        Ok(())
    }

    async fn auth_none(&mut self, user: &str) -> Result<russh::server::Auth, Self::Error> {
        let mut s = self.0.lock().await;
        if s.auth == Auth::Local {
            s.ssh_username = Some(user.to_string());
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        c: RuChannel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut s = self.0.lock().await;
        if s.auth != Auth::Local {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await; // indicate failure
            return Ok(());
        }

        protocol_trace!("Minting session channel with id {}", c.id());
        s.channels.insert(c.id(), Channel::new_session(c.id(), c));

        reply.accept().await; // indicate success
        Ok(())
    }

    async fn env_request(
        &mut self,
        id: ChannelId,
        var_name: &str,
        var_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        protocol_trace!("Got env_request on channel {id}: {var_name}");

        match self.0.lock().await.pending_config_mut(id) {
            Some(p) => {
                session.channel_success(id)?;
                p.env_vars
                    .insert(var_name.to_string(), var_value.to_string());
            }
            None => session.channel_failure(id)?,
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        protocol_trace!(
            "Got pty_request on channel {id}: term={term} sz=({col_width}, {row_height}) p_sz=({pix_width}, {pix_height}) modes={:?}",
            modes,
        );

        match self.0.lock().await.pending_config_mut(id) {
            Some(p) => {
                session.channel_success(id)?;
                p.pty = Some(RequestedPty {
                    char_sizes: (col_width, row_height),
                    pixel_sizes: (pix_width, pix_height),
                    term: term.to_string(),
                    modes: modes.to_vec(),
                });
            }
            None => session.channel_failure(id)?,
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        protocol_trace!(
            "Got exec_request on channel {id}: {:?}",
            String::from_utf8(data.to_vec())
        );
        let c = self.0.clone();
        let s = c.0.lock().await.serv.clone();
        exec::handle_exec(data, s, c, id, session).await
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        protocol_trace!("Got shell_request on channel {id}");

        let conn = self.0.clone();
        let serv = conn.0.lock().await.serv.clone();
        let mut conn_lock = conn.lock().await;
        let Some((channel, config)) = conn_lock.take(id) else {
            session.channel_failure(id)?;
            return Ok(());
        };
        let conn_username = conn_lock.ssh_username.clone().expect("already authed");
        drop(conn_lock);
        if config.pty.is_none() {
            tracing::warn!("channel {id}: pty not requested for shell session",);
            session.channel_failure(id)?;
            return Ok(());
        }

        let Some(session_id_str) = config.env_vars.get(crate::MINIMAL_SESSION_ID_ENV) else {
            tracing::warn!("shell request rejected on channel {id}: missing MINIMAL_SESSION_ID",);
            session.channel_failure(id)?;
            return Ok(());
        };
        let Ok(session_id) = SessionId::parse_str(session_id_str) else {
            tracing::warn!(
                value = %session_id_str,
                "shell request rejected on channel {id}: not a uuid",
            );
            session.channel_failure(id)?;
            return Ok(());
        };

        // The lookup and the attach run in the `attach` span so the session's `Attach` message
        // joins the CLI's trace. russh runs this handler on its own task, outside the connection's
        // span.
        let span = attach_span(&config, session_id);
        let mngr = serv.sessions_manager().await;
        let lookup = mngr.get_session(BoxKeyPredicate::Id(session_id));
        let session_handle = match tracing::Instrument::instrument(lookup, span.clone()).await {
            Ok(Some(h)) => h,
            Ok(None) => {
                span.in_scope(|| tracing::warn!("shell request rejected: unknown session"));
                session.channel_failure(id)?;
                return Ok(());
            }
            Err(e) => {
                span.in_scope(|| {
                    tracing::warn!(error = %e, "shell request rejected: lookup failed");
                });
                session.channel_failure(id)?;
                return Ok(());
            }
        };

        let attacher = conn.liveness().await;
        session.channel_success(id)?;
        let hnd = session.handle();
        let attach = async move {
            if let Err(e) = session_handle
                .attach(conn_username, channel, config, attacher)
                .await
            {
                let (line, code) = attach_refusal(&e);
                let _ = hnd.data(id, line).await;
                // Every refusal ends with an exit status, never ssh's 255: the client reads 255 as
                // a dropped connection and its unwind can move the cursor back over the line
                // above.
                let _ = hnd.exit_status_request(id, code).await;
                let _ = hnd.close(id).await;
            }
        };
        span.in_scope(|| crate::traced::spawn(attach));
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        protocol_trace!("Got subsystem_request on channel {id}: subsystem={name}");

        if name.starts_with(minimald_rpc::RPC_SUBSYSTEM_PREFIX) {
            let c = self.0.clone();
            let s = c.0.lock().await.serv.clone();
            rpc::handle_ssh_rpc(s, c, name, id, session).await?;
        } else if name == sftp::SUBSYSTEM_NAME {
            let c = self.0.clone();
            let s = c.0.lock().await.serv.clone();
            sftp::handle_sftp_subsystem(s, c, id, session).await?;
        } else {
            session.channel_failure(id)?;
        }

        Ok(())
    }

    async fn channel_close(&mut self, id: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        protocol_trace!("Got channel_close on channel {id}");
        self.0.0.lock().await.handle_channel_close(id)
    }

    /// Only authenticated (local) connections may forward ports.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: RuChannel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // A direct-tcpip open is decided before any channel request could carry an env, so the
        // native client puts its W3C traceparent in the originator address. The forward's span
        // adopts it. Any other originator (OpenSSH sends an address) starts a fresh trace.
        let span = forward_span(host_to_connect, port_to_connect, originator_address);
        tracing::Instrument::instrument(
            self.relay_direct_tcpip(
                channel,
                host_to_connect,
                port_to_connect,
                originator_address,
                originator_port,
                reply,
            ),
            span,
        )
        .await
    }
}

impl ConnectionHandler {
    async fn relay_direct_tcpip(
        &mut self,
        channel: RuChannel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
    ) -> Result<(), ConnectionError> {
        protocol_trace!(
            "Got channel_open_direct_tcpip: {host_to_connect}:{port_to_connect} \
             from {originator_address}:{originator_port}"
        );

        let (is_local, username, serv) = {
            let state = self.0.lock().await;
            (
                state.auth == Auth::Local,
                state.ssh_username.clone(),
                state.serv.clone(),
            )
        };

        if !is_local {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        // The SSH username is the session UUID (`ssh -l <uuid>`). Fail closed on anything else.
        let Some(uname) = username.as_deref() else {
            tracing::warn!("direct-tcpip rejected: no SSH username");
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let Ok(session_id) = SessionId::parse_str(uname) else {
            tracing::warn!(value = %uname, "direct-tcpip rejected: username not a session UUID");
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let mngr = serv.sessions_manager().await;
        let session = match mngr.get_session(BoxKeyPredicate::Id(session_id)).await {
            Ok(Some(session)) => session,
            Ok(None) => {
                tracing::warn!(
                    %session_id,
                    "direct-tcpip rejected: session not found"
                );
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return Ok(());
            }
            Err(e) => {
                tracing::warn!(
                    %session_id,
                    error = %e,
                    "direct-tcpip rejected: session lookup failed"
                );
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return Ok(());
            }
        };

        let host = host_to_connect.to_string();
        let port = match u16::try_from(port_to_connect) {
            Ok(p) => p,
            Err(_) => {
                tracing::warn!(port = port_to_connect, "direct-tcpip: port out of range");
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            }
        };

        // A `host_ip` box shares the daemon's network namespace, so the daemon dials itself. A box
        // with its own netns (`none`, `own_ip`) has its own loopback, so the dial runs inside it.
        let site = match session.record().await {
            Ok(record) => dial_site(record.network),
            Err(e) => {
                tracing::warn!(
                    %session_id,
                    error = %e,
                    "direct-tcpip rejected: session record unreadable"
                );
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return Ok(());
            }
        };

        // Bring the box-side half up before accepting, so a shared-netns dial can still reject with
        // `ConnectFailed`. The in-box process connects after the accept, so a box port that refuses
        // shows as the relay ending at once.
        enum Upstream {
            Shared(TcpStream),
            InBox(ChildStdio),
        }
        let upstream = match site {
            DialSite::Shared => match tokio::time::timeout(
                Duration::from_secs(10),
                TcpStream::connect((host.as_str(), port)),
            )
            .await
            {
                Ok(Ok(s)) => Ok(Upstream::Shared(s)),
                Ok(Err(error)) => {
                    tracing::warn!(
                        %host,
                        port,
                        %error,
                        "direct-tcpip: could not connect to target"
                    );
                    Err(russh::ChannelOpenFailure::ConnectFailed)
                }
                Err(_) => {
                    tracing::warn!(
                        %host,
                        port,
                        "direct-tcpip: connection to target timed out"
                    );
                    Err(russh::ChannelOpenFailure::ConnectFailed)
                }
            },
            DialSite::InBox => dial_in_box(&session, uname, &host, port)
                .await
                .map(Upstream::InBox),
        };
        let upstream = match upstream {
            Ok(upstream) => upstream,
            Err(failure) => {
                reply.reject(failure).await;
                return Ok(());
            }
        };

        reply.accept().await;

        tracing::info!(
            session_id = %session_id,
            host = %host,
            port,
            dial = ?site,
            "direct-tcpip channel open: relaying bytes to the box port"
        );

        // The session aborts the relay at teardown, so a session that goes away takes its forwards
        // down with it.
        let relay = match upstream {
            Upstream::Shared(socket) => {
                crate::traced::spawn(relay_streams(channel.into_stream(), socket))
            }
            Upstream::InBox(child) => {
                crate::traced::spawn(relay_streams(channel.into_stream(), child))
            }
        };
        session.track_forward(relay.abort_handle()).await;

        Ok(())
    }
}

fn forward_parent(originator_address: &str) -> Option<minimald_rpc::trace::TraceContext> {
    minimald_rpc::trace::TraceContext::parse_traceparent(originator_address)
}

fn forward_span(host: &str, port: u32, originator_address: &str) -> tracing::Span {
    let span = tracing::info_span!(
        "forward",
        host = %host,
        port,
        telemetry = tracing::field::Empty,
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
    );
    // The native client's opt-out rides in the same field as its context
    // would: `MINIMAL_OTEL=off` instead of a traceparent.
    if originator_address == minimald_rpc::trace::OTEL_OFF_ORIGINATOR {
        crate::exec::adopt_opt_out(&span);
    } else {
        crate::exec::adopt_trace(&span, forward_parent(originator_address));
    }
    span
}

fn attach_span(config: &ChannelConfig, session_id: SessionId) -> tracing::Span {
    let span = tracing::info_span!(
        "attach",
        %session_id,
        telemetry = tracing::field::Empty,
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
    );
    crate::exec::adopt_client_trace(&span, config);
    span
}

#[derive(Debug, PartialEq, Eq)]
enum DialSite {
    Shared,
    InBox,
}

fn dial_site(network: boxes::NetworkMode) -> DialSite {
    match network {
        boxes::NetworkMode::HostNet => DialSite::Shared,
        // The modes this daemon knows, and any a newer config carries:
        // `127.0.0.1` always means inside the box, and dialing there from
        // the box is the one reading that holds for every isolated mode.
        boxes::NetworkMode::NoNet | boxes::NetworkMode::OwnIp | _ => DialSite::InBox,
    }
}

/// socat's half-close linger (`-t`) for the in-box dial, in seconds.
///
/// After one side reaches EOF, socat waits this long for the other side's reply. Its default of
/// half a second drops the answer of a slow box when a client half-closes and waits.
const IN_BOX_DIAL_LINGER_SECS: u32 = 5;

/// Dials `host:port` from inside the box's namespaces with a `socat` run in-session, which joins
/// every namespace the box unshared. `socat` is a baseline package, so every box has it. Returns
/// the relay's box-side half, or the SSH open failure to reject the channel with.
async fn dial_in_box(
    session: &crate::box_actor::BoxHandle,
    conn_username: &str,
    host: &str,
    port: u16,
) -> Result<ChildStdio, russh::ChannelOpenFailure> {
    let host_handle = match session.ensure_host(conn_username.to_string()).await {
        Ok(host_handle) => host_handle,
        Err(e) => {
            tracing::warn!(
                host,
                port,
                error = %e,
                "direct-tcpip: could not bring the box up to dial from"
            );
            return Err(russh::ChannelOpenFailure::AdministrativelyProhibited);
        }
    };
    let command = match host_handle
        .command_in_session_env(
            "socat",
            [
                format!("-t{IN_BOX_DIAL_LINGER_SECS}"),
                "-".to_string(),
                format!("TCP:{host}:{port},connect-timeout=10"),
            ],
            relay_extra_env(),
        )
        .await
    {
        Ok(command) => command,
        Err(e) => {
            tracing::warn!(
                host,
                port,
                error = %e,
                "direct-tcpip: could not build the in-box dial"
            );
            return Err(russh::ChannelOpenFailure::ConnectFailed);
        }
    };
    let child = match spawn_in_box_dial(command) {
        Ok(child) => child,
        Err(e) => {
            tracing::warn!(
                host,
                port,
                error = %e,
                "direct-tcpip: could not start the in-box dial"
            );
            return Err(russh::ChannelOpenFailure::ConnectFailed);
        }
    };
    Ok(ChildStdio::new(child, host, port))
}

/// stdin and stdout carry the forward. stderr is kept for the watcher's log line.
fn spawn_in_box_dial(mut command: std::process::Command) -> std::io::Result<tokio::process::Child> {
    use std::process::Stdio;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
}

/// Under test the in-session command runs host-side with the mock session's empty environment, so
/// `socat` would resolve through the libc default path, which a bare CI runner may lack. The
/// in-box-dial test sets `PATH` through [`TEST_RELAY_PATH_VAR`] to point at its stand-in.
#[cfg(test)]
fn relay_extra_env() -> BTreeMap<String, String> {
    match std::env::var(TEST_RELAY_PATH_VAR) {
        Ok(path) => BTreeMap::from([("PATH".to_string(), path)]),
        Err(_) => BTreeMap::new(),
    }
}

#[cfg(not(test))]
fn relay_extra_env() -> BTreeMap<String, String> {
    BTreeMap::new()
}

#[cfg(test)]
const TEST_RELAY_PATH_VAR: &str = "MINIMALD_TEST_RELAY_PATH";

/// The piped stdio of the injected relay process: the box-side half of an in-box dial.
///
/// Dropping it drops `_stop`, which kills the injection shim, whose PDEATHSIG takes the in-box
/// program with it.
struct ChildStdio {
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    _stop: tokio::sync::oneshot::Sender<()>,
}

impl ChildStdio {
    fn new(mut child: tokio::process::Child, host: &str, port: u16) -> Self {
        let stdin = child.stdin.take().expect("stdin was piped");
        let stdout = child.stdout.take().expect("stdout was piped");
        let (stop, _) = watch_in_box_dial(child, host.to_string(), port);
        Self {
            stdin,
            stdout,
            _stop: stop,
        }
    }
}

/// How much of the in-box dial's stderr the daemon keeps for its log line.
/// The rest is read and dropped, so the dial never blocks on a full pipe.
const IN_BOX_DIAL_STDERR_KEPT: usize = 4096;

/// How long the watcher waits for the in-box dial's stderr to close once
/// the dial is reaped. A process the dial left behind can hold it open.
const IN_BOX_DIAL_STDERR_WAIT: Duration = Duration::from_secs(1);

/// Reaps the in-box dial's injected `child` and logs how it ended with what it wrote to stderr, so
/// a forward that closes at once has a cause in the daemon's log. The child is killed when the
/// returned sender is dropped, if it has not ended by then.
fn watch_in_box_dial(
    mut child: tokio::process::Child,
    host: String,
    port: u16,
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    // The reader keeps its prefix here rather than returning it, so the
    // watcher still has it when a process the dial left behind holds the
    // pipe open past the wait.
    let kept = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let stderr = child.stderr.take().map(|mut stderr| {
        let kept = std::sync::Arc::clone(&kept);
        crate::traced::spawn(async move {
            use tokio::io::AsyncReadExt as _;
            let mut buf = [0u8; 1024];
            while let Ok(read @ 1..) = stderr.read(&mut buf).await {
                let mut kept = kept
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let room = IN_BOX_DIAL_STDERR_KEPT.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..read.min(room)]);
            }
        })
    });
    let watcher = crate::traced::spawn(async move {
        let status = tokio::select! {
            biased;
            status = child.wait() => status,
            _ = stopped => {
                // A child that ended on its own is not killed: its own
                // status is the one reaped below.
                let _ = child.start_kill();
                child.wait().await
            }
        };
        if let Some(reader) = stderr {
            let abort = reader.abort_handle();
            if tokio::time::timeout(IN_BOX_DIAL_STDERR_WAIT, reader)
                .await
                .is_err()
            {
                abort.abort();
            }
        }
        let stderr = std::mem::take(
            &mut *kept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let stderr = String::from_utf8_lossy(&stderr);
        log_in_box_dial_end(&host, port, status, stderr.trim_end());
    });
    (stop, watcher)
}

/// Logs how the in-box dial to `host`:`port` ended. The injection shim's two exits for failing to
/// join the box's classifier leaf warn only when `stderr` carries the shim's line too, as
/// `min box exec` checks, because `socat` can exit with the same codes.
fn log_in_box_dial_end(
    host: &str,
    port: u16,
    status: std::io::Result<std::process::ExitStatus>,
    stderr: &str,
) {
    use minimald_rpc::exec::{
        INJECTION_BOX_STOPPED_EXIT, INJECTION_BOX_STOPPED_TEXT, INJECTION_UNPLACED_EXIT,
        INJECTION_UNPLACED_TEXT,
    };
    let status = match status {
        Ok(status) => status,
        Err(error) => {
            tracing::warn!(host, port, %error, "direct-tcpip: cannot reap the in-box dial");
            return;
        }
    };
    match status.code() {
        Some(code)
            if code == i32::from(INJECTION_BOX_STOPPED_EXIT)
                && stderr == INJECTION_BOX_STOPPED_TEXT.trim_end() =>
        {
            tracing::warn!(
                host,
                port,
                exit_code = code,
                stderr,
                "direct-tcpip: the in-box dial did not run: the box's classifier leaf is gone, \
             so the box stopped"
            )
        }
        Some(code)
            if code == i32::from(INJECTION_UNPLACED_EXIT)
                && stderr.starts_with(INJECTION_UNPLACED_TEXT) =>
        {
            tracing::warn!(
                host,
                port,
                exit_code = code,
                stderr,
                "direct-tcpip: the in-box dial did not run: it could not join the box's \
             classifier leaf"
            )
        }
        Some(0) | None => {
            tracing::debug!(host, port, %status, stderr, "direct-tcpip: the in-box dial ended")
        }
        Some(code) => tracing::info!(
            host,
            port,
            exit_code = code,
            stderr,
            "direct-tcpip: the in-box dial exited with a failure"
        ),
    }
}

impl AsyncRead for ChildStdio {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChildStdio {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

async fn relay_streams<A, B>(mut a: A, mut b: B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(e) = tokio::io::copy_bidirectional(&mut a, &mut b).await {
        tracing::debug!(error = %e, "direct-tcpip relay ended with error");
    }
}

/// What the attach channel carries for a refused attach: the line the
/// client's terminal shows, and the exit status its ssh ends with.
/// A box whose command cannot replace its hook shell is refused
/// in plain words, without the spawn-failure prefix.
fn attach_refusal(error: &crate::box_actor::AttachError) -> (String, u32) {
    if crate::box_actor::CommandBehindHookShell::is(error) {
        return (
            format!(
                "Cannot attach to the box. {}\r\n",
                crate::box_actor::COMMAND_BEHIND_HOOK_SHELL
            ),
            error.exit_code(),
        );
    }
    (attach_refusal_line(error), error.exit_code())
}

fn attach_refusal_line(cause: &impl std::fmt::Display) -> String {
    format!("Cannot attach to the box: {cause}\r\n")
}

#[cfg(test)]
mod tests {
    fn stand_in_dial(line: &str, code: u8) -> tokio::process::Child {
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", &format!("printf '%s\\n' \"$LINE\" >&2; exit {code}")])
            .env("LINE", line);
        super::spawn_in_box_dial(command).expect("spawning a stand-in dial")
    }

    fn shim_line(code: u8, port: u16) -> String {
        if code == minimald_rpc::exec::INJECTION_BOX_STOPPED_EXIT {
            minimald_rpc::exec::INJECTION_BOX_STOPPED_TEXT
                .trim_end()
                .to_string()
        } else {
            format!(
                "{}: stand-in cause for port {port}.",
                minimald_rpc::exec::INJECTION_UNPLACED_TEXT
            )
        }
    }

    fn warned(logged: &str, port: u16, cause: &str, code: u8, line: &str) -> bool {
        logged.lines().any(|logged| {
            logged.contains("WARN")
                && logged.contains(cause)
                && logged.contains(&format!("port={port}"))
                && logged.contains(&format!("exit_code={code}"))
                && logged.contains(line)
        })
    }

    /// An in-box dial whose injection could not join the box's classifier leaf is logged with its
    /// exit code and stderr line.
    #[tokio::test]
    async fn an_in_box_dial_that_did_not_run_is_logged_with_its_exit_code() {
        let log = crate::test_harness::captured_log();
        for (code, port, cause) in [
            (
                minimald_rpc::exec::INJECTION_UNPLACED_EXIT,
                40_501,
                "could not join the box's classifier leaf",
            ),
            (
                minimald_rpc::exec::INJECTION_BOX_STOPPED_EXIT,
                40_502,
                "so the box stopped",
            ),
        ] {
            let line = shim_line(code, port);
            let child = stand_in_dial(&line, code);
            let (_stop, watcher) = super::watch_in_box_dial(child, "127.0.0.1".to_string(), port);
            watcher.await.expect("the watcher reaps the dial");
            let logged = log.contents();
            assert!(
                warned(&logged, port, cause, code, &line),
                "one warning names the cause, the exit code and the stderr: {logged}"
            );
        }
    }

    /// `socat` itself can exit with the shim's codes. Without the shim's
    /// line on its stderr, the exit is the relay's own failure, not a
    /// warning that names a cause.
    #[tokio::test]
    async fn a_shim_exit_code_without_the_shim_s_line_is_the_relay_s_own_failure() {
        let log = crate::test_harness::captured_log();
        for (code, port) in [
            (minimald_rpc::exec::INJECTION_UNPLACED_EXIT, 40_505),
            (minimald_rpc::exec::INJECTION_BOX_STOPPED_EXIT, 40_506),
        ] {
            let line = format!("stand-in socat stderr for port {port}");
            let child = stand_in_dial(&line, code);
            let (_stop, watcher) = super::watch_in_box_dial(child, "127.0.0.1".to_string(), port);
            watcher.await.expect("the watcher reaps the dial");
            let logged = log.contents();
            let ours: Vec<&str> = logged
                .lines()
                .filter(|l| l.contains(&format!("port={port}")))
                .collect();
            assert!(
                ours.iter().any(|l| l.contains("INFO")
                    && l.contains("the in-box dial exited with a failure")
                    && l.contains(&format!("exit_code={code}"))
                    && l.contains(&line)),
                "the exit is logged as the relay's own failure: {logged}"
            );
            assert!(
                !ours.iter().any(|l| l.contains("WARN")),
                "no warning names a shim cause: {logged}"
            );
        }
    }

    /// A dial that leaves a process behind holding its stderr open is
    /// still logged with what it wrote, once the wait for the pipe ends.
    #[tokio::test]
    async fn a_dial_whose_stderr_stays_open_is_logged_with_its_stderr() {
        let log = crate::test_harness::captured_log();
        let code = minimald_rpc::exec::INJECTION_UNPLACED_EXIT;
        let port = 40_504;
        let line = shim_line(code, port);
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args([
                "-c",
                &format!("printf '%s\\n' \"$LINE\" >&2; sleep 5 & exit {code}"),
            ])
            .env("LINE", &line);
        let child = super::spawn_in_box_dial(command).expect("spawning a stand-in dial");
        let (_stop, watcher) = super::watch_in_box_dial(child, "127.0.0.1".to_string(), port);
        tokio::time::timeout(std::time::Duration::from_secs(3), watcher)
            .await
            .expect("the watcher ends within the stderr wait")
            .expect("the watcher reaps the dial");
        let logged = log.contents();
        assert!(
            warned(
                &logged,
                port,
                "could not join the box's classifier leaf",
                code,
                &line
            ),
            "the warning keeps the stderr the dial wrote: {logged}"
        );
    }

    /// The forward's box-side half hands its dial to the watcher, so a dial
    /// that ends at once is logged while the forward still holds it.
    #[tokio::test]
    async fn the_forward_s_box_side_half_watches_its_dial() {
        let log = crate::test_harness::captured_log();
        let code = minimald_rpc::exec::INJECTION_UNPLACED_EXIT;
        let port = 40_503;
        let line = shim_line(code, port);
        let _held = super::ChildStdio::new(stand_in_dial(&line, code), "127.0.0.1", port);
        let cause = "could not join the box's classifier leaf";
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !warned(&log.contents(), port, cause, code, &line) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the dial's end is logged: {}", log.contents()));
    }

    /// Every attach refusal sends an exit status, never the transport status 255. A refused resume
    /// keeps its own status.
    #[test]
    fn attach_refusal_sends_an_exit_status_for_every_refusal() {
        use crate::box_actor::AttachError;
        let (line, code) = super::attach_refusal(&AttachError::BoxHostRowEnded);
        assert_eq!(code, minimald_rpc::ATTACH_ROW_ENDED_EXIT_STATUS);
        assert_eq!(
            line,
            "Cannot attach to the box: the VM host released this box's network addresses. \
             Run the same command again to ask for them back\r\n"
        );
        assert!(line.ends_with("\r\n"), "{line:?}");
        let refusals = [
            AttachError::NoPty,
            AttachError::SessionPending,
            AttachError::WorkspaceUploadInFlight,
            AttachError::SessionBusy,
            AttachError::ContextCreationFailed("x".to_string()),
            AttachError::SpawnFailed(std::io::Error::other("x")),
            AttachError::LoadoutFailed(std::io::Error::other("x")),
            AttachError::LaunchRecordUnwritable(std::io::Error::other("x")),
        ];
        for refusal in &refusals {
            let (_, code) = super::attach_refusal(refusal);
            assert!(code != 0 && code != 255, "{refusal}: {code}");
        }
        let (_, code) =
            super::attach_refusal(&AttachError::ResumeRefused(std::io::Error::other("x"), 3));
        assert_eq!(code, 3, "a refused resume keeps its own status");
    }

    /// A refusal because the box's command cannot replace its hook shell has no spawn-failure
    /// prefix.
    #[test]
    fn attach_refusal_of_a_command_behind_a_hook_shell_has_no_spawn_prefix() {
        use crate::box_actor::{AttachError, CommandBehindHookShell};
        let refusal = AttachError::SpawnFailed(std::io::Error::other(CommandBehindHookShell));
        let (line, code) = super::attach_refusal(&refusal);
        assert_eq!(
            line,
            "Cannot attach to the box. The box has its own network address. The box's \
             command must replace the shell that ran the project's activate hooks. The box's \
             host did not confirm that the box keeps the address when that shell ends.\r\n"
        );
        assert!(code != 0 && code != 255, "{code}");
        let other = AttachError::SpawnFailed(std::io::Error::other("x"));
        assert!(!CommandBehindHookShell::is(&other), "only its own type");
    }

    /// A refused attach's exit status is sent before the channel closes. The refusal here is an
    /// attach while the box's workspace upload still streams.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_refusal_sends_an_exit_status_before_the_close() {
        use crate::test_harness::{TestServer, create_session_req};
        use minimald_rpc::CreateSession;
        use russh::ChannelMsg;

        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = client
            .call::<CreateSession>(&create_session_req("uploading-box", "/uwu"))
            .await
            .unwrap()
            .id;
        let handle = server
            .state
            .sessions_manager()
            .await
            .get_session(crate::box_manager::BoxKeyPredicate::Id(session_id))
            .await
            .unwrap()
            .expect("the box resolves");
        let upload = crate::rpc::WorkspaceUploadInFlight::begin(handle)
            .await
            .expect("the upload mark lands");

        let mut channel = client.open_shell(session_id).await;
        let mut text = Vec::new();
        let mut exit_status = None;
        loop {
            let message = tokio::time::timeout(std::time::Duration::from_secs(5), channel.wait())
                .await
                .expect("the refused channel closes within the timeout");
            match message {
                Some(ChannelMsg::Data { data }) => text.extend_from_slice(&data),
                Some(ChannelMsg::ExitStatus { exit_status: code }) => exit_status = Some(code),
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
        let text = String::from_utf8_lossy(&text);
        assert!(text.starts_with("Cannot attach to the box:"), "{text:?}");
        assert_eq!(
            exit_status,
            Some(1),
            "the exit status arrives before the close: {text:?}"
        );
        upload.finish().await.expect("the upload mark clears");
    }

    #[test]
    fn attach_refusal_line_names_the_box() {
        assert_eq!(
            super::attach_refusal_line(&"the box is stopping"),
            "Cannot attach to the box: the box is stopping\r\n"
        );
    }

    #[test]
    fn a_forward_adopts_a_traceparent_originator_and_ignores_an_address() {
        let tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let parent = super::forward_parent(tp).expect("a traceparent originator parses");
        assert_eq!(parent.trace_id_hex(), "0af7651916cd43dd8448eb211c80319c");
        assert!(super::forward_parent("127.0.0.1").is_none());
        assert!(super::forward_parent("").is_none());
    }

    /// Opted-out spans are unsampled (flags 00), but the file log still joins their messages.
    #[test]
    fn an_opted_out_forward_or_attach_is_marked_and_unsampled() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let log = crate::test_harness::SpanLog::default();
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
        let span = super::forward_span("127.0.0.1", 8080, minimald_rpc::trace::OTEL_OFF_ORIGINATOR);
        let sent = span
            .in_scope(crate::traced::caller_context)
            .expect("a TrackForward sent in the span carries its ids");
        assert!(
            sent.traceparent().ends_with("-00"),
            "{}",
            sent.traceparent()
        );
        let forward = log.one("forward", "telemetry", crate::exec::OPT_OUT);
        assert_eq!(forward.field("parent_span_id"), None, "{forward:?}");
        assert_eq!(
            forward.field("trace_id"),
            Some(sent.trace_id_hex().as_str())
        );

        let mut config = ChannelConfig {
            env_vars: BTreeMap::new(),
            pty: None,
        };
        config.env_vars.insert(
            minimald_rpc::trace::OTEL_ENV.to_owned(),
            minimald_rpc::trace::OTEL_OFF.to_owned(),
        );
        let span = super::attach_span(&config, SessionId::nil());
        let sent = span
            .in_scope(crate::traced::caller_context)
            .expect("an Attach sent in the span carries its ids");
        assert!(sent.traceparent().ends_with("-00"));
        let attach = log.one("attach", "telemetry", crate::exec::OPT_OUT);
        assert_eq!(attach.field("parent_span_id"), None, "{attach:?}");
    }

    #[test]
    fn an_attach_joins_the_callers_trace() {
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry());
        let tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let session_id = SessionId::nil();
        let mut config = ChannelConfig {
            env_vars: BTreeMap::new(),
            pty: None,
        };
        config.env_vars.insert(
            minimald_rpc::trace::TRACEPARENT_ENV.to_owned(),
            tp.to_owned(),
        );
        let span = super::attach_span(&config, session_id);
        let sent = span
            .in_scope(crate::traced::caller_context)
            .expect("an Attach message sent in the span carries its ids");
        assert_eq!(sent.trace_id_hex(), "0af7651916cd43dd8448eb211c80319c");
        assert_ne!(
            sent.span_id_hex(),
            "b7ad6b7169203331",
            "a child, not the CLI's span"
        );

        config.env_vars.clear();
        let fresh = super::attach_span(&config, session_id)
            .in_scope(crate::traced::caller_context)
            .expect("a minted context");
        assert_ne!(fresh.trace_id_hex(), sent.trace_id_hex());
    }

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn relay_streams_forwards_bytes_bidirectionally() {
        let (mut client, relay_client) = tokio::io::duplex(4096);
        let (mut server, relay_server) = tokio::io::duplex(4096);

        crate::traced::spawn(relay_streams(relay_client, relay_server));

        client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");

        server.write_all(b"world").await.unwrap();
        let mut buf2 = [0u8; 5];
        client.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"world");
    }

    /// Accepts any host key: the test server's is ephemeral.
    struct ForwardHandler;

    impl russh::client::Handler for ForwardHandler {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// A client connection to `server`, authenticated for `session_id`. `TestClient` keeps its
    /// russh handle private and the forward tests need the raw `channel_open_direct_tcpip`.
    async fn forward_client(
        server: &crate::test_harness::TestServer,
        session_id: SessionId,
    ) -> russh::client::Handle<ForwardHandler> {
        let host_key = server.state.host_key().await.unwrap();
        let russh_config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time_initial: Some(Duration::ZERO),
            nodelay: true,
            ..Default::default()
        });
        let (server_side, client_side) = tokio::net::UnixStream::pair().unwrap();
        let server_setup = {
            let state = server.state.clone();
            async move {
                let (_conn, session_fut) =
                    Connection::from_stream(server_side, russh_config, state, true)
                        .await
                        .expect("handshake over the in-memory pair");
                crate::traced::spawn(session_fut);
            }
        };
        let client_setup = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_side,
            ForwardHandler,
        );
        let (_, handle) = tokio::join!(server_setup, client_setup);
        let mut handle = handle.unwrap();
        let auth = handle
            .authenticate_none(&session_id.to_string())
            .await
            .unwrap();
        assert!(auth.success(), "auth_none should succeed on local UDS");
        handle
    }

    /// A loopback listener echoing what its one connection sends: the box
    /// port a forward reaches. Returns its port.
    async fn echo_port() -> u16 {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        crate::traced::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sock.write_all(&buf[..n]).await.unwrap(),
                }
            }
        });
        port
    }

    #[tokio::test]
    async fn a_forwarded_connections_track_forward_is_a_child_of_the_forward_span() {
        use crate::test_harness::{SpanLog, TestServer, create_session_req};
        use tracing_subscriber::layer::SubscriberExt as _;

        let log = SpanLog::default();
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
        let port = echo_port().await;
        let server = TestServer::new().await;
        let req = create_session_req("forward", "/tmp");
        let session_id = server
            .state
            .sessions_manager()
            .await
            .create_session(req.config, None)
            .await
            .unwrap();
        let handle = forward_client(&server, session_id).await;
        let tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let mut channel = handle
            .channel_open_direct_tcpip("127.0.0.1", port.into(), tp, 0)
            .await
            .expect("the forward opens")
            .into_stream();
        channel.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        channel.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");

        // The relay is answering; the TrackForward send follows the accept.
        let tracked = || {
            !log.find("session.message", "kind", "TrackForward")
                .is_empty()
        };
        for _ in 0..100 {
            if tracked() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let forward = log.one("forward", "trace_id", "0af7651916cd43dd8448eb211c80319c");
        assert_eq!(forward.field("parent_span_id"), Some("b7ad6b7169203331"));
        let track = log.one("session.message", "kind", "TrackForward");
        assert_eq!(
            track.field("trace_id"),
            Some("0af7651916cd43dd8448eb211c80319c"),
            "{track:?}"
        );
        assert_eq!(
            track.field("parent_span_id"),
            forward.field("span_id"),
            "TrackForward is a child of the forward span: {track:?}"
        );
    }

    #[tokio::test]
    async fn direct_tcpip_served_in_release() {
        use tokio::net::TcpListener;

        use crate::test_harness::{TestServer, captured_log, create_session_req};

        // Install the capture subscriber before the open happens: the global
        // subscriber must already exist when the info line is emitted.
        let log = captured_log();

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        crate::traced::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sock.write_all(&buf[..n]).await.unwrap(),
                }
            }
        });

        let server = TestServer::new().await;
        let req = create_session_req("direct-tcpip", "/tmp");
        let session_id = server
            .state
            .sessions_manager()
            .await
            .create_session(req.config, None)
            .await
            .unwrap();

        let handle = forward_client(&server, session_id).await;

        let channel = handle
            .channel_open_direct_tcpip("127.0.0.1", port.into(), "127.0.0.1", 0)
            .await
            .expect("direct-tcpip must open in the default (release) build");
        let mut channel = channel.into_stream();
        channel.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        channel.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping", "the box port must echo the relayed bytes");

        let logged = log.contents();
        let line = logged
            .lines()
            .find(|l| l.contains("direct-tcpip channel open"))
            .unwrap_or_else(|| {
                panic!("expected a direct-tcpip channel-open info line, got: {logged}")
            });
        assert!(
            line.contains(&format!("session_id={session_id}")),
            "the open line must name the session, got: {line}"
        );
        assert!(
            line.contains(&format!("port={port}")),
            "the open line must name the box port, got: {line}"
        );
    }

    /// The in-memory transport's buffer each way in the read-ahead tests: far below one
    /// channel window (2 MiB).
    const PIPE_BYTES: usize = 8 * 1024;

    /// What the box port sends through the forward while the client has stopped reading: far
    /// more than the pipe holds, and within the client's window.
    const BOX_SENDS: usize = 256 * 1024;

    /// What the client sends while the daemon is blocked writing: far more than the pipe holds,
    /// and within the daemon's window and read-ahead cap.
    const CLIENT_SENDS: usize = 1024 * 1024;

    /// The bound on each wait the read-ahead test expects to end.
    const READ_AHEAD_BOUND: Duration = Duration::from_secs(30);

    /// How long the read-ahead control watches for bytes that by construction cannot move.
    const READ_AHEAD_CONTROL_WAIT: Duration = Duration::from_secs(2);

    /// A forward whose client stops reading while the box port sends [`BOX_SENDS`], so the
    /// daemon's session loop is blocked in its write; then the client sends [`CLIENT_SENDS`].
    /// Returns how many bytes the client's transport accepted after that, waiting up to `wait`
    /// for all of them. The client is bare, without a read-ahead wrapper.
    ///
    /// With `through_from_stream`, the daemon's end is served by [`Connection::from_stream`],
    /// as every accept is; without, by [`Connection::over_transport`], bare. A bare daemon
    /// blocked in a write never reads again, so at most the pipe's [`PIPE_BYTES`] can be
    /// accepted. That holds by construction, not by timing: nothing reads the daemon's end
    /// while its write is blocked.
    async fn client_progress_while_the_daemon_is_blocked(
        through_from_stream: bool,
        wait: Duration,
    ) -> usize {
        use common::read_while_writing::test_util::Probe;

        use crate::test_harness::{TestServer, create_session_req};

        let box_port = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = box_port.local_addr().unwrap().port();
        let server = TestServer::new().await;
        let req = create_session_req("read-ahead", "/tmp");
        let session_id = server
            .state
            .sessions_manager()
            .await
            .create_session(req.config, None)
            .await
            .unwrap();

        let russh_config = Arc::new(russh::server::Config {
            keys: vec![server.state.host_key().await.unwrap()],
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let (client_end, daemon_end) = tokio::io::duplex(PIPE_BYTES);
        let (client_end, mut client_probe) = Probe::new(client_end);
        let (daemon_end, mut daemon_probe) = Probe::new(daemon_end);
        let server_setup = {
            let state = server.state.clone();
            async move {
                let served = if through_from_stream {
                    Connection::from_stream(daemon_end, russh_config, state, true).await
                } else {
                    Connection::over_transport(daemon_end, russh_config, state, true).await
                };
                let (_conn, session_fut) = served.expect("handshake over the in-memory pipe");
                crate::traced::spawn(session_fut);
            }
        };
        let client_setup = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_end,
            ForwardHandler,
        );
        let (_, handle) = tokio::join!(server_setup, client_setup);
        let mut handle = handle.unwrap();
        let auth = handle
            .authenticate_none(&session_id.to_string())
            .await
            .unwrap();
        assert!(
            auth.success(),
            "auth_none should succeed on a local transport"
        );
        let channel = handle
            .channel_open_direct_tcpip("127.0.0.1", port.into(), "127.0.0.1", 0)
            .await
            .expect("the forward opens");
        let (mut box_side, _) = box_port.accept().await.unwrap();

        client_probe.pause_reads();
        let from_box = vec![7u8; BOX_SENDS];
        let _box_sender = crate::traced::spawn(async move {
            box_side.write_all(&from_box).await?;
            // Returned, not dropped: a closed box port would end the forward.
            Ok::<_, std::io::Error>(box_side)
        });
        let blocked = tokio::time::timeout(
            READ_AHEAD_BOUND,
            daemon_probe.wait_for_writes(|w| w.blocked),
        )
        .await;
        assert!(
            matches!(blocked, Ok(true)),
            "the daemon's write must block on a client that does not read"
        );

        let (_rd, wr) = channel.split();
        let before = client_probe.writes().accepted;
        let from_client = vec![9u8; CLIENT_SENDS];
        let _client_sender =
            crate::traced::spawn(async move { wr.data(from_client.as_slice()).await });
        let _reached = tokio::time::timeout(
            wait,
            client_probe.wait_for_writes(|w| w.accepted >= before + CLIENT_SENDS),
        )
        .await;
        client_probe.writes().accepted - before
    }

    /// The daemon's wiring in `Connection::from_stream`: while its session loop is blocked
    /// writing to a client that has stopped reading, it still takes in what the client sends,
    /// so a bare client's write goes through.
    #[tokio::test]
    async fn from_stream_reads_while_its_write_is_blocked() {
        let accepted = client_progress_while_the_daemon_is_blocked(true, READ_AHEAD_BOUND).await;
        assert!(
            accepted >= CLIENT_SENDS,
            "the client got {accepted} of {CLIENT_SENDS} bytes out to the daemon"
        );
    }

    /// The control for the test above: the same daemon served bare, blocked in a write, takes
    /// in no more than the pipe holds. This is what shows that test needs the wrapper.
    #[tokio::test]
    async fn a_bare_daemon_blocked_in_a_write_reads_nothing() {
        let accepted =
            client_progress_while_the_daemon_is_blocked(false, READ_AHEAD_CONTROL_WAIT).await;
        assert!(
            accepted <= PIPE_BYTES,
            "a bare daemon blocked in a write read {accepted} bytes, more than the pipe holds"
        );
    }

    /// A `socat` stand-in for the in-box dial, written where the test puts the dial's `PATH`.
    ///
    /// The harness's in-session command runs host-side and a bare CI runner ships no socat. The
    /// stand-in relays stdio onto the `TCP:host:port[,options]` address, found by prefix because
    /// the dial's options precede it, and records its argv. It uses bash's `/dev/tcp`. When the
    /// channel side closes it stops at once instead of draining a half-closed socket, since bash
    /// cannot `shutdown(2)` a write half a child still holds.
    fn write_socat_standin(dir: &std::path::Path) -> std::path::PathBuf {
        let argv_path = dir.join("argv");
        assert!(
            !argv_path.to_string_lossy().contains('\''),
            "the stand-in dir must be shell-quoting-safe: {}",
            argv_path.display()
        );
        let standin_script = format!(
            r#"#!/bin/bash
printf '%s\n' "$@" >'{argv}'
for arg in "$@"; do
  case "$arg" in TCP:*) target=${{arg#TCP:}};; esac
done
target=${{target%%,*}}
exec 3<>"/dev/tcp/${{target%:*}}/${{target##*:}}" || exit 1
cat <&3 &
peer=$!
cat >&3
kill "$peer" 2>/dev/null
"#,
            argv = argv_path.to_string_lossy(),
        );
        let standin = dir.join("socat");
        std::fs::write(&standin, standin_script).expect("write the socat stand-in");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&standin, std::fs::Permissions::from_mode(0o755))
            .expect("make the socat stand-in executable");
        argv_path
    }

    /// Points the in-box dial's `socat` at the test's stand-in until dropped.
    ///
    /// The `unsafe` environment writes are sound because the variable is this test's alone: the
    /// dial path is its only reader, and nextest gives every test its own process. The guard
    /// restores the previous value so a threaded `cargo test` leaves it unset for sibling tests.
    struct RelayPathGuard(Option<std::ffi::OsString>);

    impl RelayPathGuard {
        fn set_to(standin_dir: &std::path::Path) -> Self {
            let dir = standin_dir.to_string_lossy();
            // The stand-in comes first, so the dial resolves it as
            // `socat`; the ambient PATH follows, so the stand-in's own
            // `bash`/`cat` calls resolve as usual.
            let path = match std::env::var("PATH") {
                Ok(ambient) if !ambient.is_empty() => format!("{dir}:{ambient}"),
                _ => dir.into_owned(),
            };
            let previous = std::env::var_os(TEST_RELAY_PATH_VAR);
            // SAFETY: see the doc comment on this type.
            unsafe { std::env::set_var(TEST_RELAY_PATH_VAR, path) };
            Self(previous)
        }
    }

    impl Drop for RelayPathGuard {
        fn drop(&mut self) {
            match self.0.take() {
                // SAFETY: see the doc comment on this type.
                Some(previous) => unsafe { std::env::set_var(TEST_RELAY_PATH_VAR, previous) },
                // SAFETY: see the doc comment on this type.
                None => unsafe { std::env::remove_var(TEST_RELAY_PATH_VAR) },
            }
        }
    }

    /// A session with its own network namespace dials its box port from inside the box, because
    /// `127.0.0.1` there is not the daemon's loopback. The harness's in-session command is a
    /// host-side stand-in, so the dial resolves the `socat` stand-in above. The open line records
    /// where the dial ran, and destroying the session aborts the forward.
    #[tokio::test]
    async fn direct_tcpip_dials_inside_box_netns() {
        use russh::keys::PublicKeyOrCertificate;
        use tokio::net::{TcpListener, UnixStream};

        use crate::test_harness::{TestServer, captured_log, create_session_req, unwrap_ready};

        // Install the capture subscriber before the open happens: the global
        // subscriber must already exist when the info line is emitted.
        let log = captured_log();

        // Resolved through the PATH below, so the in-box dial runs the same on hosts with and
        // without socat.
        let standin_dir = tempfile::tempdir().expect("tempdir for the socat stand-in");
        let argv_path = write_socat_standin(standin_dir.path());
        let _relay_path = RelayPathGuard::set_to(standin_dir.path());

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        crate::traced::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sock.write_all(&buf[..n]).await.unwrap(),
                }
            }
        });

        let server = TestServer::new().await;

        // An `Active` session with its own netns. The create flow is inlined because the harness's
        // builders default to shared netns.
        let mut req = create_session_req("direct-tcpip-netns", "/tmp");
        req.config.network = boxes::NetworkMode::NoNet;
        use minimald_rpc::{
            ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
            FinalizeSessionRequest,
        };
        let mut client = server.connect().await;
        let session_id = match client.call::<CreateSession>(&req).await {
            minimald_rpc::CreateSessionReply::Ok(r) => r.id,
            minimald_rpc::CreateSessionReply::Err { error, .. } => {
                panic!("CreateSession failed: {error}")
            }
        };
        unwrap_ready(
            client
                .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                    session_id,
                    contribution: Default::default(),
                })
                .await
                .unwrap(),
        );
        match client
            .call::<FinalizeSession>(&FinalizeSessionRequest {
                session_id,
                report_shared_port_collisions: false,
            })
            .await
        {
            Errorable::Ok(_) => {}
            Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
        }

        struct ForwardHandler;
        impl russh::client::Handler for ForwardHandler {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }

        let host_key = server.state.host_key().await.unwrap();
        let russh_config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time_initial: Some(Duration::ZERO),
            nodelay: true,
            ..Default::default()
        });
        let (server_side, client_side) = UnixStream::pair().unwrap();
        let server_setup = {
            let state = server.state.clone();
            let russh_config = russh_config.clone();
            async move {
                let (_conn, session_fut) =
                    Connection::from_stream(server_side, russh_config, state, true)
                        .await
                        .expect("handshake over the in-memory pair");
                crate::traced::spawn(session_fut);
            }
        };
        let client_setup = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_side,
            ForwardHandler,
        );
        let (_, handle) = tokio::join!(server_setup, client_setup);
        let mut handle = handle.unwrap();
        let auth = handle
            .authenticate_none(&session_id.to_string())
            .await
            .unwrap();
        assert!(auth.success(), "auth_none should succeed on local UDS");

        let channel = handle
            .channel_open_direct_tcpip("127.0.0.1", port.into(), "127.0.0.1", 0)
            .await
            .expect("the in-box dial must open the channel");
        let mut channel = channel.into_stream();
        channel.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        channel.read_exact(&mut echoed).await.unwrap();
        assert_eq!(
            &echoed, b"ping",
            "the box port must echo the relayed bytes through the in-box dial"
        );

        // The dial's argv as the stand-in received it. The linger must be explicit because socat's
        // default would cut a slow box reply short once the client half-closes.
        let argv = std::fs::read_to_string(&argv_path).expect("the stand-in records its argv");
        assert!(
            argv.lines()
                .any(|a| a == format!("-t{IN_BOX_DIAL_LINGER_SECS}")),
            "the in-box dial must pass socat an explicit linger, got: {argv}"
        );
        assert!(
            argv.lines().any(|a| a == "-"),
            "the in-box dial must relay stdio, got: {argv}"
        );
        assert!(
            argv.lines()
                .any(|a| a.starts_with("TCP:") && a.contains(&port.to_string())),
            "the in-box dial must name the box port in a TCP: address, got: {argv}"
        );

        let logged = log.contents();
        let line = logged
            .lines()
            .find(|l| l.contains("direct-tcpip channel open"))
            .unwrap_or_else(|| {
                panic!("expected a direct-tcpip channel-open info line, got: {logged}")
            });
        assert!(
            line.contains(&format!("session_id={session_id}")),
            "the open line must name the session, got: {line}"
        );
        assert!(
            line.contains(&format!("port={port}")),
            "the open line must name the box port, got: {line}"
        );
        assert!(
            line.contains("dial=InBox"),
            "the open line must record the dial as in-box, got: {line}"
        );

        // Teardown aborts the session's forwards, so the relayed channel ends with the session.
        let mngr = server.state.sessions_manager().await;
        let session = mngr
            .get_session(BoxKeyPredicate::Id(session_id))
            .await
            .unwrap()
            .expect("the session exists until destroyed");
        session.destroy().await.unwrap();
        let mut end = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), channel.read(&mut end))
            .await
            .expect("the channel must close with the session")
            .expect("read on the channel after teardown");
        assert_eq!(n, 0, "the forward's channel must see EOF, not more bytes");
    }

    /// A passthrough transport whose writes, flushes and shutdowns park forever once `stuck` is
    /// set. Reads always delegate.
    struct Wedgeable<T> {
        inner: T,
        stuck: Arc<std::sync::atomic::AtomicBool>,
    }

    impl<T> Wedgeable<T> {
        fn is_stuck(&self) -> bool {
            self.stuck.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl<T: AsyncRead + Unpin> AsyncRead for Wedgeable<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for Wedgeable<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.is_stuck() {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.is_stuck() {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.is_stuck() {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// The keepalive fires well inside the inactivity window, so a healthy peer answers several
    /// before it could lapse. The window is wide enough that a slow runner's gaps during KEX and
    /// auth do not fire it early.
    const TEST_KEEPALIVE: Duration = Duration::from_millis(100);
    const TEST_INACTIVITY: Duration = Duration::from_secs(1);

    /// A real russh client authenticated against the server through a [`Wedgeable`] transport.
    /// Returns the server's session future, the client (hold it: dropping it EOFs the server's read
    /// side) and the wedge switch.
    async fn wedgeable_session(
        server: &crate::test_harness::TestServer,
    ) -> (
        RunningSession<ConnectionHandler>,
        russh::client::Handle<ForwardHandler>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        let host_key = server.state.host_key().await.unwrap();
        let (server_side, client_side) = tokio::net::UnixStream::pair().unwrap();
        let stuck = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let transport = Wedgeable {
            inner: server_side,
            stuck: stuck.clone(),
        };
        let server_setup = {
            let state = server.state.clone();
            async move {
                Connection::from_stream(
                    transport,
                    Arc::new(russh::server::Config {
                        keys: vec![host_key],
                        auth_rejection_time_initial: Some(Duration::ZERO),
                        nodelay: true,
                        keepalive_interval: Some(TEST_KEEPALIVE),
                        // Far above the inactivity budget: a wedged write
                        // must be resolved by the inactivity deadline, not
                        // by exhausting keepalives.
                        keepalive_max: 100,
                        inactivity_timeout: Some(TEST_INACTIVITY),
                        ..Default::default()
                    }),
                    state,
                    true,
                )
                .await
                .expect("handshake over the in-memory pair")
            }
        };
        let client_setup = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_side,
            ForwardHandler,
        );
        let ((_conn, session_fut), client) = tokio::join!(server_setup, client_setup);
        let mut client = client.expect("client handshake");
        let auth = client
            .authenticate_none(&SessionId::nil().to_string())
            .await
            .unwrap();
        assert!(auth.success(), "auth_none should succeed on local UDS");
        (session_fut, client, stuck)
    }

    /// A write that never completes must not park the session loop forever. russh bounds a
    /// transport write only by the inactivity timer, and keepalives run on the same loop, so with
    /// `inactivity_timeout: None` a wedged write outlives every keepalive budget. With the timer
    /// armed the session future resolves with an inactivity error.
    #[tokio::test]
    async fn a_wedged_transport_write_ends_the_session_on_the_inactivity_deadline() {
        let server = crate::test_harness::TestServer::new().await;
        // Hold the client open: dropping it would EOF the server's read
        // side and end the session for the wrong reason. The wedge is the
        // write side only.
        let (session_fut, _client, stuck) = wedgeable_session(&server).await;
        stuck.store(true, std::sync::atomic::Ordering::Relaxed);

        // The next keepalive queues a transport write that can never complete.
        let outcome = tokio::time::timeout(Duration::from_secs(10), session_fut).await;
        let err = outcome
            .expect("a wedged write must not park the session loop forever")
            .expect_err("the wedged transport ends the session with an error");
        assert!(
            matches!(
                err,
                ConnectionError::Protocol(russh::Error::InactivityTimeout)
            ),
            "the session must end on the inactivity deadline, got: {err}"
        );
    }

    /// The other side of arming the inactivity timer: a healthy peer that
    /// sends nothing of its own but answers every keepalive must outlive the
    /// deadline. russh resets the inactivity clock on every loop pass that
    /// is not a bare keepalive send, so each keepalive answer pushes the
    /// deadline out; a russh change that stopped counting the answer would
    /// reap every quiet attach once the deadline elapsed.
    #[tokio::test]
    async fn a_healthy_idle_peer_outlives_the_inactivity_deadline() {
        let server = crate::test_harness::TestServer::new().await;
        let (session_fut, client, _stuck) = wedgeable_session(&server).await;
        tokio::pin!(session_fut);

        let outcome = tokio::time::timeout(TEST_INACTIVITY * 3, session_fut.as_mut()).await;
        assert!(
            outcome.is_err(),
            "a peer answering keepalives must not be reaped, session ended: {:?}",
            outcome.map(|r| r.map_err(|e| e.to_string()))
        );
        drop(client);
    }
}
