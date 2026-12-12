//! Test scaffolding for exercising RPC handlers end-to-end.
//!
//! This module spins up a real [`ServerStateHandle`] backed by a tempdir
//! and a real russh client connected over an in-memory `UnixStream` pair,
//! then exposes a single typed entrypoint:
//!
//! ```ignore
//! let server = TestServer::new().await;
//! let mut client = server.connect().await;
//! let resp = client.call::<GetVersion>(&()).await;
//! ```
//!
//! Every layer the production server exercises — russh transport, the
//! `ConnectionHandler` impl, `handle_ssh_rpc` dispatch, the concrete
//! handler's JSON codec, and the sessions actor — runs unmodified. No
//! mocking.

#![cfg(any(test, feature = "test-support"))]

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use boxes::SessionId;
use camino::Utf8PathBuf;
use paths::DaemonAbsPath;
use russh::keys::PublicKeyOrCertificate;
use tempfile::TempDir;
use tokio::net::{UnixListener, UnixStream};
use tracing_subscriber::fmt::MakeWriter;

use minimald_rpc::OneshotSshRpc;

use crate::connection::Connection;
use crate::server::{Config, HostKey, ServerStateHandle};

/// A `MakeWriter` accumulating everything written into a shared buffer, so a
/// test can assert on the structured fields a `tracing` event emitted.
#[derive(Clone, Default)]
pub struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl CaptureWriter {
    /// Returns the captured bytes as a UTF-8 string.
    pub fn contents(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CaptureWriter {
    type Writer = CaptureWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

static CAPTURE: OnceLock<CaptureWriter> = OnceLock::new();

/// The process-wide capture buffer. Installs the global `tracing`
/// subscriber on first call (`set_global_default` accepts one subscriber
/// per process, so a second install returns `Err`), and every later call
/// returns the same buffer. Under nextest each test is its own process;
/// under libtest (`just test-cross`) every test in the binary shares this
/// one subscriber, so assertions on the buffer must use `contains`.
pub fn captured_log() -> CaptureWriter {
    CAPTURE
        .get_or_init(|| {
            let capture = CaptureWriter::default();
            tracing::subscriber::set_global_default(
                tracing_subscriber::fmt()
                    .with_writer(capture.clone())
                    .with_ansi(false)
                    .finish(),
            )
            .expect("first global subscriber install in this process");
            capture
        })
        .clone()
}

/// One span a [`SpanLog`] saw.
#[derive(Clone, Debug)]
pub struct LoggedSpan {
    pub name: &'static str,
    /// Every field value, at creation or recorded later (`Span::record`):
    /// a `&str` as is, anything else in its `Debug` form.
    pub fields: std::collections::BTreeMap<String, String>,
    /// The index (in [`SpanLog::spans`]) of the span's `tracing` parent.
    pub parent: Option<usize>,
    pub closed: bool,
}

impl LoggedSpan {
    /// The value of `field`, if the span has one.
    pub fn field(&self, field: &str) -> Option<&str> {
        self.fields.get(field).map(String::as_str)
    }
}

/// A `tracing` layer that keeps every span: its name, its fields, its
/// parent and whether it has closed, so a test can assert how the daemon's
/// spans nest and which trace ids they carry (`trace_id`, `span_id`,
/// `parent_span_id`, recorded by `exec::adopt_trace` whether or not export
/// is on). Install it with `tracing::subscriber::set_default` on a
/// current-thread runtime: the daemon's tasks then run on the test's thread
/// and report to it, and no global subscriber is involved. In a test binary
/// with no global subscriber, a thread-local one can miss callsites another
/// libtest thread registered first; there, install it process-wide and pick
/// a test's spans out by trace id (`crates/minimal/tests/otel_cli.rs`).
#[derive(Clone, Default)]
pub struct SpanLog(Arc<Mutex<SpanLogInner>>);

#[derive(Default)]
struct SpanLogInner {
    spans: Vec<LoggedSpan>,
    /// The open span each live `tracing` id stands for (ids are reused
    /// once a span closes).
    open: std::collections::HashMap<u64, usize>,
}

impl SpanLog {
    /// The log, whether or not a panicking test thread poisoned it.
    fn inner(&self) -> std::sync::MutexGuard<'_, SpanLogInner> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Every span seen so far, in creation order.
    pub fn spans(&self) -> Vec<LoggedSpan> {
        self.inner().spans.clone()
    }

    /// The spans named `name` whose `field` is `value`.
    pub fn find(&self, name: &str, field: &str, value: &str) -> Vec<LoggedSpan> {
        self.spans()
            .into_iter()
            .filter(|s| s.name == name && s.field(field) == Some(value))
            .collect()
    }

    /// The one span named `name` whose `field` is `value`; panics, listing
    /// every span, unless there is exactly one.
    #[expect(
        clippy::unwrap_used,
        reason = "test scaffolding: the assert above leaves exactly one"
    )]
    pub fn one(&self, name: &str, field: &str, value: &str) -> LoggedSpan {
        let found = self.find(name, field, value);
        assert_eq!(
            found.len(),
            1,
            "{name}{{{field}={value}}}: {found:?} among {:#?}",
            self.spans()
        );
        found.into_iter().next().unwrap()
    }

    /// The `tracing` parent of `span`, if it has one.
    pub fn parent_of(&self, span: &LoggedSpan) -> Option<LoggedSpan> {
        let spans = self.spans();
        span.parent.and_then(|i| spans.get(i).cloned())
    }
}

/// Collects field values for [`SpanLog`].
struct FieldVisitor<'a>(&'a mut std::collections::BTreeMap<String, String>);

impl tracing::field::Visit for FieldVisitor<'_> {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }
}

impl<S> tracing_subscriber::Layer<S> for SpanLog
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        cx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let parent_id = cx
            .span(id)
            .and_then(|s| s.parent())
            .map(|p| p.id().into_u64());
        let mut fields = std::collections::BTreeMap::new();
        attrs.record(&mut FieldVisitor(&mut fields));
        let mut log = self.inner();
        let parent = parent_id.and_then(|p| log.open.get(&p).copied());
        log.spans.push(LoggedSpan {
            name: attrs.metadata().name(),
            fields,
            parent,
            closed: false,
        });
        let index = log.spans.len() - 1;
        log.open.insert(id.into_u64(), index);
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut log = self.inner();
        if let Some(i) = log.open.get(&id.into_u64()).copied()
            && let Some(span) = log.spans.get_mut(i)
        {
            values.record(&mut FieldVisitor(&mut span.fields));
        }
    }

    fn on_close(&self, id: tracing::span::Id, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut log = self.inner();
        if let Some(i) = log.open.remove(&id.into_u64())
            && let Some(span) = log.spans.get_mut(i)
        {
            span.closed = true;
        }
    }
}

/// A minimald instance running against a tempdir, ready to accept
/// in-memory ssh connections.
pub struct TestServer {
    /// Public so tests can poke at server state directly (e.g. create
    /// sessions via the manager handle) before issuing RPCs.
    pub state: ServerStateHandle,
    russh_config: Arc<russh::server::Config>,
    _temp: TempDir,
}

impl TestServer {
    /// Makes this server refuse `rpcs` as a daemon of an older release
    /// refuses an RPC added after it: with a channel failure on the
    /// subsystem request, and nothing more on the channel.
    pub async fn set_unserved_rpcs(&self, rpcs: Vec<&'static str>) {
        self.state.set_unserved_rpcs(rpcs).await;
    }

    /// Makes this server answer an unforced `Shutdown` as a daemon with a
    /// live shell does, refusing and stopping nothing, for a test that
    /// cannot run a shell in this harness.
    pub async fn set_boxes_busy(&self, busy: bool) {
        self.state.set_boxes_busy(busy).await;
    }

    /// Records `port` as the port the hostname proxy serves on, as a daemon
    /// that started its proxy does, so `ListSessions` reports it. A harness
    /// server never starts the proxy itself.
    pub async fn set_hostname_proxy_port(&self, port: u16) {
        self.state.set_hostname_proxy_port(port).await;
    }

    /// Spins up a fresh server backed by an empty tempdir. The tempdir
    /// lives as long as the [`TestServer`].
    pub async fn new() -> Self {
        Self::new_in(TempDir::new().unwrap()).await
    }

    /// Tears this server down (dropping its actor handles) and hands back
    /// its state dir, so a follow-up [`TestServer::new_in`] can boot a
    /// "restarted daemon" against the same on-disk state.
    pub fn into_state_dir(self) -> TempDir {
        self._temp
    }

    /// Spins up a server backed by `temp`, which may already hold a
    /// previous server's state — the daemon-restart path: a test hands
    /// one server's [`Self::into_state_dir`] to a second server to prove
    /// per-session state survives a restart.
    pub async fn new_in(temp: TempDir) -> Self {
        Self::over(config_in(&temp, false), temp).await
    }

    /// [`Self::new_in`] on a daemon that opted out of the deny-all egress
    /// default (NET-077): the same server, but one whose boxes with no
    /// `egress` section keep the earlier allow-all. Every other harness
    /// server runs the default this build ships — in force (NET-074), so its
    /// own-address boxes with no `egress` section reach nothing outside
    /// themselves.
    pub async fn new_opted_out_in(temp: TempDir) -> Self {
        Self::over(config_in(&temp, true), temp).await
    }

    /// Boots a server on `config`, owning `temp` for its lifetime. The two
    /// public constructors differ only in the config's `deny_all_opt_out`.
    async fn over(config: Config, temp: TempDir) -> Self {
        let state = ServerStateHandle::new(config, None).await.unwrap();
        // `Server::run` installs the housekeeping actor; a harness server never
        // runs it, so do the same here — otherwise the `CleanCache` RPC has
        // nothing to ask. Its own timer won't fire inside a test's lifetime.
        let maintenance =
            crate::maintenance::spawn(state.clone(), tokio_util::sync::CancellationToken::new());
        state.set_maintenance(maintenance).await;

        let host_key = state.host_key().await.unwrap();
        let russh_config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            nodelay: true,
            ..Default::default()
        });

        Self {
            state,
            russh_config,
            _temp: temp,
        }
    }

    /// Opens an authenticated ssh session against this server, using a
    /// `UnixStream` pair to bridge the two halves in-process.
    ///
    /// The server-side task is detached; it stays alive as long as the
    /// returned [`TestClient`] keeps its half of the pair open.
    pub async fn connect(&self) -> TestClient {
        let (server_side, client_side) = UnixStream::pair().unwrap();

        // `russh::server::run_stream` (called inside `Connection::from_socket`)
        // performs the initial SSH-id read before returning, so we have to
        // drive it concurrently with `connect_stream` on the client side
        // — otherwise the two halves deadlock against the empty pipe.
        //
        // `was_local_uds = true` mirrors how the real server marks
        // local-domain-socket connections; it flips `auth_none` to
        // accept without prompting for a credential.
        let russh_config = self.russh_config.clone();
        let state = self.state.clone();
        let server_setup = async move {
            let (_conn, session_fut) =
                Connection::from_stream(server_side, russh_config, state, true)
                    .await
                    .expect("handshake in test harness");
            crate::traced::spawn(session_fut);
        };

        let client_config = Arc::new(russh::client::Config::default());
        let client_setup =
            russh::client::connect_stream(client_config, client_side, TestClientHandler);

        let (_, handle) = tokio::join!(server_setup, client_setup);
        let mut handle = handle.unwrap();
        let auth = handle.authenticate_none("test").await.unwrap();
        assert!(auth.success(), "auth_none should succeed on local UDS");

        TestClient { handle }
    }

    /// Binds a `UnixListener` at `sock` and spawns an accept loop wired
    /// through the same russh stack `connect()` uses, so external clients
    /// (e.g. an OpenSSH process driven by `git push`) can dial the test
    /// server over a real UDS rather than the in-memory pair.
    ///
    /// Like the daemon's own accept loop, it ends, closing the listener, once
    /// a `Shutdown` RPC is accepted, so a client that waits for the socket to
    /// refuse (`min stop` against a native daemon) sees it do so.
    pub async fn listen_on_uds(&self, sock: &Path) {
        let listener = UnixListener::bind(sock).unwrap();
        let russh_config = self.russh_config.clone();
        let state = self.state.clone();
        let shutdown = state.shutdown_token().await;
        crate::traced::spawn(async move {
            loop {
                let socket = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    accepted = listener.accept() => match accepted {
                        Ok((socket, _)) => socket,
                        Err(_) => break,
                    },
                };
                let russh_config = russh_config.clone();
                let state = state.clone();
                crate::traced::spawn(async move {
                    let (_conn, session_fut) =
                        match Connection::from_stream(socket, russh_config, state, true).await {
                            Ok(conn) => conn,
                            Err(_) => return,
                        };
                    let _ = session_fut.await;
                });
            }
        });
    }

    /// Lists an exec of id `exec_id` as running in the box `box_id`, as the
    /// daemon lists an exec it started (BOX-159), with no process behind
    /// it. A read of the box returns it until [`ListedExec::end`].
    #[must_use]
    pub fn list_running_exec(
        &self,
        box_id: boxes::SessionId,
        exec_id: &str,
        argv: &[&str],
        pty: bool,
    ) -> ListedExec {
        let id = minimald_rpc::exec::ExecId::parse(exec_id).expect("an exec id the daemon mints");
        let mode = if pty {
            minimald_rpc::exec::ExecMode::Tty
        } else {
            minimald_rpc::exec::ExecMode::Detached
        };
        let entry = std::sync::Arc::new(crate::exec::ExecEntry::new(
            id,
            box_id,
            mode,
            argv.iter().map(|word| (*word).to_owned()).collect(),
            camino::Utf8PathBuf::from("/nonexistent/execs").join(exec_id),
            None,
        ));
        crate::exec::register_exec(std::sync::Arc::clone(&entry));
        ListedExec(entry)
    }

    /// Bring a session up (make it "live") by looking it up in the
    /// sessions manager. A persisted session is not "live" until
    /// `get_session` is called, which starts the session actor.
    pub async fn bring_session_up(&self, session_id: boxes::SessionId) {
        let mngr = self.state.sessions_manager().await;
        mngr.get_session(crate::box_manager::BoxKeyPredicate::Id(session_id))
            .await
            .expect("get_session RPC should succeed")
            .expect("session should be retrievable");
    }

    /// Seed a project mfile into a session's daemon-side workspace,
    /// standing in for the client's `WorkspaceFilesTarZst` upload.
    ///
    /// The composer reads a session's project config out of its workspace,
    /// never from the record's `project_path` — that's a path on the
    /// *client's* machine. So a test that wants `ConfigureLoadout` to see a
    /// project seeds it here, between `CreateSession` and `ConfigureLoadout`,
    /// exactly where a real client streams its files up.
    pub async fn seed_workspace_mfile(&self, session_id: boxes::SessionId, contents: &str) {
        tokio::fs::write(
            self.workspace_dir(session_id).await.join(mfile::MFILE_NAME),
            contents,
        )
        .await
        .expect("seeding the workspace mfile should succeed");
    }

    /// The daemon-side tree of the box `session_id`: the files a removal
    /// deletes.
    pub async fn workspace_dir(&self, session_id: boxes::SessionId) -> std::path::PathBuf {
        let mngr = self.state.sessions_manager().await;
        let paths = mngr
            .get_session(crate::box_manager::BoxKeyPredicate::Id(session_id))
            .await
            .expect("get_session RPC should succeed")
            .expect("session should be retrievable")
            .paths()
            .await
            .expect("the session actor should be live");
        paths.working.as_utf8_path().as_std_path().to_path_buf()
    }
}

/// The harness's `Config` for `temp`: every field where a test server
/// follows a real daemon's start path — ephemeral host key, the tempdir's
/// state and cache, a switch /24 derived from the instance id. The one
/// field a test chooses is `deny_all_opt_out` (NET-077): whether this
/// server opts out of the deny-all egress default. `false` — what every
/// harness server but an opted-out one runs — is what a daemon started
/// without the flag gets.
fn config_in(temp: &TempDir, deny_all_opt_out: bool) -> Config {
    let path = Utf8PathBuf::from_path_buf(temp.path().to_path_buf())
        .expect("a tempdir path is utf-8 on every host the harness runs on");
    let state_dir = DaemonAbsPath::try_new(path.clone())
        .expect("the tempdir lives under the host's tmp root, an absolute path");
    let cache_dir = DaemonAbsPath::try_new(path).expect("as above: the tempdir path is absolute");
    Config {
        host_key: HostKey::Ephemeral,
        minimal_state_dir: state_dir,
        minimal_cache_dir: cache_dir,
        gvproxy_bin: None,
        in_microvm: false,
        state_volume_mounted: false,
        // A harness server never starts the host-side proxies, so there
        // is no port to pin: `None` (default-then-select) keeps the field
        // absent from the RPC replies a test inspects unless a test
        // drives the proxy startup itself.
        hostname_proxy_port: None,
        zone_answerer_port: None,
        // `None` derives the switch /24 from the instance id, the same
        // start path a real daemon takes.
        switch_subnet_octet: None,
        // No identity dir: the harness persists nothing and takes no
        // runtime-dir lock, deriving the octet from the per-start id.
        daemon_identity_dir: None,
        deny_all_opt_out,
        // Off, not live: the harness runs unconfined on hosts that are
        // themselves restricted (CI's Ubuntu runners, the lima guest) and
        // never starts a sandbox, so a live probe would refuse every create
        // here for a reason no test is about. A gate test fixes a verdict
        // through `ServerStateHandle::set_user_namespace_gate`.
        user_namespace_gate: crate::server::UsernsGate::Off,
        // The tempdir, not the host's home: a Box Egress Proxy published on
        // the test host would otherwise decide which creates the harness
        // daemon refuses.
        home: Some(temp.path().to_path_buf()),
    }
}

/// Dials an already-listening minimald UDS and returns an authenticated
/// [`TestClient`].
///
/// Unlike [`TestServer::connect`], which bridges an in-memory pair straight
/// into `Connection::from_stream`, this drives a real `UnixStream` against a
/// server's `UnixListener` — so it exercises the actual `Server::run` accept
/// loop, which is what the shutdown-drain tests need.
/// An exec that [`TestServer::list_running_exec`] lists as running.
pub struct ListedExec(std::sync::Arc<crate::exec::ExecEntry>);

impl ListedExec {
    /// Ends the exec with exit code 0, so a read of its box no longer lists
    /// it.
    pub fn end(&self) {
        self.0.finish(crate::exec::ExecExit {
            code: Some(0),
            reason: crate::exec::ExecExitReason::Exited,
        });
    }
}

pub async fn connect_uds(sock: &Path) -> TestClient {
    let stream = UnixStream::connect(sock).await.unwrap();
    let client_config = Arc::new(russh::client::Config::default());
    let mut handle = russh::client::connect_stream(client_config, stream, TestClientHandler)
        .await
        .unwrap();
    let auth = handle.authenticate_none("test").await.unwrap();
    assert!(auth.success(), "auth_none should succeed on local UDS");
    TestClient { handle }
}

/// An authenticated client connection against a [`TestServer`].
pub struct TestClient {
    handle: russh::client::Handle<TestClientHandler>,
}

impl TestClient {
    /// Performs a single oneshot RPC end-to-end.
    ///
    /// Opens a session channel, requests the subsystem named by `R`,
    /// writes the JSON-serialized request, half-closes the write side,
    /// reads the response to EOF, and decodes it.
    ///
    /// Panics on any transport or codec failure — appropriate for unit
    /// tests, which want loud failure rather than recovery.
    pub async fn call<R: OneshotSshRpc>(&mut self, req: &R::Request<'_>) -> R::Response {
        self.call_with_env::<R>(&[], req).await
    }

    /// [`Self::call`], with `env` set on the channel first (as `min` sets
    /// `TRACEPARENT`).
    #[expect(
        clippy::unwrap_used,
        reason = "test scaffolding: a transport failure must fail the test loudly, as in `call`"
    )]
    pub async fn call_with_env<R: OneshotSshRpc>(
        &mut self,
        env: &[(&str, &str)],
        req: &R::Request<'_>,
    ) -> R::Response {
        let mut channel = self.handle.channel_open_session().await.unwrap();
        for (name, value) in env {
            channel.set_env(true, *name, *value).await.unwrap();
        }
        channel.request_subsystem(true, R::NAME).await.unwrap();

        let body = serde_json_lenient::to_vec(req).expect("request serializes");
        channel.data_bytes(body).await.unwrap();
        channel.eof().await.unwrap();

        let mut resp_buf = Vec::with_capacity(1024);
        let mut err_buf = Vec::new();
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => resp_buf.extend_from_slice(&data),
                russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                    err_buf.extend_from_slice(&data)
                }
                _ => {}
            }
        }

        if !err_buf.is_empty() {
            panic!(
                "{} RPC failed on the daemon side: {}",
                R::NAME,
                String::from_utf8_lossy(&err_buf)
            );
        }

        serde_json_lenient::from_slice(&resp_buf).expect("response deserializes")
    }

    /// Opens an SFTP session attached to the given minimald session.
    ///
    /// Sets `MINIMAL_SESSION_ID` on the channel (the env-var contract the
    /// server uses to scope the SFTP subsystem to a session), then requests
    /// the `sftp` subsystem and hands the channel stream to the SFTP client.
    pub async fn open_sftp(&mut self, session_id: SessionId) -> russh_sftp::client::SftpSession {
        let channel = self.handle.channel_open_session().await.unwrap();
        channel
            .set_env(true, "MINIMAL_SESSION_ID", session_id.to_string())
            .await
            .unwrap();
        channel.request_subsystem(true, "sftp").await.unwrap();
        russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .unwrap()
    }

    /// Opens a session channel, applies `env`, and requests the named
    /// subsystem, returning the live channel so the caller can stream
    /// arbitrary bytes through it (e.g. a zstd-compressed tarball).
    pub async fn open_subsystem(
        &mut self,
        subsystem: &str,
        env: &[(&str, &str)],
    ) -> russh::Channel<russh::client::Msg> {
        let channel = self.handle.channel_open_session().await.unwrap();
        for (name, value) in env {
            channel.set_env(true, *name, *value).await.unwrap();
        }
        channel.request_subsystem(true, subsystem).await.unwrap();
        channel
    }

    /// Opens an interactive shell channel attached to the given minimald
    /// session, mirroring what a real client does: sets `MINIMAL_SESSION_ID`,
    /// negotiates a PTY, then issues a `shell` request. Returns the live
    /// channel so the caller can write stdin and drain stdout/teardown itself.
    pub async fn open_shell(
        &mut self,
        session_id: SessionId,
    ) -> russh::Channel<russh::client::Msg> {
        self.open_shell_with_term_and_keys(session_id, "xterm", &[])
            .await
    }

    /// [`Self::open_shell`], naming the terminal type the PTY request
    /// carries. `TERM` is a per-connection fact the daemon applies on every
    /// attach, so a test that cares which terminal is on the other end — or
    /// that re-attaches from a different one — has to be able to say.
    pub async fn open_shell_with_term(
        &mut self,
        session_id: SessionId,
        term: &str,
    ) -> russh::Channel<russh::client::Msg> {
        self.open_shell_with_term_and_keys(session_id, term, &[])
            .await
    }

    /// Like [`Self::open_shell`], but also sets session-key env vars on the
    /// channel — mirroring a `min` client that negotiated a remapped leader
    /// chord. Each `(name, value)` pair is sent via `set_env` before the PTY
    /// and shell requests, so the daemon parses them from the channel's env
    /// vars at attach.
    pub async fn open_shell_with_keys(
        &mut self,
        session_id: SessionId,
        keys: &[(&str, &str)],
    ) -> russh::Channel<russh::client::Msg> {
        self.open_shell_with_term_and_keys(session_id, "xterm", keys)
            .await
    }

    /// [`Self::open_shell_with_term`] plus [`Self::open_shell_with_keys`]:
    /// names both the terminal type the PTY request carries and the
    /// session-key env vars set before it.
    pub async fn open_shell_with_term_and_keys(
        &mut self,
        session_id: SessionId,
        term: &str,
        keys: &[(&str, &str)],
    ) -> russh::Channel<russh::client::Msg> {
        let channel = self.handle.channel_open_session().await.unwrap();
        channel
            .set_env(true, crate::MINIMAL_SESSION_ID_ENV, session_id.to_string())
            .await
            .unwrap();
        for (name, value) in keys {
            channel.set_env(true, *name, *value).await.unwrap();
        }
        channel
            .request_pty(true, term, 80, 24, 0, 0, &[])
            .await
            .unwrap();
        channel.request_shell(true).await.unwrap();
        channel
    }

    /// Opens a fresh session channel, applies `env` and optionally a PTY,
    /// fires an `exec` request for `command`, writes `stdin`, then drains
    /// the channel to completion.
    ///
    /// `Ok(ExecOutcome)` when the server accepted the exec request — the
    /// process ran (with whatever exit code or signal). `Err(ExecRejected)`
    /// when the server returned `SSH_MSG_CHANNEL_FAILURE`, i.e. the request
    /// was refused before a process ever started.
    pub async fn exec(
        &mut self,
        env: &[(&str, &str)],
        request_pty: bool,
        command: &str,
        stdin: &[u8],
    ) -> Result<ExecOutcome, ExecRejected> {
        use russh::ChannelMsg;

        let mut channel = self.handle.channel_open_session().await.unwrap();
        for (name, value) in env {
            channel.set_env(true, *name, *value).await.unwrap();
        }
        if request_pty {
            // Any plausible pty params will do; the server only cares
            // that *some* pty was negotiated.
            channel
                .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                .await
                .unwrap();
        }
        channel.exec(true, command).await.unwrap();
        if !stdin.is_empty() {
            channel.data_bytes(stdin.to_vec()).await.unwrap();
        }
        // Close write half so `cat`-style commands see EOF and exit.
        channel.eof().await.unwrap();

        // Replies arrive in request order on a single channel: one per
        // set_env, optionally one for request_pty, then one for exec.
        // env/pty requests on a fresh channel can't fail, so any
        // CHANNEL_FAILURE we see is necessarily the exec request's.
        let expected_replies_before_exec = env.len() + usize::from(request_pty);
        let mut seen_request_reply = 0usize;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_status = None;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Success => seen_request_reply += 1,
                ChannelMsg::Failure => {
                    assert!(
                        seen_request_reply >= expected_replies_before_exec,
                        "unexpected CHANNEL_FAILURE before exec request reply \
                         (saw {seen_request_reply}, expected at least \
                         {expected_replies_before_exec})",
                    );
                    return Err(ExecRejected);
                }
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
                _ => {}
            }
        }

        Ok(ExecOutcome {
            stdout,
            stderr,
            exit_status,
        })
    }
}

/// Result of a successful SSH `exec` request — the server accepted the
/// request, the process ran (possibly aborted), and the channel closed
/// cleanly.
#[derive(Debug)]
pub struct ExecOutcome {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// `Some` when the server reported a numeric exit code; `None` when
    /// the channel closed without one (e.g. signal-terminated).
    pub exit_status: Option<u32>,
}

/// Marker for an exec request the server refused at the request layer
/// via `SSH_MSG_CHANNEL_FAILURE`, before any process was spawned.
#[derive(Debug, PartialEq, Eq)]
pub struct ExecRejected;

pub(crate) struct TestClientHandler;

impl russh::client::Handler for TestClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // Tests run against an ephemeral key we just generated, so
        // there is nothing to check.
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// CreateSession test helpers
// ---------------------------------------------------------------------------

/// Build a `CreateSessionRequest` with sensible defaults for tests
/// that only care about `name` and `project_path`.
pub fn create_session_req(name: &str, project: &str) -> minimald_rpc::CreateSessionRequest {
    // No version assertion: the harness's client *is* this daemon's build,
    // and the version gate has its own tests.
    minimald_rpc::CreateSessionRequest::new(
        name,
        paths::HostAbsPath::try_new(project).unwrap(),
        boxes::NetworkMode::default(),
        Default::default(),
    )
}

/// Unwrap the `Ready` arm of a [`minimald_rpc::ConfigureLoadoutResponse`],
/// for a caller that expects its contribution to compose in one shot.
pub fn unwrap_ready(resp: minimald_rpc::ConfigureLoadoutResponse) {
    match resp {
        minimald_rpc::ConfigureLoadoutResponse::Materialized => {}
        minimald_rpc::ConfigureLoadoutResponse::Pending { .. } => {
            panic!("expected Ready variant, got Pending")
        }
    }
}

/// Drive the client half of the whole create flow — `CreateSession`,
/// `ConfigureLoadout`, and `FinalizeSession` — and return the
/// session's id. The result is an `Active` session ready to attach.
///
/// The workspace is left empty (so the composition has no patches
/// and no upload is needed) and the composition itself is empty
/// (empty client contribution + empty project mfile), so
/// `ConfigureLoadout` returns `Materialized` in one shot and
/// `FinalizeSession` succeeds against an empty patches dir. A test
/// that wants a project in the mix seeds the workspace in between
/// and drives the RPCs itself.
pub async fn create_configured_session(
    client: &mut TestClient,
    name: &str,
    project: &str,
) -> SessionId {
    let id = create_unfinalized_session(client, name, project).await;
    finalize_configured_session(client, id).await;
    id
}

/// [`create_configured_session`] up to, but not including, the finalize:
/// the box is composed and its tree exists, as after the client's
/// workspace upload. A test seeds the tree here, so the files are part of
/// the box as created, then calls [`finalize_configured_session`].
pub async fn create_unfinalized_session(
    client: &mut TestClient,
    name: &str,
    project: &str,
) -> SessionId {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let id = client
        .call::<CreateSession>(&create_session_req(name, project))
        .await
        .unwrap()
        .id;
    unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    id
}

/// Finalizes the box `id` that [`create_unfinalized_session`] created.
pub async fn finalize_configured_session(client: &mut TestClient, id: SessionId) {
    use minimald_rpc::{FinalizeSession, FinalizeSessionRequest};
    // Empty composition → no patches. FinalizeSession short-
    // circuits the marker check in that case (there's nothing to
    // upload), so calling it directly is fine.
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        minimald_rpc::Errorable::Ok(_) => {}
        minimald_rpc::Errorable::Err { error } => {
            panic!("FinalizeSession failed in create_configured_session: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    /// The harness's create request is the shared constructor's, with the
    /// default network and policy: a field the constructor gains reaches
    /// every harness-driven create without an edit here.
    #[test]
    fn harness_create_request_uses_the_constructor() {
        assert_eq!(
            super::create_session_req("harness-box", "/uwu"),
            minimald_rpc::CreateSessionRequest::new(
                "harness-box",
                paths::HostAbsPath::try_new("/uwu").unwrap(),
                boxes::NetworkMode::default(),
                Default::default(),
            )
        );
    }
}
