//! Test scaffolding for RPC handlers: a real [`ServerStateHandle`] over a tempdir and a real russh
//! client on an in-memory `UnixStream` pair. Nothing is mocked.

#![cfg(any(test, feature = "test-support"))]

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use boxes::BoxId;
use camino::Utf8PathBuf;
use paths::DaemonAbsPath;
use russh::keys::PublicKeyOrCertificate;
use tempfile::TempDir;
use tokio::net::{UnixListener, UnixStream};
use tracing_subscriber::fmt::MakeWriter;

use minimald_rpc::OneshotSshRpc;

use crate::connection::Connection;
use crate::server::{Config, HostKey, ServerStateHandle};

/// Whether `test`, which starts a sandbox with its files in `dir`, must be skipped on this host. It
/// prints the reason.
///
/// # Panics
///
/// With `SANDBOX_NO_SKIP` set, instead of skipping. CI sets it in the job where these tests are known
/// to run.
#[cfg(target_os = "linux")]
#[must_use]
pub fn skip_without_sandbox(test: &str, dir: &Path) -> bool {
    use nix::sys::statvfs::{FsFlags, statvfs};
    let restriction = sandbox::user_namespaces_restriction().map(|reason| reason.to_string());
    // The sandbox remounts its root file system, which a sandbox in a sandbox cannot do on such a
    // mount, and runs from it.
    let mount = || {
        statvfs(dir)
            .is_ok_and(|found| {
                found
                    .flags()
                    .intersects(FsFlags::ST_NODEV | FsFlags::ST_NOEXEC)
            })
            .then(|| format!("{} is mounted nodev or noexec", dir.display()))
    };
    let Some(reason) = restriction.or_else(mount) else {
        return false;
    };
    assert!(
        std::env::var_os("SANDBOX_NO_SKIP").is_none(),
        "{test} cannot start a sandbox: {reason}"
    );
    eprintln!("skipping {test}: this host cannot start a sandbox: {reason}");
    true
}

/// A `MakeWriter` that accumulates writes in a shared buffer, so a test can assert on the fields
/// of an emitted `tracing` event.
#[derive(Clone, Default)]
pub struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl CaptureWriter {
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

/// The process-wide capture buffer, installing the global `tracing` subscriber on first call
/// (`set_global_default` accepts one per process). Under nextest each test is its own process.
/// Under libtest (`just test-cross`) every test in the binary shares this subscriber, so
/// assertions on the buffer must use `contains`.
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

#[derive(Clone, Debug)]
pub struct LoggedSpan {
    pub name: &'static str,
    /// Every field value, at creation or recorded later (`Span::record`):
    /// a `&str` as is, anything else in its `Debug` form.
    pub fields: std::collections::BTreeMap<String, String>,
    pub parent: Option<usize>,
    pub closed: bool,
}

impl LoggedSpan {
    pub fn field(&self, field: &str) -> Option<&str> {
        self.fields.get(field).map(String::as_str)
    }
}

/// A `tracing` layer that records every span's name, fields, parent and whether it closed.
/// Install it with `tracing::subscriber::set_default` on a current-thread runtime, so the daemon's
/// tasks run on the test's thread and report to it. A thread-local subscriber can miss callsites
/// that another libtest thread registered first, so in a binary with no global subscriber install
/// it process-wide and pick a test's spans out by trace id.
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

    pub fn spans(&self) -> Vec<LoggedSpan> {
        self.inner().spans.clone()
    }

    pub fn find(&self, name: &str, field: &str, value: &str) -> Vec<LoggedSpan> {
        self.spans()
            .into_iter()
            .filter(|s| s.name == name && s.field(field) == Some(value))
            .collect()
    }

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

    pub fn parent_of(&self, span: &LoggedSpan) -> Option<LoggedSpan> {
        let spans = self.spans();
        span.parent.and_then(|i| spans.get(i).cloned())
    }
}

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

pub struct TestServer {
    pub state: ServerStateHandle,
    russh_config: Arc<russh::server::Config>,
    _temp: TempDir,
}

impl TestServer {
    /// Makes this server refuse `rpcs` as an older daemon refuses an RPC added after it: a channel
    /// failure on the subsystem request and nothing more.
    pub async fn set_unserved_rpcs(&self, rpcs: Vec<&'static str>) {
        self.state.set_unserved_rpcs(rpcs).await;
    }

    /// Makes an unforced `Shutdown` refuse and stop nothing, as a daemon with a live shell does,
    /// for tests that cannot run a shell here.
    pub async fn set_boxes_busy(&self, busy: bool) {
        self.state.set_boxes_busy(busy).await;
    }

    /// Records `port` as the hostname proxy's port so `ListSessions` reports it. The harness never
    /// starts the proxy.
    pub async fn set_hostname_proxy_port(&self, port: u16) {
        self.state.set_hostname_proxy_port(port).await;
    }

    pub async fn new() -> Self {
        Self::new_in(TempDir::new().unwrap()).await
    }

    /// Tears this server down and returns its state dir, so [`TestServer::new_in`] can boot a
    /// restarted daemon on the same on-disk state.
    pub fn into_state_dir(self) -> TempDir {
        self._temp
    }

    /// A server backed by `temp`, which may hold a previous server's state: the daemon-restart
    /// path.
    pub async fn new_in(temp: TempDir) -> Self {
        Self::over(config_in(&temp, false), temp).await
    }

    /// [`Self::new_in`] on a daemon that opted out of the deny-all egress default, so boxes with no
    /// `egress` section keep allow-all. Every other harness server runs the default.
    pub async fn new_opted_out_in(temp: TempDir) -> Self {
        Self::over(config_in(&temp, true), temp).await
    }

    async fn over(config: Config, temp: TempDir) -> Self {
        let state = ServerStateHandle::new(config, None).await.unwrap();
        // `Server::run` installs the housekeeping actor and a harness server never runs it, so
        // install it here. Otherwise the `CleanCache` RPC has nothing to ask.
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

    /// The server-side task is detached and lives as long as the returned [`TestClient`] keeps its
    /// half of the pair open.
    pub async fn connect(&self) -> TestClient {
        let (server_side, client_side) = UnixStream::pair().unwrap();

        // `russh::server::run_stream` (called inside `Connection::from_socket`) reads the initial
        // SSH id before returning, so drive it concurrently with `connect_stream` or the two halves
        // deadlock on the empty pipe. `was_local_uds = true` makes `auth_none` accept without a
        // credential, as for the real server's local-socket connections.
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

    /// Binds a `UnixListener` at `sock` and spawns an accept loop through the same russh stack as
    /// `connect()`, so external clients such as an OpenSSH process can dial it.
    ///
    /// Like the daemon's own accept loop, it ends and closes the listener once a `Shutdown` RPC is
    /// accepted, so a client that waits for the socket to refuse sees it do so.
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

    /// Lists an exec as running in `box_id` with no process behind it, until [`ListedExec::end`].
    #[must_use]
    pub fn list_running_exec(
        &self,
        box_id: boxes::BoxId,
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

    /// Starts the box actor, which a persisted box lacks until `get_box` is called.
    pub async fn bring_box_up(&self, box_id: boxes::BoxId) {
        let mngr = self.state.box_manager().await;
        mngr.get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
            .await
            .expect("get_session RPC should succeed")
            .expect("session should be retrievable");
    }

    /// Seeds a project mfile into a box's daemon-side workspace, standing in for the client's
    /// `WorkspaceFilesTarZst` upload. The composer reads the project config from the workspace,
    /// never from the record's `project_path`, which is a path on the client's machine.
    pub async fn seed_workspace_mfile(&self, box_id: boxes::BoxId, contents: &str) {
        tokio::fs::write(
            self.workspace_dir(box_id).await.join(mfile::MFILE_NAME),
            contents,
        )
        .await
        .expect("seeding the workspace mfile should succeed");
    }

    pub async fn workspace_dir(&self, box_id: boxes::BoxId) -> std::path::PathBuf {
        let mngr = self.state.box_manager().await;
        let paths = mngr
            .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
            .await
            .expect("get_session RPC should succeed")
            .expect("session should be retrievable")
            .paths()
            .await
            .expect("the session actor should be live");
        paths.working.as_utf8_path().as_std_path().to_path_buf()
    }
}

/// The harness's `Config` for `temp`, following a real daemon's start path. `deny_all_opt_out` is
/// the one field a test chooses.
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
        // No proxy is started, so no port is pinned. `None` keeps the field absent from RPC replies
        // unless a test drives the proxy startup.
        hostname_proxy_port: None,
        zone_answerer_port: None,
        // `None` derives the switch /24 from the instance id, as a real daemon does.
        switch_subnet_octet: None,
        // No identity dir: nothing is persisted and no runtime-dir lock is taken.
        daemon_identity_dir: None,
        deny_all_opt_out,
        // Off, not live: the harness runs unconfined on hosts that are themselves restricted (CI's
        // Ubuntu runners, the lima guest) and never starts a sandbox, so a live probe would refuse
        // every create. A gate test fixes a verdict through
        // `ServerStateHandle::set_user_namespace_gate`.
        user_namespace_gate: crate::server::UsernsGate::Off,
        // The tempdir, not the host's home: a Box Egress Proxy published on the test host would
        // otherwise decide which creates the harness daemon refuses.
        home: Some(temp.path().to_path_buf()),
    }
}

/// An exec that [`TestServer::list_running_exec`] lists as running.
pub struct ListedExec(std::sync::Arc<crate::exec::ExecEntry>);

impl ListedExec {
    /// Ends the exec with exit code 0, so reads of its box stop listing it.
    pub fn end(&self) {
        self.0.finish(crate::exec::ExecExit {
            code: Some(0),
            reason: crate::exec::ExecExitReason::Exited,
        });
    }
}

/// Dials a listening minimald UDS and returns an authenticated [`TestClient`].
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

pub struct TestClient {
    handle: russh::client::Handle<TestClientHandler>,
}

impl TestClient {
    /// Panics on any transport or codec failure.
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

    /// Sets `MINIMAL_SESSION_ID`, the env var the server uses to scope the SFTP subsystem to a
    /// session.
    pub async fn open_sftp(&mut self, box_id: BoxId) -> russh_sftp::client::SftpSession {
        let channel = self.handle.channel_open_session().await.unwrap();
        channel
            .set_env(true, "MINIMAL_SESSION_ID", box_id.to_string())
            .await
            .unwrap();
        channel.request_subsystem(true, "sftp").await.unwrap();
        russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .unwrap()
    }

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

    pub async fn open_shell(&mut self, box_id: BoxId) -> russh::Channel<russh::client::Msg> {
        self.open_shell_with_term_and_keys(box_id, "xterm", &[])
            .await
    }

    /// `TERM` is a per-connection fact the daemon applies on every attach, so a test that
    /// re-attaches from another terminal must be able to set it.
    pub async fn open_shell_with_term(
        &mut self,
        box_id: BoxId,
        term: &str,
    ) -> russh::Channel<russh::client::Msg> {
        self.open_shell_with_term_and_keys(box_id, term, &[]).await
    }

    pub async fn open_shell_with_keys(
        &mut self,
        box_id: BoxId,
        keys: &[(&str, &str)],
    ) -> russh::Channel<russh::client::Msg> {
        self.open_shell_with_term_and_keys(box_id, "xterm", keys)
            .await
    }

    pub async fn open_shell_with_term_and_keys(
        &mut self,
        box_id: BoxId,
        term: &str,
        keys: &[(&str, &str)],
    ) -> russh::Channel<russh::client::Msg> {
        let channel = self.handle.channel_open_session().await.unwrap();
        channel
            .set_env(true, crate::MINIMAL_SESSION_ID_ENV, box_id.to_string())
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

    /// `Err(ExecRejected)` when the server returned `SSH_MSG_CHANNEL_FAILURE`, so the request was
    /// refused before a process started.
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

pub fn unwrap_ready(resp: minimald_rpc::ConfigureLoadoutResponse) {
    match resp {
        minimald_rpc::ConfigureLoadoutResponse::Materialized => {}
        minimald_rpc::ConfigureLoadoutResponse::Pending { .. } => {
            panic!("expected Ready variant, got Pending")
        }
    }
}

/// Drives `CreateSession`, `ConfigureLoadout` and `FinalizeSession`, returning the id of an
/// `Active` session. The workspace and composition are empty, so `ConfigureLoadout` returns
/// `Materialized` in one shot and `FinalizeSession` needs no upload. A test that wants a project
/// seeds the workspace in between and drives the RPCs itself.
pub async fn create_configured_box(client: &mut TestClient, name: &str, project: &str) -> BoxId {
    let id = create_unfinalized_box(client, name, project).await;
    finalize_configured_box(client, id).await;
    id
}

/// [`create_configured_box`] up to, but not including, the finalize:
/// the box is composed and its tree exists, as after the client's
/// workspace upload. A test seeds the tree here, so the files are part of
/// the box as created, then calls [`finalize_configured_box`].
pub async fn create_unfinalized_box(client: &mut TestClient, name: &str, project: &str) -> BoxId {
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

pub async fn finalize_configured_box(client: &mut TestClient, id: BoxId) {
    use minimald_rpc::{FinalizeSession, FinalizeSessionRequest};
    // An empty composition has no attachments, so `FinalizeSession` skips the marker check.
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        minimald_rpc::Errorable::Ok(_) => {}
        minimald_rpc::Errorable::Err { error } => {
            panic!("FinalizeSession failed in create_configured_box: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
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
