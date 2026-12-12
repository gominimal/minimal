use std::time::Duration;

use minimald_rpc::{GetVersion, Shutdown, ShutdownRequest, ShutdownResponse};
use tempfile::TempDir;

use super::*;
use crate::test_harness::connect_uds;

#[cfg(target_os = "linux")]
const BOX_LEASE: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 88, 0, 7);

fn test_config(dir: &TempDir) -> Config {
    super::test_config(dir.path())
}

#[test]
fn inactivity_deadline_spans_the_full_keepalive_budget() {
    assert_eq!(INACTIVITY_TIMEOUT, Duration::from_secs(2 * 60 * 60));
    assert!(INACTIVITY_TIMEOUT > KEEPALIVE_INTERVAL * KEEPALIVE_MAX as u32);
}

/// A client that hangs up with daemon output still unread resets the connection instead of
/// closing it. That is logged as a closed connection, not as an error.
#[test]
fn a_reset_connection_was_closed_by_its_peer() {
    use crate::connection::ConnectionError;
    use std::io::{Error, ErrorKind};

    let io = |kind| ConnectionError::Protocol(russh::Error::IO(Error::from(kind)));
    for kind in [
        ErrorKind::ConnectionReset,
        ErrorKind::UnexpectedEof,
        ErrorKind::BrokenPipe,
    ] {
        assert!(closed_by_peer(&io(kind)), "{kind:?} is the peer hanging up");
    }
    assert!(closed_by_peer(&ConnectionError::Protocol(
        russh::Error::Disconnect
    )));
    assert!(!closed_by_peer(&io(ErrorKind::PermissionDenied)));
    assert!(!closed_by_peer(&ConnectionError::Internal(
        "the session store is unreadable".to_string()
    )));
}

/// With no inactivity deadline a wedged transport write parks the session loop forever.
#[tokio::test]
async fn the_production_config_arms_the_inactivity_deadline() {
    let server = crate::test_harness::TestServer::new().await;
    let config = build_russh_config(&server.state).await.unwrap();
    assert_eq!(config.inactivity_timeout, Some(INACTIVITY_TIMEOUT));
    assert_eq!(config.keepalive_interval, Some(KEEPALIVE_INTERVAL));
    assert_eq!(config.keepalive_max, KEEPALIVE_MAX);
}

/// The node address's opening follows the port the proxy bound, which differs from the configured
/// one when the default port was busy.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn record_bound_points_the_switch_opening_at_the_bound_port() {
    let capture = crate::test_harness::captured_log();
    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let switch = state.test_switch().await;

    assert_eq!(
        state.switch_hostname_proxy_port().await,
        Some(crate::net::proxy::DEFAULT_EGRESS_PROXY_PORT),
    );

    let proxy = HostProxyStartup::Egress {
        bind_base: std::net::Ipv4Addr::LOCALHOST.into(),
        port: ProxyPort::from_config(None, crate::net::proxy::DEFAULT_EGRESS_PROXY_PORT),
    };
    proxy.record_bound(&state, 41913).await;

    assert_eq!(
        state.switch_hostname_proxy_port().await,
        Some(41913),
        "the switch opening follows the bound port"
    );
    assert_eq!(
        switch.lock().await.serving_hostname_proxy_port(),
        Some(41913),
        "a bound listener is the serving transition, publication or not"
    );
    assert_eq!(
        state.hostname_proxy_port().await,
        None,
        "the discovery field waits for the publication"
    );

    proxy
        .record_serving(&state, 41913, PortSource::Selected, 41913)
        .await;
    assert_eq!(
        state.hostname_proxy_port().await,
        Some(41913),
        "the discovery field carries the bound port"
    );
    let logged = capture.contents();
    assert_eq!(
        logged
            .matches("hostname proxy bound port 41913, not the switch opening's port 7654")
            .count(),
        1,
        "one line naming both ports: {logged}"
    );
}

/// The note makes no claim about boxes attached earlier: one still waiting at the deadline gets
/// no opening and has its own warning.
#[cfg(target_os = "linux")]
#[test]
fn switch_opening_moved_notes_only_a_mismatch() {
    let capture = crate::test_harness::captured_log();
    assert!(!note_switch_opening_moved(Some(7654), 7654));
    assert!(note_switch_opening_moved(None, 41914));
    let logged = capture.contents();
    assert!(
        !logged.contains("bound port 7654,"),
        "equal ports say nothing: {logged}"
    );
    let line = logged
        .lines()
        .find(|line| {
            line.contains("hostname proxy bound port 41914, not the switch opening's port none")
        })
        .unwrap_or_else(|| panic!("a line naming both ports: {logged}"));
    assert!(
        line.contains("INFO") && !line.contains("WARN"),
        "the note is info, not a warning: {line}"
    );
    assert!(
        line.contains(
            "every box attached from now on compiles its node-address opening at port 41914"
        ) && !line.contains("attached earlier cannot reach"),
        "the note states where boxes reach the proxy: {line}"
    );
}

#[tokio::test]
async fn log_release_runs_exactly_once() {
    use std::sync::atomic::{AtomicU32, Ordering};

    let dir = TempDir::new().unwrap();
    let count = Arc::new(AtomicU32::new(0));
    let counted = count.clone();
    let release = DaemonLogRelease::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
    });
    let state = ServerStateHandle::new(test_config(&dir), Some(release))
        .await
        .unwrap();
    state.release_log().await;
    state.release_log().await;
    assert_eq!(count.load(Ordering::SeqCst), 1, "one-shot, then a no-op");

    let none = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    none.release_log().await;
}

fn spawn_server(
    dir: &TempDir,
) -> (
    tokio::task::JoinHandle<Result<(), std::io::Error>>,
    std::path::PathBuf,
) {
    spawn_server_with(dir, test_config(dir))
}

fn spawn_server_with(
    dir: &TempDir,
    config: Config,
) -> (
    tokio::task::JoinHandle<Result<(), std::io::Error>>,
    std::path::PathBuf,
) {
    let sock = dir.path().join("minimald.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let run = crate::traced::spawn(Server::run(config, listener, None));
    (run, sock)
}

/// [`spawn_server_with`] with the built state handed back, for tests that fill the hostname
/// registry the running proxy routes against. Only the session launch path fills it.
#[cfg(target_os = "linux")]
async fn spawn_stateful_server_with(
    dir: &TempDir,
    config: Config,
) -> (
    ServerStateHandle,
    tokio::task::JoinHandle<Result<(), std::io::Error>>,
    std::path::PathBuf,
) {
    let in_microvm = config.in_microvm;
    let hostname_proxy_port = config.hostname_proxy_port;
    let zone_answerer_port = config.zone_answerer_port;
    let state = ServerStateHandle::new(config, None).await.unwrap();
    start_host_proxies(&state, in_microvm, hostname_proxy_port, zone_answerer_port).await;
    let sock = dir.path().join("minimald.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let run = crate::traced::spawn(Server::serve(state.clone(), listener));
    (state, run, sock)
}

#[tokio::test]
async fn shutdown_rpc_drives_run_to_return_once_the_client_disconnects() {
    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    {
        let mut client = connect_uds(&sock).await;
        let resp = client
            .call::<Shutdown>(&ShutdownRequest { force: false })
            .await;
        assert_eq!(resp, ShutdownResponse::ShuttingDown);
    }

    let res = tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .expect("run should return promptly once the client disconnects");
    assert!(res.unwrap().is_ok(), "run should return Ok after shutdown");
}

#[tokio::test]
async fn shutdown_rpc_returns_even_if_the_initiating_client_lingers() {
    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    let mut client = connect_uds(&sock).await;
    let resp = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    assert_eq!(resp, ShutdownResponse::ShuttingDown);

    let res = tokio::time::timeout(SHUTDOWN_GRACE + Duration::from_secs(3), run)
        .await
        .expect("run must return after the grace period aborts lingering connections");
    assert!(res.unwrap().is_ok(), "run should return Ok after shutdown");
    drop(client);
}

/// A connect during the shutdown drain is refused, not queued: a queued connect would be reset
/// when the listener closes, after its client had read a live daemon.
#[tokio::test]
async fn a_connect_during_the_shutdown_drain_is_refused_not_queued() {
    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    let mut client = connect_uds(&sock).await;
    let resp = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    assert_eq!(resp, ShutdownResponse::ShuttingDown);

    // The listener closes moments after the reply is written.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let refused = loop {
        match tokio::net::UnixStream::connect(&sock).await {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => break true,
            Err(e) => panic!("a connect during the drain failed with {e}, not a refusal"),
            Ok(_) if tokio::time::Instant::now() >= deadline => break false,
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    assert!(
        refused,
        "a connect during the drain must be refused, not accepted into the backlog"
    );
    assert!(
        !run.is_finished(),
        "the drain must still be running, or the refusal proves nothing about it"
    );

    let res = tokio::time::timeout(SHUTDOWN_GRACE + Duration::from_secs(3), run)
        .await
        .expect("run must return after the grace period aborts lingering connections");
    assert!(res.unwrap().is_ok(), "run should return Ok after shutdown");
    drop(client);
}

async fn first_conn_once_closed(
    log: &crate::test_harness::SpanLog,
) -> crate::test_harness::LoggedSpan {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(first) = log.spans().into_iter().find(|s| s.name == "conn")
                && first.closed
            {
                return first;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first conn span closes")
}

/// `min` probes the daemon's socket before every command by connecting and hanging up without an
/// SSH id line. That is not a failed handshake.
#[tokio::test]
async fn a_peer_that_hangs_up_before_the_ssh_id_is_not_a_handshake_failure() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let capture = crate::test_harness::CaptureWriter::default();
    let log = crate::test_harness::SpanLog::default();
    let _g = tracing::subscriber::set_default(
        tracing_subscriber::registry().with(log.clone()).with(
            tracing_subscriber::fmt::layer()
                .with_writer(capture.clone())
                .with_ansi(false),
        ),
    );
    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    let probe = tokio::net::UnixStream::connect(&sock).await.unwrap();
    drop(probe);
    let probe_conn = first_conn_once_closed(&log).await;
    assert_eq!(
        probe_conn.field("outcome"),
        Some("closed_before_id"),
        "{probe_conn:?}"
    );
    let mut client = connect_uds(&sock).await;
    let resp = client.call::<GetVersion>(&()).await;
    assert!(!resp.version.is_empty());

    let logged = capture.contents();
    assert!(
        !logged.contains("SSH handshake failed"),
        "a peer that hung up before the id exchange is not a failed handshake: {logged}"
    );
    assert!(
        logged.contains("peer closed before the SSH id exchange"),
        "the probe's hang-up is logged at debug: {logged}"
    );
    assert!(
        logged.matches("accepted connection").count() >= 2,
        "both the probe and the client were accepted: {logged}"
    );

    let _ = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), run).await;
}

/// `run_stream` returns once the SSH ids are exchanged, before key exchange runs in russh's task.
#[tokio::test]
async fn a_peer_that_fails_key_exchange_after_its_id_is_a_failed_handshake() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tracing_subscriber::layer::SubscriberExt as _;
    let log = crate::test_harness::SpanLog::default();
    let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    let mut peer = tokio::net::UnixStream::connect(&sock).await.unwrap();
    peer.write_all(b"SSH-2.0-not-a-client\r\n").await.unwrap();
    // A packet length no SSH implementation accepts. The daemon may close
    // before all of it is written.
    let _ = peer.write_all(&[0xff; 64]).await;
    let mut sink = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut sink)).await;
    drop(peer);

    let mut client = connect_uds(&sock).await;
    let resp = client.call::<GetVersion>(&()).await;
    assert!(!resp.version.is_empty());
    let _ = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), run).await;

    let outcomes: Vec<Option<String>> = log
        .spans()
        .iter()
        .filter(|s| s.name == "conn")
        .map(|s| s.field("outcome").map(str::to_owned))
        .collect();
    assert_eq!(
        outcomes,
        [
            Some("handshake_failed".to_owned()),
            Some("session".to_owned())
        ],
        "{:#?}",
        log.spans()
    );
}

#[tokio::test]
async fn a_peer_that_never_authenticates_is_not_a_session() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let log = crate::test_harness::SpanLog::default();
    let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let mut peer = russh::client::connect_stream(
        std::sync::Arc::new(russh::client::Config::default()),
        stream,
        crate::test_harness::TestClientHandler,
    )
    .await
    .unwrap();
    let auth = peer.authenticate_password("test", "wrong").await.unwrap();
    assert!(!auth.success());
    drop(peer);
    first_conn_once_closed(&log).await;

    let mut client = connect_uds(&sock).await;
    let resp = client.call::<GetVersion>(&()).await;
    assert!(!resp.version.is_empty());
    let _ = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), run).await;

    let outcomes: Vec<Option<String>> = log
        .spans()
        .iter()
        .filter(|s| s.name == "conn")
        .map(|s| s.field("outcome").map(str::to_owned))
        .collect();
    assert_eq!(
        outcomes,
        [
            Some("closed_before_auth".to_owned()),
            Some("session".to_owned())
        ],
        "{:#?}",
        log.spans()
    );
}

#[tokio::test]
async fn silent_client_does_not_stall_the_accept_loop() {
    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    let silent = tokio::net::UnixStream::connect(&sock).await.unwrap();

    // The bound covers the connect too: a stalled accept loop shows up there.
    let (mut client, resp) = tokio::time::timeout(Duration::from_secs(2), async {
        let mut client = connect_uds(&sock).await;
        let resp = client.call::<GetVersion>(&()).await;
        (client, resp)
    })
    .await
    .expect("a second connection must complete a handshake and RPC within 2s");
    assert!(!resp.version.is_empty(), "GetVersion must return a version");

    // Close the silent connection so shutdown does not wait out its grace.
    drop(silent);

    let _ = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), run).await;
}

#[tokio::test(start_paused = true)]
async fn silent_client_is_dropped_after_the_handshake_deadline() {
    use tokio::io::AsyncReadExt as _;

    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    let mut silent = tokio::net::UnixStream::connect(&sock).await.unwrap();
    // The paused clock auto-advances while the runtime is idle, so this read resolves once the
    // handshake deadline drops the connection.
    let mut buf = [0u8; 1];
    let closed = tokio::time::timeout(HANDSHAKE_DEADLINE + Duration::from_secs(5), async {
        loop {
            match silent.read(&mut buf).await {
                Ok(0) => break true,
                Ok(_) => {}
                Err(_) => break true,
            }
        }
    })
    .await
    .expect("the silent connection must be closed after the handshake deadline");
    assert!(closed, "the server must close the silent connection");

    let _ = tokio::time::timeout(Duration::from_secs(5), run).await;
}

#[tokio::test]
async fn dropping_a_connection_reaps_only_its_unfinalized_sessions() {
    use crate::test_harness::{create_configured_session, create_session_req};
    use minimald_rpc::{CreateSession, GetSessionRecord, GetSessionRecordRequest};

    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    let (pending_id, active_id) = {
        let mut client = connect_uds(&sock).await;
        let pending = client
            .call::<CreateSession>(&create_session_req("interrupted", "/tmp"))
            .await
            .ok()
            .expect("create pending session")
            .id;
        let active = create_configured_session(&mut client, "finalized", "/tmp").await;
        (pending, active)
    };

    // The reap runs once the socket close is observed, so poll until the Pending record is
    // gone.
    let mut client = connect_uds(&sock).await;
    let mut reaped = false;
    for _ in 0..100 {
        let pending_gone = client
            .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(pending_id))
            .await
            .record
            .is_none();
        if pending_gone {
            reaped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        reaped,
        "an unfinalized (Pending) session must be reaped when its creating connection closes",
    );
    assert!(
        client
            .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(active_id))
            .await
            .record
            .is_some(),
        "an Active session must survive the connection that created it",
    );

    let _ = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), run).await;
}

/// The reap of an unfinalized session is a child of the CreateSession `rpc` span, in the client's
/// trace, and so is the record read it sends. In the file log it stays under `conn`.
///
/// Driven through `Server::run`, because the teardown reap lives in its accept loop and
/// `TestServer::connect` does not run it.
#[tokio::test]
async fn the_reap_of_an_unfinalized_session_joins_its_creators_trace() {
    use crate::test_harness::{SpanLog, create_session_req};
    use minimald_rpc::CreateSession;
    use tracing_subscriber::layer::SubscriberExt as _;

    const TRACE: &str = "0af7651916cd43dd8448eb211c80319c";
    let env = [(
        minimald_rpc::trace::TRACEPARENT_ENV,
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
    )];
    let log = SpanLog::default();
    let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
    let dir = TempDir::new().unwrap();
    let (run, sock) = spawn_server(&dir);

    {
        let mut client = connect_uds(&sock).await;
        client
            .call_with_env::<CreateSession>(&env, &create_session_req("s", "/tmp"))
            .await
            .unwrap();
    }

    // Wait for the reap span to close: its record read is sent from inside it.
    let reap = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(reap) = log
                .find("sessions.reap_unfinalized", "trace_id", TRACE)
                .into_iter()
                .find(|s| s.closed)
            {
                return reap;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the teardown's reap span closes");

    let create = log.one("rpc", "rpc", "minimald-v1-CreateSession");
    assert_eq!(
        reap.field("parent_span_id"),
        create.field("span_id"),
        "the reap is a child of its CreateSession: {reap:?} {create:?}"
    );
    assert_eq!(
        log.parent_of(&reap).map(|p| p.name),
        Some("conn"),
        "in the file log the reap stays under its connection"
    );
    let parent = reap.field("span_id");
    let read = log
        .find("sessions.manager.message", "kind", "GetRecord")
        .into_iter()
        .find(|read| read.field("parent_span_id") == parent)
        .expect("the reap's record read is its child");
    assert_eq!(read.field("trace_id"), Some(TRACE));

    let mut client = connect_uds(&sock).await;
    let _ = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), run).await;
}

/// An attach from another connection after a creator's close but before its reap is refused by
/// the creator-only gate. The Draft shortcut would scaffold a root `minimal.toml` over the
/// half-uploaded tree. The teardown is parked just before its reap so the attach lands in that
/// window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_from_elsewhere_between_a_creators_close_and_its_reap_is_refused() {
    use crate::test_harness::create_session_req;
    use minimald_rpc::{CreateSession, GetSessionRecord, GetSessionRecordRequest};
    use russh::ChannelMsg;
    use tokio::io::AsyncWriteExt as _;

    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("minimald.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let run = tokio::spawn(Server::serve(state.clone(), listener));

    let mut creator = connect_uds(&sock).await;
    let mut other = connect_uds(&sock).await;
    let id = creator
        .call::<CreateSession>(&create_session_req("abandoned-mid-upload", "/tmp"))
        .await
        .ok()
        .expect("create session")
        .id;
    let (parked, release) = reap_seam::hold(id);
    let working = state
        .sessions_manager()
        .await
        .get_session(box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("session should resolve")
        .paths()
        .await
        .expect("paths should resolve")
        .working
        .as_utf8_path()
        .to_owned();

    // The noise is incompressible and several zstd blocks long, so the first half of the upload
    // already carries the small file whole.
    let noise: Vec<u8> = (0..512 * 1024u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let mut tar = async_tar::Builder::new(Vec::new());
    for (path, contents) in [("first.txt", &b"first\n"[..]), ("big.bin", &noise[..])] {
        let mut header = async_tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, contents).await.unwrap();
    }
    let mut encoder = async_compression::tokio::write::ZstdEncoder::new(Vec::new());
    encoder
        .write_all(&tar.into_inner().await.unwrap())
        .await
        .unwrap();
    encoder.shutdown().await.unwrap();
    let payload = encoder.into_inner();
    let upload = creator
        .open_subsystem(
            crate::rpc::STREAM_WORKSPACE_FILES,
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
        )
        .await;
    upload.data(&payload[..payload.len() / 2]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !working.join("first.txt").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first half of the upload should start unpacking");

    drop(upload);
    drop(creator);
    tokio::time::timeout(Duration::from_secs(10), parked)
        .await
        .expect("the creator's teardown should reach its reap")
        .expect("the teardown should park, not skip the seam");

    // The torn-down upload clears its own mark on the way out, and until it has the attach is
    // refused for that instead.
    let refusal = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let mut channel = other.open_shell(id).await;
            let mut out = Vec::new();
            while let Some(msg) = channel.wait().await {
                if let ChannelMsg::Data { data } = msg {
                    out.extend_from_slice(&data);
                }
            }
            let out = String::from_utf8_lossy(&out).into_owned();
            if !out.contains("session is still receiving its workspace upload") {
                break out;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("an attach in the window must be refused, not mint a shell");
    assert!(
        refusal.contains("session isn't attachable yet"),
        "an attach before the creator's reap must be refused, got: {refusal:?}"
    );
    assert!(
        !working.join(mfile::MFILE_NAME).exists(),
        "a refused attach must not scaffold the half-uploaded workspace"
    );
    assert_eq!(
        other
            .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(id))
            .await
            .record
            .map(|record| record.status),
        Some(::boxes::BoxState::Pending),
        "the refused attach must leave the session unfinalized for the reap"
    );

    let _ = release.send(());
    let mut reaped = false;
    for _ in 0..500 {
        if other
            .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(id))
            .await
            .record
            .is_none()
        {
            reaped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        reaped,
        "the session a creator abandoned mid-upload must be reaped"
    );

    let _ = other
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), run).await;
}

#[cfg(target_os = "linux")]
#[derive(Clone, Default)]
struct CaptureWriter(Arc<std::sync::Mutex<Vec<u8>>>);

#[cfg(target_os = "linux")]
impl CaptureWriter {
    fn contents(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[cfg(target_os = "linux")]
impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl tracing_subscriber::fmt::MakeWriter<'_> for CaptureWriter {
    type Writer = CaptureWriter;
    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

#[cfg(target_os = "linux")]
fn logged_next_retries(log: &str) -> Vec<&str> {
    log.match_indices("next_retry=")
        .map(|(start, _)| {
            let rest = &log[start + "next_retry=".len()..];
            rest.split([' ', '\n', ',']).next().unwrap_or_default()
        })
        .collect()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn listener_retries_with_backoff() {
    let held = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = held.local_addr().unwrap();

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let retrier = crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: addr.ip(),
            // A configured port's bind failure is the operator's to clear, never a
            // relocation.
            port: ProxyPort::Pinned(addr.port()),
        },
        false,
        HostExpose::Shuttle,
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    ));

    let mut saw_three_warnings = false;
    for _ in 0..200 {
        if buf
            .contents()
            .matches("could not bind its listener")
            .count()
            >= 3
        {
            saw_three_warnings = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        saw_three_warnings,
        "expected three failure warnings while the address is held, got: {}",
        buf.contents()
    );
    let note = state
        .proxy_unavailable()
        .await
        .expect("a held address must be recorded as the unavailable note");
    assert!(
        note.contains("could not bind") && note.contains("Remedy"),
        "the note must carry the reason and the remedy, got: {note}"
    );

    let logged = buf.contents();
    let delays = logged_next_retries(&logged);
    assert_eq!(
        &delays[..3.min(delays.len())],
        &["5ms", "10ms", "20ms"][..3.min(delays.len())],
        "retry delays must grow with backoff and cap, got: {delays:?}"
    );
    assert!(
        delays.iter().skip(3).all(|d| *d == "20ms"),
        "retries past the cap must wait the cap, got: {delays:?}"
    );

    drop(held);
    tokio::time::timeout(Duration::from_secs(5), retrier)
        .await
        .expect("the retry must finish once the address frees")
        .expect("the retry task must not panic");
    assert!(
        state.proxy_unavailable().await.is_none(),
        "recovery must clear the unavailable note without a restart"
    );
    let logged = buf.contents();
    assert!(
        logged.contains(r#"status="recovered""#),
        "the recovery must be logged, got: {logged}"
    );
    assert!(
        logged.contains(r#"status="reachable""#),
        "the successful bind must be logged as reachable, got: {logged}"
    );
}

#[cfg(target_os = "linux")]
async fn spawn_backend_on(addr: std::net::SocketAddr, body: &'static str) {
    let backend = TcpListener::bind(addr).await.unwrap();
    crate::traced::spawn(async move {
        while let Ok((mut sock, _)) = backend.accept().await {
            crate::traced::spawn(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

                let mut scratch = [0u8; 1024];
                let _ = sock.read(&mut scratch).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            });
        }
    });
}

/// A host-address box's name reaches only a port held at `0.0.0.0`, never one held at `127.0.0.1`
/// only.
#[cfg(target_os = "linux")]
async fn spawn_backend_saying(body: &'static str) -> u16 {
    use std::net::{IpAddr, Ipv4Addr};

    let port = {
        let bind = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        bind.local_addr().unwrap().port()
    };
    spawn_backend_on(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        body,
    )
    .await;
    port
}

#[cfg(target_os = "linux")]
async fn proxy_get(proxy_addr: SocketAddr, authority: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[cfg(target_os = "linux")]
async fn wait_for_proxy_port(state: &ServerStateHandle) -> u16 {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(port) = state.hostname_proxy_port().await {
                return port;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the hostname proxy must bind and report its port")
}

/// With a handed port held busy, a VM-hosted daemon keeps retrying that port and never re-picks,
/// because the host's box table names it.
// Env is process state: nextest runs every test in its own process.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn vm_hosted_daemon_binds_handed_port() {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::guest;

    let probe = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let proxy_port = probe.local_addr().unwrap().port();
    drop(probe);
    unsafe {
        std::env::set_var(guest::HANDED_PROXY_PORT_TOKEN, proxy_port.to_string());
    }
    assert_eq!(guest::handed_proxy_port().unwrap(), Some(proxy_port));

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();

    let retry = RetryBackoff::new(Duration::from_millis(10), Duration::from_millis(100));
    crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: ProxyPort::from_config(
                guest::handed_proxy_port().unwrap(),
                crate::net::proxy::DEFAULT_EGRESS_PROXY_PORT,
            ),
        },
        true,
        HostExpose::Fixed(None),
        retry,
    ));

    assert_eq!(
        wait_for_proxy_port(&state).await,
        proxy_port,
        "the handed proxy port is bound, not re-picked"
    );

    let routed = proxy_get(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proxy_port),
        "ghost.min.internal",
    )
    .await;
    assert!(routed.contains("502"), "the handed port answers: {routed}");

    // A fresh state, so the first phase's recorded port cannot stand in for this one's.
    let probe = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let held = probe.local_addr().unwrap().port();
    unsafe { std::env::set_var(guest::HANDED_PROXY_PORT_TOKEN, held.to_string()) };
    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let drive = crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: ProxyPort::from_config(
                guest::handed_proxy_port().unwrap(),
                crate::net::proxy::DEFAULT_EGRESS_PROXY_PORT,
            ),
        },
        true,
        HostExpose::Fixed(None),
        RetryBackoff::new(Duration::from_millis(10), Duration::from_millis(50)),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !drive.is_finished(),
        "a busy handed port is retried, not abandoned"
    );
    assert_eq!(
        state.hostname_proxy_port().await,
        None,
        "a busy handed port is never re-picked"
    );
    drive.abort();
    drop(probe);
}

/// A VM-hosted daemon starts no zone answerer, because the VM host daemon's host answerer serves
/// the zone, but it still starts the hostname proxy.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn vm_hosted_daemon_starts_no_answerer() {
    use std::net::{IpAddr, Ipv4Addr};

    use hickory_proto::rr::RecordType;

    use crate::net::answerer::encode_query;

    // A free UDP port to configure as the answerer port. If the daemon starts an answerer
    // anyway, it binds and answers here.
    let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let configured = probe.local_addr().unwrap().port();
    drop(probe);

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(
        Config {
            in_microvm: true,
            zone_answerer_port: Some(configured),
            ..test_config(&dir)
        },
        None,
    )
    .await
    .unwrap();

    start_host_proxies(&state, true, None, Some(configured)).await;

    // Positive control: the hostname proxy half ran.
    let mut proxy_bound = false;
    for _ in 0..200 {
        if buf
            .contents()
            .contains("egress proxy listen address is bindable")
        {
            proxy_bound = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        proxy_bound,
        "the hostname proxy must start in a microVM as before, got: {}",
        buf.contents()
    );

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        state.zone_answerer_port().await,
        None,
        "a VM-hosted daemon reports no zone answerer: the host answerer owns the zone"
    );
    assert!(
        !buf.contents().contains("zone-answerer"),
        "no zone-answerer line may appear in a VM-hosted daemon's log, got: {}",
        buf.contents()
    );

    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    socket
        .send_to(
            &encode_query("web.min.internal.", RecordType::A),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), configured),
        )
        .unwrap();
    let mut reply = [0u8; 512];
    match socket.recv_from(&mut reply) {
        Err(error)
            if error.kind() == std::io::ErrorKind::WouldBlock
                || error.kind() == std::io::ErrorKind::TimedOut => {}
        outcome => panic!(
            "the daemon must answer nothing in the zone's place on a VM host, got: {outcome:?}"
        ),
    }

    // With no port configured, an answerer that ran anyway would take the default (7656) on the
    // wildcard. This test does not bind that port itself, since a dev host may hold it: a bind
    // that succeeded would set the discovery claim, and one that failed would log its component
    // line.
    let dir = TempDir::new().unwrap();
    let unconfigured = ServerStateHandle::new(
        Config {
            in_microvm: true,
            zone_answerer_port: None,
            ..test_config(&dir)
        },
        None,
    )
    .await
    .unwrap();
    start_host_proxies(&unconfigured, true, None, None).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        unconfigured.zone_answerer_port().await,
        None,
        "a VM-hosted daemon with nothing handed binds no answerer on the \
         default port either: the host answerer owns the zone (NET-138)"
    );
    assert!(
        !buf.contents().contains("zone-answerer"),
        "no zone-answerer line may appear for a VM-hosted daemon with \
         nothing handed, got: {}",
        buf.contents()
    );
}

/// A handed port that is unusable is a boot error, not an absence. A handed port something
/// already holds fails the probe bind, which is boot-fatal.
// Env is process state: nextest runs every test in its own process.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_broken_handoff_fails_the_boot_before_any_listener_comes_up() {
    use std::net::Ipv4Addr;

    use crate::guest;

    unsafe { std::env::set_var(guest::HANDED_PROXY_PORT_TOKEN, "no-port-here") };
    let error = guest::handed_proxy_port()
        .expect_err("an unusable token is a surfaced boot error, not an absence");
    assert_eq!(error.token, guest::HANDED_PROXY_PORT_TOKEN);
    assert_eq!(error.value, "no-port-here");

    let held_listener = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let held = held_listener.local_addr().unwrap().port();
    unsafe { std::env::set_var(guest::HANDED_PROXY_PORT_TOKEN, held.to_string()) };
    let proxy = guest::handed_proxy_port().unwrap();
    assert_eq!(proxy, Some(held));
    let error = guest::probe_handed_node_port(proxy)
        .expect_err("a held handed port cannot bind for the probe");
    assert!(
        error.to_string().contains(&held.to_string()),
        "the boot-fatal bind names the port it failed on, got: {error}"
    );

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let drive = crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: ProxyPort::from_config(
                guest::handed_proxy_port().unwrap(),
                crate::net::proxy::DEFAULT_EGRESS_PROXY_PORT,
            ),
        },
        true,
        HostExpose::Fixed(None),
        RetryBackoff::new(Duration::from_millis(10), Duration::from_millis(50)),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !drive.is_finished(),
        "the held handed port is retried, not abandoned"
    );
    assert_eq!(
        state.hostname_proxy_port().await,
        None,
        "a boot that failed its probe bind never publishes a listener"
    );
    drive.abort();
    drop(held_listener);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn proxy_listens_on_configured_port() {
    use std::net::{IpAddr, Ipv4Addr};

    use hickory_proto::op::{Message, ResponseCode};
    use hickory_proto::rr::RecordType;
    use minimald_rpc::ListSessions;

    use crate::net::answerer::encode_query;

    let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let answerer_port = probe.local_addr().unwrap().port();
    drop(probe);

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let (state, run, sock) = spawn_stateful_server_with(
        &dir,
        Config {
            hostname_proxy_port: Some(port),
            zone_answerer_port: Some(answerer_port),
            ..test_config(&dir)
        },
    )
    .await;

    let mut client = connect_uds(&sock).await;
    let resp = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let resp = client.call::<ListSessions>(&()).await;
            if resp.hostname_proxy_port.is_some() && resp.zone_answerer_port.is_some() {
                return resp;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the daemon must report its listeners on the list reply");
    assert_eq!(
        resp.hostname_proxy_port,
        Some(port),
        "a configured port must be listened on, not re-picked"
    );
    assert_eq!(
        resp.zone_answerer_port,
        Some(answerer_port),
        "the answerer's configured port must be listened on, not re-picked"
    );

    let routed = proxy_get(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        "ghost.min.internal",
    )
    .await;
    assert!(
        routed.contains("502"),
        "the configured port must answer, got: {routed}"
    );

    let client = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let query = encode_query("ghost.min.internal.", RecordType::A);
    let mut scratch = [0u8; 512];
    let mut reply = None;
    for _ in 0..200 {
        client
            .send_to(
                &query,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), answerer_port),
            )
            .await
            .unwrap();
        if let Ok(Ok((bytes, _))) =
            tokio::time::timeout(Duration::from_millis(25), client.recv_from(&mut scratch)).await
        {
            reply = Some(scratch[..bytes].to_vec());
            break;
        }
    }
    let bytes = reply.expect("the answerer must answer on its configured port");
    let message = Message::from_vec(&bytes).expect("the reply decodes");
    assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
    assert!(
        message.answers.is_empty(),
        "a name no live box owns must answer NXDOMAIN, got: {bytes:?}"
    );

    let backend = spawn_backend_saying("live").await;
    state
        .sessions_manager()
        .await
        .hostnames()
        .write()
        .unwrap()
        .register_host_net(::boxes::SessionId::nil(), "web");
    let authority = format!("web.min.internal:{backend}");
    let routed = proxy_get(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        &authority,
    )
    .await;
    assert!(
        routed.contains("200 OK"),
        "the configured port must route a live name, got: {routed}"
    );

    let logged = buf.contents();
    assert!(
        logged.contains(&format!("port={port}")),
        "the startup line must name the port, got: {logged}"
    );
    assert!(
        logged.contains(r#"port_source="configured""#),
        "the startup line must say the port was configured, got: {logged}"
    );
    run.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn proxy_auto_selects_free_port() {
    use std::net::{IpAddr, Ipv4Addr};

    // An OS-picked port this process owns, not the documented one: the `Server::run` tests
    // beside this one bind the real default in their own processes and could release it between
    // a failed hold here and the proxy's bind.
    let held = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let default = held.local_addr().unwrap().port();

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: ProxyPort::DefaultThenSelect { default },
        },
        false,
        HostExpose::Shuttle,
        RetryBackoff::production(),
    ));

    let bound = wait_for_proxy_port(&state).await;
    assert_ne!(bound, 0, "port 0 is a request for a port, not an answer");
    assert_ne!(
        bound, default,
        "a busy default must not be waited on or taken"
    );
    assert!(
        state.proxy_unavailable().await.is_none(),
        "a relocated default must not report the proxy unavailable"
    );

    let backend = spawn_backend_saying("selected").await;
    state
        .sessions_manager()
        .await
        .hostnames()
        .write()
        .unwrap()
        .register_host_net(::boxes::SessionId::nil(), "web");
    let authority = format!("web.min.internal:{backend}");
    let routed = proxy_get(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound),
        &authority,
    )
    .await;
    assert!(
        routed.contains("200 OK"),
        "the selected port must route a name, got: {routed}"
    );

    let logged = buf.contents();
    assert!(
        logged.contains("the default hostname-proxy port is busy"),
        "the busy default must be reported as the reason the daemon moved, got: {logged}"
    );
    assert!(
        logged.contains(&format!("port={bound}")),
        "the startup line must name the port, got: {logged}"
    );
    assert!(
        logged.contains(r#"port_source="selected""#),
        "the startup line must say the port was selected, got: {logged}"
    );
    drop(held);
}

/// A box attaching before the proxy has bound must not get the seeded requested port as its
/// opening: the OS relocates a busy request, and the seed would point at an unrelated host
/// process. The attach path resolves the port through the serving transition and fails closed
/// while the proxy is coming up.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_box_attaching_before_the_proxy_serves_never_takes_the_seeded_port() {
    let held = tokio::net::TcpListener::bind((
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        crate::net::proxy::DEFAULT_EGRESS_PROXY_PORT,
    ))
    .await
    .ok();

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let switch = state.test_switch().await;

    assert_eq!(
        state.switch_hostname_proxy_port().await,
        Some(crate::net::proxy::DEFAULT_EGRESS_PROXY_PORT),
        "the switch is seeded with the requested port before the proxy serves"
    );
    assert_eq!(
        crate::net::hostname_proxy_serving_port(&switch, Some(BOX_LEASE)).await,
        None,
        "a not-yet-serving proxy hands a box no opening, not the seeded port"
    );

    start_host_proxies(&state, false, None, None).await;
    let bound = wait_for_proxy_port(&state).await;
    assert_ne!(bound, crate::net::proxy::DEFAULT_EGRESS_PROXY_PORT);
    assert_eq!(
        crate::net::hostname_proxy_serving_port(&switch, Some(BOX_LEASE)).await,
        Some(bound),
        "the attach path must hand a box the port the proxy bound, not the seed"
    );
    drop(held);
}

/// A pinned port never relocates, but a busy one is retried, so its seed is pending until the
/// bind is recorded. A box attaching before then fails closed and is recorded as stranded.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_pinned_seed_is_not_an_opening_until_the_bind() {
    let dir = TempDir::new().unwrap();
    let mut config = test_config(&dir);
    config.hostname_proxy_port = Some(47123);
    let state = ServerStateHandle::new(config, None).await.unwrap();
    let switch = state.test_switch().await;
    assert!(
        switch.lock().await.hostname_proxy_unsettled(),
        "a pinned port's bind is pending until recorded"
    );
    assert_eq!(
        crate::net::hostname_proxy_serving_port(&switch, Some(BOX_LEASE)).await,
        None,
        "a pinned seed not yet bound hands a box no opening"
    );
    assert!(switch.lock().await.hostname_proxy_stranded(BOX_LEASE));

    state.set_switch_hostname_proxy_port(47123).await;
    assert_eq!(
        crate::net::hostname_proxy_serving_port(&switch, Some(BOX_LEASE)).await,
        Some(47123),
    );
}

/// The pinned OS-picks `0` names no port before the bind, yet its bind is pending: a box
/// attaching before it waits and takes the port the OS picked, rather than getting no opening.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_os_picked_pinned_port_is_waited_for_and_taken_once_bound() {
    let dir = TempDir::new().unwrap();
    let mut config = test_config(&dir);
    config.hostname_proxy_port = Some(0);
    let state = ServerStateHandle::new(config, None).await.unwrap();
    let switch = state.test_switch().await;
    assert!(
        switch.lock().await.hostname_proxy_unsettled(),
        "an OS-picked port's bind is pending, not absent"
    );
    let waiter = crate::traced::spawn({
        let switch = Arc::clone(&switch);
        async move { crate::net::hostname_proxy_serving_port(&switch, Some(BOX_LEASE)).await }
    });
    start_host_proxies(&state, false, Some(0), None).await;
    let bound = wait_for_proxy_port(&state).await;
    assert_ne!(bound, 0);
    assert_eq!(
        waiter.await.expect("waiter"),
        Some(bound),
        "the box takes the port the OS picked, not no opening"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_serving_transition_names_boxes_stranded_before_it() {
    let capture = crate::test_harness::captured_log();
    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let switch = state.test_switch().await;
    assert_eq!(
        crate::net::hostname_proxy_serving_port(&switch, Some(BOX_LEASE)).await,
        None
    );

    state.set_switch_hostname_proxy_port(47321).await;
    let logged = capture.contents();
    assert_eq!(
        logged
            .matches("serves on port 47321, but 1 box(es) attached while it was not serving")
            .count(),
        1,
        "the transition names the stranded box and its remedy: {logged}"
    );
    assert_eq!(
        crate::net::hostname_proxy_serving_port(&switch, Some(BOX_LEASE)).await,
        Some(47321),
    );
}

/// A configured port that is busy is retried with backoff and never relocated, because moving the
/// listener would hide the loss.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_busy_configured_port_is_not_relocated() {
    use std::net::{IpAddr, Ipv4Addr};

    // Held for the whole test, so the bind fails whatever else on the box holds the default.
    let held = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let configured = held.local_addr().unwrap().port();

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let retrier = crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: ProxyPort::Pinned(configured),
        },
        false,
        HostExpose::Shuttle,
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    ));

    let mut saw_two_failures = false;
    for _ in 0..200 {
        if buf
            .contents()
            .matches("could not bind its listener")
            .count()
            >= 2
        {
            saw_two_failures = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        saw_two_failures,
        "a busy configured port must keep failing loudly, got: {}",
        buf.contents()
    );
    assert!(
        !buf.contents().contains("selecting a free one"),
        "a configured port must not be relocated, got: {}",
        buf.contents()
    );
    assert!(
        state.proxy_unavailable().await.is_some(),
        "the busy configured port must stay reported as unavailable"
    );
    retrier.abort();
    drop(held);
}

/// Only a busy address relocates. Any other bind failure, such as `EADDRNOTAVAIL` under glibc or
/// musl, keeps its address and retries.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_non_busy_bind_failure_keeps_its_address() {
    use std::net::{IpAddr, Ipv4Addr};

    let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let default_port = probe.local_addr().unwrap().port();
    drop(probe);

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let retrier = crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            // `192.0.2.1` is TEST-NET-1: no interface holds it, so every
            // bind fails `EADDRNOTAVAIL`, deterministically, root or not.
            bind_base: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            port: ProxyPort::DefaultThenSelect {
                default: default_port,
            },
        },
        false,
        HostExpose::Shuttle,
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    ));

    let mut saw_two_failures = false;
    for _ in 0..200 {
        if buf
            .contents()
            .matches("could not bind its listener")
            .count()
            >= 2
        {
            saw_two_failures = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let logged = buf.contents();
    assert!(
        saw_two_failures,
        "a non-busy bind failure must keep retrying loudly, got: {logged}"
    );
    assert!(
        !logged.contains("selecting a free one"),
        "a bind failure that is not a busy port must not relocate, got: {logged}"
    );
    assert!(
        logged
            .matches(&format!("addr=192.0.2.1:{default_port}"))
            .count()
            >= 2,
        "the retries must keep the address the report names, got: {logged}"
    );
    assert!(
        state.proxy_unavailable().await.is_some(),
        "the bind failure must stay reported as unavailable"
    );
    assert!(
        state.hostname_proxy_port().await.is_none(),
        "a proxy that never bound must not report serving"
    );
    retrier.abort();
}

/// A host port the host will not give up is walked off: the publication relocates, never the
/// listener. The refusal is driven through a fixed publish answer (`port_taken`), because the
/// transient failure arm, which must not walk, needs the real path.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_refused_host_publish_walks_ports_of_its_own() {
    use std::net::{IpAddr, Ipv4Addr};

    // A free port stands in for the documented default, which a test cannot hold without racing
    // every parallel process that binds it.
    let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let default_port = probe.local_addr().unwrap().port();
    drop(probe);

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let retrier = crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: ProxyPort::DefaultThenSelect {
                default: default_port,
            },
        },
        true,
        HostExpose::Fixed(Some(HostPublishFailure {
            report: "the gvproxy forwarder could not take 127.0.0.1 on the \
                     host: the port is held. Remedy: free the host port, or \
                     configure this daemon onto another"
                .to_owned(),
            port_taken: true,
        })),
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    ));

    let mut seen = std::collections::BTreeSet::new();
    let mut walked = false;
    for _ in 0..400 {
        for port in refused_ports(&buf.contents()) {
            seen.insert(port);
        }
        if seen.len() >= 2 {
            walked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        walked,
        "a refused host port must be walked off, not retried; \
         host ports refused so far: {seen:?}, log: {}",
        buf.contents()
    );

    let routed = proxy_get(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), default_port),
        "ghost.min.internal",
    )
    .await;
    assert!(
        routed.contains("502"),
        "the listener must keep its port while the publication walks, got: {routed}"
    );
    assert!(
        state.proxy_unavailable().await.is_some(),
        "a publish that exhausts its rungs must stay reported as unavailable"
    );
    assert!(
        state.hostname_proxy_port().await.is_none(),
        "a proxy whose publish keeps failing must not report serving"
    );
    retrier.abort();
}

/// When the host already holds the bound port's number, the publication takes the next rung while
/// the listener keeps the default that this VM's own boxes share its loopback on.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_walked_publication_keeps_the_bind_and_reports_the_rung() {
    use std::net::{IpAddr, Ipv4Addr};

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();

    // A free port stands in for the documented default, with a free rung above it. Probed last,
    // right before the drive binds it: a sibling test process allocating loopback ports in
    // between can take it, and the drive would then relocate.
    let (default_port, rung) = loop {
        let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let Some(rung) = next_host_publish_port(port) else {
            continue;
        };
        match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, rung)) {
            Ok(rung_probe) => drop(rung_probe),
            Err(_) => continue,
        }
        break (port, rung);
    };

    let held = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::from([
        default_port,
    ])));

    drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: ProxyPort::DefaultThenSelect {
                default: default_port,
            },
        },
        true,
        HostExpose::HeldPorts(held),
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    )
    .await;

    assert_eq!(
        state.hostname_proxy_port().await,
        Some(rung),
        "a refused publication must land on a host port of its own, log: {}",
        buf.contents()
    );

    let routed = proxy_get(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), default_port),
        "ghost.min.internal",
    )
    .await;
    assert!(
        routed.contains("502"),
        "the bind must keep the documented port while the publication walks, got: {routed}"
    );

    let logged = buf.contents();
    assert!(
        logged.contains("hostname proxy is published on the host loopback"),
        "the publication must be named in the log, got: {logged}"
    );
    assert!(
        logged.contains(&format!("host_port={rung}")),
        "the publication line must name the host port it landed on, got: {logged}"
    );
    assert!(
        logged.contains(&format!("guest_port={default_port}")),
        "the publication line must name the guest port beside it, got: {logged}"
    );
    assert!(
        state.proxy_unavailable().await.is_none(),
        "a publication that landed must clear the unavailable note"
    );
}

/// Inside a microVM, a host port the host already holds, on the port handed down the boot line
/// (which has no rung to walk to), is reported to the VM host daemon as a terminal failure and the
/// drive ends. The VM host owns the retry, so a backoff loop would leave the VM up with no
/// hostname proxy.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn proxy_publish_in_use_is_reported_not_retried() {
    use std::net::{IpAddr, Ipv4Addr};

    let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let handed = probe.local_addr().unwrap().port();
    drop(probe);

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let drive = crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: ProxyPort::Pinned(handed),
        },
        true,
        HostExpose::Fixed(Some(HostPublishFailure {
            report: "the gvproxy forwarder could not take 127.0.0.1 on the \
                     host: the port is held. Remedy: free the host port, or \
                     configure this daemon onto another"
                .to_owned(),
            port_taken: true,
        })),
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    ));

    // The report is sent in the background, so the drive never waits on its vsock dial, which
    // with no VM host daemon can take seconds per try.
    let drove = tokio::time::timeout(Duration::from_secs(8), drive).await;
    assert!(
        drove.is_ok(),
        "a taken hostname-proxy port must end the drive, not retry it \
         with backoff forever; log: {}",
        buf.contents()
    );

    let log = buf.contents();
    assert_eq!(
        log.matches("reporting the terminal publish failure to the VM host daemon")
            .count(),
        1,
        "the taken port must be reported once as terminal, got: {log}"
    );
    assert!(
        log.contains(&format!("host_port={handed}")),
        "the terminal report must name the port the host holds, got: {log}"
    );
    assert!(
        !log.contains("retrying with backoff"),
        "a taken hostname-proxy port must not enter the backoff retry, got: {log}"
    );
    assert!(
        refused_ports(&log).is_empty(),
        "a handed port has no rung to walk to, got: {log}"
    );
    assert!(
        state.proxy_unavailable().await.is_none(),
        "a host-held port records no cause in the guest: the VM host \
         daemon records the cause that min ls reads"
    );
    assert!(
        state.hostname_proxy_port().await.is_none(),
        "a proxy whose publish failed must not report serving"
    );

    let routed = proxy_get(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), handed),
        "ghost.min.internal",
    )
    .await;
    assert!(
        routed.contains("502"),
        "the handed bind must keep its port, got: {routed}"
    );
}

/// The VM host daemon's marker gate parses these two-line payloads, so their shape is pinned.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn publish_outcome_reports_are_two_lines_naming_the_port() {
    async fn drain(mut reader: tokio::io::DuplexStream) -> String {
        let mut output = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut output)
            .await
            .unwrap();
        String::from_utf8(output).unwrap()
    }

    let port = 19_911u16;

    let (mut writer, reader) = tokio::io::duplex(4096);
    write_proxy_serving_report(&mut writer, port, None)
        .await
        .unwrap();
    drop(writer);
    assert_eq!(
        drain(reader).await,
        format!("PROXY_SERVING\n{port}\n"),
        "the PROXY_SERVING report must be two lines naming the port"
    );

    let (mut writer, reader) = tokio::io::duplex(4096);
    write_proxy_port_held_report(&mut writer, port, None)
        .await
        .unwrap();
    drop(writer);
    assert_eq!(
        drain(reader).await,
        format!("PROXY_PORT_HELD\n{port}\n"),
        "the PROXY_PORT_HELD report must be two lines naming the port"
    );

    let (mut writer, reader) = tokio::io::duplex(4096);
    write_proxy_serving_report(&mut writer, port, Some(42))
        .await
        .unwrap();
    drop(writer);
    assert_eq!(drain(reader).await, format!("PROXY_SERVING\n{port}\n42\n"));

    let (mut writer, reader) = tokio::io::duplex(4096);
    write_proxy_port_held_report(&mut writer, port, Some(42))
        .await
        .unwrap();
    drop(writer);
    assert_eq!(
        drain(reader).await,
        format!("PROXY_PORT_HELD\n{port}\n42\n")
    );
}

/// A publish that fails transiently (nothing answering the shuttle, as when the daemon starts
/// before its host gvproxy) keeps the port it bound and retries with backoff. Walking would move a
/// VM daemon's publication off the default at every boot race.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_transient_publish_failure_keeps_the_default_port() {
    use std::net::{IpAddr, Ipv4Addr};

    // A free port stands in for the documented default, which a test cannot hold without racing
    // every parallel process that binds it.
    let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let default_port = probe.local_addr().unwrap().port();
    drop(probe);

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    crate::traced::spawn(drive_proxy_until_serving(
        state.clone(),
        HostProxyStartup::Egress {
            bind_base: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: ProxyPort::DefaultThenSelect {
                default: default_port,
            },
        },
        // The publish rides the real shuttle path: with no host gvproxy answering, every
        // attempt fails transiently.
        true,
        HostExpose::Shuttle,
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    ));

    let mut saw_two_failures = false;
    for _ in 0..600 {
        if buf
            .contents()
            .matches("could not publish on the host loopback")
            .count()
            >= 2
        {
            saw_two_failures = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        saw_two_failures,
        "the transient publish failure must keep retrying, got: {}",
        buf.contents()
    );
    let logged = buf.contents();
    assert!(
        !logged.contains("relocated"),
        "a transient publish failure must keep the port it bound, got: {logged}"
    );

    // The port the listener bound, as the publish warnings name it. The probe's port is free
    // only until the probe drops: a parallel test can take it first, and then the bind
    // relocates.
    let bound_port: u16 = logged
        .split("guest_port=")
        .nth(1)
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|port| port.parse().ok())
        .unwrap_or_else(|| panic!("the publish warning must name the bound port, got: {logged}"));
    if !logged.contains("selecting a free one") {
        assert_eq!(
            bound_port, default_port,
            "a bind that did not relocate must hold the default, got: {logged}"
        );
    }
    let field = |line: &str, key: &str| -> Option<u16> {
        line.split(key)
            .nth(1)?
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    };
    for line in logged
        .lines()
        .filter(|line| line.contains("could not publish on the host loopback"))
    {
        assert_eq!(
            (field(line, " host_port="), field(line, " guest_port=")),
            (Some(bound_port), Some(bound_port)),
            "each failed publish must propose the bound port, got: {line}"
        );
    }

    let routed = proxy_get(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound_port),
        "ghost.min.internal",
    )
    .await;
    assert!(
        routed.contains("502"),
        "the kept port must answer while the publish retries, got: {routed}"
    );
    assert!(
        state.proxy_unavailable().await.is_some(),
        "the publish failure must be reported as the unavailable note"
    );
    assert!(
        state.hostname_proxy_port().await.is_none(),
        "a proxy whose publish keeps failing must not report serving"
    );
}

/// Serves one gvproxy-shaped control channel at `path`, answering every request with `status` and
/// `body` and holding the connection open as the real forwarder does (see
/// `net::policy::post_json`).
#[cfg(target_os = "linux")]
async fn spawn_control_channel_answering(
    path: std::path::PathBuf,
    status: &'static str,
    body: &'static str,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = UnixListener::bind(&path).unwrap();
    crate::traced::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            crate::traced::spawn(async move {
                let mut scratch = [0u8; 1024];
                let _ = sock.read(&mut scratch).await;
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            });
        }
    });
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_forwarder_refusal_classifies_the_host_port_as_taken() {
    let dir = TempDir::new().unwrap();
    let control = dir.path().join("gvproxy.sock");
    spawn_control_channel_answering(control.clone(), "409 Conflict", "port already in use").await;

    let failure = publish_listener_on_control(
        &crate::net::policy::ControlChannel::Unix(control),
        std::net::Ipv4Addr::new(100, 64, 0, 2),
        7654,
        7654 + HOST_PUBLISH_PORT_STRIDE as u16,
        "tcp",
    )
    .await
    .expect("a refused publish must report a failure");

    assert!(
        failure.port_taken,
        "a forwarder that answered and refused has taken the host port, got: {}",
        failure.report
    );
    assert!(
        failure.report.contains(&format!(
            "could not publish port {}",
            7654 + HOST_PUBLISH_PORT_STRIDE
        )),
        "the taken arm's report must name the host port the publication proposed, got: {}",
        failure.report
    );
    assert!(
        failure.report.contains("returned HTTP 409"),
        "the taken arm's report must name the status the forwarder answered with, got: {}",
        failure.report
    );
    assert!(
        failure.report.contains("Remedy:"),
        "the report must carry the remedy, got: {}",
        failure.report
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_unreachable_forwarder_classifies_the_failure_as_transient() {
    let dir = TempDir::new().unwrap();
    let control = dir.path().join("absent.sock");

    let failure = publish_listener_on_control(
        &crate::net::policy::ControlChannel::Unix(control),
        std::net::Ipv4Addr::new(100, 64, 0, 2),
        7654,
        7654,
        "tcp",
    )
    .await
    .expect("a failed publish must report a failure");

    assert!(
        !failure.port_taken,
        "a forwarder that never answered has not taken the host port, got: {}",
        failure.report
    );
    assert!(
        !failure.report.contains("returned HTTP"),
        "a failure that never got an answer must not be classified as a refusal, got: {}",
        failure.report
    );
    assert!(
        failure.report.contains("could not publish port 7654"),
        "the report must name the port and the failure, got: {}",
        failure.report
    );
}

#[cfg(target_os = "linux")]
fn refused_ports(log: &str) -> Vec<u16> {
    log.lines()
        .filter(|line| line.contains("publishing on a port of its own"))
        .filter_map(|line| {
            let rest = line.split_once("host_port=")?.1;
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|digits| digits.parse().ok())
        })
        .collect()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_zone_routes_on_an_instance_scoped_registry() {
    use ::boxes::SessionId;

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let id = state.daemon_id().await;
    assert_ne!(
        id, "local",
        "a daemon's instance id is its own, not the shared label"
    );

    let registry = state.sessions_manager().await.hostnames();
    registry
        .write()
        .unwrap()
        .register_host_net(SessionId::nil(), "web");

    let read = registry.read().unwrap();
    assert!(read.resolve("web.min.internal:8080").is_some());
    assert!(
        read.resolve(&format!("web.{id}.min.internal:8080"))
            .is_some()
    );
    assert!(
        read.resolve("web.local.min.internal:8080").is_some(),
        "the local zone must keep routing on every daemon"
    );
    assert!(read.resolve("ghost.local.min.internal:8080").is_none());
    assert!(read.resolve("ghost.min.internal:8080").is_none());
}

/// The daemons are VM hosts (`in_microvm`), each box published on its own address, so both
/// publish the same port and carry the same Host header. Only the name and the proxy the request
/// goes through pick a backend.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn two_daemons_route_hostnames_concurrently() {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};

    use ::boxes::SessionId;

    // `in_microvm` makes a registry route an own-IP box to its reported address, not to the one
    // loopback address every native box would share.
    let vm_host = |dir: &TempDir| Config {
        in_microvm: true,
        ..test_config(dir)
    };
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let a = ServerStateHandle::new(vm_host(&dir_a), None).await.unwrap();
    let b = ServerStateHandle::new(vm_host(&dir_b), None).await.unwrap();

    let id_a = a.daemon_id().await;
    let id_b = b.daemon_id().await;
    assert_ne!(id_a, id_b, "two daemon instances must mint two host ids");

    let auto = || SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let compressed = RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20));
    let (_, _) = tokio::join!(
        retry_hostname_proxy_until_serving(a.clone(), auto(), compressed),
        retry_hostname_proxy_until_serving(b.clone(), auto(), compressed),
    );
    let port_a = wait_for_proxy_port(&a).await;
    let port_b = wait_for_proxy_port(&b).await;
    assert_ne!(port_a, port_b, "two daemons must not land on one port");

    // The external port is 80, which a `Host:` header with no port routes as.
    let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let published = probe.local_addr().unwrap().port();
    drop(probe);
    let lease_a = Ipv4Addr::new(127, 0, 0, 1);
    let lease_b = Ipv4Addr::new(127, 0, 0, 2);
    spawn_backend_on(SocketAddr::new(IpAddr::V4(lease_a), published), "daemon-a").await;
    spawn_backend_on(SocketAddr::new(IpAddr::V4(lease_b), published), "daemon-b").await;

    let registry_a = a.sessions_manager().await.hostnames();
    let registry_b = b.sessions_manager().await.hostnames();
    registry_a.write().unwrap().report_own_address(
        SessionId::nil(),
        "web",
        lease_a,
        BTreeMap::from([(80, published)]),
    );
    registry_b.write().unwrap().report_own_address(
        SessionId::nil(),
        "web",
        lease_b,
        BTreeMap::from([(80, published)]),
    );

    let own_a = format!("web.{id_a}.min.internal");
    let own_b = format!("web.{id_b}.min.internal");
    assert!(
        registry_a.read().unwrap().resolve(&own_a).is_some(),
        "daemon A must answer its own instance's name"
    );
    assert!(
        registry_a.read().unwrap().resolve(&own_b).is_none(),
        "daemon A must not answer daemon B's name"
    );
    assert!(
        registry_b.read().unwrap().resolve(&own_b).is_some(),
        "daemon B must answer its own instance's name"
    );
    assert!(
        registry_b.read().unwrap().resolve(&own_a).is_none(),
        "daemon B must not answer daemon A's name"
    );

    // The other daemon's instance form is refused with a 502: no live box owns that host.
    let proxy_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a);
    let proxy_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);
    let (a_two_label, a_local, a_own, a_foreign, b_two_label, b_local, b_own, b_foreign) = tokio::join!(
        proxy_get(proxy_a, "web.min.internal"),
        proxy_get(proxy_a, "web.local.min.internal"),
        proxy_get(proxy_a, &own_a),
        proxy_get(proxy_a, &own_b),
        proxy_get(proxy_b, "web.min.internal"),
        proxy_get(proxy_b, "web.local.min.internal"),
        proxy_get(proxy_b, &own_b),
        proxy_get(proxy_b, &own_a),
    );
    assert!(a_two_label.contains("daemon-a"), "got: {a_two_label}");
    assert!(a_local.contains("daemon-a"), "got: {a_local}");
    assert!(a_own.contains("daemon-a"), "got: {a_own}");
    assert!(b_two_label.contains("daemon-b"), "got: {b_two_label}");
    assert!(b_local.contains("daemon-b"), "got: {b_local}");
    assert!(b_own.contains("daemon-b"), "got: {b_own}");
    assert!(
        a_foreign.contains("502"),
        "daemon A must refuse daemon B's instance name, got: {a_foreign}"
    );
    assert!(
        b_foreign.contains("502"),
        "daemon B must refuse daemon A's instance name, got: {b_foreign}"
    );
}

/// Two daemons on one machine take different switch /24s, while the addresses their published
/// boxes get come from the same host-wide pool, the reserved local range the answerer's lease
/// record arbitrates. A VM daemon keeps the host's default /16 whatever octet it was pinned to.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn two_daemons_log_one_host_wide_loopback_pool() {
    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir_a = TempDir::new().unwrap();
    let (run_a, _sock_a) = spawn_server_with(
        &dir_a,
        Config {
            switch_subnet_octet: Some(37),
            ..test_config(&dir_a)
        },
    );
    let dir_b = TempDir::new().unwrap();
    let (run_b, _sock_b) = spawn_server_with(
        &dir_b,
        Config {
            switch_subnet_octet: Some(52),
            ..test_config(&dir_b)
        },
    );
    // The pinned octet does not reach a VM daemon's switch.
    let dir_c = TempDir::new().unwrap();
    let state_c = ServerStateHandle::new(
        Config {
            in_microvm: true,
            switch_subnet_octet: Some(37),
            ..test_config(&dir_c)
        },
        None,
    )
    .await
    .unwrap();

    let logged = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let logged = buf.contents();
            if logged.matches("reserved_loopback=").count() >= 3 {
                return logged;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all three daemons must log the pool their published boxes come from");

    let id_c = state_c.daemon_id().await;
    let line_of = |marker: &str| {
        logged
            .lines()
            .find(|line| line.contains(marker) && line.contains("reserved_loopback="))
            .unwrap_or_else(|| panic!("no start line carrying {marker}, got: {logged}"))
            .to_owned()
    };
    let line_a = line_of("subnet=100.64.37.0/24");
    let line_b = line_of("subnet=100.64.52.0/24");
    let line_c = line_of("subnet=100.64.0.0/16");
    assert!(
        line_c.contains(&format!("daemon_id={id_c}")),
        "the /16 line is the VM daemon's own, got: {line_c}"
    );

    for line in [&line_a, &line_b, &line_c] {
        assert!(
            line.contains("reserved_loopback=127.0.64.2-127.0.64.254"),
            "a daemon's published boxes come from this host's one pool, got: {line}"
        );
    }
    assert_ne!(
        line_a, line_b,
        "two daemons pinned to different octets take different switches"
    );

    run_a.abort();
    run_b.abort();
}

/// A derived octet stays inside the `100.64/16`: never `0`, the /16's own gateway /24, nor `255`,
/// its host-alias and daemon-address /24, which the host switch keeps for itself.
#[cfg(target_os = "linux")]
#[test]
fn derived_switch_octets_are_stable_and_in_range() {
    assert_eq!(octet_for_daemon_id("abc12"), 21);
    assert_eq!(
        octet_for_daemon_id("abc12"),
        21,
        "derivation must be stable"
    );
    assert_ne!(
        octet_for_daemon_id("abc12"),
        octet_for_daemon_id("abc13"),
        "near ids must not collapse onto one /24"
    );
    for id in ["aaaaa", "abc12", "abc13", "x9y8z", "zzzzz"] {
        let octet = octet_for_daemon_id(id);
        assert!(
            (1..=254).contains(&octet),
            "{id} derived {octet}, which is outside 1..=254"
        );
    }
}

/// Each start uses its own lock dir, since the first start's lock is held for the life of this
/// test process.
#[cfg(target_os = "linux")]
#[test]
fn native_switch_octet_is_stable_across_restarts() {
    let dir = TempDir::new().unwrap();
    let state_dir = DaemonAbsPath::try_new(
        camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap(),
    )
    .unwrap();
    let start = |state_dir: &DaemonAbsPath| {
        let locks = TempDir::new().unwrap();
        let identity = load_or_create_daemon_identity(state_dir).unwrap();
        resolve_switch_octet(Some(locks.path()), &identity)
    };
    let first = start(&state_dir);
    let second = start(&state_dir);
    assert_eq!(
        first, second,
        "the switch octet must be stable across restarts"
    );
    assert!(
        (1..=254).contains(&first),
        "derived octet {first} is outside 1..=254"
    );
}

#[test]
fn empty_daemon_identity_file_is_regenerated() {
    let dir = TempDir::new().unwrap();
    let state_dir = DaemonAbsPath::try_new(
        camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap(),
    )
    .unwrap();
    let path = dir.path().join(DAEMON_IDENTITY_FILE);
    std::fs::write(&path, "  \n").unwrap();
    let identity = load_or_create_daemon_identity(&state_dir).unwrap();
    assert!(!identity.is_empty());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), identity);
    assert_eq!(
        load_or_create_daemon_identity(&state_dir).unwrap(),
        identity
    );
}

#[cfg(target_os = "linux")]
#[test]
fn colliding_daemons_end_up_on_different_octets() {
    let locks = TempDir::new().unwrap();
    let first = resolve_switch_octet(Some(locks.path()), "same-identity");
    let second = resolve_switch_octet(Some(locks.path()), "same-identity");
    assert_eq!(first, octet_for_daemon_id("same-identity"));
    assert_ne!(
        first, second,
        "a daemon whose octet is already held must re-derive to a different one"
    );
}

/// A microVM daemon derives its octet from the per-start id, because the guest does not own its
/// switch.
#[cfg(target_os = "linux")]
#[test]
fn microvm_daemon_never_persists_identity() {
    let dir = TempDir::new().unwrap();
    let state_dir = DaemonAbsPath::try_new(
        camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap(),
    )
    .unwrap();
    let first = native_switch_octet(true, Some(&state_dir), "per-start-id");
    let second = native_switch_octet(true, Some(&state_dir), "different-per-start-id");
    assert_ne!(
        first, second,
        "a microVM daemon must derive its octet from the per-start id, not a persisted identity"
    );
    let identity_path = state_dir
        .as_utf8_path()
        .as_std_path()
        .join(DAEMON_IDENTITY_FILE);
    assert!(
        !identity_path.exists(),
        "a microVM daemon must not persist a daemon identity"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_configured_octet_places_the_switch_inside_the_host_s_16() {
    let subnet = switch_subnet_for_octet(200);
    assert_eq!(subnet.to_string(), "100.64.200.0/24");
    let octets = subnet.network().octets();
    assert_eq!(&octets[..2], &[100, 64], "the /24 must stay in 100.64/16");
    assert_eq!(octets[3], 0, "a /24's network address ends in 0");
}

/// A daemon in a microVM does not own its gvproxy, which is the one `minvmd` runs on the host with
/// the default /16. The guest must carry that subnet: a derived /24's gateway
/// (`100.64.<octet>.1`) is an address no gvproxy answers, which would cost every box in the VM
/// its egress and DNS. Read off the daemon's start line, with an octet pinned to show the pin
/// cannot move the switch.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_microvm_daemon_attaches_to_the_host_switch_s_own_subnet() {
    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(
        Config {
            in_microvm: true,
            switch_subnet_octet: Some(37),
            ..test_config(&dir)
        },
        None,
    )
    .await
    .unwrap();

    let id = state.daemon_id().await;
    let logged = buf.contents();
    let line = logged
        .lines()
        .find(|l| l.contains("reserved_loopback=") && l.contains(&format!("daemon_id={id}")))
        .unwrap_or_else(|| panic!("no start line for daemon {id}, got: {logged}"));
    assert!(
        line.contains("subnet=100.64.0.0/16"),
        "a microVM daemon must carry the host gvproxy's /16, got: {line}"
    );

    assert_eq!(
        switch_subnet_for(false, 37).to_string(),
        "100.64.37.0/24",
        "a pinned native daemon owns its switch and takes the pinned /24"
    );
    assert_eq!(
        switch_subnet_for(false, octet_for_daemon_id(&id)),
        switch_subnet_for_octet(octet_for_daemon_id(&id)),
        "an unpinned native daemon derives its own /24"
    );
    assert!(
        line.contains("reserved_loopback=127.0.64.2-127.0.64.254"),
        "a daemon's published boxes come from this host's one pool, \
         got: {line}"
    );
    assert_eq!(
        crate::net::DEFAULT_SUBNET.dns_server().to_string(),
        "100.64.0.1",
        "the host switch's /16 answers DNS at its own gateway"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn answerer_starts_and_serves_the_zone_on_loopback() {
    use std::net::{IpAddr, Ipv4Addr};

    use ::boxes::SessionId;
    use hickory_proto::op::{Message, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, RecordType};

    use crate::net::answerer::{AnswerScope, ZoneAnswerer, encode_query};

    let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let hostnames = state.sessions_manager().await.hostnames();
    hostnames
        .write()
        .expect("registry lock")
        .register_host_net(SessionId::nil(), "web");

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let answerer = ZoneAnswerer::new(hostnames, AnswerScope::Native);
    crate::traced::spawn(drive_answerer_until_serving(
        state.clone(),
        answerer,
        addr.ip(),
        ProxyPort::Pinned(port),
        false,
        HostExpose::Shuttle,
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    ));

    let client = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let query = encode_query("web.min.internal.", RecordType::A);
    let mut scratch = [0u8; 512];
    let mut reply = None;
    for _ in 0..200 {
        client.send_to(&query, addr).await.unwrap();
        if let Ok(Ok((bytes, _))) =
            tokio::time::timeout(Duration::from_millis(25), client.recv_from(&mut scratch)).await
        {
            reply = Some(scratch[..bytes].to_vec());
            break;
        }
    }
    let bytes = reply.expect("the answerer must answer once the driver binds it");
    let reply = Message::from_vec(&bytes).expect("the reply decodes");
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    let [answer] = &reply.answers[..] else {
        panic!("an A lookup on a held name answers once")
    };
    let RData::A(A(address)) = &answer.data else {
        panic!("the answer is an A record")
    };
    assert_eq!(*address, Ipv4Addr::LOCALHOST);

    let logged = buf.contents();
    assert!(
        logged.contains("zone-answerer") && logged.contains(&format!("{addr}")),
        "the answerer's start must name its listener, got: {logged}"
    );
    assert!(
        logged.contains(r#"port_source="configured""#),
        "the answerer's serving line must name its port source, got: {logged}"
    );
    let reported = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if state.zone_answerer_port().await == Some(port) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        reported.is_ok(),
        "the answerer's bound port must be recorded on the state, got: {logged}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn answerer_relocates_when_its_default_port_is_busy() {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::net::answerer::{AnswerScope, ZoneAnswerer};

    // An OS-picked port this process owns, not the documented one: the `Server::run` tests
    // beside this one bind the real defaults in their own processes, and one could release the
    // documented port between a failed hold here and the answerer's bind.
    let held = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let default = held.local_addr().unwrap().port();

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let hostnames = state.sessions_manager().await.hostnames();
    let answerer = ZoneAnswerer::new(hostnames, AnswerScope::Native);
    crate::traced::spawn(drive_answerer_until_serving(
        state.clone(),
        answerer,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        ProxyPort::DefaultThenSelect { default },
        false,
        HostExpose::Shuttle,
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    ));

    let reported = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(port) = state.zone_answerer_port().await {
                return port;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the answerer must relocate and report its port");
    assert_ne!(
        reported, default,
        "a busy default must not be waited on or taken"
    );

    let logged = buf.contents();
    assert!(
        logged.contains("the default zone-answerer port is busy"),
        "the busy default must be reported as the reason the answerer moved, got: {logged}"
    );
    assert!(
        logged.contains(r#"port_source="selected""#),
        "the serving line must say the port was selected, got: {logged}"
    );
    drop(held);
}

/// When the host already holds the bound port's number, the answerer publishes on the next rung
/// while the socket keeps the default that this VM's own boxes query on its loopback.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_walked_answerer_publication_keeps_the_bind_and_reports_the_rung() {
    use std::net::{IpAddr, Ipv4Addr};

    use ::boxes::SessionId;
    use hickory_proto::op::{Message, ResponseCode};
    use hickory_proto::rr::RecordType;

    use crate::net::answerer::{AnswerScope, ZoneAnswerer, encode_query};

    let buf = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let hostnames = state.sessions_manager().await.hostnames();
    hostnames
        .write()
        .expect("registry lock")
        .register_host_net(SessionId::nil(), "web");

    // A free port stands in for the documented default, with a free rung above it. Probed last,
    // right before the drive binds it: a sibling test process allocating loopback ports in
    // between can take it, and the drive would then relocate.
    let (default_port, rung) = loop {
        let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let Some(rung) = next_host_publish_port(port) else {
            continue;
        };
        match std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, rung)) {
            Ok(rung_probe) => drop(rung_probe),
            Err(_) => continue,
        }
        break (port, rung);
    };

    let held = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::from([
        default_port,
    ])));

    let answerer = ZoneAnswerer::new(hostnames, AnswerScope::Native);
    drive_answerer_until_serving(
        state.clone(),
        answerer,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        ProxyPort::DefaultThenSelect {
            default: default_port,
        },
        true,
        HostExpose::HeldPorts(held),
        RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
    )
    .await;

    assert_eq!(
        state.zone_answerer_port().await,
        Some(rung),
        "a refused answerer publication must land on a host port of its own, log: {}",
        buf.contents()
    );

    let client = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let query = encode_query("web.min.internal.", RecordType::A);
    let mut scratch = [0u8; 512];
    let mut reply = None;
    for _ in 0..200 {
        client
            .send_to(
                &query,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), default_port),
            )
            .await
            .unwrap();
        if let Ok(Ok((bytes, _))) =
            tokio::time::timeout(Duration::from_millis(25), client.recv_from(&mut scratch)).await
        {
            reply = Some(scratch[..bytes].to_vec());
            break;
        }
    }
    let bytes =
        reply.expect("the answerer must keep answering on the port it bound through the walk");
    let reply = Message::from_vec(&bytes).expect("the reply decodes");
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);

    let logged = buf.contents();
    assert!(
        logged.contains("relocated"),
        "a walked publication must say so, got: {logged}"
    );
    assert!(
        logged.contains("box-zone answerer is published on the host loopback"),
        "the publication must be named in the log, got: {logged}"
    );
    assert!(
        logged.contains(&format!("host_port={rung}")),
        "the publication line must name the host port it landed on, got: {logged}"
    );
    assert!(
        logged.contains(&format!("guest_port={default_port}")),
        "the publication line must name the guest port beside it, got: {logged}"
    );
}

/// A vsock-shaped listener the test feeds: each accept hands back the next queued stream with the
/// peer address the test chose, and peers are refused through the real listener's `refused_cid`.
#[cfg(target_os = "linux")]
struct FedVsockListener {
    queued: tokio::sync::Mutex<
        tokio::sync::mpsc::UnboundedReceiver<(tokio::io::DuplexStream, tokio_vsock::VsockAddr)>,
    >,
}

#[cfg(target_os = "linux")]
impl Listener for FedVsockListener {
    type Stream = tokio::io::DuplexStream;
    type Addr = tokio_vsock::VsockAddr;

    const TRANSPORT: &'static str = "vsock";
    const IS_LOCAL: bool = true;

    async fn accept(&self) -> std::io::Result<(Self::Stream, Self::Addr)> {
        match self.queued.lock().await.recv().await {
            Some(accepted) => Ok(accepted),
            None => std::future::pending().await,
        }
    }

    fn refused_cid(peer: &Self::Addr) -> Option<u32> {
        <crate::cloexec_vsock::VsockListener as Listener>::refused_cid(peer)
    }
}

/// The in-VM daemon's vsock RPC listener serves only the host. A peer at any other CID (a sibling
/// at CID 3, the guest's own loopback at CID 1) is dropped at accept without the SSH banner, and
/// one audited line names the CID.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn vsock_rpc_refuses_non_host_cid() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    assert!(vsock_peer_refused(1), "the guest's loopback CID is refused");
    assert!(vsock_peer_refused(3), "a sibling CID is refused");
    assert!(
        !vsock_peer_refused(tokio_vsock::VMADDR_CID_HOST),
        "the host's CID is served"
    );

    let capture = crate::test_harness::captured_log();
    let dir = TempDir::new().unwrap();
    let state = ServerStateHandle::new(test_config(&dir), None)
        .await
        .unwrap();
    let (feed, queued) = tokio::sync::mpsc::unbounded_channel();
    let listener = FedVsockListener {
        queued: tokio::sync::Mutex::new(queued),
    };
    let run = tokio::spawn(Server::serve(state, listener));

    for cid in [3, 1] {
        let (mut peer, served) = tokio::io::duplex(4096);
        // The peer speaks first. A refusal at accept must not read it.
        peer.write_all(b"SSH-2.0-not-the-host\r\n").await.unwrap();
        feed.send((served, tokio_vsock::VsockAddr::new(cid, 22)))
            .unwrap();
        let mut heard = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(10), peer.read_to_end(&mut heard))
            .await
            .expect("a refused peer's connection is closed at once");
        assert!(
            read.is_ok() && heard.is_empty(),
            "a peer at CID {cid} hears nothing before its connection closes: {heard:?}"
        );
    }

    let (mut host, served) = tokio::io::duplex(4096);
    feed.send((
        served,
        tokio_vsock::VsockAddr::new(tokio_vsock::VMADDR_CID_HOST, 22),
    ))
    .unwrap();
    let mut banner = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), host.read_exact(&mut banner))
        .await
        .expect("the host is answered")
        .expect("the host reads the daemon's SSH banner");
    assert_eq!(&banner, b"SSH-", "the host's connection is served");

    let log = capture.contents();
    for cid in [3, 1] {
        assert!(
            log.contains(&format!("peer_cid={cid}")) && log.contains("audit=true"),
            "the refusal of CID {cid} is one audited line naming it: {log}"
        );
    }
    assert!(
        !log.contains("peer_cid=2"),
        "the host's CID is never refused: {log}"
    );
    run.abort();
}

#[test]
fn refused_peer_line_is_rate_limited_per_cid() {
    // A CID no other test refuses: the limiter is process-wide.
    let cid = 0xdead_beef;
    let start = std::time::Instant::now();
    assert_eq!(peer_refusal_due(cid, start), Some(1));
    assert_eq!(peer_refusal_due(cid, start + Duration::from_secs(1)), None);
    assert_eq!(peer_refusal_due(cid, start + Duration::from_secs(2)), None);
    assert_eq!(
        peer_refusal_due(cid, start + PEER_REFUSAL_LOG_INTERVAL),
        Some(3),
        "the next line counts the refusals its window suppressed"
    );
}
