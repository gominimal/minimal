use boxes::{BoxId, NetworkMode};
use minimald_rpc::{
    BoxPolicy, CreateSession, CreateSessionRequest, DestroySessionRequest, EffectiveBoxPolicy,
    EffectiveEgress, EgressPolicy, GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest,
    GetSessionPolicy, GetSessionPolicyRequest, IngressPolicy, IpProto, PortMapping,
    RenameSessionRequest, Shutdown, ShutdownRequest, ShutdownResponse,
};
use paths::HostAbsPath;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::MINIMAL_SESSION_ID_ENV;
use crate::box_manager::BoxKeyPredicate;
use crate::box_runtime::PROBE_TEST_MUTEX;
use crate::test_harness::{TestClient, TestServer};

async fn tar_zst(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = async_tar::Builder::new(Vec::new());
    for (path, contents) in entries {
        let mut header = async_tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, *contents).await.unwrap();
    }
    let tar_bytes = tar.into_inner().await.unwrap();

    let mut encoder = async_compression::tokio::write::ZstdEncoder::new(Vec::new());
    encoder.write_all(&tar_bytes).await.unwrap();
    encoder.shutdown().await.unwrap();
    encoder.into_inner()
}

use crate::test_harness::create_session_req as req;

async fn fresh_box(client: &mut TestClient) -> BoxId {
    crate::test_harness::create_configured_box(client, "stream-test", "/tmp").await
}

#[tokio::test]
async fn stream_workspace_files_unpacks_tarball_into_workspace() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    // Bare `CreateSession`: a finalized session refuses workspace uploads.
    let box_id = client
        .call::<CreateSession>(&req("stream-test", "/tmp"))
        .await
        .unwrap()
        .id;

    let payload = tar_zst(&[
        ("hello.txt", b"hello world\n"),
        ("dir/nested.txt", b"nested contents"),
    ])
    .await;

    let channel = client
        .open_subsystem(
            STREAM_WORKSPACE_FILES,
            &[(MINIMAL_SESSION_ID_ENV, &box_id.to_string())],
        )
        .await;
    let mut stream = channel.into_stream();
    stream.write_all(&payload).await.unwrap();
    // Half-close so the server's decoder sees EOF, then read to the channel close so the unpack
    // has finished before asserting.
    stream.shutdown().await.unwrap();
    let mut trailing = Vec::new();
    stream.read_to_end(&mut trailing).await.unwrap();

    let mngr = server.state.box_manager().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("freshly-created session should be retrievable");
    let paths = handle.paths().await.unwrap();

    assert_eq!(
        tokio::fs::read(paths.working.as_utf8_path().join("hello.txt"))
            .await
            .unwrap(),
        b"hello world\n",
    );
    assert_eq!(
        tokio::fs::read(paths.working.as_utf8_path().join("dir/nested.txt"))
            .await
            .unwrap(),
        b"nested contents",
    );
}

async fn clean_cache(client: &mut TestClient, req: CleanCacheRequest) -> Vec<CleanCacheUpdate> {
    let channel = client
        .open_subsystem(minimald_rpc::CLEAN_CACHE_SUBSYSTEM, &[])
        .await;
    let mut stream = channel.into_stream();
    stream
        .write_all(&serde_json_lenient::to_vec(&req).unwrap())
        .await
        .unwrap();
    // Half-close: the handler reads the request until the client is done.
    stream.shutdown().await.unwrap();

    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.unwrap();
    String::from_utf8(body)
        .unwrap()
        .lines()
        .map(|line| serde_json_lenient::from_str(line).expect("each line is an update"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clean_cache_streams_progress_then_a_terminal_done() {
    use lcache::{EntryMeta, FileSystem, MetaInner};
    use std::io::Write as _;

    let server = TestServer::new().await;
    let mut client = server.connect().await;

    // A clean judges entries by directory mtime, set here to a minute ago.
    let cache = server.state.daemon_context().await.local_cache();
    let written = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(60 * 60))
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    for byte in [1u8, 2] {
        let w = cache
            .write_dir(&common::SpecHash::from_bytes([byte; 32]))
            .unwrap();
        w.open_write("f").unwrap().write_all(b"x").unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec(format!("pkg-{byte}")),
            fetched: false,
            epoch_millis: written,
            ..Default::default()
        })
        .unwrap();
        let cold = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(60))
            .unwrap();
        std::fs::File::open(cache.entry_path(&common::SpecHash::from_bytes([byte; 32])))
            .unwrap()
            .set_modified(cold)
            .unwrap();
    }

    let updates = clean_cache(
        &mut client,
        CleanCacheRequest::default().with_older_than_secs(1),
    )
    .await;

    let (terminal, progress) = updates.split_last().expect("at least a terminal update");
    assert_eq!(
        *terminal,
        CleanCacheUpdate::Done {
            entries: 2,
            dirs: 0
        }
    );
    assert_eq!(
        progress.len(),
        2,
        "one line per reclaimed entry: {progress:?}"
    );
    assert!(
        progress.iter().all(|u| matches!(u, CleanCacheUpdate::Removed { detail } if detail.starts_with("Deleting package pkg-"))),
        "progress should name what went: {progress:?}",
    );
    assert_eq!(cache.iter_entries().count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clean_cache_with_nothing_to_do_still_terminates() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let updates = clean_cache(&mut client, CleanCacheRequest::default()).await;

    assert_eq!(
        updates,
        vec![CleanCacheUpdate::Done {
            entries: 0,
            dirs: 0
        }]
    );
}

#[tokio::test]
async fn stream_workspace_files_rejects_unknown_box() {
    use russh::ChannelMsg;

    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let mut channel = client
        .open_subsystem(
            STREAM_WORKSPACE_FILES,
            &[(MINIMAL_SESSION_ID_ENV, &BoxId::nil().to_string())],
        )
        .await;
    channel.eof().await.unwrap();

    let mut stderr = Vec::new();
    while let Some(msg) = channel.wait().await {
        if let ChannelMsg::ExtendedData { data, ext: 1 } = msg {
            stderr.extend_from_slice(&data);
        }
    }

    assert!(
        String::from_utf8_lossy(&stderr).contains("unknown session"),
        "expected an unknown-session error on stderr, got {:?}",
        String::from_utf8_lossy(&stderr),
    );
}

#[tokio::test]
async fn stream_workspace_files_refuses_a_configured_box() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let payload = tar_zst(&[("late.txt", b"too late\n")]).await;
    let stderr =
        upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_FILES, box_id, &payload).await;
    assert!(
        stderr.contains("a workspace upload is accepted only while the session is being created"),
        "expected the configured-session refusal, got {stderr:?}"
    );

    let paths = server
        .state
        .box_manager()
        .await
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("the session should resolve")
        .paths()
        .await
        .unwrap();
    assert!(
        !paths.working.as_utf8_path().join("late.txt").exists(),
        "a refused upload must not land in the workspace"
    );
}

/// An upload into a parked box would change the tree under a composition already computed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_workspace_files_refuses_a_box_awaiting_its_verdict() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = client
        .call::<CreateSession>(&req("stream-test", "/tmp"))
        .await
        .unwrap()
        .id;
    // A daemon-collected var must be gated by the client, so the
    // configure parks the box instead of finalizing it.
    server
        .seed_workspace_mfile(box_id, "[defaults.session.env_vars]\nRUST_LOG = \"info\"\n")
        .await;
    let configured = client
        .call::<minimald_rpc::ConfigureLoadout>(&minimald_rpc::ConfigureLoadoutRequest {
            session_id: box_id,
            contribution: Default::default(),
        })
        .await
        .unwrap();
    assert!(
        matches!(
            configured,
            minimald_rpc::ConfigureLoadoutResponse::Pending { .. }
        ),
        "the configure should park awaiting a verdict, got {configured:?}"
    );

    let payload = tar_zst(&[("late.txt", b"too late\n")]).await;
    let stderr =
        upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_FILES, box_id, &payload).await;
    assert!(
        stderr.contains("a workspace upload is accepted only while the session is being created"),
        "expected the upload refusal, got {stderr:?}"
    );

    let paths = server
        .state
        .box_manager()
        .await
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("the session should resolve")
        .paths()
        .await
        .unwrap();
    assert!(
        !paths.working.as_utf8_path().join("late.txt").exists(),
        "a refused upload must not land in the workspace"
    );
}

#[tokio::test(start_paused = true)]
async fn idle_deadline_fails_a_stalled_read_but_not_a_slow_one() {
    let limit = std::time::Duration::from_secs(10);
    let (mut writer, reader) = tokio::io::duplex(64);
    let mut reader = IdleDeadline::new(reader, limit);
    let mut buf = [0u8; 8];
    for _ in 0..3 {
        tokio::time::advance(limit * 6 / 10).await;
        writer.write_all(b"x").await.unwrap();
        assert_eq!(reader.read(&mut buf).await.unwrap(), 1);
    }
    writer.write_all(b"y").await.unwrap();
    tokio::time::advance(limit * 2).await;
    assert_eq!(reader.read(&mut buf).await.unwrap(), 1);
    // `writer` is still open, so this read can only end on the deadline.
    let err = reader.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn counting_reader_tallies_every_byte_pulled_through() {
    let payload: Vec<u8> = (0..8192u32).map(|i| i as u8).collect();
    let count = Arc::new(AtomicU64::new(0));
    let mut sunk = Vec::new();

    let read = tokio::io::copy(
        &mut CountingReader {
            inner: payload.as_slice(),
            count: Arc::clone(&count),
        },
        &mut sunk,
    )
    .await
    .unwrap();

    assert_eq!(sunk, payload);
    assert_eq!(read, payload.len() as u64);
    assert_eq!(count.load(Ordering::Relaxed), payload.len() as u64);
}

#[tokio::test]
async fn stream_workspace_attachments_unpacks_and_writes_marker() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let payload = tar_zst(&[
        (".config/helix/config.toml", b"theme = 'nord'\n"),
        (".config/other.toml", b"key = 'value'\n"),
    ])
    .await;

    let channel = client
        .open_subsystem(
            STREAM_WORKSPACE_ATTACHMENTS,
            &[(MINIMAL_SESSION_ID_ENV, &box_id.to_string())],
        )
        .await;
    let mut stream = channel.into_stream();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut trailing = Vec::new();
    stream.read_to_end(&mut trailing).await.unwrap();

    let mngr = server.state.box_manager().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should be retrievable");
    let paths = handle.paths().await.unwrap();
    let attachments = paths.attachments.as_utf8_path();

    assert_eq!(
        tokio::fs::read(attachments.join(".config/helix/config.toml"))
            .await
            .unwrap(),
        b"theme = 'nord'\n",
    );
    assert_eq!(
        tokio::fs::read(attachments.join(".config/other.toml"))
            .await
            .unwrap(),
        b"key = 'value'\n",
    );
    assert!(
        tokio::fs::try_exists(attachments.join(ATTACHMENTS_READY_MARKER))
            .await
            .unwrap(),
        "attachments-ready marker must be written on successful unpack",
    );
}

async fn tar_zst_with_modes(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut tar = async_tar::Builder::new(Vec::new());
    for (path, contents, mode) in entries {
        let mut header = async_tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(*mode);
        tar.append_data(&mut header, path, *contents).await.unwrap();
    }
    let tar_bytes = tar.into_inner().await.unwrap();
    let mut encoder = async_compression::tokio::write::ZstdEncoder::new(Vec::new());
    encoder.write_all(&tar_bytes).await.unwrap();
    encoder.shutdown().await.unwrap();
    encoder.into_inner()
}

/// `0o664` is the default under umask `002`. Unpacking it as `0o644` would drop the group write
/// bit.
#[tokio::test]
async fn stream_workspace_files_preserves_entry_modes() {
    use std::os::unix::fs::PermissionsExt as _;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = client
        .call::<CreateSession>(&req("stream-test", "/tmp"))
        .await
        .unwrap()
        .id;

    let payload = tar_zst_with_modes(&[
        ("shared.txt", b"shared\n", 0o664),
        ("open.txt", b"open\n", 0o666),
        ("setup.sh", b"#!/bin/sh\n", 0o775),
    ])
    .await;

    let channel = client
        .open_subsystem(
            STREAM_WORKSPACE_FILES,
            &[(MINIMAL_SESSION_ID_ENV, &box_id.to_string())],
        )
        .await;
    let mut stream = channel.into_stream();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut trailing = Vec::new();
    stream.read_to_end(&mut trailing).await.unwrap();

    let mngr = server.state.box_manager().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("freshly-created session should be retrievable");
    let paths = handle.paths().await.unwrap();
    let working = paths.working.as_utf8_path();

    let mode_of = async |rel: &str| {
        tokio::fs::metadata(working.join(rel))
            .await
            .unwrap_or_else(|e| panic!("uploaded file `{rel}` should exist: {e}"))
            .permissions()
            .mode()
            & 0o7777
    };

    assert_eq!(mode_of("shared.txt").await, 0o664, "group write survives");
    assert_eq!(mode_of("open.txt").await, 0o666, "other write survives");
    assert_eq!(
        mode_of("setup.sh").await,
        0o775,
        "group write and exec survive"
    );
}

/// `0o600` proves the mode is applied explicitly rather than left to the daemon's umask, which
/// would give `0o644`. setuid is masked off because the header comes from the peer.
#[tokio::test]
async fn stream_workspace_attachments_preserves_entry_modes() {
    use std::os::unix::fs::PermissionsExt as _;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let payload = tar_zst_with_modes(&[
        (".local/bin/tool", b"#!/bin/sh\necho hi\n", 0o755),
        (".config/secret.toml", b"token = 'hunter2'\n", 0o600),
        (".local/bin/suid", b"#!/bin/sh\n", 0o4755),
    ])
    .await;

    let channel = client
        .open_subsystem(
            STREAM_WORKSPACE_ATTACHMENTS,
            &[(MINIMAL_SESSION_ID_ENV, &box_id.to_string())],
        )
        .await;
    let mut stream = channel.into_stream();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut trailing = Vec::new();
    stream.read_to_end(&mut trailing).await.unwrap();

    let mngr = server.state.box_manager().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should be retrievable");
    let paths = handle.paths().await.unwrap();
    let attachments = paths.attachments.as_utf8_path();

    let mode_of = async |rel: &str| {
        tokio::fs::metadata(attachments.join(rel))
            .await
            .unwrap_or_else(|e| panic!("staged attachment `{rel}` should exist: {e}"))
            .permissions()
            .mode()
            & 0o7777
    };

    assert_eq!(mode_of(".local/bin/tool").await, 0o755, "exec bit survives");
    assert_eq!(
        mode_of(".config/secret.toml").await,
        0o600,
        "a private mode is applied exactly, not widened by the umask",
    );
    assert_eq!(
        mode_of(".local/bin/suid").await,
        0o755,
        "setuid is masked off, the rest of the mode is kept",
    );
}

/// `declared_size` overrides the header's size field without changing the body.
async fn tar_zst_raw(entries: &[(&str, &[u8], async_tar::EntryType, Option<u64>)]) -> Vec<u8> {
    // Written by hand: `async_tar::Builder` refuses a body whose length
    // differs from the header's size.
    let mut tar_bytes = Vec::new();
    for (path, contents, entry_type, declared_size) in entries {
        let mut header = async_tar::Header::new_gnu();
        header.set_path(path).unwrap();
        header.set_size(declared_size.unwrap_or(contents.len() as u64));
        header.set_mode(0o644);
        header.set_entry_type(*entry_type);
        header.set_cksum();
        tar_bytes.extend_from_slice(header.as_bytes());
        tar_bytes.extend_from_slice(contents);
        tar_bytes.resize(tar_bytes.len().next_multiple_of(512), 0);
    }
    tar_bytes.resize(tar_bytes.len() + 1024, 0);
    let mut encoder = async_compression::tokio::write::ZstdEncoder::new(Vec::new());
    encoder.write_all(&tar_bytes).await.unwrap();
    encoder.shutdown().await.unwrap();
    encoder.into_inner()
}

/// Writes `name` straight into the header's raw name field. `async_tar`'s builder refuses to
/// construct a `..` entry, so only hand-written tar bytes can carry one.
async fn tar_zst_forged_name(name: &[u8], contents: &[u8]) -> Vec<u8> {
    let mut header = async_tar::Header::new_gnu();
    header.set_size(contents.len() as u64);
    header.set_mode(0o644);
    header.set_entry_type(async_tar::EntryType::Regular);
    // Raw name write: `set_path` would reject or normalize this.
    {
        let gnu = header.as_gnu_mut().expect("new_gnu produces a GNU header");
        gnu.name[..name.len()].copy_from_slice(name);
    }
    header.set_cksum();

    let mut tar = async_tar::Builder::new(Vec::new());
    tar.append(&header, contents).await.unwrap();
    let tar_bytes = tar.into_inner().await.unwrap();

    let mut encoder = async_compression::tokio::write::ZstdEncoder::new(Vec::new());
    encoder.write_all(&tar_bytes).await.unwrap();
    encoder.shutdown().await.unwrap();
    encoder.into_inner()
}

/// Returns what the daemon relayed on stderr, empty on success. Uses the channel rather than
/// `into_stream` so extended data stays readable.
async fn upload_and_collect_stderr(
    client: &mut TestClient,
    subsystem: &str,
    box_id: BoxId,
    payload: &[u8],
) -> String {
    use russh::ChannelMsg;
    let mut channel = client
        .open_subsystem(subsystem, &[(MINIMAL_SESSION_ID_ENV, &box_id.to_string())])
        .await;
    channel.data(payload).await.unwrap();
    channel.eof().await.unwrap();
    let mut stderr = Vec::new();
    while let Some(msg) = channel.wait().await {
        if let ChannelMsg::ExtendedData { data, ext: 1 } = msg {
            stderr.extend_from_slice(&data);
        }
    }
    String::from_utf8_lossy(&stderr).into_owned()
}

async fn staged_dirs(
    server: &TestServer,
    box_id: BoxId,
) -> (camino::Utf8PathBuf, camino::Utf8PathBuf) {
    let mngr = server.state.box_manager().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should be retrievable");
    let paths = handle.paths().await.unwrap();
    (
        paths.attachments.as_utf8_path().to_owned(),
        paths.hooks.as_utf8_path().to_owned(),
    )
}

#[tokio::test]
async fn stream_workspace_attachments_rejects_traversal_end_to_end() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let payload = tar_zst_forged_name(b"../escape.toml", b"pwned\n").await;
    let stderr =
        upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_ATTACHMENTS, box_id, &payload)
            .await;

    assert!(
        stderr.contains("`..`") || stderr.contains("absolute path"),
        "expected a traversal rejection, got: {stderr:?}",
    );
    let (attachments, _) = staged_dirs(&server, box_id).await;
    assert!(
        !tokio::fs::try_exists(attachments.join(ATTACHMENTS_READY_MARKER))
            .await
            .unwrap_or(false),
        "a rejected upload must not leave a ready marker",
    );
}

/// An entry named like the ready marker would otherwise be copied into the sandbox home by
/// `materialize_attachments_into_home`, zeroing whatever the user had at that path.
#[tokio::test]
async fn stream_workspace_attachments_rejects_marker_collision() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let payload = tar_zst(&[(ATTACHMENTS_READY_MARKER, b"")]).await;
    let stderr =
        upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_ATTACHMENTS, box_id, &payload)
            .await;

    assert!(
        stderr.contains("ready-marker"),
        "expected a marker-collision rejection, got: {stderr:?}",
    );
}

/// A directory entry would otherwise be written as an empty file, which breaks `create_dir_all`
/// for anything nested beneath it.
#[tokio::test]
async fn stream_workspace_attachments_rejects_non_regular_entry() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let payload = tar_zst_raw(&[("adir", b"", async_tar::EntryType::Directory, None)]).await;
    let stderr =
        upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_ATTACHMENTS, box_id, &payload)
            .await;

    assert!(
        stderr.contains("only regular files"),
        "expected a non-regular-entry rejection, got: {stderr:?}",
    );
}

/// The refusal comes from the header alone, before the body is read, so `Vec::with_capacity` is
/// never driven into an allocation failure.
#[tokio::test]
async fn stream_workspace_attachments_rejects_oversize_declared_entry() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let payload = tar_zst_raw(&[(
        "big.toml",
        b"small body",
        async_tar::EntryType::Regular,
        Some(MAX_ATTACHMENT_ENTRY_BYTES + 1),
    )])
    .await;
    let stderr =
        upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_ATTACHMENTS, box_id, &payload)
            .await;

    assert!(
        stderr.contains("per-entry cap"),
        "expected an oversize rejection, got: {stderr:?}",
    );
}

/// Covers both swap branches: the first upload renames plainly (no prior tree), the second uses
/// `RENAME_EXCHANGE`.
#[tokio::test]
async fn stream_workspace_attachments_second_upload_replaces_the_tree() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let first = tar_zst(&[("only-in-first.toml", b"a\n")]).await;
    assert_eq!(
        upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_ATTACHMENTS, box_id, &first).await,
        "",
    );
    let second = tar_zst(&[("only-in-second.toml", b"b\n")]).await;
    assert_eq!(
        upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_ATTACHMENTS, box_id, &second).await,
        "",
    );

    let (attachments, _) = staged_dirs(&server, box_id).await;
    assert!(
        tokio::fs::try_exists(attachments.join("only-in-second.toml"))
            .await
            .unwrap(),
        "the second upload's contents must be present",
    );
    assert!(
        !tokio::fs::try_exists(attachments.join("only-in-first.toml"))
            .await
            .unwrap(),
        "the first upload's contents must be gone, not merged",
    );
    assert!(
        tokio::fs::try_exists(attachments.join(ATTACHMENTS_READY_MARKER))
            .await
            .unwrap(),
        "the marker must survive the swap",
    );
}

#[tokio::test]
async fn stream_workspace_hook_scripts_unpacks_and_writes_marker() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let payload = tar_zst(&[
        ("loadout/dev/activate.sh", b"echo hi\n"),
        ("project/scripts/setup.sh", b"echo setup\n"),
    ])
    .await;
    let stderr =
        upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_HOOK_SCRIPTS, box_id, &payload)
            .await;
    assert_eq!(stderr, "", "upload should succeed");

    let (_, hooks) = staged_dirs(&server, box_id).await;
    assert_eq!(
        tokio::fs::read(hooks.join("loadout/dev/activate.sh"))
            .await
            .unwrap(),
        b"echo hi\n",
    );
    assert_eq!(
        tokio::fs::read(hooks.join("project/scripts/setup.sh"))
            .await
            .unwrap(),
        b"echo setup\n",
    );
    assert!(
        tokio::fs::try_exists(hooks.join(HOOKS_READY_MARKER))
            .await
            .unwrap(),
        "hooks-ready marker must be written on successful unpack",
    );
}

#[tokio::test]
async fn stream_workspace_hook_scripts_rejects_malformed_entries() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "`..`",
            tar_zst_forged_name(b"../escape.sh", b"pwned\n").await,
        ),
        ("ready-marker", tar_zst(&[(HOOKS_READY_MARKER, b"")]).await),
        (
            "only regular files",
            tar_zst_raw(&[("adir", b"", async_tar::EntryType::Directory, None)]).await,
        ),
        (
            "per-entry cap",
            tar_zst_raw(&[(
                "big.sh",
                b"small",
                async_tar::EntryType::Regular,
                Some(MAX_HOOK_SCRIPT_BYTES + 1),
            )])
            .await,
        ),
    ];
    for (needle, payload) in cases {
        let stderr =
            upload_and_collect_stderr(&mut client, STREAM_WORKSPACE_HOOK_SCRIPTS, box_id, &payload)
                .await;
        assert!(
            stderr.contains(needle),
            "expected a rejection mentioning {needle:?}, got: {stderr:?}",
        );
    }

    let (_, hooks) = staged_dirs(&server, box_id).await;
    assert!(
        !tokio::fs::try_exists(hooks.join(HOOKS_READY_MARKER))
            .await
            .unwrap_or(false),
        "no rejected upload may leave a ready marker",
    );
}

#[test]
fn safe_relative_path_rejects_absolute_and_traversal() {
    use std::path::Path as StdPath;
    assert!(!super::safe_relative_path(StdPath::new("/etc/foo")));
    assert!(!super::safe_relative_path(StdPath::new("../evil")));
    assert!(!super::safe_relative_path(StdPath::new("a/../b")));
    assert!(!super::safe_relative_path(StdPath::new("a/b/..")));
    assert!(super::safe_relative_path(StdPath::new("a")));
    assert!(super::safe_relative_path(StdPath::new("a/b/c")));
    assert!(super::safe_relative_path(StdPath::new(
        ".config/helix/config.toml"
    )));
}

#[tokio::test]
async fn oneshot_rpc_surfaces_handler_errors_as_extended_data() {
    use russh::ChannelMsg;

    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let mut channel = client.open_subsystem(GetVersion::NAME, &[]).await;
    channel
        .data_bytes(b"not valid json".to_vec())
        .await
        .unwrap();
    channel.eof().await.unwrap();

    let mut err_buf = Vec::new();
    let mut data_buf = Vec::new();
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::ExtendedData { data, ext: 1 } => err_buf.extend_from_slice(&data),
            ChannelMsg::Data { data } => data_buf.extend_from_slice(&data),
            _ => {}
        }
    }

    assert!(
        !err_buf.is_empty(),
        "expected an error on extended data, got data={:?}, err=empty",
        String::from_utf8_lossy(&data_buf),
    );
    assert!(
        data_buf.is_empty(),
        "expected no response data on error, got {:?}",
        String::from_utf8_lossy(&data_buf),
    );
}

#[tokio::test]
async fn get_version_returns_compiled_in_versions() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client.call::<GetVersion>(&()).await;

    assert_eq!(resp.version, version::VERSION);
    assert_eq!(resp.long_version, version::LONG_VERSION);
    assert_eq!(resp.stdlib_version, stdlib::VERSION);
}

#[tokio::test]
async fn list_sessions_is_empty_on_a_fresh_state_dir() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client.call::<ListSessions>(&()).await;

    assert!(
        resp.sessions.is_empty(),
        "fresh tempdir should yield no sessions, got {:?}",
        resp.sessions,
    );
}

#[tokio::test]
async fn get_session_record_returns_none_for_unknown_name() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Name("does-not-exist".to_string()))
        .await;

    assert!(resp.record.is_none());
}

#[tokio::test]
async fn get_session_record_returns_none_for_unknown_id() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(BoxId::nil()))
        .await;

    assert!(resp.record.is_none());
}

#[tokio::test]
async fn one_server_serves_multiple_back_to_back_clients() {
    let server = TestServer::new().await;

    for _ in 0..3 {
        let mut client = server.connect().await;
        let resp = client.call::<GetVersion>(&()).await;
        assert_eq!(resp.version, version::VERSION);
    }
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              reads it is held for"
)]
#[tokio::test]
async fn create_session_shows_in_get_and_list() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let created = client
        .call::<CreateSession>(&req("my-session", "/uwu"))
        .await
        .unwrap();
    let id = created.id;
    assert!(id != BoxId::nil());

    let get_box = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(id))
        .await;
    assert_eq!(get_box.record.as_ref().unwrap().id, id);
    assert_eq!(
        get_box.record.as_ref().unwrap().name,
        Some("my-session".to_string())
    );
    assert_eq!(
        get_box.record.as_ref().unwrap().project_path,
        HostAbsPath::try_new("/uwu").unwrap()
    );
    assert!(
        !get_box
            .record
            .as_ref()
            .unwrap()
            .attrs
            .contains_key(super::HOST_IP_ENFORCEMENT_ATTR),
        "the per-box enforcement is a daemon-owned launch record, never \
         an attr: the record's own field carries it, written only by a \
         launch, and displayed as that record lowered by the host's \
         current fact, got: {:?}",
        get_box.record.as_ref().unwrap().attrs
    );

    let fact = crate::box_runtime::host_ip_enforcement_fact();
    assert_eq!(
        created.host_ip_enforcement.as_deref(),
        Some(fact.enforcement.machine_str()),
        "a host-address create states the fact the daemon holds, got: {:?}",
        created.host_ip_enforcement
    );

    let list_sessions = client.call::<ListSessions>(&()).await;
    assert!(list_sessions.resource_pool.is_some());
    assert_eq!(
        list_sessions.sessions,
        vec![ListSessionsEntry {
            id,
            name: Some("my-session".to_string()),
            project_path: Some(HostAbsPath::try_new("/uwu").unwrap()),
            // A freshly-created box that hasn't been configured yet
            // sits in `Pending` until `ConfigureLoadout` promotes it.
            status: boxes::BoxState::Pending,
            // /uwu is not a git repository, so the probe yields nothing.
            git: None,
            host_ip_enforcement: Some(fact.enforcement),
            shared_port_collisions: Vec::new(),
            attrs: None,
        }]
    );
}

/// Returns the tree guard, which must outlive the stand-in, and the root and mount table to hand
/// to [`crate::box_runtime::re_read_classifier_fact`].
fn installed_cohort_tree() -> (tempfile::TempDir, std::path::PathBuf, String) {
    let tree = tempfile::tempdir().expect("a temp dir standing in for the classifier tree");
    let root = tree.path().to_path_buf();
    for verdict in [
        sandbox::config::Verdict::Deny,
        sandbox::config::Verdict::Allow,
    ] {
        let subtree = root
            .join(sandbox::classifier::BOXES_DIR)
            .join(verdict.dir_name());
        std::fs::create_dir_all(&subtree).expect("the step makes the subtree");
        for file in ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"] {
            std::fs::write(subtree.join(file), "")
                .unwrap_or_else(|e| panic!("modeling {file} in {}: {e}", subtree.display()));
        }
    }
    std::fs::create_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
        .expect("the step writes the table's marker");
    std::fs::create_dir_all(root.join("ct-mark-mask-0x30000000"))
        .expect("the step records the ct-mark mask beside the marker");
    std::fs::create_dir_all(root.join(format!(
        "rules-version-{}",
        crate::net::classifier::RULES_VERSION
    )))
    .expect("the step records the rules version beside the marker");
    let mountinfo = format!(
        "35 30 0:26 / {} rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
        root.display()
    );
    (tree, root, mountinfo)
}

/// Attributed by box id, because under libtest the capture buffer is shared by every test in
/// the binary. Assertions on it say `contains`, never `equals`.
fn classifier_lines(log: &str, box_id: &BoxId) -> Vec<String> {
    let message = "session create carried the classifier advisory";
    let id = format!("session_id={box_id}");
    log.lines()
        .filter(|line| line.contains(message) && line.contains(&id))
        .map(str::to_string)
        .collect()
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              creates it is set for"
)]
#[tokio::test]
async fn native_host_advises_classifier_install_without_prompt() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let capture = crate::test_harness::captured_log();
    let deny_all = |name: &str| {
        let mut request = req(name, "/uwu");
        request.config.policy.egress = Some(boxes::EgressPolicy::deny_all());
        request
    };

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
        classifier::Cause::StepNotInstalled,
    ));
    let step_missing = client
        .call::<CreateSession>(&deny_all("step-missing"))
        .await
        .unwrap();
    let advisory = step_missing
        .classifier_advisory
        .expect("a create on a step-missing host carries the advisory");
    assert_eq!(
        advisory,
        "note: you asked this box for no network access, but this machine can't \
         enforce it yet, so the box can still reach the network.\n  Enforce it: min \
         finalize-install   (or start the box with --network own_ip, which enforces \
         it now)",
        "the advisory is the requirement's two lines, verbatim"
    );
    // The advisory carries the install hint whole, whatever the hint currently says.
    let install = sandbox::classifier::install_hint();
    assert!(
        advisory.contains(&install),
        "a missing step is the cause the install command ends, so the \
         advisory must carry it, got: {advisory}"
    );
    assert!(
        !advisory.contains('?'),
        "the advisory names what a person may run; it never asks: {advisory}"
    );

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
        classifier::Cause::CannotConfine,
    ));
    let cannot_confine = client
        .call::<CreateSession>(&deny_all("cannot-confine"))
        .await
        .unwrap();
    crate::box_runtime::clear_host_ip_enforcement_fact();
    let advisory = cannot_confine
        .classifier_advisory
        .expect("a host that cannot confine still gets the advisory");
    assert!(
        advisory.contains(
            "min finalize-install can't fix this: no cgroup2 mount with nsdelegate \
             covers the classifier tree, so a box could migrate out of its leaf"
        ),
        "the advisory must name this cause in words too, got: {advisory}"
    );
    assert!(
        !advisory.contains("Enforce it: min finalize-install"),
        "no install ends this cause, so the advisory must not hand it out: {advisory}"
    );
    assert!(
        advisory.contains("Enforce it: start the box with --network own_ip"),
        "the own-address start is the one remedy left: {advisory}"
    );
    assert!(
        !advisory.contains('?'),
        "the advisory names what a person may run; it never asks: {advisory}"
    );

    let tail = capture.contents();
    let step_line = classifier_lines(&tail, &step_missing.id);
    assert_eq!(
        step_line.len(),
        1,
        "each advisory-carrying create must log exactly one line naming \
         it, got: {tail}"
    );
    let step_line = &step_line[0];
    assert!(
        step_line.contains("advisory=\"note: you asked this box"),
        "the logged line must carry the advisory's own text, not only \
         its facts, got: {step_line}"
    );
    assert!(
        step_line.contains("the classifier's privileged step is not installed"),
        "the logged line must name the cause, got: {step_line}"
    );
    assert!(
        step_line.contains(&install),
        "the logged line must carry the command when one applies, got: {step_line}"
    );
    let confine_line = classifier_lines(&tail, &cannot_confine.id);
    assert_eq!(
        confine_line.len(),
        1,
        "each advisory-carrying create must log exactly one line naming \
         it, got: {tail}"
    );
    let confine_line = &confine_line[0];
    assert!(
        confine_line.contains("no cgroup2 mount with nsdelegate covers the classifier tree"),
        "the logged line must name this cause too, got: {confine_line}"
    );
    assert!(
        confine_line.contains("host_ip_enforcement=Some(\"none\")"),
        "the logged line must carry the enforcement stated for the host-address box, got: {confine_line}"
    );
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              reads it is set for"
)]
#[tokio::test]
async fn create_response_shows_enforcement_none_while_the_host_cannot_decide() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
        classifier::Cause::StepNotInstalled,
    ));
    let mut deny_all = req("deny-all", "/uwu");
    deny_all.config.policy = BoxPolicy::new(Some(EgressPolicy::deny_all()), None);
    let created = client.call::<CreateSession>(&deny_all).await.unwrap();

    assert_eq!(
        created.host_ip_enforcement.as_deref(),
        Some("none"),
        "a deny-all box running unenforced on a host that cannot decide \
         per box must show egress enforcement none, got: {:?}",
        created.host_ip_enforcement
    );
    assert!(
        created
            .classifier_advisory
            .as_deref()
            .is_some_and(|advisory| advisory.contains("so the box can still reach the network")),
        "the reply must carry the advisory that says the same state in \
         words, got: {:?}",
        created.classifier_advisory
    );

    let record = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(created.id))
        .await;
    let attrs = &record
        .record
        .expect("the created session has a record")
        .attrs;
    assert!(
        !attrs.contains_key(super::HOST_IP_ENFORCEMENT_ATTR),
        "the per-box enforcement is a daemon-owned launch record, never \
         an attr: no create records it, and the reads show the record a \
         launch wrote, lowered by the host's current fact, got: {attrs:?}"
    );

    let listed = client.call::<ListSessions>(&()).await;
    let entry = listed
        .sessions
        .iter()
        .find(|e| e.id == created.id)
        .expect("the created session is in the listing");
    assert_eq!(
        entry.host_ip_enforcement,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the listing must carry the same state the create reply did, \
         got: {:?}",
        entry.host_ip_enforcement
    );
    let policy = client
        .call::<GetEffectiveSessionPolicy>(&GetEffectiveSessionPolicyRequest::Id(created.id))
        .await
        .unwrap();
    assert_eq!(
        policy.egress,
        EffectiveEgress::Declared(EgressPolicy::deny_all()),
        "the policy reply keeps the declaration the box launched with"
    );
    assert_eq!(
        facts_enforcement(&mut client, created.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the runtime-facts reply carries the state beside the rules it \
         qualifies: a deny-all declaration that is not decided per box \
         is the state the box runs in"
    );

    let own_address = own_ip_box(
        &mut client,
        "own-address",
        BoxPolicy::new(Some(EgressPolicy::deny_all()), None),
    )
    .await;
    assert!(own_address != BoxId::nil());
    let reply = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(own_address))
        .await;
    let attrs = &reply
        .record
        .expect("the own-address session has a record")
        .attrs;
    assert!(
        !attrs.contains_key(super::HOST_IP_ENFORCEMENT_ATTR),
        "an own-address box's verdict is decided on address leases, so \
         its record carries no per-box enforcement, got: {attrs:?}"
    );
    let listed = client.call::<ListSessions>(&()).await;
    let own_entry = listed
        .sessions
        .iter()
        .find(|e| e.id == own_address)
        .expect("the own-address session is in the listing");
    assert!(
        own_entry.host_ip_enforcement.is_none(),
        "an own-address box shows nothing on the listing either — its \
         verdict was decided on address leases, got: {:?}",
        own_entry.host_ip_enforcement
    );
    assert!(
        facts_enforcement(&mut client, own_address).await.is_none(),
        "an own-address box shows nothing on the runtime-facts reply \
         either — there is no per-box state to qualify rules that are \
         decided on leases"
    );

    let mut sectioned = req("sectioned", "/uwu");
    sectioned.config.policy = BoxPolicy::new(
        Some(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..EgressPolicy::deny_all()
        }),
        None,
    );
    let sectioned_id = client.call::<CreateSession>(&sectioned).await.unwrap().id;
    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
        classifier::Cause::TableNotEffective,
    ));
    let mut refused_create = req("refused-create", "/uwu");
    refused_create.config.policy = BoxPolicy::new(Some(EgressPolicy::deny_all()), None);
    let refused_create = client.call::<CreateSession>(&refused_create).await.unwrap();
    assert!(
        refused_create.host_ip_enforcement.is_none(),
        "a create over the probe cause that refuses the deny-all box \
         carries no enforcement value on its reply either — the box's \
         own launch would refuse it, got: {:?}",
        refused_create.host_ip_enforcement
    );
    let mut unrefused_create = req("unrefused-create", "/uwu");
    unrefused_create.config.policy = BoxPolicy::new(
        Some(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..EgressPolicy::deny_all()
        }),
        None,
    );
    let unrefused_create = client
        .call::<CreateSession>(&unrefused_create)
        .await
        .unwrap();
    assert_eq!(
        unrefused_create.host_ip_enforcement.as_deref(),
        Some("none"),
        "the sectioned box the fact does not refuse keeps getting the \
         state it runs in on its create reply too, got: {:?}",
        unrefused_create.host_ip_enforcement
    );
    let listed = client.call::<ListSessions>(&()).await;
    let refused = listed
        .sessions
        .iter()
        .find(|e| e.id == created.id)
        .expect("the deny-all session is in the listing");
    assert!(
        refused.host_ip_enforcement.is_none(),
        "a deny-all box the classifier refuses shows nothing on the \
         listing — the refusal is what its launch said, got: {:?}",
        refused.host_ip_enforcement
    );
    assert!(
        facts_enforcement(&mut client, created.id).await.is_none(),
        "a refused box shows nothing on the runtime-facts reply either"
    );
    let unrefused = listed
        .sessions
        .iter()
        .find(|e| e.id == sectioned_id)
        .expect("the sectioned session is in the listing");
    assert_eq!(
        unrefused.host_ip_enforcement,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the host-address boxes the fact does not refuse keep showing \
         the state they run in, got: {:?}",
        unrefused.host_ip_enforcement
    );

    let decided = fact_of(&classifier::Decision::decided());
    let ineffective = fact_of(&classifier::Decision::undecidable(
        classifier::Cause::TableNotEffective,
    ));
    let step_missing = fact_of(&classifier::Decision::undecidable(
        classifier::Cause::StepNotInstalled,
    ));
    assert_eq!(
        crate::box_runtime::displayed_host_ip_enforcement(
            false,
            NetworkMode::HostNet,
            sandbox::config::Verdict::Deny,
            &decided,
            None,
        ),
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "a host that can decide per box shows its host-address boxes as \
         enforced"
    );
    assert_eq!(
        crate::box_runtime::displayed_host_ip_enforcement(
            false,
            NetworkMode::HostNet,
            sandbox::config::Verdict::Allow,
            &decided,
            None,
        ),
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "the decided fact shows for the box that declared an egress \
         section too"
    );
    assert_eq!(
        crate::box_runtime::displayed_host_ip_enforcement(
            false,
            NetworkMode::OwnIp,
            sandbox::config::Verdict::Deny,
            &decided,
            None,
        ),
        None,
        "a decided host still decides an own-address box's verdict on \
         address leases, not on the cgroup tree"
    );
    assert_eq!(
        crate::box_runtime::displayed_host_ip_enforcement(
            false,
            NetworkMode::HostNet,
            sandbox::config::Verdict::Deny,
            &ineffective,
            None,
        ),
        None,
        "the probe cause's refusal is the launch's own gate: the box it \
         refuses shows nothing, exactly as its launch refuses it"
    );
    assert_eq!(
        crate::box_runtime::displayed_host_ip_enforcement(
            false,
            NetworkMode::HostNet,
            sandbox::config::Verdict::Allow,
            &ineffective,
            None,
        ),
        Some(minimald_rpc::HostIpEnforcement::None),
        "the probe cause refuses only the deny-all box: the others run \
         unenforced and show that state"
    );
    assert_eq!(
        crate::box_runtime::displayed_host_ip_enforcement(
            false,
            NetworkMode::HostNet,
            sandbox::config::Verdict::Deny,
            &step_missing,
            None,
        ),
        Some(minimald_rpc::HostIpEnforcement::None),
        "the step's causes keep the exception: even the deny-all box \
         runs unenforced and says so"
    );
    assert_eq!(
        crate::box_runtime::displayed_host_ip_enforcement(
            false,
            NetworkMode::HostNet,
            sandbox::config::Verdict::Allow,
            &decided,
            Some(minimald_rpc::HostIpEnforcement::PerBox),
        ),
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "a box its launch placed shows the per-box state its placement \
         gave it, while this host can still decide per box"
    );
    assert_eq!(
        crate::box_runtime::displayed_host_ip_enforcement(
            false,
            NetworkMode::HostNet,
            sandbox::config::Verdict::Allow,
            &ineffective,
            Some(minimald_rpc::HostIpEnforcement::PerBox),
        ),
        Some(minimald_rpc::HostIpEnforcement::None),
        "a placed box on a host that has since stopped deciding shows \
         the undecidable state, never the per-box one its record holds"
    );
    assert_eq!(
        crate::box_runtime::displayed_host_ip_enforcement(
            false,
            NetworkMode::HostNet,
            sandbox::config::Verdict::Allow,
            &decided,
            Some(minimald_rpc::HostIpEnforcement::None),
        ),
        Some(minimald_rpc::HostIpEnforcement::None),
        "a box its own launch left unenforced stays `none` — the record \
         is never raised to the per-box state a later launch reached"
    );

    crate::box_runtime::clear_host_ip_enforcement_fact();
}

/// Sets the fact through the daemon's accessors and reads it back, so a pin sees a pairing a real
/// read produced.
fn fact_of(decision: &classifier::Decision) -> crate::box_runtime::HostIpEnforcementFact {
    crate::box_runtime::set_host_ip_enforcement_fact(decision);
    crate::box_runtime::host_ip_enforcement_fact()
}

async fn listed_enforcement(
    client: &mut TestClient,
    id: BoxId,
) -> Option<minimald_rpc::HostIpEnforcement> {
    client
        .call::<ListSessions>(&())
        .await
        .sessions
        .into_iter()
        .find(|e| e.id == id)
        .expect("the created session is in the listing")
        .host_ip_enforcement
}

async fn facts_enforcement(
    client: &mut TestClient,
    id: BoxId,
) -> Option<minimald_rpc::HostIpEnforcement> {
    use minimald_rpc::{GetSessionRuntimeFacts, GetSessionRuntimeFactsRequest};
    client
        .call::<GetSessionRuntimeFacts>(&GetSessionRuntimeFactsRequest::Id(id))
        .await
        .unwrap()
        .host_ip_enforcement
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              re-reads it is held for"
)]
#[tokio::test]
async fn host_ip_enforcement_follows_the_launch_reread() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    // Created over the start-up default fact, where the create gate refuses nothing.
    let mut session = req("reread-proof", "/uwu");
    session.config.policy = BoxPolicy::new(
        Some(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..EgressPolicy::deny_all()
        }),
        None,
    );
    let created = client.call::<CreateSession>(&session).await.unwrap();

    let (tree, root, mountinfo) = installed_cohort_tree();

    // A stand-in tree cannot model a table whose refusal the probe reads, so the reading is
    // injected.
    crate::box_runtime::install_classifier_reading_standin(
        classifier::Reading::Refused(Vec::new()),
    );
    let (_, decision) =
        crate::box_runtime::re_read_classifier_fact(root.clone(), Some(mountinfo.clone()), false)
            .await
            .expect("the re-read runs");
    assert!(
        decision.can_decide_per_box(),
        "a table whose refusal the probe read decides per box, got: {decision:?}"
    );
    assert_eq!(
        listed_enforcement(&mut client, created.id).await,
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "the listing shows the fact the re-read wrote: a host that \
         decides per box"
    );

    crate::box_runtime::install_classifier_reading_standin(classifier::Reading::NotRefused {
        because: "the injected reading stands in for a probe whose \
                      every leg completed"
            .to_string(),
        families: Vec::new(),
    });
    let (_, decision) =
        crate::box_runtime::re_read_classifier_fact(root.clone(), Some(mountinfo.clone()), false)
            .await
            .expect("the re-read runs");
    assert_eq!(
        decision.cause(),
        Some(classifier::Cause::TableNotEffective),
        "a marker standing over a table that is not refusing is its own \
         cause, got: {decision:?}"
    );
    assert_eq!(
        listed_enforcement(&mut client, created.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the listing follows the re-read: a host whose table read as \
         removed shows `none`"
    );

    crate::box_runtime::install_classifier_reading_standin(
        classifier::Reading::Refused(Vec::new()),
    );
    let (_, decision) =
        crate::box_runtime::re_read_classifier_fact(root.clone(), Some(mountinfo.clone()), false)
            .await
            .expect("the re-read runs");
    assert!(
        decision.can_decide_per_box(),
        "a table whose refusal the probe read again decides per box, \
         got: {decision:?}"
    );
    assert_eq!(
        listed_enforcement(&mut client, created.id).await,
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "the listing follows the re-read back: a host whose table read \
         as reinstalled shows `per_box` again"
    );

    crate::box_runtime::clear_classifier_reading_standin();
    crate::box_runtime::clear_host_ip_enforcement_fact();
    drop(tree);
}

/// The daemon's start-up probe can run before the placement unit moves it into its leaf, leaving a
/// stale unreadable fact. A create answers over a fresh re-read instead.
#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              create it is set for"
)]
#[tokio::test]
async fn create_over_an_older_table_names_the_update() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (tree, root, mountinfo) = installed_cohort_tree();
    struct ResetStandins(Option<tempfile::TempDir>);
    impl Drop for ResetStandins {
        fn drop(&mut self) {
            *crate::box_manager::CREATE_CLASSIFIER_TREE_STANDIN
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            crate::box_runtime::clear_host_ip_enforcement_fact();
            drop(self.0.take());
        }
    }
    let _reset = ResetStandins(Some(tree));
    // A table loaded by an older step records no rules version.
    std::fs::remove_dir(root.join(format!("rules-version-{}", classifier::RULES_VERSION)))
        .expect("removing the version record");
    *crate::box_manager::CREATE_CLASSIFIER_TREE_STANDIN
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some((root.clone(), mountinfo.clone()));
    let decision = classifier::decide(&root, Some(&mountinfo), false, "", || {
        classifier::Reading::Refused(Vec::new())
    });
    crate::box_runtime::set_host_ip_enforcement_fact(&decision);

    // A box that declares no egress is the one the older table leaves able to reach link-local
    // addresses, so its create is told even though it asked for no enforcement.
    let mut request = req("older-table", "/uwu");
    request.config.network = minimald_rpc::NetworkMode::HostNet;
    let created = client.call::<CreateSession>(&request).await.unwrap();
    assert_eq!(
        created.classifier_advisory.as_deref(),
        Some(
            "note: the box network rules on this machine are out of date, so this box can \
             still reach link-local addresses, such as 169.254.169.254, and 100.64.0.0/10.\n  \
             Update them: min finalize-install"
        ),
        "a create over an older table carries the out-of-date advisory"
    );
    assert_eq!(
        created.host_ip_enforcement.as_deref(),
        Some("per_box"),
        "the box still starts decided per box"
    );

    let mut deny_all = req("older-table-deny-all", "/uwu");
    deny_all.config.network = minimald_rpc::NetworkMode::HostNet;
    deny_all.config.policy = BoxPolicy::new(Some(EgressPolicy::deny_all()), None);
    let created = client.call::<CreateSession>(&deny_all).await.unwrap();
    assert_eq!(
        created.classifier_advisory.as_deref(),
        Some(
            "note: the box network rules on this machine are out of date.\n  \
             Update them: min finalize-install"
        ),
        "a deny-all box is told, and its note names no gap the deny chain closes"
    );
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              creates it is set for"
)]
#[tokio::test]
async fn deny_all_create_over_a_stale_unreadable_fact_answers_the_reread() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (tree, root, mountinfo) = installed_cohort_tree();
    // Resets the process-global stand-ins and the fact on every exit, a
    // failed assert included, before the fact window's lock is released.
    // The tree drops after the reset, so no stand-in names a removed path.
    struct ResetStandins(Option<tempfile::TempDir>);
    impl Drop for ResetStandins {
        fn drop(&mut self) {
            *crate::box_manager::CREATE_CLASSIFIER_TREE_STANDIN
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            crate::box_runtime::clear_classifier_reading_standin();
            crate::box_runtime::clear_host_ip_enforcement_fact();
            drop(self.0.take());
        }
    }
    let _reset = ResetStandins(Some(tree));
    *crate::box_manager::CREATE_CLASSIFIER_TREE_STANDIN
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some((root, mountinfo));
    let deny_all = |name: &str| {
        let mut request = req(name, "/uwu");
        request.config.network = minimald_rpc::NetworkMode::HostNet;
        request.config.policy = BoxPolicy::new(Some(EgressPolicy::deny_all()), None);
        request
    };
    let held = || {
        crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
            classifier::Cause::ProbeUnreadable,
        ));
    };

    // The step's daemon leaf lists this process: only a daemon proven in
    // its leaf keeps an unreadable probe as the table's.
    let leaf = sandbox::classifier::daemon_leaf(
        _reset
            .0
            .as_ref()
            .expect("the tree is held until the reset")
            .path(),
    );
    std::fs::create_dir_all(&leaf).expect("the step makes the daemon leaf");
    std::fs::write(
        leaf.join("cgroup.procs"),
        format!("{}\n", std::process::id()),
    )
    .expect("the daemon leaf lists this daemon");
    held();
    crate::box_runtime::install_classifier_reading_standin(
        classifier::Reading::Refused(Vec::new()),
    );
    let decided = client
        .call::<CreateSession>(&deny_all("stale-then-decided"))
        .await
        .unwrap();
    assert_eq!(
        decided.classifier_advisory, None,
        "a create whose re-read decides carries no advisory"
    );
    assert_eq!(
        decided.host_ip_enforcement.as_deref(),
        Some("per_box"),
        "a create whose re-read decides states per-box enforcement"
    );

    held();
    crate::box_runtime::install_classifier_reading_standin(classifier::Reading::Inconclusive {
        because: "the injected reading stands in for a probe whose child \
                  could not be placed"
            .to_string(),
    });
    let undecided = client
        .call::<CreateSession>(&deny_all("stale-still-unreadable"))
        .await
        .unwrap();
    let advisory = undecided
        .classifier_advisory
        .expect("a create whose re-read still cannot read the table carries the advisory");
    assert_eq!(
        advisory,
        classifier::advisory_text(
            classifier::Cause::ProbeUnreadable,
            &EgressPolicy::deny_all()
        ),
        "the advisory is the probe cause's"
    );
    assert!(
        advisory.contains("so it refuses to start the box"),
        "the advisory says the deny-all box is refused: {advisory}"
    );
    assert_eq!(
        undecided.host_ip_enforcement, None,
        "a deny-all box on a host whose table cannot be read states no enforcement"
    );

    std::fs::write(leaf.join("cgroup.procs"), "1\n")
        .expect("the daemon leaf's members omit this daemon");
    held();
    crate::box_runtime::install_classifier_reading_standin(classifier::Reading::Inconclusive {
        because: "the injected reading stands in for a probe whose child \
                  could not be placed"
            .to_string(),
    });
    let unplaced = client
        .call::<CreateSession>(&deny_all("unplaced-daemon"))
        .await
        .unwrap();
    let advisory = unplaced
        .classifier_advisory
        .expect("a create over an unplaced daemon carries the advisory");
    assert_eq!(
        advisory,
        classifier::advisory_text(
            classifier::Cause::DaemonNotPlaced,
            &EgressPolicy::deny_all()
        ),
        "the advisory is the daemon placement's"
    );
    assert!(
        advisory.contains("so the box can still reach the network"),
        "the advisory says the deny-all box runs unenforced: {advisory}"
    );
    assert_eq!(
        unplaced.host_ip_enforcement.as_deref(),
        Some("none"),
        "a deny-all box an unplaced daemon cannot place states no enforcement"
    );

    std::fs::remove_file(leaf.join("cgroup.procs")).expect("drop the leaf's members");
    std::fs::remove_dir(&leaf).expect("drop the daemon leaf");
    held();
    crate::box_runtime::install_classifier_reading_standin(classifier::Reading::Inconclusive {
        because: "the injected reading stands in for a probe whose child \
                  could not be placed"
            .to_string(),
    });
    let no_leaf = client
        .call::<CreateSession>(&deny_all("no-daemon-leaf"))
        .await
        .unwrap();
    assert_eq!(
        no_leaf.classifier_advisory.as_deref(),
        Some(
            classifier::advisory_text(
                classifier::Cause::DaemonNotPlaced,
                &EgressPolicy::deny_all()
            )
            .as_str()
        ),
        "a missing daemon leaf beside an installed tree is the daemon's placement"
    );
    assert_eq!(no_leaf.host_ip_enforcement.as_deref(), Some("none"));
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              creates it is set for"
)]
#[tokio::test]
async fn per_box_host_refuses_unenforceable_host_ip_declaration() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let capture = crate::test_harness::captured_log();
    let refused_before = crate::box_manager::refused_unenforceable_creates();

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::decided());

    let mut deny_a_range = req("refused-deny-range", "/uwu");
    deny_a_range.config.policy = BoxPolicy::new(
        Some(EgressPolicy {
            deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            ..Default::default()
        }),
        None,
    );
    let error = match client.call::<CreateSession>(&deny_a_range).await {
        minimald_rpc::CreateSessionReply::Err { error, .. } => error,
        other => panic!("a per-box host refuses the denied range, got: {other:?}"),
    };
    assert!(
        error.contains("deny_subnets 0.0.0.0/0"),
        "the refusal names the rule it refused over, by field and entry: {error}"
    );
    assert!(
        error.contains("with --network host_ip this machine can only block all network access"),
        "the refusal says whose verdict it is that cannot enforce the rule: {error}"
    );
    assert!(
        error.contains("to apply them"),
        "the refusal says own-address boxes enforce these rules, so the \
         person who typed the declaration is told where they do work: {error}"
    );
    assert!(
        error.contains("Remove them")
            && error.contains("--deny-all-egress")
            && error.contains("--network own_ip"),
        "the refusal names the remedy for the rules it refused: {error}"
    );

    let mut allow_a_subnet = req("refused-allow-list", "/uwu");
    allow_a_subnet.config.policy = BoxPolicy::new(
        Some(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..Default::default()
        }),
        None,
    );
    let error = match client.call::<CreateSession>(&allow_a_subnet).await {
        minimald_rpc::CreateSessionReply::Err { error, .. } => error,
        other => panic!("a per-box host refuses the narrowing allow list, got: {other:?}"),
    };
    assert!(
        error.contains("allow_subnets"),
        "the narrowing allow list is refused over the rule it names: {error}"
    );

    let mngr = server.state.box_manager().await;
    assert!(
        mngr.list().await.unwrap().is_empty(),
        "the refused creates allocated nothing — no record, no held name, \
         no actor survived them"
    );

    let refused_after = crate::box_manager::refused_unenforceable_creates();
    assert_eq!(
        refused_after,
        refused_before + 2,
        "each refused create counted once, got {refused_after} after \
         {refused_before} before"
    );
    let logged = capture.contents();
    for (name, rule) in [
        ("refused-deny-range", "deny_subnets 0.0.0.0/0"),
        ("refused-allow-list", "allow_subnets"),
    ] {
        assert!(
            logged.lines().any(|line| {
                line.contains("refused a create whose host-address declaration names rules")
                    && line.contains(&format!("session_name=\"{name}\""))
                    && line.contains("network_mode=host_ip")
                    && line.contains("host_ip_enforcement=per_box")
                    && line.contains(rule)
            }),
            "the refused create of {name} logged the box, the per-box value, \
             and the rule it refused over, got: {logged}"
        );
    }

    let own_address = own_ip_box(
        &mut client,
        "own-address-narrowed",
        BoxPolicy::new(
            Some(EgressPolicy {
                deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                ..Default::default()
            }),
            None,
        ),
    )
    .await;
    assert!(
        own_address != BoxId::nil(),
        "an own-address box's narrowing is enforced, not refused"
    );

    crate::box_runtime::clear_host_ip_enforcement_fact();
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              creates it is set for"
)]
#[tokio::test]
async fn per_box_host_creates_host_ip_box_with_no_section_or_deny_all() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let refused_before = crate::box_manager::refused_unenforceable_creates();

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::decided());

    let plain = client
        .call::<CreateSession>(&req("plain-host-address", "/uwu"))
        .await
        .unwrap();
    assert_eq!(
        plain.host_ip_enforcement.as_deref(),
        Some("per_box"),
        "a host-address box with no egress section is created on a \
         per-box host, its reply stating the enforcement the fact says, \
         got: {:?}",
        plain.host_ip_enforcement
    );

    let mut deny_all = req("deny-all-host-address", "/uwu");
    deny_all.config.policy = BoxPolicy::new(Some(EgressPolicy::deny_all()), None);
    let deny_all = client.call::<CreateSession>(&deny_all).await.unwrap();
    assert_eq!(
        deny_all.host_ip_enforcement.as_deref(),
        Some("per_box"),
        "a deny-all host-address box is created on a per-box host — its \
         shape is the deny subtree's own verdict, got: {:?}",
        deny_all.host_ip_enforcement
    );

    let mngr = server.state.box_manager().await;
    let listed = mngr.list().await.unwrap();
    assert_eq!(
        listed.len(),
        2,
        "both boxes the per-box host can enforce are in the store: {listed:?}"
    );
    for name in ["plain-host-address", "deny-all-host-address"] {
        assert!(
            listed.iter().any(|s| s.name.as_deref() == Some(name)),
            "{name} is in the store, got: {listed:?}"
        );
    }
    assert_eq!(
        crate::box_manager::refused_unenforceable_creates(),
        refused_before,
        "an enforceable declaration is never counted as refused"
    );

    crate::box_runtime::clear_host_ip_enforcement_fact();
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              creates it is set for"
)]
#[tokio::test]
async fn unenforcing_host_still_creates_host_ip_box_with_any_declaration() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let refused_before = crate::box_manager::refused_unenforceable_creates();

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
        classifier::Cause::StepNotInstalled,
    ));

    let narrowing = BoxPolicy::new(
        Some(EgressPolicy {
            deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            ..Default::default()
        }),
        None,
    );
    let mut denied_range = req("unenforcing-deny-range", "/uwu");
    denied_range.config.policy = narrowing.clone();
    let denied_range = client.call::<CreateSession>(&denied_range).await.unwrap();
    let mut narrowed = req("unenforcing-allow-list", "/uwu");
    narrowed.config.policy = BoxPolicy::new(
        Some(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..Default::default()
        }),
        None,
    );
    let narrowed = client.call::<CreateSession>(&narrowed).await.unwrap();
    let mut deny_all = req("unenforcing-deny-all", "/uwu");
    deny_all.config.policy = BoxPolicy::new(Some(EgressPolicy::deny_all()), None);
    let deny_all = client.call::<CreateSession>(&deny_all).await.unwrap();
    let plain = client
        .call::<CreateSession>(&req("unenforcing-plain", "/uwu"))
        .await
        .unwrap();
    for (id, why) in [
        (denied_range.id, "a denied range over an allow-all"),
        (narrowed.id, "a narrowing allow list"),
        (deny_all.id, "the deny-all shape"),
        (plain.id, "no egress section at all"),
    ] {
        assert!(
            id != BoxId::nil(),
            "a host that cannot decide per box creates {why}, runs it \
             unenforced and records that, never refusing it on this ground"
        );
    }

    let own_address = own_ip_box(&mut client, "unenforcing-own-address", narrowing).await;
    assert!(
        own_address != BoxId::nil(),
        "an own-address box's declaration is its own to enforce, whatever \
         the host can decide"
    );

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
        classifier::Cause::TableNotEffective,
    ));
    let mut nearly_decided = req("unenforcing-nearly-decided", "/uwu");
    nearly_decided.config.policy = BoxPolicy::new(
        Some(EgressPolicy {
            deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            ..Default::default()
        }),
        None,
    );
    let nearly_decided = client.call::<CreateSession>(&nearly_decided).await.unwrap();
    assert!(
        nearly_decided.id != BoxId::nil(),
        "the probe cause that refuses a promised verdict at launch still \
         creates the box whose declaration names it"
    );

    let mngr = server.state.box_manager().await;
    let listed = mngr.list().await.unwrap();
    assert_eq!(
        listed.len(),
        6,
        "every host-address box the undeciding hosts were handed was \
         created: {listed:?}"
    );
    assert_eq!(
        crate::box_manager::refused_unenforceable_creates(),
        refused_before,
        "a host that cannot decide per box refuses no create on this ground"
    );

    crate::box_runtime::clear_host_ip_enforcement_fact();
}

/// Waits for the mock host's echo of `line`, which proves the attach minted its host and so the
/// launch's record write, which runs before the host is handed back, has landed.
async fn await_launch_echo(channel: &mut russh::Channel<russh::client::Msg>, line: &str) {
    use russh::ChannelMsg;

    let expected = format!("got:{line}");
    channel
        .data_bytes(format!("{line}\n").as_bytes().to_vec())
        .await
        .expect("the probe line reaches the shell");
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let mut stdout = Vec::new();
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    stdout.extend_from_slice(&data);
                    if String::from_utf8_lossy(&stdout).contains(&expected) {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!(
                    "the launch's shell never echoed {expected:?}, got: {:?}",
                    String::from_utf8_lossy(&stdout)
                ),
            }
        }
    })
    .await
    .expect("the attach mints its host within its timeout");
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the \
              awaited launches and reads it is held for"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unplaced_launch_stays_none_after_the_host_decides() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let capture = crate::test_harness::captured_log();

    let (tree, root, mountinfo) = installed_cohort_tree();

    crate::box_runtime::install_classifier_reading_standin(classifier::Reading::NotRefused {
        because: "the injected reading stands in for a probe whose \
                      every leg completed"
            .to_string(),
        families: Vec::new(),
    });
    let (_, decision) =
        crate::box_runtime::re_read_classifier_fact(root.clone(), Some(mountinfo.clone()), false)
            .await
            .expect("the re-read runs");
    assert_eq!(
        decision.cause(),
        Some(classifier::Cause::TableNotEffective),
        "the undecided reading the proof launches A under, got: {decision:?}"
    );

    let created_a = client
        .call::<CreateSession>(&req("launch-proof-a", "/uwu"))
        .await
        .unwrap();
    let mut channel_a = client.open_shell(created_a.id).await;
    await_launch_echo(&mut channel_a, "probe-a").await;

    let record_a = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(created_a.id))
        .await
        .record
        .expect("box A's record is readable");
    assert_eq!(
        record_a.host_ip_enforcement,
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "box A's own launch recorded the placement it made over the \
         table that was not refusing, got: {:?}",
        record_a.host_ip_enforcement
    );
    assert_eq!(
        listed_enforcement(&mut client, created_a.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the listing lowers box A's record to the state its host is in \
         now — a leaf over a table that is not refusing decides nothing"
    );
    assert_eq!(
        facts_enforcement(&mut client, created_a.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the runtime-facts reply lowers box A's record beside the rules \
         it runs under"
    );

    crate::box_runtime::install_classifier_reading_standin(
        classifier::Reading::Refused(Vec::new()),
    );
    let (_, decision) =
        crate::box_runtime::re_read_classifier_fact(root.clone(), Some(mountinfo.clone()), false)
            .await
            .expect("the re-read runs");
    assert!(
        decision.can_decide_per_box(),
        "the per-box reading the proof launches B under, got: {decision:?}"
    );

    let created_b = client
        .call::<CreateSession>(&req("launch-proof-b", "/uwu"))
        .await
        .unwrap();
    let mut channel_b = client.open_shell(created_b.id).await;
    await_launch_echo(&mut channel_b, "probe-b").await;

    let record_b = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(created_b.id))
        .await
        .record
        .expect("box B's record is readable");
    assert_eq!(
        record_b.host_ip_enforcement,
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "box B's own launch recorded the placement its host decided, \
         got: {:?}",
        record_b.host_ip_enforcement
    );

    assert_eq!(
        listed_enforcement(&mut client, created_a.id).await,
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "the listing shows box A's record as it stands while the table \
         refuses again — the box is in the leaf its launch placed it in"
    );
    assert_eq!(
        listed_enforcement(&mut client, created_b.id).await,
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "the listing shows box B's own launch record while its host can \
         still decide per box"
    );
    assert_eq!(
        facts_enforcement(&mut client, created_a.id).await,
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "the runtime-facts reply shows box A's placement beside the \
         rules it runs under, once the table enforces it again"
    );
    assert_eq!(
        facts_enforcement(&mut client, created_b.id).await,
        Some(minimald_rpc::HostIpEnforcement::PerBox),
        "the runtime-facts reply shows box B's own launch record while \
         its host can still decide per box"
    );

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
        classifier::Cause::StepNotInstalled,
    ));

    let created_c = client
        .call::<CreateSession>(&req("launch-proof-c", "/uwu"))
        .await
        .unwrap();
    let mut channel_c = client.open_shell(created_c.id).await;
    await_launch_echo(&mut channel_c, "probe-c").await;

    let record_c = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(created_c.id))
        .await
        .record
        .expect("box C's record is readable");
    assert_eq!(
        record_c.host_ip_enforcement,
        Some(minimald_rpc::HostIpEnforcement::None),
        "box C's own launch recorded the placement it could not make, \
         got: {:?}",
        record_c.host_ip_enforcement
    );
    assert_eq!(
        listed_enforcement(&mut client, created_c.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the listing shows box C's own record — the outcome of a launch \
         that placed nothing"
    );
    assert_eq!(
        facts_enforcement(&mut client, created_c.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the runtime-facts reply shows box C's own record beside the \
         rules it runs under"
    );

    let logged = capture.contents();
    for (id, expected, label) in [
        (
            created_a.id,
            "host_ip_enforcement=per_box",
            "the launch that placed its box over a table that was not \
             refusing",
        ),
        (
            created_b.id,
            "host_ip_enforcement=per_box",
            "the launch whose host decided per box",
        ),
        (
            created_c.id,
            "host_ip_enforcement=none",
            "the launch that placed nothing",
        ),
    ] {
        assert!(
            logged.lines().any(|line| {
                line.contains("recorded its host-address box's egress enforcement")
                    && line.contains(&format!("session_id={id}"))
                    && line.contains(expected)
            }),
            "{label} records its outcome on the daemon's log, got: {logged}"
        );
    }

    crate::box_runtime::install_classifier_reading_standin(classifier::Reading::NotRefused {
        because: "the injected reading stands in for a probe whose \
                      every leg completed"
            .to_string(),
        families: Vec::new(),
    });
    let (_, decision) =
        crate::box_runtime::re_read_classifier_fact(root.clone(), Some(mountinfo.clone()), false)
            .await
            .expect("the re-read runs");
    assert_eq!(
        decision.cause(),
        Some(classifier::Cause::TableNotEffective),
        "the undecidable reading the proof lowers both boxes under, got: \
         {decision:?}"
    );
    assert_eq!(
        listed_enforcement(&mut client, created_b.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the listing lowers box B's own record to the state its host is \
         in now — never raised above it, never left standing above it"
    );
    assert_eq!(
        listed_enforcement(&mut client, created_a.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "box A stays `none` — the state its own launch left it in"
    );
    assert_eq!(
        facts_enforcement(&mut client, created_b.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "the runtime-facts reply lowers box B's own record too, beside \
         the rules it qualifies"
    );

    drop(channel_a);
    drop(channel_b);
    crate::box_runtime::clear_classifier_reading_standin();
    crate::box_runtime::clear_host_ip_enforcement_fact();
    drop(tree);
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              reads it is held for"
)]
#[tokio::test]
async fn client_cannot_assert_host_ip_enforcement() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
        classifier::Cause::StepNotInstalled,
    ));

    let mut asserting = req("asserting", "/uwu");
    asserting.config.network = NetworkMode::OwnIp;
    asserting.config.attrs.insert(
        super::HOST_IP_ENFORCEMENT_ATTR.to_string(),
        "per_box".to_string(),
    );
    let own_address = client.call::<CreateSession>(&asserting).await.unwrap();

    let reply = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(own_address.id))
        .await;
    let attrs = &reply
        .record
        .expect("the created session has a record")
        .attrs;
    assert!(
        !attrs.contains_key(super::HOST_IP_ENFORCEMENT_ATTR),
        "a client-supplied enforcement key is stripped, never recorded, \
         got: {attrs:?}"
    );
    assert_eq!(
        listed_enforcement(&mut client, own_address.id).await,
        None,
        "an own-address box shows no enforcement on the listing, \
         assertion or not: its verdict is decided on address leases"
    );
    assert!(
        facts_enforcement(&mut client, own_address.id)
            .await
            .is_none(),
        "an own-address box shows no enforcement on the runtime-facts \
         reply either, assertion or not"
    );

    let mut host_address = req("host-address", "/uwu");
    host_address.config.attrs.insert(
        super::HOST_IP_ENFORCEMENT_ATTR.to_string(),
        "per_box".to_string(),
    );
    let host_address = client.call::<CreateSession>(&host_address).await.unwrap();
    let reply = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(host_address.id))
        .await;
    let attrs = &reply
        .record
        .expect("the created session has a record")
        .attrs;
    assert!(
        !attrs.contains_key(super::HOST_IP_ENFORCEMENT_ATTR),
        "the strip is unconditional — the mode does not let an assertion \
         through, got: {attrs:?}"
    );
    assert_eq!(
        listed_enforcement(&mut client, host_address.id).await,
        Some(minimald_rpc::HostIpEnforcement::None),
        "a host-address box's listing is the daemon's own fact, not the \
         client's assertion: a host that cannot decide shows `none`"
    );

    crate::box_runtime::clear_host_ip_enforcement_fact();
}

#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              creates it is set for"
)]
#[tokio::test]
async fn own_ip_create_has_no_classifier_advisory() {
    let _fact_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    crate::box_runtime::set_host_ip_enforcement_fact(&classifier::Decision::undecidable(
        classifier::Cause::StepNotInstalled,
    ));
    let mut host_address = req("host-address", "/uwu");
    host_address.config.policy = BoxPolicy::new(Some(EgressPolicy::deny_all()), None);
    let host_address = client.call::<CreateSession>(&host_address).await.unwrap();
    assert!(
        host_address.classifier_advisory.is_some(),
        "the fact carries a cause, so a host-address create over it \
         advises — the contrast this proof needs, got: {:?}",
        host_address.classifier_advisory
    );
    let own_address = own_ip_create_reply(
        &mut client,
        "own-address",
        BoxPolicy::new(Some(EgressPolicy::deny_all()), None),
    )
    .await;
    assert_eq!(
        own_address.classifier_advisory, None,
        "an own-address box's verdict is decided on address leases, so \
         its create carries no classifier advisory, got: {:?}",
        own_address.classifier_advisory
    );

    crate::box_runtime::clear_host_ip_enforcement_fact();
}

/// Pure over the create's gate: the test harness builds native daemons only.
#[test]
fn microvm_create_has_no_classifier_advisory() {
    let cause = Some(classifier::Cause::StepNotInstalled);
    let deny_all = boxes::EgressPolicy::deny_all();
    assert_eq!(
        super::create_classifier_advisory(true, NetworkMode::HostNet, cause, Some(&deny_all)),
        None,
        "a microVM's daemon carries no classifier advisory, whatever its \
         sessions or its fact"
    );
    assert!(
        super::create_classifier_advisory(false, NetworkMode::HostNet, cause, Some(&deny_all))
            .is_some(),
        "the same cause over a native host-address create does advise — \
         the contrast that proves the guest arm is the gate's own"
    );
    assert_eq!(
        super::create_classifier_advisory(false, NetworkMode::OwnIp, cause, Some(&deny_all)),
        None,
        "the own-address arm stays the gate's own too, guest or not"
    );
}

#[test]
fn classifier_advisory_prints_only_while_box_declares_egress() {
    let cause = Some(classifier::Cause::StepNotInstalled);
    assert_eq!(
        super::create_classifier_advisory(false, NetworkMode::HostNet, cause, None),
        None,
        "a box that declares no egress is told nothing"
    );
    let deny_all = boxes::EgressPolicy::deny_all();
    assert_eq!(
        super::create_classifier_advisory(false, NetworkMode::HostNet, cause, Some(&deny_all))
            .as_deref(),
        Some(
            "note: you asked this box for no network access, but this machine can't \
             enforce it yet, so the box can still reach the network.\n  Enforce it: min \
             finalize-install   (or start the box with --network own_ip, which \
             enforces it now)"
        ),
        "a deny-all declaration gets the requirement's two lines"
    );
    let allow_list = boxes::EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        ..boxes::EgressPolicy::default()
    };
    assert_eq!(
        super::create_classifier_advisory(false, NetworkMode::HostNet, cause, Some(&allow_list))
            .as_deref(),
        Some(
            "note: you asked this box for limited network access, but this machine \
             can't enforce it yet, so the box can still reach the network.\n  Enforce \
             it: start the box with --network own_ip, which enforces it now   (on a \
             host address the classifier enforces only a deny-all declaration, so a \
             host that finished its install refuses this box rather than enforce its \
             rules)"
        ),
        "an allow-list declaration asked for limited access, and is not handed \
         the install, which would get the box refused"
    );
    let lists_nothing = boxes::EgressPolicy::default();
    assert_eq!(
        super::create_classifier_advisory(false, NetworkMode::HostNet, cause, Some(&lists_nothing))
            .as_deref(),
        Some(
            "note: this box declares egress, but this machine can't enforce it yet, so \
             the box can still reach the network.\n  Enforce it: min finalize-install   \
             (or start the box with --network own_ip, which enforces it now)"
        ),
        "a section that lists nothing asked for nothing restrictive, so the line \
         claims no limit"
    );
    assert_eq!(
        super::create_classifier_advisory(true, NetworkMode::HostNet, cause, Some(&deny_all)),
        None,
        "a VM-backed daemon never advises, declaration or not"
    );
    assert_eq!(
        super::create_classifier_advisory(false, NetworkMode::HostNet, None, Some(&deny_all)),
        None,
        "a host that decides per box has nothing to advise"
    );
}

/// Pure over the create's gate: the test harness builds native daemons only.
#[test]
fn vm_backed_create_without_handed_addresses_is_refused() {
    let refused = super::refuse_unhanded_vm_box(true, NetworkMode::OwnIp, None)
        .expect_err("a VM-backed own-address create with no handed addresses");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        refused.to_string(),
        "box not registered with the VM host (no handed addresses); register \
         through minvmd's control socket first"
    );
    let handed = boxes::BoxAddresses {
        switch_address: std::net::Ipv4Addr::new(100, 64, 0, 2),
        loopback_address: std::net::Ipv4Addr::new(127, 0, 0, 2),
    };
    assert!(
        super::refuse_unhanded_vm_box(true, NetworkMode::OwnIp, Some(&handed)).is_ok(),
        "a VM-backed create carrying the host's handed addresses passes"
    );
    assert!(
        super::refuse_unhanded_vm_box(false, NetworkMode::OwnIp, None).is_ok(),
        "a native own-address create keeps its own allocator (NET-010)"
    );
    for network in [NetworkMode::HostNet, NetworkMode::NoNet] {
        assert!(
            super::refuse_unhanded_vm_box(true, network, None).is_ok(),
            "a VM-backed {network:?} create has no box-plane address to hand"
        );
    }
}

/// Pure over the advisory text: a fake tree's probe child never places, so no stand-in can carry
/// a probe cause.
#[test]
fn advisory_over_a_probe_cause_names_the_refusal_not_a_blanket_unenforced() {
    let deny_all = boxes::EgressPolicy::deny_all();
    let not_effective = classifier::advisory_text(classifier::Cause::TableNotEffective, &deny_all);
    assert!(
        not_effective.contains("so it refuses to start the box"),
        "the probe cause's advisory names the refusal, got: {not_effective}"
    );
    assert!(
        !not_effective.contains("so the box can still reach the network"),
        "a refused box is not said to run, got: {not_effective}"
    );
    assert!(
        !not_effective.contains("Enforce it: min finalize-install")
            && not_effective.contains("min finalize-install can't fix this:"),
        "the marker is present, so the install is a no-op over this table: the \
         advisory names the own-address start alone and says why, got: \
         {not_effective}"
    );
    assert!(
        !not_effective.contains('?'),
        "the advisory names what a person may run; it never asks: {not_effective}"
    );
    let allowed = classifier::advisory_text(
        classifier::Cause::TableNotEffective,
        &boxes::EgressPolicy::default(),
    );
    assert!(
        allowed.contains("so the box can still reach the network"),
        "a box that needs no deny verdict still runs, and is told so: {allowed}"
    );

    let unreadable = classifier::advisory_text(classifier::Cause::ProbeUnreadable, &deny_all);
    assert!(
        unreadable.contains("so it refuses to start the box"),
        "an unreadable probe leaves the same refusal, got: {unreadable}"
    );
    assert!(
        !unreadable.contains("Enforce it: min finalize-install"),
        "no command is known to make a probe run, so the install is not \
         handed out, got: {unreadable}"
    );
    assert!(
        unreadable.contains("Enforce it: start the box with --network own_ip")
            && unreadable.contains("min finalize-install can't fix this:"),
        "the own-address start is the one remedy, and the line says why \
         the install is not: {unreadable}"
    );
}

#[tokio::test]
async fn create_reply_carries_user_namespace_verdict() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    // The harness daemon is this process, so the path a source-built daemon's remedy names is
    // this test binary's own.
    let bin = crate::server::this_daemon_path();
    for (verdict, expected, never) in [
        (
            crate::server::UsernsRestriction::ApparmorUnconfined,
            format!(
                "this machine blocks the private sandbox every box runs in (Ubuntu restricts \
                 unprivileged user namespaces), so no box can start here yet.\n\
                 Finish the install to allow it for Minimal only: min finalize-install   (see \
                 what it changes first: min finalize-install --show). The profile takes \
                 effect when the daemon next starts: run min host stop <host>, then your command \
                 again.\n\
                 A daemon built from source is not covered: attach the profile to this \
                 binary instead, from a checkout: sudo scripts/install-apparmor-profile.sh \
                 --path {bin}, then the same restart."
            ),
            "sysctl",
        ),
        (
            crate::server::UsernsRestriction::Disabled,
            "this machine blocks the private sandbox every box runs in (user namespaces \
             are switched off (user.max_user_namespaces=0 or no kernel support)), so no \
             box can start here yet.\n\
             Set user.max_user_namespaces above 0: sudo sysctl -w \
             user.max_user_namespaces=15000 takes effect now, a /etc/sysctl.d drop-in \
             keeps it across reboots; or use a kernel with CONFIG_USER_NS."
                .to_string(),
            "finalize-install",
        ),
    ] {
        server
            .state
            .set_user_namespace_gate(crate::server::UsernsGate::Fixed(verdict))
            .await;
        let refused = client.call::<CreateSession>(&req("refused", "/uwu")).await;
        server
            .state
            .set_user_namespace_gate(crate::server::UsernsGate::Off)
            .await;
        let error = refused
            .err()
            .expect("a create under a refusing verdict must be refused");
        assert!(
            error.starts_with(minimald_rpc::USER_NAMESPACE_REFUSAL_LEAD),
            "the refusal must be the user-namespace one, got: {error}"
        );
        assert_eq!(error, expected);
        assert!(
            !error.contains(never),
            "the other cause's remedy must not be named: {error}"
        );
        assert!(
            client.call::<ListSessions>(&()).await.sessions.is_empty(),
            "a refused create must not have allocated a session"
        );
    }
}

/// A fixed verdict stands in for the host, because the harness's own host may be restricted.
#[tokio::test]
async fn create_succeeds_once_the_user_namespace_verdict_clears() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    server
        .state
        .set_user_namespace_gate(crate::server::UsernsGate::Fixed(
            crate::server::UsernsRestriction::Disabled,
        ))
        .await;
    let refused = client.call::<CreateSession>(&req("remedied", "/uwu")).await;
    assert!(
        refused.err().is_some(),
        "the create before the remedy must be refused"
    );

    server
        .state
        .set_user_namespace_gate(crate::server::UsernsGate::Off)
        .await;
    client
        .call::<CreateSession>(&req("remedied", "/uwu"))
        .await
        .ok()
        .expect("a create after the verdict clears must succeed without a restart");
}

#[tokio::test]
async fn create_session_refuses_a_version_skew_before_allocating_anything() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let mut skewed = req("skewed", "/uwu");
    skewed.must_match_version = Some("0.0.0-not-this-build".to_string());
    let refused = client.call::<CreateSession>(&skewed).await;
    let error = refused.err().expect("a skewed create must be refused");
    assert!(
        error.contains("0.0.0-not-this-build") && error.contains(OWN_VERSION),
        "the refusal must name both builds, got: {error}"
    );
    assert!(
        error.contains("min host stop <host>"),
        "missing the recovery: {error}"
    );
    assert!(
        error.contains(minimald_rpc::SKEW_OVERRIDE_VAR),
        "missing the override: {error}"
    );
    assert!(
        client.call::<ListSessions>(&()).await.sessions.is_empty(),
        "a refused create must not have allocated a session"
    );

    let mut matching = req("matching", "/uwu");
    matching.must_match_version = Some(OWN_VERSION.to_string());
    let created = client
        .call::<CreateSession>(&matching)
        .await
        .ok()
        .expect("a matching assertion must be accepted");
    assert_eq!(created.daemon_version.as_deref(), Some(OWN_VERSION));

    let created = client
        .call::<CreateSession>(&req("unasserted", "/uwu"))
        .await
        .ok()
        .expect("an unasserted create must behave as it always has");
    assert_eq!(created.daemon_version.as_deref(), Some(OWN_VERSION));
}

#[tokio::test]
async fn the_read_rpcs_report_the_daemon_build() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let id = client
        .call::<CreateSession>(&req("my-session", "/uwu"))
        .await
        .unwrap()
        .id;

    assert_eq!(
        client
            .call::<ListSessions>(&())
            .await
            .daemon_version
            .as_deref(),
        Some(OWN_VERSION)
    );
    assert_eq!(
        client
            .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(id))
            .await
            .daemon_version
            .as_deref(),
        Some(OWN_VERSION)
    );
}

/// The probe of a host whose `lo0` carries no range alias: every bind refused, first at `.1`.
fn absent_range_probe() -> crate::net::loopback::RangeProbe {
    crate::net::loopback::RangeProbe {
        bound: 0,
        probed: 254,
        first_failure: Some((
            std::net::Ipv4Addr::new(127, 0, 64, 1),
            std::io::ErrorKind::AddrNotAvailable,
        )),
    }
}

/// The box-start probe log line for this session. Matched by box id, because the capture
/// buffer is shared by every test in the binary, so assertions on it say `contains`.
fn probe_line(log: &str, box_id: &BoxId) -> String {
    let message = "session-start loopback probe picked the publish surface";
    let id = format!("session_id={box_id}");
    log.lines()
        .find(|line| line.contains(message) && line.contains(&id))
        .unwrap_or_else(|| panic!("no session-start loopback probe record for {id}, got: {log}"))
        .to_string()
}

// Both creates read the process-global probe, so the guard is held across them.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn create_response_carries_interim_flag() {
    let _standin_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    // The present verdict needs no stand-in: on Linux the whole 127/8 is
    // local to `lo`, so the real probe finds the range present.
    let present = client
        .call::<CreateSession>(&req("interim-present", "/uwu"))
        .await
        .ok()
        .expect("a create with the range present must publish");
    assert!(
        !present.interim_loopback,
        "a present reserved range must not report the interim"
    );

    // The absent verdict needs a stand-in: no real bind on this host can produce it.
    crate::net::loopback::install_probe_standin(absent_range_probe);
    let absent = client
        .call::<CreateSession>(&req("interim-absent", "/uwu"))
        .await
        .ok()
        .expect("a create with the range absent must still publish");
    crate::net::loopback::clear_probe_standin();
    assert!(
        absent.interim_loopback,
        "an absent reserved range must report the interim on the reply"
    );
}

// This test installs no stand-in, so another test's must not leak into its create.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn session_start_probes_reserved_range() {
    let _standin_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let created = client
        .call::<CreateSession>(&req("probe-covered", "/uwu"))
        .await
        .ok()
        .expect("a create with a present range");
    assert!(!created.interim_loopback);

    let line = probe_line(&log.contents(), &created.id);
    assert!(
        line.contains("127.0.64.0/24 254/254 bound"),
        "the probe covers the whole reserved range, and the line says so: {line}"
    );
    assert!(
        line.contains("surface=reserved-range"),
        "the surface the probe picked is named: {line}"
    );
}

// The stand-in window must cover the awaited create.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn absent_range_publishes_interim_and_readvises() {
    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let _standin_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    crate::net::loopback::install_probe_standin(absent_range_probe);
    let interim = client
        .call::<CreateSession>(&req("interim-published", "/uwu"))
        .await
        .ok()
        .expect("an absent range must not refuse the session");
    crate::net::loopback::clear_probe_standin();

    assert!(
        interim.interim_loopback,
        "the reply carries the interim — the flag a client re-surfaces \
         the naming advisory on"
    );
    let line = probe_line(&log.contents(), &interim.id);
    assert!(
        line.contains("surface=127.0.0.1-interim"),
        "the log names the interim as the surface chosen: {line}"
    );
    assert!(
        line.contains("interim_loopback=true"),
        "the interim verdict is on the line, for the log's reader: {line}"
    );
}

#[allow(clippy::await_holding_lock)]
#[cfg(target_os = "linux")]
// Multi-thread: the held-forward step runs the real forwarder walk from
// inside the sync stand-in, through `block_in_place`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_start_rewalks_range_after_finalize_install() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // No local-probe stand-in may leak into these creates: the walk, not
    // the local probe, must decide every reply here.
    let _standin_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mngr = server.state.box_manager().await;
    let installed = Arc::new(AtomicBool::new(false));
    // When set, the stand-in walk times out at its first round: the
    // forwarder never answered.
    let stalled = Arc::new(AtomicBool::new(false));
    let walks = Arc::new(AtomicUsize::new(0));
    // When set, the stand-in runs the real forwarder walk against this
    // control socket, in place of a fixed verdict.
    let forwarder: Arc<std::sync::Mutex<Option<std::path::PathBuf>>> =
        Arc::new(std::sync::Mutex::new(None));
    {
        let installed = Arc::clone(&installed);
        let stalled = Arc::clone(&stalled);
        let walks = Arc::clone(&walks);
        let forwarder = Arc::clone(&forwarder);
        mngr.install_range_walk_standin(move || {
            walks.fetch_add(1, Ordering::SeqCst);
            let sock = forwarder.lock().expect("forwarder lock").clone();
            if stalled.load(Ordering::SeqCst) {
                crate::net::loopback::RangeProbe {
                    bound: 0,
                    probed: ::switch::loopback::range_hosts().count(),
                    first_failure: Some((
                        std::net::Ipv4Addr::new(127, 0, 64, 1),
                        std::io::ErrorKind::TimedOut,
                    )),
                }
            } else if let Some(sock) = sock {
                let control = crate::net::policy::ControlChannel::Unix(sock);
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current()
                        .block_on(crate::net::policy::probe_publish_surface(&control))
                })
            } else if installed.load(Ordering::SeqCst) {
                let hosts = ::switch::loopback::range_hosts().count();
                crate::net::loopback::RangeProbe {
                    bound: hosts,
                    probed: hosts,
                    first_failure: None,
                }
            } else {
                absent_range_probe()
            }
        });
    }
    mngr.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let mut client = server.connect().await;

    let before = client
        .call::<CreateSession>(&req("before-install", "/uwu"))
        .await
        .ok()
        .expect("an absent range must not refuse the session");
    assert!(
        before.interim_loopback,
        "the host's walk found the range absent, so the reply carries the interim"
    );
    let line = probe_line(&log.contents(), &before.id);
    assert!(
        line.contains("via=\"forwarder\"") && line.contains("walked=true"),
        "a session start on an absent verdict walks the forwarder: {line}"
    );
    assert!(
        line.contains("surface=127.0.0.1-interim"),
        "the line names the interim as the surface picked: {line}"
    );
    assert_eq!(walks.load(Ordering::SeqCst), 1);

    let ports = std::collections::BTreeSet::from([8080]);
    {
        let registry = mngr.hostnames();
        let mut routes = registry.write().expect("registry lock");
        routes.publish_own_address(
            before.id,
            "before-install",
            std::net::Ipv4Addr::LOCALHOST,
            ports.clone(),
        );
        routes.register_own_ip(before.id, "before-install", ports);
    }

    installed.store(true, Ordering::SeqCst);
    let after = client
        .call::<CreateSession>(&req("after-install", "/uwu"))
        .await
        .ok()
        .expect("a create with the range present");
    assert!(
        !after.interim_loopback,
        "the walk found the range present, so the reply clears the interim"
    );
    assert_eq!(
        walks.load(Ordering::SeqCst),
        2,
        "the session start walked again"
    );
    let line = probe_line(&log.contents(), &after.id);
    assert!(
        line.contains("surface=reserved-range") && line.contains("moved_off_interim=1"),
        "the line names the range and the box it moved off the interim: {line}"
    );

    let moved = mngr
        .hostnames()
        .read()
        .expect("registry lock")
        .published_own_address(before.id)
        .expect("the earlier box is still published");
    assert!(
        ::switch::loopback::range_hosts().any(|host| host == moved),
        "the box at the interim moves onto a range address, got {moved}"
    );
    let after_address = match mngr
        .loopback_book()
        .grant(crate::net::dns::LeaseNamespace::Box { box_id: after.id })
    {
        crate::net::dns::LoopbackGrant::Granted(address) => {
            assert!(
                ::switch::loopback::range_hosts().any(|host| host == address),
                "the new box is granted a range address, got {address}"
            );
            assert_ne!(address, moved, "the two boxes hold distinct addresses");
            address
        }
        other => panic!("the new box's grant must come from the range, got {other:?}"),
    };
    assert!(
        log.contents().lines().any(|line| {
            line.contains("loopback-range-present-box")
                && line.contains(&format!("session_id={}", before.id))
                && line.contains(&format!("to={moved}"))
        }),
        "the move is logged with the session id and both addresses"
    );

    let later = client
        .call::<CreateSession>(&req("later", "/uwu"))
        .await
        .ok()
        .expect("a create with the range present");
    assert!(!later.interim_loopback);
    assert_eq!(
        walks.load(Ordering::SeqCst),
        3,
        "a present verdict is walked again at the next session start"
    );
    let line = probe_line(&log.contents(), &later.id);
    assert!(
        line.contains("walked=true") && line.contains("surface=reserved-range"),
        "the session start walked the range and found it present: {line}"
    );

    let dir = tempfile::TempDir::new().unwrap();
    let sock = dir.path().join("gvproxy.sock");
    let held = format!("{moved}:21064");
    let (unexposed_tx, mut unexposed_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let stand_in = spawn_holding_forwarder(sock.clone(), held.clone(), unexposed_tx);
    *forwarder.lock().expect("forwarder lock") = Some(sock);
    let held_start = client
        .call::<CreateSession>(&req("forward-held", "/uwu"))
        .await
        .ok()
        .expect("a create with the range present");
    *forwarder.lock().expect("forwarder lock") = None;
    stand_in.abort();
    assert!(
        !held_start.interim_loopback,
        "a held probe port at one range address does not read the range absent"
    );
    assert_eq!(walks.load(Ordering::SeqCst), 4);
    let line = probe_line(&log.contents(), &held_start.id);
    assert!(
        line.contains("walked=true") && line.contains("surface=reserved-range"),
        "the walk found the range present beside the held forward: {line}"
    );
    {
        let registry = mngr.hostnames();
        let routes = registry.read().expect("registry lock");
        assert_eq!(
            routes.published_own_address(before.id),
            Some(moved),
            "the box holding the forward keeps its range address"
        );
    }
    assert_eq!(
        mngr.loopback_book()
            .grant(crate::net::dns::LeaseNamespace::Box { box_id: after.id }),
        crate::net::dns::LoopbackGrant::Granted(after_address),
        "the other box keeps its range address"
    );
    let mut unexposed = Vec::new();
    while let Ok(local) = unexposed_rx.try_recv() {
        unexposed.push(local);
    }
    assert!(
        !unexposed.contains(&held),
        "the walk never releases the forward the box holds: {unexposed:?}"
    );

    stalled.store(true, Ordering::SeqCst);
    let stalled_start = client
        .call::<CreateSession>(&req("forwarder-stalled", "/uwu"))
        .await
        .ok()
        .expect("a stalled walk must not refuse the session");
    stalled.store(false, Ordering::SeqCst);
    assert!(
        !stalled_start.interim_loopback,
        "a walk with no answer keeps the present verdict, so the reply stays off the interim"
    );
    assert_eq!(walks.load(Ordering::SeqCst), 5);
    let line = probe_line(&log.contents(), &stalled_start.id);
    assert!(
        line.contains("walked=true")
            && line.contains("verdict_kept=true")
            && line.contains("surface=reserved-range"),
        "the line says the walk kept the present verdict: {line}"
    );
    assert!(
        mngr.loopback_book()
            .vouches_for(::switch::loopback::range_hosts().next().unwrap()),
        "the book still holds the present verdict"
    );
    assert_eq!(
        mngr.hostnames()
            .read()
            .expect("registry lock")
            .published_own_address(before.id),
        Some(moved),
        "a stalled walk moves no box off its range address"
    );
    let node = mngr
        .hostnames()
        .read()
        .expect("registry lock")
        .node_address();
    assert!(
        ::switch::loopback::range_hosts().any(|host| host == node),
        "the present landing granted the node a range address, got {node}"
    );

    installed.store(false, Ordering::SeqCst);
    let gone = client
        .call::<CreateSession>(&req("range-gone", "/uwu"))
        .await
        .ok()
        .expect("an absent range must not refuse the session");
    assert!(
        gone.interim_loopback,
        "the walk found the range absent after a present landing, so the \
         reply carries the interim"
    );
    assert_eq!(walks.load(Ordering::SeqCst), 6);
    let line = probe_line(&log.contents(), &gone.id);
    assert!(
        line.contains("walked=true") && line.contains("surface=127.0.0.1-interim"),
        "the line names the interim as the surface picked: {line}"
    );
    assert_eq!(
        mngr.hostnames()
            .read()
            .expect("registry lock")
            .published_own_address(before.id),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "the absent landing moves the earlier box off its range address onto the interim"
    );
    assert!(
        log.contents().lines().any(|line| {
            line.contains("loopback-range-absent-box")
                && line.contains(&format!("session_id={}", before.id))
                && line.contains(&format!("from={moved}"))
        }),
        "the move back to the interim is logged with the session id and both addresses"
    );
    assert_eq!(
        mngr.hostnames()
            .read()
            .expect("registry lock")
            .node_address(),
        std::net::Ipv4Addr::LOCALHOST,
        "the absent landing moves the node's address off the range onto the interim"
    );
    assert!(
        log.contents().lines().any(|line| {
            line.contains("loopback-range-absent-node")
                && line.contains(&format!("from={node}"))
                && line.contains("to=127.0.0.1")
        }),
        "the node's move to the interim is logged with both addresses"
    );
}

/// A stand-in host forwarder on `path` for the range walk: it answers every
/// expose `200`, except an expose of `held`, which it refuses as a forward
/// it already runs (`proxy already running`, HTTP 500). It reports each
/// unexpose's `local` on `unexposed`.
#[cfg(target_os = "linux")]
fn spawn_holding_forwarder(
    path: std::path::PathBuf,
    held: String,
    unexposed: tokio::sync::mpsc::UnboundedSender<String>,
) -> tokio::task::JoinHandle<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    crate::traced::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let mut buf = Vec::new();
            let mut scratch = [0u8; 512];
            let body = loop {
                let n = conn.read(&mut scratch).await.unwrap_or(0);
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&scratch[..n]);
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break Some(String::from_utf8_lossy(&buf[end + 4..end + 4 + len]).into_owned());
                }
            };
            let Some(body) = body else { continue };
            let local = body
                .split("\"local\":\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or_default()
                .to_string();
            let is_expose = body.contains("\"remote\"");
            let answer = if is_expose && local == held {
                let said = "proxy already running";
                format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{said}",
                    said.len()
                )
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string()
            };
            let _ = conn.write_all(answer.as_bytes()).await;
            if !is_expose {
                let _ = unexposed.send(local);
            }
        }
    })
}

// The helper binds the host loopback, so this test runs only on Linux. The log assertions say
// `contains`, because the capture buffer is shared process-wide.
#[expect(
    clippy::await_holding_lock,
    reason = "the stand-in window has to cover the awaited create's probe"
)]
#[cfg(target_os = "linux")]
#[tokio::test]
async fn name_surface_reported_when_both_deployed() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    let log = crate::test_harness::captured_log();
    let _standin_window = PROBE_TEST_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let bare = client.call::<ListSessions>(&()).await;
    assert!(
        !bare.answerer_bound,
        "a daemon whose answerer has not come up must not report it bound"
    );

    // The proxy comes up first: the answerer's surface line reads the proxy's recorded port.
    let compressed =
        crate::server::RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(40));
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    crate::server::retry_hostname_proxy_until_serving(server.state.clone(), loopback, compressed)
        .await;
    crate::server::retry_zone_answerer_until_serving(server.state.clone(), loopback, compressed)
        .await;

    let listed = client.call::<ListSessions>(&()).await;
    assert!(
        listed.answerer_bound,
        "a daemon whose answerer serves reports it bound"
    );
    let created = client
        .call::<CreateSession>(&req("surface-native", "/uwu"))
        .await
        .ok()
        .expect("a create on a host whose answerer serves must succeed");
    assert!(
        created.answerer_bound,
        "the activation reply carries the same bound fact the list does"
    );

    let log = log.contents();
    let answerer_line = log
        .lines()
        .find(|line| line.contains("box-zone answerer is bound"))
        .expect("the answerer's bind logs one line a diagnostics bundle can tail");
    let answerer_port = created
        .zone_answerer_port
        .expect("with the answerer up, the reply carries its port");
    assert!(
        answerer_line.contains("answerer_bound=true"),
        "the line's field is the fact the daemon knows, not a surface verdict: {answerer_line}"
    );
    assert!(
        answerer_line.contains(&format!("is bound on 127.0.0.1:{answerer_port}")),
        "the line names the bound answerer and its port: {answerer_line}"
    );
    assert!(
        answerer_line.contains("once its resolver routes the zone"),
        "the line says native DNS waits on the host's resolver routing the zone: {answerer_line}"
    );
    assert!(
        answerer_line.contains("`min ls` reports the host's surface"),
        "the line points at where the host's verdict is reported: {answerer_line}"
    );
    assert!(
        !answerer_line.contains("the live name surface is native"),
        "the daemon cannot read the host's resolver, so the line must not claim its surface: \
         {answerer_line}"
    );
    assert!(
        answerer_line.contains("proxy_serves=true"),
        "the line says the proxy still serves beside the answerer (NET-019): {answerer_line}"
    );
    assert!(
        answerer_line.contains("the hostname proxy keeps serving"),
        "the line says the proxy keeps serving, in the words its reader reads: {answerer_line}"
    );
    let port = created
        .hostname_proxy_port
        .expect("with the proxy up, the reply carries its port");
    assert!(
        answerer_line.contains(&format!("127.0.0.1:{port}")),
        "the line names the port a client keeps routing through: {answerer_line}"
    );

    let backend_port = crate::net::proxy::spawn_backend().await;
    server
        .state
        .box_manager()
        .await
        .hostnames()
        .write()
        .expect("hostname registry lock poisoned")
        .register_host_net(created.id, "surface-native");
    let routed = crate::net::proxy::proxy_get(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        &format!("surface-native.min.internal:{backend_port}"),
    )
    .await;
    assert!(
        routed.contains("200 OK"),
        "the daemon's own proxy still routes beside the native verdict (NET-019), got: {routed}"
    );
}

#[tokio::test]
async fn get_session_policy_returns_the_policy_configured_at_launch() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let egress = EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        allow_dns_hosts: None,
        allow_protocols: None,
        deny_subnets: Some(vec!["192.168.0.0/16".to_string()]),
    };
    let created_id = client
        .call::<CreateSession>(&CreateSessionRequest::new(
            "policy-session",
            HostAbsPath::try_new("/uwu").unwrap(),
            NetworkMode::OwnIp,
            BoxPolicy::new(Some(egress.clone()), None),
        ))
        .await
        .unwrap()
        .id;

    let policy = client
        .call::<GetSessionPolicy>(&GetSessionPolicyRequest::Id(created_id))
        .await
        .unwrap();
    assert_eq!(policy.egress, Some(egress));
    assert_eq!(policy.ingress, None);
}

async fn own_ip_create_reply(
    client: &mut TestClient,
    name: &str,
    policy: BoxPolicy,
) -> minimald_rpc::CreateSessionResponse {
    client
        .call::<CreateSession>(&CreateSessionRequest::new(
            name,
            HostAbsPath::try_new("/uwu").unwrap(),
            NetworkMode::OwnIp,
            policy,
        ))
        .await
        .unwrap()
}

async fn own_ip_box(client: &mut TestClient, name: &str, policy: BoxPolicy) -> BoxId {
    own_ip_create_reply(client, name, policy).await.id
}

#[tokio::test]
async fn network_views_answer_for_a_box_id_apart_from_the_record_id() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let egress = EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        allow_dns_hosts: None,
        allow_protocols: None,
        deny_subnets: None,
    };
    // A finalized box, which a restart keeps (an unfinalized one it drops).
    let id = client
        .call::<CreateSession>(&CreateSessionRequest::new(
            "guest-views",
            HostAbsPath::try_new("/uwu").unwrap(),
            NetworkMode::HostNet,
            BoxPolicy::new(Some(egress.clone()), None),
        ))
        .await
        .unwrap()
        .id;
    crate::test_harness::unwrap_ready(
        client
            .call::<minimald_rpc::ConfigureLoadout>(&minimald_rpc::ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    assert!(matches!(
        client
            .call::<minimald_rpc::FinalizeSession>(&minimald_rpc::FinalizeSessionRequest {
                session_id: id,
                report_shared_port_collisions: false,
            })
            .await,
        minimald_rpc::Errorable::Ok(_)
    ));
    server
        .state
        .box_manager()
        .await
        .shutdown(true)
        .await
        .expect("a forced shutdown has nothing left to refuse it");
    drop(client);
    let state = server.into_state_dir();

    let box_id = BoxId::mint();
    assert_ne!(box_id, id);
    let store = crate::store::Store::init(
        paths::DaemonAbsPath::try_new(state.path().to_str().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    let handle = store
        .find(crate::store::RecordPredicate::Id(id))
        .await
        .unwrap()
        .expect("the record is retained");
    let mut record = handle.record().await.unwrap();
    record.box_id = Some(box_id);
    handle.write(record).await.unwrap();
    drop(store);

    let server = TestServer::new_in(state).await;
    let mut client = server.connect().await;
    for asked in [box_id, id] {
        let reply = client
            .call::<GetEffectiveSessionPolicy>(&GetEffectiveSessionPolicyRequest::Id(asked))
            .await;
        let minimald_rpc::Errorable::Ok(reply) = reply else {
            panic!("the policy of {asked} is not found: {reply:?}");
        };
        assert!(
            matches!(
                &reply.egress,
                EffectiveEgress::Declared(declared)
                    if declared.allow_subnets == egress.allow_subnets
            ),
            "the policy of {asked}: {:?}",
            reply.egress
        );
        // A stopped box publishes nothing, so the list is empty, but the
        // box is found.
        let live = client
            .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Id(asked))
            .await;
        let minimald_rpc::Errorable::Ok(live) = live else {
            panic!("the live ingress of {asked} is not found: {live:?}");
        };
        assert!(live.is_empty(), "{live:?}");
    }
    let stranger = BoxId::mint();
    assert!(matches!(
        client
            .call::<GetEffectiveSessionPolicy>(&GetEffectiveSessionPolicyRequest::Id(stranger))
            .await,
        minimald_rpc::Errorable::Err { .. }
    ));
}

#[tokio::test]
async fn effective_policy_response_round_trips() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let egress = EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        allow_dns_hosts: None,
        allow_protocols: None,
        deny_subnets: Some(vec!["192.168.0.0/16".to_string()]),
    };
    let declared_id = own_ip_box(
        &mut client,
        "declared-egress",
        BoxPolicy::new(Some(egress.clone()), None),
    )
    .await;
    let bare_id = own_ip_box(&mut client, "bare-egress", BoxPolicy::default()).await;
    let laned_policy = BoxPolicy {
        egress: None,
        ingress: None,
        credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
        quic443: None,
    };
    let laned_id = own_ip_box(&mut client, "laned-egress", laned_policy.clone()).await;

    assert_eq!(
        super::effective_policy_reply(
            &BoxPolicy::default(),
            NetworkMode::OwnIp,
            boxes::EgressDefaultPhase::InForce,
            false,
        ),
        EffectiveBoxPolicy {
            egress: EffectiveEgress::DenyAll,
            ingress: None,
            credentialed_upstream: None,
        },
        "an own-address box with no egress section must answer deny-all in force",
    );

    let deny_all = EffectiveBoxPolicy {
        egress: EffectiveEgress::DenyAll,
        ingress: None,
        credentialed_upstream: None,
    };
    let wire = serde_json_lenient::to_string(&minimald_rpc::Errorable::Ok(deny_all.clone()))
        .expect("the deny-all reply must serialize");
    assert!(
        wire.contains(r#""egress":"deny_all""#),
        "the wire must carry the deny-all posture, got: {wire}",
    );
    assert!(
        !wire.contains("credentialed_upstream"),
        "a reply without a lane must serialize without the lane's key, got: {wire}",
    );
    assert_eq!(
        serde_json_lenient::from_str::<minimald_rpc::Errorable<EffectiveBoxPolicy>>(&wire)
            .expect("the deny-all reply must decode back"),
        minimald_rpc::Errorable::Ok(deny_all),
    );

    let bare = client
        .call::<GetEffectiveSessionPolicy>(&GetEffectiveSessionPolicyRequest::Id(bare_id))
        .await
        .unwrap();
    assert_eq!(
        bare,
        super::effective_policy_reply(
            &BoxPolicy::default(),
            NetworkMode::OwnIp,
            boxes::EGRESS_DEFAULT_PHASE,
            false,
        ),
        "the wire must answer the shipped phase's resolution for a bare box",
    );
    assert_eq!(
        bare.egress,
        EffectiveEgress::DenyAll,
        "with the default in force the wire answers deny-all for a bare box",
    );

    let strict = client
        .call::<GetSessionPolicy>(&GetSessionPolicyRequest::Id(bare_id))
        .await
        .unwrap();
    assert_eq!(
        strict,
        BoxPolicy::default(),
        "the strict policy reply must keep the declaration as launched",
    );

    let declared = client
        .call::<GetEffectiveSessionPolicy>(&GetEffectiveSessionPolicyRequest::Id(declared_id))
        .await
        .unwrap();
    assert_eq!(
        declared.egress,
        EffectiveEgress::Declared(EgressPolicy {
            allow_dns_hosts: Some(Vec::new()),
            ..egress
        }),
    );
    assert_eq!(declared.ingress, None);

    let laned = client
        .call::<GetEffectiveSessionPolicy>(&GetEffectiveSessionPolicyRequest::Id(laned_id))
        .await
        .unwrap();
    assert_eq!(
        laned.credentialed_upstream,
        Some(boxes::CredentialedUpstream::default()),
        "the wire must answer the lane a declared box carries",
    );
    let lane_wire = serde_json_lenient::to_string(&minimald_rpc::Errorable::Ok(laned.clone()))
        .expect("the laned reply must serialize");
    assert!(
        lane_wire.contains(r#""credentialed_upstream":{}"#),
        "the wire must spell the lane, got: {lane_wire}",
    );
    let strict_laned = client
        .call::<GetSessionPolicy>(&GetSessionPolicyRequest::Id(laned_id))
        .await
        .unwrap();
    assert_eq!(
        strict_laned, laned_policy,
        "the strict policy reply must keep the lane as declared",
    );

    assert_eq!(
        bare.credentialed_upstream, None,
        "a box that declared no lane must answer none",
    );
}

#[tokio::test]
async fn deny_all_opt_out_keeps_prior_default() {
    let server = TestServer::new_opted_out_in(tempfile::tempdir().unwrap()).await;
    let mut client = server.connect().await;

    let egress = EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        ..EgressPolicy::default()
    };
    let declared_id = own_ip_box(
        &mut client,
        "opt-out-declared",
        BoxPolicy::new(Some(egress.clone()), None),
    )
    .await;
    let bare_id = own_ip_box(&mut client, "opt-out-bare", BoxPolicy::default()).await;

    let bare = client
        .call::<GetEffectiveSessionPolicy>(&GetEffectiveSessionPolicyRequest::Id(bare_id))
        .await
        .unwrap();
    assert_eq!(
        bare,
        EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: None,
            credentialed_upstream: None,
        },
        "behind the opt-out, an absent egress section keeps the earlier allow-all",
    );

    // The phase is passed explicitly so the result does not depend on the shipped constant.
    assert_eq!(
        crate::box_actor::effective_egress_section(
            &boxes::BoxPolicy::default(),
            NetworkMode::OwnIp,
            boxes::EgressDefaultPhase::InForce,
            true,
        ),
        None,
        "behind the opt-out, the gate compiles no egress section at all",
    );

    let declared = client
        .call::<GetEffectiveSessionPolicy>(&GetEffectiveSessionPolicyRequest::Id(declared_id))
        .await
        .unwrap();
    assert_eq!(declared.egress, EffectiveEgress::Declared(egress));
}

#[tokio::test]
async fn create_reply_reports_the_deny_all_opt_out() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    assert_eq!(
        own_ip_create_reply(&mut client, "opt-out-reply-default", BoxPolicy::default())
            .await
            .deny_all_opt_out,
        Some(false),
        "a daemon without the flag must say it did not opt out",
    );

    let server = TestServer::new_opted_out_in(tempfile::tempdir().unwrap()).await;
    let mut client = server.connect().await;
    assert_eq!(
        own_ip_create_reply(&mut client, "opt-out-reply-set", BoxPolicy::default())
            .await
            .deny_all_opt_out,
        Some(true),
        "an opted-out daemon must say so, so the notice can stay off",
    );
}

#[tokio::test]
async fn get_session_screen_snapshots_the_live_terminal() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let inactive = client.call::<GetSessionScreen>(&box_id).await;
    assert!(
        matches!(&inactive, Errorable::Err { error } if error.contains("not active")),
        "expected a not-active error, got {inactive:?}",
    );

    // The mock launcher runs an echo program that prefixes its input with `got:`.
    let shell = client.open_shell(box_id).await;
    shell.data_bytes(&b"hello-screen\n"[..]).await.unwrap();

    // The echo round-trips through the pty asynchronously; poll the RPC
    // until the parser has seen it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let snapshot = loop {
        let resp = client.call::<GetSessionScreen>(&box_id).await;
        match resp {
            Errorable::Ok(snap) => {
                let text: String = snap
                    .lines
                    .iter()
                    .map(|row| row.cells.iter().map(|c| c.ch).collect::<String>())
                    .collect::<Vec<_>>()
                    .join("\n");
                if text.contains("got:hello-screen") {
                    break snap;
                }
            }
            Errorable::Err { .. } => {}
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for the echo to reach the screen snapshot",
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    assert_eq!((snapshot.rows, snapshot.cols), (24, 80));
}

#[tokio::test]
async fn create_session_errors_if_name_not_unique() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let id = client
        .call::<CreateSession>(&req("my-session", "/uwu"))
        .await
        .unwrap()
        .id;
    assert!(id != BoxId::nil());

    let minimald_rpc::CreateSessionReply::Err { error, .. } = client
        .call::<CreateSession>(&req("my-session", "/uwu"))
        .await
    else {
        panic!("a second create under a held name must be refused");
    };
    assert!(error.contains("`my-session`"), "{error}");
    assert!(error.contains(&id.to_string()), "{error}");
    assert!(
        error.contains(&format!("min box rename {id} <new-name>")),
        "{error}"
    );
}

#[tokio::test]
async fn session_created_line_names_the_network_mode() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let capture = crate::test_harness::captured_log();

    let host_ip = req("host-address", "/uwu");
    let host_id = client.call::<CreateSession>(&host_ip).await.unwrap().id;

    let mut no_net = req("no-network", "/uwu");
    no_net.config.network = NetworkMode::NoNet;
    let none_id = client.call::<CreateSession>(&no_net).await.unwrap().id;

    let mut own_ip = req("own-address", "/uwu");
    own_ip.config.network = NetworkMode::OwnIp;
    let own_id = client.call::<CreateSession>(&own_ip).await.unwrap().id;

    let log = capture.contents();
    for (id, spelling) in [
        (&host_id, "host_ip"),
        (&none_id, "none"),
        (&own_id, "own_ip"),
    ] {
        assert!(
            log.lines().any(|line| {
                line.contains("session created")
                    && line.contains(&format!("session_id={id}"))
                    && line.contains(&format!("network_mode={spelling} "))
            }),
            "the session created line for {id} must name its network mode \
             {spelling}, got: {log}"
        );
    }
}

#[tokio::test]
async fn create_session_rejects_policy_incompatible_with_network_mode() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let egress = EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        allow_dns_hosts: None,
        allow_protocols: None,
        deny_subnets: None,
    };
    let resp = client
        .call::<CreateSession>(&CreateSessionRequest::new(
            "bad-policy",
            HostAbsPath::try_new("/uwu").unwrap(),
            NetworkMode::NoNet,
            BoxPolicy::new(Some(egress), None),
        ))
        .await;
    assert_eq!(
        resp,
        minimald_rpc::CreateSessionReply::refused(
            "egress rules need network mode own_ip or host_ip (this box is none): \
                    a none box has no network to apply them to",
        )
    );

    let mngr = server.state.box_manager().await;
    assert!(mngr.list().await.unwrap().is_empty());
}

#[tokio::test]
async fn create_session_rejects_static_ingress_on_host_net() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    // Built by hand to bypass the CLI-side refusal, so the daemon path itself is exercised.
    let ingress = IngressPolicy {
        port_mappings: vec![PortMapping {
            external_port: 18080,
            internal_port: 80,
            proto: IpProto::Tcp,
        }],
        dynamic_allowed_range: None,
        dynamic_ingress: None,
    };
    let resp = client
        .call::<CreateSession>(&CreateSessionRequest::new(
            "bad-ingress",
            HostAbsPath::try_new("/uwu").unwrap(),
            NetworkMode::HostNet,
            BoxPolicy::new(None, Some(ingress)),
        ))
        .await;
    assert_eq!(
        resp,
        minimald_rpc::CreateSessionReply::refused(
            "ingress port mappings need network mode own_ip (this box is host_ip): \
                    only an own-IP box has a published address to apply them to",
        )
    );

    let mngr = server.state.box_manager().await;
    assert!(mngr.list().await.unwrap().is_empty());
}

#[tokio::test]
async fn rename_session_propagates_into_the_running_session() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    // Bring the box up first, so the rename has to reach the live actor's in-memory record.
    let mngr = server.state.box_manager().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("freshly-created session should be retrievable");

    let resp = client
        .call::<RenameSession>(&RenameSessionRequest {
            id: box_id,
            new_name: "renamed".to_string(),
        })
        .await;
    assert_eq!(resp, Errorable::Ok(RenameSessionResponse));

    let record = handle.record().await.unwrap();
    assert_eq!(record.name.as_deref(), Some("renamed"));
    assert_eq!(record.id, box_id);

    let get_box = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(record.id))
        .await;
    assert_eq!(
        get_box.record.as_ref().unwrap().name,
        Some("renamed".to_string())
    );
}

#[tokio::test]
async fn rename_session_to_its_current_name_is_an_error() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let resp = client
        .call::<RenameSession>(&RenameSessionRequest {
            id: box_id,
            new_name: "stream-test".to_string(),
        })
        .await;

    assert!(
        matches!(&resp, Errorable::Err { error } if error.contains("session is already named")),
        "expected a rename-to-self error, got {resp:?}",
    );

    let mngr = server.state.box_manager().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("freshly-created session should be retrievable");
    let record = handle.record().await.unwrap();
    assert_eq!(record.name.as_deref(), Some("stream-test"));
}

#[tokio::test]
async fn rename_session_errors_for_unknown_id() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client
        .call::<RenameSession>(&RenameSessionRequest {
            id: BoxId::nil(),
            new_name: "renamed".to_string(),
        })
        .await;

    assert!(
        matches!(resp, Errorable::Err { error } if error.contains(minimald_rpc::UNKNOWN_SESSION_ID_LEAD)),
        "expected an unknown-id error",
    );
}

#[tokio::test]
async fn submit_verdict_unknown_id_returns_unknown_session_id() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client
        .call::<minimald_rpc::SubmitVerdict>(&boxes::wire::request::ContributionVerdict {
            session_id: BoxId::nil(),
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![],
        })
        .await;
    match resp {
        Errorable::Ok(boxes::wire::request::BoxStep::Fault {
            error: boxes::wire::errors::WireError::UnknownSessionId,
        }) => {}
        other => panic!("expected Fault::UnknownSessionId, got {other:?}"),
    }
}

#[tokio::test]
async fn destroy_session_removes_it_from_get_and_list() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let resp = client
        .call::<DestroySession>(&DestroySessionRequest {
            id: box_id,
            only_if_unfinalized: false,
        })
        .await;
    assert_eq!(resp, Errorable::Ok(DestroySessionResponse::default()));

    let get_box = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(box_id))
        .await;
    assert!(get_box.record.is_none());

    let list_sessions = client.call::<ListSessions>(&()).await;
    assert!(
        list_sessions.sessions.is_empty(),
        "destroyed session should not be listed, got {:?}",
        list_sessions.sessions,
    );
}

#[tokio::test]
async fn destroy_session_errors_for_unknown_id() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client
        .call::<DestroySession>(&DestroySessionRequest {
            id: BoxId::nil(),
            only_if_unfinalized: false,
        })
        .await;

    assert!(
        matches!(resp, Errorable::Err { error } if error.starts_with(minimald_rpc::UNKNOWN_SESSION_ID_LEAD)),
        "expected an unknown-id error",
    );
}

/// Every step that releases a write-open fd under the state volume runs
/// before the quiesce, or the read-only remount fails and the journal
/// stays dirty; the flush runs before the spool's release and the ack.
#[test]
fn a_clean_stop_releases_its_fds_before_the_quiesce() {
    use CleanStopStep::{FlushTelemetry, QuiesceVolume, ReleaseLog, ReleaseSpool};
    assert_eq!(
        clean_stop_steps(true),
        [ReleaseLog, FlushTelemetry, ReleaseSpool, QuiesceVolume]
    );
}

/// With no volume of its own there is nothing to quiesce, so the spool
/// stays open for the records still to come.
#[test]
fn a_clean_stop_without_a_mounted_volume_keeps_its_spool() {
    assert_eq!(clean_stop_steps(false), [CleanStopStep::ReleaseLog]);
}

#[tokio::test]
async fn shutdown_reports_shutting_down_when_no_boxes_are_live() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    assert_eq!(resp, ShutdownResponse::ShuttingDown);
}

#[tokio::test]
async fn shutdown_rejects_further_box_work_once_shut_down() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    assert_eq!(resp, ShutdownResponse::ShuttingDown);

    let mngr = server.state.box_manager().await;
    assert!(
        mngr.get_box(BoxKeyPredicate::Id(BoxId::nil()))
            .await
            .is_err(),
        "manager should reject session work while shutting down",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_without_force_refuses_while_a_box_is_live() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    // A session is only busy once it hosts a live shell. Drive an echo round trip so the host is
    // provably up before the shutdown request.
    let mut channel = client.open_shell(box_id).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(russh::ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => panic!("channel closed before the echo arrived"),
        }
    }

    let resp = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    assert_eq!(resp, ShutdownResponse::SessionsLive);

    let mngr = server.state.box_manager().await;
    assert!(
        mngr.get_box(BoxKeyPredicate::Id(box_id))
            .await
            .unwrap()
            .is_some(),
        "an unforced, refused shutdown must not tear down live sessions",
    );
}

/// A session whose shell has exited still holds its host (the slot outlives the process), but
/// nothing runs there for an unforced shutdown to interrupt, so it must not refuse.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_without_force_proceeds_once_a_boxes_shell_has_exited() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let mut channel = client.open_shell(box_id).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(russh::ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => panic!("channel closed before the echo arrived"),
        }
    }

    channel
        .data_bytes(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await
        .unwrap();
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(10), channel.wait()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => panic!("channel stayed open 10s after the shell exited"),
        }
    }

    let mngr = server.state.box_manager().await;
    let box_handle = mngr
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("an ended box keeps its record");
    // The host loop winds down after the channel closes; bounded wait.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while box_handle.is_busy().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a session whose shell has exited stayed busy",
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let resp = client
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    assert_eq!(resp, ShutdownResponse::ShuttingDown);
}

#[tokio::test]
async fn shutdown_with_force_tears_down_live_boxes() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = fresh_box(&mut client).await;

    let mngr = server.state.box_manager().await;
    mngr.get_box(BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("freshly-created session should be retrievable");

    let resp = client
        .call::<Shutdown>(&ShutdownRequest { force: true })
        .await;
    assert_eq!(resp, ShutdownResponse::ShuttingDown);

    let refused = mngr
        .get_box(BoxKeyPredicate::Id(box_id))
        .await
        .expect_err("a forced shutdown should leave the manager rejecting session work");
    assert_eq!(refused.to_string(), minimald_rpc::SHUTDOWN_REFUSAL);

    let mut channel = client.open_subsystem(CreateSession::NAME, &[]).await;
    let body = serde_json_lenient::to_vec(&crate::test_harness::create_session_req(
        "after-shutdown",
        "/tmp",
    ))
    .expect("request serializes");
    channel.data_bytes(body).await.unwrap();
    channel.eof().await.unwrap();
    let mut err_buf = Vec::new();
    while let Some(msg) = channel.wait().await {
        if let russh::ChannelMsg::ExtendedData { data, ext: 1 } = msg {
            err_buf.extend_from_slice(&data);
        }
    }
    let stderr = String::from_utf8_lossy(&err_buf);
    assert_eq!(
        stderr,
        format!("Internal error: {}", minimald_rpc::SHUTDOWN_REFUSAL),
        "a create refused in shutdown should carry exactly the refusal",
    );
}

#[tokio::test]
async fn get_mesh_status_is_unconfigured_by_default() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let resp = client.call::<minimald_rpc::GetMeshStatus>(&()).await;

    assert!(!resp.configured);
    assert!(resp.own_public_key.is_none());
    assert!(resp.peers.is_empty());
}

#[cfg(feature = "networking-wg")]
#[tokio::test]
async fn get_mesh_status_reports_own_key_and_peers() {
    use crate::net::wg::{Keypair, MeshConfig, PeerConfig};

    let server = TestServer::new().await;

    let remote = Keypair::generate();
    let cfg = MeshConfig {
        keypair: Keypair::generate(),
        listen_port: 0, // ephemeral; no traffic is sent in this test
        advertised_subnets: vec!["100.64.0.0/16".parse().unwrap()],
        peers: vec![PeerConfig {
            name: "remote".to_string(),
            public_key: remote.public(),
            endpoint: None,
            allowed_ips: vec!["100.65.0.0/16".parse().unwrap()],
        }],
    };
    let (sink_tx, _sink_rx) = tokio::sync::mpsc::channel(1);
    let mesh = std::sync::Arc::new(crate::net::wg::start(cfg, sink_tx).await.unwrap());
    let own_pub = mesh.own_public_key().to_base64();
    server.state.set_mesh(mesh).await;

    let mut client = server.connect().await;
    let resp = client.call::<minimald_rpc::GetMeshStatus>(&()).await;

    assert!(resp.configured);
    assert_eq!(resp.own_public_key.as_deref(), Some(own_pub.as_str()));
    assert_eq!(resp.advertised_subnets, vec!["100.64.0.0/16".to_string()]);
    assert_eq!(resp.peers.len(), 1);
    assert_eq!(resp.peers[0].name, "remote");
    assert_eq!(resp.peers[0].public_key, remote.public().to_base64());
    // Keep the sink alive until the assertions complete.
    drop(_sink_rx);
}

#[test]
fn answerer_control_admits_root_only_the_handover_verbs() {
    let own = 1000;
    for request in [
        BoxControlRequest::AnswererStatus,
        BoxControlRequest::ReleaseAnswerer,
        BoxControlRequest::ReleaseAnswererCancel,
    ] {
        assert!(answerer_control_admits(own, own, &request), "{request:?}");
    }
    assert!(answerer_control_admits(
        0,
        own,
        &BoxControlRequest::ReleaseAnswerer
    ));
    assert!(answerer_control_admits(
        0,
        own,
        &BoxControlRequest::ReleaseAnswererCancel
    ));
    assert!(
        !answerer_control_admits(0, own, &BoxControlRequest::AnswererStatus),
        "root asking the status is refused"
    );
    assert!(
        !answerer_control_admits(
            0,
            own,
            &BoxControlRequest::ReadRow(minimald_rpc::ReadRowRequest {
                name: "web".to_string(),
            })
        ),
        "root asking a row read is refused"
    );
    assert!(!answerer_control_admits(
        4242,
        own,
        &BoxControlRequest::ReleaseAnswerer
    ));
}

#[tokio::test]
async fn answerer_control_rebinds_a_stale_socket_and_refuses_a_live_one() {
    let server = TestServer::new().await;
    let dir = std::path::PathBuf::from(server.state.minimal_state_dir().await.as_str());
    let sock = dir.join(ANSWERER_CONTROL_SOCK_FILE);

    drop(std::os::unix::net::UnixListener::bind(&sock).expect("a stale socket binds"));
    assert!(sock.exists(), "the stale socket file is left behind");
    spawn_answerer_control(
        &server.state,
        crate::net::answerer::AnswererStatus::starting(),
    )
    .await
    .expect("a stale socket is unlinked and re-bound");
    let mut stream = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("the re-bound socket answers");
    stream
        .write_all(b"{\"verb\":\"answerer_status\"}\n")
        .await
        .expect("the ask is written");
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .await
        .expect("the reply is read");
    assert!(
        reply.contains("state"),
        "the re-bound door answers its own uid a status: {reply}"
    );

    let refused = spawn_answerer_control(
        &server.state,
        crate::net::answerer::AnswererStatus::starting(),
    )
    .await
    .expect_err("a live door is not taken");
    assert_eq!(refused.kind(), std::io::ErrorKind::AddrInUse);
    assert!(
        tokio::net::UnixStream::connect(&sock).await.is_ok(),
        "the live door still answers"
    );
}

#[tokio::test]
async fn list_sessions_reports_box_address_and_posture() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let host_id = client
        .call::<CreateSession>(&CreateSessionRequest::new(
            "host-address",
            HostAbsPath::try_new("/uwu").unwrap(),
            NetworkMode::HostNet,
            BoxPolicy::new(None, None),
        ))
        .await
        .unwrap()
        .id;
    let own_id = own_ip_box(&mut client, "own-address", BoxPolicy::new(None, None)).await;
    let mut no_net = req("no-network", "/uwu");
    no_net.config.network = NetworkMode::NoNet;
    let none_id = client.call::<CreateSession>(&no_net).await.unwrap().id;

    let listed = client.call::<ListSessions>(&()).await;
    assert_eq!(
        listed.box_networks[&own_id].loopback_address, None,
        "an unpublished box reports no address, never an invented one"
    );

    let mngr = server.state.box_manager().await;
    let own_address = std::net::Ipv4Addr::new(127, 0, 64, 2);
    // The `none` box stands on the `127.0.0.1` fallback, so the reply
    // marks it there, while a host-address box at the node address is not.
    let none_address = std::net::Ipv4Addr::LOCALHOST;
    let node = {
        let registry = mngr.hostnames();
        let mut routes = registry.write().unwrap();
        routes.publish_own_address(own_id, "own-address", own_address, Default::default());
        routes.publish_own_address(none_id, "no-network", none_address, Default::default());
        routes.node_address()
    };

    let listed = client.call::<ListSessions>(&()).await;
    let facts = |id: BoxId| {
        listed
            .box_networks
            .get(&id)
            .cloned()
            .unwrap_or_else(|| panic!("facts for {id} in {:?}", listed.box_networks))
    };
    assert_eq!(
        facts(own_id),
        minimald_rpc::BoxNetworkFacts {
            loopback_address: Some(own_address),
            egress_posture: Some(minimald_rpc::EgressPosture::DenyAllDefault),
            at_fallback: Some(false),
        }
    );
    assert_eq!(
        facts(host_id),
        minimald_rpc::BoxNetworkFacts {
            loopback_address: Some(node),
            egress_posture: Some(minimald_rpc::EgressPosture::AllowAllDefault),
            at_fallback: Some(false),
        }
    );
    assert_eq!(
        facts(none_id),
        minimald_rpc::BoxNetworkFacts {
            loopback_address: Some(none_address),
            egress_posture: Some(minimald_rpc::EgressPosture::NoNetwork),
            at_fallback: Some(true),
        }
    );

    let boxes = match client
        .call::<minimald_rpc::ListBoxes>(&minimald_rpc::ListBoxesRequest::default())
        .await
    {
        minimald_rpc::Errorable::Ok(reply) => reply.boxes,
        minimald_rpc::Errorable::Err { error } => panic!("ListBoxes failed: {error}"),
    };
    for id in [own_id, host_id, none_id] {
        let session = listed
            .sessions
            .iter()
            .find(|entry| entry.id == id)
            .unwrap_or_else(|| panic!("{id} in ListSessions"));
        let enforcement = session.host_ip_enforcement;
        let title = session
            .attrs
            .as_ref()
            .and_then(|attrs| attrs.title.as_ref())
            .map(|title| title.value.clone());
        let last_activity = session
            .attrs
            .as_ref()
            .and_then(|attrs| attrs.last_stdout.or(attrs.last_stdin));
        let entry = boxes
            .iter()
            .find(|entry| entry.box_id == id)
            .unwrap_or_else(|| panic!("{id} in ListBoxes"));
        assert_eq!(entry.network, Some(facts(id)), "ListBoxes: {id}");
        assert_eq!(entry.host_ip_enforcement, enforcement, "ListBoxes: {id}");
        assert_eq!(entry.title, title, "ListBoxes: {id}");
        assert_eq!(entry.last_activity, last_activity, "ListBoxes: {id}");
        let shown = match client
            .call::<minimald_rpc::ShowBox>(&minimald_rpc::ShowBoxRequest { id })
            .await
        {
            minimald_rpc::Errorable::Ok(reply) => reply.record,
            minimald_rpc::Errorable::Err { error } => panic!("ShowBox failed: {error}"),
        };
        assert_eq!(shown.network, Some(facts(id)), "ShowBox: {id}");
        assert_eq!(shown.host_ip_enforcement, enforcement, "ShowBox: {id}");
        assert_eq!(shown.title, title, "ShowBox: {id}");
        assert_eq!(shown.last_activity, last_activity, "ShowBox: {id}");
    }

    let policy = client
        .call::<GetEffectiveSessionPolicy>(&GetEffectiveSessionPolicyRequest::Id(own_id))
        .await
        .unwrap();
    assert_eq!(
        minimald_rpc::EgressPosture::of(&policy.egress, NetworkMode::OwnIp),
        minimald_rpc::EgressPosture::DenyAllDefault
    );
    // In a microVM, a host-address box at the node's `127.0.0.1` is not
    // mirrored there, so it reports no address until the node is granted
    // one. A native node's `127.0.0.1` is the box's published address.
    let localhost = std::net::Ipv4Addr::LOCALHOST;
    let granted = std::net::Ipv4Addr::new(127, 0, 64, 1);
    assert_eq!(host_address_loopback(localhost, true), None);
    assert_eq!(host_address_loopback(granted, true), Some(granted));
    assert_eq!(host_address_loopback(localhost, false), Some(localhost));
    // A withheld host-address box is reached only through the proxy, so it
    // reads as the fallback. A box of another mode with no address says
    // nothing.
    assert_eq!(box_at_fallback(true, None), Some(true));
    assert_eq!(box_at_fallback(true, Some(localhost)), Some(false));
    assert_eq!(box_at_fallback(false, Some(localhost)), Some(true));
    assert_eq!(box_at_fallback(false, Some(granted)), Some(false));
    assert_eq!(box_at_fallback(false, None), None);
}

/// A daemon in a VM refuses a create that carries a task attachment entry
/// outside `~/` to be mounted with exit 3, saying no box was created, and
/// admits one whose every such entry is ignored.
#[test]
fn a_vm_daemon_refuses_a_host_entry_to_be_mounted_with_exit_3() {
    use boxes::{HostTaskAttachment, HostTaskAttachmentDecision as Decision};
    let held = |decision: Decision| {
        vec![HostTaskAttachment {
            path: "/work/build-cache".to_string(),
            file: false,
            decision,
        }]
    };
    match host_entries_in_a_vm_reply(true, &held(Decision::ReadWrite)) {
        Some(CreateSessionReply::Err {
            error, exit_code, ..
        }) => {
            assert_eq!(exit_code, Some(3), "{error}");
            assert!(
                error.contains("this box runs in a VM") && error.ends_with("No box was created."),
                "{error}"
            );
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(host_entries_in_a_vm_reply(true, &held(Decision::Ignored)).is_none());
    assert!(host_entries_in_a_vm_reply(false, &held(Decision::ReadWrite)).is_none());
}

/// The daemon's first reply to a subsystem request on a fresh channel: `true` when it took the
/// channel, `false` when it refused the request.
async fn subsystem_accepted(client: &mut TestClient, name: &str) -> bool {
    let mut channel = client.open_subsystem(name, &[]).await;
    loop {
        match channel.wait().await {
            Some(russh::ChannelMsg::Success) => return true,
            Some(russh::ChannelMsg::Failure) => return false,
            Some(_) => {}
            None => panic!("the channel for {name} closed before the daemon replied"),
        }
    }
}

#[tokio::test]
async fn every_request_is_in_the_one_list() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    for request in DaemonRequest::ALL {
        assert_eq!(
            subsystem_accepted(&mut client, request.name()).await,
            request.served(),
            "{} is served: {}, but the daemon disagrees",
            request.name(),
            request.served(),
        );
    }
    assert!(
        !subsystem_accepted(&mut client, "minimald-v1-NoSuchRequest").await,
        "a name that is not in the list was served"
    );
}
