use std::time::Duration;

use boxes::BoxId;
use russh::ChannelMsg;

use minimald_rpc::{GetSessionRecord, GetSessionRecordRequest};

use crate::box_runtime::{HOST_MAILBOX_CAPACITY, HostHandle};
use crate::test_harness::{TestClient, TestServer, create_configured_box};

/// Longer than [`super::HOST_PROBE_TIMEOUT`], so the probe's own deadline fires first under a
/// paused clock.
const GIVE_UP: Duration = Duration::from_secs(600);

/// A probe of a host that never answers ends on its own deadline.
///
/// Nothing cancels a spawned probe task when the caller drops its receiver, so an unbounded probe
/// strands one task per poll. Probing past the mailbox capacity covers both places a probe can
/// park: awaiting a reply, and queueing.
#[tokio::test(start_paused = true)]
async fn a_probe_of_a_wedged_host_ends_instead_of_stranding_its_task() {
    // Holding the mailbox wedges the host: messages are accepted and none is answered.
    let (host, _mailbox) = HostHandle::wedged();
    let alive_before = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();

    let probes: Vec<_> = (0..3 * HOST_MAILBOX_CAPACITY)
        .map(|_| {
            let host = host.clone();
            crate::traced::spawn(async move { super::probe_host(host.get_attrs()).await })
        })
        .collect();

    for (i, probe) in probes.into_iter().enumerate() {
        let attrs = tokio::time::timeout(GIVE_UP, probe)
            .await
            .unwrap_or_else(|_| panic!("probe {i} never finished: the await is unbounded"))
            .expect("the probe task should not panic");
        assert!(
            attrs.is_none(),
            "probe {i} of a host that never answers should report no attrs",
        );
    }

    assert_eq!(
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        alive_before,
        "every probe task should be gone, not merely abandoned",
    );
}

/// The bounded stop path gives up on a host whose loop accepted the kill but never winds down.
///
/// The mailbox has room, so `HostHandle::kill` returns `Ok` while the runtime loop is parked
/// mid-`step()` and never processes the queued kill. The join bound has to return the caller. The
/// task is detached rather than aborted so the `NetGuard` teardown at the end of `mainloop` can
/// still run once the loop drains.
#[tokio::test(start_paused = true)]
async fn stopping_a_wedged_host_detaches_its_loop_instead_of_parking() {
    // Held but not saturated, so the kill enqueues within its deadline.
    let (host, _mailbox) = HostHandle::wedged();

    let mut task = crate::traced::spawn(std::future::pending::<
        Result<crate::box_runtime::HostExit, std::io::Error>,
    >());

    tokio::time::timeout(
        GIVE_UP,
        super::BoxActor::kill_and_stop_loop(&host, &mut task, true),
    )
    .await
    .expect("the bounded stop path must return, not park on a wedged loop");

    assert!(
        !task.is_finished(),
        "a loop whose kill landed must be detached, not aborted"
    );
}

/// The `AcceptEnv` allowlist keeps locale + timezone vars and drops
/// everything else — critically the control-plane vars, which must never
/// reach the shell environment.
#[test]
fn inherited_box_env_keeps_only_locale_and_tz() {
    let env: std::collections::BTreeMap<String, String> = [
        ("LANG", "en_US.UTF-8"),
        ("LC_CTYPE", "en_US.UTF-8"),
        ("LC_ALL", "C"),
        ("TZ", "America/New_York"),
        ("MINIMAL_SESSION_ID", "00000000-0000-0000-0000-000000000000"),
        ("TRACEPARENT", "00-abc-def-01"),
        ("PATH", "/evil/bin"),
        ("PS1", "# "),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();

    let kept: std::collections::BTreeMap<String, String> =
        super::inherited_box_env(&env).into_iter().collect();

    assert_eq!(kept.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
    assert_eq!(
        kept.get("LC_CTYPE").map(String::as_str),
        Some("en_US.UTF-8")
    );
    assert_eq!(kept.get("LC_ALL").map(String::as_str), Some("C"));
    assert_eq!(kept.get("TZ").map(String::as_str), Some("America/New_York"));
    assert!(!kept.contains_key("MINIMAL_SESSION_ID"));
    assert!(!kept.contains_key("TRACEPARENT"));
    assert!(!kept.contains_key("PATH"));
    assert!(!kept.contains_key("PS1"));
    assert_eq!(kept.len(), 4, "only LANG, LC_*, and TZ should survive");
}

/// A `LC_`-*prefixed* var is accepted, but a bare `LC` (or one that merely
/// contains `LC_`) is not — the filter is a prefix match, not a substring.
#[test]
fn inherited_box_env_prefix_not_substring() {
    let env: std::collections::BTreeMap<String, String> = [
        ("LC_MESSAGES", "C"),
        ("LC", "nope"),
        ("MYLC_VAR", "nope"),
        ("XLANG", "nope"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();

    let kept: std::collections::BTreeMap<String, String> =
        super::inherited_box_env(&env).into_iter().collect();

    assert_eq!(
        kept.keys().cloned().collect::<Vec<_>>(),
        vec!["LC_MESSAGES"]
    );
}

/// A spawn failure with no probe diagnosis carries only the bare symptom.
#[test]
fn spawn_failed_error_without_a_hint_keeps_the_bare_symptom() {
    assert_eq!(
        super::spawn_failed_error(None).to_string(),
        "the session's sandbox process exited before the attach could connect to it"
    );
}

/// A spawn failure with a probe diagnosis keeps the symptom first and appends the diagnosis.
#[test]
fn spawn_failed_error_with_a_hint_names_the_restriction_and_fix() {
    let hint = "kernel.apparmor_restrict_unprivileged_userns=1 and this \
                 process is unconfined — fix: install minimald's AppArmor \
                 profile (one-time, needs root)";
    let msg = super::spawn_failed_error(Some(hint)).to_string();
    assert!(
        msg.starts_with(
            "the session's sandbox process exited before the attach could connect to it — "
        ),
        "the symptom must stay the error's lead: {msg}"
    );
    assert!(msg.contains(hint), "the diagnosis must travel whole: {msg}");
}

/// A launch failure keeps its own message and kind, and gains the
/// diagnosis only when the probe found one.
#[test]
fn with_userns_hint_appends_the_diagnosis_and_keeps_the_kind() {
    let base = || std::io::Error::new(std::io::ErrorKind::PermissionDenied, "uid_map write");
    let bare = super::with_userns_hint(base(), None);
    assert_eq!(bare.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(bare.to_string(), "uid_map write");

    let hinted = super::with_userns_hint(base(), Some("restricted — fix: x"));
    assert_eq!(hinted.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        hinted.to_string(),
        "uid_map write — likely cause: restricted — fix: x"
    );
}

/// Whether the box record for `id` still exists.
async fn record_exists(client: &mut TestClient, id: BoxId) -> bool {
    client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(id))
        .await
        .record
        .is_some()
}

async fn create_session(client: &mut TestClient) -> BoxId {
    create_configured_box(client, "shell-test", "/uwu").await
}

/// `req` with the spec of a box that runs until it is stopped. Its shell's exit leaves the box
/// running and renders the shell-exit prompt, which an `until_complete` box never does.
fn until_stopped(
    mut req: minimald_rpc::CreateSessionRequest,
) -> minimald_rpc::CreateSessionRequest {
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.lifetime = mfile::spec::Lifetime::UntilStopped;
    req.spec = Some(serde_json_lenient::to_value(&spec).expect("a spec serializes"));
    req
}

async fn create_box_from(
    client: &mut TestClient,
    req: minimald_rpc::CreateSessionRequest,
    contribution: boxes::wire::request::WireContribution,
    finalize: bool,
) -> BoxId {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution,
            })
            .await
            .unwrap(),
    );
    if finalize {
        finalize_session(client, id).await;
    }
    id
}

async fn create_until_stopped_box(client: &mut TestClient) -> BoxId {
    let req = crate::test_harness::create_session_req("shell-test", "/uwu");
    create_box_from(client, until_stopped(req), Default::default(), true).await
}

async fn until_stopped_box_with_hook(
    client: &mut TestClient,
    name: &str,
    hook: boxes::wire::primitives::WireLifecycleHook,
) -> BoxId {
    let req = crate::test_harness::create_session_req(name, "/uwu");
    create_box_from(
        client,
        until_stopped(req),
        contribution_with_hook(hook),
        true,
    )
    .await
}

/// Attaching to a session whose loadout was never configured configures it with an empty
/// contribution on the way in. A failed compose leaves the actor `Draft`, so attach must land it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_to_an_unconfigured_box_configures_it_rather_than_failing() {
    use crate::test_harness::create_session_req;
    use minimald_rpc::CreateSession;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = client
        .call::<CreateSession>(&create_session_req("bare-session", "/uwu"))
        .await
        .unwrap()
        .id;

    let mut channel = client.open_shell(box_id).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => {
                let stdout = String::from_utf8_lossy(&stdout);
                panic!("attaching to an unconfigured session should mint a shell; got: {stdout:?}");
            }
        }
    }

    assert_eq!(
        server
            .state
            .box_manager()
            .await
            .get_record(crate::box_manager::BoxKeyPredicate::Id(box_id))
            .await
            .unwrap()
            .expect("the record should exist")
            .status,
        boxes::BoxState::Active,
    );
}

/// Attaching while a `WorkspaceFilesTarZst` upload streams is refused instead of shortcut into
/// `configure_loadout`. The default scaffolded against a half-populated workspace conflicts with
/// the layout the upload is about to land, which wedges the session behind an error no retry
/// clears. Overlapping uploads each keep attaches refused, and a guard dropped without finishing
/// still clears its mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_while_a_workspace_upload_streams_is_refused_without_scaffolding() {
    use crate::test_harness::create_session_req;
    use minimald_rpc::CreateSession;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = client
        .call::<CreateSession>(&create_session_req("uploading-session", "/uwu"))
        .await
        .unwrap()
        .id;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let first = crate::rpc::WorkspaceUploadInFlight::begin(handle.clone())
        .await
        .expect("first upload mark should land");
    let second = crate::rpc::WorkspaceUploadInFlight::begin(handle.clone())
        .await
        .expect("second upload mark should land");

    let mut channel = client.open_shell(box_id).await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("Cannot attach to the box:"),
        "expected an attach refusal, got: {refusal:?}"
    );
    assert!(
        refusal.contains("session is still receiving its workspace upload"),
        "expected the in-flight-upload refusal, got: {refusal:?}"
    );

    let paths = handle.paths().await.expect("paths should resolve");
    assert!(
        !paths.working.as_utf8_path().join("minimal.toml").exists(),
        "a refused attach must not scaffold the workspace"
    );

    first
        .finish()
        .await
        .expect("first upload mark should clear");
    let mut channel = client.open_shell(box_id).await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("session is still receiving its workspace upload"),
        "an attach must stay refused while any upload streams, got: {refusal:?}"
    );

    drop(second);
    let mut channel = client.open_shell(box_id).await;
    await_hello_echo(&mut channel, "attach after the upload").await;

    // This harness scaffolds the root manifest on a landed attach, so its absence above is the
    // refusal's doing.
    assert!(
        paths
            .working
            .as_utf8_path()
            .join(mfile::MFILE_NAME)
            .exists(),
        "the attach that landed should have scaffolded the workspace"
    );
}

async fn workspace_tar_zst(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use tokio::io::AsyncWriteExt as _;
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

/// Streams `payload` through the real `WorkspaceFilesTarZst` subsystem and returns its stderr. The
/// daemon closes the channel only after the unpack and the clear of its in-flight mark.
async fn upload_workspace(client: &mut TestClient, box_id: BoxId, payload: &[u8]) -> String {
    let mut channel = client
        .open_subsystem(
            crate::rpc::STREAM_WORKSPACE_FILES,
            &[(crate::MINIMAL_SESSION_ID_ENV, &box_id.to_string())],
        )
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

async fn await_hello_echo(channel: &mut russh::Channel<russh::client::Msg>, what: &str) {
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    return;
                }
            }
            Some(_) => {}
            None => {
                let stdout = String::from_utf8_lossy(&stdout);
                panic!("{what} should mint a shell; got: {stdout:?}");
            }
        }
    }
}

/// While the creating connection is mid-activation, an attach from another connection is refused,
/// both before the workspace upload and between it and the creator's `ConfigureLoadout`. Either
/// shortcut would compose an empty contribution against a workspace the creator has not finished
/// with, then refuse the creator's own configure. Once the creator has finalized, the attach lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_from_elsewhere_during_activation_is_refused_until_the_creator_finishes() {
    use crate::test_harness::{create_session_req, unwrap_ready};
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, FinalizeSession,
        FinalizeSessionRequest,
    };

    let server = TestServer::new().await;
    let mut creator = server.connect().await;
    let mut other = server.connect().await;
    let box_id = creator
        .call::<CreateSession>(&create_session_req("activating", "/uwu"))
        .await
        .unwrap()
        .id;
    let paths = server
        .state
        .box_manager()
        .await
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve")
        .paths()
        .await
        .expect("paths should resolve");
    let scaffolded = paths.working.as_utf8_path().join(mfile::MFILE_NAME);

    let mut channel = other.open_shell(box_id).await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("session isn't attachable yet"),
        "an attach before the creator's upload must be refused, got: {refusal:?}"
    );
    assert!(!scaffolded.exists(), "a refused attach must not scaffold");

    let payload = workspace_tar_zst(&[("hello.txt", b"hello\n")]).await;
    let stderr = upload_workspace(&mut creator, box_id, &payload).await;
    assert!(stderr.is_empty(), "the upload should land, got: {stderr:?}");
    assert!(paths.working.as_utf8_path().join("hello.txt").exists());

    let mut channel = other.open_shell(box_id).await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("session isn't attachable yet"),
        "an attach between the upload and the configure must be refused, got: {refusal:?}"
    );
    assert!(!scaffolded.exists(), "a refused attach must not scaffold");

    unwrap_ready(
        creator
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: box_id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    match creator
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: box_id,
            report_shared_port_collisions: false,
        })
        .await
    {
        minimald_rpc::Errorable::Ok(_) => {}
        minimald_rpc::Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }

    let mut channel = other.open_shell(box_id).await;
    await_hello_echo(&mut channel, "an attach after the activation").await;
}

/// An upload that fails mid-stream, sent through the real
/// `WorkspaceFilesTarZst` subsystem, clears its in-flight mark on the way
/// out: the next attach lands rather than being refused forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_workspace_upload_does_not_leave_attaches_refused() {
    use crate::test_harness::create_session_req;
    use minimald_rpc::CreateSession;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = client
        .call::<CreateSession>(&create_session_req("failed-upload", "/uwu"))
        .await
        .unwrap()
        .id;

    let noise: Vec<u8> = (0..64 * 1024u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let payload = workspace_tar_zst(&[("big.bin", noise.as_slice())]).await;
    let stderr = upload_workspace(&mut client, box_id, &payload[..payload.len() / 2]).await;
    assert!(
        stderr.contains("unpack failed"),
        "the truncated upload should fail its unpack, got: {stderr:?}"
    );

    let mut channel = client.open_shell(box_id).await;
    await_hello_echo(&mut channel, "an attach after a failed upload").await;
}

/// An attach while a real `WorkspaceFilesTarZst` stream is half-sent is refused, and lands once
/// the rest of the stream and its EOF have arrived.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_while_a_real_workspace_upload_is_half_sent_is_refused_then_lands() {
    use crate::test_harness::create_session_req;
    use minimald_rpc::CreateSession;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = client
        .call::<CreateSession>(&create_session_req("half-sent-upload", "/uwu"))
        .await
        .unwrap()
        .id;
    let paths = server
        .state
        .box_manager()
        .await
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve")
        .paths()
        .await
        .expect("paths should resolve");
    let working = paths.working.as_utf8_path();

    // A small file ahead of incompressible noise several zstd blocks long,
    // so the first half of the payload already carries the small file whole.
    let noise: Vec<u8> = (0..512 * 1024u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let payload =
        workspace_tar_zst(&[("first.txt", b"first\n"), ("big.bin", noise.as_slice())]).await;
    let (head, tail) = payload.split_at(payload.len() / 2);

    let mut upload = client
        .open_subsystem(
            crate::rpc::STREAM_WORKSPACE_FILES,
            &[(crate::MINIMAL_SESSION_ID_ENV, &box_id.to_string())],
        )
        .await;
    upload.data(head).await.unwrap();
    // The small file landing proves the unpack is underway, so the upload
    // is marked in flight by now.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !working.join("first.txt").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first half of the upload should start unpacking");

    let mut channel = client.open_shell(box_id).await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("session is still receiving its workspace upload"),
        "an attach mid-stream must be refused, got: {refusal:?}"
    );
    assert!(
        !working.join(mfile::MFILE_NAME).exists(),
        "a refused attach must not scaffold the workspace"
    );

    upload.data(tail).await.unwrap();
    upload.eof().await.unwrap();
    let mut stderr = Vec::new();
    while let Some(msg) = upload.wait().await {
        if let ChannelMsg::ExtendedData { data, ext: 1 } = msg {
            stderr.extend_from_slice(&data);
        }
    }
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(stderr.is_empty(), "the upload should land, got: {stderr:?}");
    assert!(working.join("big.bin").exists());

    let mut channel = client.open_shell(box_id).await;
    await_hello_echo(&mut channel, "an attach after the upload").await;
}

/// `ConfigureLoadout` is refused while a workspace upload streams, the same
/// as the attach shortcut that runs it: composing mid-upload would scaffold
/// against a half-populated tree and let the session go `Active` with the
/// upload still landing. Once the upload has ended the same configure lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configure_while_a_workspace_upload_streams_is_refused() {
    use crate::test_harness::{create_session_req, unwrap_ready};
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = client
        .call::<CreateSession>(&create_session_req("configure-mid-upload", "/uwu"))
        .await
        .unwrap()
        .id;
    let handle = server
        .state
        .box_manager()
        .await
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let paths = handle.paths().await.expect("paths should resolve");
    let upload = crate::rpc::WorkspaceUploadInFlight::begin(handle)
        .await
        .expect("upload mark should land");

    let request = ConfigureLoadoutRequest {
        session_id: box_id,
        contribution: Default::default(),
    };
    match client.call::<ConfigureLoadout>(&request).await {
        Errorable::Err { error } => assert!(
            error.contains("session is still receiving its workspace upload"),
            "expected the in-flight-upload refusal, got: {error:?}"
        ),
        Errorable::Ok(_) => panic!("a configure mid-upload must be refused"),
    }
    assert!(
        !paths
            .working
            .as_utf8_path()
            .join(mfile::MFILE_NAME)
            .exists(),
        "a refused configure must not scaffold the workspace"
    );

    upload.finish().await.expect("upload mark should clear");
    unwrap_ready(client.call::<ConfigureLoadout>(&request).await.unwrap());
}

/// Stdin reaches the mock process, its stdout comes back, and the host tears down when the
/// process exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_round_trips_stdin_to_stdout_then_tears_down() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut channel = client.open_shell(box_id).await;

    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => {
                let stdout = String::from_utf8_lossy(&stdout);
                panic!("channel closed before the echo arrived; stdout: {stdout:?}");
            }
        }
    }

    // An `until_complete` box ends with its shell: no prompt renders and the channel closes.
    channel
        .data_bytes(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await
        .unwrap();
    let mut saw_exit_status = false;
    let mut closed = false;
    let mut out = Vec::new();
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => out.extend_from_slice(&data),
            Some(ChannelMsg::ExitStatus { .. }) => saw_exit_status = true,
            Some(_) => {}
            None => {
                closed = true;
                break;
            }
        }
    }
    assert!(
        !String::from_utf8_lossy(&out).contains(crate::box_runtime::SHELL_EXIT_PROMPT),
        "a box that ends with its shell raises no shell-exit prompt; got: {:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(closed, "channel should close once the mock process exits");
    assert!(saw_exit_status, "expected an exit status on teardown");

    let manager = server.state.box_manager().await;
    let record = record_once_exited(&manager, box_id).await;
    assert_eq!(record.exit_code, Some(0));
    assert!(
        record_exists(&mut client, box_id).await,
        "an ended box keeps its record"
    );
}

/// The shell-exit prompt leads with the files changed since activation. Answering with the
/// default keeps the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_exit_prompt_lists_files_changed_since_activation() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_until_stopped_box(&mut client).await;

    let mut channel = client.open_shell(box_id).await;

    // The baseline snapshot is taken before the process launches, so a write after the echo is a
    // change.
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => panic!("channel closed before the echo arrived"),
        }
    }

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let paths = handle.paths().await.expect("paths should resolve");
    let scratch = paths
        .working
        .join(&paths::DaemonRelPath::try_new("scratch.txt").unwrap());
    tokio::fs::write(scratch.as_utf8_path(), b"made in session")
        .await
        .unwrap();

    channel
        .data_bytes(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await
        .unwrap();
    let mut answered_prompt = false;
    let mut prompt_out = Vec::new();
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => {
                prompt_out.extend_from_slice(&data);
                if !answered_prompt
                    && String::from_utf8_lossy(&prompt_out)
                        .contains(crate::box_runtime::SHELL_EXIT_PROMPT)
                {
                    channel.data_bytes(b"\r".to_vec()).await.unwrap();
                    answered_prompt = true;
                }
            }
            Some(_) => {}
            None => break,
        }
    }
    let prompt_out = String::from_utf8_lossy(&prompt_out);
    assert!(
        answered_prompt,
        "expected the session-exit prompt to render; got: {prompt_out:?}"
    );
    assert!(
        prompt_out.contains("changed since activation:"),
        "prompt should lead with the delta header; got: {prompt_out:?}"
    );
    assert!(
        prompt_out.contains("A scratch.txt"),
        "prompt should list the added file; got: {prompt_out:?}"
    );

    assert!(
        record_exists(&mut client, box_id).await,
        "keep must not delete the session record"
    );
}

async fn box_paths(server: &TestServer, box_id: BoxId) -> crate::box_actor::BoxPaths {
    server
        .state
        .box_manager()
        .await
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve")
        .paths()
        .await
        .expect("paths should resolve")
}

/// Drives the shell until the mock echoes the line back, proving the
/// host is live (and the delta baseline armed).
async fn await_echo(channel: &mut russh::Channel<russh::client::Msg>) {
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => panic!("channel closed before the echo arrived"),
        }
    }
}

/// Without a usable repository the `SessionDelta` RPC falls back to the changed-since-activation
/// baseline: a file seeded before activation and edited later reads as `M`, a new file as `A`. An
/// empty `.git` dir in the workspace must degrade to the fallback rather than error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_delta_rpc_falls_back_to_activation_delta_without_a_repo() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest, SessionDeltaResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let req = crate::test_harness::create_session_req("shell-test", "/uwu");
    let box_id = create_box_from(&mut client, req, Default::default(), false).await;

    // Seeded before finalize so the baseline includes it and the edit reads as `M`. The empty
    // `.git` makes VCS mode decline instead of fail.
    let paths = box_paths(&server, box_id).await;
    let working = paths.working.as_utf8_path();
    tokio::fs::create_dir(working.join(".git")).await.unwrap();
    tokio::fs::write(working.join("seeded.txt"), b"v1")
        .await
        .unwrap();
    finalize_session(&mut client, box_id).await;

    let mut channel = client.open_shell(box_id).await;
    await_echo(&mut channel).await;

    tokio::fs::write(working.join("seeded.txt"), b"v2 longer")
        .await
        .unwrap();
    tokio::fs::write(working.join("scratch.txt"), b"made in session")
        .await
        .unwrap();

    let resp = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: box_id })
        .await;
    let rows = match resp {
        SessionDeltaResponse::ChangedSinceActivation { rows } => rows,
        other => panic!("expected the activation-delta fallback, got {other:?}"),
    };
    assert!(
        rows.contains(&"A scratch.txt".to_string()),
        "expected the added file; got: {rows:?}"
    );
    assert!(
        rows.contains(&"M seeded.txt".to_string()),
        "expected the modified file; got: {rows:?}"
    );
}

/// The shell-exit prompt's change detection survives a host teardown and rebuild within one
/// session. After a "keep filesystem" exit and a reattach, the baseline is still the first
/// activation's, not a new snapshot of the dirty tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workspace_baseline_survives_keep_exit_and_reattach() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest, SessionDeltaResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_until_stopped_box(&mut client).await;

    let mut channel = client.open_shell(box_id).await;
    await_echo(&mut channel).await;

    let paths = box_paths(&server, box_id).await;
    let working = paths.working.as_utf8_path();
    tokio::fs::write(working.join("scratch.txt"), b"made in session")
        .await
        .unwrap();

    keep_exit(&mut channel).await;

    let mut channel = client.open_shell(box_id).await;
    await_echo(&mut channel).await;

    let resp = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: box_id })
        .await;
    let rows = match resp {
        SessionDeltaResponse::ChangedSinceActivation { rows } => rows,
        other => panic!("expected the activation-delta fallback, got {other:?}"),
    };
    assert!(
        rows.contains(&"A scratch.txt".to_string()),
        "the pre-exit change must survive reattach; got: {rows:?}"
    );
}

/// Exits the shell and answers the session-exit prompt with Enter, the default "keep filesystem"
/// option.
async fn keep_exit(channel: &mut russh::Channel<russh::client::Msg>) {
    channel
        .data_bytes(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await
        .unwrap();
    let mut answered_prompt = false;
    let mut prompt_out = Vec::new();
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => {
                prompt_out.extend_from_slice(&data);
                if !answered_prompt
                    && String::from_utf8_lossy(&prompt_out)
                        .contains(crate::box_runtime::SHELL_EXIT_PROMPT)
                {
                    channel.data_bytes(b"\r".to_vec()).await.unwrap();
                    answered_prompt = true;
                }
            }
            Some(_) => {}
            None => break,
        }
    }
    assert!(
        answered_prompt,
        "expected the session-exit prompt to render"
    );
}

/// The baseline also survives a daemon restart: the arm result is persisted to the session's
/// `delta-baseline.json` sidecar, so a daemon booted on the same state dir does not re-snapshot
/// the dirty tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workspace_baseline_survives_a_daemon_restart() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest, SessionDeltaResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_until_stopped_box(&mut client).await;

    let mut channel = client.open_shell(box_id).await;
    await_echo(&mut channel).await;

    let paths = box_paths(&server, box_id).await;
    let working = paths.working.as_utf8_path();
    tokio::fs::write(working.join("scratch.txt"), b"made before restart")
        .await
        .unwrap();

    keep_exit(&mut channel).await;

    drop(client);
    let server = TestServer::new_in(server.into_state_dir()).await;
    let mut client = server.connect().await;

    let mut channel = client.open_shell(box_id).await;
    await_echo(&mut channel).await;

    let resp = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: box_id })
        .await;
    let rows = match resp {
        SessionDeltaResponse::ChangedSinceActivation { rows } => rows,
        other => panic!("expected the activation-delta fallback, got {other:?}"),
    };
    assert!(
        rows.contains(&"A scratch.txt".to_string()),
        "the pre-restart change must survive the restart; got: {rows:?}"
    );
}

/// With a real repository in the workspace the `SessionDelta` RPC reports VCS state: committed and
/// pushed reads clean even though the tree differs from an empty activation baseline, and new work
/// lists as uncommitted rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_delta_rpc_reports_vcs_state_for_a_git_workspace() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest, SessionDeltaResponse};

    if std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipping: no git binary in this environment");
        return;
    }

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let paths = box_paths(&server, box_id).await;
    let working = paths.working.as_utf8_path().as_std_path();
    tokio::fs::write(working.join("tracked.txt"), b"v1")
        .await
        .unwrap();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(working)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let bare = tempfile::tempdir().unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(bare.path())
        .output()
        .unwrap();
    assert!(init.status.success(), "git init --bare failed");
    git(&["init", "-b", "main"]);
    git(&["add", "-A"]);
    git(&["commit", "-m", "initial"]);
    git(&["remote", "add", "origin", bare.path().to_str().unwrap()]);
    git(&["push", "origin", "main"]);

    let mut channel = client.open_shell(box_id).await;
    await_echo(&mut channel).await;

    let resp = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: box_id })
        .await;
    assert_eq!(
        resp,
        SessionDeltaResponse::Vcs {
            uncommitted: vec![],
            unpushed_commits: 0,
            commits: vec![]
        },
    );

    tokio::fs::write(working.join("tracked.txt"), b"v2")
        .await
        .unwrap();
    tokio::fs::write(working.join("wip.txt"), b"unsaved")
        .await
        .unwrap();
    let resp = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: box_id })
        .await;
    assert_eq!(
        resp,
        SessionDeltaResponse::Vcs {
            uncommitted: vec!["M tracked.txt".to_string(), "A wip.txt".to_string()],
            unpushed_commits: 0,
            commits: vec![]
        },
    );
}

/// A box that was never attached has its baseline from finalize, so its tree reads against the
/// files it was created with although no host launched. Unchanged it reads clean, so a plain
/// `min box rm` removes it. A change made with no host, as `min box exec` makes one, reads as
/// changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_delta_rpc_reads_a_never_attached_box_against_its_creation() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest, SessionDeltaResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    stop_box(&mut client, box_id).await;

    let delta = async |client: &mut TestClient| {
        client
            .call::<SessionDelta>(&SessionDeltaRequest { id: box_id })
            .await
    };
    assert_eq!(
        delta(&mut client).await,
        SessionDeltaResponse::ChangedSinceActivation { rows: vec![] },
        "an unchanged never-attached box reads clean"
    );

    let paths = box_paths(&server, box_id).await;
    tokio::fs::write(
        paths.working.as_utf8_path().join("made-by-exec.txt"),
        b"no host ran",
    )
    .await
    .unwrap();
    assert_eq!(
        delta(&mut client).await,
        SessionDeltaResponse::ChangedSinceActivation {
            rows: vec!["A made-by-exec.txt".to_owned()]
        },
        "a change made with no host reads as changed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_keeps_a_box_holding_work_unless_forced() {
    use minimald_rpc::{
        Errorable, PreviewPrune, PruneBoxes, PruneBoxesRequest, SessionDelta, SessionDeltaRequest,
        SessionDeltaResponse,
    };

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let clean = create_configured_box(&mut client, "prune-clean", "/uwu").await;
    let changed = create_configured_box(&mut client, "prune-changed", "/uwu").await;
    stop_box(&mut client, clean).await;
    stop_box(&mut client, changed).await;
    let paths = box_paths(&server, changed).await;
    tokio::fs::write(paths.working.as_utf8_path().join("work.txt"), b"unsaved")
        .await
        .unwrap();
    let at_risk = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: changed })
        .await;
    assert_eq!(
        at_risk,
        SessionDeltaResponse::ChangedSinceActivation {
            rows: vec!["A work.txt".to_owned()]
        }
    );

    let unforced = PruneBoxesRequest::default();
    let Errorable::Ok(preview) = client.call::<PreviewPrune>(&unforced).await else {
        panic!("the preview answers");
    };
    let previewed: Vec<_> = preview.matched.iter().map(|e| e.record.box_id).collect();
    assert_eq!(
        previewed,
        [clean],
        "the preview reaps only the unchanged box"
    );
    let kept: Vec<_> = preview
        .kept
        .iter()
        .map(|k| (k.record.box_id, k.at_risk.clone()))
        .collect();
    assert_eq!(
        kept,
        [(changed, at_risk.clone())],
        "and keeps the changed one"
    );

    let Errorable::Ok(pruned) = client.call::<PruneBoxes>(&unforced).await else {
        panic!("the prune answers");
    };
    let reaped: Vec<_> = pruned.reaped.iter().map(|e| e.box_id).collect();
    assert_eq!(reaped, [clean]);
    let kept: Vec<_> = pruned
        .kept
        .iter()
        .map(|k| (k.record.box_id, k.at_risk.clone()))
        .collect();
    assert_eq!(kept, [(changed, at_risk)], "the prune keeps it as rm would");
    assert_ne!(
        client
            .call::<SessionDelta>(&SessionDeltaRequest { id: changed })
            .await,
        SessionDeltaResponse::Unavailable,
        "the kept box is still there"
    );

    let forced = PruneBoxesRequest {
        force: true,
        ..Default::default()
    };
    let Errorable::Ok(pruned) = client.call::<PruneBoxes>(&forced).await else {
        panic!("the forced prune answers");
    };
    let reaped: Vec<_> = pruned.reaped.iter().map(|e| e.box_id).collect();
    assert_eq!(reaped, [changed], "--force removes the box it kept");
    assert!(pruned.kept.is_empty());
}

async fn stop_box(client: &mut TestClient, id: BoxId) {
    use minimald_rpc::{Errorable, StopBox, StopBoxRequest};
    match client
        .call::<StopBox>(&StopBoxRequest { id, force: true })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("StopBox failed: {error}"),
    }
}

/// A stopped box is read against the baseline of its first launch, with no host running. An
/// unchanged box reads clean, so `min box rm` removes it without `--force`. A change made after
/// the stop reads as changed, also after a daemon restart, which reads the persisted baseline and
/// never arms a fresh one against the changed tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_delta_rpc_reads_a_stopped_box_against_its_first_launch() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest, SessionDeltaResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let req = crate::test_harness::create_session_req("shell-test", "/uwu");
    let box_id = create_box_from(&mut client, until_stopped(req), Default::default(), false).await;
    let paths = box_paths(&server, box_id).await;
    let working = paths.working.as_utf8_path().as_std_path().to_path_buf();
    tokio::fs::write(working.join("seeded.txt"), b"v1")
        .await
        .unwrap();
    finalize_session(&mut client, box_id).await;

    let mut channel = client.open_shell(box_id).await;
    await_echo(&mut channel).await;
    stop_box(&mut client, box_id).await;

    let delta = async |client: &mut TestClient| {
        client
            .call::<SessionDelta>(&SessionDeltaRequest { id: box_id })
            .await
    };
    assert_eq!(
        delta(&mut client).await,
        SessionDeltaResponse::ChangedSinceActivation { rows: vec![] },
        "an unchanged stopped box reads clean"
    );

    tokio::fs::write(working.join("scratch.txt"), b"made after the stop")
        .await
        .unwrap();
    let changed = SessionDeltaResponse::ChangedSinceActivation {
        rows: vec!["A scratch.txt".to_owned()],
    };
    assert_eq!(delta(&mut client).await, changed);

    // The restart: the fresh actor never launched this box, so only the
    // persisted baseline can answer.
    server
        .state
        .box_manager()
        .await
        .shutdown(true)
        .await
        .expect("a forced shutdown has nothing left to refuse it");
    drop(client);
    let server = TestServer::new_in(server.into_state_dir()).await;
    let mut client = server.connect().await;
    assert_eq!(delta(&mut client).await, changed);
}

/// When the tree of a stopped box cannot be read,
/// the RPC names the path that failed and the failure in plain words.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_delta_rpc_names_the_path_it_could_not_read() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest, SessionDeltaResponse};
    use std::os::unix::fs::PermissionsExt as _;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_until_stopped_box(&mut client).await;
    let paths = box_paths(&server, box_id).await;
    let working = paths.working.as_utf8_path().as_std_path().to_path_buf();

    let mut channel = client.open_shell(box_id).await;
    await_echo(&mut channel).await;
    stop_box(&mut client, box_id).await;

    let locked = working.join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::write(locked.join("inside.txt"), b"x").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&locked).is_ok() {
        // A privileged runner reads it anyway: nothing fails to check.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        eprintln!("skipping: this user reads a directory with mode 000");
        return;
    }

    let resp = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: box_id })
        .await;
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        resp,
        SessionDeltaResponse::Unchecked {
            path: locked.display().to_string(),
            error: "permission denied".to_owned(),
        }
    );
}

/// Selecting "delete" on the shell-exit prompt closes the channel and destroys the session,
/// removing its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminate_option_deletes_box_and_closes_channel() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_until_stopped_box(&mut client).await;

    let mut channel = client.open_shell(box_id).await;

    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => panic!("channel closed before the echo arrived"),
        }
    }

    // Raise the prompt, then pick the second option (delete): down-arrow, then Enter.
    channel
        .data_bytes(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await
        .unwrap();
    let mut closed = false;
    let mut answered_prompt = false;
    let mut prompt_out = Vec::new();
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => {
                prompt_out.extend_from_slice(&data);
                if !answered_prompt
                    && String::from_utf8_lossy(&prompt_out)
                        .contains(crate::box_runtime::SHELL_EXIT_PROMPT)
                {
                    channel.data_bytes(b"\x1b[B\r".to_vec()).await.unwrap();
                    answered_prompt = true;
                }
            }
            Some(_) => {}
            None => {
                closed = true;
                break;
            }
        }
    }

    assert!(
        answered_prompt,
        "expected the session-exit prompt to render"
    );
    assert!(closed, "channel should close after the delete completes");

    // The binding awaits the destroy before closing the channel, so the record is already gone.
    assert!(
        !record_exists(&mut client, box_id).await,
        "delete must remove the session record"
    );
}

/// When files changed since activation, the shell-exit prompt gains a middle save-then-delete
/// lane. Selecting it archives the changed files under the daemon's archives dir, then destroys
/// the box like the delete lane.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_option_archives_changed_files_then_deletes_box() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_until_stopped_box(&mut client).await;

    let mut channel = client.open_shell(box_id).await;

    // The baseline snapshot is taken before the process launches, so a write after the echo is a
    // change.
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => panic!("channel closed before the echo arrived"),
        }
    }

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let paths = handle.paths().await.expect("paths should resolve");
    let scratch = paths
        .working
        .join(&paths::DaemonRelPath::try_new("scratch.txt").unwrap());
    tokio::fs::write(scratch.as_utf8_path(), b"made in session")
        .await
        .unwrap();

    channel
        .data_bytes(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await
        .unwrap();
    let mut closed = false;
    let mut answered_prompt = false;
    let mut prompt_out = Vec::new();
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => {
                prompt_out.extend_from_slice(&data);
                if !answered_prompt
                    && String::from_utf8_lossy(&prompt_out)
                        .contains(crate::box_runtime::SHELL_EXIT_PROMPT)
                {
                    channel.data_bytes(b"\x1b[B\r".to_vec()).await.unwrap();
                    answered_prompt = true;
                }
            }
            Some(_) => {}
            None => {
                closed = true;
                break;
            }
        }
    }
    let prompt_text = String::from_utf8_lossy(&prompt_out);
    assert!(
        answered_prompt,
        "expected the session-exit prompt to render; got: {prompt_text:?}"
    );
    assert!(
        prompt_text.contains("Save changes to "),
        "a non-empty delta should render the save lane; got: {prompt_text:?}"
    );
    assert!(
        closed,
        "channel should close after the save + delete completes"
    );

    assert!(
        !record_exists(&mut client, box_id).await,
        "save-then-delete must remove the session record"
    );

    let archives = server
        .state
        .minimal_state_dir()
        .await
        .as_utf8_path()
        .as_std_path()
        .join("archives");
    let mut entries: Vec<_> = std::fs::read_dir(&archives)
        .expect("the archives dir should have been created")
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "expected exactly one archive: {entries:?}"
    );
    let archive_path = entries.pop().unwrap();
    let file_name = archive_path.file_name().unwrap().to_string_lossy();
    assert!(
        file_name.starts_with("shell-test-") && file_name.ends_with(".tar.zst"),
        "archive should be named <session>-<timestamp>.tar.zst; got {file_name:?}"
    );

    use std::io::Read as _;
    let mut archive =
        tar::Archive::new(zstd::Decoder::new(std::fs::File::open(&archive_path).unwrap()).unwrap());
    let mut files = std::collections::BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().into_owned();
        let mut contents = String::new();
        entry.read_to_string(&mut contents).unwrap();
        files.insert(path, contents);
    }
    assert_eq!(
        files,
        [(
            std::path::PathBuf::from("scratch.txt"),
            "made in session".to_string(),
        )]
        .into_iter()
        .collect(),
    );
}

/// A second shell request to the same session takes over the running host:
/// the new channel is flushed the current terminal state (so it sees the
/// earlier `hello` output), and the original channel is disconnected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_shell_takes_over_box_and_closes_the_first() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut first = client.open_shell(box_id).await;
    first.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut first_out = Vec::new();
    loop {
        match first.wait().await {
            Some(ChannelMsg::Data { data }) => {
                first_out.extend_from_slice(&data);
                if String::from_utf8_lossy(&first_out).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => {
                let first_out = String::from_utf8_lossy(&first_out);
                panic!("first channel closed before the echo arrived; got: {first_out:?}");
            }
        }
    }

    let mut second = client.open_shell(box_id).await;

    // The session stays live, so read with a timeout rather than draining to close.
    let mut flushed = Vec::new();
    while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(5), second.wait()).await {
        if let ChannelMsg::Data { data } = msg {
            flushed.extend_from_slice(&data);
            if String::from_utf8_lossy(&flushed).contains("got:hello") {
                break;
            }
        }
    }
    let flushed = String::from_utf8_lossy(&flushed);
    assert!(
        flushed.contains("got:hello"),
        "takeover should flush prior terminal state to the new channel, got: {flushed:?}",
    );

    let mut first_closed = false;
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(5), first.wait()).await {
        if msg.is_none() {
            first_closed = true;
            break;
        }
    }
    assert!(
        first_closed,
        "first channel should be closed once the session is taken over",
    );
}

/// The detach chord (leader `ctrl-]` then `d`) detaches the current
/// channel — sending a detach notice down it before it closes — without
/// tearing the session down, so a later channel resumes it (the earlier
/// `got:hello` is flushed on reattach). The default keys apply because the
/// test's `open_shell` sends no session-key env vars.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detach_chord_detaches_channel_then_box_resumes_on_reattach() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut first = client.open_shell(box_id).await;
    first.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut first_out = Vec::new();
    loop {
        match first.wait().await {
            Some(ChannelMsg::Data { data }) => {
                first_out.extend_from_slice(&data);
                if String::from_utf8_lossy(&first_out).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => {
                let first_out = String::from_utf8_lossy(&first_out);
                panic!("first channel closed before the echo arrived; got: {first_out:?}");
            }
        }
    }

    // Two separate chunks exercise the cross-chunk pending path of the streaming matcher.
    first.data_bytes(vec![0x1d]).await.unwrap();
    first.data_bytes(vec![b'd']).await.unwrap();
    let mut detach_out = Vec::new();
    let mut first_closed = false;
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(5), first.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => detach_out.extend_from_slice(&data),
            Some(_) => {}
            None => {
                first_closed = true;
                break;
            }
        }
    }
    let detach_out = String::from_utf8_lossy(&detach_out);
    assert!(
        detach_out.contains("Detaching from session."),
        "expected a detach notice on the channel before it closed, got: {detach_out:?}",
    );
    assert!(first_closed, "channel should close after the detach chord");

    let mut second = client.open_shell(box_id).await;
    let mut flushed = Vec::new();
    while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(5), second.wait()).await {
        if let ChannelMsg::Data { data } = msg {
            flushed.extend_from_slice(&data);
            if String::from_utf8_lossy(&flushed).contains("got:hello") {
                break;
            }
        }
    }
    let flushed = String::from_utf8_lossy(&flushed);
    assert!(
        flushed.contains("got:hello"),
        "reattaching should flush prior terminal state, got: {flushed:?}",
    );
}

/// A remapped leader (negotiated via env vars at attach) is honored: the default leader (`ctrl-]`,
/// `0x1d`) forwards to the shell instead of detaching, and the remapped leader (`ctrl-^`, `0x1e`)
/// then the remapped detach key (`x`) detaches.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remapped_leader_detaches_old_leader_forwards() {
    use boxes::keys::{DETACH_KEY_ENV, LEADER_ENV};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut ch = client
        .open_shell_with_keys(box_id, &[(LEADER_ENV, "ctrl-^"), (DETACH_KEY_ENV, "x")])
        .await;

    // The default leader forwards to the shell, so the channel survives.
    ch.data_bytes(vec![0x1d]).await.unwrap();
    ch.data_bytes(b"ping\n".to_vec()).await.unwrap();
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ch.wait()).await {
            Ok(Some(ChannelMsg::Data { data })) => {
                out.extend_from_slice(&data);
                if String::from_utf8_lossy(&out).contains("got:") {
                    break;
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                let out = String::from_utf8_lossy(&out);
                panic!(
                    "channel closed after the old leader; it should have forwarded, got: {out:?}"
                );
            }
            Err(_) => panic!("timed out waiting for echo after the old leader"),
        }
    }

    // Two separate chunks exercise the cross-chunk pending path.
    ch.data_bytes(vec![0x1e]).await.unwrap();
    ch.data_bytes(vec![b'x']).await.unwrap();
    let mut detach_out = Vec::new();
    let mut closed = false;
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(5), ch.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => detach_out.extend_from_slice(&data),
            Some(_) => {}
            None => {
                closed = true;
                break;
            }
        }
    }
    let detach_out = String::from_utf8_lossy(&detach_out);
    assert!(
        detach_out.contains("Detaching from session."),
        "remapped chord should detach, got: {detach_out:?}",
    );
    assert!(
        closed,
        "channel should close after the remapped detach chord"
    );
}

/// Drives `ch` until `needle` appears in its stdout (the mock echoes each
/// input line as `got:<line>`), panicking if the channel closes or stalls
/// first. Returns everything received anew.
async fn recv_until(ch: &mut russh::Channel<russh::client::Msg>, needle: &str) -> String {
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ch.wait()).await {
            Ok(Some(ChannelMsg::Data { data })) => {
                out.extend_from_slice(&data);
                let text = String::from_utf8_lossy(&out);
                if text.contains(needle) {
                    return text.into_owned();
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("channel closed before {needle:?} appeared; got {out:?}"),
            Err(_) => panic!("timed out waiting for {needle:?}; got {out:?}"),
        }
    }
}

/// Drains `ch` until it closes (e.g. after a detach chord), returning
/// everything received. Panics if the channel stays open.
async fn collect_to_close(ch: &mut russh::Channel<russh::client::Msg>) -> String {
    let mut out = Vec::new();
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(5), ch.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => out.extend_from_slice(&data),
            Some(_) => {}
            None => return String::from_utf8_lossy(&out).into_owned(),
        }
    }
    panic!("channel did not close within the timeout; got {out:?}");
}

/// A client negotiating an unsafe leader (`ctrl-c`) falls back to the default leader `ctrl-]`
/// while its valid detach remap (`x`) survives, so the effective chord is `ctrl-]` then `x`. The
/// unsafe byte forwards as data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_leader_falls_back_to_default_chord() {
    use boxes::keys::{DETACH_KEY_ENV, LEADER_ENV};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut ch = client
        .open_shell_with_keys(box_id, &[(LEADER_ENV, "ctrl-c"), (DETACH_KEY_ENV, "x")])
        .await;

    // 0x03 must not enter command mode, or the `x` below would detach and the channel would close.
    ch.data_bytes(vec![0x03]).await.unwrap();
    ch.data_bytes(b"xping\n".to_vec()).await.unwrap();
    recv_until(&mut ch, "got:xping").await;

    ch.data_bytes(vec![0x1d]).await.unwrap();
    ch.data_bytes(b"x".to_vec()).await.unwrap();
    let out = collect_to_close(&mut ch).await;
    assert!(
        out.contains("Detaching from session."),
        "fallback leader + surviving detach remap should detach, got {out:?}"
    );
}

/// Two channels on one session negotiate their own chords. The first uses the defaults and the
/// second `ctrl-^`/`x`, for which 0x1d is inert data. Each chord is sent coalesced in a single SSH
/// data message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reattach_renegotiates_the_chord_per_channel() {
    use boxes::keys::{DETACH_KEY_ENV, LEADER_ENV};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut first = client.open_shell(box_id).await;
    first.data_bytes(b"boot\n".to_vec()).await.unwrap();
    recv_until(&mut first, "got:boot").await;
    first.data_bytes(b"\x1dd".to_vec()).await.unwrap();
    let out = collect_to_close(&mut first).await;
    assert!(
        out.contains("Detaching from session."),
        "coalesced default chord should detach, got {out:?}"
    );

    let mut second = client
        .open_shell_with_keys(box_id, &[(LEADER_ENV, "ctrl-^"), (DETACH_KEY_ENV, "x")])
        .await;
    // The old leader 0x1d is inert data on this channel, so the echo includes it.
    second.data_bytes(vec![0x1d]).await.unwrap();
    second.data_bytes(b"ping\n".to_vec()).await.unwrap();
    recv_until(&mut second, "got:\u{1d}ping").await;
    second.data_bytes(b"\x1ex".to_vec()).await.unwrap();
    let out = collect_to_close(&mut second).await;
    assert!(
        out.contains("Detaching from session."),
        "coalesced remapped chord should detach, got {out:?}"
    );
}

/// An unbound subcommand key is swallowed and cancels command mode: the
/// key never reaches the shell, the line after forwards normally, and the
/// real chord still works afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unbound_subcommand_swallows_and_cancels_command_mode() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut ch = client.open_shell(box_id).await;
    ch.data_bytes(b"boot\n".to_vec()).await.unwrap();
    recv_until(&mut ch, "got:boot").await;

    // `q` is unbound: it is swallowed and cancels command mode. A leaked `q` would echo as
    // `got:qping`.
    ch.data_bytes(vec![0x1d]).await.unwrap();
    ch.data_bytes(b"q".to_vec()).await.unwrap();
    ch.data_bytes(b"ping\n".to_vec()).await.unwrap();
    recv_until(&mut ch, "got:ping").await;

    ch.data_bytes(vec![0x1d]).await.unwrap();
    ch.data_bytes(b"d".to_vec()).await.unwrap();
    let out = collect_to_close(&mut ch).await;
    assert!(
        out.contains("Detaching from session."),
        "the chord should still detach after a cancelled command mode, got {out:?}"
    );
}

/// A box's composition persists across a daemon restart: the sidecar written when the
/// composition is assembled is read back when the actor is respawned from disk, so the launcher
/// sees the same packages and vars.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn composition_survives_actor_restart() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve while actor is running");
    assert!(
        handle.peek_composition().await.is_some(),
        "freshly configured session should hold its composition in memory"
    );

    // Evicting the stopped actor makes the next `get_box` respawn it from the on-disk record.
    handle.stop().await;
    manager.evict(box_id).await;

    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve after eviction");
    assert!(
        handle.peek_composition().await.is_some(),
        "re-spawned session should have its composition restored from \
             the sidecar, not fall back to baseline"
    );
}

/// A missing sidecar still spawns the actor, with no composition, so the launcher falls back to
/// its baseline set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_sidecar_falls_back_to_baseline() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");

    // The sidecar is `<session-root>/composition.json`, a sibling of `record.json`. The workspace
    // path is `<root>/tree`.
    let paths = handle.paths().await.expect("paths should resolve");
    let composition_file = paths
        .working
        .parent()
        .expect("workspace path has a parent")
        .join(&paths::DaemonRelPath::try_new("composition.json").unwrap());
    tokio::fs::remove_file(composition_file.as_utf8_path())
        .await
        .expect("sidecar should exist to delete");

    handle.stop().await;
    manager.evict(box_id).await;

    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve after eviction");
    assert!(
        handle.peek_composition().await.is_none(),
        "session with a missing sidecar should fall back to baseline \
             (composition None), not hold a stale composition"
    );
}

/// An exec request needs the session's sandbox up, not a terminal: a
/// session sitting idle with nobody attached must still be able to launch
/// a host, and a second request must reuse it rather than starting a
/// second shell in the same session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_host_launches_an_unattached_host_and_then_reuses_it() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_configured_box(&mut client, "ensure-host", "/tmp").await;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");

    assert!(
        handle.get_attrs().await.is_none(),
        "no client has attached, so the session should have no host yet"
    );

    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session should be able to launch a host");
    assert!(host.is_alive());
    assert!(
        handle.get_attrs().await.is_some(),
        "the session should now be holding the host it launched: the slot is \
         published before `ensure_host` replies, on a multi-thread runtime too"
    );

    let again = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a second request should be served by the running host");
    assert!(
        again.same_host(&host),
        "a second exec request minted a second host instead of reusing the first"
    );
}

/// A second run that joins the host the first launched takes what it
/// staged, so no staged value waits for a later launch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_joining_task_run_takes_what_it_staged() {
    use crate::box_actor::entrypoint_env;
    use std::collections::BTreeSet;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_configured_box(&mut client, "drops-join", "/tmp").await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");

    entrypoint_env::stage(
        box_id,
        Vec::new(),
        None,
        BTreeSet::from(["LAUNCH_TOKEN".to_string()]),
    );
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session should be able to launch a host");

    entrypoint_env::stage(
        box_id,
        Vec::new(),
        None,
        BTreeSet::from(["JOIN_TOKEN".to_string()]),
    );
    let again = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a second request should be served by the running host");
    assert!(again.same_host(&host), "the second run launched a host");
    assert!(
        entrypoint_env::take(&box_id).is_none(),
        "the joining run left its staged values for a later launch"
    );
}

/// A task run's variables reach the box's entrypoint and nothing else
/// in the box. They can hold values from the caller's shell, secrets among
/// them, so a later exec in the box does not see them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_runs_variables_reach_only_its_entrypoint() {
    use crate::box_actor::entrypoint_env;
    use std::collections::BTreeSet;

    let dir = tempfile::tempdir().unwrap();
    let seen = dir.path().join("seen");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let script = format!(
        r#"printf '%s' "$TASK_SECRET" > '{}'; sleep 600"#,
        seen.display()
    );
    let id = create_task_box(&mut client, &["/bin/sh", "-c", &script]).await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");

    entrypoint_env::stage(
        id,
        vec![("TASK_SECRET".to_string(), "s3cret".to_string())],
        None,
        BTreeSet::new(),
    );
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the run launches the box's entrypoint");
    let entry = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(value) = std::fs::read_to_string(&seen)
                && !value.is_empty()
            {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the entrypoint writes what it sees");
    assert_eq!(entry, "s3cret", "the entrypoint sees the task's variable");

    let output = host
        .command_in_box_env(
            "/bin/sh",
            ["-c", r#"printf '%s' "${TASK_SECRET-unset}""#],
            Default::default(),
        )
        .await
        .expect("an exec's command builds")
        .output()
        .expect("the exec runs");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "unset",
        "a later exec in the box sees the task run's variable"
    );
}

/// Destroying a box removes what a run staged for it, so the daemon
/// keeps no entry per task box once the box is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroying_a_box_forgets_what_a_run_staged() {
    use crate::box_actor::entrypoint_env;
    use std::collections::BTreeSet;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    entrypoint_env::stage(
        box_id,
        vec![("RUN_VAR".to_string(), "v".to_string())],
        None,
        BTreeSet::new(),
    );

    destroy_session(&mut client, box_id).await;

    assert!(
        entrypoint_env::take(&box_id).is_none(),
        "the destroyed box's staged values outlived it"
    );
    assert!(!record_exists(&mut client, box_id).await);
}

// The actor hands the spec stored at creation to every launcher it builds and keeps its own hold,
// so a relaunch uses it without reading the store again. A launch for hooks holds the shell and
// every other launch starts the spec's argv.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actor_hands_stored_spec_to_launcher_and_keeps_hold() {
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };

    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.lifetime = mfile::spec::Lifetime::UntilStopped;
    spec.entrypoint =
        mfile::spec::Entrypoint::Exec(vec!["/bin/sleep".to_string(), "600".to_string()]);
    // No verb creates a terminal box that runs an argv, so the stored spec is rewritten below.
    let mut req = crate::test_harness::create_session_req("spec-hold", "/tmp");
    req.spec = Some(
        serde_json_lenient::to_value(mfile::spec::BoxSpec::from_entry(
            mfile::spec::EntrySource::default(),
            mfile::spec::SpecFlags::default(),
        ))
        .expect("a spec serializes"),
    );
    let box_id = client.call::<CreateSession>(&req).await.unwrap().id;
    rewrite_spec(
        &server,
        box_id,
        &serde_json_lenient::to_value(&spec).expect("a spec serializes"),
    )
    .await;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: box_id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: box_id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");

    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a host");
    let first = crate::box_actor::launch_spec_seam::observed(box_id);
    let handed = first.last().expect("the launch was handed a spec");
    let held = handed
        .spec
        .clone()
        .expect("the actor hands over the spec stored at creation");
    assert_eq!(*held, spec, "the stored spec, not a default");
    // Every launch, not only the exec's: a hook launch or an attach can come
    // before the exec that runs the box's command.
    let argv = crate::box_runtime::LaunchEntrypoint::Argv {
        program: "/bin/sleep".to_string(),
        args: vec!["600".to_string()],
    };
    for launch in &first {
        let expected = if launch.for_hooks {
            crate::box_runtime::LaunchEntrypoint::Shell
        } else {
            argv.clone()
        };
        assert_eq!(
            launch.entrypoint().unwrap(),
            expected,
            "a hook launch holds the shell, and any other starts the argv"
        );
    }
    assert!(
        !first.last().unwrap().for_hooks,
        "the exec's launch is not a hook launch"
    );

    host.kill(false).await.expect("the host takes the kill");
    tokio::time::timeout(Duration::from_secs(10), async {
        while host.is_alive() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the killed host ends");
    let again = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a session whose host ended launches another");
    assert!(!again.same_host(&host), "a new launch, not the old host");

    let launches = crate::box_actor::launch_spec_seam::observed(box_id);
    assert_eq!(launches.len(), first.len() + 1, "one more launch");
    let relaunch = launches.last().unwrap();
    assert_eq!(
        relaunch.entrypoint().unwrap(),
        argv,
        "the relaunch starts the argv too"
    );
    let relaunch = relaunch.spec.clone().expect("a spec");
    assert!(
        std::sync::Arc::ptr_eq(&relaunch, &held),
        "the actor kept its hold and handed the same spec again"
    );
}

// A stored spec the daemon cannot read refuses the launch, as a resume
// of it is refused, and the box does not start its shell. The refusal is not
// held, so a launch after the spec reads again starts the box.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launch_refuses_unreadable_stored_spec() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    let spec = serde_json_lenient::to_value(&spec).expect("a spec serializes");
    let box_id =
        create_session_with_spec(&mut client, Some("bad-spec"), "/tmp", Some(spec.clone())).await;
    let path = record_dir(&server, box_id).await.join("spec.json");
    std::fs::write(&path, b"not a spec").unwrap();

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::SpawnFailed(error)) => {
            let text = error.to_string();
            assert!(text.contains("cannot be read"), "{text}");
            assert!(text.contains("min box rm --force bad-spec"), "{text}");
        }
        Err(other) => panic!("expected a refused launch, got {other}"),
        Ok(_) => panic!("a box whose stored spec cannot be read launched"),
    }
    assert!(
        crate::box_actor::launch_spec_seam::observed(box_id).is_empty(),
        "no launcher was built"
    );

    rewrite_spec(&server, box_id, &spec).await;
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the refusal was not held, so the readable spec launches");
}

/// A host-address box whose launch cannot write its outcome onto the box record does not run
/// as though it had one. The launch kills the box it minted and fails with
/// `LaunchRecordUnwritable`, the box holds no host, and the record keeps no outcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_launch_whose_record_cannot_be_written_kills_its_box() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_configured_box(&mut client, "unrecorded-launch", "/tmp").await;
    let torn_down = crate::box_actor::launch_record_seam::fail_writes_for(box_id);

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");

    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::LaunchRecordUnwritable(_)) => {}
        Err(other) => panic!("the launch failed for another reason: {other}"),
        Ok(_) => panic!("a launch whose outcome could not be recorded handed its box back"),
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while !torn_down.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the launch kills the box it could not record, tearing its network down");
    assert!(
        handle.get_attrs().await.is_none(),
        "the session holds no host after a launch it could not record"
    );
    let record = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(box_id))
        .await
        .record
        .expect("the session's record is readable");
    assert_eq!(
        record.host_ip_enforcement, None,
        "a launch that could not record its outcome left none on the record"
    );
}

/// A mint whose host dies between launch and attach must not say the host
/// "exited" out of a channel that never wedged: the death is a spawn
/// failure, and the client reads it as one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mint_whose_host_dies_before_attach_reports_a_spawn_failure() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_configured_box(&mut client, "mint-died", "/tmp").await;
    super::mint_attach_seam::seed(id, super::mint_attach_seam::Failure::HostDiedBeforeAttach);

    let mut channel = client.open_shell(id).await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("Cannot attach to the box:"),
        "the refused attach should surface its error to the client, got: {refusal:?}"
    );
    assert!(
        refusal
            .contains("the session's sandbox process exited before the attach could connect to it"),
        "a host that died before its channel attached reads as a spawn failure, got: {refusal:?}"
    );
}

/// A mint whose host wedges between launch and attach is alive but busy:
/// calling it dead would mint a second host over a healthy, busy one. The
/// refusal must name the wedged case, not the exited one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mint_whose_host_wedges_reports_busy_instead_of_death() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_configured_box(&mut client, "mint-wedged", "/tmp").await;
    super::mint_attach_seam::seed(id, super::mint_attach_seam::Failure::HostWedged);

    let mut channel = client.open_shell(id).await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("Cannot attach to the box:"),
        "the refused attach should surface its error to the client, got: {refusal:?}"
    );
    assert!(
        refusal.contains("the session is busy; run the attach again in a moment"),
        "a host that wedged before its channel attached reads as busy, not exited, got: {refusal:?}"
    );
    assert!(
        !refusal.contains("exited before"),
        "a wedged host must not be reported as exited, got: {refusal:?}"
    );

    // The busy refusal asks for a retry, so the retry must reach the wedged host kept in the slot.
    // The seam is taken once, so a second mint would launch an ordinary host and the retry would
    // attach.
    let mut retry = client.open_shell(id).await;
    let refusal = collect_to_close(&mut retry).await;
    assert!(
        refusal.contains("the session is busy; run the attach again in a moment"),
        "a retry must reach the kept wedged host, not mint a second one, got: {refusal:?}"
    );
}

// ---- lifecycle hooks -------------------------------------------------
//
// Hooks run inside the box, which under test means the host-side
// command `box_runtime::Host::command_in_box` builds for the mock
// launcher. What these cover is the wiring above that: which transitions
// run hooks, when they run relative to teardown, and whether a box
// with no live host gets one minted first.

/// A hook body that records having run by creating `marker`. A redirect
/// rather than `touch(1)`: a hook gets only the session's own
/// environment, so nothing here should depend on inheriting a PATH.
fn marker_body(marker: &std::path::Path) -> String {
    format!("echo ran > {}", marker.display())
}

/// An inline hook script. The timeout is generous because a loaded box
/// slowing a hook down should not read as a hook that didn't fire.
fn inline(body: String) -> boxes::wire::primitives::WireHookScript {
    boxes::wire::primitives::WireHookScript::Inline {
        body,
        timeout_secs: 60,
    }
}

/// A client contribution carrying one hook, sourced from a loadout, so no policy gate applies.
fn contribution_with_hook(
    hook: boxes::wire::primitives::WireLifecycleHook,
) -> boxes::wire::request::WireContribution {
    boxes::wire::request::WireContribution {
        lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
            hook,
            source: boxes::wire::primitives::WireSource::UserLoadout {
                name: "test".to_string(),
            },
        }],
        ..Default::default()
    }
}

/// The session's on-disk status, or `None` once it is gone.
async fn record_status(client: &mut TestClient, id: BoxId) -> Option<boxes::BoxState> {
    client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(id))
        .await
        .record
        .map(|r| r.status)
}

async fn box_with_hook(
    client: &mut TestClient,
    name: &str,
    hook: boxes::wire::primitives::WireLifecycleHook,
) -> BoxId {
    use crate::test_harness::{create_session_req, unwrap_ready};
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };

    let id = client
        .call::<CreateSession>(&create_session_req(name, "/uwu"))
        .await
        .unwrap()
        .id;
    unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: boxes::wire::request::WireContribution {
                    lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                        hook,
                        source: boxes::wire::primitives::WireSource::UserLoadout {
                            name: "test".to_string(),
                        },
                    }],
                    ..Default::default()
                },
            })
            .await
            .unwrap(),
    );
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Ok(_) => id,
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }
}

async fn destroy_session(
    client: &mut TestClient,
    id: BoxId,
) -> minimald_rpc::DestroySessionResponse {
    use minimald_rpc::{DestroySession, DestroySessionRequest, Errorable};
    match client
        .call::<DestroySession>(&DestroySessionRequest {
            id,
            only_if_unfinalized: false,
        })
        .await
    {
        Errorable::Ok(resp) => resp,
        Errorable::Err { error } => panic!("DestroySession failed: {error}"),
    }
}

/// Waits for `marker` to appear, so a test can observe a hook that runs
/// off the path it is driving (a detach is reported by the departing
/// binding, not by the RPC the test called).
async fn await_marker(marker: &std::path::Path) -> bool {
    for _ in 0..100 {
        if marker.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// The finalize gate waits only for scripts that arrive by upload. A project's external script
/// ships with the project tree, so counting it would demand an upload nobody sends and the box
/// would never finalize.
#[test]
fn only_uploaded_hook_scripts_gate_the_finalize() {
    use super::{Composition, composition_needs_staged_scripts};
    use boxes::core::lifecyclehook::{HookScript, LifecycleHook};
    use boxes::core::source::{ProvenancedHook, Source};
    use boxes::wire::primitives::WireProvenancedHook;
    use boxes::wire::request::{COMPOSITION_SNAPSHOT_VERSION, WireComposition};

    let composition_of = |hook: ProvenancedHook| {
        Composition::try_from(WireComposition {
            version: COMPOSITION_SNAPSHOT_VERSION,
            vars: Vec::new(),
            attachments: Vec::new(),
            packages: Vec::new(),
            lifecycle_hooks: vec![WireProvenancedHook::from(hook)],
            orientation: Default::default(),
        })
        .expect("a hook with a script converts back")
    };
    let with_activate = |script: HookScript, source: Source| {
        composition_of(ProvenancedHook::new(
            LifecycleHook::builder()
                .with_on_activate(script)
                .build()
                .unwrap(),
            source,
        ))
    };
    let external = || HookScript::try_external("scripts/setup.sh").unwrap();
    let project = || Source::Project {
        path: paths::HostPath::try_new("/home/dev/proj").unwrap(),
    };
    let loadout = || Source::UserLoadout {
        name: "dev".to_string(),
    };

    assert!(
        !composition_needs_staged_scripts(&with_activate(external(), project())),
        "a project's script arrives with the project tree, not the hook-script upload",
    );
    assert!(
        composition_needs_staged_scripts(&with_activate(external(), loadout())),
        "a loadout's script only ever arrives by upload",
    );
    assert!(!composition_needs_staged_scripts(&with_activate(
        HookScript::inline("true"),
        loadout()
    )));
}

/// Activation runs `on_activate`, and the session it hands back is
/// attachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_runs_its_activate_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = box_with_hook(
        &mut client,
        "activate-hooks",
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(marker_body(&marker))),
            ..Default::default()
        },
    )
    .await;

    assert!(marker.exists(), "on_activate did not run");
    assert_eq!(
        record_status(&mut client, box_id).await,
        Some(boxes::BoxState::Active),
        "a session whose activate hook succeeded should be attachable",
    );
}

/// A successful activate hook's captured output reaches the client over `FinalizeSession`, which
/// the CLI echoes as the hook's receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activate_hook_output_reaches_the_client() {
    use crate::test_harness::{create_session_req, unwrap_ready};
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };

    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let id = client
        .call::<CreateSession>(&create_session_req("activate-hook-output", "/uwu"))
        .await
        .unwrap()
        .id;
    unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: contribution_with_hook(boxes::wire::primitives::WireLifecycleHook {
                    on_activate: Some(inline("echo HOOK_SAID_HELLO".to_string())),
                    ..Default::default()
                }),
            })
            .await
            .unwrap(),
    );

    let ran = match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Ok(ok) => ok.activate_hooks,
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    };

    assert!(
        ran.iter().any(|h| h.output.contains("HOOK_SAID_HELLO")),
        "the captured activate-hook output should reach the client; got: {ran:?}",
    );
}

/// The POSIX form of the per-attach environment the host republishes into
/// the session's home. Empty when nothing has been published yet.
async fn published_attach_env(server: &TestServer, box_id: BoxId) -> String {
    let paths = box_paths(server, box_id).await;
    let path = paths
        .home
        .sub_path_unchecked(".local/state/minimal/attach-env.sh");
    tokio::fs::read_to_string(path.as_str())
        .await
        .unwrap_or_default()
}

/// An attach publishes the terminal it arrived from, so the session shell
/// can pick it up at its next prompt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_publishes_the_terminal_it_arrived_from() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut channel = client.open_shell_with_term(box_id, "xterm-256color").await;
    await_echo(&mut channel).await;

    let published = published_attach_env(&server, box_id).await;
    assert!(
        published.contains("export TERM='xterm-256color'"),
        "the attaching terminal should be published; got: {published:?}"
    );
}

/// `TERM` is a per-attach fact, not a per-shell one: a client attaching
/// from a different terminal than the one that minted the shell gets its
/// own terminal described, not the previous client's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reattaching_from_another_terminal_republishes_term() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut first = client.open_shell_with_term(box_id, "xterm").await;
    await_echo(&mut first).await;
    assert!(
        published_attach_env(&server, box_id)
            .await
            .contains("export TERM='xterm'")
    );

    let mut second = client.open_shell_with_term(box_id, "wezterm").await;
    await_echo(&mut second).await;

    let published = published_attach_env(&server, box_id).await;
    assert!(
        published.contains("export TERM='wezterm'"),
        "a re-attach must republish, not keep the minting terminal's TERM; \
             got: {published:?}"
    );
}

/// A client that declares no terminal (OpenSSH sends an empty pty-req term string when its own
/// `TERM` is unset) leaves the last published value standing. An absent value does not assert
/// that there is no terminal. `BoxActor::attach` logs this case because on the wire it looks like
/// "nothing changed".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_with_no_terminal_keeps_the_last_published_one() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut first = client.open_shell_with_term(box_id, "wezterm").await;
    await_echo(&mut first).await;
    assert!(
        published_attach_env(&server, box_id)
            .await
            .contains("export TERM='wezterm'")
    );

    let mut second = client.open_shell_with_term(box_id, "").await;
    await_echo(&mut second).await;

    let published = published_attach_env(&server, box_id).await;
    assert!(
        published.contains("export TERM='wezterm'"),
        "an attach with no terminal must not clear the last one; got: {published:?}"
    );
}

/// Renaming a running session republishes the new `MINIMAL_SESSION_NAME`
/// through the per-attach environment channel, so the already-running
/// shell picks it up at its next prompt without a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_session_republishes_minimal_session_name() {
    use minimald_rpc::{Errorable, RenameSession, RenameSessionRequest, RenameSessionResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut channel = client.open_shell(box_id).await;
    await_echo(&mut channel).await;

    let resp = client
        .call::<RenameSession>(&RenameSessionRequest {
            id: box_id,
            new_name: "renamed".to_string(),
        })
        .await;
    assert_eq!(resp, Errorable::Ok(RenameSessionResponse));

    // The republished attach-env now carries the new name. The RPC returns
    // once the rename is queued to the host, which publishes afterwards, so
    // poll for the write rather than reading once.
    let mut renamed = String::new();
    for _ in 0..50 {
        renamed = published_attach_env(&server, box_id).await;
        if renamed.contains("export MINIMAL_SESSION_NAME='renamed'") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        renamed.contains("export MINIMAL_SESSION_NAME='renamed'"),
        "the attach-env should carry the new name after rename; got: {renamed:?}"
    );

    // The data form is published too, after the shell form, so poll it the
    // same way.
    let json_path = box_paths(&server, box_id)
        .await
        .home
        .sub_path_unchecked(".local/state/minimal/attach-env.json");
    let mut name = None;
    for _ in 0..50 {
        let body = tokio::fs::read_to_string(json_path.as_str())
            .await
            .unwrap_or_default();
        name = serde_json_lenient::from_str::<serde_json_lenient::Value>(&body)
            .ok()
            .and_then(|v| v["MINIMAL_SESSION_NAME"].as_str().map(str::to_string));
        if name.as_deref() == Some("renamed") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        name.as_deref(),
        Some("renamed"),
        "attach-env.json should carry the new name after rename"
    );
}

/// A rename writes exactly one `renamed` event with the old and new names, keyed on the box's id.
/// A rename to a name a running box holds, or to `self`, is refused, names the holder or `self`,
/// and writes no event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_through_the_actor_writes_one_renamed_event() {
    use boxes::events::BoxEventType;
    use minimald_rpc::{Errorable, RenameSession, RenameSessionRequest, RenameSessionResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let holder = create_configured_box(&mut client, "rename-holder", "/uwu").await;
    let id = create_configured_box(&mut client, "rename-box", "/uwu").await;
    let before = event_kinds(&server, id).await;

    let resp = client
        .call::<RenameSession>(&RenameSessionRequest {
            id,
            new_name: "rename-new".to_string(),
        })
        .await;
    assert_eq!(resp, Errorable::Ok(RenameSessionResponse));

    let after = event_kinds(&server, id).await;
    assert_eq!(&after[..before.len()], &before[..], "earlier events stay");
    let added = &after[before.len()..];
    assert_eq!(added.len(), 1, "one event per rename: {added:?}");
    assert_eq!(added[0].kind, BoxEventType::Renamed);
    assert_eq!(added[0].box_id, id);
    assert_eq!(added[0].data["old_name"], "rename-box");
    assert_eq!(added[0].data["new_name"], "rename-new");
    let record = read_record(&server, id).await;
    assert_eq!(record.id, id);
    assert_eq!(record.name.as_deref(), Some("rename-new"));

    for (new_name, named) in [
        ("rename-holder", holder.to_string()),
        ("RENAME-HOLDER", holder.to_string()),
        ("self", "`self`".to_string()),
    ] {
        let resp = client
            .call::<RenameSession>(&RenameSessionRequest {
                id,
                new_name: new_name.to_string(),
            })
            .await;
        let Errorable::Err { error } = resp else {
            panic!("a rename to `{new_name}` must be refused: {resp:?}");
        };
        assert!(error.contains(&named), "`{named}` missing from: {error}");
    }
    assert_eq!(
        event_kinds(&server, id).await,
        after,
        "a refusal writes no event"
    );
    assert_eq!(
        read_record(&server, id).await.name.as_deref(),
        Some("rename-new")
    );
    assert_eq!(
        read_record(&server, holder).await.name.as_deref(),
        Some("rename-holder")
    );
}

/// The attaching terminal's `TERM` reaches a shell that the activation hooks minted headlessly.
/// Without it `less` in the session falls back to ncurses' generic `unknown` entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_launched_shell_takes_the_attaching_terminals_term() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = box_with_hook(
        &mut client,
        "hook-then-attach",
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(marker_body(&marker))),
            ..Default::default()
        },
    )
    .await;
    assert!(
        marker.exists(),
        "the activate hook should have brought a host up headlessly"
    );
    assert!(
        published_attach_env(&server, box_id).await.is_empty(),
        "a headless launch has no terminal to describe"
    );

    let mut channel = client.open_shell_with_term(box_id, "xterm-256color").await;
    await_echo(&mut channel).await;

    let published = published_attach_env(&server, box_id).await;
    assert!(
        published.contains("export TERM='xterm-256color'"),
        "a hook-launched shell must still take the attaching terminal's \
             TERM; got: {published:?}"
    );
}

/// A failing `on_activate` fails the activation: the session does not become attachable, and the
/// error names the hook's source and what it printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_activate_hook_blocks_the_box() {
    use crate::test_harness::create_session_req;
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = client
        .call::<CreateSession>(&create_session_req("activate-fails", "/uwu"))
        .await
        .unwrap()
        .id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: contribution_with_hook(boxes::wire::primitives::WireLifecycleHook {
                    on_activate: Some(inline("echo ACTIVATE_SAID_NO >&2; exit 3".to_string())),
                    ..Default::default()
                }),
            })
            .await
            .unwrap(),
    );

    let error = match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Err { error } => error,
        Errorable::Ok(_) => panic!("finalize should have failed on the activate hook"),
    };
    assert!(
        error.contains("ACTIVATE_SAID_NO"),
        "the error should carry what the hook printed: {error}",
    );
    assert!(
        error.contains("test"),
        "the error should name where the hook was declared: {error}",
    );
    assert!(
        error.contains("exited with status 3"),
        "the error should describe the failure in words: {error}",
    );
    assert!(
        !error.contains("Failed {"),
        "the error should not leak debug formatting: {error}",
    );
    assert_ne!(
        record_status(&mut client, id).await,
        Some(boxes::BoxState::Active),
        "a session whose activate hook failed must not be attachable",
    );
}

// `on_attach` has no unit test here. It runs in the user's shell through `Host::hook_plan`, which
// resolves the sandbox's box leader out of `/proc`, and the mock launcher's program is a
// childless `/bin/sh` with no leader. The session e2e covers it against a real sandbox and pty.
/// Destroy runs the box's `on_destroy` hooks against a live host that the hooks join.
/// `DestroySession` answers only once they have run, so the marker exists when it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroy_runs_its_destroy_hooks_against_a_live_host() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("destroyed");

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = box_with_hook(
        &mut client,
        "destroy-hooks",
        boxes::wire::primitives::WireLifecycleHook {
            on_destroy: Some(inline(marker_body(&marker))),
            ..Default::default()
        },
    )
    .await;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("the session should be retrievable");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session should be able to launch a host");
    assert!(host.is_alive());
    drop(handle);

    destroy_session(&mut client, box_id).await;

    assert!(marker.exists(), "destroy did not run its on_destroy hook");
    assert!(
        !record_exists(&mut client, box_id).await,
        "the session record should be gone after a destroy"
    );
}

/// A session whose shell has exited still holds a handle to a host that can no longer run
/// anything, so destroy has to mint a new host instead of reusing it. Flow: attach, exit the
/// shell, keep the session at the prompt, then destroy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroy_runs_its_hooks_after_the_box_shell_has_exited() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("destroyed");

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = until_stopped_box_with_hook(
        &mut client,
        "destroy-after-exit",
        boxes::wire::primitives::WireLifecycleHook {
            on_destroy: Some(inline(marker_body(&marker))),
            ..Default::default()
        },
    )
    .await;

    // Exit the shell and answer the prompt with the default (keep), which leaves the stale handle.
    let mut channel = client.open_shell(box_id).await;
    channel
        .data_bytes(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await
        .unwrap();
    let mut prompt_out = Vec::new();
    let mut answered = false;
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => {
                prompt_out.extend_from_slice(&data);
                if !answered
                    && String::from_utf8_lossy(&prompt_out)
                        .contains(crate::box_runtime::SHELL_EXIT_PROMPT)
                {
                    channel.data_bytes(b"\r".to_vec()).await.unwrap();
                    answered = true;
                }
            }
            Some(_) => {}
            None => break,
        }
    }
    assert!(answered, "expected the session-exit prompt to render");
    assert!(
        record_exists(&mut client, box_id).await,
        "keeping at the prompt must leave the session alive"
    );

    destroy_session(&mut client, box_id).await;

    assert!(
        marker.exists(),
        "destroy skipped its hooks for a session whose shell had exited"
    );
}

/// A session that was never attached has no host at all. Nothing declares an `on_activate`, so
/// finalize mints nothing and destroy is the first transition that needs a sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroy_runs_its_hooks_for_a_box_that_was_never_attached() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("destroyed");

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = box_with_hook(
        &mut client,
        "destroy-never-attached",
        boxes::wire::primitives::WireLifecycleHook {
            on_destroy: Some(inline(marker_body(&marker))),
            ..Default::default()
        },
    )
    .await;

    destroy_session(&mut client, box_id).await;

    assert!(
        marker.exists(),
        "destroy skipped its hooks for a session that never had a host"
    );
}

/// A destroy hook that fails is reported, not obeyed: the box is still torn down, its record
/// deleted, and the destroying client told which hook failed and how.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_destroy_hook_still_destroys_the_box() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("destroyed");

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = box_with_hook(
        &mut client,
        "destroy-hook-fails",
        boxes::wire::primitives::WireLifecycleHook {
            on_destroy: Some(inline(format!("{}; exit 3", marker_body(&marker)))),
            ..Default::default()
        },
    )
    .await;

    let resp = destroy_session(&mut client, box_id).await;
    assert_eq!(
        resp.hook_failures.len(),
        1,
        "the failed hook should be reported: {:?}",
        resp.hook_failures,
    );
    let failure = &resp.hook_failures[0];
    assert!(
        failure.contains("test"),
        "the report should name where the hook was declared: {failure}",
    );
    assert!(
        failure.contains("exited with status 3"),
        "the report should describe the failure in words: {failure}",
    );

    assert!(marker.exists(), "the hook should still have run");
    assert!(
        !record_exists(&mut client, box_id).await,
        "a failing destroy hook must not keep the session alive"
    );
}

/// Leaving a session that outlives the binding runs its `on_detach` hooks, including on the
/// shell-exit path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detach_runs_its_detach_hooks_after_the_shell_exits() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("detached");

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = until_stopped_box_with_hook(
        &mut client,
        "detach-hooks",
        boxes::wire::primitives::WireLifecycleHook {
            on_detach: Some(inline(marker_body(&marker))),
            ..Default::default()
        },
    )
    .await;

    let mut channel = client.open_shell(box_id).await;
    channel
        .data_bytes(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await
        .unwrap();
    let mut prompt_out = Vec::new();
    let mut answered = false;
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            Some(ChannelMsg::Data { data }) => {
                prompt_out.extend_from_slice(&data);
                if !answered
                    && String::from_utf8_lossy(&prompt_out)
                        .contains(crate::box_runtime::SHELL_EXIT_PROMPT)
                {
                    channel.data_bytes(b"\r".to_vec()).await.unwrap();
                    answered = true;
                }
            }
            Some(_) => {}
            None => break,
        }
    }
    assert!(answered, "expected the session-exit prompt to render");

    // Reported by the departing binding, so it lands shortly after the channel closes.
    assert!(
        await_marker(&marker).await,
        "keeping the session at the exit prompt did not run its detach hooks"
    );
}

/// A box that declares no hook for a transition runs nothing and pays for no sandbox launch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_box_with_no_destroy_hook_runs_nothing_on_destroy() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("should-not-exist");

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = box_with_hook(
        &mut client,
        "no-destroy-hook",
        boxes::wire::primitives::WireLifecycleHook {
            on_attach: Some(inline(marker_body(&marker))),
            ..Default::default()
        },
    )
    .await;

    destroy_session(&mut client, box_id).await;

    assert!(
        !marker.exists(),
        "destroy ran a hook declared for another transition"
    );
    assert!(!record_exists(&mut client, box_id).await);
}

/// The staged attachment's permission bits reach the box home, the last hop in keeping an attached
/// script executable: the uploader puts the source's mode on the tar header and the unpacker
/// applies it to the staged file.
///
/// Pins the `fs::copy` in [`super::materialize_attachments_into_home`]: a hand-rolled read-then-write
/// would pass the content assertions while flattening every mode.
#[tokio::test]
async fn materializing_attachments_carries_their_modes_into_the_home() {
    use std::os::unix::fs::PermissionsExt as _;

    use boxes::core::compose::Composition;
    use boxes::wire::primitives::{WireResolvedAttachment, WireSessionAttachment, WireSource};
    use boxes::wire::request::{COMPOSITION_SNAPSHOT_VERSION, WireComposition};
    use paths::{DaemonAbsPath, HostAbsPath, SandboxRelPath};

    let tmp = tempfile::tempdir().unwrap();
    let root = camino::Utf8Path::from_path(tmp.path()).unwrap();
    let attachments_dir = root.join("patches");
    let home_dir = root.join("home");
    std::fs::create_dir_all(attachments_dir.join(".local/bin").as_std_path()).unwrap();
    std::fs::create_dir_all(home_dir.as_std_path()).unwrap();

    let staged = [(".local/bin/tool", 0o755), (".config/secret.toml", 0o600)];
    for (rel, mode) in staged {
        let path = attachments_dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap().as_std_path()).unwrap();
        std::fs::write(path.as_std_path(), b"x").unwrap();
        std::fs::set_permissions(path.as_std_path(), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }

    let composition = Composition::try_from(WireComposition {
        version: COMPOSITION_SNAPSHOT_VERSION,
        vars: Vec::new(),
        attachments: staged
            .iter()
            .map(|(rel, _)| WireSessionAttachment {
                attachment: WireResolvedAttachment {
                    // The host path is not read here — the copy
                    // sources from the staged tree, keyed by
                    // destination — but the wire type requires one.
                    host_path: HostAbsPath::try_new(attachments_dir.join(rel)).unwrap(),
                    destination: SandboxRelPath::try_new(*rel).unwrap(),
                },
                source: WireSource::UserLoadout {
                    name: "dev".to_string(),
                },
            })
            .collect(),
        packages: Vec::new(),
        lifecycle_hooks: Vec::new(),
        orientation: Default::default(),
    })
    .expect("an attachment-only composition converts back");

    super::materialize_attachments_into_home(
        &DaemonAbsPath::try_new(attachments_dir.clone()).unwrap(),
        &DaemonAbsPath::try_new(home_dir.clone()).unwrap(),
        &composition,
    )
    .await
    .expect("materializing staged attachments");

    for (rel, mode) in staged {
        let meta = std::fs::metadata(home_dir.join(rel).as_std_path())
            .unwrap_or_else(|e| panic!("`{rel}` should have landed in the home: {e}"));
        assert_eq!(
            meta.permissions().mode() & 0o7777,
            mode,
            "`{rel}` lost its mode on the way into the session home",
        );
    }
}

/// A whole `Server::run` daemon on a real UDS in `dir`, with the socket path clients dial. The
/// in-memory [`TestServer::connect`] discards the connection task's outcome, so the accept loop's
/// connection-level log lines never reach a capture wired to it.
async fn spawn_run_server(
    dir: &tempfile::TempDir,
) -> (
    tokio::task::JoinHandle<Result<(), std::io::Error>>,
    std::path::PathBuf,
) {
    let sock = dir.path().join("minimald.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let run = crate::traced::spawn(crate::server::Server::run(
        crate::server::test_config(dir.path()),
        listener,
        None,
    ));
    (run, sock)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_survives_without_client() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session should be able to launch a headless host");
    assert!(host.is_alive());

    drop(client);

    assert!(host.is_alive(), "the headless shell must keep running");

    let mut fresh = server.connect().await;
    let mut shell = fresh.open_shell(box_id).await;
    await_echo(&mut shell).await;
    assert!(
        host.is_alive(),
        "the later attach must land on the pre-drop host, not a relaunched one",
    );

    assert_eq!(
        record_status(&mut fresh, box_id).await,
        Some(boxes::BoxState::Active),
        "a box that outlived its client is still an Active record",
    );
}

/// A relaunched entrypoint would have an empty screen, so seeing `got:hello` proves the old one
/// never stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abrupt_client_loss_keeps_task() {
    use crate::test_harness::connect_uds;

    let capture = crate::test_harness::captured_log();

    let dir = tempfile::tempdir().unwrap();
    let (run, sock) = spawn_run_server(&dir).await;

    let mut client = connect_uds(&sock).await;
    let box_id = create_session(&mut client).await;

    let mut shell = client.open_shell(box_id).await;
    await_echo(&mut shell).await;

    drop(shell);
    drop(client);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let logged = capture.contents();
        if logged.contains("connection closed by peer") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the daemon must log the abrupt client loss, got: {logged}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let mut fresh = connect_uds(&sock).await;
    let mut shell = fresh.open_shell(box_id).await;
    let flushed = recv_until(&mut shell, "got:hello").await;
    assert!(
        flushed.contains("got:hello"),
        "the later attach must see the same shell's earlier output, got: {flushed:?}"
    );

    shell.data_bytes(b"ping\n".to_vec()).await.unwrap();
    let echoed = recv_until(&mut shell, "got:ping").await;
    assert!(
        echoed.contains("got:ping"),
        "the shell the lost client left running must still answer, got: {echoed:?}"
    );

    assert_eq!(
        record_status(&mut fresh, box_id).await,
        Some(boxes::BoxState::Active),
    );

    use minimald_rpc::{Shutdown, ShutdownRequest};
    let _ = fresh
        .call::<Shutdown>(&ShutdownRequest { force: false })
        .await;
    drop(fresh);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), run).await;
}

/// The stop paths' log lines are asserted absent, not just the outcome, because a silent kill
/// would otherwise pass as a healthy idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_has_no_idle_stop() {
    let server = TestServer::new().await;
    let capture = crate::test_harness::captured_log();

    let mut client = server.connect().await;
    let box_id = create_configured_box(&mut client, "idle-stop-test", "/uwu").await;

    let mut shell = client.open_shell(box_id).await;
    await_echo(&mut shell).await;
    shell.data_bytes(vec![0x1d]).await.unwrap();
    shell.data_bytes(vec![b'd']).await.unwrap();
    let detach_out = collect_to_close(&mut shell).await;
    assert!(
        detach_out.contains("Detaching from session."),
        "expected a detach notice before the channel closed, got: {detach_out:?}"
    );

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let logged = capture.contents();
        let detach_line = logged
            .lines()
            .find(|line| {
                line.contains("binding leaving mainloop") && line.contains("idle-stop-test")
            })
            .map(str::to_string);
        if let Some(line) = detach_line {
            assert!(
                line.contains("Detach"),
                "the binding's exit must be logged as a detach, got: {line}"
            );
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the daemon must log the binding's detach, naming the session, got: {logged}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    drop(client);
    tokio::time::sleep(Duration::from_secs(5)).await;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    assert!(
        handle.get_attrs().await.is_some(),
        "an idle box's entrypoint must still be running"
    );
    assert_eq!(
        record_status(&mut server.connect().await, box_id).await,
        Some(boxes::BoxState::Active),
    );

    // Scoped to lines naming it (by name, or by id for the reap line, which
    // carries no name): under libtest the buffer is shared with neighbours.
    let box_id_str = box_id.to_string();
    let logged: String = capture
        .contents()
        .lines()
        .filter(|line| line.contains("idle-stop-test") || line.contains(&box_id_str))
        .map(|line| format!("{line}\n"))
        .collect();
    for stop_line in [
        "session host killed on request",
        "session process exited; reaped by the host loop",
        "reaped unfinalized session after its connection closed",
    ] {
        assert!(
            !logged.contains(stop_line),
            "an idle box must not be stopped, but the log carries {stop_line:?}:\n{logged}"
        );
    }
}

/// An Ethernet II frame carrying an IPv4 packet to `dst` under `proto`, with `dst_port` where the
/// L4 header has one. Fields [`boxes::core::egress::summarize`] does not read are zeroes.
fn ipv4_frame(proto: u8, dst: [u8; 4], dst_port: u16) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // dst MAC
    f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
    f.extend_from_slice(&0x0800u16.to_be_bytes()); // EtherType: IPv4
    // IPv4 header, IHL = 5 (20 bytes), fragment offset 0.
    f.push(0x45);
    f.push(0x00);
    f.extend_from_slice(&40u16.to_be_bytes()); // total length (unread)
    f.extend_from_slice(&0u16.to_be_bytes()); // identification
    f.extend_from_slice(&0u16.to_be_bytes()); // flags + fragment offset
    f.push(64); // TTL
    f.push(proto);
    f.extend_from_slice(&0u16.to_be_bytes()); // header checksum (unread)
    f.extend_from_slice(&[10, 0, 0, 5]); // src: the box itself
    f.extend_from_slice(&dst);
    // L4 header: enough of one for the port to be readable.
    f.extend_from_slice(&40000u16.to_be_bytes()); // src port
    f.extend_from_slice(&dst_port.to_be_bytes());
    f.extend_from_slice(&[0u8; 12]); // seq/ack (unread)
    f
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_ip_default_deny_all() {
    use boxes::core::egress::{EgressRules, FrameVerdict};
    use minimald_rpc::{CreateSession, CreateSessionRequest};

    // The switch gateway, which is the resolver Minimal owns for a box.
    let resolver = [100, 64, 0, 1];
    let external = [93, 184, 216, 34];
    // The source address `ipv4_frame` writes, so the verdicts below turn on egress alone.
    let lease = [10, 0, 0, 5];

    assert_eq!(
        boxes::EGRESS_DEFAULT_PHASE,
        boxes::EgressDefaultPhase::InForce,
        "this build ships the deny-all default in force (NET-074)",
    );

    let declared = boxes::BoxPolicy::default();
    let effective = super::effective_box_policy(
        &declared,
        boxes::NetworkMode::OwnIp,
        boxes::EgressDefaultPhase::InForce,
        false,
    );
    assert_eq!(
        effective.egress,
        Some(boxes::EgressPolicy::deny_all()),
        "the gate's egress for an absent section is the deny-all section",
    );
    assert_eq!(effective.ingress, None);

    let rules = EgressRules::from_policy(effective.egress.as_ref(), resolver, lease);
    let verdict_on = |proto: u8, dst: [u8; 4], port: u16| {
        boxes::core::egress::verdict(
            &boxes::core::egress::summarize(&ipv4_frame(proto, dst, port)),
            &rules,
        )
    };
    for (proto, name) in [(6u8, "tcp"), (17, "udp"), (1, "icmp")] {
        assert!(
            matches!(verdict_on(proto, external, 443), FrameVerdict::Drop(_)),
            "a deny-all box must not reach an external address over {name}",
        );
    }
    assert!(
        matches!(verdict_on(17, external, 53), FrameVerdict::Drop(_)),
        "the carve-out is keyed to the resolver's address: DNS's port alone \
         admits nothing",
    );
    assert!(
        matches!(verdict_on(17, resolver, 54), FrameVerdict::Drop(_)),
        "the carve-out is keyed to DNS's port: the resolver's address alone \
         admits nothing",
    );
    assert!(
        matches!(verdict_on(17, resolver, 53), FrameVerdict::Admit),
        "a deny-all box must still resolve (NET-079)",
    );

    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    client
        .call::<CreateSession>(&CreateSessionRequest::new(
            "own-ip-bare",
            paths::HostAbsPath::try_new("/uwu").unwrap(),
            boxes::NetworkMode::OwnIp,
            boxes::BoxPolicy::default(),
        ))
        .await
        .unwrap();
    let logged = capture.contents();
    let start_line = logged
        .lines()
        .find(|line| line.contains("session starts") && line.contains("own-ip-bare"))
        .unwrap_or_else(|| panic!("the session start must be logged, got: {logged}"));
    for fact in [
        format!("egress_default_phase={:?}", boxes::EGRESS_DEFAULT_PHASE),
        "deny_all_opt_out=false".to_string(),
        format!(
            "effective_egress={:?}",
            boxes::effective_egress(
                None,
                boxes::NetworkMode::OwnIp,
                boxes::EGRESS_DEFAULT_PHASE,
                false
            )
        ),
    ] {
        assert!(
            start_line.contains(&fact),
            "the start line must name {fact}, got: {start_line}",
        );
    }
}

// ---------------------------------------------------------------------------
// Per-box loopback addresses and the name's finalize-to-destroy lifecycle
// ---------------------------------------------------------------------------

/// The running test's leased port and its lock file. nextest runs each test in a process of its
/// own, so one lease per process is one port per test, whichever thread or spawned task asks. The
/// lock is released when the process exits.
static DECLARED_PORT: std::sync::OnceLock<(u16, std::fs::File)> = std::sync::OnceLock::new();

/// The band sits below the kernel's default ephemeral range (`net.ipv4.ip_local_port_range` starts
/// at 32768), so no other process's `bind(0)` or outbound `connect` is handed one between the lease
/// and the finalize's probe. A host that widens the ephemeral range down into this band loses that
/// guarantee. No fixed port in the tree falls inside the band.
const DECLARED_PORTS: std::ops::Range<u16> = 23_000..24_000;

/// Leases the first port in [`DECLARED_PORTS`] whose lock file this process can lock and that
/// nothing listens on at `127.0.0.1`. The lock files live in a directory of the user's own, and a
/// file that cannot be opened counts as leased. The probe misses a listener bound to a specific
/// `127.0.64.x` address. The port itself stays unbound, because the finalize under test must find it
/// free.
fn lease_declared_port() -> (u16, std::fs::File) {
    let dir = std::env::temp_dir().join(format!("minimald-test-ports-{}", nix::unistd::getuid()));
    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|e| panic!("create the port lease directory {dir:?}: {e}"));
    for port in DECLARED_PORTS {
        let Ok(lock) = std::fs::File::create(dir.join(format!("{port}.lock"))) else {
            continue;
        };
        if lock.try_lock().is_ok()
            && std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_ok()
        {
            return (port, lock);
        }
    }
    panic!("every port in {DECLARED_PORTS:?} is leased, in use, or has no lease file in {dir:?}");
}

/// The host port every own-address box of the running test declares. A finalize refuses a declared
/// port that something else holds at the box's published address, and nextest runs tests side by
/// side on one host, so each test leases its own port. Every box within the test shares it, which
/// the collision tests need.
fn declared_port() -> u16 {
    DECLARED_PORT.get_or_init(lease_declared_port).0
}

/// An own-address session's config: a box that declares one published port —
/// the ingress a publish is made of — under the box `name`.
fn own_ip_box_req(name: &str) -> minimald_rpc::CreateSessionRequest {
    minimald_rpc::CreateSessionRequest::new(
        name,
        paths::HostAbsPath::try_new("/uwu").unwrap(),
        boxes::NetworkMode::OwnIp,
        boxes::BoxPolicy {
            egress: None,
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: declared_port(),
                    internal_port: 80,
                    proto: boxes::IpProto::Tcp,
                }],
                ..Default::default()
            }),
            credentialed_upstream: None,
            quic443: None,
        },
    )
}

/// The same request with the hand a real creator sends: the `box_addresses` row names the box's
/// switch lease and the host loopback address its publishes bind. A request that hands nothing
/// publishes nothing and registers no name.
fn own_ip_handed_box_req(
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
) -> minimald_rpc::CreateSessionRequest {
    let mut request = own_ip_box_req(name);
    request.config.box_addresses = Some(boxes::BoxAddresses {
        switch_address: switch,
        loopback_address: loopback,
    });
    request.config.box_id = Some(HANDED_BOX_ID);
    request
}

/// The box id every handed session in these tests was registered as.
const HANDED_BOX_ID: minimald_rpc::BoxId = minimald_rpc::BoxId::from_bytes([0x42; 16]);

/// The control socket of `server`'s switch, the key a stand-in report door is seeded under. Read
/// before any box exists, so a fixture can seed the door that hands a box its id at the create.
async fn daemon_switch_control(server: &TestServer) -> std::path::PathBuf {
    server
        .state
        .minimal_state_dir()
        .await
        .as_utf8_path()
        .join("gvproxy")
        .join(server.state.daemon_id().await)
        .join("gvproxy-api.sock")
        .into_std_path_buf()
}

/// Finalizes a handed own-address box with its id handed over a stand-in VM host report door at
/// `server`'s switch. The door answers the create's mint with [`HANDED_BOX_ID`] and is unseeded
/// again before the finalize, so the box publishes the way a native-shaped test box does. Returns
/// the box's id, the switch control socket and the door, which a test seeds again to drive its row
/// reads.
async fn finalize_door_handed_own_ip_box(
    server: &TestServer,
    client: &mut TestClient,
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
) -> (
    BoxId,
    std::path::PathBuf,
    std::path::PathBuf,
    (
        tokio::task::JoinHandle<()>,
        tokio::sync::mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>,
        tokio::sync::mpsc::UnboundedSender<minimald_rpc::BoxControlReply>,
    ),
) {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let sock = daemon_switch_control(server).await;
    let door_sock = sock.with_file_name("row-door.sock");
    let (door, mut reads, replies) = fake_report_door(&door_sock).await;
    replies
        .send(minimald_rpc::BoxControlReply::BoxIdMinted {
            minted_box_id: HANDED_BOX_ID,
        })
        .expect("the report door stand-in lives");
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);
    let id = client
        .call::<CreateSession>(&own_ip_handed_box_req(name, switch, loopback))
        .await
        .unwrap()
        .id;
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    assert_eq!(id, HANDED_BOX_ID, "the box takes the VM host daemon's id");
    match reads.recv().await.expect("the report door stand-in lives") {
        minimald_rpc::BoxControlRequest::MintBoxId(ask) => {
            assert_eq!(
                ask.switch_address,
                Some(switch),
                "the create asks for its row's id by its switch address"
            );
            assert!(ask.create_token.is_some(), "the create sends its token");
        }
        other => panic!("expected a mint ask, got {other:?}"),
    }
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    finalize_session(client, id).await;
    (id, sock, door_sock, (door, reads, replies))
}

/// Drives Create → ConfigureLoadout → FinalizeSession for an own-address box and returns its id.
/// No client attaches before the box is finalised and its name registered.
async fn finalize_own_ip_box(client: &mut TestClient, name: &str) -> BoxId {
    let id = create_own_ip_box(client, name).await;
    finalize_session(client, id).await;
    id
}

/// The finalize above, for a box whose creator handed it an address: finalize publishes and
/// registers at exactly it.
async fn finalize_handed_own_ip_box(
    client: &mut TestClient,
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
) -> BoxId {
    let id = create_handed_own_ip_box(client, name, switch, loopback).await;
    finalize_session(client, id).await;
    id
}

/// The FinalizeSession step on its own, for tests that send it from a second connection while the
/// daemon's registration waits on the range verdict. Returns the reply, which carries the
/// collisions a shared-address box yielded. Asks for that list.
async fn finalize_session(
    client: &mut TestClient,
    id: BoxId,
) -> minimald_rpc::FinalizeSessionResponse {
    finalize_session_asking(client, id, true).await
}

/// [`finalize_session`] with the request's
/// `report_shared_port_collisions` flag chosen by the caller — `false` is
/// the request a client that predates the flag sends.
async fn finalize_session_asking(
    client: &mut TestClient,
    id: BoxId,
    report_shared_port_collisions: bool,
) -> minimald_rpc::FinalizeSessionResponse {
    use minimald_rpc::{Errorable, FinalizeSession, FinalizeSessionRequest};
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions,
        })
        .await
    {
        Errorable::Ok(ok) => ok,
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }
}

/// Drives Create → ConfigureLoadout for an own-address box nobody handed an address, leaving the
/// finalize to the caller, so a test can drive it against a landing's timing.
async fn create_own_ip_box(client: &mut TestClient, name: &str) -> BoxId {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let id = client
        .call::<CreateSession>(&own_ip_box_req(name))
        .await
        .unwrap()
        .id;
    crate::test_harness::unwrap_ready(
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

/// [`create_own_ip_box`], for a box whose creator handed it an address.
async fn create_handed_own_ip_box(
    client: &mut TestClient,
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
) -> BoxId {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let id = client
        .call::<CreateSession>(&own_ip_handed_box_req(name, switch, loopback))
        .await
        .unwrap()
        .id;
    crate::test_harness::unwrap_ready(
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

/// Asserts the finalize of a box whose declared port is held fails with the typed refusal, and
/// that the activate cleanup's destroy then removes the box and leaves no record.
#[cfg(target_os = "linux")]
async fn assert_refused_and_cleaned_up(
    client: &mut TestClient,
    id: BoxId,
    expected: minimald_rpc::PortInUseRefusal,
) {
    use minimald_rpc::{
        DestroySession, DestroySessionRequest, Errorable, FinalizeSession, FinalizeSessionRequest,
        ListSessions,
    };
    let reply = client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: true,
        })
        .await;
    match reply {
        Errorable::Err { error } => {
            assert_eq!(
                minimald_rpc::PortInUseRefusal::find_in(&error),
                Some(expected.clone()),
                "the refusal names the port and its holder, got: {error}"
            );
            assert!(
                error.contains(&expected.to_string()),
                "the daemon's text is the refusal's own text, got: {error}"
            );
        }
        Errorable::Ok(ok) => panic!("finalize must fail on a held port, got {ok:?}"),
    }
    // `only_if_unfinalized` is the client's activate cleanup: it removes
    // only a box that never reached `Active`.
    match client
        .call::<DestroySession>(&DestroySessionRequest {
            id,
            only_if_unfinalized: true,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("the activate cleanup's destroy failed: {error}"),
    }
    let listed = client.call::<ListSessions>(&()).await;
    assert!(
        listed.sessions.iter().all(|entry| entry.id != id),
        "a refused activation leaves no record: {:?}",
        listed.sessions
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_refused_when_declared_port_is_held_by_a_host_program() {
    let capture = crate::test_harness::captured_log();
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 77);
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 77);
    let _holder =
        std::net::TcpListener::bind((handed, declared_port())).expect("hold the declared port");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_handed_own_ip_box(&mut client, "taken", switch, handed).await;
    assert_refused_and_cleaned_up(
        &mut client,
        id,
        minimald_rpc::PortInUseRefusal {
            port: declared_port(),
            box_port: 80,
            holder: minimald_rpc::PortHolder::Host,
        },
    )
    .await;
    let logged = capture.contents();
    assert!(
        logged.lines().any(|line| line.contains("host-port-in-use")
            && line.contains(&format!("session={id}"))
            && line.contains(&format!("port={}", declared_port()))
            && line.contains("127.0.64.77")
            && line.contains("holder=host")),
        "one warn line names the session, port, address and holder, got: {logged}"
    );
}

/// A stand-in for a native host's gvproxy at `sock` that binds a real host listener for each expose
/// and drops it at the matching unexpose. A bind the OS refuses is answered as the real forwarder
/// answers it. Every request is recorded as `"<request line>\n<body>"`.
#[cfg(target_os = "linux")]
fn binding_forwarder(
    sock: &std::path::Path,
) -> (
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use tokio::io::AsyncWriteExt;
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent).expect("create the switch state dir");
    }
    let listener = tokio::net::UnixListener::bind(sock).expect("bind the control socket");
    let served = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = served.clone();
    let server = crate::traced::spawn(async move {
        let mut bound: std::collections::HashMap<String, std::net::TcpListener> =
            std::collections::HashMap::new();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let Some(request) = read_control_request(&mut stream).await else {
                continue;
            };
            let local = request
                .split("\"local\":\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or_default()
                .to_string();
            let answer = if request.contains("/services/forwarder/unexpose") {
                bound.remove(&local);
                "200 OK\r\nContent-Length: 0\r\n\r\n".to_string()
            } else if request.contains("/services/forwarder/expose") {
                match std::net::TcpListener::bind(local.as_str()) {
                    Ok(held) => {
                        bound.insert(local, held);
                        "200 OK\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                    Err(e) => {
                        let reason = format!("listen tcp {local}: bind: {e}").to_lowercase();
                        format!(
                            "500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{reason}",
                            reason.len()
                        )
                    }
                }
            } else {
                "200 OK\r\nContent-Length: 0\r\n\r\n".to_string()
            };
            recorded.lock().expect("served lock").push(request);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the answer's fate is not what the stand-in records; the request is"
            )]
            let _ = stream
                .write_all(format!("HTTP/1.1 {answer}").as_bytes())
                .await;
        }
    });
    (server, served)
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_native_activation_binds_declared_forwards_before_the_first_attach() {
    use minimald_rpc::{DestroySession, DestroySessionRequest, Errorable};
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    let mut client = server.connect().await;
    // Nobody hands it a switch address, so the daemon draws.
    let id = create_own_ip_box(&mut client, "early").await;
    let switch = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves")
        .net_switch()
        .await
        .unwrap();
    let sock = {
        let mut switch = switch.lock().await;
        switch.serve_externally();
        switch.control_socket()
    };
    let (forwarder, served) = binding_forwarder(&sock);

    finalize_session(&mut client, id).await;
    let published = manager
        .hostnames()
        .read()
        .expect("registry lock")
        .published_own_address(id)
        .expect("the finalize published the box");
    std::net::TcpStream::connect((published, declared_port()))
        .expect("a program on the host connects to the declared port before any attach");
    {
        let switch = switch.lock().await;
        assert!(
            switch.activation_lease(id).is_some(),
            "the finalize drew the box's lease"
        );
        assert_eq!(switch.attached(), 1, "the drawn lease keeps the switch up");
    }
    let requests = served.lock().expect("served lock").clone();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.contains("/services/forwarder/expose"))
            .count(),
        1,
        "one expose for the one declared port: {requests:?}"
    );
    assert!(
        requests.iter().all(|request| !request.contains("/connect")),
        "no attach reached the switch: {requests:?}"
    );

    match client
        .call::<DestroySession>(&DestroySessionRequest {
            id,
            only_if_unfinalized: false,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("the destroy failed: {error}"),
    }
    let requests = served.lock().expect("served lock").clone();
    assert!(
        requests
            .iter()
            .any(|request| request.contains("/services/forwarder/unexpose")
                && request.contains(&format!("{published}:{}", declared_port()))),
        "the destroy unbinds the forward no attach adopted: {requests:?}"
    );
    assert!(
        std::net::TcpStream::connect((published, declared_port())).is_err(),
        "the declared port is free after the destroy"
    );
    let switch = switch.lock().await;
    assert_eq!(switch.activation_lease(id), None, "the lease went back");
    assert_eq!(switch.attached(), 0, "nothing holds the switch any more");
    drop(switch);
    forwarder.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vm_backed_activation_binds_declared_forwards_before_active() {
    use tokio::io::AsyncWriteExt;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 79);
    let switch_address = std::net::Ipv4Addr::new(100, 64, 128, 79);
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    let sock = daemon_switch_control(&server).await;
    crate::net::policy::seed_vm_host_gate_for_tests(&sock);
    std::fs::create_dir_all(sock.parent().expect("the socket has a dir"))
        .expect("create the switch state dir");
    let listener = tokio::net::UnixListener::bind(&sock).expect("bind the control socket");
    let (exposed_tx, exposed_rx) = tokio::sync::oneshot::channel::<String>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let served = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = served.clone();
    // The stand-in for the VM host's forwarder holds its answer to the first expose until the test
    // has read the record.
    let forwarder = crate::traced::spawn(async move {
        let mut exposed_tx = Some(exposed_tx);
        let mut release_rx = Some(release_rx);
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let Some(request) = read_control_request(&mut stream).await else {
                continue;
            };
            recorded.lock().expect("served lock").push(request.clone());
            if request.contains("/services/forwarder/expose")
                && let (Some(tx), Some(rx)) = (exposed_tx.take(), release_rx.take())
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the test fails on its own when it stops listening"
                )]
                let _ = tx.send(request);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a dropped release answers the expose all the same"
                )]
                let _ = rx.await;
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the answer's fate is not what the stand-in records; the request is"
            )]
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let mut client = server.connect().await;
    let id = create_handed_own_ip_box(&mut client, "vmhost", switch_address, handed).await;

    let finalize = finalize_session(&mut client, id);
    let check = async {
        let expose = tokio::time::timeout(Duration::from_secs(30), exposed_rx)
            .await
            .expect("the finalize binds the declared forward")
            .expect("the stand-in forwarder ran");
        assert!(
            expose.contains(&format!("\"local\":\"{handed}:{}\"", declared_port()))
                && expose.contains(&format!("\"remote\":\"{switch_address}:80\"")),
            "the bind goes from the handed address toward the handed switch address: {expose}"
        );
        assert_eq!(
            read_record(&server, id).await.status,
            boxes::BoxState::Materializing,
            "the box is not active while its declared forward is being bound"
        );
        release_tx
            .send(())
            .expect("the stand-in waits for the release");
    };
    let (_, ()) = tokio::join!(finalize, check);

    assert_eq!(
        read_record(&server, id).await.status,
        boxes::BoxState::Active,
        "the finalize activates the box once the forward is bound"
    );
    let switch = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves")
        .net_switch()
        .await
        .unwrap();
    assert_eq!(
        switch.lock().await.activation_lease(id),
        None,
        "a VM-backed finalize draws no lease of its own"
    );
    let requests = served.lock().expect("served lock").clone();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.contains("/services/forwarder/expose"))
            .count(),
        1,
        "one expose for the one declared port: {requests:?}"
    );
    assert!(
        requests.iter().all(|request| !request.contains("/connect")),
        "no attach reached the switch: {requests:?}"
    );
    crate::net::policy::clear_vm_host_gate_for_tests(&sock);
    forwarder.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_refused_when_declared_port_is_held_by_another_box_at_the_fallback() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let mut client = server.connect().await;
    let first = create_handed_own_ip_box(
        &mut client,
        "first",
        std::net::Ipv4Addr::new(100, 64, 128, 78),
        std::net::Ipv4Addr::new(127, 0, 64, 78),
    )
    .await;
    finalize_session(&mut client, first).await;
    let second = create_handed_own_ip_box(
        &mut client,
        "second",
        std::net::Ipv4Addr::new(100, 64, 128, 79),
        std::net::Ipv4Addr::new(127, 0, 64, 79),
    )
    .await;
    let registry = manager.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(first),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "the first box publishes at the fallback"
    );
    assert_refused_and_cleaned_up(
        &mut client,
        second,
        minimald_rpc::PortInUseRefusal {
            port: declared_port(),
            box_port: 80,
            holder: minimald_rpc::PortHolder::Box("first".to_string()),
        },
    )
    .await;
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .own_port_holder(std::net::Ipv4Addr::LOCALHOST, declared_port())
            .map(|(holder, _)| holder),
        Some(first),
        "the first box keeps the port"
    );
    let logged = capture.contents();
    assert!(
        logged.lines().any(|line| line.contains("host-port-in-use")
            && line.contains(&format!("session={second}"))
            && line.contains("holder=box:first")),
        "the warn line names the holding box, got: {logged}"
    );
}

/// Under a pending verdict the second box yields the port instead of being refused, because a
/// present landing moves both boxes to their own addresses.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_refused_when_declared_port_is_held_reported_when_the_verdict_lands_absent() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    // The bound is shrunk so both finalizes publish at the interim.
    manager.reset_hand_verdict_deadline(100);
    let mut client = server.connect().await;
    let first = finalize_handed_own_ip_box(
        &mut client,
        "first",
        std::net::Ipv4Addr::new(100, 64, 128, 81),
        std::net::Ipv4Addr::new(127, 0, 64, 81),
    )
    .await;
    let second = create_handed_own_ip_box(
        &mut client,
        "second",
        std::net::Ipv4Addr::new(100, 64, 128, 82),
        std::net::Ipv4Addr::new(127, 0, 64, 82),
    )
    .await;
    let finalized = finalize_session(&mut client, second).await;
    assert!(
        finalized
            .shared_port_collisions
            .iter()
            .any(|collision| collision.port == declared_port()
                && collision.held_by.starts_with("first")),
        "under the pending verdict the second box yields the port: {finalized:?}"
    );
    let registry = manager.hostnames();
    for id in [first, second] {
        assert_eq!(
            registry
                .read()
                .expect("registry lock")
                .published_own_address(id),
            Some(std::net::Ipv4Addr::LOCALHOST),
            "both boxes stand at the interim while the verdict walks"
        );
    }
    let reported = |logged: &str, id: BoxId| {
        logged.lines().any(|line| {
            line.contains("host-port-in-use")
                && line.contains("127.0.0.1 fallback")
                && line.contains(&format!("session={id}"))
        })
    };
    assert!(
        !reported(&capture.contents(), second),
        "nothing is reported while the verdict is pending"
    );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !reported(&capture.contents(), second) && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let logged = capture.contents();
    assert!(
        logged.lines().any(|line| line.contains("host-port-in-use")
            && line.contains("127.0.0.1 fallback")
            && line.contains(&format!("session={second}"))
            && line.contains(&format!("port={}", declared_port()))
            && line.contains("address=127.0.0.1")
            && line.contains("holder=box:first")),
        "the absent landing reports the held port, the address and the holder, got: {logged}"
    );
    assert!(
        !reported(&logged, first),
        "the box that holds the port is not reported: {logged}"
    );
}

/// Waits until a registration is parked on the range verdict, so the landing a test makes next
/// answers a waiter and not a registration that has not begun to wait.
#[cfg(target_os = "linux")]
async fn await_verdict_waiter(manager: &crate::box_manager::BoxManagerHandle) {
    for _ in 0..12_000 {
        if manager.verdict_waiters() >= 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("no registration began to wait on the range verdict");
}

/// The A answer a live box's name carries, and the session that owns it —
/// `None` when the name is absent (NXDOMAIN).
async fn zone_answer_for(server: &TestServer, name: &str) -> Option<(String, std::net::Ipv4Addr)> {
    let registry = server.state.box_manager().await.hostnames();
    match registry
        .read()
        .expect("registry lock")
        .zone_entry(name, &[])
    {
        crate::net::dns::ZoneEntry::Held { owner, address } => Some((
            owner,
            address.expect("a live box's name answers with an A record"),
        )),
        crate::net::dns::ZoneEntry::Absent => None,
    }
}

/// Whether `addr` falls inside the reserved local range a published box's own address is leased
/// from, read from the allocator's definition rather than restated as literals.
fn in_reserved_local_range(addr: std::net::Ipv4Addr) -> bool {
    let (network, prefix) = boxes::core::loopback::RESERVED_LOCAL_RANGE;
    let mask = u32::MAX << (32 - u32::from(prefix));
    u32::from(network) & mask == u32::from(addr) & mask
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn name_registered_at_finalize() {
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 9);
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    // The installed box-name service, stood in for: the finalize returns
    // only once it answers the name.
    let stand_in =
        crate::net::answerer::stand_in::InstalledStandIn::start(server.state.clone()).await;
    let mut client = server.connect().await;
    let id = finalize_handed_own_ip_box(&mut client, "web", switch, handed).await;
    assert_eq!(
        stand_in.service.answer("web.min.internal"),
        Some(Some(handed)),
        "the name answers at the installed answerer the moment the finalize returns"
    );

    let (owner, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name is held at finalize");
    assert_eq!(owner, "web", "the session owns its box name");
    assert_eq!(
        address, handed,
        "the name answers at the address the creator handed, exactly"
    );
    assert!(
        in_reserved_local_range(address),
        "the handed address comes from the reserved local range, got {address}"
    );

    let registry = server.state.box_manager().await.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(id),
        Some(address),
        "the address the name answers at is the one the finalize published"
    );

    let logged = capture.contents();
    let registered_line = logged
        .lines()
        .find(|line| {
            line.contains("registered PTask hostname") && line.contains(&format!("session_id={id}"))
        })
        .unwrap_or_else(|| panic!("the registration must be logged, got: {logged}"));
    assert!(
        registered_line.contains(&format!("ip={address}")),
        "the registration line names the handed address, got: {registered_line}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_box_nobody_handed_an_address_publishes_at_the_answerers_grant() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = finalize_own_ip_box(&mut client, "web").await;

    let (owner, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("a box nobody handed an address publishes at the grant");
    assert_eq!(owner, "web", "the session owns its box name");
    assert_eq!(
        address,
        boxes::core::loopback::POOL_FIRST,
        "an empty record's first grant is the pool's first address, got {address}"
    );
    assert!(
        in_reserved_local_range(address),
        "the granted address comes from the reserved local range, got {address}"
    );

    let registry = server.state.box_manager().await.hostnames();
    let routes = registry.read().expect("registry lock");
    assert_eq!(
        routes.published_own_address(id),
        Some(address),
        "the publish the attach path binds forwards at is the grant"
    );
    let route = routes
        .resolve("web.min.internal")
        .expect("the name routes at the grant");
    assert_eq!(
        route.address(),
        address,
        "the route a proxy follows answers at the granted address, exactly"
    );

    let logged = capture.contents();
    let lease_line = logged
        .lines()
        .find(|line| {
            line.contains("action=\"loopback-lease\"") && line.contains(&format!("session_id={id}"))
        })
        .unwrap_or_else(|| panic!("the lease must be logged, got: {logged}"));
    assert!(
        lease_line.contains(&format!("ip={address}")),
        "the lease line names the address it granted, got: {lease_line}"
    );
}

/// The range lands after the daemon-start walk found it absent, as on a microVM daemon once
/// `min finalize-install` ran. A stand-in walk replaces the host forwarder's binds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_box_gets_own_loopback_address() {
    let alpha_handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let beta_handed = std::net::Ipv4Addr::new(127, 0, 64, 10);
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.install_range_walk_standin(|| {
        let hosts = ::switch::loopback::range_hosts().count();
        crate::net::loopback::RangeProbe {
            bound: hosts,
            probed: hosts,
            first_failure: None,
        }
    });
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let mut client = server.connect().await;
    let alpha = finalize_handed_own_ip_box(
        &mut client,
        "alpha",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        alpha_handed,
    )
    .await;
    let beta = finalize_handed_own_ip_box(
        &mut client,
        "beta",
        std::net::Ipv4Addr::new(100, 64, 128, 10),
        beta_handed,
    )
    .await;

    let (_, alpha_address) = zone_answer_for(&server, "alpha.min.internal")
        .await
        .expect("alpha's name is held");
    let (_, beta_address) = zone_answer_for(&server, "beta.min.internal")
        .await
        .expect("beta's name is held");
    assert_ne!(
        alpha_address, beta_address,
        "two live boxes on one daemon must never share a loopback address"
    );
    for (name, address) in [("alpha", alpha_address), ("beta", beta_address)] {
        assert!(
            in_reserved_local_range(address),
            "{name}'s address comes from the reserved local range, got {address}"
        );
    }

    let registry = server.state.box_manager().await.hostnames();
    let routes = registry.read().expect("registry lock");
    for (name, id, handed, address) in [
        ("alpha", alpha, alpha_handed, alpha_address),
        ("beta", beta, beta_handed, beta_address),
    ] {
        assert_eq!(
            routes.published_own_address(id),
            Some(handed),
            "{name}'s forwards bind at the address it was handed, after the range landed"
        );
        assert_eq!(address, handed, "{name}'s name answers at its own address");
    }
    for (name, address) in [("alpha", alpha_address), ("beta", beta_address)] {
        let route = routes
            .resolve(&format!("{name}.min.internal"))
            .unwrap_or_else(|| panic!("{name}'s name routes"));
        assert_eq!(
            route.upstream(declared_port()),
            Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(address),
                declared_port()
            )),
            "{name}'s own port number is published at its own address, not translated"
        );
        assert_eq!(
            route.upstream(9000),
            None,
            "a port outside {name}'s declaration routes nowhere"
        );
    }
}

/// The stand-in for a second state root's publish is a live listener at an address this daemon's
/// record never names, bound after the daemon has started, so the report that names it can only be
/// the box's. No `EADDRINUSE` reports this collision, because it is on the address and not a
/// port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_start_reports_a_publish_no_grant_names() {
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    // Inside the reserved slice but not named by this daemon's empty record: a second root's
    // publish as the kernel's socket table sees it.
    let foreign = boxes::core::loopback::POOL_LAST;
    let _listener = std::net::TcpListener::bind((foreign, 0))
        .unwrap_or_else(|error| panic!("the unrecorded address binds: {error}"));

    // The daemon-start report ran at `TestServer::new`, before the bind, so a line naming the
    // address after this point is the session-start report's.
    let before_finalize = capture.contents().len();
    let _web = finalize_handed_own_ip_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        handed,
    )
    .await;
    let logged = &capture.contents()[before_finalize..];
    assert!(
        logged.lines().any(|line| {
            line.contains("loopback-publish-collision") && line.contains(&format!("ip={foreign}"))
        }),
        "a session start must report the live publish no record names: {logged}"
    );

    let (_, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the box's name answers at its own address");
    assert_eq!(
        address, handed,
        "the collision report costs the box nothing: its hand stands"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn name_answers_without_attached_client() {
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let _id = finalize_handed_own_ip_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        handed,
    )
    .await;

    let (_, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name answers with no client");

    let registry = server.state.box_manager().await.hostnames();
    let route = registry
        .read()
        .expect("registry lock")
        .resolve(&format!("web.min.internal:{}", declared_port()))
        .expect("the name routes with no client attached");
    assert_eq!(
        route.upstream(declared_port()),
        Some(std::net::SocketAddr::new(
            std::net::IpAddr::V4(address),
            declared_port()
        )),
        "a request for the box's declared port is forwarded to the box's own address"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroyed_box_name_is_nxdomain() {
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let server = TestServer::new().await;
    // The installed box-name service, stood in for: the destroy returns
    // only once it no longer answers the name.
    let stand_in =
        crate::net::answerer::stand_in::InstalledStandIn::start(server.state.clone()).await;
    let mut client = server.connect().await;
    let id = finalize_handed_own_ip_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        handed,
    )
    .await;
    let (_, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name answers while the box lives");
    assert_eq!(
        address, handed,
        "the box's name answers at the hand while it lives"
    );
    assert_eq!(
        stand_in.service.answer("web.min.internal"),
        Some(Some(handed)),
        "the installed answerer answers the name while the box lives"
    );

    use minimald_rpc::{DestroySession, DestroySessionRequest, Errorable};
    match client
        .call::<DestroySession>(&DestroySessionRequest {
            id,
            only_if_unfinalized: false,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("DestroySession failed: {error}"),
    }
    assert_eq!(
        stand_in.service.answer("web.min.internal"),
        None,
        "the name is NXDOMAIN at the installed answerer the moment the destroy returns"
    );

    assert_eq!(
        zone_answer_for(&server, "web.min.internal").await,
        None,
        "a destroyed box's name must answer NXDOMAIN"
    );
    let registry = server.state.box_manager().await.hostnames();
    let routes = registry.read().expect("registry lock");
    assert_eq!(
        routes.resolve("web.min.internal"),
        None,
        "and nothing routes to a destroyed box"
    );
    assert_eq!(
        routes.published_own_address(id),
        None,
        "the publish is withdrawn with the name: no later session, and no \
         later name, answers at the destroyed box's address"
    );
}

/// Drives Create → ConfigureLoadout for an own-address box with a declared ingress, a handed
/// address and `hook` in its composition, leaving the finalize to the caller.
#[cfg(target_os = "linux")]
async fn create_handed_own_ip_box_with_hook(
    client: &mut TestClient,
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
    hook: boxes::wire::primitives::WireLifecycleHook,
) -> BoxId {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let id = client
        .call::<CreateSession>(&own_ip_handed_box_req(name, switch, loopback))
        .await
        .unwrap()
        .id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: contribution_with_hook(hook),
            })
            .await
            .unwrap(),
    );
    id
}

/// Finalize launches the box to run the activate hook, and that launch is the box's first attach,
/// which fails with "no published address handed" when none is published. So finalize publishes the
/// address and registers the name before the hook launch.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_activate_hook_launch_finds_the_box_s_address_already_published() {
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 21);
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_handed_own_ip_box_with_hook(
        &mut client,
        "hooked-web",
        std::net::Ipv4Addr::new(100, 64, 128, 21),
        handed,
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(marker_body(&marker))),
            ..Default::default()
        },
    )
    .await;
    assert!(
        super::launch_publish_seam::observed(id).is_empty(),
        "nothing launches the box before its finalize"
    );

    finalize_session(&mut client, id).await;

    assert!(marker.exists(), "on_activate did not run");
    assert_eq!(
        super::launch_publish_seam::observed(id).first().copied(),
        Some(Some(handed)),
        "the activate hook's launch — the box's first attach — must find the \
         hand already published, or the attach of a box that declared \
         ingress fails with \"no published address handed\""
    );
    assert_eq!(
        record_status(&mut client, id).await,
        Some(boxes::BoxState::Active),
        "a box with ingress and an activate hook activates"
    );
    let (owner, address) = zone_answer_for(&server, "hooked-web.min.internal")
        .await
        .expect("the name is held from finalize");
    assert_eq!(owner, "hooked-web");
    assert_eq!(address, handed, "the name answers at the hand, exactly");
}

/// A box whose host loop ends loses its host-side row, and only the box's creator resumes it.
/// Re-minting a host would re-attach rowless, and the host gate silently drops frames from an
/// unregistered source, so the attach is refused with `BoxHostRowEnded` and no second host launches.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_box_holding_a_host_row_refuses_remint_after_its_host_loop_ends() {
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 23);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    // Runs until stopped, so the shell's exit leaves the box running. Only an `until_complete`
    // box ends with its shell.
    let id = create_box_from(
        &mut client,
        until_stopped(own_ip_handed_box_req(
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 23),
            handed,
        )),
        Default::default(),
        true,
    )
    .await;

    let mut channel = client.open_shell(id).await;
    await_echo(&mut channel).await;
    assert_eq!(
        super::launch_publish_seam::observed(id).len(),
        1,
        "the first attach is the box's one and only launch so far"
    );

    keep_exit(&mut channel).await;

    let mut second = client.open_shell(id).await;
    let refusal = collect_to_close(&mut second).await;
    assert!(
        refusal.contains("Cannot attach to the box:"),
        "the refusal must be surfaced as an attach error; got: {refusal:?}"
    );
    assert!(
        refusal.contains("the VM host released this box's network addresses"),
        "the refusal must name the host-row cause; got: {refusal:?}"
    );
    assert!(
        refusal.contains("Run the same command again to ask for them back"),
        "the refusal names the re-run that asks for the row back; got: {refusal:?}"
    );
    assert_eq!(
        super::launch_publish_seam::observed(id).len(),
        1,
        "no second host may be minted for a box whose host row was withdrawn"
    );
}

/// Asserts that an attach to `id` is refused with the typed
/// `BoxHostRowEnded` refusal, surfaced on the channel before it closes.
async fn assert_attach_refused_rowless(client: &mut TestClient, id: BoxId) {
    let mut channel = client.open_shell(id).await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("Cannot attach to the box:")
            && refusal.contains("the VM host released this box's network addresses"),
        "the attach must be refused for the ended host-side row; got: {refusal:?}"
    );
}

/// A registered box's shell exits with the files kept and its `on_detach` hook still runs on a host
/// the actor launches over the dead one. That hook host is not the launch that bound the box's
/// host-side row, so the next attach is refused.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detach_hook_host_of_a_registered_box_is_refused_to_the_next_attach() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("detached");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_box_from(
        &mut client,
        until_stopped(own_ip_handed_box_req(
            "hooked-detach",
            std::net::Ipv4Addr::new(100, 64, 128, 24),
            std::net::Ipv4Addr::new(127, 0, 64, 24),
        )),
        contribution_with_hook(boxes::wire::primitives::WireLifecycleHook {
            on_detach: Some(inline(marker_body(&marker))),
            ..Default::default()
        }),
        false,
    )
    .await;
    finalize_session(&mut client, id).await;

    let mut channel = client.open_shell(id).await;
    await_echo(&mut channel).await;
    keep_exit(&mut channel).await;
    assert!(
        await_marker(&marker).await,
        "the detach hook runs even though the box's row has ended"
    );
    soon(|| super::launch_publish_seam::observed(id).len() == 2).await;

    assert_attach_refused_rowless(&mut client, id).await;
    assert_eq!(
        super::launch_publish_seam::observed(id).len(),
        2,
        "the refused attach launches nothing"
    );
}

/// The exec path's half: a registered box whose host is gone is not
/// relaunched by `ensure_host` — the relaunch would run rowless.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_host_refuses_a_registered_box_whose_host_ended() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = finalize_handed_own_ip_box(
        &mut client,
        "exec-rowless",
        std::net::Ipv4Addr::new(100, 64, 128, 25),
        std::net::Ipv4Addr::new(127, 0, 64, 25),
    )
    .await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box's first launch binds its row");
    let again = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the live binding host is reused");
    assert!(again.same_host(&host), "the binding host is the one reused");

    host.kill(false).await.expect("the box's host ends");
    soon(|| !host.is_alive()).await;
    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::BoxHostRowEnded) => {}
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a registered box was relaunched rowless"),
    }
}

/// The VM host daemon withdraws a box's row only after a grace and the box's creator may resume a
/// withdrawn one, so a registered box whose host ended is relaunched while the host says its row
/// stands, read over the report door, and refused once it does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_host_relaunches_a_registered_box_while_its_host_row_stands() {
    let switch_address = std::net::Ipv4Addr::new(100, 64, 128, 28);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (id, sock, door_sock, (door, mut reads, replies)) = finalize_door_handed_own_ip_box(
        &server,
        &mut client,
        "exec-resumed",
        switch_address,
        std::net::Ipv4Addr::new(127, 0, 64, 28),
    )
    .await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box's first launch binds its row");
    assert_eq!(
        sock,
        handle
            .net_switch()
            .await
            .unwrap()
            .lock()
            .await
            .control_socket(),
        "the door was seeded at the box's switch"
    );
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);

    host.kill(false).await.expect("the box's host ends");
    soon(|| !host.is_alive()).await;
    // Once before the relaunch, and again once its host is up.
    for _ in 0..2 {
        replies
            .send(minimald_rpc::BoxControlReply::RowStanding {
                switch_address,
                row_standing: true,
            })
            .expect("the report door stand-in lives");
    }
    let relaunched = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a box whose host row stands is relaunched");
    assert!(
        !relaunched.same_host(&host),
        "a fresh host, not the ended one"
    );
    let read = tokio::time::timeout(Duration::from_secs(5), reads.recv())
        .await
        .expect("the relaunch asked the VM host daemon first")
        .expect("the report door stand-in lives");
    assert_eq!(
        read,
        minimald_rpc::BoxControlRequest::RowStanding(minimald_rpc::RowStandingRequest {
            switch_address,
            box_id: Some(HANDED_BOX_ID),
            build_row_of: None,
        }),
        "the read names the row's own key and the box's id, nothing else"
    );

    relaunched
        .kill(false)
        .await
        .expect("the relaunched host ends");
    soon(|| !relaunched.is_alive()).await;
    replies
        .send(minimald_rpc::BoxControlReply::RowStanding {
            switch_address,
            row_standing: false,
        })
        .expect("the report door stand-in lives");
    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::BoxHostRowEnded) => {}
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a box the host holds no row for was relaunched rowless"),
    }
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    door.abort();
}

/// The row-standing read is not a reservation. A row withdrawn between the read that confirmed it
/// and the relaunch's host coming up is read again before the slot is marked, so the relaunch is
/// refused, its host ended, and the slot is left unmarked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_host_refuses_a_relaunch_whose_row_ended_while_it_launched() {
    let switch_address = std::net::Ipv4Addr::new(100, 64, 128, 31);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (id, sock, door_sock, (door, mut reads, replies)) = finalize_door_handed_own_ip_box(
        &server,
        &mut client,
        "exec-row-expired",
        switch_address,
        std::net::Ipv4Addr::new(127, 0, 64, 31),
    )
    .await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box's first launch binds its row");
    assert_eq!(
        sock,
        handle
            .net_switch()
            .await
            .unwrap()
            .lock()
            .await
            .control_socket(),
        "the door was seeded at the box's switch"
    );
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);

    host.kill(false).await.expect("the box's host ends");
    soon(|| !host.is_alive()).await;
    // Standing when the relaunch asks first; withdrawn by the time its
    // host is up.
    for row_standing in [true, false] {
        replies
            .send(minimald_rpc::BoxControlReply::RowStanding {
                switch_address,
                row_standing,
            })
            .expect("the report door stand-in lives");
    }
    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::BoxHostRowEnded) => {}
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a relaunch whose row ended while it launched was kept rowless"),
    }
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(5), reads.recv())
            .await
            .expect("the relaunch read the row before and after its launch")
            .expect("the report door stand-in lives");
    }

    replies
        .send(minimald_rpc::BoxControlReply::RowStanding {
            switch_address,
            row_standing: false,
        })
        .expect("the report door stand-in lives");
    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::BoxHostRowEnded) => {}
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("the refused relaunch's host was reused as holding a row"),
    }
    tokio::time::timeout(Duration::from_secs(5), reads.recv())
        .await
        .expect("the next exec asked the VM host daemon again")
        .expect("the report door stand-in lives");
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    door.abort();
}

/// A registered box whose record names no box id cannot be told from another box the host handed
/// its address, so its ended host is not relaunched and the row read is never asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_host_refuses_a_registered_box_whose_record_names_no_box_id() {
    let switch_address = std::net::Ipv4Addr::new(100, 64, 128, 30);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let mut request = own_ip_handed_box_req(
        "exec-unnamed-id",
        switch_address,
        std::net::Ipv4Addr::new(127, 0, 64, 30),
    );
    request.config.box_id = None;
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let id = client.call::<CreateSession>(&request).await.unwrap().id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    finalize_session(&mut client, id).await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box's first launch binds its row");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let door_sock = sock.with_file_name("row-door.sock");
    let (door, mut reads, replies) = fake_report_door(&door_sock).await;
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);

    host.kill(false).await.expect("the box's host ends");
    soon(|| !host.is_alive()).await;
    replies
        .send(minimald_rpc::BoxControlReply::RowStanding {
            switch_address,
            row_standing: true,
        })
        .expect("the report door stand-in lives");
    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::BoxHostRowEnded) => {}
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a box with no id was relaunched on an address-only read"),
    }
    assert!(
        reads.try_recv().is_err(),
        "no row read was asked without a box id"
    );
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    door.abort();
}

/// A relaunch the VM host daemon confirmed a standing row for rejoins that row, so the slot marks
/// its host as holding it. A later exec reuses that live host without asking again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_host_reuses_a_relaunched_host_without_the_report_door() {
    let switch_address = std::net::Ipv4Addr::new(100, 64, 128, 29);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (id, sock, door_sock, (door, _reads, replies)) = finalize_door_handed_own_ip_box(
        &server,
        &mut client,
        "exec-rejoined",
        switch_address,
        std::net::Ipv4Addr::new(127, 0, 64, 29),
    )
    .await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box's first launch binds its row");
    assert_eq!(
        sock,
        handle
            .net_switch()
            .await
            .unwrap()
            .lock()
            .await
            .control_socket(),
        "the door was seeded at the box's switch"
    );
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);

    host.kill(false).await.expect("the box's host ends");
    soon(|| !host.is_alive()).await;
    for _ in 0..2 {
        replies
            .send(minimald_rpc::BoxControlReply::RowStanding {
                switch_address,
                row_standing: true,
            })
            .expect("the report door stand-in lives");
    }
    let relaunched = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a box whose host row stands is relaunched");

    // The report door goes away: a read now answers nothing, which reads
    // as no row. The live relaunched host holds its row all the same.
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    door.abort();
    let again = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the live relaunched host is reused without a read");
    assert!(
        again.same_host(&relaunched),
        "the relaunched host is the one reused"
    );
}

/// The record remembers that a launch bound this box's row, so a restarted actor with no host in
/// its slot refuses the attach instead of minting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_registered_box_whose_row_was_bound_refuses_the_attach() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = finalize_handed_own_ip_box(
        &mut client,
        "restart-rowless",
        std::net::Ipv4Addr::new(100, 64, 128, 26),
        std::net::Ipv4Addr::new(127, 0, 64, 26),
    )
    .await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box's first launch binds its row");

    handle.stop().await;
    manager.evict(id).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves after the restart");
    let record = handle.record().await.expect("the record reads back");
    assert_eq!(record.status, boxes::BoxState::Active);
    assert!(record.host_row_bound, "the binding survives the restart");

    assert_attach_refused_rowless(&mut client, id).await;
    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::BoxHostRowEnded) => {}
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a restarted registered box was launched rowless"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_box_never_launched_mints_and_binds_its_row() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = finalize_handed_own_ip_box(
        &mut client,
        "first-launch",
        std::net::Ipv4Addr::new(100, 64, 128, 27),
        std::net::Ipv4Addr::new(127, 0, 64, 27),
    )
    .await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let record = handle.record().await.expect("the record reads back");
    assert!(record.box_addresses.is_some(), "the box is registered");
    assert!(!record.host_row_bound, "no launch has bound the row yet");

    let mut channel = client.open_shell(id).await;
    await_echo(&mut channel).await;
    assert!(
        handle
            .record()
            .await
            .expect("the record reads back")
            .host_row_bound,
        "the first launch binds the row"
    );

    drop(channel);
    handle.stop().await;
    manager.evict(id).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves after the restart");
    assert!(
        handle
            .record()
            .await
            .expect("the record reads back")
            .host_row_bound,
        "the binding is on the on-disk record"
    );
}

/// The publish precedes the activate hooks, so a hook that fails leaves it standing on the
/// unpromoted record, and the destroy of the client's activate cleanup withdraws it with the name.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_activate_hook_s_publish_is_withdrawn_by_the_destroy() {
    use minimald_rpc::{Errorable, FinalizeSession, FinalizeSessionRequest};

    let handed = std::net::Ipv4Addr::new(127, 0, 64, 22);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_handed_own_ip_box_with_hook(
        &mut client,
        "hooked-fails",
        std::net::Ipv4Addr::new(100, 64, 128, 22),
        handed,
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline("exit 3".to_string())),
            ..Default::default()
        },
    )
    .await;
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Err { .. } => {}
        Errorable::Ok(_) => panic!("finalize should have failed on the activate hook"),
    }
    assert_ne!(
        record_status(&mut client, id).await,
        Some(boxes::BoxState::Active),
        "a box whose activate hook failed is not promoted"
    );

    destroy_session(&mut client, id).await;

    assert_eq!(
        zone_answer_for(&server, "hooked-fails.min.internal").await,
        None,
        "the failed activation's name is gone after the destroy"
    );
    let registry = server.state.box_manager().await.hostnames();
    let routes = registry.read().expect("registry lock");
    assert_eq!(routes.resolve("hooked-fails.min.internal"), None);
    assert_eq!(
        routes.published_own_address(id),
        None,
        "the failed activation's publish is withdrawn by the destroy"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_shared_address_box_is_nodata_through_actor() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    // The NODATA gate in zone_answer requires the box's address to equal the node's address, which
    // after the verdict lands is the granted address from the loopback lease book.
    let shared = manager
        .hostnames()
        .read()
        .expect("registry lock")
        .node_address();
    let id = finalize_handed_own_ip_box(
        &mut client,
        "sharedbox",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        shared,
    )
    .await;

    let (_, address) = zone_answer_for(&server, "sharedbox.min.internal")
        .await
        .expect("the name answers while the box runs");
    assert_eq!(
        address, shared,
        "the box's name answers at the shared address while it runs"
    );

    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves while it runs");
    handle.stop().await;

    let registry = server.state.box_manager().await.hostnames();
    let entry = registry
        .read()
        .expect("registry lock")
        .zone_entry("sharedbox.min.internal", &[]);
    assert_eq!(
        entry,
        crate::net::dns::ZoneEntry::Held {
            owner: "sharedbox".to_string(),
            address: None,
        },
        "a stopped shared-address box answers NODATA, not NXDOMAIN"
    );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .resolve("sharedbox.min.internal"),
        None,
        "the proxy must not forward a stopped shared-address box to the node"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_shared_address_box_resumes_at_its_address_through_actor() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let shared = manager
        .hostnames()
        .read()
        .expect("registry lock")
        .node_address();
    let id = finalize_handed_own_ip_box(
        &mut client,
        "resumebox",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        shared,
    )
    .await;

    let (_, address) = zone_answer_for(&server, "resumebox.min.internal")
        .await
        .expect("the name answers while the box runs");
    assert_eq!(
        address, shared,
        "the box's name answers at the shared address while it runs"
    );

    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves while it runs");
    handle.stop().await;

    let registry = server.state.box_manager().await.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .zone_entry("resumebox.min.internal", &[]),
        crate::net::dns::ZoneEntry::Held {
            owner: "resumebox".to_string(),
            address: None,
        },
        "a stopped shared-address box answers NODATA, not NXDOMAIN"
    );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .resolve("resumebox.min.internal"),
        None,
        "the proxy must not forward a stopped shared-address box to the node"
    );

    manager.evict(id).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves after eviction");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session should be able to launch a host");

    // The host's `mainloop` marks the name running on its own spawned task,
    // so poll the zone until the marker is cleared rather than racing it.
    let (owner, resumed) = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let registry = server.state.box_manager().await.hostnames();
            if let crate::net::dns::ZoneEntry::Held {
                owner,
                address: Some(address),
            } = registry
                .read()
                .expect("registry lock")
                .zone_entry("resumebox.min.internal", &[])
            {
                return (owner, address);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the name answers again after the host starts");
    assert_eq!(
        owner, "resumebox",
        "the session owns its box name across the resume"
    );
    assert_eq!(
        resumed, shared,
        "the resumed box answers at the address it held before the stop"
    );
    assert!(
        server
            .state
            .box_manager()
            .await
            .hostnames()
            .read()
            .expect("registry lock")
            .resolve("resumebox.min.internal")
            .is_some(),
        "the proxy routes to the resumed box again"
    );
}

/// A Stop whose box record cannot be read still marks the box's name stopped. The marker is
/// keyed by the session id the actor holds without the record.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_with_unreadable_record_still_marks_name_stopped() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let shared = manager
        .hostnames()
        .read()
        .expect("registry lock")
        .node_address();
    let id = finalize_handed_own_ip_box(
        &mut client,
        "unreadbox",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        shared,
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves while it runs");

    // Make the record unreadable: the store reads `record.json` from disk on
    // every get, so garbage there turns the Stop arm's read into an `Err`.
    let sessions_dir = server
        .state
        .minimal_state_dir()
        .await
        .as_utf8_path()
        .as_std_path()
        .join("sessions");
    let mut corrupted = 0;
    for entry in std::fs::read_dir(&sessions_dir).expect("the sessions dir exists") {
        let record = entry.unwrap().path().join("record.json");
        if record.is_file() {
            std::fs::write(&record, b"not json").expect("overwrite the record");
            corrupted += 1;
        }
    }
    assert_eq!(corrupted, 1, "exactly the one box's record is corrupted");

    handle.stop().await;

    let registry = server.state.box_manager().await.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .zone_entry("unreadbox.min.internal", &[]),
        crate::net::dns::ZoneEntry::Held {
            owner: "unreadbox".to_string(),
            address: None,
        },
        "an unreadable record still leaves the stopped box answering NODATA"
    );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .resolve("unreadbox.min.internal"),
        None,
        "the proxy must not forward a stopped box whose record is unreadable"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_daemon_re_derives_the_box_s_address_from_the_answerer() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest};

    let alpha_handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let beta_handed = std::net::Ipv4Addr::new(127, 0, 64, 10);
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let alpha = finalize_handed_own_ip_box(
        &mut client,
        "alpha",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        alpha_handed,
    )
    .await;
    let beta = finalize_handed_own_ip_box(
        &mut client,
        "beta",
        std::net::Ipv4Addr::new(100, 64, 128, 10),
        beta_handed,
    )
    .await;
    let (_, alpha_address) = zone_answer_for(&server, "alpha.min.internal")
        .await
        .expect("alpha's name answers at the first daemon");
    let (_, beta_address) = zone_answer_for(&server, "beta.min.internal")
        .await
        .expect("beta's name answers at the first daemon");
    assert_eq!(
        alpha_address, alpha_handed,
        "the first box publishes at the address it was handed"
    );
    assert_eq!(
        beta_address, beta_handed,
        "the second box publishes at its own hand, not the first box's"
    );

    // Shutdown stops every box and keeps records and publishes, then a second server boots on
    // the same state root.
    server
        .state
        .box_manager()
        .await
        .shutdown(true)
        .await
        .expect("a forced shutdown has nothing left to refuse it");
    let stopped = capture.contents();
    // Scoped by box name: the capture buffer is process-wide, and under libtest every test in
    // the binary shares it.
    assert!(
        !stopped.lines().any(|line| {
            line.contains("loopback-release")
                && (line.contains("session_name=\"alpha\"")
                    || line.contains("session_name=\"beta\""))
        }),
        "shutdown stops the boxes without releasing their grants: {stopped}"
    );
    drop(client);
    let state = server.into_state_dir();
    let server = TestServer::new_in(state).await;
    let mut client = server.connect().await;

    // Resume beta first, through the path any RPC naming the session takes, which registers its
    // name before the actor is observable. The reply's shape is irrelevant. Had the stop dropped
    // beta's row, its name would now be absent.
    let _ = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: beta })
        .await;

    let (owner, resumed_beta) = zone_answer_for(&server, "beta.min.internal")
        .await
        .expect("beta's name answers after the restart");
    assert_eq!(
        owner, "beta",
        "the session owns its box name across the restart"
    );
    assert_eq!(
        resumed_beta, beta_address,
        "the restarted daemon re-derives the box's recorded address, not a fresh one"
    );
    assert_ne!(
        resumed_beta, alpha_address,
        "the resumed box was not handed the first box's address"
    );

    let _ = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: alpha })
        .await;
    let (_, resumed_alpha) = zone_answer_for(&server, "alpha.min.internal")
        .await
        .expect("alpha's name answers after the restart");
    assert_eq!(
        resumed_alpha, alpha_address,
        "the first box's recorded address survived the stop and the restart too"
    );

    let registry = server.state.box_manager().await.hostnames();
    let routes = registry.read().expect("registry lock");
    assert_eq!(
        routes.published_own_address(beta),
        Some(resumed_beta),
        "the registry the restarted daemon built answers with the recorded address"
    );
    assert_eq!(
        routes.published_own_address(alpha),
        Some(resumed_alpha),
        "and so does the first box's"
    );
}

/// The box that owns `name`'s route in `server`'s registry, if any.
#[cfg(target_os = "linux")]
async fn route_owner(server: &TestServer, name: &str) -> Option<String> {
    server
        .state
        .box_manager()
        .await
        .hostnames()
        .read()
        .expect("registry lock")
        .resolve(name)
        .map(|route| route.box_name().to_owned())
}

/// Stops every box the way a daemon going down does (records kept),
/// then boots a second server on the same state root. The harness never
/// runs `Server::run`, so nothing on the new server is resumed yet.
#[cfg(target_os = "linux")]
async fn restart(server: TestServer, client: TestClient) -> TestServer {
    server
        .state
        .box_manager()
        .await
        .shutdown(true)
        .await
        .expect("a forced shutdown has nothing left to refuse it");
    drop(client);
    TestServer::new_in(server.into_state_dir()).await
}

/// [`restart`], with the record of `id` renamed to `name` on disk while the daemon is down. A
/// create or a rename never gives a box another box's name, but an older store can hold two boxes
/// of one name, and the restart reads the name from the record.
async fn restart_renaming(
    server: TestServer,
    client: TestClient,
    id: BoxId,
    name: &str,
) -> TestServer {
    server
        .state
        .box_manager()
        .await
        .shutdown(true)
        .await
        .expect("a forced shutdown has nothing left to refuse it");
    drop(client);
    rewrite_record(&server, id, |record| record.name = Some(name.to_string())).await;
    TestServer::new_in(server.into_state_dir()).await
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_daemon_routes_a_restored_name_once_an_attach_resumes_it() {
    use boxes::core::record::{RecordState, StopEnding};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let alpha = create_configured_box(&mut client, "restored-alpha", "/uwu").await;
    let beta = create_configured_box(&mut client, "restored-beta", "/uwu").await;
    assert_eq!(
        route_owner(&server, "restored-alpha.min.internal").await,
        Some("restored-alpha".to_owned()),
        "the name routes at the first daemon"
    );

    let server = restart(server, client).await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    assert_eq!(
        manager.resume_active_boxes().await.unwrap(),
        0,
        "the restart brings no box back"
    );
    assert_eq!(manager.running_count().await, 0);
    for id in [alpha, beta] {
        assert_eq!(
            read_record(&server, id).await.state().unwrap(),
            RecordState::Stopped(StopEnding::AtDaemonStart)
        );
    }
    for name in ["restored-alpha", "restored-beta"] {
        assert_eq!(
            route_owner(&server, &format!("{name}.min.internal")).await,
            None,
            "{name}'s name does not route while the box is stopped"
        );
    }

    attach_and_echo(&mut client, alpha)
        .await
        .expect("an attach resumes the stopped box");
    assert_eq!(
        read_record(&server, alpha).await.state().unwrap(),
        RecordState::Running
    );
    assert_eq!(
        route_owner(&server, "restored-alpha.min.internal").await,
        Some("restored-alpha".to_owned()),
        "the resumed box's name routes to its own session"
    );
    assert_eq!(
        read_record(&server, beta).await.state().unwrap(),
        RecordState::Stopped(StopEnding::AtDaemonStart),
        "the box nobody attached to stays stopped"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_stops_running_record_and_attach_resumes_it() {
    use boxes::core::record::{RecordState, StopEnding};
    use boxes::events::BoxEventType;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("restart-box"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    let paths = box_paths(&server, id).await;
    let kept = std::path::Path::new(paths.working.as_str()).join("kept.txt");
    std::fs::write(&kept, "still here").unwrap();
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );

    let server = restart(server, client).await;
    let mut client = server.connect().await;
    assert_eq!(
        server
            .state
            .box_manager()
            .await
            .resume_active_boxes()
            .await
            .unwrap(),
        0,
        "the restart brings no box back"
    );

    let record = read_record(&server, id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Stopped(StopEnding::AtDaemonStart)
    );
    assert_eq!(record.status, boxes::BoxState::Stopped);
    assert_eq!((record.exit_code, record.signal), (None, None));
    let events = event_kinds(&server, id).await;
    let exited = events
        .iter()
        .rposition(|e| e.kind == BoxEventType::Exited)
        .expect("the restart records an exited event");
    assert_eq!(events[exited].data["reason"], "stopped");
    assert!(
        !events[exited].data.contains_key("signal"),
        "{:?}",
        events[exited].data
    );
    assert!(
        !events[exited].data.contains_key("exit_code"),
        "{:?}",
        events[exited].data
    );

    attach_and_echo(&mut client, id)
        .await
        .expect("an attach resumes the box the restart stopped");
    let record = read_record(&server, id).await;
    assert_eq!(record.state().unwrap(), RecordState::Running);
    assert_eq!(record.id, id, "the box keeps its id");
    assert_eq!(record.name.as_deref(), Some("restart-box"), "and its name");
    assert_eq!(
        std::fs::read_to_string(&kept).unwrap(),
        "still here",
        "and its files"
    );
    let events = event_kinds(&server, id).await;
    let resumed = events
        .iter()
        .rposition(|e| e.kind == BoxEventType::Resumed)
        .expect("the resume records a resumed event");
    assert!(exited < resumed);
    assert_eq!(events[resumed].data["from"], "stopped");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_destroy_runs_once_for_a_box_stopped_by_a_restart() {
    use boxes::core::record::{RecordState, StopEnding};

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("destroyed");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = box_with_hook(
        &mut client,
        "restart-destroy-hook",
        boxes::wire::primitives::WireLifecycleHook {
            on_destroy: Some(inline(format!("echo ran >> {}", marker.display()))),
            ..Default::default()
        },
    )
    .await;

    let server = restart(server, client).await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    assert_eq!(manager.resume_active_boxes().await.unwrap(), 0);
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Stopped(StopEnding::AtDaemonStart)
    );
    assert!(!marker.exists(), "no hook ran before the destroy");

    destroy_session(&mut client, id).await;

    assert_eq!(
        std::fs::read_to_string(&marker).unwrap_or_default(),
        "ran\n",
        "the destroy runs the stored on_destroy hook exactly once"
    );
    assert!(
        manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the record is gone after the destroy"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_daemon_resumes_an_own_ip_box_on_attach_with_its_address() {
    use boxes::core::record::{RecordState, StopEnding};

    let handed = std::net::Ipv4Addr::new(127, 0, 64, 10);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let web = finalize_handed_own_ip_box(
        &mut client,
        "restored-own-ip",
        std::net::Ipv4Addr::new(100, 64, 128, 10),
        handed,
    )
    .await;
    let before = read_record(&server, web).await;

    let server = restart(server, client).await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    assert_eq!(
        manager.resume_active_boxes().await.unwrap(),
        0,
        "the restart brings no box back"
    );
    assert_eq!(manager.running_count().await, 0, "and launches no host");
    assert_eq!(
        read_record(&server, web).await.state().unwrap(),
        RecordState::Stopped(StopEnding::AtDaemonStart)
    );

    attach_and_echo(&mut client, web)
        .await
        .expect("an attach resumes the own-address box");
    let record = read_record(&server, web).await;
    assert_eq!(record.state().unwrap(), RecordState::Running);
    assert_eq!(record.network, boxes::NetworkMode::OwnIp);
    assert_eq!(
        record.box_addresses, before.box_addresses,
        "the box keeps its recorded address"
    );
    assert_eq!(
        manager
            .hostnames()
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(handed),
        "the registry publishes the box at its address again"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_box_that_fails_to_resume_does_not_stop_the_others() {
    use boxes::core::record::{RecordState, StopEnding};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let broken = create_configured_box(&mut client, "resume-broken", "/uwu").await;
    let healthy = create_configured_box(&mut client, "resume-healthy", "/uwu").await;
    let home = box_paths(&server, broken).await.home;

    let server = restart(server, client).await;
    let mut client = server.connect().await;
    // A file where the box's home directory belongs: the actor's
    // bring-up cannot create its directories, so it fails to start.
    std::fs::remove_dir_all(home.as_utf8_path()).unwrap();
    std::fs::write(home.as_utf8_path(), b"not a directory").unwrap();

    attach_and_echo(&mut client, broken)
        .await
        .expect_err("the broken box reaches no shell");
    assert_eq!(
        read_record(&server, broken).await.state().unwrap(),
        RecordState::Stopped(StopEnding::AtDaemonStart),
        "the broken box stays stopped"
    );
    assert_eq!(
        route_owner(&server, "resume-broken.min.internal").await,
        None,
        "the broken session's name stays unregistered"
    );

    attach_and_echo(&mut client, healthy)
        .await
        .expect("the healthy box resumes");
    assert_eq!(
        read_record(&server, healthy).await.state().unwrap(),
        RecordState::Running
    );
    assert_eq!(
        route_owner(&server, "resume-healthy.min.internal").await,
        Some("resume-healthy".to_owned()),
        "the healthy session's name routes"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_hostname_collision_is_refused_on_resume() {
    use boxes::core::record::{RecordState, StopEnding};
    use minimald_rpc::{CreateSession, Errorable, FinalizeSession, FinalizeSessionRequest};

    let capture = crate::test_harness::captured_log();
    let mut server = TestServer::new().await;
    let mut client = server.connect().await;
    let mut ids = Vec::new();
    for (project, name) in [("/x/FoldApp", None), ("/y/foldapp", Some("fold-b"))] {
        // The store refuses a name a running box holds, so the first box
        // stops in a restart before the second takes the same name.
        if !ids.is_empty() {
            server = restart(server, client).await;
            client = server.connect().await;
            let manager = server.state.box_manager().await;
            assert_eq!(manager.resume_active_boxes().await.unwrap(), 0);
        }
        let mut request = crate::test_harness::create_session_req("unused", project);
        request.config.name = name.map(str::to_string);
        let id = client.call::<CreateSession>(&request).await.unwrap().id;
        crate::test_harness::unwrap_ready(
            client
                .call::<minimald_rpc::ConfigureLoadout>(&minimald_rpc::ConfigureLoadoutRequest {
                    session_id: id,
                    contribution: Default::default(),
                })
                .await
                .unwrap(),
        );
        match client
            .call::<FinalizeSession>(&FinalizeSessionRequest {
                session_id: id,
                report_shared_port_collisions: false,
            })
            .await
        {
            Errorable::Ok(_) => {}
            Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
        }
        ids.push(id);
    }

    let server = restart_renaming(server, client, ids[1], "FoldApp").await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    assert_eq!(
        manager.resume_active_boxes().await.unwrap(),
        0,
        "the restart brings neither box back"
    );

    attach_and_echo(&mut client, ids[0])
        .await
        .expect("the first attach resumes its box");
    assert_eq!(
        route_owner(&server, "foldapp.min.internal").await,
        Some("foldapp".to_owned()),
        "the name routes for the resumed box"
    );
    assert_resume_refused(
        &server,
        &mut client,
        ids[1],
        RecordState::Stopped(StopEnding::AtDaemonStart),
        &["The running session `foldapp` holds the name `FoldApp`"],
        2,
    )
    .await;
    assert_eq!(
        route_owner(&server, "foldapp.min.internal").await,
        Some("foldapp".to_owned()),
        "the refused resume does not move the name"
    );
    let logged = capture.contents();
    assert!(
        logged
            .lines()
            .any(|line| line.contains("resume: a running box holds the name")
                && line.contains("holder=foldapp")),
        "the refusal is logged naming the holder, got: {logged}"
    );
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_box_sharing_another_boxes_registry_name_is_refused_on_resume() {
    use boxes::core::record::{RecordState, StopEnding};
    use minimald_rpc::{CreateSession, Errorable, FinalizeSession, FinalizeSessionRequest};

    let capture = crate::test_harness::captured_log();
    let mut server = TestServer::new().await;
    let mut client = server.connect().await;
    let mut ids = Vec::new();
    // Neither a derived nor a requested name reuses a kept box's name, so
    // the second takes `twins` on disk while the daemon is down.
    for (project, name) in [("/a/twins", None), ("/b/twins", Some("twins-b"))] {
        // The store refuses a name a running box holds, so the first box
        // stops in a restart before the second takes the same name.
        if !ids.is_empty() {
            server = restart(server, client).await;
            client = server.connect().await;
            let manager = server.state.box_manager().await;
            assert_eq!(manager.resume_active_boxes().await.unwrap(), 0);
        }
        let mut request = crate::test_harness::create_session_req("unused", project);
        request.config.name = name.map(str::to_string);
        let id = client.call::<CreateSession>(&request).await.unwrap().id;
        crate::test_harness::unwrap_ready(
            client
                .call::<minimald_rpc::ConfigureLoadout>(&minimald_rpc::ConfigureLoadoutRequest {
                    session_id: id,
                    contribution: Default::default(),
                })
                .await
                .unwrap(),
        );
        match client
            .call::<FinalizeSession>(&FinalizeSessionRequest {
                session_id: id,
                report_shared_port_collisions: false,
            })
            .await
        {
            Errorable::Ok(_) => {}
            Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
        }
        ids.push(id);
    }

    let server = restart_renaming(server, client, ids[1], "twins").await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    assert_eq!(
        manager.resume_active_boxes().await.unwrap(),
        0,
        "the restart brings neither box back"
    );

    attach_and_echo(&mut client, ids[0])
        .await
        .expect("the first attach resumes its box");
    assert_eq!(
        route_owner(&server, "twins.min.internal").await,
        Some("twins".to_owned()),
        "the name routes for the resumed box"
    );
    assert_resume_refused(
        &server,
        &mut client,
        ids[1],
        RecordState::Stopped(StopEnding::AtDaemonStart),
        &["The running session `twins` holds the name `twins`"],
        2,
    )
    .await;
    assert_eq!(
        route_owner(&server, "twins.min.internal").await,
        Some("twins".to_owned()),
        "the refused resume does not move the name"
    );
    let logged = capture.contents();
    assert!(
        logged
            .lines()
            .any(|line| line.contains("resume: a running box holds the name")
                && line.contains("holder=twins")),
        "the refusal is logged naming the holder, got: {logged}"
    );
}

/// A microVM daemon's range verdict comes from a forwarder-conducted walk too long to hold the
/// accept loop for, so its book opens pending. The resumed box's registration runs inside the
/// manager's own message handling and must not wait, so the box publishes at the `127.0.0.1`
/// interim at once and the present landing moves it to its own hand. The harness daemon is a native
/// one that reads the probe's answer before the book opens, so the test puts its verdict back in
/// the pending state.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resumed_handed_box_publishes_the_interim_without_waiting_and_takes_its_hand_on_present()
{
    use minimald_rpc::{SessionDelta, SessionDeltaRequest};

    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let web = finalize_handed_own_ip_box(
        &mut client,
        "resumed-hand",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        handed,
    )
    .await;
    let (_, address) = zone_answer_for(&server, "resumed-hand.min.internal")
        .await
        .expect("the box's name answers at the first daemon");
    assert_eq!(
        address, handed,
        "the box publishes at the address it was handed"
    );

    // A second daemon on the same state root, held in the pending verdict a VM daemon whose walk
    // has not answered holds its book in, with a deadline far longer than any resume takes.
    server
        .state
        .box_manager()
        .await
        .shutdown(true)
        .await
        .expect("a forced shutdown has nothing left to refuse it");
    drop(client);
    let state = server.into_state_dir();
    let server = TestServer::new_in(state).await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    manager.reset_hand_verdict_deadline(DEADLINE_HELD_OPEN_MS);

    let mut client = server.connect().await;
    let started = std::time::Instant::now();
    let _ = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: web })
        .await;
    assert!(
        started.elapsed() < NO_WAIT_BOUND,
        "a resume never waits for the verdict, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        manager.verdict_waiters(),
        0,
        "nothing is parked on the verdict after the resume"
    );
    let registry = manager.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "the resumed box publishes at the interim while the verdict is pending"
    );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(handed),
        "the present landing moves the resumed box to its own hand"
    );
    let (owner, standing) = zone_answer_for(&server, "resumed-hand.min.internal")
        .await
        .expect("the resumed box's name answers after the landing");
    assert_eq!(
        owner, "resumed-hand",
        "the session owns its box name across the restart"
    );
    assert_eq!(standing, handed, "the name answers at the hand");
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .resolve(&format!("resumed-hand.min.internal:{}", declared_port()))
            .expect("the name routes once the verdict lands")
            .upstream(declared_port()),
        Some(std::net::SocketAddr::new(
            std::net::IpAddr::V4(handed),
            declared_port()
        )),
        "the box's own port number is published at its own address, not translated"
    );
}

/// A deadline held open far longer than any registration that does not wait
/// can take, so a test tells "did not wait" from "waited" by the clock.
#[cfg(target_os = "linux")]
const DEADLINE_HELD_OPEN_MS: u64 = 60_000;

/// What "did not wait" means against [`DEADLINE_HELD_OPEN_MS`]: half of it,
/// generous for an RPC under emulation, and still a whole half-minute short
/// of a registration that waited.
#[cfg(target_os = "linux")]
const NO_WAIT_BOUND: Duration = Duration::from_secs(30);

/// No reserved-range address publishes under anything but a landed present verdict, not even the
/// grant the record already holds for a resumed box. A daemon restarted inside its pending window
/// publishes the box at the `127.0.0.1` interim, and the present landing restores the recorded
/// address.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resumed_box_publishes_the_interim_until_present_restores_its_recorded_address() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let web = finalize_own_ip_box(&mut client, "resumed-grant").await;
    let (_, recorded) = zone_answer_for(&server, "resumed-grant.min.internal")
        .await
        .expect("the box's name answers at the first daemon");
    assert!(
        in_reserved_local_range(recorded),
        "a present daemon grants the box an address of the range, got {recorded}"
    );

    server
        .state
        .box_manager()
        .await
        .shutdown(true)
        .await
        .expect("a forced shutdown has nothing left to refuse it");
    drop(client);
    let state = server.into_state_dir();
    let server = TestServer::new_in(state).await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();

    let mut client = server.connect().await;
    let _ = client
        .call::<SessionDelta>(&SessionDeltaRequest { id: web })
        .await;
    let registry = manager.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "under a pending verdict the resumed box publishes the interim, not \
         its recorded range address"
    );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(recorded),
        "the present landing restores the box's recorded address"
    );
    let (_, standing) = zone_answer_for(&server, "resumed-grant.min.internal")
        .await
        .expect("the name answers after the landing");
    assert_eq!(
        standing, recorded,
        "the name answers at the recorded address"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_destroy_under_a_pending_verdict_does_not_wait_and_publishes_the_interim() {
    let capture = crate::test_harness::captured_log();
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let doomed = finalize_handed_own_ip_box(
        &mut client,
        "doomed",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        handed,
    )
    .await;

    server
        .state
        .box_manager()
        .await
        .shutdown(true)
        .await
        .expect("a forced shutdown has nothing left to refuse it");
    drop(client);
    let state = server.into_state_dir();
    let server = TestServer::new_in(state).await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    manager.reset_hand_verdict_deadline(DEADLINE_HELD_OPEN_MS);

    let mut client = server.connect().await;
    let started = std::time::Instant::now();
    destroy_session(&mut client, doomed).await;
    assert!(
        started.elapsed() < NO_WAIT_BOUND,
        "a destroy's hook bring-up never waits for the verdict, took {:?}",
        started.elapsed()
    );
    let logged = capture.contents();
    let moved = logged
        .lines()
        .find(|line| {
            line.contains("loopback-hand-to-interim") && line.contains("session_name=\"doomed\"")
        })
        .unwrap_or_else(|| {
            panic!("the bring-up's hand→interim move must be logged, got: {logged}")
        });
    assert!(
        moved.contains(&format!("from={handed}")) && moved.contains("to=127.0.0.1"),
        "the move names both addresses, got: {moved}"
    );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    assert_eq!(
        manager
            .hostnames()
            .read()
            .expect("registry lock")
            .published_own_address(doomed),
        None,
        "a destroyed box is not resurrected by the landing"
    );
    assert!(
        zone_answer_for(&server, "doomed.min.internal")
            .await
            .is_none(),
        "the destroyed box's name stays absent"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handed_finalizes_share_one_verdict_deadline() {
    const BOXES: u8 = 3;
    const WAIT_MS: u64 = 8_000;
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    let mut client = server.connect().await;
    let mut boxes = Vec::new();
    for n in 0..BOXES {
        let hand = std::net::Ipv4Addr::new(127, 0, 64, 9 + n);
        let id = create_handed_own_ip_box(
            &mut client,
            &format!("deadline{n}"),
            std::net::Ipv4Addr::new(100, 64, 128, 9 + n),
            hand,
        )
        .await;
        boxes.push((id, hand));
    }

    manager.reset_hand_verdict_deadline(WAIT_MS);
    let started = std::time::Instant::now();
    for (id, _) in &boxes {
        finalize_session(&mut client, *id).await;
    }
    let elapsed = started.elapsed();
    let per_call_total = Duration::from_millis(WAIT_MS * u64::from(BOXES));
    assert!(
        elapsed < per_call_total,
        "the finalizes shared one deadline ({WAIT_MS} ms), not one wait each \
         ({per_call_total:?}): took {elapsed:?}"
    );
    let registry = manager.hostnames();
    for (id, _) in &boxes {
        assert_eq!(
            registry
                .read()
                .expect("registry lock")
                .published_own_address(*id),
            Some(std::net::Ipv4Addr::LOCALHOST),
            "a deadline that passes stands each handed box at the interim"
        );
    }

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    for (id, hand) in &boxes {
        assert_eq!(
            registry
                .read()
                .expect("registry lock")
                .published_own_address(*id),
            Some(*hand),
            "the present landing moves each handed box to its own hand"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handed_box_pending_at_finalize_publishes_the_interim_when_the_verdict_lands_absent() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    // Far off so the finalize reaches its wait under any load.
    manager.reset_hand_verdict_deadline(DEADLINE_HELD_OPEN_MS);
    let mut client = server.connect().await;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let web = create_handed_own_ip_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        handed,
    )
    .await;
    let registry = manager.hostnames();

    // The finalize runs on its own connection so the verdict can land inside its bounded wait.
    let mut finalize_client = server.connect().await;
    let finalize =
        crate::traced::spawn(async move { finalize_session(&mut finalize_client, web).await });
    await_verdict_waiter(&manager).await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    finalize.await.expect("the finalize's task runs to its end");

    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "an absent landing inside the wait publishes the box on the interim"
    );
    let (_, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name answers once the wait ends");
    assert_eq!(
        address,
        std::net::Ipv4Addr::LOCALHOST,
        "the name answers at the interim, the address the surface can bind"
    );
    let logged = capture.contents();
    let moved = logged
        .lines()
        .find(|line| {
            line.contains("loopback-hand-to-interim") && line.contains(&format!("session_id={web}"))
        })
        .unwrap_or_else(|| panic!("the hand→interim move must be logged, got: {logged}"));
    assert!(
        moved.contains(&format!("from={handed}")) && moved.contains("to=127.0.0.1"),
        "the move names both addresses, got: {moved}"
    );
    let registered = logged
        .lines()
        .find(|line| {
            line.contains("registered PTask hostname")
                && line.contains(&format!("session_id={web}"))
        })
        .unwrap_or_else(|| panic!("the publish's registration must be logged, got: {logged}"));
    assert!(
        registered.contains("ip=127.0.0.1"),
        "the single registration names the interim, never the hand it was not vouched for, \
         got: {registered}"
    );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(handed),
        "a present landing moves a handed box back to its own hand"
    );
    let (_, upgraded) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name survives the landing");
    assert_eq!(
        upgraded, handed,
        "the name answers at the hand, moved with the publish"
    );
    let logged = capture.contents();
    let upgraded_line = logged
        .lines()
        .find(|line| {
            line.contains("loopback-range-present-box")
                && line.contains(&format!("session_id={web}"))
        })
        .unwrap_or_else(|| panic!("the interim→hand move must be logged, got: {logged}"));
    assert!(
        upgraded_line.contains("from=127.0.0.1") && upgraded_line.contains(&format!("to={handed}")),
        "the interim→hand move names both addresses, got: {upgraded_line}"
    );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "an absent landing moves a reserved-range publish back onto the interim"
    );
    let (_, stood_down) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name survives the landing");
    assert_eq!(
        stood_down,
        std::net::Ipv4Addr::LOCALHOST,
        "the name answers at the interim again, never at the unbindable hand"
    );
    let logged = capture.contents();
    let stood_down_line = logged
        .lines()
        .find(|line| {
            line.contains("loopback-range-absent-box")
                && line.contains(&format!("session_id={web}"))
        })
        .unwrap_or_else(|| panic!("the absent arm's move must be logged, got: {logged}"));
    assert!(
        stood_down_line.contains(&format!("from={handed}"))
            && stood_down_line.contains("to=127.0.0.1"),
        "the absent arm's move names both addresses, got: {stood_down_line}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interim_publish_takes_its_grant_when_the_verdict_lands_present() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    let mut client = server.connect().await;
    let web = finalize_own_ip_box(&mut client, "web").await;

    let registry = manager.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "inside the pending window the ask publishes the box on the interim"
    );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let granted = {
        let routes = registry.read().expect("registry lock");
        routes
            .published_own_address(web)
            .expect("the landing upgrades the interim publish to a grant")
    };
    assert_ne!(
        granted,
        std::net::Ipv4Addr::LOCALHOST,
        "the box no longer stands at the interim"
    );
    assert!(
        in_reserved_local_range(granted),
        "the upgrade is a grant from the reserved local range, got {granted}"
    );
    let (_, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name survives the landing");
    assert_eq!(
        address, granted,
        "the name answers at the granted address, moved with the publish"
    );
    let logged = capture.contents();
    let moved = logged
        .lines()
        .find(|line| {
            line.contains("loopback-range-present-box")
                && line.contains(&format!("session_id={web}"))
        })
        .unwrap_or_else(|| panic!("the interim→grant move must be logged, got: {logged}"));
    assert!(
        moved.contains("from=127.0.0.1") && moved.contains(&format!("to={granted}")),
        "the move names the box and both addresses, got: {moved}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_box_destroyed_inside_the_landing_window_is_not_resurrected() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    let mut client = server.connect().await;
    let web = finalize_own_ip_box(&mut client, "web").await;
    let registry = manager.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "inside the pending window the ask publishes the box on the interim"
    );

    let book = manager.loopback_book();
    book.set_range_verdict(crate::net::dns::RangeVerdict::Present);
    let drawn = crate::box_manager::draw_interim_upgrades(book, &registry);
    let upgrade = drawn
        .first()
        .expect("the draw found the box standing at the interim");
    let granted = upgrade.address;
    assert!(
        !upgrade.hand,
        "a box nobody handed an address is drawn a grant from the pool"
    );
    destroy_session(&mut client, web).await;
    // Granting is idempotent by namespace, so asking again writes the line as if the destroy had
    // run before the draw's grant.
    assert_eq!(
        book.grant(crate::net::dns::LeaseNamespace::Box { box_id: web }),
        crate::net::dns::LoopbackGrant::Granted(granted),
        "the draw's grant, written after the destroy's release"
    );

    let applied = crate::box_manager::apply_interim_upgrade(book, &registry, upgrade);
    assert!(
        !applied,
        "a box destroyed inside the landing's window is not resurrected"
    );
    assert!(
        zone_answer_for(&server, "web.min.internal").await.is_none(),
        "no name is registered for the destroyed box"
    );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        None,
        "no publish is resurrected for the destroyed box"
    );
    let logged = capture.contents();
    let discarded = logged
        .lines()
        .find(|line| {
            line.contains("loopback-lease-discarded") && line.contains(&format!("session_id={web}"))
        })
        .unwrap_or_else(|| panic!("the discarded grant must be logged, got: {logged}"));
    assert!(
        discarded.contains(&format!("to={granted}"))
            && discarded.contains(&format!("released=Some({granted})")),
        "the discard itself released the grant drawn for the dead box, got: {discarded}"
    );
    assert_eq!(
        book.release(crate::net::dns::LeaseNamespace::Box { box_id: web }),
        None,
        "the discard took the dead box's line; nothing is left to release"
    );

    let regranted = book.grant(crate::net::dns::LeaseNamespace::Box {
        box_id: BoxId::nil(),
    });
    assert!(
        matches!(
            regranted,
            crate::net::dns::LoopbackGrant::Granted(address) if address == granted
        ),
        "the grant drawn inside the window was released back into the pool, \
         got: {regranted:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_box_destroyed_between_enumeration_and_grant_is_released_once() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    let mut client = server.connect().await;
    let id = finalize_own_ip_box(&mut client, "torn").await;
    let registry = manager.hostnames();
    let book = manager.loopback_book();

    book.set_range_verdict(crate::net::dns::RangeVerdict::Present);
    let standing = registry
        .read()
        .expect("registry lock")
        .interim_own_publishes()
        .into_iter()
        .find(|publish| publish.box_id == id)
        .expect("the enumeration finds the box at the interim");

    destroy_session(&mut client, id).await;

    let granted = match book.grant(crate::net::dns::LeaseNamespace::Box { box_id: id }) {
        crate::net::dns::LoopbackGrant::Granted(address) => address,
        other => panic!("a present book grants the drawn box: {other:?}"),
    };
    let upgrade = crate::box_manager::InterimUpgrade {
        box_id: standing.box_id,
        name: standing.name,
        ports: standing.ports,
        address: granted,
        hand: false,
    };

    assert!(
        !crate::box_manager::apply_interim_upgrade(book, &registry, &upgrade),
        "a box destroyed inside the window is not re-published"
    );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(id),
        None,
        "no publish is resurrected"
    );
    assert!(
        zone_answer_for(&server, "torn.min.internal")
            .await
            .is_none(),
        "no name is registered for the destroyed box"
    );

    let logged = capture.contents();
    let scoped = |action: &str| -> Vec<String> {
        logged
            .lines()
            .filter(|line| {
                line.contains(&format!("action=\"{action}\""))
                    && line.contains(&format!("session_id={id}"))
            })
            .map(str::to_owned)
            .collect()
    };
    assert!(
        scoped("loopback-release").is_empty(),
        "the destroy ran before the grant, so it released nothing"
    );
    let discarded = scoped("loopback-lease-discarded");
    assert_eq!(discarded.len(), 1, "one discard: {discarded:?}");
    assert!(
        discarded[0].contains(&format!("released=Some({granted})")),
        "the discard released the grant, got: {}",
        discarded[0]
    );
    assert_eq!(
        book.release(crate::net::dns::LeaseNamespace::Box { box_id: id }),
        None,
        "nothing is left to release a second time"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_destroy_queued_behind_a_waiting_finalize_runs_after_the_promotion() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    manager.reset_hand_verdict_deadline(DEADLINE_HELD_OPEN_MS);
    let mut client = server.connect().await;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let id = create_handed_own_ip_box(
        &mut client,
        "queued",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        handed,
    )
    .await;

    let mut finalize_client = server.connect().await;
    let finalize =
        crate::traced::spawn(async move { finalize_session(&mut finalize_client, id).await });
    await_verdict_waiter(&manager).await;
    let mut destroy_client = server.connect().await;
    let destroy =
        crate::traced::spawn(async move { destroy_session(&mut destroy_client, id).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !destroy.is_finished(),
        "the destroy queues behind the finalize waiting on the verdict"
    );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    finalize.await.expect("the finalize's task runs to its end");
    destroy.await.expect("the destroy's task runs to its end");

    let logged = capture.contents();
    let lines: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains(&format!("session_id={id}")))
        .collect();
    let registered = lines
        .iter()
        .position(|line| {
            line.contains("action=\"registered\"") && line.contains(&format!("ip={handed}"))
        })
        .unwrap_or_else(|| panic!("the promotion to the hand must be logged, got: {lines:?}"));
    let removed = lines
        .iter()
        .position(|line| line.contains("action=\"deregistered\""))
        .unwrap_or_else(|| panic!("the destroy's removal must be logged, got: {lines:?}"));
    assert!(
        registered < removed,
        "the promotion happens before the removal: {lines:?}"
    );
    assert_eq!(
        manager
            .hostnames()
            .read()
            .expect("registry lock")
            .published_own_address(id),
        None,
        "the destroy withdrew the publish"
    );
    assert!(
        zone_answer_for(&server, "queued.min.internal")
            .await
            .is_none(),
        "no name is left"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_box_re_registered_inside_the_landing_window_keeps_its_grant() {
    use minimald_rpc::{Errorable, RenameSession, RenameSessionRequest};

    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    let mut client = server.connect().await;
    let web = finalize_own_ip_box(&mut client, "keeper").await;
    let registry = manager.hostnames();

    let book = manager.loopback_book();
    book.set_range_verdict(crate::net::dns::RangeVerdict::Present);
    let drawn = crate::box_manager::draw_interim_upgrades(book, &registry);
    let upgrade = drawn
        .iter()
        .find(|upgrade| upgrade.box_id == web)
        .expect("the draw found the box standing at the interim");
    let granted = upgrade.address;

    match client
        .call::<RenameSession>(&RenameSessionRequest {
            id: web,
            new_name: "keeper2".to_string(),
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("RenameSession failed: {error}"),
    }
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(granted),
        "the renamed box publishes at the grant the draw recorded"
    );

    let applied = crate::box_manager::apply_interim_upgrade(book, &registry, upgrade);
    assert!(!applied, "the stale move is discarded");
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(granted),
        "the box keeps the address it re-registered onto"
    );
    let logged = capture.contents();
    let discarded = logged
        .lines()
        .find(|line| {
            line.contains("loopback-lease-discarded") && line.contains("session_name=\"keeper\"")
        })
        .unwrap_or_else(|| panic!("the discarded move must be logged, got: {logged}"));
    assert!(
        discarded.contains("released=None"),
        "the discard releases nothing for a box still standing at its grant, got: {discarded}"
    );

    match book.grant(crate::net::dns::LeaseNamespace::Box {
        box_id: BoxId::nil(),
    }) {
        crate::net::dns::LoopbackGrant::Granted(other) => assert_ne!(
            other, granted,
            "a live box's grant is not handed to the next ask"
        ),
        other => panic!("a present book grants the fresh ask: {other:?}"),
    }
    let (owner, address) = zone_answer_for(&server, "keeper2.min.internal")
        .await
        .expect("the renamed box's name answers");
    assert_eq!(owner, "keeper2");
    assert_eq!(address, granted, "the renamed box answers at its grant");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interim_handed_publish_takes_its_hand_when_the_verdict_lands_late() {
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    manager.reset_hand_verdict_deadline(100);
    let mut client = server.connect().await;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let web = finalize_handed_own_ip_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        handed,
    )
    .await;
    let registry = manager.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "the deadline expired with the walk still out, so the box stands at \
         the interim"
    );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(handed),
        "a late present landing upgrades the interim publish to the box's \
         own hand, never to a grant from the pool"
    );
    let (_, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name survives the landing");
    assert_eq!(
        address, handed,
        "the name answers at the hand, moved with the publish"
    );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .resolve(&format!("web.min.internal:{}", declared_port()))
            .expect("the name routes at the hand")
            .upstream(declared_port()),
        Some(std::net::SocketAddr::new(
            std::net::IpAddr::V4(handed),
            declared_port()
        )),
        "the box's declared port is published at its own hand, exactly where \
         the attach path binds its forwards"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_present_landing_moves_a_running_interim_boxs_forward_to_its_hand() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    let installed = Arc::new(AtomicBool::new(false));
    {
        let installed = Arc::clone(&installed);
        manager.install_range_walk_standin(move || {
            let hosts = ::switch::loopback::range_hosts().count();
            if installed.load(Ordering::SeqCst) {
                crate::net::loopback::RangeProbe {
                    bound: hosts,
                    probed: hosts,
                    first_failure: None,
                }
            } else {
                crate::net::loopback::RangeProbe {
                    bound: 0,
                    probed: hosts,
                    first_failure: Some((
                        std::net::Ipv4Addr::new(127, 0, 64, 1),
                        std::io::ErrorKind::AddrNotAvailable,
                    )),
                }
            }
        });
    }
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let mut client = server.connect().await;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 2);
    let lease = std::net::Ipv4Addr::new(100, 64, 128, 2);
    let web = finalize_handed_own_ip_box(&mut client, "web", lease, handed).await;
    let registry = manager.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "the absent verdict stands the handed box on the interim"
    );
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock.clone(), 200).await;
    let mapping = boxes::PortMapping {
        external_port: declared_port(),
        internal_port: 80,
        proto: boxes::IpProto::Tcp,
    };
    // The mock launch binds no forward, so the test binds the attach's one itself.
    let interim = std::net::Ipv4Addr::LOCALHOST;
    let control = crate::net::policy::ControlChannel::Unix(sock);
    let Ok(crate::net::policy::HandedBind::Bound(attached)) =
        crate::net::policy::bind_handed_port(&control, interim, lease, &mapping, None).await
    else {
        panic!("the stand-in binds the attach's forward");
    };
    let (ingress, _) = handle.ingress_cells().await.expect("the actor answers");
    ingress.record_attached(std::slice::from_ref(&attached));

    installed.store(true, Ordering::SeqCst);
    let answer = manager
        .session_start_range_walk()
        .await
        .expect("the daemon walks the range through the forwarder");
    assert_eq!(answer.moved, 1, "the landing moves the box off the interim");

    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(handed),
        "the present landing moves the box's publish to its own hand"
    );
    let (_, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name survives the landing");
    assert_eq!(address, handed, "the name answers at the hand");

    let requests = await_served(&served, 3).await;
    forwarder.abort();
    let (line, body) = requests[1]
        .split_once('\n')
        .expect("the served request carries its request line and body");
    assert!(
        line.starts_with("POST /services/forwarder/expose "),
        "the landing binds the running box's forward at its hand: {requests:?}"
    );
    let declared = crate::net::policy::expose_request(&mapping, handed, lease);
    assert_eq!(
        body,
        String::from_utf8(serde_json_lenient::to_vec(&declared).unwrap()).unwrap(),
        "the forward listens where the name answers, toward the box's lease"
    );
    assert!(
        requests[2].starts_with("POST /services/forwarder/unexpose ")
            && requests[2].contains(&format!("\"local\":\"{interim}:{}\"", declared_port())),
        "the forward at the interim is unbound after the hand's bind stands: {requests:?}"
    );
    assert!(
        attached.is_revoked(),
        "the attach's teardown asks nothing more of the forward unbound here"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declared_port_whose_bind_at_the_hand_fails_keeps_its_interim_forward() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    let installed = Arc::new(AtomicBool::new(false));
    {
        let installed = Arc::clone(&installed);
        manager.install_range_walk_standin(move || {
            let hosts = ::switch::loopback::range_hosts().count();
            if installed.load(Ordering::SeqCst) {
                crate::net::loopback::RangeProbe {
                    bound: hosts,
                    probed: hosts,
                    first_failure: None,
                }
            } else {
                crate::net::loopback::RangeProbe {
                    bound: 0,
                    probed: hosts,
                    first_failure: Some((
                        std::net::Ipv4Addr::new(127, 0, 64, 1),
                        std::io::ErrorKind::AddrNotAvailable,
                    )),
                }
            }
        });
    }
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let mut client = server.connect().await;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 8);
    let lease = std::net::Ipv4Addr::new(100, 64, 128, 8);
    let interim = std::net::Ipv4Addr::LOCALHOST;
    let web = finalize_handed_own_ip_box(&mut client, "web", lease, handed).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let refused_at = format!("\"local\":\"{handed}:");
    let (forwarder, served) =
        deciding_forwarder(sock.clone(), move |request| !request.contains(&refused_at)).await;
    let mapping = boxes::PortMapping {
        external_port: declared_port(),
        internal_port: 80,
        proto: boxes::IpProto::Tcp,
    };
    let control = crate::net::policy::ControlChannel::Unix(sock);
    let Ok(crate::net::policy::HandedBind::Bound(attached)) =
        crate::net::policy::bind_handed_port(&control, interim, lease, &mapping, None).await
    else {
        panic!("the stand-in binds the attach's forward");
    };
    let (ingress, _) = handle.ingress_cells().await.expect("the actor answers");
    ingress.record_attached(std::slice::from_ref(&attached));

    installed.store(true, Ordering::SeqCst);
    let answer = manager
        .session_start_range_walk()
        .await
        .expect("the daemon walks the range through the forwarder");
    assert_eq!(answer.moved, 1, "the landing moves the box off the interim");
    soon(|| {
        served_naming(&served, handed, declared_port())
            .iter()
            .any(|request| request.starts_with("POST /services/forwarder/expose "))
    })
    .await;
    // A round trip to the actor orders this after any release the refused bind would have asked.
    handle.live_ingress().await.expect("the actor answers");
    forwarder.abort();
    assert!(
        served_naming(&served, interim, declared_port())
            .iter()
            .all(|request| !request.starts_with("POST /services/forwarder/unexpose ")),
        "the forward at the interim is not unbound while no bind at the hand stands: {:?}",
        served.lock().expect("served lock")
    );
    assert!(
        !attached.is_revoked(),
        "the attach's forward at the interim still serves the port"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_present_landing_moves_a_running_interim_boxs_runtime_publications_to_its_hand() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    let installed = Arc::new(AtomicBool::new(false));
    {
        let installed = Arc::clone(&installed);
        manager.install_range_walk_standin(move || {
            let hosts = ::switch::loopback::range_hosts().count();
            if installed.load(Ordering::SeqCst) {
                crate::net::loopback::RangeProbe {
                    bound: hosts,
                    probed: hosts,
                    first_failure: None,
                }
            } else {
                crate::net::loopback::RangeProbe {
                    bound: 0,
                    probed: hosts,
                    first_failure: Some((
                        std::net::Ipv4Addr::new(127, 0, 64, 1),
                        std::io::ErrorKind::AddrNotAvailable,
                    )),
                }
            }
        });
    }
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let mut client = server.connect().await;
    let listener = listening_socket();
    let listened = port_of(&listener);
    let exposed = port_of(&listening_socket());
    let range = (listened.min(exposed), listened.max(exposed));
    let interim = std::net::Ipv4Addr::LOCALHOST;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 3);
    let lease = std::net::Ipv4Addr::new(100, 64, 128, 3);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "web",
        lease,
        handed,
        Some(boxes::DynamicIngress::Allow),
        Some(range),
    )
    .await;
    let registry = manager.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(interim),
        "the absent verdict stands the handed box on the interim"
    );
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the box resolves");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock.clone(), 200).await;
    let gate = Arc::new(crate::net::switch::BoxGate::for_box(
        "web".to_string(),
        lease,
        &listen_policy_over(range),
        crate::net::SwitchSubnet::default(),
        None,
    ));
    crate::box_actor::listen_plan_seam::seed(
        web,
        crate::box_actor::listen_plan_seam::Seeded {
            lease,
            published: interim,
            control: crate::net::policy::ControlChannel::Unix(sock),
            gate,
        },
    );
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box launches its host");
    handle
        .expose_dynamic(exposed)
        .await
        .expect("a port in the box's range is exposed");
    let at = |address: std::net::Ipv4Addr, port: u16| format!("{address}:{port}");
    listed_once(&handle, |rows| {
        rows.exposed
            .iter()
            .any(|row| row.local == at(interim, exposed))
            && rows
                .listened
                .iter()
                .any(|row| row.local == at(interim, listened))
    })
    .await;
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .shared_port_holder(interim, listened),
        Some(web),
        "the listened port is held at the interim"
    );

    installed.store(true, Ordering::SeqCst);
    let answer = manager
        .session_start_range_walk()
        .await
        .expect("the daemon walks the range through the forwarder");
    assert_eq!(answer.moved, 1, "the landing moves the box off the interim");

    // Under test the watcher keeps the box's table to the listeners this process holds
    // (`box_listening_ports`), so a listener another process opens in the range is never the
    // box's.
    let rows = listed_once(&handle, |rows| {
        rows.exposed
            .iter()
            .any(|row| row.local == at(handed, exposed))
            && rows
                .listened
                .iter()
                .any(|row| row.local == at(handed, listened))
    })
    .await;
    assert!(
        rows.exposed
            .iter()
            .chain(&rows.listened)
            .all(|row| !row.local.starts_with("127.0.0.1:")),
        "no row names the interim after the move: {rows:?}"
    );
    for port in [exposed, listened] {
        soon(|| {
            served_naming(&served, interim, port)
                .iter()
                .any(|request| request.starts_with("POST /services/forwarder/unexpose "))
        })
        .await;
        let moved = served_naming(&served, handed, port);
        assert!(
            moved.iter().any(
                |request| request.starts_with("POST /services/forwarder/expose ")
                    && request.contains(&format!("\"remote\":\"{lease}:{port}\""))
            ),
            "the port is bound at the hand toward the box's lease: {moved:?}"
        );
    }
    {
        let registry = registry.read().expect("registry lock");
        assert_eq!(
            registry.shared_port_holder(handed, listened),
            Some(web),
            "the listened port is held where the box serves it now"
        );
        assert_eq!(
            registry.shared_port_holder(interim, listened),
            None,
            "the interim hold is released"
        );
    }
    forwarder.abort();
    drop(listener);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listen_port_whose_move_failed_releases_its_hold_where_it_was_bound() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    let installed = Arc::new(AtomicBool::new(false));
    {
        let installed = Arc::clone(&installed);
        manager.install_range_walk_standin(move || {
            let hosts = ::switch::loopback::range_hosts().count();
            if installed.load(Ordering::SeqCst) {
                crate::net::loopback::RangeProbe {
                    bound: hosts,
                    probed: hosts,
                    first_failure: None,
                }
            } else {
                crate::net::loopback::RangeProbe {
                    bound: 0,
                    probed: hosts,
                    first_failure: Some((
                        std::net::Ipv4Addr::new(127, 0, 64, 1),
                        std::io::ErrorKind::AddrNotAvailable,
                    )),
                }
            }
        });
    }
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let mut client = server.connect().await;
    let listener = listening_socket();
    let listened = port_of(&listener);
    let interim = std::net::Ipv4Addr::LOCALHOST;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 4);
    let lease = std::net::Ipv4Addr::new(100, 64, 128, 4);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "web",
        lease,
        handed,
        Some(boxes::DynamicIngress::Allow),
        Some((listened, listened)),
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the box resolves");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let refused_at = format!("\"local\":\"{handed}:");
    let (forwarder, served) =
        deciding_forwarder(sock.clone(), move |request| !request.contains(&refused_at)).await;
    crate::box_actor::listen_plan_seam::seed(
        web,
        crate::box_actor::listen_plan_seam::Seeded {
            lease,
            published: interim,
            control: crate::net::policy::ControlChannel::Unix(sock),
            gate: Arc::new(crate::net::switch::BoxGate::for_box(
                "web".to_string(),
                lease,
                &listen_policy_over((listened, listened)),
                crate::net::SwitchSubnet::default(),
                None,
            )),
        },
    );
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box launches its host");
    let at_interim = format!("{interim}:{listened}");
    listed_once(&handle, |rows| {
        rows.listened.iter().any(|row| row.local == at_interim)
    })
    .await;

    installed.store(true, Ordering::SeqCst);
    let answer = manager
        .session_start_range_walk()
        .await
        .expect("the daemon walks the range through the forwarder");
    assert_eq!(answer.moved, 1, "the landing moves the box off the interim");
    soon(|| {
        served_naming(&served, handed, listened)
            .iter()
            .any(|request| request.starts_with("POST /services/forwarder/expose "))
    })
    .await;
    let registry = manager.hostnames();
    {
        let registry = registry.read().expect("registry lock");
        assert_eq!(
            registry.shared_port_holder(interim, listened),
            Some(web),
            "the hold stays where the forward is still bound"
        );
        assert_eq!(
            registry.shared_port_holder(handed, listened),
            None,
            "nothing is held at the hand while no forward is bound there"
        );
    }
    let rows = handle.live_ingress().await.expect("the actor answers");
    assert!(
        rows.listened.iter().any(|row| row.local == at_interim),
        "the row names where the forward is still bound: {rows:?}"
    );

    let waiting = BoxId::parse_str("00000000-0000-0000-0000-0000000000db").unwrap();
    registry
        .write()
        .expect("registry lock")
        .publish_own_address(
            waiting,
            "db",
            interim,
            std::collections::BTreeSet::from([listened]),
        );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .shared_port_holder(interim, listened),
        Some(web),
        "the waiting box yields to the box serving the port"
    );

    drop(listener);
    soon(|| {
        served_naming(&served, interim, listened)
            .iter()
            .any(|request| request.starts_with("POST /services/forwarder/unexpose "))
    })
    .await;
    soon(|| {
        registry
            .read()
            .expect("registry lock")
            .shared_port_holder(interim, listened)
            == Some(waiting)
    })
    .await;
    forwarder.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listen_port_does_not_move_onto_a_port_another_box_holds() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    let listener = listening_socket();
    let listened = port_of(&listener);
    let interim = std::net::Ipv4Addr::LOCALHOST;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 6);
    let (handle, _gate, served, _gate_sender, web) = box_with_scripted_plan(
        &mut client,
        &manager,
        "web",
        true,
        std::net::Ipv4Addr::new(100, 64, 128, 6),
        handed,
        (listened, listened),
        Vec::new(),
    )
    .await;
    let at_hand = format!("{handed}:{listened}");
    listed_once(&handle, |rows| {
        rows.listened.iter().any(|row| row.local == at_hand)
    })
    .await;
    let registry = manager.hostnames();
    let other = BoxId::parse_str("00000000-0000-0000-0000-0000000000db").unwrap();
    registry
        .write()
        .expect("registry lock")
        .publish_own_address(
            other,
            "db",
            interim,
            std::collections::BTreeSet::from([listened]),
        );

    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(interim),
        "the absent landing moves the box onto the interim"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        served_naming(&served, interim, listened).is_empty(),
        "the listening port is not bound where another box holds it"
    );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .shared_port_holder(interim, listened),
        Some(other),
        "the other box keeps the port of record"
    );
    let rows = handle.live_ingress().await.expect("the actor answers");
    assert!(
        rows.listened.iter().any(|row| row.local == at_hand),
        "the row names where the forward is still bound: {rows:?}"
    );

    let (_, hand_overs) = registry
        .write()
        .expect("registry lock")
        .unpublish_own_address(other);
    assert!(hand_overs.is_empty(), "no box waits on the port");
    soon(|| {
        served_naming(&served, interim, listened)
            .iter()
            .any(|request| request.starts_with("POST /services/forwarder/expose "))
    })
    .await;
    soon(|| {
        registry
            .read()
            .expect("registry lock")
            .shared_port_holder(interim, listened)
            == Some(web)
    })
    .await;
    drop(listener);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_contended_walk_never_replaces_a_present_verdict() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    let contended = Arc::new(AtomicBool::new(false));
    {
        let contended = Arc::clone(&contended);
        manager.install_range_walk_standin(move || {
            let hosts = ::switch::loopback::range_hosts().count();
            if contended.load(Ordering::SeqCst) {
                crate::net::loopback::RangeProbe {
                    bound: hosts - 1,
                    probed: hosts,
                    first_failure: Some((
                        std::net::Ipv4Addr::new(127, 0, 64, 5),
                        std::io::ErrorKind::TimedOut,
                    )),
                }
            } else {
                crate::net::loopback::RangeProbe {
                    bound: hosts,
                    probed: hosts,
                    first_failure: None,
                }
            }
        });
    }
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let mut client = server.connect().await;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 7);
    let web = finalize_handed_own_ip_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 7),
        handed,
    )
    .await;
    let registry = manager.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(handed),
        "the present verdict publishes the box at its hand"
    );

    contended.store(true, Ordering::SeqCst);
    let answer = manager
        .session_start_range_walk()
        .await
        .expect("the daemon walks the range through the forwarder");
    assert_eq!(answer.moved, 0, "an inconclusive walk moves nothing");
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(handed),
        "the box keeps its range address over an inconclusive walk"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_present_landing_starts_no_actor_for_a_box_without_one() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 5);
    let web = finalize_handed_own_ip_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 5),
        handed,
    )
    .await;
    let declared = std::collections::BTreeSet::from([declared_port()]);
    let server = restart(server, client).await;
    let manager = server.state.box_manager().await;
    manager.install_range_walk_standin(|| {
        let hosts = ::switch::loopback::range_hosts().count();
        crate::net::loopback::RangeProbe {
            bound: hosts,
            probed: hosts,
            first_failure: None,
        }
    });
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    {
        let registry = manager.hostnames();
        let mut registry = registry.write().expect("registry lock");
        registry.record_own_hand(web, handed);
        registry.publish_own_address(web, "web", std::net::Ipv4Addr::LOCALHOST, declared.clone());
        registry.register_own_ip(web, "web", declared.clone());
    }
    assert_eq!(
        manager.running_count().await,
        0,
        "no actor runs for the box"
    );

    let answer = manager
        .session_start_range_walk()
        .await
        .expect("the daemon walks the range through the forwarder");
    assert_eq!(answer.moved, 1, "the landing moves the box off the interim");
    {
        let registry = manager.hostnames();
        let registry = registry.read().expect("registry lock");
        assert_eq!(
            registry.published_own_address(web),
            Some(handed),
            "the box's publish moves to its hand"
        );
        assert!(
            registry.holds_shared_port(web, handed, declared_port()),
            "the box holds its declared port at the hand, so the move made its hand-over"
        );
    }
    // The move is passed on off the landing's task, so give it the time an actor's start takes.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        manager.running_count().await,
        0,
        "the landing starts no actor for a box without one"
    );
}

/// A forwarder stand-in that answers 500 to the requests `accept` refuses, however often asked.
#[cfg(target_os = "linux")]
async fn deciding_forwarder(
    sock: std::path::PathBuf,
    accept: impl Fn(&str) -> bool + Send + 'static,
) -> (
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use tokio::io::AsyncWriteExt;
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent).expect("create the switch state dir");
    }
    let listener = tokio::net::UnixListener::bind(&sock).expect("bind the control socket");
    let served = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = served.clone();
    let server = crate::traced::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let Some(request) = read_control_request(&mut stream).await else {
                continue;
            };
            let answer = if accept(&request) {
                "200 OK"
            } else {
                "500 Internal Server Error"
            };
            recorded.lock().expect("served lock").push(request);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the answer's fate is not what the stand-in records; the request is"
            )]
            let _ = stream
                .write_all(format!("HTTP/1.1 {answer}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                .await;
        }
    });
    (server, served)
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handed_reserved_address_waits_for_the_verdict_before_it_publishes() {
    {
        let server = TestServer::new().await;
        let manager = server.state.box_manager().await;
        manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
        let mut client = server.connect().await;
        let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
        let web = finalize_handed_own_ip_box(
            &mut client,
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 9),
            handed,
        )
        .await;
        assert_eq!(
            manager
                .hostnames()
                .read()
                .expect("registry lock")
                .published_own_address(web),
            Some(std::net::Ipv4Addr::LOCALHOST),
            "under an absent book the hand is unvouched, so the finalize \
             publishes the interim"
        );
        let (_, address) = zone_answer_for(&server, "web.min.internal")
            .await
            .expect("the name is held under an absent book");
        assert_eq!(
            address,
            std::net::Ipv4Addr::LOCALHOST,
            "the name answers at the interim, never at the unbindable hand"
        );
    }

    {
        let server = TestServer::new().await;
        let manager = server.state.box_manager().await;
        manager.hold_range_verdict_pending();
        // Far off so the finalize reaches its wait under any load.
        manager.reset_hand_verdict_deadline(DEADLINE_HELD_OPEN_MS);
        let mut client = server.connect().await;
        let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
        let web = create_handed_own_ip_box(
            &mut client,
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 9),
            handed,
        )
        .await;
        let mut finalize_client = server.connect().await;
        let finalize =
            crate::traced::spawn(async move { finalize_session(&mut finalize_client, web).await });
        await_verdict_waiter(&manager).await;
        manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
        finalize.await.expect("the finalize's task runs to its end");
        assert_eq!(
            manager
                .hostnames()
                .read()
                .expect("registry lock")
                .published_own_address(web),
            Some(handed),
            "a verdict that lands present inside the deadline publishes the \
             hand it vouches for"
        );
        let (_, address) = zone_answer_for(&server, "web.min.internal")
            .await
            .expect("the name is held once the wait ends");
        assert_eq!(
            address, handed,
            "the name answers at the hand — the interim was never published"
        );
    }

    {
        let server = TestServer::new().await;
        let manager = server.state.box_manager().await;
        manager.hold_range_verdict_pending();
        manager.reset_hand_verdict_deadline(100);
        let mut client = server.connect().await;
        let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
        let web = finalize_handed_own_ip_box(
            &mut client,
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 9),
            handed,
        )
        .await;
        assert_eq!(
            manager
                .hostnames()
                .read()
                .expect("registry lock")
                .published_own_address(web),
            Some(std::net::Ipv4Addr::LOCALHOST),
            "a verdict that never lands inside the deadline publishes the \
             interim, so the box has an address at all"
        );
        let (_, address) = zone_answer_for(&server, "web.min.internal")
            .await
            .expect("the name is held on the interim");
        assert_eq!(
            address,
            std::net::Ipv4Addr::LOCALHOST,
            "the name answers at the interim while the walk is still out"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_address_port_collision_reported_not_translated() {
    let shared = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let server = TestServer::new().await;
    let capture = crate::test_harness::captured_log();
    let mut client = server.connect().await;

    let first = create_handed_own_ip_box(
        &mut client,
        "first",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        shared,
    )
    .await;
    let first_finalize_reply = finalize_session(&mut client, first).await;
    let second = create_handed_own_ip_box(
        &mut client,
        "second",
        std::net::Ipv4Addr::new(100, 64, 128, 10),
        shared,
    )
    .await;
    let second_reply = finalize_session(&mut client, second).await;

    // A client that predates the field did not ask for the list and refuses an unknown key, so
    // the reply leaves it off.
    let third = create_handed_own_ip_box(
        &mut client,
        "third",
        std::net::Ipv4Addr::new(100, 64, 128, 11),
        shared,
    )
    .await;
    let older_client_reply = finalize_session_asking(&mut client, third, false).await;
    assert!(
        older_client_reply.shared_port_collisions.is_empty(),
        "a client that did not ask gets no collision list: {older_client_reply:?}"
    );
    assert!(
        !server
            .state
            .box_manager()
            .await
            .hostnames()
            .read()
            .expect("registry lock")
            .shared_port_collisions(third)
            .is_empty(),
        "the third box still yields the port; only the report is withheld"
    );

    let (_, first_address) = zone_answer_for(&server, "first.min.internal")
        .await
        .expect("first's name answers on the shared address");
    let (_, second_address) = zone_answer_for(&server, "second.min.internal")
        .await
        .expect("second's name answers on the shared address");
    assert_eq!(
        first_address, second_address,
        "both shared-address boxes publish at the address they were handed"
    );
    assert_eq!(
        first_address, shared,
        "the shared address is the hand, exactly"
    );

    let registry = server.state.box_manager().await.hostnames();
    let routes = registry.read().expect("registry lock");
    assert_eq!(
        routes.published_own_address(first),
        Some(shared),
        "a shared-address box records the handed address as its own"
    );
    assert_eq!(
        routes.published_own_address(second),
        Some(shared),
        "the second shared-address box records the same hand"
    );
    assert_eq!(
        routes
            .resolve(&format!("first.min.internal:{}", declared_port()))
            .expect("first's name routes")
            .upstream(declared_port()),
        Some(std::net::SocketAddr::new(
            std::net::IpAddr::V4(first_address),
            declared_port(),
        )),
        "the first box's port is published at the number it asked for"
    );
    assert_eq!(
        routes
            .resolve(&format!("second.min.internal:{}", declared_port()))
            .expect("second's name routes")
            .upstream(declared_port()),
        Some(std::net::SocketAddr::new(
            std::net::IpAddr::V4(second_address),
            declared_port(),
        )),
        "the second box's port is published at the number it asked for"
    );
    assert_eq!(
        routes.shared_port_collisions(second),
        vec![crate::net::dns::SharedPortCollision {
            port: declared_port(),
            other: "first.min.internal".to_string(),
        }],
        "the second box records the port it yields and the box that holds it"
    );
    assert!(
        routes.shared_port_collisions(first).is_empty(),
        "the box that published first holds its port and yields nothing"
    );
    drop(routes);

    assert_eq!(
        second_reply.shared_port_collisions,
        vec![minimald_rpc::SharedPortCollision {
            port: declared_port(),
            held_by: "first.min.internal".to_string(),
        }],
        "the finalize reply names the yielded port and the box that holds it"
    );
    assert!(
        first_finalize_reply.shared_port_collisions.is_empty(),
        "the box that holds its port yields nothing, and its reply says so"
    );

    let logged = capture.contents();
    let collision_lines: Vec<_> = logged
        .lines()
        .filter(|line| {
            line.contains("action=\"shared-address-port-collision\"")
                && line.contains(&format!("port={}", declared_port()))
                && (line.contains(&format!("session_id={first}"))
                    || line.contains(&format!("session_id={second}")))
        })
        .collect();
    assert_eq!(
        collision_lines.len(),
        1,
        "one warn line reports the collision, naming one box and the port: {collision_lines:?}"
    );
    assert!(
        collision_lines[0].contains("session_name=\"second\"")
            && collision_lines[0].contains("other=first.min.internal"),
        "the collision line names the publishing box and the other box: {}",
        collision_lines[0]
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_address_port_collision_survives_a_daemon_restart() {
    use minimald_rpc::{SessionDelta, SessionDeltaRequest};

    let shared = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let first = finalize_handed_own_ip_box(
        &mut client,
        "holds",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        shared,
    )
    .await;
    let second = finalize_handed_own_ip_box(
        &mut client,
        "yields",
        std::net::Ipv4Addr::new(100, 64, 128, 10),
        shared,
    )
    .await;
    let collision_lines_for_second = |log: &str| {
        log.lines()
            .filter(|line| {
                line.contains("action=\"shared-address-port-collision\"")
                    && line.contains(&format!("port={}", declared_port()))
                    && line.contains(&format!("session_id={second}"))
            })
            .count()
    };
    assert_eq!(
        collision_lines_for_second(&capture.contents()),
        1,
        "the collision is reported at the second box's finalize"
    );

    server
        .state
        .box_manager()
        .await
        .shutdown(true)
        .await
        .expect("a forced shutdown has nothing left to refuse it");
    drop(client);
    let state = server.into_state_dir();
    let server = TestServer::new_in(state).await;
    let mut client = server.connect().await;
    for id in [first, second] {
        let _ = client
            .call::<SessionDelta>(&SessionDeltaRequest { id })
            .await;
    }

    let registry = server.state.box_manager().await.hostnames();
    let routes = registry.read().expect("registry lock");
    assert_eq!(
        routes.shared_port_collisions(second),
        vec![crate::net::dns::SharedPortCollision {
            port: declared_port(),
            other: "holds.min.internal".to_string(),
        }],
        "after the restart the second box still yields the port to the first"
    );
    assert!(
        routes.shared_port_collisions(first).is_empty(),
        "and the first box still holds it"
    );
    drop(routes);
    assert_eq!(
        collision_lines_for_second(&capture.contents()),
        2,
        "the collision is reported again when the second box's session starts"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_address_holder_kept_when_boxes_resume_in_creation_order() {
    use boxes::core::record::{RecordState, StopEnding};

    let shared = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let older = finalize_handed_own_ip_box(
        &mut client,
        "box-0",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        shared,
    )
    .await;
    let newer = finalize_handed_own_ip_box(
        &mut client,
        "box-1",
        std::net::Ipv4Addr::new(100, 64, 128, 10),
        shared,
    )
    .await;
    let held_by_older = vec![crate::net::dns::SharedPortCollision {
        port: declared_port(),
        other: "box-0.min.internal".to_owned(),
    }];
    {
        let registry = server.state.box_manager().await.hostnames();
        let routes = registry.read().expect("registry lock");
        assert!(routes.shared_port_collisions(older).is_empty());
        assert_eq!(routes.shared_port_collisions(newer), held_by_older);
    }

    let server = restart(server, client).await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    assert_eq!(
        manager.resume_active_boxes().await.unwrap(),
        0,
        "the restart brings neither box back"
    );
    for id in [older, newer] {
        assert_eq!(
            read_record(&server, id).await.state().unwrap(),
            RecordState::Stopped(StopEnding::AtDaemonStart)
        );
    }
    for id in [older, newer] {
        attach_and_echo(&mut client, id)
            .await
            .expect("an attach resumes the box");
    }
    let registry = manager.hostnames();
    let routes = registry.read().expect("registry lock");
    assert!(
        routes.shared_port_collisions(older).is_empty(),
        "the box created earliest holds the port after the restart"
    );
    assert_eq!(
        routes.shared_port_collisions(newer),
        held_by_older,
        "and the newer box yields to it"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_address_port_stays_with_the_box_that_bound_it_across_a_restart() {
    use boxes::core::record::{RecordState, StopEnding};

    let shared = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let older = create_handed_own_ip_box(
        &mut client,
        "older",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        shared,
    )
    .await;
    let newer = create_handed_own_ip_box(
        &mut client,
        "newer",
        std::net::Ipv4Addr::new(100, 64, 128, 10),
        shared,
    )
    .await;
    assert!(older < newer, "ids are minted in creation order");

    finalize_session(&mut client, newer).await;
    let mut channel = client.open_shell(newer).await;
    await_echo(&mut channel).await;
    finalize_session(&mut client, older).await;
    let held_by_newer = vec![crate::net::dns::SharedPortCollision {
        port: declared_port(),
        other: "newer.min.internal".to_string(),
    }];
    {
        let registry = server.state.box_manager().await.hostnames();
        let routes = registry.read().expect("registry lock");
        assert!(routes.shared_port_collisions(newer).is_empty());
        assert_eq!(routes.shared_port_collisions(older), held_by_newer);
    }
    drop(channel);

    let server = restart(server, client).await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    assert_eq!(
        manager.resume_active_boxes().await.unwrap(),
        0,
        "the restart brings neither box back"
    );
    let record = read_record(&server, newer).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Stopped(StopEnding::AtDaemonStart)
    );
    assert_eq!(
        record.bound_ports,
        std::collections::BTreeSet::from([std::net::SocketAddrV4::new(shared, declared_port())]),
        "the stopped box keeps the port it bound on its record"
    );

    for id in [older, newer] {
        manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the box resolves");
    }
    attach_and_echo(&mut client, older)
        .await
        .expect("an attach resumes the older box");
    assert_eq!(
        read_record(&server, older).await.state().unwrap(),
        RecordState::Running
    );
    let registry = manager.hostnames();
    let routes = registry.read().expect("registry lock");
    assert!(
        routes.shared_port_collisions(newer).is_empty(),
        "the box that bound the port before the restart holds it after"
    );
    assert_eq!(
        routes.shared_port_collisions(older),
        held_by_newer,
        "and the older box still yields to it, though it resumed first"
    );
}

/// Two boxes handed one loopback address, both declaring the test's port.
#[cfg(target_os = "linux")]
async fn shared_port_pair(
    server: &TestServer,
    client: &mut TestClient,
) -> (
    crate::box_manager::BoxManagerHandle,
    BoxId,
    BoxId,
    std::net::Ipv4Addr,
) {
    let shared = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let manager = server.state.box_manager().await;
    let holder = finalize_handed_own_ip_box(
        client,
        "holder",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        shared,
    )
    .await;
    let yielder = finalize_handed_own_ip_box(
        client,
        "yielder",
        std::net::Ipv4Addr::new(100, 64, 128, 10),
        shared,
    )
    .await;
    let published = {
        let registry = manager.hostnames();
        let routes = registry.read().expect("registry lock");
        assert!(routes.shared_port_collisions(holder).is_empty());
        assert_eq!(routes.shared_port_collisions(yielder).len(), 1);
        routes
            .published_own_address(yielder)
            .expect("the yielding box publishes")
    };
    (manager, holder, yielder, published)
}

/// Waits until the stand-in forwarder has served `count` requests.
#[cfg(target_os = "linux")]
async fn await_served(served: &std::sync::Mutex<Vec<String>>, count: usize) -> Vec<String> {
    for _ in 0..1_000 {
        {
            let served = served.lock().expect("served lock");
            if served.len() >= count {
                return served.clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "the switch was asked fewer than {count} request(s): {:?}",
        served.lock().expect("served lock")
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_destroyed_holders_shared_port_is_bound_for_the_running_box_that_takes_it() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (manager, holder, yielder, published) = shared_port_pair(&server, &mut client).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(yielder))
        .await
        .unwrap()
        .expect("the yielding box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the yielding box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    destroy_session(&mut client, holder).await;

    let requests = await_served(&served, 1).await;
    let (line, body) = requests[0]
        .split_once('\n')
        .expect("the served request carries its request line and body");
    assert!(
        line.starts_with("POST /services/forwarder/expose "),
        "the hand-over binds the new holder's forward: {requests:?}"
    );
    let declared = crate::net::policy::expose_request(
        &boxes::PortMapping {
            external_port: declared_port(),
            internal_port: 80,
            proto: boxes::IpProto::Tcp,
        },
        published,
        std::net::Ipv4Addr::new(100, 64, 128, 10),
    );
    assert_eq!(
        body,
        String::from_utf8(serde_json_lenient::to_vec(&declared).unwrap()).unwrap(),
        "the expose is the one the box's own attach posts for the port"
    );
    {
        let registry = manager.hostnames();
        let routes = registry.read().expect("registry lock");
        assert!(
            routes.shared_port_collisions(yielder).is_empty(),
            "the box holds the port of record"
        );
    }
    let bound =
        std::collections::BTreeSet::from([std::net::SocketAddrV4::new(published, declared_port())]);
    let mut recorded = false;
    for _ in 0..1_000 {
        if handle
            .record()
            .await
            .expect("the record reads back")
            .bound_ports
            == bound
        {
            recorded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        recorded,
        "the box's record names the port it bound at the hand-over"
    );

    // The info line carries the plain box name, which the diagnostics bundle greps for, not a
    // Debug-rendered Option.
    let logged = capture.contents();
    let hand_over_line = logged
        .lines()
        .find(|line| {
            line.contains("bound the shared-address port this box took over while it runs")
        })
        .unwrap_or_else(|| panic!("the hand-over must say its info line, got: {logged}"));
    assert!(
        hand_over_line.contains("session_name=\"yielder\""),
        "the hand-over names the box that took the port over: {hand_over_line}"
    );

    destroy_session(&mut client, yielder).await;
    let requests = await_served(&served, 2).await;
    forwarder.abort();
    let (line, body) = requests[1]
        .split_once('\n')
        .expect("the served request carries its request line and body");
    assert!(
        line.starts_with("POST /services/forwarder/unexpose "),
        "the stop unbinds the handed-over forward: {requests:?}"
    );
    assert!(
        body.contains(&format!("\"local\":\"{published}:{}\"", declared_port())),
        "the unexpose names the handed-over listener: {body}"
    );
    assert_eq!(requests.len(), 2, "nothing else was asked: {requests:?}");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_destroyed_holders_shared_port_is_not_bound_for_a_box_that_is_not_running() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (manager, holder, yielder, _published) = shared_port_pair(&server, &mut client).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(yielder))
        .await
        .unwrap()
        .expect("the yielding box resolves");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    destroy_session(&mut client, holder).await;

    {
        let registry = manager.hostnames();
        let routes = registry.read().expect("registry lock");
        assert!(
            routes.shared_port_collisions(yielder).is_empty(),
            "the box holds the port of record"
        );
    }
    // The hand-over reaches the box's actor behind the destroy; an answer
    // from the actor after it proves the hand-over was handled first.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _record = handle.record().await.expect("the record reads back");
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "a box with no host running asks the switch nothing"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hand_over_bind_the_switch_refuses_leaves_the_election_standing() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (manager, holder, yielder, _published) = shared_port_pair(&server, &mut client).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(yielder))
        .await
        .unwrap()
        .expect("the yielding box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the yielding box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 500).await;

    destroy_session(&mut client, holder).await;

    let requests = await_served(&served, 1).await;
    assert!(
        requests[0].starts_with("POST /services/forwarder/expose "),
        "the hand-over asked for the bind: {requests:?}"
    );
    // An answer from the actor after the refused bind was served proves the
    // hand-over's turn has ended.
    let record = handle.record().await.expect("the record reads back");
    assert!(
        record.bound_ports.is_empty(),
        "a refused bind is not recorded as bound"
    );
    {
        let registry = manager.hostnames();
        let routes = registry.read().expect("registry lock");
        assert!(
            routes.shared_port_collisions(yielder).is_empty(),
            "the election stands: the box still holds the port of record"
        );
    }

    destroy_session(&mut client, yielder).await;
    forwarder.abort();
    let requests = served.lock().expect("served lock").clone();
    assert_eq!(
        requests.len(),
        1,
        "the stop asks the switch for nothing: {requests:?}"
    );
}

#[test]
fn the_write_lock_promotion_moves_an_interim_to_a_vouched_hand_only() {
    use crate::net::dns::{HostnameRegistry, LoopbackLeaseBook, RangeVerdict};
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;

    let tmp = tempfile::tempdir().unwrap();
    let state_root = paths::DaemonAbsPath::try_new(tmp.path().to_str().unwrap()).unwrap();
    let present = LoopbackLeaseBook::open(&state_root, RangeVerdict::Present).unwrap();
    let absent_tmp = tempfile::tempdir().unwrap();
    let absent_root = paths::DaemonAbsPath::try_new(absent_tmp.path().to_str().unwrap()).unwrap();
    let absent = LoopbackLeaseBook::open(&absent_root, RangeVerdict::Absent).unwrap();

    let me = BoxId::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
    let other = BoxId::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
    let hand = Ipv4Addr::new(127, 0, 64, 9);
    let interim = Some(Ipv4Addr::LOCALHOST);
    let mut reg = HostnameRegistry::new("dev", false);

    assert_eq!(
        super::naming::promote_interim_to_hand(&reg, &present, me, "promo", interim, Some(hand)),
        Some(hand)
    );
    assert_eq!(
        super::naming::promote_interim_to_hand(&reg, &absent, me, "promo", interim, Some(hand)),
        None
    );
    assert_eq!(
        super::naming::promote_interim_to_hand(&reg, &present, me, "promo", Some(hand), Some(hand)),
        None
    );
    assert_eq!(
        super::naming::promote_interim_to_hand(&reg, &present, me, "promo", interim, None),
        None
    );

    reg.publish_own_address(me, "promo", Ipv4Addr::LOCALHOST, BTreeSet::new());
    reg.register_own_ip(me, "promo", BTreeSet::new());
    assert!(reg.name_held_by(me, "promo"));
    assert_eq!(
        super::naming::promote_interim_to_hand(&reg, &present, me, "promo", interim, Some(hand)),
        Some(hand)
    );

    reg.withdraw_own_name(me, "promo");
    reg.publish_own_address(
        other,
        "promo",
        Ipv4Addr::new(127, 0, 64, 10),
        BTreeSet::new(),
    );
    reg.register_own_ip(other, "promo", BTreeSet::new());
    assert!(reg.name_held_by(other, "promo"));
    assert_eq!(
        super::naming::promote_interim_to_hand(&reg, &present, me, "promo", interim, Some(hand)),
        None
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_hostname_promotes_an_interim_to_its_vouched_hand() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let manager = server.state.box_manager().await;
    manager.hold_range_verdict_pending();
    // Far out so the deadline decides nothing here.
    manager.reset_hand_verdict_deadline(DEADLINE_HELD_OPEN_MS);
    let mut client = server.connect().await;
    let handed = std::net::Ipv4Addr::new(127, 0, 64, 9);
    let web = create_handed_own_ip_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        handed,
    )
    .await;

    let mut finalize_client = server.connect().await;
    let finalize =
        crate::traced::spawn(async move { finalize_session(&mut finalize_client, web).await });
    await_verdict_waiter(&manager).await;

    // The write lock is held across both landings in one synchronous region, never across an await.
    let registry = manager.hostnames();
    {
        let parked = registry.write().expect("registry lock");

        manager
            .loopback_book()
            .set_range_verdict(crate::net::dns::RangeVerdict::Absent);
        // The registration parks on this lock while this thread waits, so the wait is synchronous.
        // The ask has consumed the absent answer once its waiter is gone.
        for _ in 0..12_000 {
            if manager.verdict_waiters() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            manager.verdict_waiters(),
            0,
            "the registration left its wait on the absent landing"
        );

        // The present verdict goes in through the raw store, not the landing's sweep, which would
        // take this lock, so only the registration's re-read can move the box.
        manager
            .loopback_book()
            .set_range_verdict(crate::net::dns::RangeVerdict::Present);

        drop(parked);
    }

    finalize.await.expect("the finalize's task runs to its end");

    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(handed),
        "a registration headed for the interim publishes at its own hand"
    );
    let (_, address) = zone_answer_for(&server, "web.min.internal")
        .await
        .expect("the name is held once the registration ends");
    assert_eq!(
        address, handed,
        "the name answers at the hand, moved with the publish"
    );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .resolve(&format!("web.min.internal:{}", declared_port()))
            .expect("the name routes at the hand")
            .upstream(declared_port()),
        Some(std::net::SocketAddr::new(
            std::net::IpAddr::V4(handed),
            declared_port()
        )),
        "the box's declared port is published at its own hand, exactly where \
         the attach path binds its forwards"
    );

    let logged = capture.contents();
    let interim_line = logged
        .lines()
        .find(|line| {
            line.contains("action=\"loopback-hand-to-interim\"")
                && line.contains("session_name=\"web\"")
        })
        .unwrap_or_else(|| panic!("the ask's interim answer must be logged, got: {logged}"));
    assert!(
        interim_line.contains(&format!("from={handed}")) && interim_line.contains("to=127.0.0.1"),
        "the interim answer names the hand it refused and the interim it \
         took: {interim_line}"
    );
    let promotion_line = logged
        .lines()
        .find(|line| {
            line.contains("action=\"loopback-range-present-box\"")
                && line.contains("session_name=\"web\"")
        })
        .unwrap_or_else(|| panic!("the promotion must be logged, got: {logged}"));
    assert!(
        promotion_line.contains("from=127.0.0.1")
            && promotion_line.contains(&format!("to={handed}")),
        "the promotion names the interim it moved off and the hand it moved \
         to: {promotion_line}"
    );
}

/// `mode: None` is the deny-all default of a box that declared nothing.
pub(crate) fn dynamic_ingress_box_req(
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
    mode: Option<boxes::DynamicIngress>,
    range: Option<(u16, u16)>,
) -> minimald_rpc::CreateSessionRequest {
    let mut request = own_ip_box_req(name);
    let ingress = request
        .config
        .policy
        .ingress
        .as_mut()
        .expect("own_ip_box_req always declares an ingress policy");
    ingress.port_mappings.clear();
    ingress.dynamic_ingress = mode;
    ingress.dynamic_allowed_range = range;
    request.config.box_addresses = Some(boxes::BoxAddresses {
        switch_address: switch,
        loopback_address: loopback,
    });
    request
}

pub(crate) async fn finalize_dynamic_ingress_box(
    client: &mut TestClient,
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
    mode: Option<boxes::DynamicIngress>,
    range: Option<(u16, u16)>,
) -> BoxId {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let id = client
        .call::<CreateSession>(&dynamic_ingress_box_req(
            name, switch, loopback, mode, range,
        ))
        .await
        .unwrap()
        .id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    finalize_session(client, id).await;
    id
}

/// Declares one port and allows dynamic ingress over a range containing it. Unlike
/// [`dynamic_ingress_box_req`], which clears declared mappings, this keeps one.
fn declared_and_dynamic_ingress_box_req(
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
) -> minimald_rpc::CreateSessionRequest {
    let mut request = own_ip_box_req(name);
    let ingress = request
        .config
        .policy
        .ingress
        .as_mut()
        .expect("own_ip_box_req always declares an ingress policy");
    ingress.port_mappings = vec![boxes::PortMapping {
        external_port: 3000,
        internal_port: 3000,
        proto: boxes::IpProto::Tcp,
    }];
    ingress.dynamic_ingress = Some(boxes::DynamicIngress::Allow);
    ingress.dynamic_allowed_range = Some((3000, 3999));
    request.config.box_addresses = Some(boxes::BoxAddresses {
        switch_address: switch,
        loopback_address: loopback,
    });
    request
}

pub(crate) async fn finalize_declared_dynamic_ingress_box(
    client: &mut TestClient,
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
) -> BoxId {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let id = client
        .call::<CreateSession>(&declared_and_dynamic_ingress_box_req(
            name, switch, loopback,
        ))
        .await
        .unwrap()
        .id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    finalize_session(client, id).await;
    id
}

/// Reads one control request off `stream`: its head, then exactly `Content-Length` bytes of body,
/// so a kept-alive connection never blocks the read. `None` when the client went away mid-request.
pub(crate) async fn read_control_request(stream: &mut tokio::net::UnixStream) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(256);
    let mut scratch = [0u8; 512];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = stream.read(&mut scratch).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&scratch[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let body_len = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < body_len {
        let n = stream.read(&mut scratch).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&scratch[..n]);
    }
    let request_line = head.lines().next().unwrap_or_default().to_string();
    Some(format!(
        "{request_line}\n{}",
        String::from_utf8_lossy(&body)
    ))
}

/// A stand-in for the host gvproxy at the switch control socket. It serves one request per
/// connection with `status` and records each as `"<request line>\n<body>"`. A 500 answers as the
/// real forwarder answers a bind it cannot make. The harness spawns no real forwarder, so this is
/// the only control channel behind the publish verbs.
pub(crate) async fn fake_forwarder(
    sock: std::path::PathBuf,
    status: u16,
) -> (
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    scripted_forwarder(sock, vec![status]).await
}

/// A stand-in that answers each request with the next status of `script` and repeats the last,
/// so a test can have the switch accept one bind and refuse the next. Requests are recorded as
/// [`fake_forwarder`] does.
pub(crate) async fn scripted_forwarder(
    sock: std::path::PathBuf,
    script: Vec<u16>,
) -> (
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use tokio::io::AsyncWriteExt;
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent).expect("create the switch state dir");
    }
    let listener = tokio::net::UnixListener::bind(&sock).expect("bind the control socket");
    let served = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = served.clone();
    let server = crate::traced::spawn(async move {
        let mut script: std::collections::VecDeque<u16> = script.into();
        let last = *script.back().unwrap_or(&500);
        // The publish verbs open a fresh connection per request, so one at a time is enough.
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let Some(request) = read_control_request(&mut stream).await else {
                continue;
            };
            recorded.lock().expect("served lock").push(request);
            let status = script.pop_front().unwrap_or(last);
            let reason = if (200..300).contains(&status) {
                "OK"
            } else {
                "Internal Server Error"
            };
            // A peer that closed before the answer drained ends the round, and the next accept
            // serves the next one.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the answer's fate is not what the stand-in records; the request is"
            )]
            let _ = stream
                .write_all(
                    format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                )
                .await;
        }
    });
    (server, served)
}

#[derive(Clone)]
enum GateAnswer {
    With(u16),
    /// Record the request but hold the answer until the test's gate counter passes the held answers
    /// already resolved, then answer with this status.
    Held(u16),
}

/// [`scripted_forwarder`] with answers a test can hold. A held answer waits until the returned gate
/// passes the number of held answers already resolved, so sequential phases each get one in-flight
/// bind.
///
/// The script is keyed by port, because the watcher publishes wildcard listeners other tests hold
/// inside the box's range, and their requests must not take the answer or hold of a phase scripted
/// for its own port.
async fn gated_forwarder(
    sock: std::path::PathBuf,
    script: Vec<(u16, GateAnswer)>,
) -> (
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    tokio::sync::watch::Sender<u64>,
) {
    use tokio::io::AsyncWriteExt;
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent).expect("create the switch state dir");
    }
    let listener = tokio::net::UnixListener::bind(&sock).expect("bind the control socket");
    let served = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = served.clone();
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(0u64);
    let server = crate::traced::spawn(async move {
        let mut script = script;
        // Answers are sent from a task per connection, so a held bind never parks a request for
        // another port behind it.
        let mut held: u64 = 0;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let Some(request) = read_control_request(&mut stream).await else {
                continue;
            };
            let port = request_port(&request);
            recorded.lock().expect("served lock").push(request);
            let scripted = script
                .iter()
                .position(|(scripted, _)| Some(*scripted) == port)
                .map(|at| script.remove(at).1);
            let (status, hold) = match scripted.unwrap_or(GateAnswer::With(200)) {
                GateAnswer::With(status) => (status, None),
                GateAnswer::Held(status) => {
                    held += 1;
                    (status, Some(held - 1))
                }
            };
            let mut gate_rx = gate_rx.clone();
            crate::traced::spawn(async move {
                if let Some(before) = hold {
                    // A dropped gate (the test gone) answers rather than parking forever.
                    while *gate_rx.borrow() <= before {
                        if gate_rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
                let reason = if (200..300).contains(&status) {
                    "OK"
                } else {
                    "Internal Server Error"
                };
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the answer's fate is not what the stand-in records; the request is"
                )]
                let _ = stream
                    .write_all(
                        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n\r\n")
                            .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (server, served, gate_tx)
}

/// The port a control request's `local` names, if it names one.
fn request_port(request: &str) -> Option<u16> {
    let (_, rest) = request.split_once("\"local\":\"")?;
    let (local, _) = rest.split_once('"')?;
    local.rsplit_once(':')?.1.parse().ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_logs_dynamic_ingress() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    use minimald_rpc::{CreateSession, CreateSessionRequest};
    client
        .call::<CreateSession>(&dynamic_ingress_box_req(
            "dyn-allow-logged",
            std::net::Ipv4Addr::new(100, 64, 128, 31),
            std::net::Ipv4Addr::new(127, 0, 64, 31),
            Some(boxes::DynamicIngress::Allow),
            Some((3000, 3999)),
        ))
        .await
        .unwrap();
    client
        .call::<CreateSession>(&CreateSessionRequest::new(
            "dyn-bare-logged",
            paths::HostAbsPath::try_new("/uwu").unwrap(),
            boxes::NetworkMode::OwnIp,
            boxes::BoxPolicy::default(),
        ))
        .await
        .unwrap();

    let logged = capture.contents();
    for (name, facts) in [
        (
            "dyn-allow-logged",
            [
                "dynamic_ingress=allow",
                "dynamic_allowed_range=Some((3000, 3999))",
            ],
        ),
        (
            "dyn-bare-logged",
            ["dynamic_ingress=deny", "dynamic_allowed_range=None"],
        ),
    ] {
        let start_line = logged
            .lines()
            .find(|line| line.contains("session starts") && line.contains(name))
            .unwrap_or_else(|| {
                panic!("the session start must be logged for {name}, got: {logged}")
            });
        for fact in facts {
            assert!(
                start_line.contains(fact),
                "the start line must name {fact}, got: {start_line}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_unenrolled_local_rpc_evaluates_dynamic_ingress() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    // The hand is vouched for, so the publish binds at the address the box's name answers at.
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 21),
        std::net::Ipv4Addr::new(127, 0, 64, 21),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let db = finalize_dynamic_ingress_box(
        &mut client,
        "db",
        std::net::Ipv4Addr::new(100, 64, 128, 22),
        std::net::Ipv4Addr::new(127, 0, 64, 22),
        None,
        None,
    )
    .await;
    let web_handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    let db_handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(db))
        .await
        .unwrap()
        .expect("the unenrolled box resolves");
    // A publish needs a box standing behind it, so the allowing box runs one.
    web_handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = web_handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    web_handle
        .expose_dynamic(3000)
        .await
        .expect("a port the box's dynamic_ingress allows is published");
    match db_handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::DeniedByPolicy,
        )) => {}
        other => panic!("the deny-all default refuses the request: {other:?}"),
    }
    forwarder.abort();

    let served = served.lock().expect("served lock");
    assert_eq!(
        served.len(),
        1,
        "a denied request asks the switch nothing: {served:?}"
    );
    let (line, body) = served[0]
        .split_once('\n')
        .expect("the served request carries its request line and body");
    assert!(
        line.starts_with("POST /services/forwarder/expose "),
        "the publish rides the forwarder's expose verb: {served:?}"
    );
    let declared = crate::net::policy::expose_request(
        &boxes::PortMapping {
            external_port: 3000,
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
        },
        std::net::Ipv4Addr::new(127, 0, 64, 21),
        std::net::Ipv4Addr::new(100, 64, 128, 21),
    );
    assert_eq!(
        body,
        String::from_utf8(serde_json_lenient::to_vec(&declared).unwrap()).unwrap(),
        "the runtime publish is the request a declared mapping with the same \
         numbers takes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_allow_publishes_and_lists() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    // Addresses no other test's box uses: the live-gate table is process-wide.
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 96);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 96);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        // This test's own box name: the shared capture holds every test's lines, so each assertion
        // finds its line by box name.
        "listweb",
        switch,
        loopback,
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    // The relay gate is registered under the box's switch address, as the relay's spawn does.
    let gate = std::sync::Arc::new(crate::net::switch::BoxGate::for_box(
        "listweb".to_string(),
        switch,
        &boxes::BoxPolicy::default(),
        crate::net::SwitchSubnet::default(),
        None,
    ));
    crate::net::switch::register_live_gate_for_test(switch, &gate);
    let hostnames = manager.hostnames();
    hostnames
        .write()
        .expect("registry lock")
        .report_own_address(web, "listweb", switch, std::collections::BTreeMap::new());
    let before = {
        let route = hostnames
            .read()
            .expect("registry lock")
            .resolve("listweb.min.internal")
            .expect("the box's name resolves");
        crate::net::switch::proxied_request_verdict(None, &route, 3000)
    };
    assert!(
        matches!(before, crate::net::switch::ProxiedRequest::Refused(_)),
        "an unpublished port is refused through the proxy: {before:?}"
    );
    assert!(!gate.admits_tcp(3000));
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mapping = handle
        .expose_dynamic(3000)
        .await
        .expect("the allowed port publishes");
    let expected = minimald_rpc::LiveMapping {
        local: "127.0.64.96:3000".to_string(),
        internal_port: 3000,
        proto: boxes::IpProto::Tcp,
        pending: Some(false),
    };
    assert_eq!(
        mapping, expected,
        "the mapping names the box's own address at its own port number"
    );

    match handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AlreadyPublished {
                port: 3000,
                owner: crate::net::listeners::PublicationOwner::Expose,
                pending: false,
            },
        )) => {}
        other => panic!("a second request for a live port is a duplicate: {other:?}"),
    }
    forwarder.abort();
    assert_eq!(
        served.lock().expect("served lock").len(),
        1,
        "one mapping is one request"
    );

    let listed = mapping.clone();
    let by_name: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Name(
            "listweb".to_string(),
        ))
        .await;
    assert_eq!(
        by_name,
        minimald_rpc::Errorable::Ok(vec![listed.clone()]),
        "the live mapping is listed beside the declaration, by name"
    );
    let by_id: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Id(web))
        .await;
    assert_eq!(
        by_id,
        minimald_rpc::Errorable::Ok(vec![listed]),
        "the live mapping is listed beside the declaration, by id"
    );

    let logged = capture.contents();
    let line = logged
        .lines()
        .find(|line| {
            line.contains("dynamic ingress expose")
                && line.contains("name=listweb")
                && line.contains("outcome=\"published\"")
        })
        .unwrap_or_else(|| panic!("the publish must be logged, got: {logged}"));
    assert!(
        line.contains("port=3000")
            && line.contains("decision=allow")
            && line.contains("local=127.0.64.96:3000"),
        "the publish line names the box, the port, the decision and the \
         outcome: {line}"
    );
    assert!(
        gate.admits_tcp(3000),
        "the publish admits the port at the gate"
    );
    let route = hostnames
        .read()
        .expect("registry lock")
        .resolve("listweb.min.internal")
        .expect("the box's name resolves");
    assert_eq!(
        route.source(3000),
        Some(crate::net::dns::RouteSource::Runtime),
        "the route carries the exposed port as a runtime publish"
    );
    let local: std::net::SocketAddr = mapping.local.parse().expect("the mapping names a socket");
    assert_eq!(
        crate::net::switch::proxied_request_verdict(None, &route, 3000),
        crate::net::switch::ProxiedRequest::Forward(local),
        "the proxy forwards the exposed port to the forward the publish bound"
    );
    // The fake forwarder bound nothing, so the test stands in for the box behind the forward.
    let backend = tokio::net::TcpListener::bind(local)
        .await
        .expect("the mapping's address is free to stand in for the forward");
    crate::traced::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        while let Ok((mut sock, _)) = backend.accept().await {
            let mut scratch = [0u8; 1024];
            let _ = sock.read(&mut scratch).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let proxy = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("the proxy binds");
    let proxy_addr = proxy.local_addr().expect("the proxy has an address");
    crate::traced::spawn(crate::net::proxy::serve(
        proxy,
        crate::net::proxy::Router::new(
            std::sync::Arc::clone(&hostnames),
            crate::net::switch::proxied_request_verdict,
        ),
    ));
    let reached = crate::net::proxy::proxy_get(proxy_addr, "listweb.min.internal:3000").await;
    assert!(
        reached.contains("200 OK"),
        "the exposed port opens through the hostname proxy: {reached}"
    );
}

/// An expose decided `allow` admits its port at the box's relay gate in the same turn it publishes,
/// and the box's stop withdraws the admission. The gate is registered under the box's switch
/// address, as the relay's spawn registers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_allow_admits_the_port_at_the_box_gate_until_stop() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    // An address no other test's box uses: the live-gate table is
    // process-wide.
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 91);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "gateweb",
        switch,
        std::net::Ipv4Addr::new(127, 0, 64, 91),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let gate = std::sync::Arc::new(crate::net::switch::BoxGate::for_box(
        "gateweb".to_string(),
        switch,
        &boxes::BoxPolicy::default(),
        crate::net::SwitchSubnet::default(),
        None,
    ));
    crate::net::switch::register_live_gate_for_test(switch, &gate);
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, _served) = fake_forwarder(sock, 200).await;

    assert!(!gate.admits_tcp(3000), "nothing is published yet");
    handle
        .expose_dynamic(3000)
        .await
        .expect("the allowed port publishes");
    assert!(
        gate.admits_tcp(3000),
        "the published port is admitted at the box's relay gate"
    );
    assert!(
        !gate.admits_tcp(3001),
        "a port nobody published stays refused"
    );

    handle.stop().await;
    forwarder.abort();
    assert!(
        !gate.admits_tcp(3000),
        "the box's stop revokes the expose and withdraws its admission"
    );
}

/// A stand-in for the VM host daemon's guest report door. It reads one JSON request line per
/// connection, hands it to the test over `requests`, writes the reply the test sends on `replies`,
/// and holds the connection open until the reporter closes it.
pub(crate) async fn fake_report_door(
    door: impl Into<std::path::PathBuf>,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>,
    tokio::sync::mpsc::UnboundedSender<minimald_rpc::BoxControlReply>,
) {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
    let door = door.into();
    if let Some(parent) = door.parent() {
        std::fs::create_dir_all(parent).expect("create the report door's dir");
    }
    let listener = tokio::net::UnixListener::bind(&door).expect("bind the report door stand-in");
    let (requests_tx, requests) = tokio::sync::mpsc::unbounded_channel();
    let (replies, mut replies_rx) =
        tokio::sync::mpsc::unbounded_channel::<minimald_rpc::BoxControlReply>();
    let door_task = crate::traced::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (read, mut write) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read);
            let mut line = String::new();
            if reader.read_line(&mut line).await.is_err() || line.trim().is_empty() {
                continue;
            }
            let request =
                serde_json_lenient::from_str::<minimald_rpc::BoxControlRequest>(line.trim())
                    .expect("the report door's request line parses");
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the test may drop its receiver once it has its answer"
            )]
            let _ = requests_tx.send(request);
            let Some(reply) = replies_rx.recv().await else {
                return;
            };
            let mut reply_line =
                serde_json_lenient::to_string(&reply).expect("the report reply serialises");
            reply_line.push('\n');
            if write.write_all(reply_line.as_bytes()).await.is_err() {
                continue;
            }
            // The real door never closes a connection first, so the stand-in drains it until the
            // reporter drops it.
            let mut sink = [0u8; 512];
            loop {
                match reader.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    });
    (door_task, requests, replies)
}

/// An expose decided allow is reported to the VM host daemon's report door before it is published.
/// The caller hears nothing until the door answers, and the report carries the row's key, the port,
/// the protocol and the reporting side. The switch bind waits for the grant, because the host's
/// egress gate admits a bind only for a port the grant holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vm_backed_expose_reports_admission_to_host() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "vmrepweb",
        std::net::Ipv4Addr::new(100, 64, 128, 21),
        std::net::Ipv4Addr::new(127, 0, 64, 21),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock.clone(), 200).await;
    let door_sock = sock.with_file_name("report-door.sock");
    let (door, mut reports, replies) = fake_report_door(&door_sock).await;
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);

    let reporting = handle.clone();
    let expose = crate::traced::spawn(async move { reporting.expose_dynamic(3000).await });
    let request = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .expect("an expose decided allow reaches the VM host daemon's report door")
        .expect("the report door stand-in lives");
    assert!(
        !expose.is_finished(),
        "the publish is reported to the caller only after the VM host daemon \
         answered the port report"
    );
    assert!(
        served.lock().expect("served lock").is_empty(),
        "the switch is asked to bind only after the VM host daemon admitted \
         the port: {:?}",
        served.lock().expect("served lock")
    );
    assert_eq!(
        request,
        minimald_rpc::BoxControlRequest::AdmitPort(minimald_rpc::AdmitPortRequest {
            switch_address: std::net::Ipv4Addr::new(100, 64, 128, 21),
            port: 3000,
            proto: boxes::IpProto::Tcp,
            source: minimald_rpc::PortReportSource::Expose,
        }),
        "the report carries the row's own key, the port, the protocol and the \
         side that reported it"
    );

    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    let mapping = expose
        .await
        .expect("the expose task should not panic")
        .expect("the port the VM host daemon admitted publishes");
    assert_eq!(
        mapping,
        minimald_rpc::LiveMapping {
            local: "127.0.64.21:3000".to_string(),
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        },
        "the caller hears the mapping the host vouched for"
    );

    forwarder.abort();
    let served = served.lock().expect("served lock");
    assert_eq!(
        served.len(),
        1,
        "one publish is one request of the switch: {served:?}"
    );
    assert!(
        served[0].starts_with("POST /services/forwarder/expose "),
        "the one switch request is the forward's bind: {served:?}"
    );
    drop(served);
    drop(replies);
    door.abort();
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
}

/// A report the VM host daemon's grant refuses publishes nothing. The switch is never asked to
/// bind, the reservation is released so a second ask reaches the door again, no mapping is listed,
/// and the caller hears the grant's reason. The daemon logs one warn line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_admission_report_leaves_no_partial_mapping() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "vmrefweb",
        std::net::Ipv4Addr::new(100, 64, 128, 21),
        std::net::Ipv4Addr::new(127, 0, 64, 21),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock.clone(), 200).await;
    let door_sock = sock.with_file_name("report-door.sock");
    let (door, mut reports, replies) = fake_report_door(&door_sock).await;
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);

    let reporting = handle.clone();
    let expose = crate::traced::spawn(async move { reporting.expose_dynamic(3000).await });
    let request = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .expect("the publish reaches the VM host daemon's report door")
        .expect("the report door stand-in lives");
    assert_eq!(
        request,
        minimald_rpc::BoxControlRequest::AdmitPort(minimald_rpc::AdmitPortRequest {
            switch_address: std::net::Ipv4Addr::new(100, 64, 128, 21),
            port: 3000,
            proto: boxes::IpProto::Tcp,
            source: minimald_rpc::PortReportSource::Expose,
        }),
        "the refused report is the same shape an admitted one is: the row's \
         own key, the port, the protocol and the reporting side"
    );
    let refusal = "the box's host-held grant does not admit this port";
    replies
        .send(minimald_rpc::BoxControlReply::Error {
            error: refusal.to_string(),
        })
        .expect("the report door stand-in lives");
    match expose.await.expect("the expose task should not panic") {
        Err(crate::net::policy::ExposeFailure::Publish { port, source }) => {
            assert_eq!(port, 3000, "the failed publish names its port");
            assert!(
                source.to_string().contains(refusal),
                "the refused publish carries the grant's own reason: {source}"
            );
            assert!(
                source
                    .to_string()
                    .contains("the request to open the port was refused"),
                "the refused publish says who refused it: {source}"
            );
        }
        other => panic!("a report the grant refused must fail the publish: {other:?}"),
    }
    assert!(
        served.lock().expect("served lock").is_empty(),
        "a publish whose report the grant refused never asks the switch: {:?}",
        served.lock().expect("served lock")
    );

    let listed: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Name(
            "vmrefweb".to_string(),
        ))
        .await;
    assert_eq!(
        listed,
        minimald_rpc::Errorable::Ok(vec![]),
        "a publish the host refused leaves no live mapping listed"
    );

    let reporting = handle.clone();
    let expose = crate::traced::spawn(async move { reporting.expose_dynamic(3000).await });
    let request = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .expect("the second ask reaches the VM host daemon's report door")
        .expect("the report door stand-in lives");
    assert_eq!(
        request,
        minimald_rpc::BoxControlRequest::AdmitPort(minimald_rpc::AdmitPortRequest {
            switch_address: std::net::Ipv4Addr::new(100, 64, 128, 21),
            port: 3000,
            proto: boxes::IpProto::Tcp,
            source: minimald_rpc::PortReportSource::Expose,
        }),
        "the port the refusal unwound is publishable again: the set gave it back"
    );
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    expose
        .await
        .expect("the expose task should not panic")
        .expect("the port the host admitted on the second ask publishes");

    forwarder.abort();
    let served = served.lock().expect("served lock");
    assert_eq!(
        served.len(),
        1,
        "the refused publish never asked the switch to bind: {served:?}"
    );
    assert!(
        served[0].starts_with("POST /services/forwarder/expose "),
        "the second ask binds afresh: {served:?}"
    );
    drop(served);
    drop(replies);
    door.abort();
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);

    let logged = capture.contents();
    let line = logged
        .lines()
        .find(|line| {
            line.contains("the VM host daemon did not admit the port report")
                && line.contains("session_name=\"vmrefweb\"")
        })
        .unwrap_or_else(|| panic!("the refused report must say its warn line, got: {logged}"));
    assert!(
        line.contains("port=3000")
            && line.contains("reason")
            && line.contains(refusal)
            && line.contains("source=Expose"),
        "the refused report's line names the box, the port, the reporting \
         side and the reason: {line}"
    );
}

/// Drives Create, ConfigureLoadout and FinalizeSession for a self-allocated native box:
/// [`dynamic_ingress_box_req`] with no `box_addresses`, so the hostname registry is the only
/// place its address lives.
async fn finalize_self_allocated_dynamic_ingress_box(
    client: &mut TestClient,
    name: &str,
    mode: Option<boxes::DynamicIngress>,
    range: Option<(u16, u16)>,
) -> BoxId {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    let mut request = dynamic_ingress_box_req(
        name,
        std::net::Ipv4Addr::UNSPECIFIED,
        std::net::Ipv4Addr::UNSPECIFIED,
        mode,
        range,
    );
    request.config.box_addresses = None;
    let id = client.call::<CreateSession>(&request).await.unwrap().id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    finalize_session(client, id).await;
    id
}

/// A self-allocated box's runtime publish uses the address pair the hostname registry holds. It
/// binds at the published address and delivers to the lease its PTask reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_self_allocated_box_publishes_at_its_registered_address() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let web = finalize_self_allocated_dynamic_ingress_box(
        &mut client,
        "selfweb",
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let manager = server.state.box_manager().await;
    let registry = manager.hostnames();
    let published = registry
        .read()
        .expect("registry lock")
        .published_own_address(web)
        .expect("finalize publishes a self-allocated box at the answerer's grant");
    let lease = std::net::Ipv4Addr::new(100, 64, 128, 41);
    registry.write().expect("registry lock").report_own_address(
        web,
        "selfweb",
        lease,
        std::collections::BTreeMap::new(),
    );
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mapping = handle
        .expose_dynamic(3000)
        .await
        .expect("a self-allocated box's allowed port publishes");
    forwarder.abort();
    assert_eq!(
        mapping,
        minimald_rpc::LiveMapping {
            local: format!("{published}:3000"),
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        },
        "the mapping names the box's registered address at its own port number"
    );

    let served = served.lock().expect("served lock").clone();
    assert_eq!(served.len(), 1, "one mapping is one request: {served:?}");
    let (line, body) = served[0]
        .split_once('\n')
        .expect("the served request carries its request line and body");
    assert!(
        line.starts_with("POST /services/forwarder/expose "),
        "the publish rides the forwarder's expose verb: {served:?}"
    );
    let declared = crate::net::policy::expose_request(
        &boxes::PortMapping {
            external_port: 3000,
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
        },
        published,
        lease,
    );
    assert_eq!(
        body,
        String::from_utf8(serde_json_lenient::to_vec(&declared).unwrap()).unwrap(),
        "the runtime publish binds where the declared ports bind"
    );

    let live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Name(
            "selfweb".to_string(),
        ))
        .await;
    assert_eq!(
        live,
        minimald_rpc::Errorable::Ok(vec![minimald_rpc::LiveMapping {
            pending: Some(false),
            ..mapping
        }]),
        "the live mapping is listed beside the declaration"
    );
}

/// The typed refusals a self-allocated box answers when the registry holds no address pair: no
/// reported lease (the box is not attached yet) or no published address (a capability gap). Neither
/// is a policy deny, the switch is asked nothing, and no mapping is listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_self_allocated_box_without_a_registered_address_is_refused() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let web = finalize_self_allocated_dynamic_ingress_box(
        &mut client,
        "selfweb",
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let manager = server.state.box_manager().await;
    let registry = manager.hostnames();
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    match handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::NotAttached,
        )) => {}
        other => panic!("a box with no reported lease is refused as not attached: {other:?}"),
    }

    {
        let mut routes = registry.write().expect("registry lock");
        routes.report_own_address(
            web,
            "selfweb",
            std::net::Ipv4Addr::new(100, 64, 128, 42),
            std::collections::BTreeMap::new(),
        );
        routes.unpublish_own_address(web);
    }
    match handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::NoPublishedAddress,
        )) => {}
        other => panic!("a box with no published address is refused: {other:?}"),
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "a refused request asks the switch nothing"
    );

    let live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Id(web))
        .await;
    assert_eq!(
        live,
        minimald_rpc::Errorable::Ok(vec![]),
        "a refused box lists nothing"
    );
}

/// A denied request answers with the typed refusal, for a box that declares deny and for a box that
/// declares nothing. Neither asks the switch or lists a mapping.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_deny_typed_error() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    // Own box names: the captured log is shared across tests, so assertions find their lines by box
    // name.
    let closed = finalize_dynamic_ingress_box(
        &mut client,
        "denyclosed",
        std::net::Ipv4Addr::new(100, 64, 128, 31),
        std::net::Ipv4Addr::new(127, 0, 64, 31),
        Some(boxes::DynamicIngress::Deny),
        Some((3000, 3999)),
    )
    .await;
    let bare = finalize_dynamic_ingress_box(
        &mut client,
        "denybare",
        std::net::Ipv4Addr::new(100, 64, 128, 32),
        std::net::Ipv4Addr::new(127, 0, 64, 32),
        None,
        None,
    )
    .await;
    let manager = server.state.box_manager().await;
    let handles = [
        manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(closed))
            .await
            .unwrap()
            .expect("the denying box resolves"),
        manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(bare))
            .await
            .unwrap()
            .expect("the unenrolled box resolves"),
    ];
    let sock = handles[0]
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    for handle in &handles {
        match handle.expose_dynamic(3000).await {
            Err(crate::net::policy::ExposeFailure::Refused(
                crate::net::policy::ExposeRefusal::DeniedByPolicy,
            )) => {}
            other => panic!("a denied request answers the typed refusal: {other:?}"),
        }
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "a denied request asks the switch nothing"
    );

    let live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Id(closed))
        .await;
    assert_eq!(
        live,
        minimald_rpc::Errorable::Ok(vec![]),
        "the denying box lists nothing"
    );
    let live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Name(
            "denybare".to_string(),
        ))
        .await;
    assert_eq!(
        live,
        minimald_rpc::Errorable::Ok(vec![]),
        "the unenrolled box lists nothing"
    );

    let logged = capture.contents();
    for name in ["denyclosed", "denybare"] {
        let refused: Vec<&str> = logged
            .lines()
            .filter(|line| {
                line.contains("dynamic ingress expose") && line.contains(&format!("name={name}"))
            })
            .collect();
        assert_eq!(
            refused.len(),
            1,
            "one refused line per request for {name}, got: {logged}"
        );
        assert!(
            refused[0].contains("port=3000")
                && refused[0].contains("decision=deny")
                && refused[0].contains("reason=dynamic ingress is denied for this box"),
            "the refusal names the port, the decision and the reason: {}",
            refused[0]
        );
    }
}

/// A host-address box's caller facts are registered through the production path, so the hostname
/// proxy decides its requests from the node's address by its egress rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_address_box_registers_its_caller_facts() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_configured_box(&mut client, "hostcaller", "/uwu").await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the host-address box resolves");
    let record = handle.record().await.expect("the record reads");
    assert_eq!(record.network, boxes::NetworkMode::HostNet);

    let registry = manager.hostnames();
    let registry = registry.read().expect("registry lock");
    assert!(
        registry.has_unleased_callers(),
        "a host-address box is a caller with no switch lease"
    );
    assert!(
        registry
            .caller_owning(record.id, std::net::Ipv4Addr::LOCALHOST)
            .is_some(),
        "the proxy can name the host-address box by the socket it owns"
    );
}

/// A host-address box is answered before its stance is read, with the typed needs-no-exposing
/// refusal rather than a deny. It makes no decision, so nothing is audited, and the request logs
/// one info line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_host_address_answers_before_the_stance() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_configured_box(&mut client, "hostweb", "/uwu").await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the host-address box resolves");
    let record = handle.record().await.expect("the record reads");
    assert_eq!(record.network, boxes::NetworkMode::HostNet);

    match handle.expose_dynamic(3001).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::NeedsNoExposing {
                port: 3001,
                // The harness daemon is native, so the host's loopback
                // answers too.
                host_loopback: true,
            },
        )) => {}
        other => panic!("a host-address box's port needs no exposing: {other:?}"),
    }

    let logged = capture.contents();
    let lines: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("dynamic ingress expose") && line.contains("name=hostweb"))
        .collect();
    assert_eq!(lines.len(), 1, "one line per request, got: {logged}");
    assert!(
        lines[0].contains("port=3001")
            && lines[0].contains("outcome=\"needs no exposing\"")
            && !lines[0].contains("denied"),
        "the line says the port needs no exposing, not that it was denied: {}",
        lines[0]
    );
    let audit = crate::audit::log_path(
        server
            .state
            .minimal_state_dir()
            .await
            .as_utf8_path()
            .as_std_path(),
    );
    assert!(
        tokio::fs::metadata(&audit).await.is_err(),
        "no decision was made, so none is audited"
    );
}

/// A request that does not end in a publish leaves nothing behind. An out-of-range port is refused
/// before the switch is asked, and a bind the switch refuses leaves the list empty and the port
/// free to ask again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_rejected_leaves_no_partial_mapping() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 23),
        std::net::Ipv4Addr::new(127, 0, 64, 23),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 500).await;

    match handle.expose_dynamic(4500).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::OutOfRange {
                requested: 4500,
                range: (3000, 3999),
            },
        )) => {}
        other => panic!("a port outside the declared range is refused: {other:?}"),
    }
    assert!(
        served.lock().expect("served lock").is_empty(),
        "an out-of-range request asks the switch nothing"
    );

    match handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Publish { port: 3000, .. }) => {}
        other => panic!("a bind the switch refuses fails the publish: {other:?}"),
    }
    assert_eq!(
        served.lock().expect("served lock").len(),
        1,
        "one mapping is one request, and a failed one leaves nothing to undo"
    );

    let live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Id(web))
        .await;
    assert_eq!(
        live,
        minimald_rpc::Errorable::Ok(vec![]),
        "a rejected publish leaves no partial mapping"
    );
    match handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Publish { port: 3000, .. }) => {}
        other => panic!("the failed bind left the port free to be asked again: {other:?}"),
    }
    assert_eq!(
        served.lock().expect("served lock").len(),
        2,
        "the retry reached the switch again: nothing was recorded as live"
    );
    forwarder.abort();

    let logged = capture.contents();
    let refused_line = logged
        .lines()
        .find(|line| {
            line.contains("dynamic ingress expose")
                && line.contains("outcome=\"refused: out of range\"")
                && line.contains("port=4500")
        })
        .unwrap_or_else(|| panic!("the out-of-range refusal must be logged, got: {logged}"));
    assert!(
        refused_line.contains("reason=port 4500 is outside this box's --dynamic-range 3000-3999"),
        "the refusal names the port and the declared range: {refused_line}"
    );
    let failed_line = logged
        .lines()
        .find(|line| {
            line.contains("dynamic ingress expose")
                && line.contains("outcome=\"publish failed\"")
                && line.contains("port=3000")
        })
        .unwrap_or_else(|| panic!("the failed publish must be logged, got: {logged}"));
    assert!(
        failed_line.contains("returned HTTP 500"),
        "the failed publish names the switch's refusal: {failed_line}"
    );
}

/// A port outside `--dynamic-range` is refused with the range named, for an `allow` box and an
/// `ask` box alike. The `ask` box is refused before any prompt is routed. Neither keeps a mapping,
/// and the info line says `refused: out of range`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_out_of_range_refusal_names_range() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    for (name, stance, octet) in [
        ("rangeallow", boxes::DynamicIngress::Allow, 41),
        ("rangeask", boxes::DynamicIngress::Ask, 42),
    ] {
        let id = finalize_dynamic_ingress_box(
            &mut client,
            name,
            std::net::Ipv4Addr::new(100, 64, 128, octet),
            std::net::Ipv4Addr::new(127, 0, 64, octet),
            Some(stance),
            Some((3000, 3999)),
        )
        .await;
        let handle = manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the box resolves");
        let refusal = match handle.expose_dynamic(4500).await {
            Err(crate::net::policy::ExposeFailure::Refused(
                refusal @ crate::net::policy::ExposeRefusal::OutOfRange {
                    requested: 4500,
                    range: (3000, 3999),
                },
            )) => refusal,
            other => panic!("{name}: a port outside the range is refused by range: {other:?}"),
        };
        assert_eq!(
            refusal.for_caller(name, boxes::NetworkMode::OwnIp, 4500),
            "port 4500 is outside this box's --dynamic-range 3000-3999. Nothing was published.",
            "{name}: the refusal names the port and the range"
        );
        if stance == boxes::DynamicIngress::Ask {
            match handle.expose_dynamic(3000).await {
                Err(crate::net::policy::ExposeFailure::Refused(
                    crate::net::policy::ExposeRefusal::AskNeedsAnswer,
                )) => {}
                other => panic!("an in-range ask is routed to a prompt: {other:?}"),
            }
        }
        let live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
            .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Id(id))
            .await;
        assert_eq!(
            live,
            minimald_rpc::Errorable::Ok(vec![]),
            "{name}: a refused request leaves no mapping"
        );
    }
    let logged = capture.contents();
    for (name, decision) in [("rangeallow", "allow"), ("rangeask", "ask")] {
        let line = logged
            .lines()
            .find(|line| {
                line.contains("dynamic ingress expose")
                    && line.contains(&format!("name={name}"))
                    && line.contains("port=4500")
            })
            .unwrap_or_else(|| panic!("{name}: the refusal must be logged, got: {logged}"));
        assert!(
            line.contains("outcome=\"refused: out of range\"")
                && line.contains(&format!("decision={decision}"))
                && line
                    .contains("reason=port 4500 is outside this box's --dynamic-range 3000-3999"),
            "{name}: the line names the outcome, the port and the range: {line}"
        );
    }
}

/// Under an absent range verdict every box publishes at `127.0.0.1`, so exposing a port another box
/// holds there fails with the typed publish failure naming the port, never a fallback address. The
/// colliding box keeps no forward and lists no mapping, and the holder keeps its publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_colliding_on_shared_address_is_a_bind_error() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        // Own box names: the captured log is shared across tests, so the assertion finds the failed
        // publish by box name.
        "clashweb",
        std::net::Ipv4Addr::new(100, 64, 128, 31),
        std::net::Ipv4Addr::new(127, 0, 64, 31),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let db = finalize_dynamic_ingress_box(
        &mut client,
        "clashdb",
        std::net::Ipv4Addr::new(100, 64, 128, 32),
        std::net::Ipv4Addr::new(127, 0, 64, 32),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let web_handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the first box resolves");
    let db_handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(db))
        .await
        .unwrap()
        .expect("the second box resolves");
    web_handle
        .ensure_host("tester".to_string())
        .await
        .expect("the first box launches its host");
    db_handle
        .ensure_host("tester".to_string())
        .await
        .expect("the second box launches its host");
    let sock = web_handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = scripted_forwarder(sock, vec![200, 500]).await;

    let held = web_handle
        .expose_dynamic(3000)
        .await
        .expect("the first box's publish holds the shared address's port");
    assert_eq!(
        held.local, "127.0.0.1:3000",
        "under an absent range both boxes publish at the interim"
    );

    match db_handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Publish { port: 3000, source }) => {
            assert!(
                source.to_string().contains("returned HTTP 500"),
                "the bind failure names the switch's refusal: {source}"
            );
        }
        other => panic!("a bind on an address another box holds is the publish failure: {other:?}"),
    }
    forwarder.abort();

    let served = served.lock().expect("served lock").clone();
    assert_eq!(
        served.len(),
        2,
        "one request per publish, and no third for a fallback: {served:?}"
    );
    let (line, body) = served[1]
        .split_once('\n')
        .expect("the served request carries its request line and body");
    assert!(
        line.starts_with("POST /services/forwarder/expose "),
        "the colliding publish rides the forwarder's expose verb: {served:?}"
    );
    let colliding = crate::net::policy::expose_request(
        &boxes::PortMapping {
            external_port: 3000,
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
        },
        std::net::Ipv4Addr::LOCALHOST,
        std::net::Ipv4Addr::new(100, 64, 128, 32),
    );
    assert_eq!(
        body,
        String::from_utf8(serde_json_lenient::to_vec(&colliding).unwrap()).unwrap(),
        "the refused bind is the request at the shared address, never a \
         fallback one"
    );

    let db_live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Id(db))
        .await;
    assert_eq!(
        db_live,
        minimald_rpc::Errorable::Ok(vec![]),
        "the colliding box lists no mapping: its bind was never made"
    );
    let web_live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Id(web))
        .await;
    assert_eq!(
        web_live,
        minimald_rpc::Errorable::Ok(vec![minimald_rpc::LiveMapping {
            local: "127.0.0.1:3000".to_string(),
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        }]),
        "the first box's publish is untouched by the collision"
    );

    let logged = capture.contents();
    let line = logged
        .lines()
        .find(|line| line.contains("dynamic ingress expose") && line.contains("name=clashdb"))
        .unwrap_or_else(|| panic!("the failed publish must be logged, got: {logged}"));
    assert!(
        line.contains("port=3000")
            && line.contains("decision=allow")
            && line.contains("outcome=\"publish failed\"")
            && line.contains("returned HTTP 500"),
        "the failed publish names the box, the port, the decision and the \
         switch's refusal: {line}"
    );
}

/// The runtime publish binds at the hostname registry's published own address, never at the raw
/// handed loopback address. Under an absent range the hand is unvouched, so finalize published the
/// `127.0.0.1` interim, and the hand's `switch_address` stays what the forward delivers to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_publishes_at_the_registered_address() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Absent);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "web",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        std::net::Ipv4Addr::new(127, 0, 64, 9),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    assert_eq!(
        manager
            .hostnames()
            .read()
            .expect("registry lock")
            .published_own_address(web),
        Some(std::net::Ipv4Addr::LOCALHOST),
        "under an absent range the hand is unvouched, so the finalize \
         publishes the interim — the address the registry holds"
    );
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mapping = handle
        .expose_dynamic(3000)
        .await
        .expect("the allowed port publishes at the registered address");
    forwarder.abort();
    assert_eq!(
        mapping.local, "127.0.0.1:3000",
        "the mapping names the registered address — the interim the box \
         publishes at — never the raw handed loopback address"
    );

    let served = served.lock().expect("served lock").clone();
    assert_eq!(served.len(), 1, "one mapping is one request: {served:?}");
    let (line, body) = served[0]
        .split_once('\n')
        .expect("the served request carries its request line and body");
    assert!(
        line.starts_with("POST /services/forwarder/expose "),
        "the publish rides the forwarder's expose verb: {served:?}"
    );
    let declared = crate::net::policy::expose_request(
        &boxes::PortMapping {
            external_port: 3000,
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
        },
        std::net::Ipv4Addr::LOCALHOST,
        std::net::Ipv4Addr::new(100, 64, 128, 9),
    );
    assert_eq!(
        body,
        String::from_utf8(serde_json_lenient::to_vec(&declared).unwrap()).unwrap(),
        "the publish binds where the declared ports bind — the registry's \
         published address — and delivers to the hand's switch address"
    );

    let live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Name(
            "web".to_string(),
        ))
        .await;
    assert_eq!(
        live,
        minimald_rpc::Errorable::Ok(vec![minimald_rpc::LiveMapping {
            local: "127.0.0.1:3000".to_string(),
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        }]),
        "the live mapping names the registered address the publish bound at"
    );
}

/// A stopped box is refused with the not-running typed error. Stop keeps the record `active`, but
/// the actor it resurrects holds no host. The switch is asked nothing and no mapping is listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_on_stopped_box_refused() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        // Own box name: the captured log is shared across tests, so the assertion finds the refusal
        // by box name.
        "stopweb",
        std::net::Ipv4Addr::new(100, 64, 128, 9),
        std::net::Ipv4Addr::new(127, 0, 64, 9),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the box resolves while it runs");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    handle.stop().await;
    manager.evict(web).await;
    let stopped = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("a stopped box's record still resolves, still active");
    match stopped.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::NotRunning,
        )) => {}
        other => panic!("an expose on a stopped box is refused as not running: {other:?}"),
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "a stopped box asks the switch nothing: no forward is bound for a \
         box that is not running"
    );
    let live: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Id(web))
        .await;
    assert_eq!(
        live,
        minimald_rpc::Errorable::Ok(vec![]),
        "a stopped box lists no mapping"
    );

    let logged = capture.contents();
    let line = logged
        .lines()
        .find(|line| line.contains("dynamic ingress expose") && line.contains("name=stopweb"))
        .unwrap_or_else(|| panic!("the refused request must be logged, got: {logged}"));
    assert!(
        line.contains("port=3000")
            && line.contains("decision=allow")
            && line.contains("outcome=\"refused\"")
            && line
                .contains("reason=this box is not running, so there is nothing to open a port on"),
        "the refusal names the box, the port, the decision and the reason: {line}"
    );
}

/// The no-published-address refusal is its own typed error, never a policy deny. The log says the
/// decision was allow and the refusal was the missing publish, so a diagnostics bundle cannot read
/// it as the box denying.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_without_published_address_is_not_a_policy_deny() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let web = finalize_self_allocated_dynamic_ingress_box(
        &mut client,
        // Own box name: the captured log is shared across tests, so the assertion finds the refusal
        // by box name.
        "nopubweb",
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let manager = server.state.box_manager().await;
    let registry = manager.hostnames();
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    registry.write().expect("registry lock").report_own_address(
        web,
        "nopubweb",
        std::net::Ipv4Addr::new(100, 64, 128, 42),
        std::collections::BTreeMap::new(),
    );
    registry
        .write()
        .expect("registry lock")
        .unpublish_own_address(web);
    match handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::NoPublishedAddress,
        )) => {}
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::DeniedByPolicy,
        )) => panic!(
            "a missing publish is a capability gap, not the box denying: \
             the refusal must not read as a policy deny"
        ),
        other => panic!("a box with no published address is refused as such: {other:?}"),
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "a refused request asks the switch nothing"
    );

    let logged = capture.contents();
    let line = logged
        .lines()
        .find(|line| line.contains("dynamic ingress expose") && line.contains("name=nopubweb"))
        .unwrap_or_else(|| panic!("the refused request must be logged, got: {logged}"));
    assert!(
        line.contains("port=3000")
            && line.contains("decision=allow")
            && line.contains("outcome=\"refused\"")
            && line.contains("reason=this box was given no address on the host to open a port at"),
        "the line says the decision was allow and the refusal was the missing \
         publish: {line}"
    );
}

/// Every expose request leaves exactly one log line naming the box, the port, the decision and the
/// outcome: published, policy refusal, duplicate refusal or failed publish. Paths no actor sees log
/// in the env channel instead, and its test lives in `env`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_logs_every_path() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);

    // Own box names: the captured log is shared across tests, so each request's line is found by
    // box name.
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "pathweb",
        std::net::Ipv4Addr::new(100, 64, 128, 25),
        std::net::Ipv4Addr::new(127, 0, 64, 25),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let web_handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    web_handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let (web_forwarder, web_served) = fake_forwarder(
        web_handle
            .net_switch()
            .await
            .unwrap()
            .lock()
            .await
            .control_socket(),
        200,
    )
    .await;
    web_handle
        .expose_dynamic(3000)
        .await
        .expect("the allowed port publishes");
    match web_handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AlreadyPublished {
                port: 3000,
                owner: crate::net::listeners::PublicationOwner::Expose,
                pending: false,
            },
        )) => {}
        other => panic!("the second request for a live port is a duplicate: {other:?}"),
    }

    let closed = finalize_dynamic_ingress_box(
        &mut client,
        "pathclosed",
        std::net::Ipv4Addr::new(100, 64, 128, 26),
        std::net::Ipv4Addr::new(127, 0, 64, 26),
        None,
        None,
    )
    .await;
    let closed_handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(closed))
        .await
        .unwrap()
        .expect("the unenrolled box resolves");
    match closed_handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::DeniedByPolicy,
        )) => {}
        other => panic!("the deny-all default refuses the request: {other:?}"),
    }
    // No switch stand-in is bound for this box, so the typed refusal also proves the switch was
    // never asked: a request that reached one would fail with a connection error.

    // The daemon's switch control socket is one shared path, so the 500 stand-in takes it over from
    // the 200 one.
    let broken = finalize_dynamic_ingress_box(
        &mut client,
        "pathbroken",
        std::net::Ipv4Addr::new(100, 64, 128, 27),
        std::net::Ipv4Addr::new(127, 0, 64, 27),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let broken_handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(broken))
        .await
        .unwrap()
        .expect("the broken box resolves");
    broken_handle
        .ensure_host("tester".to_string())
        .await
        .expect("the broken box launches its host");
    web_forwarder.abort();
    let broken_sock = broken_handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    std::fs::remove_file(&broken_sock).ok();
    let (broken_forwarder, broken_served) = fake_forwarder(broken_sock, 500).await;
    match broken_handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Publish { port: 3000, .. }) => {}
        other => panic!("a bind the switch refuses fails the publish: {other:?}"),
    }
    broken_forwarder.abort();
    assert_eq!(
        web_served.lock().expect("served lock").len(),
        1,
        "one mapping is one request"
    );
    assert_eq!(
        broken_served.lock().expect("served lock").len(),
        1,
        "the failed publish asked the switch once"
    );

    let logged = capture.contents();
    let lines_for = |name: &str| -> Vec<&str> {
        logged
            .lines()
            .filter(|line| {
                line.contains("dynamic ingress expose") && line.contains(&format!("name={name}"))
            })
            .collect()
    };
    assert_eq!(
        lines_for("pathweb").len(),
        2,
        "one line per request at the publishing box, got: {logged}"
    );
    assert_eq!(
        lines_for("pathclosed").len(),
        1,
        "the unenrolled box's refusal says its one line, got: {logged}"
    );
    assert_eq!(
        lines_for("pathbroken").len(),
        1,
        "the broken box's failed publish says its one line, got: {logged}"
    );
    let line_for = |name: &str, outcome: &str| {
        logged
            .lines()
            .find(|line| {
                line.contains("dynamic ingress expose")
                    && line.contains(&format!("name={name}"))
                    && line.contains(&format!("outcome=\"{outcome}\""))
            })
            .unwrap_or_else(|| panic!("a line per outcome, got: {logged}"))
    };
    let published = line_for("pathweb", "published");
    assert!(
        published.contains("port=3000")
            && published.contains("decision=allow")
            && published.contains("local=127.0.64.25:3000"),
        "the publish line names the box, the port, the decision and the \
         address it bound: {published}"
    );
    let duplicate = line_for("pathweb", "refused");
    assert!(
        duplicate.contains("port=3000")
            && duplicate.contains("decision=allow")
            && duplicate.contains("reason=port 3000 is published already by this box"),
        "the duplicate refusal names the port and the reason: {duplicate}"
    );
    let denied = line_for("pathclosed", "refused");
    assert!(
        denied.contains("port=3000")
            && denied.contains("decision=deny")
            && denied.contains("reason=dynamic ingress is denied for this box"),
        "the policy refusal names the decision and the reason: {denied}"
    );
    let failed = line_for("pathbroken", "publish failed");
    assert!(
        failed.contains("port=3000")
            && failed.contains("decision=allow")
            && failed.contains("returned HTTP 500"),
        "the failed publish names the switch's refusal: {failed}"
    );
}

/// The ingress policy of a seeded listen plan's gate: allow over `range`, declaring nothing, as the
/// box's record carries.
fn listen_policy_over(range: (u16, u16)) -> boxes::BoxPolicy {
    boxes::BoxPolicy::new(
        None,
        Some(boxes::IngressPolicy {
            port_mappings: vec![],
            dynamic_allowed_range: Some(range),
            dynamic_ingress: Some(boxes::DynamicIngress::Allow),
        }),
    )
}

/// A listening socket on the any address, so a box's watcher sees the port as the box's own
/// listener.
pub(crate) fn listening_socket() -> std::net::TcpListener {
    std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
        .expect("bind a listening socket")
}

pub(crate) fn port_of(listener: &std::net::TcpListener) -> u16 {
    listener
        .local_addr()
        .expect("a bound listener names its address")
        .port()
}

/// Awaits `what` until it holds or fails. The box's watcher polls on its own cadence, so a fact it
/// owes arrives on a later poll.
pub(crate) async fn soon(mut what: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !what() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the box did not reach the awaited state in the bound"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The box's live ingress rows, read until `holds` accepts them or the proof fails. The watcher
/// commits and withdraws rows on its own cadence.
async fn listed_once(
    handle: &crate::box_actor::BoxHandle,
    holds: impl Fn(&crate::box_actor::LiveIngressRows) -> bool,
) -> crate::box_actor::LiveIngressRows {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let rows = handle.live_ingress().await.expect("the actor answers");
        if holds(&rows) {
            return rows;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the box's live ingress did not reach the awaited rows in the bound: {rows:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The control requests the fake forwarder served that bind `published:port`, from either of the
/// box's runtime surfaces.
fn served_naming(
    served: &std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    published: std::net::Ipv4Addr,
    port: u16,
) -> Vec<String> {
    served
        .lock()
        .expect("served lock")
        .iter()
        .filter(|record| record.contains(&format!("\"local\":\"{published}:{port}\"")))
        .cloned()
        .collect()
}

/// An own-address box that allows dynamic ingress over `range`, launched with a listen plan seeded
/// into its mock launch, so its host starts the listen watcher. The plan holds the lease, published
/// address and control channel the record and switch already name, and a gate over the record's
/// policy.
///
/// The fake forwarder bound here takes over the switch's shared control socket, so a test that
/// needs a second box builds it itself. Returns the handle, the seeded gate and the forwarder's
/// record of every request it served.
pub(crate) async fn box_with_listen_plan(
    client: &mut TestClient,
    manager: &crate::box_manager::BoxManagerHandle,
    name: &str,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
    range: (u16, u16),
) -> (
    crate::box_actor::BoxHandle,
    std::sync::Arc<crate::net::switch::BoxGate>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    let (handle, gate, served, _gate, _id) = box_with_scripted_plan(
        client,
        manager,
        name,
        true,
        switch,
        loopback,
        range,
        Vec::new(),
    )
    .await;
    (handle, gate, served)
}

/// [`box_with_listen_plan`] over a gated stand-in: the forwarder answers each request with the next
/// answer `script` holds for its port, and held answers wait on a gate the test advances. The box's
/// session id comes back too, to reach the publication set through the seam.
///
/// `handed` says whether the box is a registered one, its creator handing it `switch` and
/// `loopback`, or a self-allocated one whose registry row the fixture pins at the same pair. A
/// registered box's first launch binds its host-side row and no later launch may run, so a test
/// that relaunches the box builds it unhanded.
#[expect(
    clippy::too_many_arguments,
    reason = "a test fixture; each caller names every fact of the box it builds"
)]
async fn box_with_scripted_plan(
    client: &mut TestClient,
    manager: &crate::box_manager::BoxManagerHandle,
    name: &str,
    handed: bool,
    switch: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
    range: (u16, u16),
    script: Vec<(u16, GateAnswer)>,
) -> (
    crate::box_actor::BoxHandle,
    std::sync::Arc<crate::net::switch::BoxGate>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    tokio::sync::watch::Sender<u64>,
    boxes::BoxId,
) {
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let id = if handed {
        finalize_dynamic_ingress_box(
            client,
            name,
            switch,
            loopback,
            Some(boxes::DynamicIngress::Allow),
            Some(range),
        )
        .await
    } else {
        let id = finalize_self_allocated_dynamic_ingress_box(
            client,
            name,
            Some(boxes::DynamicIngress::Allow),
            Some(range),
        )
        .await;
        // The registry is the only place a self-allocated box's addresses live, so pin them there.
        let registry = manager.hostnames();
        let mut registry = registry.write().expect("registry lock");
        registry.publish_own_address(id, name, loopback, std::collections::BTreeSet::new());
        registry.report_own_address(id, name, switch, std::collections::BTreeMap::new());
        id
    };
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    // Bound before the launch, so the watcher's first publish reaches a forwarder.
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (_forwarder, served, gate_sender) = gated_forwarder(sock.clone(), script).await;
    let gate = std::sync::Arc::new(crate::net::switch::BoxGate::for_box(
        name.to_string(),
        switch,
        &listen_policy_over(range),
        crate::net::SwitchSubnet::default(),
        None,
    ));
    crate::box_actor::listen_plan_seam::seed(
        id,
        crate::box_actor::listen_plan_seam::Seeded {
            lease: switch,
            published: loopback,
            control: crate::net::policy::ControlChannel::Unix(sock),
            gate: std::sync::Arc::clone(&gate),
        },
    );
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box launches its host");
    (handle, gate, served, gate_sender, id)
}

/// While the audit log refuses the allow's record, the runtime-facts reply names the permitted port
/// as unpublished with the log it could not write, and lists no reachable row for it. Once the log
/// takes records again the watcher publishes and the warning clears.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_facts_name_a_listen_the_audit_log_refused() {
    use minimald_rpc::{GetSessionRuntimeFacts, GetSessionRuntimeFactsRequest};
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    // A free port number for the box's range; the listener binds it only
    // once the audit log refuses, so the box's own creation audits freely.
    let port = port_of(&listening_socket());
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 94);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 94);
    let (handle, gate, _served, _gate_sender, id) = box_with_scripted_plan(
        &mut client,
        &manager,
        "unaudited",
        true,
        switch,
        loopback,
        (port, port),
        Vec::new(),
    )
    .await;
    let state_dir = server.state.minimal_state_dir().await;
    let state_dir = state_dir.as_utf8_path().as_std_path().to_path_buf();
    let planted = state_dir.join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::os::unix::fs::symlink(&planted, state_dir.join("audit")).unwrap();
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .expect("bind the box's listener on its range's port");

    listed_once(&handle, |rows| rows.unaudited_listen_ports == vec![port]).await;
    let facts = client
        .call::<GetSessionRuntimeFacts>(&GetSessionRuntimeFactsRequest::Id(id))
        .await
        .unwrap();
    assert_eq!(facts.unaudited_listen_ports, vec![port]);
    assert_eq!(
        facts.audit_log.as_deref(),
        Some(
            crate::audit::log_path(&state_dir)
                .display()
                .to_string()
                .as_str()
        ),
        "the warning names the log that refused the record"
    );
    assert!(
        !gate.admits_tcp(port),
        "the unaudited listen is not admitted"
    );
    assert!(
        handle
            .live_ingress()
            .await
            .expect("the actor answers")
            .listened
            .is_empty(),
        "no reachable row is listed for a port the gate refuses"
    );

    std::fs::remove_file(state_dir.join("audit")).unwrap();
    soon(|| gate.admits_tcp(port)).await;
    listed_once(&handle, |rows| rows.unaudited_listen_ports.is_empty()).await;
    let facts = client
        .call::<GetSessionRuntimeFacts>(&GetSessionRuntimeFactsRequest::Id(id))
        .await
        .unwrap();
    assert!(facts.unaudited_listen_ports.is_empty());
    assert!(facts.audit_log.is_none());
    drop(listener);
}

/// A port one surface holds is bound once. A port the watcher published, asked for by `min net
/// expose`, is answered as published already and the switch is asked nothing. A port `min net
/// expose` published is skipped by the watcher with one settlement line, never a bind or a retry
/// under backoff. Each surface withdraws only its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listen_publish_and_runtime_expose_never_double_bind() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let listen_port_socket = listening_socket();
    let listen_port = port_of(&listen_port_socket);
    let exposed_port = port_of(&listening_socket());
    let range = (listen_port.min(exposed_port), listen_port.max(exposed_port));
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 71);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 71);
    let (handle, gate, served) =
        box_with_listen_plan(&mut client, &manager, "ownboth", switch, loopback, range).await;

    // The publication is written into the box's shared set before the gate admits it, so waiting on
    // the admission waits on the record the refusal below reads.
    soon(|| gate.admits_tcp(listen_port)).await;
    assert_eq!(
        served_naming(&served, loopback, listen_port).len(),
        1,
        "the listening port is published once: {:?}",
        served.lock().expect("served lock")
    );

    match handle.expose_dynamic(listen_port).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::ListenPublished { port: asked, local },
        )) => {
            assert_eq!(asked, listen_port);
            assert_eq!(local, std::net::SocketAddr::from((loopback, listen_port)));
        }
        other => panic!("a port the watcher published is published already: {other:?}"),
    }
    assert_eq!(
        served_naming(&served, loopback, listen_port).len(),
        1,
        "the answered request asks the switch nothing: {:?}",
        served.lock().expect("served lock")
    );

    let mapping = handle
        .expose_dynamic(exposed_port)
        .await
        .expect("the free port publishes");
    assert_eq!(
        mapping,
        minimald_rpc::LiveMapping {
            local: format!("{loopback}:{exposed_port}"),
            internal_port: exposed_port,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        },
        "the expose binds where the box's watcher binds, at its own port number"
    );
    // The range spans two ephemeral ports, so other tests' listeners can land in it and be listed
    // too. Read the listen rows for this test's ports.
    let rows = handle.live_ingress().await.expect("the actor answers");
    assert_eq!(
        rows.exposed,
        vec![mapping],
        "the runtime publish is listed as the box's live ingress: {rows:?}"
    );
    assert_eq!(
        rows.listened
            .iter()
            .filter(|row| row.internal_port == listen_port)
            .collect::<Vec<_>>(),
        vec![&minimald_rpc::LiveMapping {
            local: format!("{loopback}:{listen_port}"),
            internal_port: listen_port,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        }],
        "the listen publication is listed once as the box's live ingress: {rows:?}"
    );
    assert!(
        rows.listened
            .iter()
            .all(|row| row.internal_port != exposed_port),
        "the exposed port is never also a listen row: {rows:?}"
    );
    let second_listener =
        std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, exposed_port))
            .expect("the box's process listens on the exposed port");
    soon(|| {
        let logged = capture.contents();
        logged.lines().any(|line| {
            line.contains("left a listening port the runtime expose already published")
                && line.contains("session=ownboth")
                && line.contains(&format!("port={exposed_port}"))
        })
    })
    .await;

    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(
        served_naming(&served, loopback, exposed_port).len(),
        1,
        "the expose's publication is the only forward the port ever got: {:?}",
        served.lock().expect("served lock")
    );
    let logged = capture.contents();
    assert_eq!(
        logged
            .lines()
            .filter(|line| {
                line.contains("left a listening port the runtime expose already published")
                    && line.contains("session=ownboth")
            })
            .count(),
        1,
        "the skip is one line, not one per poll: {logged}"
    );

    drop(listen_port_socket);
    soon(|| served_naming(&served, loopback, listen_port).len() == 2).await;
    let listen_records = served_naming(&served, loopback, listen_port);
    assert!(
        listen_records[1].starts_with("POST /services/forwarder/unexpose "),
        "the watcher's own withdrawal unpublishes its port: {listen_records:?}"
    );
    let rows = listed_once(&handle, |rows| {
        rows.listened
            .iter()
            .all(|row| row.internal_port != listen_port)
    })
    .await;
    assert_eq!(
        rows.exposed
            .iter()
            .map(|row| row.internal_port)
            .collect::<Vec<_>>(),
        vec![exposed_port],
        "the expose's row outlives the listen's: {rows:?}"
    );

    drop(second_listener);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(
        served_naming(&served, loopback, exposed_port).len(),
        1,
        "no surface withdraws a publication it does not own: {:?}",
        served.lock().expect("served lock")
    );

    handle.stop().await;
    assert_eq!(
        served_naming(&served, loopback, listen_port).len(),
        2,
        "the watcher's publication came down when its listener closed, and \
         nothing else ever named the port: {:?}",
        served.lock().expect("served lock")
    );
    let exposed_records = served_naming(&served, loopback, exposed_port);
    assert_eq!(
        exposed_records.len(),
        2,
        "the expose's publication comes down once, with the box: {exposed_records:?}"
    );
    assert!(
        exposed_records[1].starts_with("POST /services/forwarder/unexpose "),
        "the publisher's own withdrawal is the one that came down: {exposed_records:?}"
    );

    let logged = capture.contents();
    let publish_line = logged
        .lines()
        .find(|line| {
            line.contains("session=ownboth")
                && line.contains("published a listening port on the box's address")
                && line.contains(&format!("port={listen_port}"))
        })
        .unwrap_or_else(|| panic!("the watcher's publish is one line, got: {logged}"));
    assert!(
        publish_line.contains("owner=listen"),
        "the publication line names the surface that owns it: {publish_line}"
    );
    let skip_line = logged
        .lines()
        .find(|line| {
            line.contains("session=ownboth")
                && line.contains("left a listening port the runtime expose already published")
        })
        .unwrap_or_else(|| panic!("the skip is one line, got: {logged}"));
    assert!(
        skip_line.contains("owner=expose") && skip_line.contains(&format!("port={exposed_port}")),
        "the skip line names the expose surface's publication and the port it \
         holds: {skip_line}"
    );
    let answer_line = logged
        .lines()
        .find(|line| {
            line.contains("name=ownboth")
                && line.contains("dynamic ingress expose")
                && line.contains("outcome=\"published already\"")
                && line.contains(&format!("port={listen_port}"))
        })
        .unwrap_or_else(|| panic!("the published-already answer is one line, got: {logged}"));
    assert!(
        answer_line.contains("owner=listen")
            && answer_line.contains(&format!(
                "reason=port {listen_port} is published already at {loopback}:{listen_port}"
            )),
        "the answer names the owner that holds the port and the reason it \
         gave: {answer_line}"
    );
    let expose_line = logged
        .lines()
        .find(|line| {
            line.contains("name=ownboth")
                && line.contains("dynamic ingress expose")
                && line.contains("outcome=\"published\"")
                && line.contains(&format!("port={exposed_port}"))
        })
        .unwrap_or_else(|| panic!("the expose's publish is one line, got: {logged}"));
    assert!(
        expose_line.contains("owner=expose"),
        "the expose's publication line names its owner: {expose_line}"
    );
}

/// A port the watcher published, asked for by the box's own `min net expose`, is the goal met
/// rather than a refusal. The answer carries the address, the switch is asked nothing, the request
/// logs one line naming the listener's publication, and the decision is one `published` record. The
/// publication stays the listener's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_on_listen_published_port_answers_published_already() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let listener = listening_socket();
    let port = port_of(&listener);
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 72);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 72);
    let (handle, gate, served) = box_with_listen_plan(
        &mut client,
        &manager,
        "ownlisten",
        switch,
        loopback,
        (port, port),
    )
    .await;

    soon(|| gate.admits_tcp(port)).await;
    match handle.expose_dynamic(port).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            refusal @ crate::net::policy::ExposeRefusal::ListenPublished { port: asked, local },
        )) => {
            assert_eq!(asked, port);
            assert_eq!(
                local,
                std::net::SocketAddr::from((loopback, port)),
                "the answer names where the listener's publication answers"
            );
            assert_eq!(
                refusal.for_caller("ownlisten", boxes::NetworkMode::OwnIp, port),
                format!(
                    "port {port} is published already at {loopback}:{port}, because a \
                     process in this box is listening on it. It is unpublished when that \
                     process stops listening on it."
                ),
                "the in-box line says the port is published, and for how long"
            );
        }
        other => panic!("the runtime expose answers the listener's publication: {other:?}"),
    }

    let requests = served_naming(&served, loopback, port);
    assert_eq!(requests.len(), 1, "the port was bound once: {requests:?}");
    assert!(
        requests[0].starts_with("POST /services/forwarder/expose "),
        "the one bind is the watcher's publish: {requests:?}"
    );
    assert_eq!(
        handle.live_ingress().await.expect("the actor answers"),
        crate::box_actor::LiveIngressRows {
            exposed: Vec::new(),
            listened: vec![minimald_rpc::LiveMapping {
                local: format!("{loopback}:{port}"),
                internal_port: port,
                proto: boxes::IpProto::Tcp,
                pending: Some(false),
            }],
            unaudited_listen_ports: Vec::new(),
        },
        "the expose published nothing of its own; the listen's publication is listed once"
    );

    let logged = capture.contents();
    let line = logged
        .lines()
        .find(|line| {
            line.contains("dynamic ingress expose")
                && line.contains("name=ownlisten")
                && line.contains("outcome=\"published already\"")
        })
        .unwrap_or_else(|| panic!("the request is one line, got: {logged}"));
    assert!(
        line.contains(&format!("port={port}"))
            && line.contains("owner=listen")
            && line.contains(&format!(
                "reason=port {port} is published already at {loopback}:{port}"
            )),
        "the line names the port, the owner holding it, and the reason: {line}"
    );

    let log = crate::audit::log_path(
        server
            .state
            .minimal_state_dir()
            .await
            .as_utf8_path()
            .as_std_path(),
    );
    let text = tokio::fs::read_to_string(&log).await.unwrap_or_default();
    let records: Vec<serde_json_lenient::Value> = text
        .lines()
        .map(|line| serde_json_lenient::from_str(line).expect("one line is one record"))
        .filter(|record: &serde_json_lenient::Value| {
            record["box"] == "ownlisten" && record["reason"].is_string()
        })
        .collect();
    assert_eq!(records.len(), 1, "the expose is one record: {text}");
    assert_eq!(records[0]["port"], port);
    assert_eq!(records[0]["decision"], "allow");
    assert_eq!(records[0]["decided_by"], "box-policy");
    assert_eq!(records[0]["outcome"], "published");

    // A closing listener's withdrawal refuses the port at the gate before its row leaves the set,
    // and in that gap the expose is refused, not answered as published. The relay publishes its
    // gate under the box's switch address at spawn, and this harness has no relay, so the test
    // publishes the plan's gate.
    crate::net::switch::register_live_gate_for_test(switch, &gate);
    gate.withdraw_published(port);
    match handle.expose_dynamic(port).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AlreadyPublished { port: asked, .. },
        )) => assert_eq!(asked, port),
        other => panic!("a withdrawing listen's port is not published: {other:?}"),
    }

    drop(listener);
    soon(|| served_naming(&served, loopback, port).len() == 2).await;
    let requests = served_naming(&served, loopback, port);
    assert!(
        requests[1].starts_with("POST /services/forwarder/unexpose "),
        "the withdrawal is the listener's own: {requests:?}"
    );
    soon(|| !gate.admits_tcp(port)).await;
    listed_once(&handle, |rows| {
        rows.listened.is_empty() && rows.exposed.is_empty()
    })
    .await;

    handle.stop().await;
    assert_eq!(
        served_naming(&served, loopback, port).len(),
        2,
        "nothing else ever named the port: {:?}",
        served.lock().expect("served lock")
    );
}

/// An in-range listen under `allow` is a dynamic ingress request the box's stance decided. The
/// watcher's publication is listed as reachable until the listener closes, and its decision is one
/// audit record, decided by the box's policy, outcome published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listen_publication_is_listed_and_audited() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let listener = listening_socket();
    let port = port_of(&listener);
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 76);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 76);
    let (handle, gate, served) = box_with_listen_plan(
        &mut client,
        &manager,
        "listedlisten",
        switch,
        loopback,
        (port, port),
    )
    .await;
    soon(|| gate.admits_tcp(port)).await;

    let row = minimald_rpc::LiveMapping {
        local: format!("{loopback}:{port}"),
        internal_port: port,
        proto: boxes::IpProto::Tcp,
        pending: Some(false),
    };
    let listed: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Name(
            "listedlisten".to_string(),
        ))
        .await;
    assert_eq!(
        listed,
        minimald_rpc::Errorable::Ok(vec![row]),
        "the in-range listen is listed as the box's live ingress"
    );

    // The record follows the gate's admission inside the same poll, so it is awaited.
    let log = crate::audit::log_path(
        server
            .state
            .minimal_state_dir()
            .await
            .as_utf8_path()
            .as_std_path(),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let text = loop {
        let text = tokio::fs::read_to_string(&log).await.unwrap_or_default();
        if text.contains("\"listedlisten\"") {
            break text;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the publish was never audited: {text}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let records: Vec<serde_json_lenient::Value> = text
        .lines()
        .map(|line| serde_json_lenient::from_str(line).expect("one line is one record"))
        .filter(|record: &serde_json_lenient::Value| record["box"] == "listedlisten")
        .collect();
    assert_eq!(records.len(), 1, "one publish, one record: {text}");
    assert_eq!(records[0]["port"], port);
    assert_eq!(records[0]["decision"], "allow");
    assert_eq!(records[0]["decided_by"], "box-policy");
    assert_eq!(records[0]["outcome"], "published");

    drop(listener);
    soon(|| served_naming(&served, loopback, port).len() == 2).await;
    listed_once(&handle, |rows| rows.listened.is_empty()).await;
    let after: minimald_rpc::Errorable<Vec<minimald_rpc::LiveMapping>> = client
        .call::<minimald_rpc::GetLiveIngress>(&minimald_rpc::GetLiveIngressRequest::Name(
            "listedlisten".to_string(),
        ))
        .await;
    assert_eq!(
        after,
        minimald_rpc::Errorable::Ok(Vec::new()),
        "a closed listener's publication is no longer listed"
    );
    handle.stop().await;
}

/// A port the runtime expose published and the box's process then listens on is skipped by the
/// watcher: never bound, retried or withdrawn. Its publication comes down with the box.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listen_watcher_skips_an_expose_owned_port() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let port = port_of(&listening_socket());
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 73);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 73);
    let (handle, _gate, served) = box_with_listen_plan(
        &mut client,
        &manager,
        "ownexpose",
        switch,
        loopback,
        (port, port),
    )
    .await;

    handle
        .expose_dynamic(port)
        .await
        .expect("the free port publishes");
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .expect("the box's process listens on the exposed port");

    soon(|| {
        let logged = capture.contents();
        logged.lines().any(|line| {
            line.contains("left a listening port the runtime expose already published")
                && line.contains("session=ownexpose")
                && line.contains(&format!("port={port}"))
        })
    })
    .await;
    tokio::time::sleep(Duration::from_millis(900)).await;
    let requests = served_naming(&served, loopback, port);
    assert_eq!(
        requests.len(),
        1,
        "the expose's publish is the only bind the port got: {requests:?}"
    );
    assert!(
        requests[0].starts_with("POST /services/forwarder/expose "),
        "the one bind is the expose surface's: {requests:?}"
    );
    let logged = capture.contents();
    assert_eq!(
        logged
            .lines()
            .filter(|line| {
                line.contains("left a listening port the runtime expose already published")
                    && line.contains("session=ownexpose")
            })
            .count(),
        1,
        "the skip is said once, never retried under backoff: {logged}"
    );

    drop(listener);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(
        served_naming(&served, loopback, port).len(),
        1,
        "no surface withdraws a publication it does not own: {:?}",
        served.lock().expect("served lock")
    );

    handle.stop().await;
    let requests = served_naming(&served, loopback, port);
    assert_eq!(
        requests.len(),
        2,
        "the publication comes down once, with the box: {requests:?}"
    );
    assert!(
        requests[1].starts_with("POST /services/forwarder/unexpose "),
        "the withdrawal is the publisher's own: {requests:?}"
    );
}

/// A port the expose published and the box's process then listens on is listed once, as the
/// expose's row. The watcher never lists or audits it as a listen, and the listener's close leaves
/// the row standing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exposed_port_listened_on_is_one_expose_row() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let port = port_of(&listening_socket());
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 77);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 77);
    let (handle, _gate, served) = box_with_listen_plan(
        &mut client,
        &manager,
        "onerow",
        switch,
        loopback,
        (port, port),
    )
    .await;

    handle
        .expose_dynamic(port)
        .await
        .expect("the free port publishes");
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .expect("the box's process listens on the exposed port");

    let mut listener = Some(listener);
    for phase in ["listening", "listener closed"] {
        if phase == "listener closed" {
            drop(listener.take());
        }
        let until = tokio::time::Instant::now() + Duration::from_millis(900);
        while tokio::time::Instant::now() < until {
            let rows = handle.live_ingress().await.expect("the actor answers");
            let exposed: Vec<u16> = rows.exposed.iter().map(|row| row.internal_port).collect();
            assert!(
                rows.listened.is_empty() && exposed == vec![port],
                "{phase}: one expose row, no listen row: {rows:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    assert_eq!(
        served_naming(&served, loopback, port).len(),
        1,
        "the expose's bind is the only request the port got"
    );

    let log = crate::audit::log_path(
        server
            .state
            .minimal_state_dir()
            .await
            .as_utf8_path()
            .as_std_path(),
    );
    let text = tokio::fs::read_to_string(&log)
        .await
        .expect("the expose was audited");
    let records: Vec<serde_json_lenient::Value> = text
        .lines()
        .map(|line| serde_json_lenient::from_str(line).expect("one line is one record"))
        .filter(|record: &serde_json_lenient::Value| record["box"] == "onerow")
        .collect();
    assert_eq!(records.len(), 1, "the expose's record alone: {text}");
    assert_eq!(records[0]["port"], port);
    assert_eq!(records[0]["outcome"], "published");

    handle.stop().await;
}

/// A launch carries its box's listen plan inside its `Launched`. A launch whose box gathered a plan
/// starts the watcher, and a launch that gathered none starts nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listen_plan_travels_in_launched() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let seeded_socket = listening_socket();
    let seeded_port = port_of(&seeded_socket);
    let bare_socket = listening_socket();
    let bare_port = port_of(&bare_socket);
    let seeded_switch = std::net::Ipv4Addr::new(100, 64, 128, 74);
    let seeded_loopback = std::net::Ipv4Addr::new(127, 0, 64, 74);
    let (seeded, gate, served) = box_with_listen_plan(
        &mut client,
        &manager,
        "ownseed",
        seeded_switch,
        seeded_loopback,
        (seeded_port, seeded_port),
    )
    .await;

    let bare_id = finalize_dynamic_ingress_box(
        &mut client,
        "ownbare",
        std::net::Ipv4Addr::new(100, 64, 128, 75),
        std::net::Ipv4Addr::new(127, 0, 64, 75),
        Some(boxes::DynamicIngress::Allow),
        Some((seeded_port.min(bare_port), seeded_port.max(bare_port))),
    )
    .await;
    let bare = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(bare_id))
        .await
        .unwrap()
        .expect("the bare box resolves");
    bare.ensure_host("tester".to_string())
        .await
        .expect("the bare box launches its host");

    soon(|| gate.admits_tcp(seeded_port)).await;
    let seeded_records = served_naming(&served, seeded_loopback, seeded_port);
    assert_eq!(
        seeded_records.len(),
        1,
        "the seeded plan's watcher publishes its box's port: {seeded_records:?}"
    );
    assert!(
        seeded_records[0].contains(&format!("\"remote\":\"{seeded_switch}:{seeded_port}\"")),
        "the publication delivers to the plan's lease: {seeded_records:?}"
    );

    match seeded.expose_dynamic(seeded_port).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::ListenPublished { port: asked, .. },
        )) => assert_eq!(asked, seeded_port),
        other => panic!("the seeded box's two surfaces read one set: {other:?}"),
    }

    tokio::time::sleep(Duration::from_millis(900)).await;
    let served_records = served.lock().expect("served lock").clone();
    assert!(
        served_records
            .iter()
            .all(|record| !record.contains("127.0.64.75")),
        "no surface published anything at the bare box's address: {served_records:?}"
    );
    assert!(
        served_naming(&served, seeded_loopback, bare_port).is_empty(),
        "the seeded box's watcher leaves a port outside its range alone: {served_records:?}"
    );
    let logged = capture.contents();
    let watcher_phrases = [
        "published a listening port",
        "left a listening port",
        "withdrew a listening port",
        "resolving the box's leader",
        "publishing a listening port on the switch failed",
        "unpublishing a listening port on the switch failed",
    ];
    let bare_watcher_lines = logged
        .lines()
        .filter(|line| line.contains("session=ownbare"))
        .filter(|line| watcher_phrases.iter().any(|phrase| line.contains(phrase)))
        .count();
    assert_eq!(
        bare_watcher_lines, 0,
        "no watcher ever ran for the launch that carried no plan: {logged}"
    );
    seeded.stop().await;
    bare.stop().await;
    drop(seeded_socket);
    drop(bare_socket);
}

/// The box's two runtime surfaces reach one port together and it is bound once, by whichever
/// reservation won. The loser is answered before it asks the switch: the expose with the typed
/// already-published refusal, the watcher with settle-and-skip. A winner whose bind the switch
/// refuses releases its reservation, so the other surface's next observation publishes the port. A
/// listener the box's ingress does not permit stays unpublished and the switch is never asked for
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_expose_and_listen_publish_bind_once() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    // Four ports, sorted so the smallest sits outside the range the other three make. The box's
    // process holds that one from before the launch, and the box's ingress does not permit it.
    let mut probes: Vec<std::net::TcpListener> = (0..4).map(|_| listening_socket()).collect();
    probes.sort_by_key(port_of);
    let denied_socket = probes.remove(0);
    let denied_port = port_of(&denied_socket);
    let a_port = port_of(&probes[0]);
    let b_port = port_of(&probes[1]);
    let c_port = port_of(&probes[2]);
    let range = (a_port, c_port);
    drop(probes);
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 81);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 81);
    let (handle, gate, served, gate_sender, _id) = box_with_scripted_plan(
        &mut client,
        &manager,
        "ownrace",
        true,
        switch,
        loopback,
        range,
        vec![
            (a_port, GateAnswer::Held(200)), // 1: the expose's bind on `a`
            (b_port, GateAnswer::Held(200)), // 2: the watcher's bind on `b`
            (c_port, GateAnswer::With(500)), // 3: the expose's bind on `c`, refused
            (c_port, GateAnswer::With(200)), // 4: the watcher's publish of `c`
        ],
    )
    .await;

    soon(|| {
        capture.contents().lines().any(|line| {
            line.contains("session=ownrace")
                && line.contains("left a listening port unpublished")
                && line.contains(&format!("port={denied_port}"))
        })
    })
    .await;
    assert!(
        served_naming(&served, loopback, denied_port).is_empty(),
        "no surface asks the switch for a port the box's ingress does not \
         permit: {:?}",
        served.lock().expect("served lock")
    );

    let exposing = {
        let handle = handle.clone();
        crate::traced::spawn(async move { handle.expose_dynamic(a_port).await })
    };
    soon(|| served_naming(&served, loopback, a_port).len() == 1).await;
    let a_listener = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, a_port))
        .expect("the box's process listens on the expose's port");
    soon(|| {
        capture.contents().lines().any(|line| {
            line.contains("session=ownrace")
                && line.contains("left a listening port the runtime expose is publishing")
                && line.contains(&format!("port={a_port}"))
        })
    })
    .await;
    assert_eq!(
        served_naming(&served, loopback, a_port).len(),
        1,
        "the expose's held bind is the only request the port has: {:?}",
        served.lock().expect("served lock")
    );
    gate_sender
        .send(1)
        .expect("the gate opens for the held bind");
    let mapping = exposing
        .await
        .expect("the exposing task ends")
        .expect("the held bind stood, so the expose publishes its port");
    assert_eq!(
        mapping.local,
        format!("{loopback}:{a_port}"),
        "the expose binds at its own address at its own port number"
    );
    soon(|| {
        capture.contents().lines().any(|line| {
            line.contains("session=ownrace")
                && line.contains("left a listening port the runtime expose already published")
                && line.contains(&format!("port={a_port}"))
        })
    })
    .await;
    assert_eq!(
        served_naming(&served, loopback, a_port).len(),
        1,
        "the watcher never asks the switch for a port the expose's \
         reservation won: {:?}",
        served.lock().expect("served lock")
    );
    assert!(
        !gate.admits_tcp(a_port),
        "the skip admits nothing for the port: the expose's publication is \
         served by its own forward, never by an admission the watcher made"
    );
    let logged = capture.contents();
    assert_eq!(
        logged
            .lines()
            .filter(|line| {
                line.contains("session=ownrace")
                    && line.contains("left a listening port the runtime expose is publishing")
                    && line.contains(&format!("port={a_port}"))
            })
            .count(),
        1,
        "the contention is said once while the bind is in flight, never \
         once per poll: {logged}"
    );
    assert!(
        !logged.lines().any(|line| {
            line.contains("session=ownrace")
                && line.contains("publishing a listening port on the switch failed")
                && line.contains(&format!("port={a_port}"))
        }),
        "the loser is answered by the reservation, never by a switch error: {logged}"
    );
    assert!(
        !logged.lines().any(|line| {
            line.contains("session=ownrace")
                && line.contains("published a listening port on the box's address")
                && line.contains(&format!("port={a_port}"))
        }),
        "the watcher never publishes the port the expose's reservation won: {logged}"
    );

    let b_listener = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, b_port))
        .expect("the box's process listens on its own port");
    soon(|| served_naming(&served, loopback, b_port).len() == 1).await;
    match handle.expose_dynamic(b_port).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AlreadyPublished {
                port: asked,
                owner: crate::net::listeners::PublicationOwner::Listen,
                pending: true,
            },
        )) => assert_eq!(asked, b_port),
        other => panic!(
            "the expose loses to the watcher's pending reservation, not to the \
             switch: {other:?}"
        ),
    }
    gate_sender
        .send(2)
        .expect("the gate opens for the held bind");
    soon(|| gate.admits_tcp(b_port)).await;
    assert_eq!(
        served_naming(&served, loopback, b_port).len(),
        1,
        "the watcher's held bind is the only request the port has: {:?}",
        served.lock().expect("served lock")
    );
    let logged = capture.contents();
    let b_refusal = logged
        .lines()
        .find(|line| {
            line.contains("dynamic ingress expose")
                && line.contains("name=ownrace")
                && line.contains("outcome=\"refused\"")
                && line.contains(&format!("port={b_port}"))
        })
        .unwrap_or_else(|| panic!("the refusal is one line: {logged}"));
    assert!(
        b_refusal.contains("owner=listen")
            && b_refusal.contains(&format!(
                "reason=port {b_port} is being published by this box (listen)"
            )),
        "the refusal names the owner holding the port and the reason it \
         gave: {b_refusal}"
    );
    // The watcher admits before it logs, so the line is awaited.
    soon(|| {
        capture.contents().lines().any(|line| {
            line.contains("session=ownrace")
                && line.contains("published a listening port on the box's address")
                && line.contains("owner=listen")
                && line.contains(&format!("port={b_port}"))
        })
    })
    .await;

    match handle.expose_dynamic(c_port).await {
        Err(crate::net::policy::ExposeFailure::Publish { port, .. }) => assert_eq!(port, c_port),
        other => panic!("the refused bind is a publish failure: {other:?}"),
    }
    let logged = capture.contents();
    let c_failure = logged
        .lines()
        .find(|line| {
            line.contains("dynamic ingress expose")
                && line.contains("name=ownrace")
                && line.contains("outcome=\"publish failed\"")
                && line.contains(&format!("port={c_port}"))
        })
        .unwrap_or_else(|| panic!("the failed bind is one line: {logged}"));
    assert!(
        c_failure.contains("owner=expose"),
        "the publish-failure line names the surface that held the \
         reservation: {c_failure}"
    );
    let c_listener = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, c_port))
        .expect("the box's process listens on the port the expose failed to bind");
    soon(|| gate.admits_tcp(c_port)).await;
    let c_records = served_naming(&served, loopback, c_port);
    assert_eq!(
        c_records.len(),
        2,
        "the failed bind and the watcher's publish of the freed port: {c_records:?}"
    );
    assert!(
        c_records[1].starts_with("POST /services/forwarder/expose "),
        "the watcher's publish is the bind that stood: {c_records:?}"
    );
    // The watcher admits before it logs, so the line is awaited.
    soon(|| {
        capture.contents().lines().any(|line| {
            line.contains("session=ownrace")
                && line.contains("published a listening port on the box's address")
                && line.contains(&format!("port={c_port}"))
        })
    })
    .await;
    assert!(
        served_naming(&served, loopback, denied_port).is_empty(),
        "the unpermitted listener never rode on any of it: {:?}",
        served.lock().expect("served lock")
    );

    handle.stop().await;
    drop(a_listener);
    drop(b_listener);
    drop(c_listener);
    drop(denied_socket);
}

/// A publish dropped mid-bind releases its reservation, so the watcher that lost to it publishes
/// the port on its next observation. The actor's turn is not abortable from its handles, so the
/// guard is held and dropped through the seam the launch hands its publication set back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_publish_releases_its_reservation() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let port = port_of(&listening_socket());
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 82);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 82);
    let (handle, gate, served, _gate_sender, id) = box_with_scripted_plan(
        &mut client,
        &manager,
        "owncancel",
        true,
        switch,
        loopback,
        (port, port),
        Vec::new(),
    )
    .await;
    let publications = crate::box_actor::listen_plan_seam::publications_of(id)
        .expect("the launch handed its publication set back");

    let holder = {
        let publications = publications.clone();
        crate::traced::spawn(async move {
            let _reservation = publications
                .reserve(port, crate::net::listeners::PublicationOwner::Expose)
                .expect("nothing holds the port yet");
            std::future::pending::<()>().await
        })
    };

    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .expect("the box's process listens on the port");
    soon(|| {
        capture.contents().lines().any(|line| {
            line.contains("session=owncancel")
                && line.contains("left a listening port the runtime expose is publishing")
                && line.contains(&format!("port={port}"))
        })
    })
    .await;
    assert!(
        served_naming(&served, loopback, port).is_empty(),
        "the watcher asks the switch nothing for a port a pending \
         reservation holds: {:?}",
        served.lock().expect("served lock")
    );
    assert!(
        !gate.admits_tcp(port),
        "a pending reservation is not a mapping: nothing is admitted for it"
    );

    holder.abort();
    soon(|| gate.admits_tcp(port)).await;
    let records = served_naming(&served, loopback, port);
    assert_eq!(
        records.len(),
        1,
        "the port is published once, by the watcher the reservation held \
         off: {records:?}"
    );
    assert!(
        records[0].starts_with("POST /services/forwarder/expose "),
        "the one request is the watcher's publish: {records:?}"
    );
    // The watcher admits before it logs, so the line is awaited.
    soon(|| {
        capture.contents().lines().any(|line| {
            line.contains("session=owncancel")
                && line.contains("published a listening port on the box's address")
                && line.contains(&format!("port={port}"))
        })
    })
    .await;
    let logged = capture.contents();
    assert!(
        !logged.lines().any(|line| {
            line.contains("session=owncancel")
                && line.contains("publishing a listening port on the switch failed")
        }),
        "the contention was never a switch error, and the publish that \
         followed never failed: {logged}"
    );
    assert_eq!(
        logged
            .lines()
            .filter(|line| {
                line.contains("session=owncancel")
                    && line.contains("left a listening port the runtime expose is publishing")
            })
            .count(),
        1,
        "the contention is said once, then settled by the publish: {logged}"
    );
    handle.stop().await;
    drop(listener);
}

/// A revocation that clears the publication set while a surface's bind is in flight leaves a
/// forward nobody else names, so the surface that bound it unbinds it itself. The expose answers
/// with the typed not-attached refusal, and the watcher admits nothing and settles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_during_in_flight_bind_leaves_no_forward() {
    let capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let mut probes: Vec<std::net::TcpListener> = (0..2).map(|_| listening_socket()).collect();
    probes.sort_by_key(port_of);
    let a_port = port_of(&probes[0]);
    let b_port = port_of(&probes[1]);
    drop(probes);
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 83);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 83);
    let (handle, gate, served, gate_sender, id) = box_with_scripted_plan(
        &mut client,
        &manager,
        "ownrevoke",
        true,
        switch,
        loopback,
        (a_port, b_port),
        vec![
            (a_port, GateAnswer::Held(200)), // 1: the expose's bind on `a`
            (b_port, GateAnswer::Held(200)), // 2: the watcher's bind on `b`
        ],
    )
    .await;
    let publications = crate::box_actor::listen_plan_seam::publications_of(id)
        .expect("the launch handed its publication set back");

    let exposing = {
        let handle = handle.clone();
        crate::traced::spawn(async move { handle.expose_dynamic(a_port).await })
    };
    soon(|| served_naming(&served, loopback, a_port).len() == 1).await;
    publications.revoke_all();
    gate_sender
        .send(1)
        .expect("the gate opens for the held bind");
    match exposing.await.expect("the exposing task ends") {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::NotAttached,
        )) => {}
        other => panic!("a publish revoked mid-bind is refused as not attached: {other:?}"),
    }
    let a_records = served_naming(&served, loopback, a_port);
    assert_eq!(
        a_records.len(),
        2,
        "the bind and the expose's own unbind of it: {a_records:?}"
    );
    assert!(
        a_records[0].starts_with("POST /services/forwarder/expose ")
            && a_records[1].starts_with("POST /services/forwarder/unexpose "),
        "the forward the revocation never saw is unbound by its binder: {a_records:?}"
    );
    assert!(
        publications.held_by(a_port).is_none(),
        "the revoked publish writes nothing back into the set"
    );
    assert!(
        !gate.admits_tcp(a_port),
        "nothing is admitted for a publish revoked mid-bind"
    );

    let b_listener = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, b_port))
        .expect("the box's process listens on its own port");
    soon(|| served_naming(&served, loopback, b_port).len() == 1).await;
    publications.revoke_all();
    gate_sender
        .send(2)
        .expect("the gate opens for the held bind");
    soon(|| served_naming(&served, loopback, b_port).len() == 2).await;
    tokio::time::sleep(Duration::from_millis(900)).await;
    let b_records = served_naming(&served, loopback, b_port);
    assert_eq!(
        b_records.len(),
        2,
        "the bind and the watcher's own unbind of it, never a retry: {b_records:?}"
    );
    assert!(
        b_records[0].starts_with("POST /services/forwarder/expose ")
            && b_records[1].starts_with("POST /services/forwarder/unexpose "),
        "the forward the revocation never saw is unbound by its binder: {b_records:?}"
    );
    assert!(
        !gate.admits_tcp(b_port),
        "the watcher admits nothing for a publish revoked mid-bind"
    );
    assert!(
        publications.held_by(b_port).is_none(),
        "the revoked publish writes nothing back into the set"
    );
    let logged = capture.contents();
    assert!(
        !logged.lines().any(|line| {
            line.contains("session=ownrevoke")
                && line.contains("published a listening port on the box's address")
                && line.contains(&format!("port={b_port}"))
        }),
        "the watcher never reports a revoked publish as published: {logged}"
    );
    // The line follows the unbind's answer, so it is awaited.
    soon(|| {
        capture.contents().lines().any(|line| {
            line.contains("session=ownrevoke")
                && line.contains("unbound a listening port whose publication was revoked mid-bind")
                && line.contains(&format!("port={b_port}"))
        })
    })
    .await;

    handle.stop().await;
    drop(b_listener);
}

/// The box's stop is a revocation: it unbinds every runtime publication, the watcher's and the
/// expose's, and leaves the publication set empty. Neither ownership rule could take both down, so
/// only the revocation does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_withdraws_regardless_of_owner() {
    let _capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let listen_socket = listening_socket();
    let listen_port = port_of(&listen_socket);
    let exposed_port = port_of(&listening_socket());
    let range = (listen_port.min(exposed_port), listen_port.max(exposed_port));
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 83);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 83);
    let (handle, gate, served, _gate_sender, id) = box_with_scripted_plan(
        &mut client,
        &manager,
        "ownrevoke",
        true,
        switch,
        loopback,
        range,
        Vec::new(),
    )
    .await;

    soon(|| gate.admits_tcp(listen_port)).await;
    handle
        .expose_dynamic(exposed_port)
        .await
        .expect("the free port publishes");

    handle.stop().await;
    let listen_records = served_naming(&served, loopback, listen_port);
    assert_eq!(
        listen_records.len(),
        2,
        "the watcher's publication came down with the box: {listen_records:?}"
    );
    assert!(
        listen_records[1].starts_with("POST /services/forwarder/unexpose "),
        "the withdrawal took the watcher's own publication down: {listen_records:?}"
    );
    let exposed_records = served_naming(&served, loopback, exposed_port);
    assert_eq!(
        exposed_records.len(),
        2,
        "the expose's publication came down with the box: {exposed_records:?}"
    );
    assert!(
        exposed_records[1].starts_with("POST /services/forwarder/unexpose "),
        "the session's sweep took the expose's own publication down: {exposed_records:?}"
    );
    assert!(
        !gate.admits_tcp(listen_port),
        "the gate refuses the revoked port: no new connection rides on it"
    );
    let publications = crate::box_actor::listen_plan_seam::publications_of(id)
        .expect("the launch handed its publication set back");
    assert_eq!(
        publications.held_by(listen_port),
        None,
        "the revocation cleared the watcher's entry without an owner check"
    );
    assert_eq!(
        publications.held_by(exposed_port),
        None,
        "the revocation cleared the expose's entry without an owner check"
    );
    drop(listen_socket);
}

/// A respawn frees the ports its predecessor published: the publication
/// set belongs to one launch, so the ports a dead spawn published never
/// answer for its successor — the same port is exposable again after the
/// respawn, and listen-publishable: the respawned box's watcher publishes
/// it once the box's process binds it, and the expose asking then is the
/// duplicate the fresh set says it is. The box is unhanded: a registered
/// box is never relaunched, and the set's ownership does not
/// depend on registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn respawn_frees_published_ports() {
    let _capture = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let port = port_of(&listening_socket());
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 84);
    let loopback = std::net::Ipv4Addr::new(127, 0, 64, 84);
    let (handle, gate, served, _gate_sender, id) = box_with_scripted_plan(
        &mut client,
        &manager,
        "ownrespawn",
        false,
        switch,
        loopback,
        (port, port),
        Vec::new(),
    )
    .await;

    handle
        .expose_dynamic(port)
        .await
        .expect("the first box publishes the port");
    assert_eq!(
        served_naming(&served, loopback, port).len(),
        1,
        "the first publish is one bind: {:?}",
        served.lock().expect("served lock")
    );

    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box's host resolves");
    host.kill(false).await.expect("the box's spawn ends");
    soon(|| !host.is_alive()).await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    crate::box_actor::listen_plan_seam::seed(
        id,
        crate::box_actor::listen_plan_seam::Seeded {
            lease: switch,
            published: loopback,
            control: crate::net::policy::ControlChannel::Unix(sock),
            gate: std::sync::Arc::clone(&gate),
        },
    );
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box respawns its host");

    handle
        .expose_dynamic(port)
        .await
        .expect("the respawned box publishes the port the dead spawn held");
    assert_eq!(
        served_naming(&served, loopback, port).len(),
        2,
        "the second publish is one more bind: {:?}",
        served.lock().expect("served lock")
    );

    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box's host resolves again");
    host.kill(false).await.expect("the second spawn ends");
    soon(|| !host.is_alive()).await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    crate::box_actor::listen_plan_seam::seed(
        id,
        crate::box_actor::listen_plan_seam::Seeded {
            lease: switch,
            published: loopback,
            control: crate::net::policy::ControlChannel::Unix(sock),
            gate: std::sync::Arc::clone(&gate),
        },
    );
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box respawns its host again");
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .expect("the respawned box's process listens on the port");
    soon(|| gate.admits_tcp(port)).await;
    match handle.expose_dynamic(port).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::ListenPublished { port: asked, .. },
        )) => assert_eq!(asked, port),
        other => panic!("the respawn's watcher owns the port it published: {other:?}"),
    }
    assert_eq!(
        served_naming(&served, loopback, port).len(),
        3,
        "the watcher's publish is the only new bind of the third launch: {:?}",
        served.lock().expect("served lock")
    );
    handle.stop().await;
    drop(listener);
}

/// A VM-shaped allow box: a fake forwarder answering `status` on the box's switch control
/// socket, and a fake report door seeded for it.
struct VmBackedBox {
    _server: TestServer,
    handle: crate::box_actor::BoxHandle,
    sock: std::path::PathBuf,
    forwarder: tokio::task::JoinHandle<()>,
    served: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    door: tokio::task::JoinHandle<()>,
    reports: tokio::sync::mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>,
    replies: tokio::sync::mpsc::UnboundedSender<minimald_rpc::BoxControlReply>,
}

async fn vm_backed_allow_box(name: &str, octet: u8, status: u16) -> VmBackedBox {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let id = finalize_dynamic_ingress_box(
        &mut client,
        name,
        std::net::Ipv4Addr::new(100, 64, 128, octet),
        std::net::Ipv4Addr::new(127, 0, 64, octet),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock.clone(), status).await;
    let door_sock = sock.with_file_name("report-door.sock");
    let (door, reports, replies) = fake_report_door(&door_sock).await;
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);
    VmBackedBox {
        _server: server,
        handle,
        sock,
        forwarder,
        served,
        door,
        reports,
        replies,
    }
}

async fn next_report(
    reports: &mut tokio::sync::mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>,
) -> minimald_rpc::BoxControlRequest {
    tokio::time::timeout(Duration::from_secs(10), reports.recv())
        .await
        .expect("the report reaches the VM host daemon's door within the bound")
        .expect("the report door stand-in lives")
}

/// A failed bind gives the host's admission back and leaves nothing to unexpose.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bind_failure_withdraws_the_admitted_report() {
    let VmBackedBox {
        _server,
        handle,
        sock,
        forwarder,
        served,
        door,
        mut reports,
        replies,
    } = vm_backed_allow_box("vmbindfail", 23, 500).await;

    let reporting = handle.clone();
    let expose = crate::traced::spawn(async move { reporting.expose_dynamic(3000).await });
    assert!(
        matches!(
            next_report(&mut reports).await,
            minimald_rpc::BoxControlRequest::AdmitPort(_)
        ),
        "the publish reports the port before it binds"
    );
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    let withdrawal = next_report(&mut reports).await;
    assert_eq!(
        withdrawal,
        minimald_rpc::BoxControlRequest::WithdrawPort(minimald_rpc::WithdrawPortRequest {
            switch_address: std::net::Ipv4Addr::new(100, 64, 128, 23),
            port: 3000,
            proto: boxes::IpProto::Tcp,
            source: minimald_rpc::PortReportSource::Expose,
        }),
        "a bind that failed gives the host's admission back"
    );
    {
        // The door holds the withdrawal's reply, so what the switch saw by now is everything the
        // publish asked of it before withdrawing.
        let served = served.lock().expect("served lock");
        assert_eq!(
            served.len(),
            1,
            "the failed bind is the switch's one request: {served:?}"
        );
        assert!(
            served[0].starts_with("POST /services/forwarder/expose "),
            "the withdrawal follows the failed bind: {served:?}"
        );
    }
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    assert!(
        matches!(
            expose.await.expect("the expose task should not panic"),
            Err(crate::net::policy::ExposeFailure::Publish { port: 3000, .. })
        ),
        "a failed bind fails the publish"
    );

    forwarder.abort();
    door.abort();
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
}

/// The host's gate applies a runtime port's retraction only while its row still holds the port,
/// so the stop's sweep unexposes at the switch before it withdraws the admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_unexposes_before_withdrawing_the_report() {
    let VmBackedBox {
        _server,
        handle,
        sock,
        forwarder,
        served,
        door,
        mut reports,
        replies,
    } = vm_backed_allow_box("vmstoporder", 24, 200).await;

    let reporting = handle.clone();
    let expose = crate::traced::spawn(async move { reporting.expose_dynamic(3000).await });
    assert!(matches!(
        next_report(&mut reports).await,
        minimald_rpc::BoxControlRequest::AdmitPort(_)
    ));
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    expose
        .await
        .expect("the expose task should not panic")
        .expect("the admitted port publishes");

    let stopping = handle.clone();
    let stop = crate::traced::spawn(async move { stopping.stop().await });
    let withdrawal = next_report(&mut reports).await;
    assert!(
        matches!(
            withdrawal,
            minimald_rpc::BoxControlRequest::WithdrawPort(minimald_rpc::WithdrawPortRequest {
                port: 3000,
                ..
            })
        ),
        "the stop withdraws the host's admission: {withdrawal:?}"
    );
    {
        let served = served.lock().expect("served lock");
        assert!(
            served
                .iter()
                .any(|line| line.starts_with("POST /services/forwarder/unexpose ")),
            "the switch's unexpose precedes the report's withdrawal: {served:?}"
        );
    }
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    tokio::time::timeout(Duration::from_secs(30), stop)
        .await
        .expect("the stop finishes once the withdrawal is answered")
        .expect("the stop task should not panic");

    forwarder.abort();
    door.abort();
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
}

/// Ending a registered row's PTask would end the shuttle connection the row is tied to, and the
/// in-VM daemon cannot re-register it.
#[test]
fn replaces_host_for_terminal_skips_a_registered_box() {
    use super::{HostOrigin, replaces_host_for_terminal};
    assert!(!replaces_host_for_terminal(HostOrigin::Hooks, true, true));
}

#[test]
fn replaces_host_for_terminal_keeps_native_respawn() {
    use super::{HostOrigin, replaces_host_for_terminal};
    assert!(replaces_host_for_terminal(HostOrigin::Hooks, true, false));
    assert!(!replaces_host_for_terminal(HostOrigin::Hooks, false, false));
    assert!(!replaces_host_for_terminal(HostOrigin::Exec, true, false));
    assert!(!replaces_host_for_terminal(
        HostOrigin::Interactive,
        true,
        false
    ));
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_launched_shell_of_a_registered_box_is_kept_for_a_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_handed_own_ip_box_with_hook(
        &mut client,
        "hooked-kept",
        std::net::Ipv4Addr::new(100, 64, 128, 23),
        std::net::Ipv4Addr::new(127, 0, 64, 23),
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(marker_body(&marker))),
            ..Default::default()
        },
    )
    .await;
    finalize_session(&mut client, id).await;
    assert!(
        marker.exists(),
        "the activate hook should have brought a host up headlessly"
    );
    assert_eq!(
        super::launch_publish_seam::observed(id).len(),
        1,
        "the activate hook launches the box once"
    );

    let mut channel = client.open_shell_with_term(id, "xterm-256color").await;
    await_echo(&mut channel).await;

    assert_eq!(
        super::launch_publish_seam::observed(id).len(),
        1,
        "a terminal attach must not relaunch a box that holds a host-side row"
    );
    let published = published_attach_env(&server, id).await;
    assert!(
        published.contains("export TERM='xterm-256color'"),
        "the kept shell takes the terminal's TERM through the republished \
         attach-env; got: {published:?}"
    );
}

/// The helper is git's sole helper for grant hosts: a `store` helper in `~/.gitconfig` or in a
/// repository configuration does not run for them.
#[test]
fn grant_box_git_credential_helper_answers_for_grant_hosts() {
    use super::bep_git_helper::{
        HELPER_CONFIG_REL, HELPER_DIR_REL, HELPER_LOG_MAX_BYTES, HELPER_LOG_REL, HELPER_REL,
        Installed, grant_hosts, install, launch_git_config_env,
    };
    const SEALED: &str = "eyJ0eXAiOiJ4In0..aXY.Y3Q.dGFn";
    let delivery = |sealed: &str| boxes::SealedDelivery {
        variable: "GH_TOKEN".to_string(),
        sealed: sealed.to_string(),
    };
    let hosts = grant_hosts();
    assert_eq!(hosts.len(), bep::module::GITHUB.hosts.len());
    assert!(hosts.iter().any(|host| host == "github.com"), "{hosts:?}");

    let home = tempfile::tempdir().unwrap();
    let gitconfig = home.path().join(".gitconfig");
    let own_config = "[user]\n\tname = Box User\n[credential]\n\thelper = store\n";
    std::fs::write(&gitconfig, own_config).unwrap();
    let repo = home.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .env("HOME", home.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");
    let repo_config = repo.join(".git/config");
    let mut config = std::fs::read_to_string(&repo_config).unwrap();
    config.push_str("[credential]\n\thelper = store\n");
    std::fs::write(&repo_config, config).unwrap();
    let credentials = home.path().join(".git-credentials");

    assert!(launch_git_config_env(home.path(), 0, [SEALED]).is_empty());
    assert_eq!(
        install(home.path(), &[delivery(SEALED)]).unwrap(),
        Installed::Written
    );
    assert_eq!(
        install(home.path(), &[delivery(SEALED)]).unwrap(),
        Installed::Written
    );
    assert_eq!(std::fs::read_to_string(&gitconfig).unwrap(), own_config);
    assert!(!home.path().join(".config/git/config").exists());

    let shifted = launch_git_config_env(home.path(), 2, [SEALED]);
    assert!(
        shifted.contains(&(
            "GIT_CONFIG_COUNT".to_string(),
            (2 + hosts.len() * 2).to_string()
        )),
        "{shifted:?}"
    );
    assert!(
        shifted.iter().any(|(key, _)| key == "GIT_CONFIG_KEY_2"),
        "{shifted:?}"
    );
    let git_env = launch_git_config_env(home.path(), 0, [SEALED]);
    assert!(
        git_env.contains(&(
            "GIT_CONFIG_COUNT".to_string(),
            (hosts.len() * 2).to_string()
        )),
        "{git_env:?}"
    );
    let git = |verb: &str, input: String| {
        let mut child = std::process::Command::new("git")
            .args(["credential", verb])
            .current_dir(&repo)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .envs(git_env.iter().cloned())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("git runs");
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    };
    let fill = |host: &str| git("fill", format!("protocol=https\nhost={host}\n\n"));
    let approve = |host: &str| {
        git(
            "approve",
            format!("protocol=https\nhost={host}\nusername=x-access-token\npassword={SEALED}\n\n"),
        )
    };
    for host in &hosts {
        let output = fill(host);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{host}: {stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains(&format!("password={SEALED}\n")),
            "{host}: {stdout}"
        );
        assert!(
            stdout.contains("username=x-access-token\n"),
            "{host}: {stdout}"
        );
        let output = approve(host);
        assert!(output.status.success(), "{host}: {output:?}");
        assert!(
            !credentials.exists(),
            "{host}: a store helper ran and wrote {}",
            std::fs::read_to_string(&credentials).unwrap_or_default()
        );
    }
    let output = fill("example.com");
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(SEALED),
        "a host outside the grant gets the sealed value"
    );
    assert!(
        !output.status.success(),
        "git found a credential for example.com"
    );
    // The box's own `store` helper still runs for a host outside the grant,
    // so the checks above are not empty.
    assert!(approve("example.com").status.success());
    let stored = std::fs::read_to_string(&credentials).unwrap();
    assert!(stored.contains("example.com"), "{stored}");
    assert!(!stored.contains("github.com"), "{stored}");

    let log = std::fs::read_to_string(home.path().join(HELPER_LOG_REL)).unwrap();
    assert_eq!(log.lines().count(), hosts.len(), "{log}");
    for host in &hosts {
        assert!(
            log.contains(&format!("answered for host {host}\n")),
            "{log}"
        );
    }
    assert!(!log.contains(SEALED), "the log holds the value: {log}");

    let log_path = home.path().join(HELPER_LOG_REL);
    std::fs::write(&log_path, vec![b'x'; HELPER_LOG_MAX_BYTES as usize + 1]).unwrap();
    assert!(fill("github.com").status.success());
    let log = std::fs::read_to_string(&log_path).unwrap();
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(log.contains("answered for host github.com\n"), "{log}");
    let rotated = std::fs::metadata(log_path.with_extension("log.1")).unwrap();
    assert_eq!(rotated.len(), HELPER_LOG_MAX_BYTES + 1);

    let plain = tempfile::tempdir().unwrap();
    assert_eq!(install(plain.path(), &[]).unwrap(), Installed::NoGrant);
    assert_eq!(
        install(plain.path(), &[delivery("x'; touch /tmp/owned #")]).unwrap(),
        Installed::Refused
    );
    assert!(!plain.path().join(HELPER_REL).exists());
    assert!(launch_git_config_env(plain.path(), 0, [SEALED]).is_empty());

    assert_eq!(
        install(home.path(), &[delivery("x'; touch /tmp/owned #")]).unwrap(),
        Installed::Refused
    );
    assert!(!home.path().join(HELPER_REL).exists());
    assert!(!home.path().join(HELPER_CONFIG_REL).exists());
    assert!(launch_git_config_env(home.path(), 0, [SEALED]).is_empty());
    assert_eq!(
        install(home.path(), &[delivery(SEALED)]).unwrap(),
        Installed::Written
    );
    assert_eq!(install(home.path(), &[]).unwrap(), Installed::NoGrant);
    assert!(!home.path().join(HELPER_REL).exists());

    assert_eq!(
        install(home.path(), &[delivery(SEALED)]).unwrap(),
        Installed::Written
    );
    std::fs::remove_file(home.path().join(HELPER_CONFIG_REL)).unwrap();
    std::fs::create_dir_all(home.path().join(HELPER_CONFIG_REL).join("blocker")).unwrap();
    assert!(install(home.path(), &[delivery(SEALED)]).is_err());
    assert!(!home.path().join(HELPER_REL).exists());
    assert!(launch_git_config_env(home.path(), 0, [SEALED]).is_empty());
    std::fs::remove_dir_all(home.path().join(HELPER_CONFIG_REL)).unwrap();

    assert_eq!(
        install(home.path(), &[delivery(SEALED)]).unwrap(),
        Installed::Written
    );
    assert!(launch_git_config_env(home.path(), 0, ["eyJuZXcifQ..bmV3.dmFs.dGFn"]).is_empty());
    assert!(launch_git_config_env(home.path(), 0, std::iter::empty()).is_empty());
    assert!(!launch_git_config_env(home.path(), 0, ["GH_HOST", SEALED]).is_empty());

    // The box's user owns its home. A symbolic link on a path the helper
    // writes is refused, and nothing is written through it.
    let outside = tempfile::tempdir().unwrap();
    let linked_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(linked_dir.path().join(".local/state")).unwrap();
    std::os::unix::fs::symlink(outside.path(), linked_dir.path().join(HELPER_DIR_REL)).unwrap();
    assert!(install(linked_dir.path(), &[delivery(SEALED)]).is_err());
    assert!(install(linked_dir.path(), &[]).is_err());
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    assert!(launch_git_config_env(linked_dir.path(), 0, [SEALED]).is_empty());

    let linked_helper = tempfile::tempdir().unwrap();
    let helper_target = outside.path().join("helper");
    std::fs::write(&helper_target, "keep").unwrap();
    std::fs::create_dir_all(linked_helper.path().join(HELPER_DIR_REL)).unwrap();
    std::os::unix::fs::symlink(&helper_target, linked_helper.path().join(HELPER_REL)).unwrap();
    assert_eq!(
        install(linked_helper.path(), &[delivery(SEALED)]).unwrap(),
        Installed::Written
    );
    assert_eq!(std::fs::read_to_string(&helper_target).unwrap(), "keep");
    assert!(
        !std::fs::symlink_metadata(linked_helper.path().join(HELPER_REL))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// The proxy never redeems a store reference's sealed value at a GitHub host, so only a GitHub
/// grant's delivery chooses the helper. A record whose policy declares no grants keeps every
/// delivery.
#[test]
fn only_a_github_grant_delivery_chooses_the_git_credential_helper() {
    use super::bep_git_helper::{Installed, github_deliveries, install, launch_git_config_env};
    use boxes::core::bep::{GrantSource, SecretGrant, SecretGrants};
    const GITHUB_SEALED: &str = "eyJ0eXAiOiJnaCJ9..aXY.Y3Q.dGFn";
    const STORE_SEALED: &str = "eyJ0eXAiOiJzdCJ9..aXY.Y3Q.dGFn";
    let delivery = |variable: &str, sealed: &str| boxes::SealedDelivery {
        variable: variable.to_string(),
        sealed: sealed.to_string(),
    };
    let github = SecretGrant {
        source: GrantSource::Broker,
        scopes: vec!["github:user-token".to_string()],
        mode: None,
    };
    let store = SecretGrant {
        source: GrantSource::Store {
            store: "keychain".to_string(),
            id: "anthropic-oauth-token".to_string(),
        },
        scopes: Vec::new(),
        mode: None,
    };
    let store_only: SecretGrants = [("CLAUDE_CODE_OAUTH_TOKEN".to_string(), store.clone())].into();
    let both: SecretGrants = [
        ("CLAUDE_CODE_OAUTH_TOKEN".to_string(), store),
        ("GH_TOKEN".to_string(), github),
    ]
    .into();
    let store_delivery = delivery("CLAUDE_CODE_OAUTH_TOKEN", STORE_SEALED);
    let github_delivery = delivery("GH_TOKEN", GITHUB_SEALED);

    let chosen = github_deliveries(std::slice::from_ref(&store_delivery), Some(&store_only));
    assert!(chosen.is_empty());
    let home = tempfile::tempdir().unwrap();
    assert_eq!(install(home.path(), &chosen).unwrap(), Installed::NoGrant);
    let git_env = launch_git_config_env(home.path(), 0, [STORE_SEALED]);
    assert!(
        git_env.iter().all(|(_, value)| !value.is_empty()),
        "the hint clears no helper of the box: {git_env:?}"
    );

    let chosen = github_deliveries(
        &[store_delivery.clone(), github_delivery.clone()],
        Some(&both),
    );
    assert_eq!(chosen, std::slice::from_ref(&github_delivery));
    assert_eq!(install(home.path(), &chosen).unwrap(), Installed::Written);
    assert!(!launch_git_config_env(home.path(), 0, [GITHUB_SEALED]).is_empty());
    assert!(launch_git_config_env(home.path(), 0, [STORE_SEALED]).is_empty());

    assert_eq!(
        github_deliveries(std::slice::from_ref(&github_delivery), None),
        std::slice::from_ref(&github_delivery)
    );
    assert_eq!(
        github_deliveries(
            std::slice::from_ref(&github_delivery),
            Some(&SecretGrants::new())
        ),
        [github_delivery]
    );
}

/// `GIT_TERMINAL_PROMPT=0` turns git's fall-through to the terminal into a failure here.
#[test]
fn no_grant_box_git_credential_helper_prints_the_hint() {
    use super::bep_git_helper::{
        HELPER_REL, HINT, HINT_REL, Installed, grant_hosts, install, launch_git_config_env,
    };
    const SEALED: &str = "eyJ0eXAiOiJ4In0..aXY.Y3Q.dGFn";
    assert_eq!(
        HINT,
        "minimal: this box holds no GitHub token. To give a new box one, run \
         `min auth login` on your computer and add \"github\" to network.uses in minimal.toml."
    );
    // The hint sits in single quotes in the script.
    assert!(!HINT.contains('\''));
    let delivery = boxes::SealedDelivery {
        variable: "GH_TOKEN".to_string(),
        sealed: SEALED.to_string(),
    };
    let hosts = grant_hosts();

    let home = tempfile::tempdir().unwrap();
    assert!(launch_git_config_env(home.path(), 0, std::iter::empty()).is_empty());
    assert_eq!(install(home.path(), &[]).unwrap(), Installed::NoGrant);
    assert!(home.path().join(HINT_REL).exists());
    assert!(!home.path().join(HELPER_REL).exists());
    let git_env = launch_git_config_env(home.path(), 1, std::iter::empty());
    assert!(
        git_env.contains(&(
            "GIT_CONFIG_COUNT".to_string(),
            (1 + hosts.len()).to_string()
        )),
        "{git_env:?}"
    );
    assert!(
        git_env
            .iter()
            .filter(|(key, _)| key.starts_with("GIT_CONFIG_VALUE_"))
            .all(|(_, value)| value.contains(HINT_REL)),
        "{git_env:?}"
    );

    let fill = |host: &str, own_helper: bool| {
        let mut command = std::process::Command::new("git");
        command
            .args(["credential", "fill"])
            .current_dir(home.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .envs(git_env.iter().cloned());
        if own_helper {
            command.env("GIT_CONFIG_KEY_0", "credential.helper").env(
                "GIT_CONFIG_VALUE_0",
                "!f() { [ \"$1\" = get ] && printf 'username=me\\npassword=own\\n'; }; f",
            );
        } else {
            command
                .env("GIT_CONFIG_KEY_0", "user.name")
                .env("GIT_CONFIG_VALUE_0", "Box User");
        }
        let mut child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("git runs");
        std::io::Write::write_all(
            child.stdin.as_mut().unwrap(),
            format!("protocol=https\nhost={host}\n\n").as_bytes(),
        )
        .unwrap();
        child.wait_with_output().unwrap()
    };
    for host in &hosts {
        let output = fill(host, false);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{host}: git found a credential");
        assert!(stderr.contains(&format!("{HINT}\n")), "{host}: {stderr}");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("password="),
            "{host}"
        );
        let output = fill(host, true);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{host}: {output:?}");
        assert!(stdout.contains("password=own\n"), "{host}: {stdout}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains(HINT),
            "{host}"
        );
    }
    let output = fill("example.com", false);
    assert!(!String::from_utf8_lossy(&output.stderr).contains(HINT));

    assert_eq!(
        install(home.path(), std::slice::from_ref(&delivery)).unwrap(),
        Installed::Written
    );
    assert!(!home.path().join(HINT_REL).exists());
    assert!(
        launch_git_config_env(home.path(), 0, [SEALED])
            .iter()
            .all(|(_, value)| !value.contains(HINT_REL))
    );
    assert_eq!(install(home.path(), &[]).unwrap(), Installed::NoGrant);
    assert!(!home.path().join(HELPER_REL).exists());
    assert!(home.path().join(HINT_REL).exists());

    std::fs::write(home.path().join(HINT_REL), "#!/bin/sh\necho changed\n").unwrap();
    assert!(launch_git_config_env(home.path(), 0, std::iter::empty()).is_empty());
}

async fn box_handle(server: &TestServer, id: BoxId) -> crate::box_actor::BoxHandle {
    server
        .state
        .box_manager()
        .await
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("session should resolve")
}

/// Without `build_context`'s `confine_mfile_edits_to` the edit follows the link out of the
/// workspace and the add succeeds, so this test fails. The context is built while `minimal.toml`
/// is still a regular file, so the test reaches the edit even if the context's read is confined.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_box_context_refuses_an_add_through_a_minimal_toml_that_links_out() {
    let server = TestServer::new().await;
    let mngr = server.state.box_manager().await;
    let id = crate::box_manager::tests::active_box_needing(&mngr, "confined-add", "pkg-a").await;
    let handle = box_handle(&server, id).await;
    let workspace = handle.paths().await.unwrap().working;
    let mut ctx = handle
        .context()
        .await
        .expect("an active box builds its context");

    let outside = tempfile::tempdir().unwrap();
    let outside_path = outside.path().join(mfile::MFILE_NAME);
    let content = "[stack]\nname = \"base\"\n";
    std::fs::write(&outside_path, content).unwrap();
    let mfile_path = workspace.as_utf8_path().join(mfile::MFILE_NAME);
    let staged = workspace.as_utf8_path().join("minimal.toml.link");
    std::os::unix::fs::symlink(&outside_path, &staged).unwrap();
    std::fs::rename(&staged, &mfile_path).unwrap();

    let err = ctx
        .add_deps(
            &graph::Graph::new(),
            Vec::<graph::BuildSpecRef>::new(),
            mctx::AddDepMode::BuildPackages,
        )
        .expect_err("an add through a link out of the workspace is refused");

    // Where every link is refused (off Linux, or a kernel without
    // `openat2`) the refusal says only that it is a link.
    let text = err.to_string();
    assert!(
        text.contains("leads outside its workspace") || text.contains("cannot follow a link here"),
        "error: {text}"
    );
    assert!(
        !text.contains(workspace.as_utf8_path().as_str()),
        "the refusal shows the daemon's path to the workspace: {text}"
    );
    assert_eq!(std::fs::read_to_string(&outside_path).unwrap(), content);
    assert_eq!(std::fs::read_link(&mfile_path).unwrap(), outside_path);
}

/// A context made from the fixture repo carries no state root until the record keys it.
#[test]
fn a_box_context_keys_task_state_on_the_records_project() {
    let state = tempfile::tempdir().unwrap();
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let config = mctx::ConfigBuilder::new()
        .with_state_dir(state.path().to_path_buf())
        .with_cache_dir(state.path().join("cache"))
        .with_repo_dir(manifest_dir.join("../mctx/testdata/fakerepo"))
        .with_stdlib_dir(manifest_dir.join("../stdlib/minimal-ncl"))
        .with_no_fetch(true)
        .build()
        .unwrap();
    let ctx = mctx::Context::new(config).unwrap();
    assert_eq!(ctx.state_root(), None, "nothing keys a fresh context");

    let record = build_record(boxes::NetworkMode::OwnIp, None);
    let keyed = super::setup::keyed_on_project(ctx, &record);
    assert_eq!(
        keyed.state_root(),
        Some(std::path::Path::new("/tmp/project")),
        "the state root is the record's host project path"
    );
}

fn build_record(mode: boxes::NetworkMode, egress: Option<boxes::EgressPolicy>) -> boxes::Record {
    boxes::Record {
        id: boxes::BoxId::nil(),
        name: Some("sealed".to_string()),
        username: None,
        project_path: paths::HostAbsPath::try_new("/tmp/project").unwrap(),
        network: mode,
        policy: boxes::BoxPolicy::new(egress, None),
        task_addresses: Vec::new(),
        box_addresses: None,
        status: boxes::BoxState::Active,
        reason: None,
        exit_code: None,
        signal: None,
        hooks_enabled: true,
        host_ip_enforcement: None,
        box_id: None,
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
/// It answers once the shell set the trap and started its first `sleep`, so a stop never reaches
/// a shell that still has the default SIGTERM action.
fn spawn_stand_in_box(trap: &str) -> std::process::Child {
    use std::io::BufRead;
    let mut child = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(format!(
            "{trap}; sleep 0.05 & echo ready; wait; while :; do sleep 0.05; done"
        ))
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the stand-in box");
    let stdout = child.stdout.take().expect("the stand-in box's stdout");
    let mut line = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut line)
        .expect("read the stand-in box's ready line");
    assert_eq!(line.trim(), "ready", "the stand-in box set its trap");
    child
}

/// A stand-in pinned by a pidfd, opened before its waiter can reap it. Every signal goes through
/// the pidfd, so one sent after the reap reaches no other process that got the stand-in's pid.
/// Dropping it sends SIGKILL, so a stand-in that a stop failed to end cannot hang the test.
struct KillOnDrop(std::os::fd::OwnedFd);

impl KillOnDrop {
    fn pin(child: &std::process::Child) -> Self {
        Self(crate::box_runtime::pidfd_open(child.id()).expect("pin the stand-in"))
    }

    fn signal(&self, signal: i32) {
        crate::box_runtime::pidfd_send_signal(&self.0, signal);
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        self.signal(libc::SIGKILL);
    }
}

/// A signalled child has no exit status of its own and carries the container's 125, as with
/// `hakoniwa`.
fn stand_in_entrypoint(
    child: std::process::Child,
) -> tokio::task::JoinHandle<Result<crate::box_runtime::HostExit, std::io::Error>> {
    crate::traced::spawn_blocking(move || {
        use std::os::unix::process::ExitStatusExt;
        let mut child = child;
        let status = child.wait()?;
        let reason = match status.code() {
            Some(code) => crate::box_runtime::ExitReason {
                code,
                exit_code: Some(code),
                reason: format!("process(stand-in) exited with code {code}"),
            },
            None => crate::box_runtime::ExitReason {
                code: 125,
                exit_code: None,
                reason: format!(
                    "container received signal {}",
                    status.signal().unwrap_or_default()
                ),
            },
        };
        Ok(crate::box_runtime::HostExit {
            code: reason.code,
            reason: Some(reason),
            requested: false,
        })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_sends_term_then_kill_and_records_exited_stopped_with_signal() {
    use boxes::core::record::{RecordState, StopEnding};

    let child = spawn_stand_in_box("trap '' TERM");
    let processes = crate::box_runtime::BoxProcesses::of_container(child.id());
    let entrypoint = stand_in_entrypoint(child);
    assert!(
        !processes.pids().is_empty(),
        "the stand-in box should be running"
    );
    let started = std::time::Instant::now();
    let outcome = super::stop_box_processes(
        BoxId::mint(),
        Some(processes.clone()),
        entrypoint,
        super::EntrypointKind::Program,
        false,
        Duration::from_millis(500),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert!(
        started.elapsed() >= Duration::from_millis(500),
        "a graceful stop waits the grace period before SIGKILL"
    );
    assert_eq!(outcome.sent, vec![libc::SIGTERM, libc::SIGKILL]);
    assert_eq!(
        outcome.ending,
        StopEnding::Signalled {
            signal: libc::SIGKILL
        }
    );
    assert!(outcome.unfinished.is_none());
    assert!(
        processes.pids().is_empty(),
        "no process of the box outlives the stop"
    );

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session should be able to launch a headless host");
    assert!(host.is_alive());

    let ending = handle
        .stop_box(false, Duration::from_secs(5))
        .await
        .expect("the stop succeeds");
    assert_eq!(
        ending,
        StopEnding::Signalled {
            signal: libc::SIGTERM
        }
    );
    host.closed().await;

    let record = manager
        .get_record(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("a stopped box keeps its record");
    assert_eq!(record.state().unwrap(), RecordState::Stopped(ending));
    assert_eq!(record.signal, Some(libc::SIGTERM));
    assert_eq!(record.exit_code, None);

    let events = events_once_exited(&manager, box_id).await;
    let exited = events
        .iter()
        .find(|e| e.kind == boxes::events::BoxEventType::Exited)
        .expect("the stop records an exited event");
    assert_eq!(exited.data["reason"], "stopped");
    assert_eq!(exited.data["signal"], libc::SIGTERM);
    assert!(!exited.data.contains_key("exit_code"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_box_stop_ends_within_grace() {
    use boxes::core::record::StopEnding;

    let child = spawn_stand_in_box("trap '' TERM");
    let processes = crate::box_runtime::BoxProcesses::of_container(child.id());
    let entrypoint = stand_in_entrypoint(child);
    let grace = Duration::from_secs(10);

    let started = std::time::Instant::now();
    let outcome = super::stop_box_processes(
        BoxId::mint(),
        Some(processes.clone()),
        entrypoint,
        super::EntrypointKind::Shell,
        false,
        grace,
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "the shell ends well inside the grace period: {elapsed:?}"
    );
    assert_eq!(outcome.sent, vec![libc::SIGTERM, libc::SIGHUP]);
    assert!(!outcome.sent.contains(&libc::SIGKILL));
    assert_eq!(
        outcome.ending,
        StopEnding::Signalled {
            signal: libc::SIGHUP
        }
    );
    assert!(outcome.unfinished.is_none());
    assert!(
        processes.pids().is_empty(),
        "no process of the box outlives the stop"
    );

    let exited = super::stopped_event_data(outcome.ending);
    assert_eq!(exited["reason"], "stopped");
    assert_eq!(exited["signal"], libc::SIGHUP);
    assert!(!exited.contains_key("exit_code"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_spec_box_stop_sends_no_sighup() {
    use boxes::core::record::StopEnding;

    assert_eq!(
        super::EntrypointKind::of_held(Some(None)),
        super::EntrypointKind::Shell
    );
    let kind = super::EntrypointKind::of_held(None);
    assert_eq!(kind, super::EntrypointKind::Program);

    let child = spawn_stand_in_box("trap '' TERM");
    let processes = crate::box_runtime::BoxProcesses::of_container(child.id());
    let entrypoint = stand_in_entrypoint(child);
    let outcome = super::stop_box_processes(
        BoxId::mint(),
        Some(processes.clone()),
        entrypoint,
        kind,
        false,
        Duration::from_millis(1500),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert_eq!(outcome.sent, vec![libc::SIGTERM, libc::SIGKILL]);
    assert_eq!(
        outcome.ending,
        StopEnding::Signalled {
            signal: libc::SIGKILL
        }
    );
    assert!(processes.pids().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_force_kills_at_once() {
    use boxes::core::record::StopEnding;

    let child = spawn_stand_in_box("trap '' TERM");
    let processes = crate::box_runtime::BoxProcesses::of_container(child.id());
    let entrypoint = stand_in_entrypoint(child);

    let started = std::time::Instant::now();
    let outcome = super::stop_box_processes(
        BoxId::mint(),
        Some(processes.clone()),
        entrypoint,
        super::EntrypointKind::Program,
        true,
        Duration::from_secs(60),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "a forced stop does not wait the grace period: {:?}",
        started.elapsed()
    );
    assert_eq!(outcome.sent, vec![libc::SIGKILL]);
    assert_eq!(
        outcome.ending,
        StopEnding::Signalled {
            signal: libc::SIGKILL
        }
    );
    assert!(
        processes.pids().is_empty(),
        "no process of the box outlives the forced stop"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_forced_during_a_graceful_stop_kills_at_once() {
    use boxes::core::record::StopEnding;

    let child = spawn_stand_in_box("trap '' TERM");
    let processes = crate::box_runtime::BoxProcesses::of_container(child.id());
    let entrypoint = stand_in_entrypoint(child);
    let forced = super::StopForce::default();

    let setter = std::sync::Arc::clone(&forced);
    crate::traced::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        setter.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let started = std::time::Instant::now();
    let outcome = super::stop_box_processes(
        BoxId::mint(),
        Some(processes.clone()),
        entrypoint,
        super::EntrypointKind::Program,
        false,
        Duration::from_secs(60),
        &forced,
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(300),
        "the graceful stop waited until the forced stop arrived: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "a forced stop cuts the grace period short: {elapsed:?}"
    );
    assert_eq!(outcome.sent, vec![libc::SIGTERM, libc::SIGKILL]);
    assert_eq!(
        outcome.ending,
        StopEnding::Signalled {
            signal: libc::SIGKILL
        }
    );
    assert!(
        processes.pids().is_empty(),
        "no process of the box outlives the forced stop"
    );
}

/// `hakoniwa` reports 125 for a signalled container as well, so only the reaped reason tells the
/// two apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_records_an_entrypoint_exit_125_as_its_exit_code() {
    use boxes::core::record::{RecordState, StopEnding};

    let child = spawn_stand_in_box("trap 'exit 125' TERM");
    let processes = crate::box_runtime::BoxProcesses::of_container(child.id());
    let entrypoint = stand_in_entrypoint(child);

    let outcome = super::stop_box_processes(
        BoxId::mint(),
        Some(processes.clone()),
        entrypoint,
        super::EntrypointKind::Program,
        false,
        Duration::from_secs(5),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert_eq!(outcome.sent[0], libc::SIGTERM);
    let ending = outcome.ending;
    assert_eq!(ending, StopEnding::ExitedFirst { exit_code: 125 });
    assert!(outcome.unfinished.is_none());

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    let manager = server.state.box_manager().await;
    let mut record = manager
        .get_record(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("the box has a record");
    record.set_state(RecordState::Stopped(ending));
    assert_eq!(record.exit_code, Some(125));
    assert_eq!(record.signal, None);

    let exited = super::stopped_event_data(ending);
    assert_eq!(exited["reason"], "stopped");
    assert_eq!(exited["exit_code"], 125);
    assert!(!exited.contains_key("signal"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_ends_the_recorded_task_containers() {
    let box_id = BoxId::mint();
    // The trap shows the stop's signal reached the task container: without it the shell is
    // signalled to 125. No `echo`: the stand-in's stdout pipe is closed, and a trap that writes
    // dies of SIGPIPE before it can exit 0.
    let child = spawn_stand_in_box("trap 'exit 0' TERM");
    let processes = crate::box_runtime::BoxProcesses::of_container(child.id());
    assert!(!processes.pids().is_empty(), "the stand-in task runs");
    let _record = crate::box_runtime::record_task_container(
        crate::box_runtime::untracked_task_run(box_id),
        child.id(),
    )
    .unwrap();
    let entrypoint = stand_in_entrypoint(child);

    let started = std::time::Instant::now();
    let _stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        false,
        Duration::from_secs(5),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the task container ends within the stop's grace period"
    );
    let exit = entrypoint.await.unwrap().unwrap();
    assert_eq!(
        exit.code, 0,
        "the task container's trap ran; its shell exited 0, not signalled"
    );
    assert_eq!(exit.reason.unwrap().exit_code, Some(0));
    assert!(
        processes.pids().is_empty(),
        "no process of the task outlives the stop"
    );
    assert!(
        crate::box_runtime::take_task_containers(box_id).is_empty(),
        "the stop drained the box's task containers"
    );

    drop(_stop);
    let relay = spawn_stand_in_box("trap '' TERM");
    let relay_cleanup = KillOnDrop::pin(&relay);
    let entrypoint = stand_in_entrypoint(relay);
    let _stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        false,
        Duration::from_millis(200),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert!(
        !entrypoint.is_finished(),
        "a stop without a recorded task container leaves the box alone"
    );
    drop(relay_cleanup);
    entrypoint.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_forces_the_recorded_task_containers() {
    let box_id = BoxId::mint();
    // The note goes to a file because the stand-in's stdout pipe is closed.
    let dir = tempfile::tempdir().unwrap();
    let termed = dir.path().join("termed");
    let child = spawn_stand_in_box(&format!("trap ': > {}' TERM", termed.display()));
    let task_pid = child.id();
    let _cleanup = KillOnDrop::pin(&child);
    let processes = crate::box_runtime::BoxProcesses::of_container(task_pid);
    let entrypoint = stand_in_entrypoint(child);
    let _record = crate::box_runtime::record_task_container(
        crate::box_runtime::untracked_task_run(box_id),
        task_pid,
    )
    .unwrap();
    let forced = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    // The force waits for the task's SIGTERM, so the stop is past its check for a force at the
    // start. The time is read before the flag is set, so the stop cannot end before it.
    let setter = std::sync::Arc::clone(&forced);
    let (set, set_at) = tokio::sync::oneshot::channel();
    let _setter = crate::traced::spawn(async move {
        let termed = tokio::time::timeout(Duration::from_secs(10), async {
            while !termed.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        if termed.is_ok() {
            let at = std::time::Instant::now();
            setter.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = set.send(at);
        }
    });
    let _stop = tokio::time::timeout(
        Duration::from_secs(20),
        super::stop_task_containers(box_id, &entrypoint, false, Duration::from_secs(60), &forced),
    )
    .await
    .expect("the forced stop ended the graceful stop");
    let ended = std::time::Instant::now();
    let set_at = tokio::time::timeout(Duration::from_secs(10), set_at)
        .await
        .expect("the force was set in time")
        .expect("the task noted its SIGTERM, and the force was set");
    assert!(
        ended >= set_at && ended - set_at < Duration::from_secs(5),
        "the graceful stop of the task containers ends when the forced stop arrives, not \
         before it and not at the grace period's end"
    );
    let exit = tokio::time::timeout(Duration::from_secs(10), entrypoint)
        .await
        .expect("the forced SIGKILL ended the task")
        .unwrap()
        .unwrap();
    assert_eq!(
        exit.code, 125,
        "the killed task carries the container's 125"
    );
    assert_eq!(
        exit.reason.map(|reason| reason.reason).as_deref(),
        Some(format!("container received signal {}", libc::SIGKILL).as_str()),
        "the escalation ended the task with SIGKILL"
    );
    assert!(
        processes.pids().is_empty(),
        "no process of the task outlives the forced stop"
    );
}

/// A session box's shell outlives the task run in it, and the task stop must not wait the grace
/// period for that shell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_ends_the_task_containers_without_waiting_out_a_lasting_entrypoint() {
    let box_id = BoxId::mint();
    let task = spawn_stand_in_box("trap 'exit 0' TERM");
    let task_pid = task.id();
    let processes = crate::box_runtime::BoxProcesses::of_container(task_pid);
    let _record = crate::box_runtime::record_task_container(
        crate::box_runtime::untracked_task_run(box_id),
        task_pid,
    )
    .unwrap();
    let task = stand_in_entrypoint(task);
    let shell = spawn_stand_in_box("trap '' TERM");
    let shell_cleanup = KillOnDrop::pin(&shell);
    let entrypoint = stand_in_entrypoint(shell);

    let started = std::time::Instant::now();
    let _stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        false,
        Duration::from_secs(60),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < super::TASK_EXIT_RELAY_WAIT + Duration::from_secs(3),
        "the stop of the task containers ends soon after the task, not after the grace period: \
         {elapsed:?}"
    );
    assert_eq!(task.await.unwrap().unwrap().code, 0, "the task's trap ran");
    assert!(processes.pids().is_empty(), "the task is gone");
    assert!(
        !entrypoint.is_finished(),
        "the session's shell is left to the box's own stop"
    );
    drop(shell_cleanup);
    tokio::time::timeout(Duration::from_secs(10), entrypoint)
        .await
        .expect("the SIGKILL ended the session's shell")
        .unwrap()
        .unwrap();
}

/// A stop could only signal an unpinned container by pid, which a reaped container may have left
/// to another process.
#[test]
fn a_task_container_that_cannot_be_pinned_is_refused() {
    let box_id = BoxId::mint();
    let refused = crate::box_runtime::record_task_container_opening(
        crate::box_runtime::untracked_task_run(box_id),
        4_000_004,
        |_| Err(std::io::Error::from_raw_os_error(libc::ENOSYS)),
    )
    .expect_err("an unpinned container is refused");
    assert!(matches!(
        refused,
        crate::box_runtime::TaskContainerRefused::Unpinned(_)
    ));
    assert_eq!(
        refused.to_string(),
        format!(
            "the task cannot run in this box: this kernel cannot open a pidfd on its process, \
             which `min box stop` needs to stop it ({})",
            std::io::Error::from_raw_os_error(libc::ENOSYS)
        )
    );
    assert_eq!(
        crate::box_runtime::task_containers_recorded(box_id),
        0,
        "nothing is recorded"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_after_the_reap_waits_for_the_task_exit() {
    use std::io::BufRead as _;

    let box_id = BoxId::mint();
    let dir = tempfile::tempdir().unwrap();
    let exit_line = dir.path().join("exit");
    let mut helper = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"echo ready; while [ ! -s "$1" ]; do sleep 0.05; done; exit "$(cat "$1")""#)
        .arg("sh")
        .arg(&exit_line)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the stand-in helper");
    let mut line = String::new();
    std::io::BufReader::new(helper.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "ready");
    let cleanup = KillOnDrop::pin(&helper);
    let entrypoint = stand_in_entrypoint(helper);

    let run = crate::box_runtime::begin_task_run(box_id);
    let mut task = std::process::Command::new("/bin/true").spawn().unwrap();
    let record = crate::box_runtime::record_task_container(run.id(), task.id()).unwrap();
    task.wait().unwrap();
    drop(record);
    // The run delivers after the stop's wait for the entrypoint alone would have ended. Without
    // the wait for the delivery, the box's own stop signals the helper before the exit arrives.
    let delivery = super::TASK_EXIT_RELAY_WAIT + Duration::from_millis(1500);
    assert!(delivery < super::TASK_EXIT_DELIVERY_WAIT);
    let deliver = crate::traced::spawn(async move {
        tokio::time::sleep(delivery).await;
        std::fs::write(&exit_line, b"7").unwrap();
        drop(run);
    });

    let _stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        false,
        Duration::from_secs(5),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    if !entrypoint.is_finished() {
        cleanup.signal(libc::SIGTERM);
    }
    let exit = tokio::time::timeout(Duration::from_secs(10), entrypoint)
        .await
        .expect("the helper ended")
        .unwrap()
        .unwrap();
    assert_eq!(
        exit.code, 7,
        "the box records the task's exit, not the stop's signal"
    );
    deliver.await.unwrap();
}

/// The record's pidfd pins the reaped process, so neither the SIGTERM nor the SIGKILL escalation
/// reaches the process that holds the pid now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reaped_task_container_gets_no_signal_through_a_reused_pid() {
    let box_id = BoxId::mint();
    let mut reaped = spawn_stand_in_box("trap '' TERM");
    let pidfd = crate::box_runtime::pidfd_open(reaped.id()).expect("pin the task container");
    reaped.kill().unwrap();
    reaped.wait().unwrap();
    // Stands in for the process the kernel gave the reaped pid to: the record names its pid.
    let mut holder = spawn_stand_in_box("trap 'exit 0' TERM");
    let _reaped_record = crate::box_runtime::record_task_container_opening(
        crate::box_runtime::untracked_task_run(box_id),
        holder.id(),
        move |_| Ok(pidfd),
    )
    .unwrap();
    let live = spawn_stand_in_box("trap '' TERM");
    let _live_record = crate::box_runtime::record_task_container(
        crate::box_runtime::untracked_task_run(box_id),
        live.id(),
    )
    .unwrap();
    let entrypoint = stand_in_entrypoint(live);

    let _stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        false,
        Duration::from_millis(300),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert_eq!(
        entrypoint.await.unwrap().unwrap().code,
        125,
        "the live task container got the SIGKILL escalation"
    );
    assert!(
        holder.try_wait().unwrap().is_none(),
        "the process holding the reaped container's pid got no signal"
    );
    holder.kill().unwrap();
    holder.wait().unwrap();
}

#[test]
fn a_task_container_descendant_whose_pid_was_reused_gets_no_signal() {
    let box_id = BoxId::mint();
    let container = spawn_stand_in_box("trap '' TERM");
    let _container_cleanup = KillOnDrop::pin(&container);
    let _record = crate::box_runtime::record_task_container(
        crate::box_runtime::untracked_task_run(box_id),
        container.id(),
    )
    .unwrap();
    let taken = crate::box_runtime::take_task_containers(box_id);
    let [task] = taken.as_slice() else {
        panic!("one task container is recorded");
    };
    // Stands in for the process that got a reaped descendant's pid. SIGCONT stands in for the
    // stop's signals, so a mistake leaves it running.
    let holder = spawn_stand_in_box("trap 'exit 0' TERM");
    let _holder_cleanup = KillOnDrop::pin(&holder);
    let holder_pid = i32::try_from(holder.id()).unwrap();
    let root = i32::try_from(task.supervisor()).unwrap();
    assert_eq!(
        task.signal_scanned(&[root, holder_pid], libc::SIGCONT),
        1,
        "the supervisor got the signal, the reused pid did not"
    );
    assert_eq!(
        task.signal_scanned(&[root, holder_pid], libc::SIGTERM),
        1,
        "the reused pid is skipped with every signal"
    );
    let mut holder = holder;
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        holder.try_wait().unwrap().is_none(),
        "the process holding the reused pid got no signal"
    );
    drop(taken);
    let mut container = container;
    container.kill().unwrap();
    container.wait().unwrap();
    holder.kill().unwrap();
    holder.wait().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopping_box_records_no_new_task_container() {
    let box_id = BoxId::mint();
    let relay = spawn_stand_in_box("trap 'exit 0' TERM");
    let relay_cleanup = KillOnDrop::pin(&relay);
    let entrypoint = stand_in_entrypoint(relay);
    let first = spawn_stand_in_box("trap 'exit 0' TERM");
    let run = crate::box_runtime::untracked_task_run(box_id);
    let _first = crate::box_runtime::record_task_container(run, first.id()).unwrap();
    let first = stand_in_entrypoint(first);

    let stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        false,
        Duration::from_secs(5),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert_eq!(
        first.await.unwrap().unwrap().code,
        0,
        "the first invocation was stopped"
    );
    // A stand-in pid, pinned by a pidfd on this process: never signalled.
    let pin = |_| crate::box_runtime::pidfd_open(std::process::id());
    assert!(
        matches!(
            crate::box_runtime::record_task_container_opening(run, 4_000_001, pin),
            Err(crate::box_runtime::TaskContainerRefused::BoxStopping)
        ),
        "a container spawned while the box is stopping is refused"
    );
    assert!(
        crate::box_runtime::take_task_containers(box_id).is_empty(),
        "the refused container left no record"
    );
    let other = BoxId::mint();
    let other_record = crate::box_runtime::record_task_container_opening(
        crate::box_runtime::untracked_task_run(other),
        4_000_002,
        pin,
    )
    .unwrap();
    assert_eq!(
        crate::box_runtime::take_task_containers(other)
            .iter()
            .map(crate::box_runtime::TaskContainer::supervisor)
            .collect::<Vec<_>>(),
        vec![4_000_002],
        "only the stopping box refuses"
    );
    drop(other_record);

    drop(stop);
    let record = crate::box_runtime::record_task_container_opening(run, 4_000_003, pin)
        .expect("the box records again once its stop has ended");
    drop(record);
    assert!(
        crate::box_runtime::take_task_containers(box_id).is_empty(),
        "a dropped record forgets its container"
    );
    drop(relay_cleanup);
    entrypoint.await.unwrap().unwrap();
}

/// A box of the box launcher that runs `script` in a shell, held at its gate,
/// with the read end of its output: the box a task run makes under the box
/// launcher switch, before the run records it. `None`, with the reason
/// printed, on a host that cannot make one (root, which may not map a box
/// onto itself, or no user namespaces for this user).
#[cfg(target_os = "linux")]
fn held_launcher_box(test: &str, script: &str) -> Option<(boxlaunch::Launching, std::fs::File)> {
    held_launcher_box_under(test, script, None)
}

/// [`held_launcher_box`], with the script run under an init that reports
/// at `init_end` where there is one, as the daemon runs a program a box's
/// spec names.
#[cfg(target_os = "linux")]
fn held_launcher_box_under(
    test: &str,
    script: &str,
    init_end: Option<&std::path::Path>,
) -> Option<(boxlaunch::Launching, std::fs::File)> {
    use std::ffi::OsStr;
    let skip = |why: &dyn std::fmt::Display| {
        println!("SKIP: {test}: this host starts no box launcher box: {why}");
        None
    };
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return skip(&"root may not map a box onto its own ids");
    }
    // One instruction: allow every system call.
    let allow = boxlaunch::Instruction {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x7fff_0000,
    };
    let spec = boxlaunch::LaunchSpec::new(
        OsStr::new("/bin/sh"),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
        &[],
        1000,
        1000,
        boxlaunch::Confinement::new(&[], &[allow]).unwrap(),
    )
    .unwrap()
    .with_held_gate();
    let spec = match init_end {
        Some(report) => spec.with_init(Some(report.as_os_str())).unwrap(),
        None => spec,
    };
    let (streams, ends) = boxlaunch::Streams::pipes().unwrap();
    let mut launching = match boxlaunch::spawn(&spec, streams) {
        Ok(launching) => launching,
        Err(e) => return skip(&e),
    };
    let mut events: Vec<String> = Vec::new();
    match launching.drive(&mut events) {
        Ok(_) if launching.held_at_its_gate() => {}
        Ok(reading) => return skip(&format!("the launch read {reading:?}: {events:?}")),
        Err(e) => return skip(&e),
    }
    Some((launching, std::fs::File::from(ends.output)))
}

/// Opens the gate of a recorded launcher box, waits for its script's
/// `ready` line, and returns the host loop that reaps it and reports its end
/// as the daemon does ([`crate::box_runtime::boxlaunch_exit`]), with a guard
/// that ends the box however the test ends.
#[cfg(target_os = "linux")]
fn run_launcher_box(
    launching: boxlaunch::Launching,
    output: std::fs::File,
) -> (
    tokio::task::JoinHandle<Result<crate::box_runtime::HostExit, std::io::Error>>,
    KillOnDrop,
) {
    run_launcher_box_recording(launching, output, None)
}

/// [`run_launcher_box`] for a box whose first process is a program its spec
/// names: its end is recorded with what its init reported at `init_end`,
/// as the daemon's backend records it ([`crate::box_runtime::as_recorded`]).
#[cfg(target_os = "linux")]
fn run_launcher_box_recording(
    mut launching: boxlaunch::Launching,
    output: std::fs::File,
    init_end: Option<std::path::PathBuf>,
) -> (
    tokio::task::JoinHandle<Result<crate::box_runtime::HostExit, std::io::Error>>,
    KillOnDrop,
) {
    use std::io::BufRead;
    let mut events: Vec<String> = Vec::new();
    launching.release(&mut events);
    let reading = launching.drive(&mut events).unwrap();
    assert_eq!(
        reading,
        boxplan::status::Launch::Started,
        "the released box runs its program: {events:?}"
    );
    // The supervisor: ending it ends the box.
    let cleanup = KillOnDrop(launching.pidfd().try_clone_to_owned().unwrap());
    let mut line = String::new();
    std::io::BufReader::new(output)
        .read_line(&mut line)
        .expect("read the box's ready line");
    assert_eq!(line.trim(), "ready", "the box's program set its trap");
    let entrypoint = crate::traced::spawn_blocking(move || {
        let status = launching.wait()?;
        let first = crate::box_runtime::as_recorded(launching.first_exit(), init_end.as_deref());
        let reason = crate::box_runtime::boxlaunch_exit(status, reading, first, "sh");
        Ok(crate::box_runtime::HostExit {
            code: reason.code,
            reason: Some(reason),
            requested: false,
        })
    });
    (entrypoint, cleanup)
}

/// Under the box launcher switch: a stop ends the box a task run
/// recorded at its gate. The program's TERM trap runs and its own exit is
/// the box's end: the launcher's supervisor ignores the stop's SIGTERM and
/// reports how the program ended.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_ends_a_recorded_launcher_task_box() {
    const TEST: &str = "stop_ends_a_recorded_launcher_task_box";
    let box_id = BoxId::mint();
    let Some((launching, output)) = held_launcher_box(
        TEST,
        "trap 'exit 0' TERM; echo ready; while :; do sleep 0.05; done",
    ) else {
        return;
    };
    let first = launching.first_pid().unwrap().cast_unsigned();
    let supervisor = launching.pid().cast_unsigned();
    let _record = crate::box_runtime::record_held_task_box(
        crate::box_runtime::untracked_task_run(box_id),
        &launching,
    )
    .unwrap();
    assert_eq!(crate::box_runtime::task_containers_recorded(box_id), 1);
    let (entrypoint, _cleanup) = run_launcher_box(launching, output);
    let processes = crate::box_runtime::BoxProcesses::of_box(first, supervisor);
    assert!(!processes.pids().is_empty(), "the box's program runs");

    let started = std::time::Instant::now();
    let _stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        false,
        Duration::from_secs(5),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the box ends within the stop's grace period"
    );
    let exit = entrypoint.await.unwrap().unwrap();
    assert_eq!(
        exit.code, 0,
        "the program's trap ran and its own exit is the box's: {:?}",
        exit.reason
    );
    assert_eq!(exit.reason.unwrap().exit_code, Some(0));
    assert!(
        processes.pids().is_empty(),
        "no process of the box outlives the stop"
    );
    assert!(
        crate::box_runtime::take_task_containers(box_id).is_empty(),
        "the stop drained the box's records"
    );
}

/// Under the box launcher switch: what the record is for. A box no
/// task run recorded is not the stop's to end: the stop of the task
/// containers returns at once and the box runs on.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_does_not_reach_an_unrecorded_launcher_task_box() {
    const TEST: &str = "a_stop_does_not_reach_an_unrecorded_launcher_task_box";
    let box_id = BoxId::mint();
    let Some((launching, output)) = held_launcher_box(
        TEST,
        "trap 'exit 0' TERM; echo ready; while :; do sleep 0.05; done",
    ) else {
        return;
    };
    let first = launching.first_pid().unwrap().cast_unsigned();
    let supervisor = launching.pid().cast_unsigned();
    let (entrypoint, cleanup) = run_launcher_box(launching, output);
    let processes = crate::box_runtime::BoxProcesses::of_box(first, supervisor);

    let _stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        false,
        Duration::from_millis(200),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    assert!(
        !entrypoint.is_finished() && !processes.pids().is_empty(),
        "a box with no record gets no signal from the stop"
    );
    // The await reaps it.
    drop(cleanup);
    entrypoint.await.unwrap().unwrap();
}

/// Under the box launcher switch: a forced stop kills a recorded
/// box whose program ignores TERM, at once.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_forces_a_recorded_launcher_task_box() {
    const TEST: &str = "stop_forces_a_recorded_launcher_task_box";
    let box_id = BoxId::mint();
    let Some((launching, output)) = held_launcher_box(
        TEST,
        "trap '' TERM; echo ready; while :; do sleep 0.05; done",
    ) else {
        return;
    };
    let first = launching.first_pid().unwrap().cast_unsigned();
    let supervisor = launching.pid().cast_unsigned();
    let _record = crate::box_runtime::record_held_task_box(
        crate::box_runtime::untracked_task_run(box_id),
        &launching,
    )
    .unwrap();
    let (entrypoint, _cleanup) = run_launcher_box(launching, output);
    let processes = crate::box_runtime::BoxProcesses::of_box(first, supervisor);

    let started = std::time::Instant::now();
    let _stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        true,
        Duration::from_secs(30),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    let exit = entrypoint.await.unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "a forced stop does not wait out the grace period"
    );
    // The stop kills the program, then its supervisor. A supervisor that
    // had time to say how the program ended reports its signal; one killed
    // first leaves the container's own account.
    let reason = exit.reason.unwrap();
    assert_eq!(reason.exit_code, None, "the program has no exit of its own");
    assert!(
        exit.code == 128 + libc::SIGKILL || reason.reason == "container received signal SIGKILL",
        "SIGKILL ended the box: {} {}",
        exit.code,
        reason.reason
    );
    assert!(
        processes.pids().is_empty(),
        "no process of the box outlives the stop"
    );
}

/// Stops the box of the box launcher that runs `script` as its first
/// process, with `grace`: the stop's outcome, the box's exit as its host
/// loop reported it, and how long the stop took. `None` where the host
/// starts no such box.
#[cfg(target_os = "linux")]
async fn stop_a_named_launcher_program(
    test: &str,
    script: &str,
    grace: Duration,
) -> Option<(super::StopOutcome, crate::box_runtime::HostExit, Duration)> {
    stop_a_named_launcher_program_under(test, script, grace, None).await
}

/// [`stop_a_named_launcher_program`], with the script run under an init
/// that reports at `init_end` where there is one, as the daemon runs a
/// program a box's spec names.
#[cfg(target_os = "linux")]
async fn stop_a_named_launcher_program_under(
    test: &str,
    script: &str,
    grace: Duration,
    init_end: Option<&std::path::Path>,
) -> Option<(super::StopOutcome, crate::box_runtime::HostExit, Duration)> {
    let (launching, output) = held_launcher_box_under(test, script, init_end)?;
    let first = launching.first_pid().unwrap().cast_unsigned();
    let supervisor = launching.pid().cast_unsigned();
    let (reaping, _cleanup) = run_launcher_box_recording(
        launching,
        output,
        init_end.map(std::path::Path::to_path_buf),
    );
    let processes = crate::box_runtime::BoxProcesses::of_box(first, supervisor);
    assert!(!processes.pids().is_empty(), "the box's program runs");
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let entrypoint = crate::traced::spawn(async move {
        let exit = reaping.await.expect("the host loop");
        if let Ok(exit) = &exit {
            let _ = seen_tx.send(crate::box_runtime::HostExit {
                code: exit.code,
                reason: exit.reason.clone(),
                requested: exit.requested,
            });
        }
        exit
    });
    let started = std::time::Instant::now();
    let outcome = super::stop_box_processes(
        BoxId::mint(),
        Some(processes.clone()),
        entrypoint,
        super::EntrypointKind::Program,
        false,
        grace,
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await;
    let took = started.elapsed();
    assert!(outcome.unfinished.is_none());
    let left: Vec<String> = processes
        .pids()
        .into_iter()
        .map(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            format!("{pid}: {}", stat.chars().take(60).collect::<String>())
        })
        .collect();
    assert!(
        left.is_empty(),
        "no process of the box outlives the stop: {left:?} after {took:?}, sent {:?}, first {first} \
         supervisor {supervisor}, {processes:?}",
        outcome.sent
    );
    let exit = seen_rx.try_recv().expect("the host loop reported the exit");
    Some((outcome, exit, took))
}

/// Under the box launcher, as the daemon runs a named program: under
/// an init. The SIGTERM the stop sends every process of the box ends the
/// program, which has set nothing for it, at once, and the init's report
/// makes the box's end the signal's.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_a_named_program_under_its_init_by_the_sigterm_itself() {
    use boxes::core::record::StopEnding;
    const TEST: &str = "a_stop_ends_a_named_program_under_its_init_by_the_sigterm_itself";
    let reports = tempfile::tempdir().unwrap();
    let report = reports.path().join("init-end");
    let Some((outcome, exit, took)) = stop_a_named_launcher_program_under(
        TEST,
        "echo ready; exec sleep 600",
        Duration::from_secs(30),
        Some(&report),
    )
    .await
    else {
        return;
    };
    assert!(
        took < Duration::from_secs(10),
        "the stop does not wait out its grace period: {took:?}"
    );
    assert_eq!(outcome.sent, vec![libc::SIGTERM]);
    assert_eq!(
        outcome.ending,
        StopEnding::Signalled {
            signal: libc::SIGTERM
        }
    );
    assert_eq!(std::fs::read_to_string(&report).unwrap(), "signal 15\n");
    let reason = exit.reason.expect("the exit has its reason");
    assert_eq!((exit.code, reason.exit_code), (128 + libc::SIGTERM, None));
    assert_eq!(reason.reason, "process(sh) received signal SIGTERM");
}

/// A program under its init that handles SIGTERM runs its handler once,
/// and its own exit is the box's: the init does not pass the stop's signal
/// on a second time.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_sends_a_named_program_under_its_init_one_sigterm() {
    const TEST: &str = "a_stop_sends_a_named_program_under_its_init_one_sigterm";
    let reports = tempfile::tempdir().unwrap();
    let report = reports.path().join("init-end");
    let Some((outcome, exit, took)) = stop_a_named_launcher_program_under(
        TEST,
        "n=0; trap 'n=$((n + 1))' TERM; echo ready; \
         while [ $n -eq 0 ]; do sleep 0.05; done; sleep 0.3; exit $((6 + n))",
        Duration::from_secs(30),
        Some(&report),
    )
    .await
    else {
        return;
    };
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert_eq!(outcome.sent, vec![libc::SIGTERM]);
    assert_eq!(exit.code, 7, "the handler ran once: {:?}", exit.reason);
    assert_eq!(exit.reason.expect("the reason").exit_code, Some(7));
    assert_eq!(std::fs::read_to_string(&report).unwrap(), "");
}

/// A named first process that handles SIGTERM is sent the SIGTERM: its
/// handler runs, and its own exit is the box's.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_sends_a_named_first_process_that_handles_sigterm_the_sigterm() {
    const TEST: &str = "a_stop_sends_a_named_first_process_that_handles_sigterm_the_sigterm";
    let Some((outcome, exit, took)) = stop_a_named_launcher_program(
        TEST,
        "trap 'exit 7' TERM; echo ready; while :; do sleep 0.05; done",
        Duration::from_secs(30),
    )
    .await
    else {
        return;
    };
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert_eq!(outcome.sent, vec![libc::SIGTERM]);
    assert_eq!(exit.code, 7, "{:?}", exit.reason);
    assert_eq!(exit.reason.expect("the reason").exit_code, Some(7));
}

/// A named first process that ignores SIGTERM runs through the grace
/// period, as it does under the hakoniwa path's init, and the stop's SIGKILL
/// ends it as a SIGKILL.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_leaves_a_named_first_process_that_ignores_sigterm_to_its_grace() {
    use boxes::core::record::StopEnding;
    const TEST: &str = "a_stop_leaves_a_named_first_process_that_ignores_sigterm_to_its_grace";
    let grace = Duration::from_millis(700);
    let Some((outcome, exit, took)) = stop_a_named_launcher_program(
        TEST,
        "trap '' TERM; echo ready; while :; do sleep 0.05; done",
        grace,
    )
    .await
    else {
        return;
    };
    assert!(took >= grace, "the stop waits its grace period: {took:?}");
    assert_eq!(outcome.sent, vec![libc::SIGTERM, libc::SIGKILL]);
    assert_eq!(
        outcome.ending,
        StopEnding::Signalled {
            signal: libc::SIGKILL
        }
    );
    let reason = exit.reason.expect("the exit has its reason");
    assert_eq!((exit.code, reason.exit_code), (128 + libc::SIGKILL, None));
}

/// The processes of a box that has ended are none, whatever boxes start
/// after it: the kernel gives an ended PID namespace's inode number to a
/// later one, and the box's processes are read by that number.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_boxs_processes_are_not_a_later_boxs() {
    const TEST: &str = "an_ended_boxs_processes_are_not_a_later_boxs";
    const SCRIPT: &str = "echo ready; sleep 600";
    let Some((launching, _output)) = held_launcher_box(TEST, SCRIPT) else {
        return;
    };
    let processes = crate::box_runtime::BoxProcesses::of_box(
        launching.first_pid().unwrap().cast_unsigned(),
        launching.pid().cast_unsigned(),
    );
    assert!(!processes.pids().is_empty(), "the held box has its process");
    drop(launching);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !processes.pids().is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(processes.pids().is_empty(), "the dropped box ended");
    // Boxes come and go, so that an inode number the ended box's namespaces
    // gave back is taken by a later box's PID namespace.
    let mut later = std::collections::VecDeque::new();
    for round in 0..300 {
        let Some(another) = held_launcher_box(TEST, SCRIPT) else {
            return;
        };
        later.push_back(another);
        assert_eq!(
            processes.pids(),
            Vec::<i32>::new(),
            "a later box's processes are read as the ended box's (round {round})"
        );
        if later.len() > 2 {
            later.pop_front();
        }
    }
}

/// A stop reads a signal wait of a named first process from the system call
/// its threads wait in. The daemon can read that of a launcher box's first
/// process.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_system_call_a_named_first_process_waits_in_can_be_read() {
    const TEST: &str = "the_system_call_a_named_first_process_waits_in_can_be_read";
    let Some((launching, output)) = held_launcher_box(TEST, "echo ready; exec sleep 600") else {
        return;
    };
    let first = launching.first_pid().unwrap();
    let supervisor = launching.pid().cast_unsigned();
    let (entrypoint, _cleanup) = run_launcher_box(launching, output);
    let path = format!("/proc/{first}/task/{first}/syscall");
    let waits_in = |text: &str| {
        text.split_ascii_whitespace()
            .next()
            .and_then(|number| number.parse::<libc::c_long>().ok())
            .filter(|number| *number >= 0)
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let read = loop {
        let read = std::fs::read_to_string(&path);
        if read.as_deref().is_ok_and(|text| waits_in(text).is_some())
            || std::time::Instant::now() > deadline
        {
            break read;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    crate::box_runtime::BoxProcesses::of_box(first.cast_unsigned(), supervisor)
        .signal(libc::SIGKILL);
    let _ = entrypoint.await;
    let text = read.expect("the first process's system call is read");
    assert!(waits_in(&text).is_some(), "{text}");
}

/// Why a named program runs under an init: as its box's first process, the
/// kernel drops a signal from inside the box that it has no handler for, and
/// the program's own SIGTERM does not end it. Under the init it does.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_named_first_process_is_not_ended_by_its_own_sigterm() {
    const TEST: &str = "a_named_first_process_is_not_ended_by_its_own_sigterm";
    let Some((launching, output)) = held_launcher_box(TEST, "echo ready; kill -TERM $$; exit 5")
    else {
        return;
    };
    let (entrypoint, _cleanup) = run_launcher_box(launching, output);
    let exit = entrypoint.await.unwrap().unwrap();
    assert_eq!(
        exit.code, 5,
        "the program ran past its own SIGTERM: {:?}",
        exit.reason
    );
    assert_eq!(exit.reason.unwrap().exit_code, Some(5));

    let reports = tempfile::tempdir().unwrap();
    let report = reports.path().join("init-end");
    let Some((launching, output)) =
        held_launcher_box_under(TEST, "echo ready; kill -TERM $$; exit 5", Some(&report))
    else {
        return;
    };
    let (entrypoint, _cleanup) = run_launcher_box_recording(launching, output, Some(report));
    let exit = entrypoint.await.unwrap().unwrap();
    let reason = exit.reason.expect("the exit has its reason");
    assert_eq!((exit.code, reason.exit_code), (128 + libc::SIGTERM, None));
}

/// Under the box launcher switch: a box held at its gate while a
/// stop of its task run's box is under way is refused its record, and so is
/// one of a run that a stop overtook; neither runs its program.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopping_box_records_no_launcher_task_box() {
    const TEST: &str = "a_stopping_box_records_no_launcher_task_box";
    let box_id = BoxId::mint();
    // The marker shows a program that ran.
    let marker = std::env::temp_dir().join(format!("launcher-task-box-{}", std::process::id()));
    let _ = std::fs::remove_file(&marker);
    let script = format!("echo ran > {}; echo ready; sleep 30", marker.display());
    let Some((launching, _output)) = held_launcher_box(TEST, &script) else {
        return;
    };
    // A run under way before the stop starts.
    let run = crate::box_runtime::begin_task_run(box_id);

    let stop = crate::box_runtime::begin_task_stop(box_id);
    assert!(
        matches!(
            crate::box_runtime::record_held_task_box(run.id(), &launching),
            Err(crate::box_runtime::TaskContainerRefused::BoxStopping)
        ),
        "a box held while its task run's box is stopping is refused"
    );
    drop(stop);
    assert!(
        matches!(
            crate::box_runtime::record_held_task_box(run.id(), &launching),
            Err(crate::box_runtime::TaskContainerRefused::BoxStopped)
        ),
        "a run the stop overtook records no box after the stop either"
    );
    assert_eq!(crate::box_runtime::task_containers_recorded(box_id), 0);
    // What the run does with a refused box: it drops the launch, which ends
    // the box at its gate.
    let (first, supervisor) = (
        launching.first_pid().unwrap().cast_unsigned(),
        launching.pid().cast_unsigned(),
    );
    drop(launching);
    assert!(
        crate::box_runtime::BoxProcesses::of_box(first, supervisor)
            .pids()
            .is_empty(),
        "the refused box is gone"
    );
    assert!(
        !marker.exists(),
        "the refused box's program never ran: {}",
        marker.display()
    );

    // A run that starts after the stop records as before.
    drop(run);
    let Some((launching, output)) = held_launcher_box(
        TEST,
        "trap 'exit 0' TERM; echo ready; while :; do sleep 0.05; done",
    ) else {
        return;
    };
    let run = crate::box_runtime::begin_task_run(box_id);
    let record = crate::box_runtime::record_held_task_box(run.id(), &launching)
        .expect("the box records again once its stop has ended");
    assert!(
        crate::box_runtime::task_exit_pending(box_id),
        "a run that recorded a box has an exit to deliver"
    );
    let (entrypoint, _cleanup) = run_launcher_box(launching, output);
    let _stop = super::stop_task_containers(
        box_id,
        &entrypoint,
        false,
        Duration::from_secs(5),
        &std::sync::atomic::AtomicBool::new(true),
    )
    .await;
    entrypoint.await.unwrap().unwrap();
    drop(record);
    drop(run);
    assert!(!crate::box_runtime::task_exit_pending(box_id));
}

#[test]
fn a_task_container_supervisor_the_scan_missed_is_still_signalled() {
    let box_id = BoxId::mint();
    let container = spawn_stand_in_box("trap 'exit 0' TERM");
    let _cleanup = KillOnDrop::pin(&container);
    let _record = crate::box_runtime::record_task_container(
        crate::box_runtime::untracked_task_run(box_id),
        container.id(),
    )
    .unwrap();
    let taken = crate::box_runtime::take_task_containers(box_id);
    let [task] = taken.as_slice() else {
        panic!("one task container is recorded");
    };
    assert_eq!(
        task.signal_scanned(&[], libc::SIGTERM),
        1,
        "the supervisor got the signal through its pidfd"
    );
    let mut container = container;
    let status = container.wait().unwrap();
    assert_eq!(status.code(), Some(0), "the supervisor's TERM trap ran");
}

/// Once the process ended, its pid can be another process's, and so can what it listed.
#[test]
fn a_task_container_process_that_ends_mid_walk_leaves_its_children_out() {
    let mut root = Some(spawn_stand_in_box("trap '' TERM"));
    let root_pid = root.as_ref().unwrap().id();
    let walked = crate::box_runtime::tree_pids_reading(root_pid, |pid| {
        assert_eq!(pid, i32::try_from(root_pid).unwrap());
        let mut ended = root.take().expect("the root is read once");
        ended.kill().unwrap();
        ended.wait().unwrap();
        vec![4_000_007]
    });
    assert!(
        walked.is_empty(),
        "the ended process and what it listed are left out: {walked:?}"
    );

    let live = spawn_stand_in_box("trap '' TERM");
    let _cleanup = KillOnDrop::pin(&live);
    let live_pid = i32::try_from(live.id()).unwrap();
    assert_eq!(
        crate::box_runtime::tree_pids_reading(live.id(), |_| Vec::new()),
        vec![live_pid]
    );
    let mut live = live;
    live.kill().unwrap();
    live.wait().unwrap();
}

/// Its spawn can still be in flight when the stop ends, and nothing would stop the container it
/// records then.
#[test]
fn a_task_run_a_stop_overtook_records_no_container_after_the_stop() {
    let box_id = BoxId::mint();
    // A stand-in pid, pinned by a pidfd on this process: never signalled.
    let pin = |_| crate::box_runtime::pidfd_open(std::process::id());
    let overtaken = crate::box_runtime::begin_task_run(box_id);
    drop(crate::box_runtime::begin_task_stop(box_id));
    assert!(
        matches!(
            crate::box_runtime::record_task_container_opening(overtaken.id(), 4_000_005, pin),
            Err(crate::box_runtime::TaskContainerRefused::BoxStopped)
        ),
        "a run the stop overtook is refused once the stop has ended"
    );
    assert_eq!(crate::box_runtime::task_containers_recorded(box_id), 0);
    let later = crate::box_runtime::begin_task_run(box_id);
    let record = crate::box_runtime::record_task_container_opening(later.id(), 4_000_006, pin)
        .expect("a run started after the stop records");
    drop(record);
    drop(later);
    drop(overtaken);
}

/// The stop took the box's records without it, and would never signal what it records.
#[test]
fn a_task_run_begun_during_a_stop_records_no_container_after_it() {
    let box_id = BoxId::mint();
    // A stand-in pid, pinned by a pidfd on this process: never signalled.
    let pin = |_| crate::box_runtime::pidfd_open(std::process::id());
    let stop = crate::box_runtime::begin_task_stop(box_id);
    let begun = crate::box_runtime::begin_task_run(box_id);
    drop(stop);
    assert!(
        matches!(
            crate::box_runtime::record_task_container_opening(begun.id(), 4_000_008, pin),
            Err(crate::box_runtime::TaskContainerRefused::BoxStopped)
        ),
        "a run begun during the stop is refused once the stop has ended"
    );
    assert_eq!(crate::box_runtime::task_containers_recorded(box_id), 0);
    drop(begun);
}

/// Makes each box directory of `server` read-only, and gives their paths.
/// A record write then cannot create its staging file, and record reads
/// still work. Root ignores the mode, so where a probe write still succeeds
/// this restores the directories and gives `None`, and the caller skips.
async fn make_box_dirs_read_only(server: &TestServer) -> Option<Vec<std::path::PathBuf>> {
    use std::os::unix::fs::PermissionsExt as _;
    let sessions = server
        .state
        .minimal_state_dir()
        .await
        .as_utf8_path()
        .join("sessions");
    let mut dirs = Vec::new();
    for entry in std::fs::read_dir(&sessions).unwrap() {
        let dir = entry.unwrap().path();
        if dir.is_dir() {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let probe = dir.join("probe");
            dirs.push(dir);
            if std::fs::write(&probe, b"").is_ok() {
                let _ = std::fs::remove_file(&probe);
                restore_box_dirs(&dirs);
                return None;
            }
        }
    }
    Some(dirs)
}

/// Gives each directory that [`make_box_dirs_read_only`] changed its owner's
/// write permission back.
fn restore_box_dirs(dirs: &[std::path::PathBuf]) {
    use std::os::unix::fs::PermissionsExt as _;
    for dir in dirs {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_with_an_unwritable_record_refuses_launches_until_retried() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session should be able to launch a headless host");

    // A box directory that takes no new file: every record write fails,
    // and record reads still work.
    let Some(staged) = make_box_dirs_read_only(&server).await else {
        return;
    };
    assert_eq!(staged.len(), 1, "the server holds one box");

    handle
        .stop_box(false, Duration::from_secs(5))
        .await
        .expect_err("a stop that cannot write the record fails");
    host.closed().await;

    let refused = handle
        .ensure_host("tester".to_string())
        .await
        .expect_err("no launch while the stop's record is unwritten");
    assert!(
        refused
            .to_string()
            .contains("stopped state is not saved yet"),
        "the refusal says why: {refused}"
    );

    restore_box_dirs(&staged);
    let ending = handle
        .stop_box(false, Duration::from_secs(5))
        .await
        .expect("the retried stop writes the record");
    assert_eq!(
        ending,
        boxes::core::record::StopEnding::Signalled {
            signal: libc::SIGTERM
        },
        "the retried stop keeps how the first stop ended the box"
    );
    let record = manager
        .get_record(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("a stopped box keeps its record");
    assert_eq!(record.state().unwrap(), RecordState::Stopped(ending));
}

/// A shared-address name does not keep answering for a box with no process.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_box_with_an_unwritable_record_still_marks_name_stopped() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let shared = manager
        .hostnames()
        .read()
        .expect("registry lock")
        .node_address();
    let id = finalize_handed_own_ip_box(
        &mut client,
        "unwritbox",
        std::net::Ipv4Addr::new(100, 64, 128, 10),
        shared,
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves while it runs");

    // A box directory that takes no new file: every record write fails,
    // and record reads still work.
    let Some(staged) = make_box_dirs_read_only(&server).await else {
        return;
    };
    assert_eq!(staged.len(), 1, "the server holds one box");

    handle
        .stop_box(false, Duration::from_secs(5))
        .await
        .expect_err("a stop that cannot write the record fails");

    let registry = server.state.box_manager().await.hostnames();
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .zone_entry("unwritbox.min.internal", &[]),
        crate::net::dns::ZoneEntry::Held {
            owner: "unwritbox".to_string(),
            address: None,
        },
        "a failed record write still leaves the stopped box answering NODATA"
    );
    assert_eq!(
        registry
            .read()
            .expect("registry lock")
            .resolve("unwritbox.min.internal"),
        None,
        "the proxy does not forward a box whose stop could not write its record"
    );
    restore_box_dirs(&staged);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_with_a_failing_event_write_still_records_stopped() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session should be able to launch a headless host");

    // A directory where the events file belongs: every append fails.
    let sessions = server
        .state
        .minimal_state_dir()
        .await
        .as_utf8_path()
        .join("sessions");
    let mut broken = 0;
    for entry in std::fs::read_dir(&sessions).unwrap() {
        let dir = entry.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        let events = dir.join("events.jsonl");
        let _ = std::fs::remove_file(&events);
        std::fs::create_dir(&events).unwrap();
        broken += 1;
    }
    assert_eq!(broken, 1, "the server holds one box");

    let ending = handle
        .stop_box(false, Duration::from_secs(5))
        .await
        .expect("a failed event write does not fail the stop");
    host.closed().await;

    let record = manager
        .get_record(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("a stopped box keeps its record");
    assert_eq!(record.state().unwrap(), RecordState::Stopped(ending));
}

/// A reaped supervisor has no readable namespace, and its pid can belong to an unrelated process
/// by then.
#[test]
fn of_container_on_a_reaped_supervisor_signals_nothing() {
    let mut child = std::process::Command::new("/bin/true")
        .spawn()
        .expect("spawn the stand-in supervisor");
    let pid = child.id();
    child.wait().expect("reap the stand-in supervisor");

    for root in [pid, u32::try_from(i32::MAX).unwrap()] {
        let processes = crate::box_runtime::BoxProcesses::of_container(root);
        assert!(
            processes.pids().is_empty(),
            "a supervisor with no readable namespace has no processes"
        );
        // Signal 0 checks delivery and sends nothing, so a reused pid is safe.
        assert_eq!(processes.signal(0), 0, "no process is signalled");
    }
}

/// A reaped supervisor's pid can be reused by a process that is not the daemon's child.
#[test]
fn of_container_on_a_pid_the_daemon_did_not_spawn_signals_nothing() {
    use std::io::BufRead as _;

    // The shell's background `sleep` is a grandchild: its parent is the shell.
    let mut shell = std::process::Command::new("/bin/sh")
        .args(["-c", "sleep 30 & echo $!; wait"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the stand-in shell");
    let mut line = String::new();
    std::io::BufReader::new(shell.stdout.take().expect("piped stdout"))
        .read_line(&mut line)
        .expect("read the grandchild's pid");
    let grandchild: u32 = line.trim().parse().expect("a pid");

    let processes = crate::box_runtime::BoxProcesses::of_container(grandchild);
    assert!(
        processes.pids().is_empty(),
        "a process the daemon did not spawn is not the box's supervisor"
    );
    assert_eq!(processes.signal(0), 0, "no process is signalled");

    // SAFETY: `kill` reads no memory of ours.
    assert_eq!(
        unsafe { libc::kill(i32::try_from(grandchild).unwrap(), 0) },
        0
    );
    // SAFETY: as above. This ends the stand-in before the shell is reaped.
    unsafe { libc::kill(i32::try_from(grandchild).unwrap(), libc::SIGKILL) };
    shell.wait().expect("reap the stand-in shell");
}

/// A spec as a create sends it, with `pty_enabled` as given and
/// every other setting at its default. A spec with no terminal is of the
/// `task` type, as the `session` root allows only a terminal.
fn resume_spec(pty_enabled: bool) -> serde_json_lenient::Value {
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.pty_enabled = pty_enabled;
    if !pty_enabled {
        spec.box_type = boxes::TASK_BOX_TYPE.to_string();
    }
    serde_json_lenient::to_value(&spec).expect("a spec serializes")
}

async fn create_session_with_spec(
    client: &mut TestClient,
    name: Option<&str>,
    project: &str,
    spec: Option<serde_json_lenient::Value>,
) -> BoxId {
    use crate::test_harness::{create_session_req, unwrap_ready};
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };

    let mut req = create_session_req(name.unwrap_or("unnamed"), project);
    if name.is_none() {
        req.config.name = None;
    }
    req.spec = spec;
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }
    id
}

/// Waits until the manager no longer holds the actor, so the next attach brings one up from the
/// stopped record.
async fn stop_through_daemon(server: &TestServer, id: BoxId) -> boxes::core::record::StopEnding {
    let manager = server.state.box_manager().await;
    let before = manager.running_count().await;
    manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the session resolves")
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
    let ending = manager
        .stop_box_with_grace(id, true, Duration::from_secs(5))
        .await
        .expect("the stop succeeds");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while manager.running_count().await >= before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the stopped box's actor was not evicted"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    ending
}

async fn record_dir(server: &TestServer, id: BoxId) -> std::path::PathBuf {
    let sessions = server
        .state
        .minimal_state_dir()
        .await
        .as_utf8_path()
        .join("sessions");
    for entry in std::fs::read_dir(&sessions).unwrap() {
        let dir = entry.unwrap().path();
        let Ok(bytes) = std::fs::read(dir.join("record.json")) else {
            continue;
        };
        let record: boxes::Record = serde_json_lenient::from_slice(&bytes).unwrap();
        if record.id == id {
            return dir;
        }
    }
    panic!("no record directory holds {id}");
}

/// The store reads the record from disk on every read.
async fn rewrite_record(server: &TestServer, id: BoxId, change: impl FnOnce(&mut boxes::Record)) {
    let path = record_dir(server, id).await.join("record.json");
    let mut record: boxes::Record =
        serde_json_lenient::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    change(&mut record);
    std::fs::write(&path, serde_json_lenient::to_vec(&record).unwrap()).unwrap();
}

async fn rewrite_spec(server: &TestServer, id: BoxId, spec: &serde_json_lenient::Value) {
    let path = record_dir(server, id).await.join("spec.json");
    std::fs::write(path, serde_json_lenient::to_vec(spec).unwrap()).unwrap();
}

/// Attaches to `id` and sends a line. `Ok` when the shell echoes it, and
/// `Err` with what the channel carried when it closes first, and the
/// `ChannelMsg::ExitStatus` it saw, if any.
async fn attach_and_echo(client: &mut TestClient, id: BoxId) -> Result<(), (String, Option<u32>)> {
    let mut channel = client.open_shell(id).await;
    let _ = channel.data_bytes(b"hello\n".to_vec()).await;
    let mut out = Vec::new();
    let mut exit_status = None;
    loop {
        match tokio::time::timeout(Duration::from_secs(30), channel.wait()).await {
            Ok(Some(ChannelMsg::Data { data })) => {
                out.extend_from_slice(&data);
                if String::from_utf8_lossy(&out).contains("got:hello") {
                    return Ok(());
                }
            }
            Ok(Some(ChannelMsg::ExitStatus { exit_status: code })) => exit_status = Some(code),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                return Err((String::from_utf8_lossy(&out).into_owned(), exit_status));
            }
        }
    }
}

async fn read_record(server: &TestServer, id: BoxId) -> boxes::Record {
    server
        .state
        .box_manager()
        .await
        .get_record(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box keeps its record")
}

async fn event_kinds(server: &TestServer, id: BoxId) -> Vec<boxes::events::BoxEvent> {
    server
        .state
        .box_manager()
        .await
        .box_events(id)
        .await
        .unwrap()
        .read_new()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_restarts_from_stored_spec_same_id_and_name() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("resume-box"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    let paths = box_paths(&server, id).await;
    let kept = std::path::Path::new(paths.working.as_str()).join("kept.txt");
    std::fs::write(&kept, "still here").unwrap();
    rewrite_record(&server, id, |record| record.hooks_enabled = false).await;

    let ending = stop_through_daemon(&server, id).await;
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Stopped(ending)
    );

    attach_and_echo(&mut client, id)
        .await
        .expect("an attach to a stopped PTY box resumes it");

    let record = read_record(&server, id).await;
    assert_eq!(record.id, id, "the box keeps its id");
    assert_eq!(
        record.name.as_deref(),
        Some("resume-box"),
        "the box keeps its name"
    );
    assert_eq!(record.state().unwrap(), RecordState::Running);
    assert_eq!(
        (record.reason.is_none(), record.exit_code, record.signal),
        (true, None, None)
    );
    assert!(
        record.hooks_enabled,
        "the box restarts from its stored spec, not the record's change"
    );
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), "still here");

    let events = event_kinds(&server, id).await;
    let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
    let exited = kinds
        .iter()
        .position(|k| *k == boxes::events::BoxEventType::Exited)
        .expect("the stop records an exited event");
    let resumed = kinds
        .iter()
        .position(|k| *k == boxes::events::BoxEventType::Resumed)
        .expect("the resume records a resumed event");
    assert!(exited < resumed, "{kinds:?}");
    assert_eq!(events[resumed].box_id, id);
    assert_eq!(events[resumed].data["from"], "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_reads_stored_spec_with_exec_enabled_and_vpn_names() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("resume-kept-keys"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    let mut spec = resume_spec(true);
    spec["io"]["exec_enabled"] = serde_json_lenient::json!(false);
    spec["network"]["vpn_network_names"] = serde_json_lenient::json!(["corp"]);
    rewrite_spec(&server, id, &spec).await;
    let stored = std::fs::read(record_dir(&server, id).await.join("spec.json")).unwrap();
    let read = crate::box_runtime::stored_spec(&stored).expect("the daemon reads the stored spec");
    assert!(read.kept_keys.contains_key("io.exec_enabled"));
    assert_eq!(read.network.vpn_network_names, ["corp"]);

    stop_through_daemon(&server, id).await;

    attach_and_echo(&mut client, id)
        .await
        .expect("an attach to a stopped box with these keys resumes it");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_launch_failure_keeps_stopped_state() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("resume-fails"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    rewrite_record(&server, id, |record| record.hooks_enabled = false).await;
    let ending = stop_through_daemon(&server, id).await;
    let record_path = record_dir(&server, id).await.join("record.json");
    let before = std::fs::read(&record_path).unwrap();
    assert!(!read_record(&server, id).await.hooks_enabled);

    super::mint_attach_seam::seed(id, super::mint_attach_seam::Failure::HostDiedBeforeAttach);
    attach_and_echo(&mut client, id)
        .await
        .expect_err("the attach whose launch fails reaches no shell");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Stopped(ending),
        "a failed launch leaves the box stopped"
    );
    assert_eq!(
        String::from_utf8_lossy(&std::fs::read(&record_path).unwrap()),
        String::from_utf8_lossy(&before),
        "a failed launch leaves the record as it was"
    );
    assert!(
        !event_kinds(&server, id)
            .await
            .iter()
            .any(|e| e.kind == boxes::events::BoxEventType::Resumed),
        "a failed launch records no resumed event"
    );

    attach_and_echo(&mut client, id)
        .await
        .expect("the next attach resumes the box");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pty_box_resumes_from_stopped_and_exited() {
    use boxes::core::record::{ExitEnding, RecordState};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("pty-box"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;

    stop_through_daemon(&server, id).await;
    attach_and_echo(&mut client, id)
        .await
        .expect("a stopped PTY box resumes");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );

    // No path in this build ends a box `exited`, so the record is set so
    // after a stop.
    stop_through_daemon(&server, id).await;
    rewrite_record(&server, id, |record| {
        record.set_state(RecordState::Exited(ExitEnding::Exit { exit_code: 3 }));
    })
    .await;
    attach_and_echo(&mut client, id)
        .await
        .expect("an exited PTY box resumes");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );

    let froms: Vec<_> = event_kinds(&server, id)
        .await
        .into_iter()
        .filter(|e| e.kind == boxes::events::BoxEventType::Resumed)
        .map(|e| e.data["from"].clone())
        .collect();
    assert_eq!(froms, ["stopped", "exited"]);
}

async fn assert_resume_refused(
    server: &TestServer,
    client: &mut TestClient,
    id: BoxId,
    state: boxes::core::record::RecordState,
    words: &[&str],
    code: u32,
) {
    let (out, exit_status) = attach_and_echo(client, id)
        .await
        .expect_err("the resume is refused");
    assert_eq!(exit_status, Some(code), "{out:?}");
    for word in words {
        assert!(out.contains(word), "{word:?} not in {out:?}");
    }
    assert!(out.contains("cannot resume"), "{out:?}");
    assert_eq!(read_record(server, id).await.state().unwrap(), state);
    assert!(
        event_kinds(server, id)
            .await
            .iter()
            .all(|e| e.kind != boxes::events::BoxEventType::Resumed),
        "a refused resume writes no resumed event"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_refuses_unsatisfiable_spec_keeps_state() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("old-spec"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    let ending = stop_through_daemon(&server, id).await;
    let mut spec = resume_spec(true);
    spec["v"] = 99.into();
    rewrite_spec(&server, id, &spec).await;

    assert_resume_refused(
        &server,
        &mut client,
        id,
        RecordState::Stopped(ending),
        &[
            "session `old-spec`",
            "version 99",
            "min box rm --force old-spec",
        ],
        3,
    )
    .await;

    rewrite_spec(
        &server,
        id,
        &serde_json_lenient::json!({"v": 0, "io": {"pty_enabled": true}}),
    )
    .await;
    assert_resume_refused(
        &server,
        &mut client,
        id,
        RecordState::Stopped(ending),
        &["cannot be read"],
        3,
    )
    .await;
}

/// Each refused spec keeps `pty_enabled`, so the terminal check passes it on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_refuses_stored_spec_its_root_excludes_keeps_state() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("root-spec"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    let ending = stop_through_daemon(&server, id).await;
    let record_path = record_dir(&server, id).await.join("record.json");
    let pty_spec_of_type = |box_type: &str| {
        let mut spec = mfile::spec::BoxSpec::from_entry(
            mfile::spec::EntrySource::default(),
            mfile::spec::SpecFlags::default(),
        );
        spec.pty_enabled = true;
        spec.box_type = box_type.to_string();
        serde_json_lenient::to_value(&spec).expect("a spec serializes")
    };

    // The `task` root allows no terminal.
    rewrite_spec(&server, id, &pty_spec_of_type(boxes::TASK_BOX_TYPE)).await;
    let before = std::fs::read(&record_path).unwrap();
    assert_resume_refused(
        &server,
        &mut client,
        id,
        RecordState::Stopped(ending),
        &[
            "session `root-spec`",
            "`io.pty_enabled` to `true`",
            "the built-in type `task` allows only `false`",
            "min box rm --force root-spec",
        ],
        3,
    )
    .await;
    assert_eq!(std::fs::read(&record_path).unwrap(), before);

    rewrite_spec(&server, id, &pty_spec_of_type("no-such-root")).await;
    assert_resume_refused(
        &server,
        &mut client,
        id,
        RecordState::Stopped(ending),
        &[
            "`box.type` to `no-such-root`",
            "do not name the built-in type that `no-such-root` extends",
        ],
        3,
    )
    .await;
    assert_eq!(std::fs::read(&record_path).unwrap(), before);

    rewrite_spec(&server, id, &resume_spec(true)).await;
    attach_and_echo(&mut client, id)
        .await
        .expect("a stored spec the create accepted resumes");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );
}

/// The name check comes before the spec check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_refuses_when_name_held_by_running_box() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let stopped =
        create_session_with_spec(&mut client, Some("proj"), "/a/x", Some(resume_spec(true))).await;
    let ending = stop_through_daemon(&server, stopped).await;
    let refused = client
        .call::<minimald_rpc::CreateSession>(&crate::test_harness::create_session_req(
            "proj", "/b/proj",
        ))
        .await;
    match refused {
        minimald_rpc::CreateSessionReply::Err { error, .. } => {
            let refusal = minimald_rpc::HeldNameRefusal::from_error(&error)
                .unwrap_or_else(|| panic!("a held-name refusal: {error}"));
            assert_eq!(refusal.name, "proj");
            assert_eq!(minimald_rpc::HeldNameRefusal::EXIT_CODE, 2);
        }
        minimald_rpc::CreateSessionReply::Ok(created) => {
            panic!("a stopped box's name is taken: {created:?}")
        }
    }
    // A store written before the name rule can hold a running `proj` beside the stopped one.
    let holder = create_session_with_spec(&mut client, Some("proj-b"), "/b/proj", None).await;
    rewrite_record(&server, holder, |record| {
        record.name = Some("proj".to_string());
    })
    .await;
    assert_eq!(
        read_record(&server, holder).await.state().unwrap(),
        RecordState::Running
    );
    // Also unsatisfiable, so the refusal shows which check decides.
    let mut spec = resume_spec(true);
    spec["v"] = 99.into();
    rewrite_spec(&server, stopped, &spec).await;

    assert_resume_refused(
        &server,
        &mut client,
        stopped,
        RecordState::Stopped(ending),
        &[
            "The running session `proj` holds the name `proj`",
            &format!("min box rename {holder} <new-name>"),
        ],
        2,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_concurrent_same_name_runs_exactly_one() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let mut boxes_ = Vec::new();
    // The first box derives `pair` from its project directory. The second takes `pair` on disk
    // while the daemon is down, because neither a derived nor a requested name reuses a kept
    // box's name.
    for (project, name) in [("/a/pair", None), ("/b/pair", Some("pair-b"))] {
        let id =
            create_session_with_spec(&mut client, name, project, Some(resume_spec(true))).await;
        let ending = stop_through_daemon(&server, id).await;
        boxes_.push((id, ending));
    }
    let server = restart_renaming(server, client, boxes_[1].0, "pair").await;
    let mut first = server.connect().await;
    let mut second = server.connect().await;
    let (a, b) = tokio::join!(
        attach_and_echo(&mut first, boxes_[0].0),
        attach_and_echo(&mut second, boxes_[1].0),
    );

    let (ran, refused, out) = match (a, b) {
        (Ok(()), Err(out)) => (boxes_[0], boxes_[1], out),
        (Err(out), Ok(())) => (boxes_[1], boxes_[0], out),
        other => panic!("exactly one resume must run: {other:?}"),
    };
    let (text, exit_status) = out;
    assert_eq!(exit_status, Some(2), "{text:?}");
    assert!(text.contains("cannot resume"), "{text:?}");
    assert_eq!(
        read_record(&server, ran.0).await.state().unwrap(),
        RecordState::Running
    );
    assert_eq!(
        read_record(&server, refused.0).await.state().unwrap(),
        RecordState::Stopped(refused.1)
    );
    assert!(
        event_kinds(&server, refused.0)
            .await
            .iter()
            .all(|e| e.kind != boxes::events::BoxEventType::Resumed),
        "a refused resume writes no resumed event"
    );
}

/// A store written before the name rule can hold two boxes of one name, and the daemon acts on
/// each box by id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgraded_store_with_two_boxes_of_one_name_acts_by_id() {
    use minimald_rpc::{
        CreateSession, CreateSessionReply, Errorable, HeldNameRefusal, RenameSession,
        RenameSessionRequest, RenameSessionResponse,
    };

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let mut ids = Vec::new();
    for (name, project) in [("pair", "/a/pair"), ("pair-b", "/b/pair")] {
        let id =
            create_session_with_spec(&mut client, Some(name), project, Some(resume_spec(true)))
                .await;
        stop_through_daemon(&server, id).await;
        ids.push(id);
    }
    let (first, second) = (ids[0], ids[1]);
    let server = restart_renaming(server, client, second, "pair").await;
    let mut client = server.connect().await;
    for id in [first, second] {
        assert_eq!(read_record(&server, id).await.name.as_deref(), Some("pair"));
    }

    for id in [first, second] {
        attach_and_echo(&mut client, id)
            .await
            .unwrap_or_else(|out| panic!("{id} resumes by id: {out:?}"));
        stop_through_daemon(&server, id).await;
    }

    let req = crate::test_harness::create_session_req("pair", "/c/pair");
    match client.call::<CreateSession>(&req).await {
        CreateSessionReply::Err { error, .. } => {
            let refusal = HeldNameRefusal::from_error(&error)
                .unwrap_or_else(|| panic!("a held-name refusal: {error}"));
            assert_eq!(refusal.name, "pair");
            assert_eq!(HeldNameRefusal::EXIT_CODE, 2);
        }
        CreateSessionReply::Ok(created) => panic!("a held name is taken: {created:?}"),
    }

    // The box whose name came from the rewritten record goes first, while the other still has
    // the name.
    destroy_session(&mut client, second).await;
    let manager = server.state.box_manager().await;
    let gone = manager.get_record(crate::box_manager::BoxKeyPredicate::Id(second));
    assert!(gone.await.unwrap().is_none(), "the second box is removed");

    let resp = client
        .call::<RenameSession>(&RenameSessionRequest {
            id: first,
            new_name: "pair-a".to_string(),
        })
        .await;
    assert_eq!(resp, Errorable::Ok(RenameSessionResponse));
    assert_eq!(
        read_record(&server, first).await.name.as_deref(),
        Some("pair-a")
    );
    destroy_session(&mut client, first).await;
    let gone = manager.get_record(crate::box_manager::BoxKeyPredicate::Id(first));
    assert!(gone.await.unwrap().is_none(), "the first box is removed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_refuses_when_another_record_is_unreadable() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let stopped =
        create_session_with_spec(&mut client, Some("proj"), "/a/x", Some(resume_spec(true))).await;
    let ending = stop_through_daemon(&server, stopped).await;
    let other = create_session_with_spec(&mut client, Some("other"), "/b/y", None).await;
    let path = record_dir(&server, other).await.join("record.json");
    std::fs::write(&path, b"not a record").unwrap();

    assert_resume_refused(
        &server,
        &mut client,
        stopped,
        boxes::core::record::RecordState::Stopped(ending),
        &[&format!("The record of session `{other}` cannot be read")],
        2,
    )
    .await;
}

/// The terminal check comes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_non_pty_box_refuses_keeps_state() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("no-pty"),
        "/uwu",
        Some(resume_spec(false)),
    )
    .await;
    let ending = stop_through_daemon(&server, id).await;
    // Also unsatisfiable, so the refusal shows which check decides.
    let mut spec = resume_spec(false);
    spec["v"] = 99.into();
    rewrite_spec(&server, id, &spec).await;

    assert_resume_refused(
        &server,
        &mut client,
        id,
        RecordState::Stopped(ending),
        &[
            "session `no-pty` cannot resume, and it stays stopped. It runs without a \
             terminal, and only a box with a terminal can resume.",
        ],
        2,
    )
    .await;
}

/// An attach to a running box whose spec sets `pty_enabled` to
/// `false` is refused with exit 2, whatever the spec's type, and the box
/// keeps running. The spec's setting decides: the same box with
/// `pty_enabled` set to `true` takes the attach.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_to_a_running_box_with_no_terminal_is_refused() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    for (n, box_type) in [boxes::TASK_BOX_TYPE, boxes::UNTYPED_BOX_TYPE]
        .into_iter()
        .enumerate()
    {
        let mut spec = resume_spec(false);
        spec["box"]["type"] = box_type.into();
        let name = format!("no-terminal-{n}");
        let id = create_session_with_spec(&mut client, Some(&name), "/uwu", Some(spec)).await;
        let (out, exit_status) = attach_and_echo(&mut client, id)
            .await
            .expect_err("the attach is refused");
        assert_eq!(
            out,
            format!(
                "Cannot attach to the box: it runs without a terminal. Run `min box logs \
                 {name}` to see its output.\r\n"
            ),
            "{box_type}"
        );
        assert_eq!(exit_status, Some(2), "{box_type}");
        assert_eq!(
            read_record(&server, id).await.state().unwrap(),
            RecordState::Running,
            "{box_type}"
        );
    }

    let mut spec = resume_spec(true);
    spec["box"]["type"] = boxes::UNTYPED_BOX_TYPE.into();
    let id = create_session_with_spec(&mut client, Some("terminal"), "/uwu", Some(spec)).await;
    attach_and_echo(&mut client, id)
        .await
        .expect("a box with a terminal takes the attach");
}

/// The spec of a task box as a release before 0.7.0 stored it: no
/// `execution` table.
fn pre_0_7_task_spec() -> serde_json_lenient::Value {
    let mut spec = resume_spec(false);
    spec.as_object_mut()
        .expect("a spec is an object")
        .remove("execution");
    spec
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_of_a_pre_0_7_task_box_is_refused() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("legacy-task"),
        "/uwu",
        Some(resume_spec(false)),
    )
    .await;
    let ending = stop_through_daemon(&server, id).await;
    rewrite_spec(&server, id, &pre_0_7_task_spec()).await;

    assert_resume_refused(
        &server,
        &mut client,
        id,
        RecordState::Stopped(ending),
        &[
            "session `legacy-task` cannot resume, and it stays stopped. \
           It was created by a release before 0.7.0, and its settings name no command \
           this release can start. Remove it with `min box rm legacy-task`.",
        ],
        3,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_launch_of_a_pre_0_7_task_box_is_refused() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("legacy-run"),
        "/uwu",
        Some(pre_0_7_task_spec()),
    )
    .await;
    let handle = server
        .state
        .box_manager()
        .await
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");

    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::ResumeRefused(error, 3)) => assert_eq!(
            error.to_string(),
            "box legacy-run cannot start. It was created by a release before 0.7.0, and its \
             settings name no command this release can start. Remove it with \
             `min box rm --force legacy-run`."
        ),
        Err(other) => panic!("the launch was refused for another reason: {other}"),
        Ok(_) => panic!("a box that names no command launched a host"),
    }
}

/// The mock launcher cannot show the `on_attach` run, which is the attach's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_runs_only_on_attach_hook() {
    let dir = tempfile::tempdir().unwrap();
    let activated = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = box_with_hook(
        &mut client,
        "resume-hooks",
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(format!("echo ran >> {}", activated.display()))),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(std::fs::read_to_string(&activated).unwrap(), "ran\n");

    stop_through_daemon(&server, id).await;
    attach_and_echo(&mut client, id)
        .await
        .expect("the stopped box resumes");
    assert_eq!(
        std::fs::read_to_string(&activated).unwrap(),
        "ran\n",
        "on_activate ran again on resume"
    );
}

/// A session spec with a terminal that sets `hooks_on_resume`.
fn hooks_on_resume_spec() -> serde_json_lenient::Value {
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.pty_enabled = true;
    spec.hooks_on_resume = true;
    serde_json_lenient::to_value(&spec).expect("a spec serializes")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hooks_on_resume_reruns_on_activate() {
    let dir = tempfile::tempdir().unwrap();
    let activated = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = box_with_hook(
        &mut client,
        "resume-rerun",
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(format!("echo ran >> {}", activated.display()))),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(std::fs::read_to_string(&activated).unwrap(), "ran\n");
    let spec = hooks_on_resume_spec();
    assert_eq!(spec["execution"]["hooks_on_resume"].as_bool(), Some(true));
    rewrite_spec(&server, id, &spec).await;

    stop_through_daemon(&server, id).await;
    attach_and_echo(&mut client, id)
        .await
        .expect("the stopped box resumes");
    assert_eq!(
        std::fs::read_to_string(&activated).unwrap(),
        "ran\nran\n",
        "on_activate did not run again on resume"
    );
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        boxes::core::record::RecordState::Running
    );
    assert!(
        event_kinds(&server, id)
            .await
            .iter()
            .any(|e| e.kind == boxes::events::BoxEventType::Resumed),
        "the resume writes a resumed event"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hooks_on_resume_failing_on_activate_refuses_resume_keeps_state() {
    use boxes::core::record::RecordState;

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = box_with_hook(
        &mut client,
        "resume-fails",
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(format!(
                "if [ -e {m} ]; then exit 7; fi; touch {m}",
                m = marker.display()
            ))),
            ..Default::default()
        },
    )
    .await;
    assert!(marker.exists());
    rewrite_spec(&server, id, &hooks_on_resume_spec()).await;
    let ending = stop_through_daemon(&server, id).await;

    assert_resume_refused(
        &server,
        &mut client,
        id,
        RecordState::Stopped(ending),
        &[
            "session `resume-fails`",
            "user loadout `test`",
            "exited with status 7",
        ],
        1,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hooks_on_resume_launch_timeout_refuses_resume_keeps_state() {
    use boxes::core::record::RecordState;

    let dir = tempfile::tempdir().unwrap();
    let activated = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = box_with_hook(
        &mut client,
        "resume-slow",
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(format!("echo ran >> {}", activated.display()))),
            ..Default::default()
        },
    )
    .await;
    rewrite_spec(&server, id, &hooks_on_resume_spec()).await;
    let ending = stop_through_daemon(&server, id).await;
    crate::box_actor::resume_launch_seam::stall(
        id,
        Duration::from_secs(30),
        Duration::from_millis(200),
    );

    assert_resume_refused(
        &server,
        &mut client,
        id,
        RecordState::Stopped(ending),
        &[
            "session `resume-slow` cannot resume, and it stays stopped. \
           Its activation hooks did not start in time. \
           Run `min session attach resume-slow` to try the resume again.",
        ],
        1,
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(&activated).unwrap(),
        "ran\n",
        "on_activate did not run on the refused resume"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hooks_on_resume_missing_composition_refuses_resume_keeps_state() {
    use boxes::core::record::RecordState;

    let dir = tempfile::tempdir().unwrap();
    let activated = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = box_with_hook(
        &mut client,
        "resume-blind",
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(format!("echo ran >> {}", activated.display()))),
            ..Default::default()
        },
    )
    .await;
    rewrite_spec(&server, id, &hooks_on_resume_spec()).await;
    let ending = stop_through_daemon(&server, id).await;
    std::fs::remove_file(record_dir(&server, id).await.join("composition.json"))
        .expect("the composition sidecar exists to delete");

    assert_resume_refused(
        &server,
        &mut client,
        id,
        RecordState::Stopped(ending),
        &[
            "session `resume-blind` cannot resume, and it stays stopped. \
           The daemon cannot read its hook settings. Remove it with \
           `min box rm --force resume-blind`, then start a new one with \
           `min session start`.",
        ],
        1,
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(&activated).unwrap(),
        "ran\n",
        "on_activate did not run on the refused resume"
    );
}

async fn record_once_exited(
    manager: &crate::box_manager::BoxManagerHandle,
    box_id: BoxId,
) -> boxes::Record {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let record = manager
                .get_record(crate::box_manager::BoxKeyPredicate::Id(box_id))
                .await
                .unwrap()
                .expect("an ended box keeps its record");
            if record.status == boxes::BoxState::Exited {
                break record;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the box ends as exited when its entrypoint returns")
}

/// The events of box `box_id`, read once an `exited` event is among
/// them. A box's record says how it ended before the event is written, so
/// one read after the record can come between the two.
pub(crate) async fn events_once_exited(
    manager: &crate::box_manager::BoxManagerHandle,
    box_id: BoxId,
) -> Vec<boxes::events::BoxEvent> {
    let mut reader = manager.box_events(box_id).await.unwrap();
    let mut events = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            events.extend(reader.read_new().unwrap());
            if events
                .iter()
                .any(|e| e.kind == boxes::events::BoxEventType::Exited)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the box's end records an exited event");
    events
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_ends_on_entrypoint_return_without_client_records_exited() {
    use boxes::core::record::{ExitEnding, RecordState};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
    assert!(host.is_alive());

    // No channel is bound: the line reaches the shell as though typed.
    host.feed_stdin(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await;
    tokio::time::timeout(Duration::from_secs(10), host.closed())
        .await
        .expect("the host ends with its entrypoint");

    let record = record_once_exited(&manager, box_id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Exit { exit_code: 0 })
    );
    assert_eq!(record.exit_code, Some(0));

    let events = events_once_exited(&manager, box_id).await;
    let exited = events
        .iter()
        .find(|e| e.kind == boxes::events::BoxEventType::Exited)
        .expect("the end records an exited event");
    assert_eq!(exited.data["reason"], "exit");
    assert_eq!(exited.data["exit_code"], 0);
}

async fn end_entrypoint_headless(server: &TestServer, box_id: BoxId) {
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
    host.feed_stdin(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await;
    tokio::time::timeout(Duration::from_secs(10), host.closed())
        .await
        .expect("the host ends with its entrypoint");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_run_revokes_its_lane_and_an_until_stopped_box_keeps_it() {
    use super::host::run_end_revoke_seam;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let run = create_session(&mut client).await;
    let stays = create_box_from(
        &mut client,
        until_stopped(crate::test_harness::create_session_req("stays", "/uwu")),
        Default::default(),
        true,
    )
    .await;
    let manager = server.state.box_manager().await;

    end_entrypoint_headless(&server, run).await;
    record_once_exited(&manager, run).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !run_end_revoke_seam::revoked(run) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the ended run revokes its lane");

    end_entrypoint_headless(&server, stays).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let record = manager
        .get_record(crate::box_manager::BoxKeyPredicate::Id(stays))
        .await
        .unwrap()
        .expect("the box keeps its record");
    assert_eq!(record.status, boxes::BoxState::Active, "{record:?}");
    assert!(
        !run_end_revoke_seam::revoked(stays),
        "a box that runs until it is stopped keeps its lane"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_ends_on_entrypoint_return_without_client_before_queued_ensure_host() {
    use boxes::core::record::{ExitEnding, RecordState};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
    let started_before = {
        let mut events = manager.box_events(box_id).await.unwrap();
        events
            .read_new()
            .unwrap()
            .iter()
            .filter(|e| e.kind == boxes::events::BoxEventType::Started)
            .count()
    };

    // The actor is held while the entrypoint returns and the exec's
    // `EnsureHost` queues, so both are waiting when it wakes.
    let release = handle.hold_for_test().await;
    host.feed_stdin(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await;
    tokio::time::timeout(Duration::from_secs(10), host.closed())
        .await
        .expect("the host ends with its entrypoint");
    let queued = {
        let handle = handle.clone();
        crate::traced::spawn(async move { handle.ensure_host("tester".to_string()).await })
    };
    handle.until_queued(1).await;
    drop(release);

    let ensured = tokio::time::timeout(Duration::from_secs(10), queued)
        .await
        .expect("the queued exec is answered")
        .unwrap();
    assert!(
        ensured.is_err(),
        "the queued exec launched a host in an exited box"
    );

    let record = record_once_exited(&manager, box_id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Exit { exit_code: 0 })
    );
    let events = events_once_exited(&manager, box_id).await;
    let exited = events
        .iter()
        .find(|e| e.kind == boxes::events::BoxEventType::Exited)
        .expect("the end records an exited event");
    assert_eq!(exited.data["reason"], "exit");
    assert_eq!(exited.data["exit_code"], 0);
    let started_after = events
        .iter()
        .filter(|e| e.kind == boxes::events::BoxEventType::Started)
        .count();
    assert_eq!(
        started_after, started_before,
        "the entrypoint started again after it returned"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_exit_record_write_retries_after_failure() {
    use boxes::core::record::{ExitEnding, RecordState};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    crate::box_actor::exit_record_seam::fail_next_writes(box_id, 2);
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");

    host.feed_stdin(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await;
    tokio::time::timeout(Duration::from_secs(10), host.closed())
        .await
        .expect("the host ends with its entrypoint");

    let record = record_once_exited(&manager, box_id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Exit { exit_code: 0 })
    );
    let events = events_once_exited(&manager, box_id).await;
    assert!(
        events
            .iter()
            .any(|e| e.kind == boxes::events::BoxEventType::Exited),
        "the retried end records an exited event"
    );
}

fn task_entry_spec(argv: Vec<String>) -> mfile::spec::BoxSpec {
    mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource {
            root: boxes::TASK_BOX_TYPE,
            entry: "check",
            settings: mfile::spec::EntrySettings::None,
            run: Some(argv),
            terminal: false,
        },
        mfile::spec::SpecFlags::default(),
    )
}

async fn create_task_box(client: &mut TestClient, argv: &[&str]) -> BoxId {
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };
    let spec = task_entry_spec(argv.iter().map(ToString::to_string).collect());
    let mut req = crate::test_harness::create_session_req("check", "/tmp");
    req.config.ends_with_run = true;
    req.spec = Some(serde_json_lenient::to_value(&spec).expect("a spec serializes"));
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }
    id
}

fn task_box_run_request() -> String {
    minimald_rpc::exec::ExecRequest::TaskRun {
        task: "check".to_string(),
        cwd: String::new(),
    }
    .encode()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_ends_on_entrypoint_return_without_client_task_run_returns_its_code() {
    use boxes::core::record::{ExitEnding, RecordState};

    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(
        &mut client,
        &[
            "/bin/sh",
            "-c",
            "read line; echo \"task-ran:$line\"; echo task-diag >&2; cat; exit 7",
        ],
    )
    .await;

    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"q.sql\nrest\n",
        ),
    )
    .await
    .expect("the run ends when the entrypoint returns")
    .expect("the daemon takes the run");
    assert_eq!(
        outcome.exit_status,
        Some(7),
        "{outcome:?}: {}",
        log.contents()
    );
    let stdout = String::from_utf8_lossy(&outcome.stdout);
    assert_eq!(
        stdout, "task-ran:q.sql\nrest\n",
        "the run's stdin reaches the entrypoint, the stdin closes at its end, \
         and stdout is the entrypoint's alone"
    );
    let stderr = String::from_utf8_lossy(&outcome.stderr);
    assert_eq!(
        stderr, "task-diag\n",
        "the entrypoint's stderr comes back as its own stream"
    );

    let manager = server.state.box_manager().await;
    let record = record_once_exited(&manager, id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Exit { exit_code: 7 })
    );
    assert!(
        manager
            .get_record(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_some(),
        "the box keeps its record"
    );
    let log = log.contents();
    assert!(
        log.contains("task box ended") && log.contains(&id.to_string()),
        "the daemon log names the task box and its code: {log}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_run_of_an_entrypoint_that_ends_at_once_returns_its_output() {
    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(
        &mut client,
        &["/bin/sh", "-c", "echo fast-out; echo fast-err >&2; exit 3"],
    )
    .await;

    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the run ends when the entrypoint returns")
    .expect("the daemon takes the run");
    assert_eq!(
        outcome.exit_status,
        Some(3),
        "{outcome:?}: {}",
        log.contents()
    );
    assert_eq!(String::from_utf8_lossy(&outcome.stdout), "fast-out\n");
    assert_eq!(String::from_utf8_lossy(&outcome.stderr), "fast-err\n");
}

// The launch of a task run writes the box's records after it releases
// the program and before the run takes the streams. On a loaded machine
// those writes can take longer than the hold that counts from the release.
// The launch's word that its run comes holds the output until the run
// takes it, so a fast entrypoint still hands the run its output and its
// exit code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_run_whose_launch_writes_slowly_still_returns_the_output() {
    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(
        &mut client,
        &["/bin/sh", "-c", "echo slow-out; echo slow-err >&2; exit 3"],
    )
    .await;
    crate::box_actor::run_record_seam::delay(
        id,
        crate::box_runtime::FIRST_RELAY_WAIT + Duration::from_secs(2),
    );

    let outcome = run_task_box(&mut client, id).await;
    assert_eq!(
        outcome.exit_status,
        Some(3),
        "{outcome:?}: {}",
        log.contents()
    );
    assert_eq!(String::from_utf8_lossy(&outcome.stdout), "slow-out\n");
    assert_eq!(String::from_utf8_lossy(&outcome.stderr), "slow-err\n");
}

// The actor of a task run's launch, or the host's loop, can run late
// right after the program's release on a loaded machine, longer than the
// hold that a release starts. The launch says that its run comes before
// the release, so a fast entrypoint still hands the run its output and its
// exit code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_run_whose_launch_runs_late_after_the_release_still_returns_the_output() {
    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(
        &mut client,
        &["/bin/sh", "-c", "echo late-out; echo late-err >&2; exit 3"],
    )
    .await;
    crate::box_actor::after_release_seam::delay(
        id,
        crate::box_runtime::FIRST_RELAY_WAIT + Duration::from_secs(2),
    );

    let outcome = run_task_box(&mut client, id).await;
    assert_eq!(
        outcome.exit_status,
        Some(3),
        "{outcome:?}: {}",
        log.contents()
    );
    assert_eq!(String::from_utf8_lossy(&outcome.stdout), "late-out\n");
    assert_eq!(String::from_utf8_lossy(&outcome.stderr), "late-err\n");
}

async fn run_task_box(client: &mut TestClient, id: BoxId) -> crate::test_harness::ExecOutcome {
    tokio::time::timeout(
        Duration::from_secs(30),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the run ends when the entrypoint ends")
    .expect("the daemon takes the run")
}

#[test]
fn a_helper_entrypoint_of_an_older_min_does_not_run_the_task() {
    let spec = |argv: &[&str]| task_entry_spec(argv.iter().map(ToString::to_string).collect());
    for argv in [
        &["min", "task", "run", "check"][..],
        &["min", "task", "run", "check", "--", "--path", "prod"],
    ] {
        assert!(
            !crate::exec::runs_task_as_entrypoint(&spec(argv), "check"),
            "{argv:?}"
        );
    }
    for argv in [
        &["/bin/sh", "-c", "make check"][..],
        &["min", "task", "run", "lint"],
        &["min", "task"],
    ] {
        assert!(
            crate::exec::runs_task_as_entrypoint(&spec(argv), "check"),
            "{argv:?}"
        );
    }
}

#[test]
fn a_command_on_a_terminal_is_no_task_entrypoint() {
    let argv = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        "make check".to_owned(),
    ];
    let on_pipes = task_entry_spec(argv.clone());
    assert_eq!(
        crate::box_actor::entry_run_as_entrypoint(&on_pipes),
        Some("check")
    );
    assert!(crate::exec::runs_task_as_entrypoint(&on_pipes, "check"));
    let on_terminal = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource {
            entry: "check",
            run: Some(argv),
            terminal: true,
            ..mfile::spec::EntrySource::default()
        },
        mfile::spec::SpecFlags::default(),
    );
    assert!(on_terminal.pty_enabled);
    assert_eq!(on_terminal.lifetime, mfile::spec::Lifetime::UntilComplete);
    assert_eq!(
        crate::box_actor::entry_run_as_entrypoint(&on_terminal),
        None
    );
    assert!(!crate::exec::runs_task_as_entrypoint(&on_terminal, "check"));
    assert!(super::host::ends_with_entrypoint(Some(&on_terminal)));
    // A stop of the argv on the terminal starts with SIGHUP, because an interactive shell ignores
    // SIGTERM.
    assert_eq!(
        super::EntrypointKind::of_spec(Some(&on_terminal)),
        super::EntrypointKind::Shell
    );
    assert_eq!(
        super::EntrypointKind::of_spec(Some(&on_pipes)),
        super::EntrypointKind::Program
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_run_of_an_older_mins_helper_box_is_refused_with_the_skew_text() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(&mut client, &["min", "task", "run", "check"]).await;

    let outcome = run_task_box(&mut client, id).await;
    assert_eq!(outcome.exit_status, Some(1), "{outcome:?}");
    assert!(outcome.stdout.is_empty(), "{outcome:?}");
    assert_eq!(
        String::from_utf8_lossy(&outcome.stderr),
        format!(
            "{}\n",
            minimald_rpc::older_client_skew_message(version::VERSION)
        )
    );
}

// The test backend reports an end by signal as exit code 125.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_run_whose_entrypoint_a_signal_ends_returns_125() {
    use boxes::core::record::{ExitEnding, RecordState};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(&mut client, &["/bin/sh", "-c", "kill -9 $$"]).await;

    let outcome = run_task_box(&mut client, id).await;
    assert_eq!(outcome.exit_status, Some(125), "{outcome:?}");
    let manager = server.state.box_manager().await;
    let record = record_once_exited(&manager, id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Exit { exit_code: 125 })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_during_a_task_run_records_stopped_with_its_signal() {
    use boxes::core::record::{RecordState, StopEnding};

    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(&mut client, &["/bin/sh", "-c", "sleep 600"]).await;

    let run = crate::traced::spawn(async move { run_task_box(&mut client, id).await });
    tokio::time::timeout(Duration::from_secs(10), async {
        while !log
            .contents()
            .contains("task box: the run relays the box's entrypoint")
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the run relays the box's entrypoint");

    let mut stopper = server.connect().await;
    stop_box(&mut stopper, id).await;
    let outcome = run.await.expect("the run does not panic");

    let manager = server.state.box_manager().await;
    let record = manager
        .get_record(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("a stopped box keeps its record");
    let signal = libc::SIGKILL;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Stopped(StopEnding::Signalled { signal })
    );
    assert_eq!(record.signal, Some(signal));
    assert_eq!(
        outcome.exit_status,
        Some(128 + u32::try_from(signal).unwrap()),
        "{outcome:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_run_relays_and_logs_the_entrypoints_bytes_as_written() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(
        &mut client,
        &[
            "/bin/sh",
            "-c",
            r"printf 'out-1'; printf 'err-1' >&2; printf '\000\377\001'; printf 'err-2' >&2",
        ],
    )
    .await;
    let manager = server.state.box_manager().await;
    let paths = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves")
        .paths()
        .await
        .unwrap();
    let log_path = boxes::store::BoxDir::for_tree(&paths.working)
        .expect("the box's tree is in the store")
        .log_path();

    let outcome = run_task_box(&mut client, id).await;
    assert_eq!(outcome.exit_status, Some(0), "{outcome:?}");
    assert_eq!(outcome.stdout, b"out-1\x00\xff\x01");
    assert_eq!(outcome.stderr, b"err-1err-2");

    record_once_exited(&manager, id).await;
    let logged = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let logged = std::fs::read(log_path.as_utf8_path()).unwrap_or_default();
            if logged.len() >= b"out-1\x00\xff\x01err-1err-2".len() {
                return logged;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the log holds the entrypoint's output");
    // The two streams are two pipes, logged as their bytes arrive: each
    // stream's bytes are in the log in order, and the streams in any.
    assert!(
        interleaves(&logged, b"out-1\x00\xff\x01", b"err-1err-2"),
        "{logged:?}"
    );
}

/// Whether `both` is the bytes of `one` and of `other`, each in its own
/// order.
fn interleaves(both: &[u8], one: &[u8], other: &[u8]) -> bool {
    match both.split_first() {
        None => one.is_empty() && other.is_empty(),
        Some((first, rest)) => {
            (one.first() == Some(first) && interleaves(rest, &one[1..], other))
                || (other.first() == Some(first) && interleaves(rest, one, &other[1..]))
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_run_whose_entrypoint_cannot_launch_says_it_did_not_start() {
    use boxes::core::record::{RecordState, StopEnding};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(&mut client, &["/nonexistent/task-program"]).await;

    let outcome = run_task_box(&mut client, id).await;
    assert_eq!(outcome.exit_status, Some(125), "{outcome:?}");
    assert!(outcome.stdout.is_empty(), "{outcome:?}");
    assert_eq!(
        String::from_utf8_lossy(&outcome.stderr),
        "Task check did not start in box check, because the box could not start its command.\n"
    );

    let manager = server.state.box_manager().await;
    let record = manager
        .get_record(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("a box whose start failed keeps its record");
    assert_eq!(
        record.state().unwrap(),
        RecordState::Stopped(StopEnding::AtDaemonStart)
    );
    assert_eq!((record.exit_code, record.signal), (None, None));
    let events = events_once_exited(&manager, id).await;
    let exited = events
        .iter()
        .find(|e| e.kind == boxes::events::BoxEventType::Exited)
        .expect("the failed start records an exited event");
    assert_eq!(exited.data["reason"], "stopped");
    assert!(
        super::host::run_end_revoke_seam::revoked(id),
        "the failed start revokes the box's lane"
    );
}

#[test]
fn a_task_launch_refusal_names_the_package_that_did_not_build() {
    let built = crate::box_actor::AttachError::SpawnFailed(std::io::Error::other(
        crate::env::PackageNotBuilt::for_test("`zsh` failed to build: exit code 2"),
    ));
    assert_eq!(
        crate::exec::entrypoint_launch_refusal("lint", "dev", &built),
        "Task lint did not start in box dev, because package zsh did not build: exit code 2"
    );
    for other in [
        crate::box_actor::AttachError::SpawnFailed(std::io::Error::other(
            "container build: exec failed: ENOENT",
        )),
        crate::box_actor::AttachError::NoPty,
    ] {
        assert_eq!(
            crate::exec::entrypoint_launch_refusal("lint", "dev", &other),
            "Task lint did not start in box dev, because the box could not start its command."
        );
    }
}

#[test]
fn a_task_launch_refused_for_an_attachment_entry_exits_3() {
    let refusal =
        "refused task 'peek': its `attachments.file` entry `/etc/hosts` is not under `~/`";
    let refused = crate::box_actor::AttachError::SpawnFailed(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        crate::box_runtime::TaskAttachmentRefused(refusal.to_string()),
    ));
    assert_eq!(
        crate::exec::entrypoint_launch_refusal("peek", "peek-1", &refused),
        format!("error: {refusal}")
    );
    assert_eq!(crate::exec::entrypoint_launch_exit(&refused), 3);
    assert_eq!(
        crate::exec::entrypoint_launch_exit(&crate::box_actor::AttachError::NoPty),
        125
    );
}

#[test]
fn a_task_launch_refused_for_a_released_row_says_to_run_it_again() {
    let refused = crate::box_actor::AttachError::BoxHostRowEnded;
    assert_eq!(
        crate::exec::entrypoint_launch_refusal("lint", "dev", &refused),
        "Task lint did not start in box dev, because the VM host released this box's network \
         addresses. Run the same command again to ask for them back."
    );
    assert_eq!(crate::exec::entrypoint_launch_exit(&refused), 125);
}

#[test]
fn a_task_launch_refusal_names_a_state_key_that_gives_no_directory() {
    let refusal = |error| {
        let refused = crate::box_runtime::StateDirRefused::for_test("dev", error);
        crate::exec::entrypoint_launch_refusal(
            "lint",
            "dev-1",
            &crate::box_actor::AttachError::SpawnFailed(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                refused,
            )),
        )
    };
    assert_eq!(
        refusal(mctx::StateKeyDirError::Unusable(
            "/s/dev resolves to /x, which is outside the state base /s".to_string()
        )),
        "Task lint did not start in box dev-1, because the state directory for its state key \
         \"dev\" cannot be used: /s/dev resolves to /x, which is outside the state base /s. \
         Check that path for a symlink or a permission problem."
    );
    assert_eq!(
        refusal(mctx::StateKeyDirError::NotOneName(
            "it names the parent directory".to_string()
        )),
        "Task lint did not start in box dev-1, because its state key \"dev\" is not one \
         directory name: it names the parent directory. Set `state_key` in minimal.toml to one \
         directory name, such as \"dev\"."
    );
    assert_eq!(
        refusal(mctx::StateKeyDirError::NoLocation),
        "Task lint did not start in box dev-1, because the project's minimal.toml has no \
         location on disk, so its state key \"dev\" has no state directory."
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_task_run_is_refused_while_the_first_relays_the_entrypoint() {
    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(
        &mut client,
        &["/bin/sh", "-c", "sleep 4; echo first-out; exit 4"],
    )
    .await;

    let first = crate::traced::spawn(async move {
        client
            .exec(
                &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
                false,
                &task_box_run_request(),
                b"",
            )
            .await
    });
    let relaying = tokio::time::timeout(Duration::from_secs(10), async {
        while !log
            .contents()
            .contains("task box: the run relays the box's entrypoint")
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        relaying.is_ok(),
        "the first run relays the box's entrypoint"
    );

    let mut second_client = server.connect().await;
    let second = tokio::time::timeout(
        Duration::from_secs(10),
        second_client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the second run is refused at once")
    .expect("the daemon takes the second run");
    assert_eq!(
        second.exit_status,
        Some(2),
        "{second:?}: {}",
        log.contents()
    );
    assert!(second.stdout.is_empty(), "the second run took no output");
    assert_eq!(
        String::from_utf8_lossy(&second.stderr),
        "Task check is already running in box check, and another min task run shows its \
         output. Only one run at a time can show a task's output.\n"
    );

    let first = tokio::time::timeout(Duration::from_secs(30), first)
        .await
        .expect("the first run ends when the entrypoint returns")
        .expect("the first run does not panic")
        .expect("the daemon takes the first run");
    assert_eq!(first.exit_status, Some(4), "{first:?}: {}", log.contents());
    assert_eq!(
        String::from_utf8_lossy(&first.stdout),
        "first-out\n",
        "the first run keeps the entrypoint's output"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_ends_on_entrypoint_return_without_client_then_a_run_reads_exited() {
    use crate::test_harness::create_session_req;
    use minimald_rpc::CreateSession;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(&mut client, &["/bin/sh", "-c", "exit 0"]).await;
    let first = tokio::time::timeout(
        Duration::from_secs(30),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the run ends when the entrypoint returns")
    .expect("the daemon takes the run");
    assert_eq!(first.exit_status, Some(0), "{first:?}");
    let manager = server.state.box_manager().await;
    record_once_exited(&manager, id).await;

    let second = tokio::time::timeout(
        Duration::from_secs(30),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the refusal is immediate")
    .expect("the daemon answers the run");
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert_ne!(second.exit_status, Some(0), "an exited box ran: {second:?}");
    assert!(
        stderr.contains("is exited") && !stderr.contains("still being activated"),
        "the refusal names the exited box: {stderr:?}"
    );

    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("an exited box resolves");
    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::ResumeRefused(error, _)) => {
            assert!(error.to_string().contains("is exited"), "{error}");
        }
        Err(other) => panic!("an exited box was refused for another reason: {other}"),
        Ok(_) => panic!("an exited box launched a host"),
    }

    let draft = client
        .call::<CreateSession>(&create_session_req("activating", "/uwu"))
        .await
        .unwrap()
        .id;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(draft))
        .await
        .unwrap()
        .expect("an activating box resolves");
    match handle.ensure_host("tester".to_string()).await {
        Err(crate::box_actor::AttachError::BoxPending) => {}
        Err(other) => panic!("an activating box was refused for another reason: {other}"),
        Ok(_) => panic!("an activating box launched a host"),
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_ends_on_entrypoint_return_without_client_refuses_a_run_behind_a_hook_shell()
{
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = task_entry_spec(vec!["/bin/sleep".to_string(), "600".to_string()]);
    let mut req = own_ip_handed_box_req(
        "check",
        std::net::Ipv4Addr::new(100, 64, 128, 24),
        std::net::Ipv4Addr::new(127, 0, 64, 24),
    );
    req.spec = Some(serde_json_lenient::to_value(&spec).expect("a spec serializes"));
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: contribution_with_hook(boxes::wire::primitives::WireLifecycleHook {
                    on_activate: Some(inline(marker_body(&marker))),
                    ..Default::default()
                }),
            })
            .await
            .unwrap(),
    );
    finalize_session(&mut client, id).await;
    assert!(marker.exists(), "the activate hook launched the box");

    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the run is refused at once, not left waiting on the hook shell")
    .expect("the daemon answers the run");
    assert_ne!(outcome.exit_status, Some(0), "{outcome:?}");
    let stderr = String::from_utf8_lossy(&outcome.stderr);
    assert!(
        stderr.contains(super::ENTRYPOINT_BEHIND_HOOK_SHELL),
        "the refusal says why the task cannot start: {stderr:?}"
    );
    assert!(
        stderr.starts_with("Task check did not start in box "),
        "the refusal names the task and the box, with no spawn-failure prefix: {stderr:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_ends_on_entrypoint_return_without_client_runs_a_task_behind_a_hook_shell() {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let switch_address = std::net::Ipv4Addr::new(100, 64, 128, 25);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let sock = daemon_switch_control(&server).await;
    let door_sock = sock.with_file_name("row-door.sock");
    let (door, mut reads, replies) = fake_report_door(&door_sock).await;
    replies
        .send(minimald_rpc::BoxControlReply::BoxIdMinted {
            minted_box_id: HANDED_BOX_ID,
        })
        .expect("the report door stand-in lives");

    let spec = task_entry_spec(vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "echo task-ran; exit 7".to_string(),
    ]);
    let mut req = own_ip_handed_box_req(
        "check",
        switch_address,
        std::net::Ipv4Addr::new(127, 0, 64, 25),
    );
    req.spec = Some(serde_json_lenient::to_value(&spec).expect("a spec serializes"));
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    assert_eq!(id, HANDED_BOX_ID, "the box takes the VM host daemon's id");
    match reads.recv().await.expect("the report door stand-in lives") {
        minimald_rpc::BoxControlRequest::MintBoxId(_) => {}
        other => panic!("expected a mint ask, got {other:?}"),
    }
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: contribution_with_hook(boxes::wire::primitives::WireLifecycleHook {
                    on_activate: Some(inline(marker_body(&marker))),
                    ..Default::default()
                }),
            })
            .await
            .unwrap(),
    );
    finalize_session(&mut client, id).await;
    assert!(marker.exists(), "the activate hook launched the box");

    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);
    for _ in 0..2 {
        replies
            .send(minimald_rpc::BoxControlReply::RowStanding {
                switch_address,
                row_standing: true,
            })
            .expect("the report door stand-in lives");
    }
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the run ends when the task returns")
    .expect("the daemon takes the run");
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    let stderr = String::from_utf8_lossy(&outcome.stderr);
    assert_eq!(outcome.exit_status, Some(7), "{outcome:?}: {stderr}");
    assert!(
        !stderr.contains(super::ENTRYPOINT_BEHIND_HOOK_SHELL),
        "the run was not refused: {stderr:?}"
    );
    assert!(
        String::from_utf8_lossy(&outcome.stdout).contains("task-ran"),
        "the run relays the task's output: {outcome:?}"
    );
    for _ in 0..2 {
        let read = tokio::time::timeout(Duration::from_secs(5), reads.recv())
            .await
            .expect("the run asked the VM host daemon whether the row stands")
            .expect("the report door stand-in lives");
        assert_eq!(
            read,
            minimald_rpc::BoxControlRequest::RowStanding(minimald_rpc::RowStandingRequest {
                switch_address,
                box_id: Some(HANDED_BOX_ID),
                build_row_of: None,
            }),
            "the run reads the box's own row, nothing else"
        );
    }
    door.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_ends_on_entrypoint_return_without_client_plain_exec_keeps_the_hook_shell() {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = task_entry_spec(vec!["/bin/sleep".to_string(), "600".to_string()]);
    let mut req = crate::test_harness::create_session_req("check", "/tmp");
    req.spec = Some(serde_json_lenient::to_value(&spec).expect("a spec serializes"));
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: contribution_with_hook(boxes::wire::primitives::WireLifecycleHook {
                    on_activate: Some(inline(marker_body(&marker))),
                    ..Default::default()
                }),
            })
            .await
            .unwrap(),
    );
    finalize_session(&mut client, id).await;
    assert!(marker.exists(), "the activate hook launched the box");
    let launches = crate::box_actor::launch_spec_seam::observed(id);
    assert!(
        launches.last().is_some_and(|launch| launch.for_hooks),
        "the box holds a hook shell: {launches:?}"
    );

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a plain exec takes the hook shell");
    assert!(host.is_alive(), "the hook shell runs on");
    assert_eq!(
        crate::box_actor::launch_spec_seam::observed(id).len(),
        launches.len(),
        "a plain exec launched the box's entrypoint in place of the hook shell"
    );
    let again = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a second plain exec takes the same shell");
    assert!(again.same_host(&host), "the hook shell, not a new launch");
}

fn terminal_command_spec(argv: &[&str]) -> mfile::spec::BoxSpec {
    mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource {
            entry: "dev",
            run: Some(argv.iter().map(ToString::to_string).collect()),
            terminal: true,
            ..mfile::spec::EntrySource::default()
        },
        mfile::spec::SpecFlags::default(),
    )
}

async fn finalize_terminal_command_box_with_hook(
    client: &mut TestClient,
    spec: &mfile::spec::BoxSpec,
    marker: &std::path::Path,
) -> (BoxId, usize) {
    use minimald_rpc::CreateSession;
    let req = terminal_command_req(crate::test_harness::create_session_req("dev", "/tmp"), spec);
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    (id, finalize_with_activate_hook(client, id, marker).await)
}

fn terminal_command_req(
    mut req: minimald_rpc::CreateSessionRequest,
    spec: &mfile::spec::BoxSpec,
) -> minimald_rpc::CreateSessionRequest {
    req.spec = Some(serde_json_lenient::to_value(spec).expect("a spec serializes"));
    req
}

async fn finalize_with_activate_hook(
    client: &mut TestClient,
    id: BoxId,
    marker: &std::path::Path,
) -> usize {
    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest};
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: contribution_with_hook(boxes::wire::primitives::WireLifecycleHook {
                    on_activate: Some(inline(marker_body(marker))),
                    ..Default::default()
                }),
            })
            .await
            .unwrap(),
    );
    finalize_session(client, id).await;
    assert!(marker.exists(), "the activate hook launched the box");
    let launches = crate::box_actor::launch_spec_seam::observed(id);
    assert!(
        launches.last().is_some_and(|launch| launch.for_hooks),
        "the box holds a hook shell: {launches:?}"
    );
    launches.len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_replaces_the_hook_shell_of_a_box_that_runs_a_command_on_its_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = terminal_command_spec(&["/bin/sleep", "600"]);
    let (id, before) = finalize_terminal_command_box_with_hook(&mut client, &spec, &marker).await;

    let _channel = client.open_shell_with_term(id, "xterm-256color").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let launches = loop {
        let launches = crate::box_actor::launch_spec_seam::observed(id);
        if launches.len() > before || tokio::time::Instant::now() > deadline {
            break launches;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(
        launches.len(),
        before + 1,
        "the attach launched the box once more: {launches:?}"
    );
    let launch = launches.last().expect("a launch");
    assert!(!launch.for_hooks, "the attach's launch is no hook launch");
    assert!(
        matches!(
            launch.entrypoint(),
            Ok(crate::box_runtime::LaunchEntrypoint::Argv { .. })
        ),
        "the attach starts the box's command: {launch:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_exec_replaces_the_hook_shell_of_a_box_that_runs_a_command_on_its_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = terminal_command_spec(&["/bin/sleep", "600"]);
    let (id, before) = finalize_terminal_command_box_with_hook(&mut client, &spec, &marker).await;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a plain exec takes the box's command");
    let launches = crate::box_actor::launch_spec_seam::observed(id);
    assert_eq!(launches.len(), before + 1, "{launches:?}");
    assert!(
        launches.last().is_some_and(|launch| !launch.for_hooks),
        "the exec launched the box's command: {launches:?}"
    );
    let again = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a second plain exec takes the same host");
    assert!(
        again.same_host(&host),
        "the command's host, not a new launch"
    );
}

/// Waits until the attach that opened `channel` has reached its host, so a request sent to the
/// box afterwards is handled after that attach.
async fn first_output(channel: &mut russh::Channel<russh::client::Msg>) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { .. }) | None => break,
                Some(_) => {}
            }
        }
    })
    .await
    .expect("the attach shows the box's terminal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_releases_the_command_it_launched_once() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = terminal_command_spec(&["/bin/sleep", "600"]);
    let (id, _) = finalize_terminal_command_box_with_hook(&mut client, &spec, &marker).await;

    let _channel = client.open_shell_with_term(id, "xterm-256color").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while crate::box_actor::held_release_seam::sent(id) == 0
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        crate::box_actor::held_release_seam::sent(id),
        1,
        "the attach released the command it launched"
    );
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let _host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an exec takes the command's host");
    assert_eq!(
        crate::box_actor::held_release_seam::sent(id),
        1,
        "an exec on the released host sends no second release"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_with_no_binding_releases_no_command() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = terminal_command_spec(&["/bin/sleep", "600"]);
    let (id, before) = finalize_terminal_command_box_with_hook(&mut client, &spec, &marker).await;
    super::mint_attach_seam::seed(id, super::mint_attach_seam::Failure::HostWedged);

    let mut channel = client.open_shell_with_term(id, "xterm-256color").await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("the session is busy; run the attach again in a moment"),
        "the attach whose host wedged is refused busy: {refusal:?}"
    );
    let launches = crate::box_actor::launch_spec_seam::observed(id);
    assert_eq!(
        launches.len(),
        before + 1,
        "the attach launched the box's command: {launches:?}"
    );
    assert_eq!(
        crate::box_actor::held_release_seam::sent(id),
        0,
        "no release before the attach's binding is in place"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_behind_a_hook_shell_is_refused_when_the_row_is_not_confirmed() {
    use minimald_rpc::CreateSession;

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = terminal_command_spec(&["/bin/sleep", "600"]);
    let req = terminal_command_req(
        own_ip_handed_box_req(
            "dev",
            std::net::Ipv4Addr::new(100, 64, 128, 26),
            std::net::Ipv4Addr::new(127, 0, 64, 26),
        ),
        &spec,
    );
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    let before = finalize_with_activate_hook(&mut client, id, &marker).await;

    let mut channel = client.open_shell_with_term(id, "xterm-256color").await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains(&format!(
            "Cannot attach to the box. {}",
            super::COMMAND_BEHIND_HOOK_SHELL
        )),
        "the refusal says why, in plain words: {refusal:?}"
    );
    assert!(!refusal.contains("session spawn:"), "{refusal:?}");
    let launches = crate::box_actor::launch_spec_seam::observed(id);
    assert_eq!(
        launches.len(),
        before,
        "the attach launched nothing: {launches:?}"
    );
    assert!(
        launches.last().is_some_and(|launch| launch.for_hooks),
        "the box keeps its hook shell: {launches:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exec_behind_a_hook_shell_is_refused_when_the_row_is_not_confirmed() {
    use minimald_rpc::CreateSession;

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = terminal_command_spec(&["/bin/sleep", "600"]);
    let req = terminal_command_req(
        own_ip_handed_box_req(
            "dev",
            std::net::Ipv4Addr::new(100, 64, 128, 27),
            std::net::Ipv4Addr::new(127, 0, 64, 27),
        ),
        &spec,
    );
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    let before = finalize_with_activate_hook(&mut client, id, &marker).await;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    for attempt in ["first", "second"] {
        match handle.ensure_host("tester".to_string()).await {
            Err(error) if super::CommandBehindHookShell::is(&error) => {}
            Err(other) => panic!("{attempt} exec refused for another reason: {other}"),
            Ok(_) => panic!("{attempt} exec took a host behind an unconfirmed row"),
        }
    }
    let launches = crate::box_actor::launch_spec_seam::observed(id);
    assert_eq!(launches.len(), before, "no exec launched: {launches:?}");
}

#[cfg(target_os = "linux")]
type FakeDoor = (tokio::task::JoinHandle<()>, FakeDoorReads, FakeDoorReplies);

#[cfg(target_os = "linux")]
type FakeDoorReads = tokio::sync::mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>;

#[cfg(target_os = "linux")]
type FakeDoorReplies = tokio::sync::mpsc::UnboundedSender<minimald_rpc::BoxControlReply>;

#[cfg(target_os = "linux")]
async fn finalize_door_handed_terminal_command_box(
    server: &TestServer,
    client: &mut TestClient,
    spec: &mfile::spec::BoxSpec,
    marker: &std::path::Path,
    switch_address: std::net::Ipv4Addr,
    loopback: std::net::Ipv4Addr,
) -> (
    BoxId,
    usize,
    std::path::PathBuf,
    std::path::PathBuf,
    FakeDoor,
) {
    use minimald_rpc::CreateSession;

    let sock = daemon_switch_control(server).await;
    let door_sock = sock.with_file_name("row-door.sock");
    let (door, mut reads, replies) = fake_report_door(&door_sock).await;
    replies
        .send(minimald_rpc::BoxControlReply::BoxIdMinted {
            minted_box_id: HANDED_BOX_ID,
        })
        .expect("the report door stand-in lives");
    let req = terminal_command_req(own_ip_handed_box_req("dev", switch_address, loopback), spec);
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    assert_eq!(id, HANDED_BOX_ID, "the box takes the VM host daemon's id");
    match reads.recv().await.expect("the report door stand-in lives") {
        minimald_rpc::BoxControlRequest::MintBoxId(_) => {}
        other => panic!("expected a mint ask, got {other:?}"),
    }
    let before = finalize_with_activate_hook(client, id, marker).await;
    (id, before, sock, door_sock, (door, reads, replies))
}

#[cfg(target_os = "linux")]
fn seed_two_standing_rows(
    sock: &std::path::Path,
    door_sock: &std::path::Path,
    replies: &FakeDoorReplies,
    switch_address: std::net::Ipv4Addr,
) {
    crate::net::listeners::seed_vm_report_door_for_tests(sock, door_sock);
    for _ in 0..2 {
        replies
            .send(minimald_rpc::BoxControlReply::RowStanding {
                switch_address,
                row_standing: true,
            })
            .expect("the report door stand-in lives");
    }
}

#[cfg(target_os = "linux")]
async fn assert_two_row_reads(reads: &mut FakeDoorReads, switch_address: std::net::Ipv4Addr) {
    for _ in 0..2 {
        let read = tokio::time::timeout(Duration::from_secs(5), reads.recv())
            .await
            .expect("the VM host daemon was asked whether the row stands")
            .expect("the report door stand-in lives");
        assert_eq!(
            read,
            minimald_rpc::BoxControlRequest::RowStanding(minimald_rpc::RowStandingRequest {
                switch_address,
                box_id: Some(HANDED_BOX_ID),
                build_row_of: None,
            }),
            "the read is the box's own row, nothing else"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_behind_a_hook_shell_rejoins_a_standing_row() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let switch_address = std::net::Ipv4Addr::new(100, 64, 128, 28);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = terminal_command_spec(&["/bin/sleep", "600"]);
    let (id, before, sock, door_sock, (door, mut reads, replies)) =
        finalize_door_handed_terminal_command_box(
            &server,
            &mut client,
            &spec,
            &marker,
            switch_address,
            std::net::Ipv4Addr::new(127, 0, 64, 28),
        )
        .await;

    seed_two_standing_rows(&sock, &door_sock, &replies, switch_address);
    let _channel = client.open_shell_with_term(id, "xterm-256color").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let launches = loop {
        let launches = crate::box_actor::launch_spec_seam::observed(id);
        if launches.len() > before || tokio::time::Instant::now() > deadline {
            break launches;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_two_row_reads(&mut reads, switch_address).await;
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    assert_eq!(
        launches.len(),
        before + 1,
        "the attach launched the box once more: {launches:?}"
    );
    let launch = launches.last().expect("a launch");
    assert!(!launch.for_hooks, "the attach's launch is no hook launch");
    assert!(
        matches!(
            launch.entrypoint(),
            Ok(crate::box_runtime::LaunchEntrypoint::Argv { .. })
        ),
        "the attach starts the box's command: {launch:?}"
    );
    door.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exec_behind_a_hook_shell_rejoins_a_standing_row() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("activated");
    let switch_address = std::net::Ipv4Addr::new(100, 64, 128, 29);
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let spec = terminal_command_spec(&["/bin/sleep", "600"]);
    let (id, before, sock, door_sock, (door, mut reads, replies)) =
        finalize_door_handed_terminal_command_box(
            &server,
            &mut client,
            &spec,
            &marker,
            switch_address,
            std::net::Ipv4Addr::new(127, 0, 64, 29),
        )
        .await;

    seed_two_standing_rows(&sock, &door_sock, &replies, switch_address);
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the exec takes the box's command behind a standing row");
    assert_two_row_reads(&mut reads, switch_address).await;
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    let launches = crate::box_actor::launch_spec_seam::observed(id);
    assert_eq!(launches.len(), before + 1, "{launches:?}");
    assert!(
        launches.last().is_some_and(|launch| !launch.for_hooks),
        "the exec launched the box's command: {launches:?}"
    );
    let again = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a second exec takes the same host");
    assert!(
        again.same_host(&host),
        "the command's host, not a new launch"
    );
    door.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosts_not_held_for_an_attach_get_no_release() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;

    let shell = create_session(&mut client).await;
    let mut channel = client.open_shell(shell).await;
    first_output(&mut channel).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(shell))
        .await
        .unwrap()
        .expect("the box resolves");
    // Handled after the attach, whose release step it waits behind.
    let _host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an exec takes the shell's host");
    assert_eq!(
        crate::box_actor::held_release_seam::sent(shell),
        0,
        "a login shell's attach and exec send no release"
    );

    let task = create_task_box(&mut client, &["/bin/sleep", "600"]).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(task))
        .await
        .unwrap()
        .expect("the box resolves");
    let first = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an exec launches the task box");
    let again = handle
        .ensure_host("tester".to_string())
        .await
        .expect("a second exec takes the same host");
    assert!(again.same_host(&first), "the second exec reuses the host");
    assert_eq!(
        crate::box_actor::held_release_seam::sent(task),
        0,
        "a task box's command on pipes gets no release from an exec"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_ends_on_entrypoint_return_without_client_refuses_an_exec_on_an_unsettled_exit()
 {
    use boxes::core::record::{ExitEnding, RecordState};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;
    crate::box_actor::exit_settle_seam::hold_exit(
        box_id,
        Duration::from_secs(2),
        Duration::from_millis(100),
    );
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
    let launches_before = crate::box_actor::launch_spec_seam::observed(box_id).len();

    let release = handle.hold_for_test().await;
    host.feed_stdin(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await;
    tokio::time::timeout(Duration::from_secs(10), host.closed())
        .await
        .expect("the host ends with its entrypoint");
    let queued = {
        let handle = handle.clone();
        crate::traced::spawn(async move { handle.ensure_host("tester".to_string()).await })
    };
    handle.until_queued(1).await;
    drop(release);

    let ensured = tokio::time::timeout(Duration::from_secs(10), queued)
        .await
        .expect("the queued exec is answered")
        .unwrap();
    match ensured {
        Err(crate::box_actor::AttachError::ResumeRefused(error, 2)) => {
            assert!(error.to_string().contains("is ending"), "{error}");
        }
        Err(other) => panic!("the exec was refused for another reason: {other}"),
        Ok(_) => panic!("the exec launched a host while the exit was not settled"),
    }
    assert_eq!(
        crate::box_actor::launch_spec_seam::observed(box_id).len(),
        launches_before,
        "the entrypoint launched a second time"
    );

    let record = record_once_exited(&manager, box_id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Exit { exit_code: 0 })
    );
    assert_eq!(
        crate::box_actor::launch_spec_seam::observed(box_id).len(),
        launches_before,
        "the entrypoint launched a second time after its exit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_never_stops_for_idle_or_client_loss_of_a_task_run() {
    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(&mut client, &["/bin/sleep", "600"]).await;

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let run = crate::traced::spawn(async move {
        client
            .exec(
                &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
                false,
                &task_box_run_request(),
                b"",
            )
            .await
    });
    let relaying = tokio::time::timeout(Duration::from_secs(10), async {
        while !log
            .contents()
            .contains("task box: the run relays the box's entrypoint")
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(relaying.is_ok(), "the run relays the box's entrypoint");

    run.abort();
    let _ = run.await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box still runs");
    assert!(host.is_alive(), "the entrypoint runs on");
    let launches = log
        .contents()
        .matches("launching the box's entrypoint from its spec")
        .count();
    assert_eq!(launches, 1, "the entrypoint was launched once");
    let record = manager
        .get_record(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box keeps its record");
    assert_eq!(
        record.state().unwrap(),
        boxes::core::record::RecordState::Running
    );
    assert!(
        !record.ends_with_run,
        "the task started, so a daemon restart no longer destroys the box"
    );
    let mut events = manager.box_events(id).await.unwrap();
    let events = events.read_new().unwrap();
    assert!(
        !events
            .iter()
            .any(|e| e.kind == boxes::events::BoxEventType::Exited),
        "no exited event for a box nothing ended: {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_never_stops_for_idle_or_client_loss() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let box_id = create_session(&mut client).await;

    let mut channel = client.open_shell(box_id).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut stdout = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                stdout.extend_from_slice(&data);
                if String::from_utf8_lossy(&stdout).contains("got:hello") {
                    break;
                }
            }
            Some(_) => {}
            None => panic!("channel closed before the echo arrived"),
        }
    }

    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("session should resolve");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("the attached session has a host");

    drop(channel);
    drop(client);

    tokio::time::sleep(Duration::from_secs(2)).await;

    assert!(
        host.is_alive(),
        "a box whose client went away and that sat idle still runs"
    );
    let record = manager
        .get_record(crate::box_manager::BoxKeyPredicate::Id(box_id))
        .await
        .unwrap()
        .expect("the box keeps its record");
    assert_eq!(
        record.status,
        boxes::BoxState::Active,
        "the record still runs"
    );
    let mut events = manager.box_events(box_id).await.unwrap();
    let events = events.read_new().unwrap();
    assert!(
        !events
            .iter()
            .any(|e| e.kind == boxes::events::BoxEventType::Exited),
        "no exited event for a box nothing ended: {events:?}"
    );

    host.feed_stdin(b"still\n".to_vec()).await;
    let screen = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let screen = host.get_screen().await.expect("the host answers");
            let text: String = screen
                .lines
                .iter()
                .flat_map(|row| row.cells.iter().map(|cell| cell.ch))
                .collect();
            if text.contains("got:still") {
                break text;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the box's entrypoint still runs after the client went away");
    assert!(screen.contains("got:still"));
}

async fn create_task_box_with_timeout(
    client: &mut TestClient,
    argv: &[&str],
    timeout: u64,
) -> BoxId {
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };
    let mut spec = task_entry_spec(argv.iter().map(ToString::to_string).collect());
    spec.timeout = Some(timeout);
    let mut req = crate::test_harness::create_session_req("check", "/tmp");
    req.config.ends_with_run = true;
    req.spec = Some(serde_json_lenient::to_value(&spec).expect("a spec serializes"));
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }
    id
}

fn timeout_session_spec(
    lifetime: mfile::spec::Lifetime,
    timeout: u64,
) -> serde_json_lenient::Value {
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.pty_enabled = true;
    spec.lifetime = lifetime;
    spec.timeout = Some(timeout);
    serde_json_lenient::to_value(&spec).expect("a spec serializes")
}

fn process_lives(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .and_then(|(_, rest)| rest.split_ascii_whitespace().next())
            .is_some_and(|state| state != "Z" && state != "X")
    })
}

async fn pid_written_to(path: &std::path::Path) -> i32 {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(text) = std::fs::read_to_string(path)
                && let Ok(pid) = text.trim().parse()
            {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the stand-in process writes its pid")
}

async fn exited_events(server: &TestServer, id: BoxId) -> Vec<boxes::events::BoxEvent> {
    event_kinds(server, id)
        .await
        .into_iter()
        .filter(|e| e.kind == boxes::events::BoxEventType::Exited)
        .collect()
}

/// The `exited` events of box `id`, read once there are `want` of them,
/// or after ten seconds. A box's record says how it ended before the event
/// is written, so one read after the record can come between the two.
async fn exited_events_once(
    server: &TestServer,
    id: BoxId,
    want: usize,
) -> Vec<boxes::events::BoxEvent> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let exited = exited_events(server, id).await;
        if exited.len() >= want || tokio::time::Instant::now() >= deadline {
            return exited;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// The mock launcher runs an exec outside the box's process tree, so the second process stands in
// for an exec, which joins the box's PID namespace in a real box.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_timeout_terms_then_kills_box_and_execs_reason_timeout() {
    use boxes::core::record::{ExitEnding, RecordState};

    let log = crate::test_harness::captured_log();
    let dir = tempfile::tempdir().unwrap();
    let entrypoint_pid = dir.path().join("entrypoint.pid");
    let exec_pid = dir.path().join("exec.pid");
    let script = format!(
        "trap '' TERM; \
         sh -c 'echo $$ > {exec}; while :; do sleep 0.05; done' & \
         echo $$ > {entrypoint}; while :; do sleep 0.05; done",
        exec = exec_pid.display(),
        entrypoint = entrypoint_pid.display(),
    );
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box_with_timeout(&mut client, &["/bin/sh", "-c", &script], 1).await;
    crate::box_actor::timeout_grace_seam::set(id, Duration::from_millis(300));
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let started = std::time::Instant::now();
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active box launches its entrypoint");
    assert!(host.is_alive());
    let pids = [
        pid_written_to(&entrypoint_pid).await,
        pid_written_to(&exec_pid).await,
    ];
    assert!(pids.iter().all(|pid| process_lives(*pid)));

    let record = record_once_exited(&manager, id).await;
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "the box ended before its timeout: {:?}",
        started.elapsed()
    );
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Timeout)
    );
    assert_eq!(record.exit_code, None);
    assert_eq!(record.signal, None);

    let exited = exited_events_once(&server, id, 1).await;
    assert_eq!(exited.len(), 1, "{exited:?}");
    assert_eq!(exited[0].data["reason"], "timeout");
    assert!(!exited[0].data.contains_key("exit_code"));
    assert!(!exited[0].data.contains_key("signal"));

    let gone = tokio::time::timeout(Duration::from_secs(5), async {
        while pids.iter().any(|pid| process_lives(*pid)) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(gone.is_ok(), "a process of the box outlived its timeout");

    let log = log.contents();
    let ended = log
        .lines()
        .find(|line| {
            line.contains("box exited: it ran past its timeout") && line.contains(&id.to_string())
        })
        .unwrap_or_else(|| panic!("the daemon log names the box's timeout: {log}"));
    assert!(
        ended.contains("timeout_secs=1") && ended.contains("SIGTERM") && ended.contains("SIGKILL"),
        "the log line names the timeout and the signals: {ended}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_stopped_box_runs_past_its_timeout() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("runs-on"),
        "/uwu",
        Some(timeout_session_spec(mfile::spec::Lifetime::UntilStopped, 1)),
    )
    .await;
    let manager = server.state.box_manager().await;
    let host = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves")
        .ensure_host("tester".to_string())
        .await
        .expect("an Active box launches a headless host");

    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(host.is_alive(), "the box ended at its timeout");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );
    assert!(exited_events(&server, id).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_timeout_task_run_exits_124() {
    use boxes::core::record::{ExitEnding, RecordState};

    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id =
        create_task_box_with_timeout(&mut client, &["/bin/sh", "-c", "echo started; sleep 30"], 1)
            .await;
    crate::box_actor::timeout_grace_seam::set(id, Duration::from_millis(300));

    let outcome = tokio::time::timeout(
        Duration::from_secs(20),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the run ends at the box's timeout")
    .expect("the daemon takes the run");
    assert_eq!(
        outcome.exit_status,
        Some(124),
        "{outcome:?}: {}",
        log.contents()
    );
    assert_eq!(String::from_utf8_lossy(&outcome.stdout), "started\n");

    let manager = server.state.box_manager().await;
    let record = record_once_exited(&manager, id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Timeout)
    );
}

/// A stand-in task container recorded beside box `id`, as a task run
/// records one, whose TERM trap appends `task` to `order` and exits 0.
/// Returns the record, which must be held, and the stand-in's host loop.
fn recorded_stand_in_task(
    id: BoxId,
    order: &std::path::Path,
) -> (
    crate::box_runtime::TaskContainerRecord,
    tokio::task::JoinHandle<Result<crate::box_runtime::HostExit, std::io::Error>>,
) {
    let child = spawn_stand_in_box(&format!(
        "trap 'echo task >> {}; exit 0' TERM",
        order.display()
    ));
    let record = crate::box_runtime::record_task_container(
        crate::box_runtime::untracked_task_run(id),
        child.id(),
    )
    .unwrap();
    (record, stand_in_entrypoint(child))
}

// A box that runs past its timeout ends the tasks that run inside it before
// it signals its other processes, as a stop does. The task's TERM trap runs
// and its shell exits 0. The box's entrypoint notes its own SIGTERM only
// after that, and the daemon log says the tasks ended first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_ends_tasks_inside_the_box_first() {
    use boxes::core::record::{ExitEnding, RecordState};

    let log = crate::test_harness::captured_log();
    let dir = tempfile::tempdir().unwrap();
    let order = dir.path().join("order");
    let script = format!(
        "trap 'echo box >> {}' TERM; while :; do sleep 0.05; done",
        order.display()
    );
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box_with_timeout(&mut client, &["/bin/sh", "-c", &script], 1).await;
    crate::box_actor::timeout_grace_seam::set(id, Duration::from_millis(300));
    let (_record, task) = recorded_stand_in_task(id, &order);

    let manager = server.state.box_manager().await;
    manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves")
        .ensure_host("tester".to_string())
        .await
        .expect("an Active box launches its entrypoint");

    let record = record_once_exited(&manager, id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Timeout)
    );
    let exit = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("no task runs on after the timeout")
        .unwrap()
        .unwrap();
    assert_eq!(exit.code, 0, "the task's TERM trap ran: {exit:?}");
    assert_eq!(
        std::fs::read_to_string(&order).unwrap(),
        "task\nbox\n",
        "the task ended before the box's entrypoint was signalled"
    );

    let log = log.contents();
    let position = |needle: &str| {
        log.lines()
            .position(|line| line.contains(needle) && line.contains(&id.to_string()))
            .unwrap_or_else(|| panic!("the daemon log has {needle:?}: {log}"))
    };
    let tasks_ended = position("the box's tasks ended");
    let ended_line = log.lines().nth(tasks_ended).unwrap();
    assert!(
        ended_line.contains("ending=\"timeout\"") || ended_line.contains("ending=timeout"),
        "{ended_line}"
    );
    assert!(ended_line.contains("task_containers=1"), "{ended_line}");
    assert!(
        tasks_ended < position("timeout: the box's processes ended"),
        "the log says the tasks ended before the box's processes: {log}"
    );
}

// A task run whose box runs past its timeout while a task runs inside it
// still exits 124, and the box is listed as exited with the reason
// `timeout`, after the timeout has ended the task first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_after_shared_ending_keeps_reason_and_code() {
    use boxes::core::record::{ExitEnding, RecordState};

    let log = crate::test_harness::captured_log();
    let dir = tempfile::tempdir().unwrap();
    let order = dir.path().join("order");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id =
        create_task_box_with_timeout(&mut client, &["/bin/sh", "-c", "echo started; sleep 30"], 1)
            .await;
    crate::box_actor::timeout_grace_seam::set(id, Duration::from_millis(300));
    let (_record, task) = recorded_stand_in_task(id, &order);

    let outcome = tokio::time::timeout(
        Duration::from_secs(20),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the run ends at the box's timeout")
    .expect("the daemon takes the run");
    assert_eq!(
        outcome.exit_status,
        Some(124),
        "{outcome:?}: {}",
        log.contents()
    );
    let exit = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("no task runs on after the timeout")
        .unwrap()
        .unwrap();
    assert_eq!(exit.code, 0, "the timeout ended the task: {exit:?}");

    let manager = server.state.box_manager().await;
    let record = record_once_exited(&manager, id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Timeout)
    );
    assert_eq!(record.exit_code, None);
    let exited = exited_events_once(&server, id, 1).await;
    assert_eq!(exited.len(), 1, "{exited:?}");
    assert_eq!(exited[0].data["reason"], "timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_before_timeout_records_stopped_not_timeout() {
    use boxes::core::record::RecordState;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box_with_timeout(
        &mut client,
        &["/bin/sh", "-c", "while :; do sleep 0.05; done"],
        2,
    )
    .await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active box launches its entrypoint");
    let ending = handle
        .stop_box(false, Duration::from_secs(5))
        .await
        .expect("the stop succeeds");

    tokio::time::sleep(Duration::from_secs(3)).await;
    let record = read_record(&server, id).await;
    assert_eq!(record.state().unwrap(), RecordState::Stopped(ending));
    let exited = exited_events(&server, id).await;
    assert_eq!(exited.len(), 1, "{exited:?}");
    assert_eq!(exited[0].data["reason"], "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resumed_box_gets_its_full_timeout_again() {
    use boxes::core::record::{ExitEnding, RecordState};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("timed"),
        "/uwu",
        Some(timeout_session_spec(
            mfile::spec::Lifetime::UntilComplete,
            2,
        )),
    )
    .await;
    let manager = server.state.box_manager().await;
    let before = manager.running_count().await;
    manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves")
        .ensure_host("tester".to_string())
        .await
        .expect("an Active box launches a headless host");
    let record = record_once_exited(&manager, id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Timeout)
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while manager.running_count().await >= before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the ended box's actor was not evicted"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let resumed = std::time::Instant::now();
    attach_and_echo(&mut client, id)
        .await
        .expect("an attach to an exited PTY box resumes it");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running,
        "the resumed box ended before its full timeout"
    );

    let record = record_once_exited(&manager, id).await;
    assert!(
        resumed.elapsed() >= Duration::from_secs(2),
        "the resumed box ended before its full timeout: {:?}",
        resumed.elapsed()
    );
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Timeout)
    );
    let exited = exited_events_once(&server, id, 2).await;
    assert_eq!(exited.len(), 2, "{exited:?}");
    assert!(
        exited.iter().all(|e| e.data["reason"] == "timeout"),
        "{exited:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_record_read_failure_still_ends_box_reason_timeout() {
    use boxes::core::record::{ExitEnding, RecordState};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box_with_timeout(
        &mut client,
        &["/bin/sh", "-c", "while :; do sleep 0.05; done"],
        1,
    )
    .await;
    crate::box_actor::timeout_grace_seam::set(id, Duration::from_millis(300));
    crate::box_actor::timeout_read_seam::fail_next_reads(id, 1);
    let manager = server.state.box_manager().await;
    manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves")
        .ensure_host("tester".to_string())
        .await
        .expect("an Active box launches its entrypoint");

    let record = record_once_exited(&manager, id).await;
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Timeout)
    );
    let exited = exited_events_once(&server, id, 1).await;
    assert_eq!(exited.len(), 1, "{exited:?}");
    assert_eq!(exited[0].data["reason"], "timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_record_write_failure_refuses_resume_and_stop_keeps_timeout() {
    use boxes::core::record::{ExitEnding, RecordState};

    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box_with_timeout(
        &mut client,
        &["/bin/sh", "-c", "while :; do sleep 0.05; done"],
        1,
    )
    .await;
    crate::box_actor::timeout_grace_seam::set(id, Duration::from_millis(300));
    crate::box_actor::exit_record_seam::fail_next_writes(id, 5);
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("an Active box launches its entrypoint");

    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let contents = log.contents();
            if contents.lines().any(|line| {
                line.contains("the record could not be set to exited")
                    && line.contains("attempts=")
                    && line.contains(&id.to_string())
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the timeout's record write fails: {}", log.contents()));
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );

    assert!(
        handle.ensure_host("tester".to_string()).await.is_err(),
        "a resume launched while the timeout's ending was unrecorded"
    );

    let answer = manager
        .stop_box_answer(id, false, Duration::from_secs(5))
        .await
        .expect("the stop answers");
    assert!(
        matches!(
            answer,
            crate::box_manager::StopAnswer::AlreadyExited(ExitEnding::Timeout)
        ),
        "{answer:?}"
    );
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Exited(ExitEnding::Timeout)
    );
    let exited = exited_events(&server, id).await;
    assert_eq!(exited.len(), 1, "{exited:?}");
    assert_eq!(exited[0].data["reason"], "timeout");
}

/// A spec as a create sends it for a box that runs until it is
/// stopped, with `pty_enabled` as given. A spec with no terminal is of the
/// `task` type, as the `session` root allows only a terminal.
fn until_stopped_spec(pty_enabled: bool) -> serde_json_lenient::Value {
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.lifetime = mfile::spec::Lifetime::UntilStopped;
    spec.pty_enabled = pty_enabled;
    if !pty_enabled {
        spec.box_type = boxes::TASK_BOX_TYPE.to_string();
    }
    serde_json_lenient::to_value(&spec).expect("a spec serializes")
}

const RESTART_GRACE: Duration = Duration::from_secs(2);

async fn launch_host_for(server: &TestServer, id: BoxId) {
    server
        .state
        .box_manager()
        .await
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the session resolves")
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
}

async fn restart_box_in(server: &TestServer, id: BoxId) -> Result<bool, super::RestartError> {
    server
        .state
        .box_manager()
        .await
        .restart_box_with_grace(id, RESTART_GRACE)
        .await
}

/// A refused restart of an ended box ends its actor, and the manager evicts it a moment later. A
/// restart sent in between is answered "The box ended before its restart finished.", so this
/// waits for the eviction, as [`stop_through_daemon`] does after a stop.
async fn restart_refusal(server: &TestServer, id: BoxId) -> minimald_rpc::RestartRefusal {
    let manager = server.state.box_manager().await;
    let before = manager.running_count().await;
    let refusal = match restart_box_in(server, id).await {
        Err(super::RestartError::Refused(refusal)) => refusal,
        other => panic!("the restart was not refused: {other:?}"),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while manager.running_count().await > before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the actor a refused restart started was not evicted"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    refusal
}

async fn event_types(server: &TestServer, id: BoxId) -> Vec<boxes::events::BoxEventType> {
    event_kinds(server, id)
        .await
        .into_iter()
        .map(|event| event.kind)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_until_stopped_box_from_stored_spec_same_id_and_name() {
    use boxes::core::record::RecordState;
    use minimald_rpc::{Errorable, RestartBox, RestartBoxRequest, RestartBoxResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("restart-box"),
        "/uwu",
        Some(until_stopped_spec(true)),
    )
    .await;
    let paths = box_paths(&server, id).await;
    let kept = std::path::Path::new(paths.working.as_str()).join("kept.txt");
    std::fs::write(&kept, "still here").unwrap();
    rewrite_record(&server, id, |record| record.hooks_enabled = false).await;
    launch_host_for(&server, id).await;

    let was_running = restart_box_in(&server, id)
        .await
        .expect("a running until_stopped box restarts");
    assert!(was_running, "the restart stopped a running box");
    let record = read_record(&server, id).await;
    assert_eq!(record.id, id, "the box keeps its id");
    assert_eq!(
        record.name.as_deref(),
        Some("restart-box"),
        "the box keeps its name"
    );
    assert_eq!(record.state().unwrap(), RecordState::Running);
    assert_eq!(
        (record.reason.is_none(), record.exit_code, record.signal),
        (true, None, None)
    );
    assert!(
        record.hooks_enabled,
        "the box restarts from its stored spec, not the record's change"
    );
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), "still here");

    let ending = stop_through_daemon(&server, id).await;
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Stopped(ending)
    );
    let reply = client.call::<RestartBox>(&RestartBoxRequest { id }).await;
    assert_eq!(
        reply,
        Errorable::Ok(RestartBoxResponse::Restarted { was_running: false })
    );
    let record = read_record(&server, id).await;
    assert_eq!(
        (record.id, record.name.as_deref()),
        (id, Some("restart-box"))
    );
    assert_eq!(record.state().unwrap(), RecordState::Running);
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), "still here");
    attach_and_echo(&mut client, id)
        .await
        .expect("the restarted box's shell answers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_detached_starts_stopped_pty_box_with_no_client() {
    use boxes::core::record::RecordState;
    use boxes::events::BoxEventType;
    use minimald_rpc::{Errorable, ResumeDetached, ResumeDetachedRequest, ResumeDetachedResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("detached-resume"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    let paths = box_paths(&server, id).await;
    let kept = std::path::Path::new(paths.working.as_str()).join("kept.txt");
    std::fs::write(&kept, "still here").unwrap();
    stop_through_daemon(&server, id).await;

    let reply = client
        .call::<ResumeDetached>(&ResumeDetachedRequest { id })
        .await;
    assert_eq!(reply, Errorable::Ok(ResumeDetachedResponse::Resumed));
    let record = read_record(&server, id).await;
    assert_eq!(
        (record.id, record.name.as_deref()),
        (id, Some("detached-resume"))
    );
    assert_eq!(record.state().unwrap(), RecordState::Running);
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), "still here");
    let events = event_types(&server, id).await;
    assert_eq!(
        events[events.len() - 2..],
        [BoxEventType::Resumed, BoxEventType::Started],
        "{events:?}"
    );

    let reply = client
        .call::<ResumeDetached>(&ResumeDetachedRequest { id })
        .await;
    assert_eq!(reply, Errorable::Ok(ResumeDetachedResponse::AlreadyRunning));
    assert_eq!(
        event_types(&server, id).await,
        events,
        "a no-op records nothing"
    );
    attach_and_echo(&mut client, id)
        .await
        .expect("the resumed box's shell answers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_detached_refuses_non_pty_box_keeps_state() {
    use boxes::core::record::RecordState;
    use minimald_rpc::{Errorable, ResumeDetached, ResumeDetachedRequest, ResumeDetachedResponse};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("no-pty-detached"),
        "/uwu",
        Some(resume_spec(false)),
    )
    .await;
    let ending = stop_through_daemon(&server, id).await;

    let reply = client
        .call::<ResumeDetached>(&ResumeDetachedRequest { id })
        .await;
    let Errorable::Ok(ResumeDetachedResponse::Refused(refusal)) = reply else {
        panic!("the detached resume was not refused: {reply:?}");
    };
    assert_eq!(refusal.exit_code, 2);
    assert!(
        refusal.message.contains("runs without a terminal"),
        "{refusal:?}"
    );
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Stopped(ending)
    );
    assert!(
        !event_types(&server, id)
            .await
            .contains(&boxes::events::BoxEventType::Resumed),
        "a refused resume records no resumed event"
    );
}

#[test]
fn detached_resume_failure_names_the_detached_retry() {
    use super::AttachError;
    let id = BoxId::parse_str("0199f000-0000-7000-8000-000000000001").unwrap();
    for (error, text) in [
        (
            AttachError::BoxBusy,
            format!("The box is busy. Run `min box resume --detach {id}` again in a moment."),
        ),
        (
            AttachError::BoxPending,
            format!(
                "The box has not finished starting, so it cannot resume yet. \
                 Run `min box resume --detach {id}` again once it has started."
            ),
        ),
        (
            AttachError::WorkspaceUploadInFlight,
            format!(
                "An upload into the box's workspace is still in progress. \
                 Run `min box resume --detach {id}` again once it completes."
            ),
        ),
        (
            AttachError::LoadoutFailed(std::io::Error::other("bare")),
            "bare".to_string(),
        ),
    ] {
        assert_eq!(super::detached_resume_failure(&error, &id), text);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_detached_start_failure_restores_the_box() {
    use boxes::core::record::RecordState;
    use minimald_rpc::{Errorable, ResumeDetached, ResumeDetachedRequest};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("detached-fails"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    let ending = stop_through_daemon(&server, id).await;
    let before = event_types(&server, id).await;

    crate::box_actor::restart_launch_seam::fail_next(id);
    let reply = client
        .call::<ResumeDetached>(&ResumeDetachedRequest { id })
        .await;
    let Errorable::Err { error } = reply else {
        panic!("the detached resume did not fail: {reply:?}");
    };
    assert!(error.contains("the test failed this launch"), "{error}");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Stopped(ending)
    );
    assert_eq!(
        event_types(&server, id).await,
        before,
        "a failed start records no event"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_refuses_box_not_until_stopped_keeps_state() {
    use boxes::core::record::RecordState;
    use minimald_rpc::{
        Errorable, RestartBox, RestartBoxRequest, RestartBoxResponse, RestartRefusalKind,
    };

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("until-complete"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    launch_host_for(&server, id).await;
    let mut spec = resume_spec(true);
    spec["v"] = 99.into();
    rewrite_spec(&server, id, &spec).await;
    let before = event_types(&server, id).await;

    let reply = client.call::<RestartBox>(&RestartBoxRequest { id }).await;
    let Errorable::Ok(RestartBoxResponse::Refused(refusal)) = reply else {
        panic!("the restart was not refused: {reply:?}");
    };
    assert_eq!(refusal.kind, RestartRefusalKind::Lifetime);
    assert_eq!(refusal.exit_code, 2);
    for words in [
        "Session `until-complete` cannot restart.",
        "It stays running.",
        "`[box] lifetime` is `until_stopped`",
    ] {
        assert!(
            refusal.message.contains(words),
            "{words:?} not in {refusal}"
        );
    }
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running,
        "a refused restart leaves a running box running"
    );
    assert_eq!(
        event_types(&server, id).await,
        before,
        "a refused restart records no event"
    );

    rewrite_spec(&server, id, &resume_spec(true)).await;
    let ending = stop_through_daemon(&server, id).await;
    let before = event_types(&server, id).await;
    let refusal = restart_refusal(&server, id).await;
    assert_eq!(
        (refusal.kind, refusal.exit_code),
        (RestartRefusalKind::Lifetime, 2)
    );
    assert!(refusal.message.contains("It stays stopped."), "{refusal}");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Stopped(ending)
    );
    assert_eq!(event_types(&server, id).await, before);

    let bare = create_session_with_spec(&mut client, Some("bare"), "/bare", None).await;
    let refusal = restart_refusal(&server, bare).await;
    assert_eq!(refusal.kind, RestartRefusalKind::Lifetime);
    assert_eq!(
        read_record(&server, bare).await.state().unwrap(),
        RecordState::Running
    );
}

/// A refused restart of a stopped box ends its actor, and the answer comes once the manager has
/// evicted it: a restart sent right after the answer reaches a fresh actor and is refused again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_restart_of_a_stopped_box_answers_after_the_eviction() {
    use minimald_rpc::RestartRefusalKind;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("restart-evicted"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    stop_through_daemon(&server, id).await;
    let manager = server.state.box_manager().await;
    let before = manager.running_count().await;

    for _ in 0..2 {
        let refusal = match restart_box_in(&server, id).await {
            Err(super::RestartError::Refused(refusal)) => refusal,
            other => panic!("the restart was not refused: {other:?}"),
        };
        assert_eq!(refusal.kind, RestartRefusalKind::Lifetime);
        assert_eq!(
            manager.running_count().await,
            before,
            "the restart was answered before its actor was evicted"
        );
    }
}

/// A refused detached resume of a stopped box ends its actor, and the answer comes once the manager
/// has evicted it: a resume sent right after the answer reaches a fresh actor and is refused again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_detached_resume_of_a_stopped_box_answers_after_the_eviction() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("resume-evicted"),
        "/uwu",
        Some(resume_spec(false)),
    )
    .await;
    stop_through_daemon(&server, id).await;
    let manager = server.state.box_manager().await;
    let before = manager.running_count().await;

    // Asked of the manager with no connection in between, as the restart above is: a reply that
    // crosses a connection arrives after the eviction either way.
    for _ in 0..2 {
        match manager.resume_detached(id).await {
            Err(super::AttachError::ResumeRefused(error, _)) => assert!(
                error.to_string().contains("runs without a terminal"),
                "{error}"
            ),
            other => panic!("the detached resume was not refused: {other:?}"),
        }
        assert_eq!(
            manager.running_count().await,
            before,
            "the resume was answered before its actor was evicted"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_refuses_stored_spec_its_root_excludes_keeps_state() {
    use boxes::core::record::RecordState;
    use minimald_rpc::RestartRefusalKind;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("restart-root"),
        "/uwu",
        Some(until_stopped_spec(true)),
    )
    .await;
    let ending = stop_through_daemon(&server, id).await;
    let record_path = record_dir(&server, id).await.join("record.json");
    let spec_of_type = |box_type: &str| {
        let mut spec = until_stopped_spec(true);
        spec["box"]["type"] = box_type.into();
        spec
    };

    rewrite_spec(&server, id, &spec_of_type(boxes::TASK_BOX_TYPE)).await;
    let before = std::fs::read(&record_path).unwrap();
    let refusal = restart_refusal(&server, id).await;
    assert_eq!(
        (refusal.kind, refusal.exit_code),
        (RestartRefusalKind::Spec, 3),
        "{refusal}"
    );
    for words in [
        "It stays stopped.",
        "`io.pty_enabled` to `true`",
        "the built-in type `task` allows only `false`",
        "min box rm --force restart-root",
    ] {
        assert!(
            refusal.message.contains(words),
            "{words:?} not in {refusal}"
        );
    }
    assert_eq!(std::fs::read(&record_path).unwrap(), before);

    rewrite_spec(&server, id, &spec_of_type("ci")).await;
    let refusal = restart_refusal(&server, id).await;
    assert_eq!(
        (refusal.kind, refusal.exit_code),
        (RestartRefusalKind::Spec, 3),
        "{refusal}"
    );
    for words in [
        "It stays stopped.",
        "`box.type` to `ci`, but they do not name",
        "the built-in type that `ci` extends",
    ] {
        assert!(
            refusal.message.contains(words),
            "{words:?} not in {refusal}"
        );
    }
    assert_eq!(std::fs::read(&record_path).unwrap(), before);
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Stopped(ending)
    );

    rewrite_spec(&server, id, &until_stopped_spec(true)).await;
    assert!(
        !restart_box_in(&server, id)
            .await
            .expect("a stored spec the create accepted restarts"),
        "the box was stopped"
    );
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );
}

fn project_type_spec(box_type: &str, root: &str, pty_enabled: bool) -> serde_json_lenient::Value {
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.lifetime = mfile::spec::Lifetime::UntilStopped;
    spec.pty_enabled = pty_enabled;
    spec.box_type = box_type.to_string();
    spec.type_root = Some(root.to_string());
    serde_json_lenient::to_value(&spec).expect("a spec serializes")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_typed_boxes_launch_resume_and_restart_from_stored_spec() {
    use boxes::core::record::RecordState;
    use minimald_rpc::RestartRefusalKind;

    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let net = create_session_with_spec(
        &mut client,
        Some("netsess-box"),
        "/uwu",
        Some(project_type_spec("netsess", "session", true)),
    )
    .await;
    assert_eq!(
        read_record(&server, net).await.box_type.as_deref(),
        Some("netsess")
    );
    let stored = std::fs::read(record_dir(&server, net).await.join("spec.json")).unwrap();
    let read = crate::box_runtime::stored_spec(&stored).expect("the daemon reads the stored spec");
    assert_eq!(
        (read.box_type.as_str(), read.type_root.as_deref()),
        ("netsess", Some("session"))
    );
    launch_host_for(&server, net).await;
    stop_through_daemon(&server, net).await;
    attach_and_echo(&mut client, net)
        .await
        .expect("an attach to a stopped netsess box resumes it");
    assert_eq!(
        read_record(&server, net).await.state().unwrap(),
        RecordState::Running
    );
    assert!(
        restart_box_in(&server, net)
            .await
            .expect("a running netsess box restarts"),
        "the box was running"
    );
    let record = read_record(&server, net).await;
    assert_eq!(record.state().unwrap(), RecordState::Running);
    assert_eq!(record.box_type.as_deref(), Some("netsess"));

    let ci = create_session_with_spec(
        &mut client,
        Some("ci-box"),
        "/ci",
        Some(project_type_spec("ci", "task", false)),
    )
    .await;
    assert_eq!(
        read_record(&server, ci).await.box_type.as_deref(),
        Some("ci")
    );
    launch_host_for(&server, ci).await;
    assert!(
        restart_box_in(&server, ci)
            .await
            .expect("a running ci box restarts"),
        "the box was running"
    );
    stop_through_daemon(&server, ci).await;
    assert!(
        !restart_box_in(&server, ci)
            .await
            .expect("a stopped ci box restarts"),
        "the box was stopped"
    );
    assert_eq!(
        read_record(&server, ci).await.state().unwrap(),
        RecordState::Running
    );

    let ending = stop_through_daemon(&server, ci).await;
    rewrite_spec(&server, ci, &project_type_spec("ci", "task", true)).await;
    let refusal = restart_refusal(&server, ci).await;
    assert_eq!(
        (refusal.kind, refusal.exit_code),
        (RestartRefusalKind::Spec, 3),
        "{refusal}"
    );
    for words in [
        "`io.pty_enabled` to `true`",
        "type `ci`, which extends the built-in type `task`",
    ] {
        assert!(
            refusal.message.contains(words),
            "{words:?} not in {refusal}"
        );
    }
    assert_eq!(
        read_record(&server, ci).await.state().unwrap(),
        RecordState::Stopped(ending)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_takes_resume_refusals_before_it_stops_anything() {
    use boxes::core::record::RecordState;
    use minimald_rpc::RestartRefusalKind;

    let server = TestServer::new().await;
    let mut client = server.connect().await;

    // A create and a launch refuse a held name, so the first box takes it in its record after both
    // run.
    let first = create_session_with_spec(
        &mut client,
        Some("pair-first"),
        "/a/x",
        Some(until_stopped_spec(false)),
    )
    .await;
    launch_host_for(&server, first).await;
    let holder = create_session_with_spec(
        &mut client,
        Some("pair"),
        "/b/y",
        Some(until_stopped_spec(false)),
    )
    .await;
    rewrite_record(&server, first, |record| {
        record.name = Some("pair".to_string());
    })
    .await;
    let mut spec = until_stopped_spec(false);
    spec["v"] = 99.into();
    rewrite_spec(&server, first, &spec).await;
    let before = event_types(&server, first).await;
    let refusal = restart_refusal(&server, first).await;
    assert_eq!(
        (refusal.kind, refusal.exit_code),
        (RestartRefusalKind::Name, 2),
        "{refusal}"
    );
    for words in [
        "It stays running.",
        "The running session `pair` holds the name `pair`.",
        &format!("min box rename {holder} <new-name>"),
    ] {
        assert!(
            refusal.message.contains(words),
            "{words:?} not in {refusal}"
        );
    }
    assert_eq!(
        read_record(&server, first).await.state().unwrap(),
        RecordState::Running,
        "a refused restart stops nothing"
    );
    assert_eq!(event_types(&server, first).await, before);

    let alone = create_session_with_spec(
        &mut client,
        Some("alone"),
        "/c/alone",
        Some(until_stopped_spec(false)),
    )
    .await;
    launch_host_for(&server, alone).await;
    let mut spec = until_stopped_spec(false);
    spec["v"] = 99.into();
    rewrite_spec(&server, alone, &spec).await;
    let before = event_types(&server, alone).await;
    let refusal = restart_refusal(&server, alone).await;
    assert_eq!(
        (refusal.kind, refusal.exit_code),
        (RestartRefusalKind::Spec, 3),
        "{refusal}"
    );
    for words in [
        "It stays running.",
        "version 99",
        "min box rm --force alone",
    ] {
        assert!(
            refusal.message.contains(words),
            "{words:?} not in {refusal}"
        );
    }
    assert_eq!(
        read_record(&server, alone).await.state().unwrap(),
        RecordState::Running,
        "a refused restart stops nothing"
    );
    assert_eq!(event_types(&server, alone).await, before);

    rewrite_spec(&server, alone, &until_stopped_spec(false)).await;
    assert!(
        restart_box_in(&server, alone)
            .await
            .expect("a box with no terminal restarts")
    );
    assert_eq!(
        read_record(&server, alone).await.state().unwrap(),
        RecordState::Running
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_start_failure_leaves_box_stopped_with_its_stop_recorded() {
    use boxes::core::record::RecordState;
    use boxes::events::BoxEventType;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("start-fails"),
        "/uwu",
        Some(until_stopped_spec(false)),
    )
    .await;
    rewrite_record(&server, id, |record| record.hooks_enabled = false).await;
    launch_host_for(&server, id).await;
    let before = event_types(&server, id).await;

    crate::box_actor::restart_launch_seam::fail_next(id);
    let error = match restart_box_in(&server, id).await {
        Err(super::RestartError::Failed(error)) => error,
        other => panic!("the restart did not fail: {other:?}"),
    };
    let text = error.to_string();
    assert!(
        text.contains("Session `start-fails` did not start again. It is stopped now."),
        "{text}"
    );
    assert!(text.contains("the test failed this launch"), "{text}");

    let record = read_record(&server, id).await;
    let RecordState::Stopped(_) = record.state().unwrap() else {
        panic!("a failed start leaves the box stopped: {record:?}");
    };
    assert!(
        !record.hooks_enabled,
        "a failed start makes no other change to the record"
    );
    let events = event_kinds(&server, id).await;
    let added: Vec<_> = events[before.len()..].iter().map(|e| e.kind).collect();
    assert_eq!(added, [BoxEventType::Exited], "{added:?}");
    assert_eq!(events[before.len()].data["reason"], "stopped");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let restarted = loop {
        match restart_box_in(&server, id).await {
            Err(super::RestartError::Failed(error))
                if error
                    .to_string()
                    .contains("ended before its restart finished")
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            other => break other,
        }
    };
    assert!(!restarted.expect("the next restart starts the box"));
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        RecordState::Running
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_runs_only_resume_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let activated = dir.path().join("activated");
    let detached = dir.path().join("detached");
    let destroyed = dir.path().join("destroyed");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = until_stopped_box_with_hook(
        &mut client,
        "restart-hooks",
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline(format!("echo ran >> {}", activated.display()))),
            on_detach: Some(inline(format!("echo ran >> {}", detached.display()))),
            on_destroy: Some(inline(format!("echo ran >> {}", destroyed.display()))),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(std::fs::read_to_string(&activated).unwrap(), "ran\n");

    restart_box_in(&server, id)
        .await
        .expect("the until_stopped box restarts");
    assert_eq!(
        std::fs::read_to_string(&activated).unwrap(),
        "ran\n",
        "on_activate ran again on a restart without hooks_on_resume"
    );
    assert!(!detached.exists(), "on_detach ran on a restart");
    assert!(!destroyed.exists(), "on_destroy ran on a restart");

    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.lifetime = mfile::spec::Lifetime::UntilStopped;
    spec.hooks_on_resume = true;
    let spec = serde_json_lenient::to_value(&spec).expect("a spec serializes");
    rewrite_spec(&server, id, &spec).await;
    restart_box_in(&server, id)
        .await
        .expect("the until_stopped box restarts");
    assert_eq!(
        std::fs::read_to_string(&activated).unwrap(),
        "ran\nran\n",
        "on_activate did not run again on a restart with hooks_on_resume"
    );
    assert!(!detached.exists(), "on_detach ran on a restart");
    assert!(!destroyed.exists(), "on_destroy ran on a restart");
    assert_eq!(
        read_record(&server, id).await.state().unwrap(),
        boxes::core::record::RecordState::Running
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_records_exited_then_started_only() {
    use boxes::events::BoxEventType;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("restart-events"),
        "/uwu",
        Some(until_stopped_spec(true)),
    )
    .await;
    launch_host_for(&server, id).await;
    let before = event_kinds(&server, id).await.len();

    restart_box_in(&server, id)
        .await
        .expect("the running box restarts");
    let events = event_kinds(&server, id).await;
    let added: Vec<_> = events[before..].iter().map(|e| e.kind).collect();
    assert_eq!(
        added,
        [BoxEventType::Exited, BoxEventType::Started],
        "{added:?}"
    );
    assert_eq!(events[before].data["reason"], "stopped");
    assert_eq!(events[before + 1].box_id, id);

    stop_through_daemon(&server, id).await;
    let before = event_kinds(&server, id).await.len();
    restart_box_in(&server, id)
        .await
        .expect("the stopped box restarts");
    let added: Vec<_> = event_kinds(&server, id).await[before..]
        .iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(added, [BoxEventType::Started], "{added:?}");
}

/// The end of a box writes its `exited` event after its record, so a test that saw the record
/// waits here for the event.
async fn event_kinds_once(
    server: &TestServer,
    id: BoxId,
    want: usize,
) -> Vec<boxes::events::BoxEventType> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let kinds: Vec<_> = event_kinds(server, id)
            .await
            .iter()
            .map(|e| e.kind)
            .collect();
        if kinds.len() >= want || tokio::time::Instant::now() >= deadline {
            return kinds;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn created_task_box_records_started() {
    use boxes::events::BoxEventType;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_task_box(&mut client, &["/bin/sh", "-c", "exit 0"]).await;

    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &task_box_run_request(),
            b"",
        ),
    )
    .await
    .expect("the run ends when the entrypoint returns")
    .expect("the daemon takes the run");
    assert_eq!(outcome.exit_status, Some(0), "{outcome:?}");
    let manager = server.state.box_manager().await;
    record_once_exited(&manager, id).await;

    let kinds = event_kinds_once(&server, id, 3).await;
    assert_eq!(
        kinds,
        [
            BoxEventType::Created,
            BoxEventType::Started,
            BoxEventType::Exited
        ],
        "{kinds:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn created_session_box_records_started() {
    use boxes::events::BoxEventType;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("started-session"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    attach_and_echo(&mut client, id)
        .await
        .expect("the attach starts the shell");

    let kinds = event_kinds_once(&server, id, 2).await;
    assert_eq!(
        kinds,
        [BoxEventType::Created, BoxEventType::Started],
        "{kinds:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resumed_session_box_records_started() {
    use boxes::events::BoxEventType;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("resumed-session"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    attach_and_echo(&mut client, id)
        .await
        .expect("the attach starts the shell");
    stop_through_daemon(&server, id).await;
    let before = event_kinds(&server, id).await.len();

    attach_and_echo(&mut client, id)
        .await
        .expect("an attach to a stopped PTY box resumes it");
    let kinds = event_kinds_once(&server, id, before + 2).await;
    assert_eq!(
        kinds[before..],
        [BoxEventType::Resumed, BoxEventType::Started],
        "{kinds:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reattached_running_box_records_started_once() {
    use boxes::events::BoxEventType;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_until_stopped_box(&mut client).await;

    let mut channel = client.open_shell(id).await;
    await_echo(&mut channel).await;
    keep_exit(&mut channel).await;

    let mut channel = client.open_shell(id).await;
    await_echo(&mut channel).await;
    let kinds: Vec<_> = event_kinds(&server, id)
        .await
        .iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(
        kinds,
        [BoxEventType::Created, BoxEventType::Started],
        "a second attach to a running box writes no second started: {kinds:?}"
    );

    keep_exit(&mut channel).await;
    let manager = server.state.box_manager().await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves");
    let host = handle
        .ensure_host("tester".to_string())
        .await
        .expect("an exec launches a host in the running box");
    assert!(host.is_alive());
    let kinds: Vec<_> = event_kinds(&server, id)
        .await
        .iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(
        kinds,
        [BoxEventType::Created, BoxEventType::Started],
        "an exec after the shell returned writes no second started: {kinds:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resumed_session_box_records_started_when_attach_wedges() {
    use boxes::events::BoxEventType;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = create_session_with_spec(
        &mut client,
        Some("resumed-wedged"),
        "/uwu",
        Some(resume_spec(true)),
    )
    .await;
    attach_and_echo(&mut client, id)
        .await
        .expect("the attach starts the shell");
    stop_through_daemon(&server, id).await;
    let before = event_kinds(&server, id).await.len();

    super::mint_attach_seam::seed(id, super::mint_attach_seam::Failure::HostWedged);
    let mut channel = client.open_shell(id).await;
    let refusal = collect_to_close(&mut channel).await;
    assert!(
        refusal.contains("the session is busy; run the attach again in a moment"),
        "the wedged host reads as busy, got: {refusal:?}"
    );
    let kinds = event_kinds_once(&server, id, before + 2).await;
    assert_eq!(
        kinds[before..],
        [BoxEventType::Resumed, BoxEventType::Started],
        "{kinds:?}"
    );
}

/// An argv until_stopped box with a host-side row and `hooks_on_resume` cannot start its
/// entrypoint behind the shell its `on_activate` hooks run in, so its restart fails after the stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_argv_box_behind_hook_shell_with_host_row_fails_stopped() {
    use boxes::core::record::RecordState;
    use boxes::events::BoxEventType;

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = until_stopped_box_with_hook(
        &mut client,
        "argv-behind-hooks",
        boxes::wire::primitives::WireLifecycleHook {
            on_activate: Some(inline("true".to_string())),
            ..Default::default()
        },
    )
    .await;
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.lifetime = mfile::spec::Lifetime::UntilStopped;
    spec.hooks_on_resume = true;
    spec.entrypoint =
        mfile::spec::Entrypoint::Exec(vec!["/bin/sleep".to_string(), "600".to_string()]);
    let spec = serde_json_lenient::to_value(&spec).expect("a spec serializes");
    rewrite_spec(&server, id, &spec).await;
    rewrite_record(&server, id, |record| {
        record.box_addresses = Some(boxes::BoxAddresses {
            switch_address: std::net::Ipv4Addr::new(100, 64, 128, 31),
            loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 31),
        });
    })
    .await;
    let before = event_kinds(&server, id).await.len();

    match restart_box_in(&server, id).await {
        Err(super::RestartError::Failed(error)) => {
            let text = error.to_string();
            assert!(
                text.contains(
                    "Session `argv-behind-hooks` did not start again. It is stopped now. \
                     The box has its own network address. \
                     Its command must replace the shell that ran the project's activate hooks. \
                     A restart cannot keep the address when that shell ends, \
                     so the command did not start."
                ),
                "{text}"
            );
            assert!(
                !text.contains(super::ENTRYPOINT_BEHIND_HOOK_SHELL),
                "a restart does not print the task-run text: {text}"
            );
            assert!(!text.contains("session spawn:"), "{text}");
        }
        other => panic!("the restart did not fail: {other:?}"),
    }

    let record = read_record(&server, id).await;
    let RecordState::Stopped(_) = record.state().unwrap() else {
        panic!("a failed start leaves the box stopped: {record:?}");
    };
    let events = event_kinds(&server, id).await;
    let added: Vec<_> = events[before..].iter().map(|e| e.kind).collect();
    assert_eq!(added, [BoxEventType::Exited], "{added:?}");
    assert_eq!(events[before].data["reason"], "stopped");
}

#[test]
fn a_scaffold_over_a_link_out_of_the_workspace_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("ws");
    std::fs::create_dir(&workspace).unwrap();
    let outside = dir.path().join("outside.toml");
    std::fs::write(&outside, "# outside\n").unwrap();
    let link = workspace.join(mfile::MFILE_NAME);
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    let err = super::setup::write_default_mfile(
        &workspace,
        &link,
        "[defaults.session]\npackages = [\"base\", \"vim\"]\n".to_string(),
    )
    .unwrap_err();

    // Where every link is refused (off Linux, or a kernel without
    // `openat2`) the refusal says only that it is a link.
    assert!(
        err.contains("leads outside its workspace") || err.contains("cannot follow a link here"),
        "error: {err}"
    );
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "# outside\n");
    assert_eq!(std::fs::read_link(&link).unwrap(), outside);
}

#[test]
fn a_daemon_side_task_runs_in_the_box_leaf() {
    use sandbox::config::Verdict;

    let tree = tempfile::tempdir().unwrap();
    let root = tree.path();
    assert_eq!(super::setup::box_task_leaf(root, "sealed"), None);

    let deny_dir = sandbox::classifier::box_leaf(root, "sealed", Verdict::Deny);
    std::fs::create_dir_all(&deny_dir).unwrap();
    let allow_dir = sandbox::classifier::box_leaf(root, "open", Verdict::Allow);
    std::fs::create_dir_all(&allow_dir).unwrap();

    let sealed = super::setup::box_task_leaf(root, "sealed").expect("the deny-all box's leaf");
    assert_eq!(sealed.dir(), deny_dir);
    assert!(sealed.is_deny());
    let open = super::setup::box_task_leaf(root, "open").expect("the allowed box's leaf");
    assert_eq!(open.dir(), allow_dir);
    assert!(!open.is_deny());
}
