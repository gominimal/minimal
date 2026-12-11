//! Integration tests for the `min` CLI commands against an in-process minimald `TestServer`.

// rustc's default query depth (128) overflows computing the layout of the in-process daemon's
// deep async bodies (`queries overflow the depth limit!`).
#![recursion_limit = "256"]
mod common;

use boxes::SessionId;
use common::setup;
use minimal::*;
use minimald_rpc::{ListSessionsResponse, ResourcePool};

use minimald::test_harness::unwrap_ready;

use serde_json_lenient::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

// --- version ---

#[tokio::test]
async fn version_succeeds_with_daemon_running() {
    let (_daemon, args) = setup().await;
    cmd_version(&args, &mut std::io::stdout()).await.unwrap();
}

#[tokio::test]
async fn version_succeeds_without_daemon() {
    let args = GlobalArgs {
        repo_dir: None,
        minimal_dir: Some(std::path::PathBuf::from("/nonexistent")),
        config_dir: None,
        provider: None,
        no_input: false,
        vm: None,
        verbose: false,
    };
    cmd_version(&args, &mut std::io::stdout()).await.unwrap();
}

/// A writer whose reader has gone away, as `min version | head -1` leaves
/// stdout once `head` exits.
struct ClosedPipe;

impl std::io::Write for ClosedPipe {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn version_reports_broken_pipe_when_output_is_closed() {
    let args = GlobalArgs {
        repo_dir: None,
        minimal_dir: Some(std::path::PathBuf::from("/nonexistent")),
        config_dir: None,
        provider: None,
        no_input: false,
        vm: None,
        verbose: false,
    };
    let err = cmd_version(&args, &mut ClosedPipe).await.unwrap_err();
    assert!(err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
    }));
}

// --- finalize-install ---

/// With stdout piped, `min finalize-install --show --json` delivers the whole report before it
/// exits 1 on a host with an item not done. `std::process::exit` flushes nothing, so the buffered
/// report must be flushed first. Here a state dir with no daemon leaves the names item waiting.
#[tokio::test]
async fn finalize_install_show_json_reaches_a_piped_reader_before_exit() {
    let state = tempfile::TempDir::new().unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), state.path().as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .args(["--no-input", "finalize-install", "--show", "--json"])
        .output()
        .await
        .expect("the min binary should be invocable");
    assert_eq!(
        out.status.code(),
        Some(1),
        "an unfinished host exits 1: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report: Value = serde_json_lenient::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("the whole report reaches a piped stdout ({e}): {stdout:?}"));
    assert_eq!(report["schema"], "min/v1/finalize-install");
    assert_eq!(report["finished"], false);
    let names = report["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "names")
        .expect("the names item is in every host's report");
    assert_eq!(names["state"], "waiting", "{stdout}");
}

/// The names item's cause is the held answerer port the daemon's status verb reports, not the
/// no-daemon text a fallback listing with no control socket collapses to. The fallback listing
/// pairs the daemon with the control socket beside its ssh socket on either backend, so the read
/// works against a native minimald as well as a VM host daemon.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn finalize_install_names_item_names_the_held_port_a_reachable_daemon_reports() {
    let (daemon, args) = common::setup().await;
    let sock = minimal_client::resolve_socket_path(args.minimal_dir.as_deref(), false).unwrap();
    let status = minimald_rpc::BoxControlReply::Status(minimald_rpc::AnswererStatusReply {
        answerer: minimald_rpc::ZoneAnswererStatus::PortHeldNoChannel { port: 7_656 },
        proxy_down: None,
    });
    answering_control_sock(
        &sock.parent().unwrap().join("control.sock"),
        serde_json_lenient::to_string(&status).unwrap(),
    );
    let out = run_min(&args, &["finalize-install", "--show", "--json"]).await;
    assert_eq!(
        out.status.code(),
        Some(1),
        "an unfinished host exits 1: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report: Value = serde_json_lenient::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("the whole report reaches a piped stdout ({e}): {stdout:?}"));
    let names = report["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "names")
        .expect("the names item is in every host's report");
    assert_eq!(names["state"], "waiting", "{stdout}");
    let cause = names["cause"].as_str().unwrap_or_default();
    assert!(
        cause.contains("another program holds 127.0.0.1:7656"),
        "the cause names the held port the daemon reported, not the \
         no-daemon text: {cause}"
    );
    assert!(
        !cause.contains("no daemon is reachable"),
        "a reachable daemon's report is not the no-daemon cause: {cause}"
    );
    drop(daemon);
}

/// A daemon that accepts and never answers must not hang `--show`: the
/// installer probes `min finalize-install --show --script` from a shell
/// with no timeout of its own. The names item's daemon read is one bounded
/// attempt, after which the item is `waiting`.
#[tokio::test]
async fn finalize_install_show_returns_within_its_deadline_on_a_wedged_daemon() {
    let state = tempfile::TempDir::new().unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();
    let sock = minimal_client::resolve_socket_path(Some(state.path()), false).unwrap();
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let wedged = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        }
    });
    let started = std::time::Instant::now();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), state.path().as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .args(["--no-input", "finalize-install", "--show", "--json"])
        .output()
        .await
        .expect("the min binary should be invocable");
    let elapsed = started.elapsed();
    wedged.abort();
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "the daemon read is bounded (took {elapsed:?}): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report: Value = serde_json_lenient::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("the report is printed ({e}): {stdout:?}"));
    let names = report["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "names")
        .expect("the names item is in every host's report");
    assert_eq!(names["state"], "waiting", "{stdout}");
}

// --- ls ---

#[test]
fn ls_shows_shared_resource_pool() {
    let resp = ListSessionsResponse {
        box_networks: Default::default(),
        daemon_version: None,
        daemon_epoch: None,
        hostname_routing_unavailable: None,
        hostname_proxy_port: None,
        zone_answerer_port: None,
        answerer_bound: false,
        resource_pool: Some(ResourcePool {
            cpu_cores: 8,
            memory_bytes: 16 * 1024 * 1024 * 1024,
        }),
        sessions: vec![minimald_rpc::ListSessionsEntry {
            id: SessionId::nil(),
            name: None,
            project_path: Some(paths::HostAbsPath::try_new("/p").unwrap()),
            status: boxes::BoxState::Active,
            git: None,
            host_ip_enforcement: None,
            shared_port_collisions: Vec::new(),
            attrs: None,
        }],
    };
    let mut out = Vec::new();

    format_ls(&mut out, &resp, None, None).unwrap();

    let text = String::from_utf8(out).unwrap();
    assert!(
        text.starts_with("RESOURCE POOL:  8 CPU cores · 16 GiB memory · shared by 1 session\n\n")
    );
}

/// A box that yields a declared port at a shared address gets one `warning:` line per port naming
/// the box (by id when it has no name), the port and the holder. A box that yields nothing gets
/// none. `--json` carries the rows under the entry's `shared_port_collisions` key, present only
/// on the entry that yields.
#[test]
fn ls_reports_yielded_shared_address_ports() {
    let entry = |name: Option<&str>, n: u64, collisions| minimald_rpc::ListSessionsEntry {
        id: SessionId::parse_str(&format!("00000000-0000-0000-0000-{n:012}")).unwrap(),
        name: name.map(str::to_string),
        project_path: Some(paths::HostAbsPath::try_new("/work/proj").unwrap()),
        status: boxes::BoxState::Active,
        git: None,
        host_ip_enforcement: None,
        shared_port_collisions: collisions,
        attrs: None,
    };
    let held = |port| minimald_rpc::SharedPortCollision {
        port,
        held_by: "first.min.internal".to_string(),
    };
    let resp = ListSessionsResponse {
        box_networks: Default::default(),
        daemon_version: None,
        daemon_epoch: None,
        hostname_routing_unavailable: None,
        hostname_proxy_port: None,
        zone_answerer_port: None,
        answerer_bound: false,
        resource_pool: None,
        sessions: vec![
            entry(Some("first"), 1, Vec::new()),
            entry(Some("second"), 2, vec![held(8080), held(9090)]),
            entry(None, 3, vec![held(8080)]),
        ],
    };
    let listings = vec![VmListing {
        vm: "default".to_string(),
        resp: resp.clone(),
        control_sock: None,
        running: true,
    }];

    assert_eq!(
        shared_port_collision_lines(&listings),
        vec![
            "warning: second: port 8080 is held by first.min.internal; not forwarded",
            "warning: second: port 9090 is held by first.min.internal; not forwarded",
            "warning: 00000000-0000-0000-0000-000000000003: port 8080 is held by \
             first.min.internal; not forwarded",
        ]
    );
}

/// `min ls` with no box prints the host rows, then the empty listing's
/// line, as `min box list --all` does.
#[tokio::test]
async fn ls_empty() {
    let (_daemon, args) = setup().await;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    ls_on(
        &args,
        &LsArgs {
            json: false,
            output: None,
        },
        &mut out,
        &mut err,
    )
    .await
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.ends_with("No boxes on this machine.\n"), "{text}");
    assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
}

/// `min ls --json` with no box is the empty `min/v1/box` array, and
/// nothing else.
#[tokio::test]
async fn ls_json_empty() {
    let (_daemon, args) = setup().await;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    ls_on(
        &args,
        &LsArgs {
            json: true,
            output: None,
        },
        &mut out,
        &mut err,
    )
    .await
    .unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "[]\n");
}

/// `min ls --json` and `min ls -o json` write the boxes as the
/// `min/v1/box` objects `min box list --all -o json` writes.
#[tokio::test]
async fn ls_json_with_sessions() {
    let (daemon, args) = setup().await;
    let id1 = create_session(&daemon, "json-1").await;
    let id2 = create_session(&daemon, "json-2").await;

    for ls_args in [
        LsArgs {
            json: true,
            output: None,
        },
        LsArgs {
            json: false,
            output: Some(BoxListOutputFormat::Json),
        },
    ] {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        ls_on(&args, &ls_args, &mut out, &mut err).await.unwrap();
        let parsed: Value = serde_json_lenient::from_slice(&out).expect("one JSON array");
        let boxes = parsed.as_array().expect("an array of box objects");
        assert_eq!(boxes.len(), 2, "{parsed}");
        assert!(boxes.iter().all(|object| object["schema"] == "min/v1/box"));
        let ids: Vec<&str> = boxes
            .iter()
            .map(|object| object["id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&id1.to_string().as_str()));
        assert!(ids.contains(&id2.to_string().as_str()));
    }
}

// --- activate + ls ---

/// `min -C <project> session start --detach --name <name>` with `overrides`.
async fn start_session(
    global: &GlobalArgs,
    project: &std::path::Path,
    name: &str,
    overrides: StartOverrideArgs,
) -> anyhow::Result<()> {
    let global = GlobalArgs {
        repo_dir: Some(project.to_path_buf()),
        ..global.clone()
    };
    cmd_session_start(
        &global,
        SessionStartArgs {
            entry: None,
            name: Some(name.to_string()),
            detach: true,
            overrides,
        },
    )
    .await
}

fn no_net() -> StartOverrideArgs {
    StartOverrideArgs {
        network: Some(CliNetworkMode::NoNet),
        ..StartOverrideArgs::default()
    }
}

#[tokio::test]
async fn activate_creates_session() {
    let (daemon, args) = setup().await;

    // minimal.toml avoids the missing-mfile prompt. The `.git` dir marks a VCS root, which skips the
    // non-VCS upload confirmation that blocks on stdin when attached to a TTY.
    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();

    start_session(&args, project.path(), "test-session", no_net())
        .await
        .unwrap();

    let mut client = daemon.server.connect().await;
    use minimald_rpc::ListSessions;
    let resp = client.call::<ListSessions>(&()).await;
    assert_eq!(resp.sessions.len(), 1);
    assert_eq!(resp.sessions[0].name.as_deref(), Some("test-session"));
}

// --- activate uploads project files ---

#[tokio::test]
async fn activate_uploads_project_files() {
    let (daemon, args) = setup().await;

    // The `.git` dir marks a VCS root, which skips the non-VCS upload confirmation that blocks on
    // stdin when attached to a TTY.
    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();
    std::fs::write(project.path().join("hello.txt"), "hello world").unwrap();
    std::fs::create_dir_all(project.path().join("subdir")).unwrap();
    std::fs::write(project.path().join("subdir/nested.txt"), "nested").unwrap();

    start_session(&args, project.path(), "upload-test", no_net())
        .await
        .unwrap();

    // SFTP starts a client at the session's home, so a relative path would name the wrong one of
    // the two exports. The paths here are absolute in the workspace.
    let mut sftp_client = daemon.server.connect().await;
    let sessions = {
        use minimald_rpc::ListSessions;
        let resp = sftp_client.call::<ListSessions>(&()).await;
        resp.sessions
    };
    assert_eq!(sessions.len(), 1);
    let session_id: SessionId = sessions[0].id;

    let sftp = sftp_client.open_sftp(session_id).await;

    let hello = sftp.read("/workbench/hello.txt").await.unwrap();
    assert_eq!(hello, b"hello world");

    let nested = sftp.read("/workbench/subdir/nested.txt").await.unwrap();
    assert_eq!(nested, b"nested");

    let mfile = sftp.read("/workbench/minimal.toml").await.unwrap();
    assert!(mfile.starts_with(b"# test"));
}

/// A dashboard create (`min dash`) whose loadout carries a patch comes up `Active`. The TUI's
/// activate must upload the patches between `ConfigureLoadout` and `FinalizeSession`, or the
/// daemon's finalize gate refuses the session ("patches upload never completed").
#[tokio::test]
async fn dashboard_activate_uploads_loadout_patches() {
    let (daemon, args) = setup().await;

    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();
    let loadout_dir = tempfile::TempDir::new().unwrap();
    let patch_source = loadout_dir.path().join("gitconfig");
    std::fs::write(&patch_source, "[user]\n\tname = dash\n").unwrap();

    let contribution = boxes::wire::request::WireContribution {
        patches: vec![boxes::wire::primitives::WireSessionPatch {
            patch: boxes::wire::primitives::WireResolvedPatch {
                host_path: paths::HostAbsPath::try_new(patch_source.to_str().unwrap()).unwrap(),
                destination: paths::SandboxRelPath::try_new(".gitconfig").unwrap(),
            },
            source: boxes::wire::primitives::WireSource::UserLoadout {
                name: "dev".to_string(),
            },
        }],
        ..Default::default()
    };
    let sock = args
        .minimal_dir
        .as_ref()
        .unwrap()
        .join("providers/local-minimald0/ssh.sock");
    let project_path = paths::HostAbsPath::try_new(project.path().to_str().unwrap()).unwrap();
    let upload_root = project_path.as_utf8_path().to_path_buf();
    let inputs = minimal::loadouts::ActivationInputs {
        contribution,
        hook_scripts: Vec::new(),
        hook_budget: std::time::Duration::from_secs(30),
        user_policy: Default::default(),
        initial_policy: Default::default(),
        compose_options: Default::default(),
        loadout_names: Vec::new(),
        diagnostics: Default::default(),
    };
    let activated = minimal::dash::rpc::activate(
        &sock,
        Some("dash-patched".to_string()),
        project_path,
        upload_root,
        boxes::NetworkMode::NoNet,
        minimal::UploadDecision::Upload,
        inputs,
        minimal::dash::rpc::PickedEntry::default(),
    )
    .await
    .expect("a patch-carrying dashboard create finalizes");

    let mut client = daemon.server.connect().await;
    use minimald_rpc::ListSessions;
    let resp = client.call::<ListSessions>(&()).await;
    assert_eq!(resp.sessions.len(), 1);
    assert_eq!(resp.sessions[0].id, activated.id);
    assert_eq!(resp.sessions[0].name.as_deref(), Some("dash-patched"));
}

/// A workspace upload whose unpack fails on the daemon must surface as an `Err`. The daemon relays
/// the failure on extended-data stream 1 and only then closes the channel, and the client reads
/// to that close.
#[tokio::test]
async fn upload_workspace_files_surfaces_daemon_unpack_error() {
    let (_daemon, args) = setup().await;
    let mut client = connect_daemon(&args).await.unwrap();

    let project = tempfile::TempDir::new().unwrap();
    std::fs::write(project.path().join("hello.txt"), "hello world").unwrap();

    let result = client
        .upload_workspace_files(SessionId::nil(), project.path())
        .await;
    assert!(
        result.is_err(),
        "upload to an unknown session must fail, not report success: {result:?}"
    );
}

// --- attach (smart resolution) ---

/// `min -C <dir> session start` uploads from the `-C/--repo-dir` directory,
/// not the process cwd.
#[tokio::test]
async fn activate_uses_repo_dir_when_no_positional_path() {
    let (daemon, mut global) = setup().await;

    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();
    std::fs::write(project.path().join("hello.txt"), "hello world").unwrap();

    global.repo_dir = Some(project.path().to_path_buf());

    cmd_session_start(
        &global,
        SessionStartArgs {
            entry: None,
            name: Some("repo-dir-test".to_string()),
            detach: true,
            overrides: no_net(),
        },
    )
    .await
    .unwrap();

    let mut client = daemon.server.connect().await;
    use minimald_rpc::ListSessions;
    let resp = client.call::<ListSessions>(&()).await;
    assert_eq!(resp.sessions.len(), 1);
    let session = &resp.sessions[0];

    let project_canon = project.path().canonicalize().unwrap();
    let session_path = session.project_path.as_ref().unwrap();
    assert_eq!(
        session_path.as_str(),
        project_canon.to_str().unwrap(),
        "session project_path should match -C/--repo-dir, not cwd"
    );

    // SFTP's relative paths resolve against the home, not the workspace the upload lands in.
    let sftp = client.open_sftp(session.id).await;
    let hello = sftp.read("/workbench/hello.txt").await.unwrap();
    assert_eq!(hello, b"hello world");
}

// --- dynamic ingress declaration ---

/// `min session start` carries the dynamic ingress stance into the create request's
/// `IngressPolicy`. `--dynamic-ingress allow --dynamic-range 8000-8443` reaches the daemon's record
/// as exactly that mode and range, and the stance alone makes the ingress declaration. A create
/// that set nothing keeps `ingress` `None`, the deny-all default rather than an empty declaration.
/// Read back through `GetSessionPolicy`.
#[tokio::test]
async fn create_carries_dynamic_ingress() {
    let (_daemon, args) = setup().await;

    for (name, dynamic_ingress, dynamic_range) in [
        (
            "dyn-allow",
            Some(boxes::DynamicIngress::Allow),
            Some((8000, 8443)),
        ),
        ("dyn-ask", Some(boxes::DynamicIngress::Ask), None),
        ("dyn-bare", None, None),
    ] {
        let project = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(project.path().join(".git")).unwrap();
        std::fs::write(
            project.path().join("minimal.toml"),
            "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
        )
        .unwrap();
        let overrides = StartOverrideArgs {
            network: Some(CliNetworkMode::OwnIp),
            other: BoxOverrideArgs {
                dynamic_ingress,
                dynamic_range,
                ..BoxOverrideArgs::default()
            },
            ..StartOverrideArgs::default()
        };
        start_session(&args, project.path(), name, overrides)
            .await
            .unwrap_or_else(|error| panic!("activating {name} must succeed: {error:#}"));
    }

    let mut client = connect_daemon(&args).await.unwrap();
    use minimald_rpc::{GetSessionPolicy, GetSessionPolicyRequest};
    for (name, declared) in [
        (
            "dyn-allow",
            Some((boxes::DynamicIngress::Allow, Some((8000, 8443)))),
        ),
        ("dyn-ask", Some((boxes::DynamicIngress::Ask, None))),
        ("dyn-bare", None),
    ] {
        let resp = client
            .oneshot_rpc::<GetSessionPolicy>(GetSessionPolicyRequest::Name(name.to_string()))
            .await
            .unwrap();
        let policy = match resp {
            minimald_rpc::Errorable::Ok(policy) => policy,
            minimald_rpc::Errorable::Err { error } => {
                panic!("GetSessionPolicy failed for {name}: {error}")
            }
        };
        match declared {
            Some((mode, range)) => {
                let ingress = policy.ingress.unwrap_or_else(|| {
                    panic!("the stance alone must make {name}'s ingress declaration")
                });
                assert_eq!(
                    ingress.dynamic_ingress,
                    Some(mode),
                    "the record must hold the mode the flag named"
                );
                assert_eq!(
                    ingress.dynamic_allowed_range, range,
                    "the record must hold the range the flag named"
                );
                assert!(
                    ingress.port_mappings.is_empty(),
                    "no static mapping was given, so none may appear"
                );
            }
            None => assert!(
                policy.ingress.is_none(),
                "nothing set must keep ingress None, the deny-all default"
            ),
        }
    }
}

/// A malformed range (no `-`, a non-numeric end) or an inverted one (`hi` below `lo`) is refused
/// by the range's own parser, and a range with no mode is refused by the flag's `requires`.
/// Driven through the compiled binary: the create exits nonzero with the reason on stderr.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn create_rejects_bad_dynamic_range() {
    let (_daemon, args) = setup().await;
    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();

    let project_path = project.path().to_str().unwrap();
    for (extra, needle) in [
        (
            &["--dynamic-ingress", "allow", "--dynamic-range", "8000"][..],
            "expected LO-HI",
        ),
        (
            &["--dynamic-ingress", "allow", "--dynamic-range", "abc-8443"][..],
            "'abc' is not a valid port number",
        ),
        (
            &["--dynamic-ingress", "allow", "--dynamic-range", "8443-8000"][..],
            "the upper end must not be below the lower end",
        ),
        (
            &["--dynamic-ingress", "allow", "--dynamic-range", "80-90"][..],
            "minimald refuses to publish host ports below 1024",
        ),
        // A range with no mode: clap's `requires` names the missing flag.
        (&["--dynamic-range", "8000-8443"][..], "--dynamic-ingress"),
    ] {
        let mut argv = vec![
            "-C",
            project_path,
            "session",
            "start",
            "--detach",
            "--name",
            "bad-range",
            "--network",
            "own_ip",
        ];
        argv.extend(extra.iter().copied());
        let out = run_min(&args, &argv).await;
        assert!(
            !out.status.success(),
            "the create with {extra:?} must fail, but the binary exited \
             {}:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(needle),
            "the refusal must say {needle:?}, got:\n{stderr}"
        );
    }
}

/// `min box show --network` shows the resolved dynamic ingress stance in the text render and the
/// JSON document, on the deny-all default as much as on a declared one. An `allow` stance created
/// over a range reads as its row and key with the range beside it. A box that set nothing reads
/// as deny, marked `(default)`, and the deny_all kind and the text's deny-all line carry the
/// resolved key too, so a parser needs no null defaulting. An explicit `deny` reads the same minus
/// the `(default)` mark and with `dynamic_ingress_source` `declared` rather than `default`.
#[tokio::test]
async fn policy_shows_resolved_dynamic_ingress() {
    let (daemon, args) = setup().await;
    let allowed_id = create_session_with_policy(
        &daemon,
        "dyn-allow-policy",
        boxes::NetworkMode::OwnIp,
        boxes::BoxPolicy::new(
            None,
            Some(boxes::IngressPolicy {
                port_mappings: vec![],
                dynamic_allowed_range: Some((8000, 8443)),
                dynamic_ingress: Some(boxes::DynamicIngress::Allow),
            }),
        ),
    )
    .await;
    let declared_deny_id = create_session_with_policy(
        &daemon,
        "dyn-explicit-deny-policy",
        boxes::NetworkMode::OwnIp,
        boxes::BoxPolicy::new(
            None,
            Some(boxes::IngressPolicy {
                port_mappings: vec![],
                dynamic_allowed_range: None,
                dynamic_ingress: Some(boxes::DynamicIngress::Deny),
            }),
        ),
    )
    .await;
    let bare_id = create_session_with_policy(
        &daemon,
        "dyn-bare-policy",
        boxes::NetworkMode::OwnIp,
        boxes::BoxPolicy::default(),
    )
    .await;

    let mut client = connect_daemon(&args).await.unwrap();
    use minimald_rpc::{GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest};
    for (name, id, (mode, range, declared)) in [
        (
            "the allow stance over a range",
            allowed_id,
            (boxes::DynamicIngress::Allow, Some((8000u16, 8443u16)), true),
        ),
        (
            "the explicit deny stance",
            declared_deny_id,
            (boxes::DynamicIngress::Deny, None, true),
        ),
        (
            "no dynamic flag given",
            bare_id,
            (boxes::DynamicIngress::Deny, None, false),
        ),
    ] {
        let resp = client
            .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(id))
            .await
            .unwrap();
        let policy = match resp {
            minimald_rpc::Errorable::Ok(policy) => policy,
            minimald_rpc::Errorable::Err { error } => {
                panic!("GetEffectiveSessionPolicy failed for {name}: {error}")
            }
        };

        let mut out = Vec::new();
        format_policy(
            &mut out,
            &policy,
            boxes::NetworkMode::OwnIp,
            None,
            &[],
            None,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let row = if declared {
            format!("  dynamic ingress  {mode}\n")
        } else {
            format!("  dynamic ingress  {mode} (default)\n")
        };
        assert!(
            text.contains(&row),
            "{name}: the resolved stance, marked (default) only when absent, must show in \
             the text:\n{text}"
        );
        if let Some((lo, hi)) = range {
            assert!(
                text.contains(&format!("  dynamic ports  {lo}–{hi}")),
                "{name}: the range must show in the text:\n{text}"
            );
        }

        let mut out = Vec::new();
        write_policy_json(
            &mut out,
            &policy,
            boxes::NetworkMode::OwnIp,
            None,
            Ok(vec![]),
            &[],
        )
        .unwrap();
        let document: Value = serde_json_lenient::from_slice(&out).unwrap();
        let ingress = &document["ingress"];
        assert_eq!(
            ingress["dynamic_ingress"],
            mode.to_string(),
            "{name}: the resolved stance must show in the document:\n{document}"
        );
        assert_eq!(
            ingress["dynamic_ingress_source"],
            if declared { "declared" } else { "default" },
            "{name}: the stance's source must show in the document:\n{document}"
        );
        if declared {
            assert_eq!(
                ingress["kind"], "declared",
                "{name}: a declared stance keeps the declared kind:\n{document}"
            );
        } else {
            assert_eq!(
                ingress["kind"], "deny_all",
                "{name}: no declaration reads as the deny_all kind:\n{document}"
            );
        }
        match range {
            Some((lo, hi)) => {
                let carried = ingress["dynamic_allowed_range"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{name}: the range rides as an array:\n{document}"));
                assert_eq!(
                    (carried[0].as_u64(), carried[1].as_u64(),),
                    (Some(u64::from(lo)), Some(u64::from(hi))),
                    "{name}: the range's ends must survive the document:\n{document}"
                );
            }
            None => {
                if declared {
                    assert_eq!(
                        ingress["dynamic_allowed_range"],
                        Value::Null,
                        "{name}: no range declared carries null, not a phantom \
                         one:\n{document}"
                    );
                }
            }
        }
    }
}

/// `min session start --detach` puts a session id on stdout only for a session that can run
/// `exec`. When the daemon refuses to compose one, the start must fail with stdout empty, or a
/// script's `id=$(min session start --detach)` captures an id whose every `min session exec`
/// fails. The error must name the directory the user ran from, not the daemon-side step that
/// broke.
///
/// Driven through the compiled binary because the contract is what reaches stdout. A project var
/// inheriting a name no environment defines breaks the composition: the daemon routes it back for
/// gating and resolving it fails.
#[tokio::test]
async fn activate_prints_no_session_id_when_composition_fails() {
    let (_daemon, args) = setup().await;
    let minimal_dir = args.minimal_dir.clone().expect("setup points at a tempdir");

    // `.git` marks a VCS root so the upload gate doesn't prompt.
    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "[defaults.session.env_vars]\nMIN_UNRESOLVABLE_INHERIT_581 = { inherit = true }\n",
    )
    .unwrap();
    let project_canon = project.path().canonicalize().unwrap();

    // An empty config dir keeps the developer's own loadouts and policy
    // out of the run.
    let config_dir = tempfile::TempDir::new().unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(["-C".as_ref(), project_canon.as_os_str()])
        .args(["session", "start", "--detach"])
        .args(["--name", "composition-failure"])
        .output()
        .await
        .expect("the min binary should be invocable");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "activation must fail: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.trim().is_empty(),
        "a session that cannot compose must put nothing on stdout, got: {stdout}"
    );
    assert!(
        stderr.contains(project_canon.to_str().unwrap()),
        "the error must name the directory the activation ran from: {stderr}"
    );
}

/// Drives `min session start --detach` through the compiled binary against this process's harness
/// daemon while its user-namespace verdict is `verdict`, and returns the `error:` block on stderr
/// exactly. The progress lines (`Applying loadouts: ...`) precede it. Asserts exit 1, nothing on
/// stdout, and no session left behind. The verdict is set on the harness server alone and switched
/// back off before the asserts.
async fn refused_activation(verdict: minimald::server::UsernsRestriction) -> String {
    let (daemon, args) = setup().await;
    let minimal_dir = args.minimal_dir.clone().expect("setup points at a tempdir");

    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();
    let project_canon = project.path().canonicalize().unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();

    daemon
        .server
        .state
        .set_user_namespace_gate(minimald::server::UsernsGate::Fixed(verdict))
        .await;
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(["-C".as_ref(), project_canon.as_os_str()])
        .args(["session", "start", "--detach"])
        .args(["--name", "refused-sandbox"])
        .output()
        .await
        .expect("the min binary should be invocable");
    daemon
        .server
        .state
        .set_user_namespace_gate(minimald::server::UsernsGate::Off)
        .await;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a refused activation exits 1: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.trim().is_empty(),
        "a refused activation puts nothing on stdout, got: {stdout}"
    );

    let mut client = daemon.server.connect().await;
    let resp = client.call::<minimald_rpc::ListSessions>(&()).await;
    assert!(
        resp.sessions.is_empty(),
        "a refused activation must leave no session behind, got: {:?}",
        resp.sessions
    );

    // The block starts at the last line that opens with `error: `, so a
    // progress line that happened to contain the words is never taken.
    let at = stderr
        .rfind("\nerror: ")
        .map(|at| at + 1)
        .or_else(|| stderr.starts_with("error: ").then_some(0))
        .unwrap_or_else(|| panic!("no error block on stderr: {stderr}"));
    stderr[at..].trim_end().to_string()
}

/// A host whose user-namespace verdict refuses the sandbox fails the start before any session
/// exists: the daemon refuses the create on its verdict, `min session start` prints that refusal
/// as its error, exits 1, and leaves no session behind. The cause-specific texts are the two
/// tests below.
#[tokio::test]
async fn activate_refuses_unconfinable_sandbox_before_session_creation() {
    let refusal = refused_activation(minimald::server::UsernsRestriction::ApparmorUnconfined).await;
    assert!(
        refusal.starts_with("error: this machine blocks the private sandbox every box runs in ("),
        "the refusal is the error block: {refusal}"
    );
    assert!(
        refusal.contains("so no box can start here yet."),
        "the refusal says no box can start: {refusal}"
    );
}

/// The AppArmor restriction (stock Ubuntu 24.04+, unconfined daemon) names
/// `min finalize-install` as the remedy, with `--show` for the step it runs,
/// and never a sysctl, which would lift the protection for every program.
#[tokio::test]
async fn activate_refusal_names_finalize_install_for_apparmor_restriction() {
    let refusal = refused_activation(minimald::server::UsernsRestriction::ApparmorUnconfined).await;
    // The harness daemon runs in this process, so the path the remedy names
    // for a source-built daemon is this test binary's own.
    let bin = minimald::server::this_daemon_path();
    assert_eq!(
        refusal,
        format!(
            "error: this machine blocks the private sandbox every box runs in (Ubuntu restricts \
             unprivileged user namespaces), so no box can start here yet.\n\
             Finish the install to allow it for Minimal only: min finalize-install   \
             (see what it changes first: min finalize-install --show). The profile takes \
             effect when the daemon next starts: run min host stop <host>, then your command \
             again.\n\
             A daemon built from source is not covered: attach the profile to this binary \
             instead, from a checkout: sudo scripts/install-apparmor-profile.sh --path {bin}, \
             then the same restart."
        )
    );
    assert!(
        !refusal.contains("sysctl"),
        "the AppArmor remedy never suggests a sysctl: {refusal}"
    );
}

/// `user.max_user_namespaces=0` (or a kernel without `CONFIG_USER_NS`) names
/// the sysctl key, the immediate `sysctl -w` the live gate picks up on the
/// next create, and the persistent change — a sysctl.d drop-in, or a kernel
/// built with the namespace — and not `min finalize-install`, whose profile
/// cannot lift it.
#[tokio::test]
async fn activate_refusal_names_sysctl_for_max_user_namespaces_zero() {
    let refusal = refused_activation(minimald::server::UsernsRestriction::Disabled).await;
    assert_eq!(
        refusal,
        "error: this machine blocks the private sandbox every box runs in (user namespaces are \
         switched off (user.max_user_namespaces=0 or no kernel support)), so no box can start \
         here yet.\n\
         Set user.max_user_namespaces above 0: sudo sysctl -w user.max_user_namespaces=15000 \
         takes effect now, a /etc/sysctl.d drop-in keeps it across reboots; or use a kernel \
         with CONFIG_USER_NS."
    );
    assert!(
        !refusal.contains("finalize-install"),
        "the install step cannot lift a disabled namespace: {refusal}"
    );
}

/// Drives `min task run` through the compiled binary against this process's harness daemon while
/// its user-namespace verdict is `verdict`, and returns the `error:` block on stderr exactly. A
/// task run creates its ephemeral session through the same create the daemon refuses, so the
/// refusal must reach the user as the daemon's verdict, not wrapped as `CreateSession failed:
/// ...`, which would mislabel a machine verdict as an RPC failure. Asserts exit 1, nothing on
/// stdout, and no session left behind.
async fn refused_task_run(verdict: minimald::server::UsernsRestriction) -> String {
    let (daemon, args) = setup().await;
    let minimal_dir = args.minimal_dir.clone().expect("setup points at a tempdir");

    // A VCS root so the headless upload gate passes, and one declared task
    // the run never reaches: the create is refused first.
    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "[tasks.e2e-echo]\necho = \"TASK_RUN_REFUSAL_UNREACHED\"\n",
    )
    .unwrap();
    let project_canon = project.path().canonicalize().unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();

    daemon
        .server
        .state
        .set_user_namespace_gate(minimald::server::UsernsGate::Fixed(verdict))
        .await;
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(["-C".as_ref(), project_canon.as_os_str()])
        .args(["task", "run", "e2e-echo"])
        .output()
        .await
        .expect("the min binary should be invocable");
    daemon
        .server
        .state
        .set_user_namespace_gate(minimald::server::UsernsGate::Off)
        .await;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a refused task run exits 1: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.trim().is_empty(),
        "a refused task run puts nothing on stdout, got: {stdout}"
    );

    let mut client = daemon.server.connect().await;
    let resp = client.call::<minimald_rpc::ListSessions>(&()).await;
    assert!(
        resp.sessions.is_empty(),
        "a refused task run must leave no session behind, got: {:?}",
        resp.sessions
    );

    // The block starts at the last line that opens with `error: `, so a
    // progress line that happened to contain the words is never taken.
    let at = stderr
        .rfind("\nerror: ")
        .map(|at| at + 1)
        .or_else(|| stderr.starts_with("error: ").then_some(0))
        .unwrap_or_else(|| panic!("no error block on stderr: {stderr}"));
    stderr[at..].trim_end().to_string()
}

/// A refused host reaches `min task run` through the same create as a session start, so the
/// refusal is printed verbatim there too, not wrapped as `CreateSession failed: ...`.
#[tokio::test]
async fn task_run_prints_the_user_namespace_refusal_verbatim() {
    let refusal = refused_task_run(minimald::server::UsernsRestriction::ApparmorUnconfined).await;
    let bin = minimald::server::this_daemon_path();
    assert_eq!(
        refusal,
        format!(
            "error: this machine blocks the private sandbox every box runs in (Ubuntu restricts \
             unprivileged user namespaces), so no box can start here yet.\n\
             Finish the install to allow it for Minimal only: min finalize-install   (see what \
             it changes first: min finalize-install --show). The profile takes effect when the \
             daemon next starts: run min host stop <host>, then your command again.\n\
             A daemon built from source is not covered: attach the profile to this binary \
             instead, from a checkout: sudo scripts/install-apparmor-profile.sh --path {bin}, \
             then the same restart."
        )
    );
    assert!(
        !refusal.contains("CreateSession failed"),
        "a machine verdict is not an RPC failure: {refusal}"
    );
}

/// Plain-mode tracing warnings must land on stderr, never stdout: a script
/// piping `min loadout list` captures the table on stdout, and a `warning:`
/// line mixed into it would corrupt that output. Driven through the compiled
/// binary, not `cmd_loadout_list`, because the contract under test is which
/// stream the process writes to.
#[tokio::test]
async fn loadout_list_warning_goes_to_stderr_not_stdout() {
    let (_daemon, args) = setup().await;
    let minimal_dir = args.minimal_dir.clone().expect("setup points at a tempdir");

    // A loadout file declaring the vestigial `name` field makes `list_loadouts` emit a
    // `tracing::warn!` during parsing.
    let loadouts_dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
        loadouts_dir.path().join("dev.toml"),
        "name = \"dev\"\ndescription = \"development\"\n",
    )
    .unwrap();

    // An empty config dir keeps the developer's own loadouts and policy
    // out of the run.
    let config_dir = tempfile::TempDir::new().unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(["loadout", "list", "--dir"])
        .arg(loadouts_dir.path())
        .env_remove("RUST_LOG")
        .output()
        .await
        .expect("the min binary should be invocable");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "loadout list must succeed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("warning:") && stderr.contains("declares a `name` field"),
        "the vestigial-name warning must land on stderr, got: {stderr}"
    );
    assert!(
        !stdout.contains("warning:"),
        "a plain-mode warning must not pollute stdout, got: {stdout}"
    );
}

/// `min dash` puts a `minimal.toml`'s legacy-table hints on its
/// status line, and every other command still prints them on stderr. Driven
/// through the compiled binary, because the contract is which stream the
/// process writes to. `min box spec <entry>` loads the file more than once,
/// and the hint prints once.
#[tokio::test]
async fn box_spec_entry_prints_legacy_session_hint_on_stderr() {
    let (_daemon, args) = setup().await;
    let minimal_dir = args.minimal_dir.clone().expect("setup points at a tempdir");
    let project = tempfile::TempDir::new().unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "[session]\npackages = [\"git\"]\n",
    )
    .unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .current_dir(project.path())
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(["box", "spec", "default"])
        .env_remove("RUST_LOG")
        .output()
        .await
        .expect("the min binary should be invocable");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let hint = "hint: Rename `[session]` to `[defaults.session]` in minimal.toml.";
    assert_eq!(
        stderr.matches(hint).count(),
        1,
        "the legacy hint must print once on stderr: stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stdout.contains("hint:"),
        "the hint must not reach stdout: {stdout}"
    );
}

/// `min box spec <entry>` prints one stderr line for each `env_vars` name that looks like a
/// secret's, and stdout stays the spec, with the value as written, under `-o json`.
#[tokio::test]
async fn box_spec_entry_prints_secret_name_warnings_on_stderr() {
    let (_daemon, args) = setup().await;
    let minimal_dir = args.minimal_dir.clone().expect("setup points at a tempdir");
    let project = tempfile::TempDir::new().unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "[sessions.dev]\nenv_vars = { GITHUB_TOKEN = \"x\", EDITOR = \"hx\" }\n",
    )
    .unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .current_dir(project.path())
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(["box", "spec", "dev", "-o", "json"])
        .env_remove("RUST_LOG")
        .output()
        .await
        .expect("the min binary should be invocable");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "min box spec dev: stdout={stdout} stderr={stderr}"
    );
    let line = "warning: the variable GITHUB_TOKEN in `env_vars` has a name that looks \
                like a secret's. `[sessions.dev]` in minimal.toml sets it. A box from this \
                entry stores its value as written in the box's spec. Put a secret value in \
                a `[secrets]` entry to keep it out of the spec.\n";
    assert_eq!(
        stderr.matches(line).count(),
        1,
        "one warning line on stderr: {stderr}"
    );
    assert_eq!(stderr.matches("warning:").count(), 1, "{stderr}");
    let doc: serde_json_lenient::Value =
        serde_json_lenient::from_str(stdout.trim()).expect("stdout parses as JSON");
    assert_eq!(doc["spec"]["env_vars"]["GITHUB_TOKEN"], "x", "{stdout}");
}

/// A variable that only a selected loadout sets is in the spec `min box spec <entry>` renders, so
/// its stderr warning names the loadout and the loadout's file. stdout stays the spec.
#[tokio::test]
async fn box_spec_entry_warns_on_a_loadout_only_secret_name() {
    let (_daemon, args) = setup().await;
    let minimal_dir = args.minimal_dir.clone().expect("setup points at a tempdir");
    let project = tempfile::TempDir::new().unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "[sessions.dev]\nenv_vars = { EDITOR = \"hx\" }\n",
    )
    .unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();
    let loadouts = config_dir.path().join("minimal/loadouts");
    std::fs::create_dir_all(&loadouts).unwrap();
    let gh = loadouts.join("gh.toml");
    std::fs::write(&gh, "[env_vars]\nGH_TOKEN = \"x\"\n").unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .current_dir(project.path())
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(["box", "spec", "dev", "--loadout", "gh", "-o", "json"])
        .env_remove("RUST_LOG")
        .output()
        .await
        .expect("the min binary should be invocable");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "min box spec dev --loadout gh: stdout={stdout} stderr={stderr}"
    );
    let line = format!(
        "warning: the variable GH_TOKEN in `env_vars` has a name that looks like a \
         secret's. The loadout `gh` sets it, in {}. A box from this entry stores its \
         value as written in the box's spec. Put a secret value in a `[secrets]` \
         entry to keep it out of the spec.\n",
        gh.display()
    );
    assert_eq!(
        stderr.matches(&line).count(),
        1,
        "one warning line on stderr: {stderr}"
    );
    assert_eq!(stderr.matches("warning:").count(), 1, "{stderr}");
    let doc: serde_json_lenient::Value =
        serde_json_lenient::from_str(stdout.trim()).expect("stdout parses as JSON");
    assert_eq!(doc["spec"]["env_vars"]["GH_TOKEN"], "x", "{stdout}");
    assert_eq!(doc["spec"]["env_vars"]["EDITOR"], "hx", "{stdout}");
}

// --- box rm ---

#[tokio::test]
async fn box_rm_removes_session() {
    let (daemon, mut args) = setup().await;
    // Pin the prompt headless: stdin here is whatever the runner handed us.
    args.no_input = true;
    let session_id = create_session(&daemon, "doomed").await;

    let target = session_id.to_string();
    let out = run_min(&args, &["box", "rm", "--force", &target]).await;
    assert!(
        out.status.success(),
        "min box rm --force: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut client = daemon.server.connect().await;
    use minimald_rpc::ListSessions;
    let resp = client.call::<ListSessions>(&()).await;
    assert!(resp.sessions.is_empty(), "the box is gone");
}

#[tokio::test]
async fn box_rm_by_name() {
    let (daemon, mut args) = setup().await;
    args.no_input = true;
    let _ = create_session(&daemon, "by-name").await;

    let out = run_min(&args, &["box", "rm", "--force", "by-name"]).await;
    assert!(
        out.status.success(),
        "min box rm --force: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut client = daemon.server.connect().await;
    use minimald_rpc::ListSessions;
    let resp = client.call::<ListSessions>(&()).await;
    assert!(resp.sessions.is_empty(), "the box is gone");
}

#[tokio::test]
async fn box_rm_unknown_box_fails() {
    let (_daemon, args) = setup().await;
    let out = run_min(&args, &["box", "rm", "nonexistent"]).await;
    assert_eq!(
        out.status.code(),
        Some(4),
        "a box that is not there exits 4: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// --- box rename ---

#[tokio::test]
async fn box_rename_session() {
    let (daemon, args) = setup().await;
    let session_id = create_session(&daemon, "old-name").await;

    let target = session_id.to_string();
    let out = run_min(&args, &["box", "rename", &target, "new-name"]).await;
    assert!(
        out.status.success(),
        "min box rename: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut client = daemon.server.connect().await;
    use minimald_rpc::{GetSessionRecord, GetSessionRecordRequest};
    let resp = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(session_id))
        .await;
    assert_eq!(resp.record.unwrap().name.as_deref(), Some("new-name"));
}

#[tokio::test]
async fn box_rename_by_name() {
    let (daemon, args) = setup().await;
    let session_id = create_session(&daemon, "before").await;

    let out = run_min(&args, &["box", "rename", "before", "after"]).await;
    assert!(
        out.status.success(),
        "min box rename: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut client = daemon.server.connect().await;
    use minimald_rpc::{GetSessionRecord, GetSessionRecordRequest};
    let resp = client
        .call::<GetSessionRecord>(&GetSessionRecordRequest::Id(session_id))
        .await;
    assert_eq!(resp.record.unwrap().name.as_deref(), Some("after"));
}

// --- box show --network ---

#[tokio::test]
async fn box_show_network_succeeds() {
    let (daemon, args) = setup().await;
    let session_id = create_session(&daemon, "policy-test").await;

    cmd_box_show(
        &args,
        BoxShowArgs {
            target: session_id.to_string(),
            network: true,
            output: None,
        },
    )
    .await
    .unwrap();
}

/// `min box show --network -o json` writes one `min/v1/session-policy` document: the schema
/// stamp, the policy's blocks as keys, and the live mappings as the wire's own rows with each
/// one's `pending` state carried. A port published at runtime that the relay gate has not
/// admitted must not read as reachable, and the declared port must read as admitted. Driven
/// through `write_policy_json` with the effective policy fetched by the effective-policy RPC from
/// a real session that declares the port that reads `pending: false`.
#[tokio::test]
async fn policy_json_carries_schema_and_pending() {
    let (daemon, args) = setup().await;
    let session_id = create_session_with_policy(
        &daemon,
        "policy-json",
        boxes::NetworkMode::OwnIp,
        boxes::BoxPolicy::new(
            None,
            Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: 3000,
                    internal_port: 3000,
                    proto: boxes::IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
        ),
    )
    .await;

    let mut client = connect_daemon(&args).await.unwrap();
    use minimald_rpc::{GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest};
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(session_id))
        .await
        .unwrap();
    let policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    assert!(
        policy
            .ingress
            .as_ref()
            .is_some_and(|ingress| ingress.port_mappings.len() == 1),
        "the stored declaration must survive the record round trip"
    );

    let live = vec![
        minimald_rpc::LiveMapping {
            local: "127.0.0.1:3200".to_string(),
            internal_port: 3200,
            proto: boxes::IpProto::Tcp,
            pending: Some(true),
        },
        minimald_rpc::LiveMapping {
            local: "127.0.0.1:3000".to_string(),
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        },
    ];

    let mut out = Vec::new();
    write_policy_json(
        &mut out,
        &policy,
        boxes::NetworkMode::OwnIp,
        None,
        Ok(live),
        &[],
    )
    .unwrap();
    let document: Value = serde_json_lenient::from_slice(&out).unwrap();
    assert_eq!(
        document["schema"], "min/v1/session-policy",
        "the document must open with the schema stamp:\n{document}"
    );
    assert_eq!(
        document["network"], "own_ip",
        "the mode names which surface the policy describes:\n{document}"
    );
    assert_eq!(
        document["ingress"]["kind"], "declared",
        "the declared block is carried as the declaration:\n{document}"
    );
    let declared = document["ingress"]["port_mappings"]
        .as_array()
        .unwrap_or_else(|| panic!("the declared mappings ride as an array: {document}"));
    assert_eq!(
        declared[0]["internal_port"].as_u64(),
        Some(3000),
        "the declaration the pending rows are measured against:\n{document}"
    );

    let live_rows = document["live_ingress"]
        .as_array()
        .unwrap_or_else(|| panic!("the live mappings ride as an array: {document}"));
    assert_eq!(live_rows.len(), 2, "every mapping carried: {document}");
    let pending_of = |port: u16| {
        live_rows
            .iter()
            .find(|row| row["internal_port"].as_u64() == Some(u64::from(port)))
            .unwrap_or_else(|| panic!("no live row for port {port}: {document}"))["pending"]
            .clone()
    };
    assert_eq!(
        pending_of(3200).as_bool(),
        Some(true),
        "a port the declaration never named is carried as pending:\n{document}"
    );
    assert_eq!(
        pending_of(3000).as_bool(),
        Some(false),
        "the port the declaration named is carried as admitted:\n{document}"
    );

    // A row with no `pending` key (from an older daemon) rides the document as `null`: the state is
    // unknown, not reachable.
    let pre_field = minimald_rpc::LiveMapping {
        local: "127.0.0.1:3400".to_string(),
        internal_port: 3400,
        proto: boxes::IpProto::Tcp,
        pending: None,
    };
    let mut out = Vec::new();
    write_policy_json(
        &mut out,
        &policy,
        boxes::NetworkMode::OwnIp,
        None,
        Ok(vec![pre_field]),
        &[],
    )
    .unwrap();
    let document: Value = serde_json_lenient::from_slice(&out).unwrap();
    let rows = document["live_ingress"]
        .as_array()
        .unwrap_or_else(|| panic!("the live mappings ride as an array: {document}"));
    assert_eq!(
        rows[0]["pending"],
        Value::Null,
        "a pre-field row's unknown state rides the document as null, never as a bool:\n{document}"
    );
}

/// The `live_ingress` key carries three states a client must tell apart. The rows the daemon
/// served, an empty list included, claim the box published nothing. `null` is the view the daemon
/// could not serve, which claims nothing, and the run cannot warn in prose because a `-o json`
/// run's stderr is the error object's alone. No key at all means a mode without the surface. A
/// degraded fetch, such as an older daemon or a session mid-teardown, is the `null` case, never
/// the empty list.
#[test]
fn policy_json_distinguishes_unavailable_live_rows_from_none_published() {
    let policy = boxes::EffectiveBoxPolicy {
        egress: boxes::EffectiveEgress::AllowAll,
        ingress: None,
        credentialed_upstream: None,
    };

    let mut out = Vec::new();
    write_policy_json(
        &mut out,
        &policy,
        boxes::NetworkMode::OwnIp,
        None,
        Ok(Vec::new()),
        &[],
    )
    .unwrap();
    let document: Value = serde_json_lenient::from_slice(&out).unwrap();
    assert_eq!(
        document.get("live_ingress"),
        Some(&Value::Array(Vec::new())),
        "a served empty view is the box's own claim that it published nothing:\n{document}"
    );

    let mut out = Vec::new();
    write_policy_json(
        &mut out,
        &policy,
        boxes::NetworkMode::OwnIp,
        None,
        Err(
            "could not read the ports this box published while running: no session found"
                .to_string(),
        ),
        &[],
    )
    .unwrap();
    let document: Value = serde_json_lenient::from_slice(&out).unwrap();
    assert_eq!(
        document.get("live_ingress"),
        Some(&Value::Null),
        "an unavailable live view rides the document as null, never as an empty list:\n{document}"
    );

    let mut out = Vec::new();
    write_policy_json(
        &mut out,
        &policy,
        boxes::NetworkMode::NoNet,
        None,
        Ok(Vec::new()),
        &[],
    )
    .unwrap();
    let document: Value = serde_json_lenient::from_slice(&out).unwrap();
    assert_eq!(
        document.get("live_ingress"),
        None,
        "a mode without a live-ingress surface leaves the key out entirely:\n{document}"
    );
}

/// `min box show <box> --network -o json` of a box that is not there
/// fails with the address refusal, which `main` ends with exit 4.
#[tokio::test]
async fn box_show_network_json_of_a_missing_box_is_refused() {
    let (_daemon, args) = setup().await;
    let err = cmd_box_show(
        &args,
        BoxShowArgs {
            target: "no-such-box".to_string(),
            network: true,
            output: Some(BoxShowOutputFormat::Json),
        },
    )
    .await
    .unwrap_err();
    assert!(
        err.downcast_ref::<BoxAddressRefusal>().is_some(),
        "a box that is not there is the address refusal: {err:#}"
    );
    assert!(
        err.to_string().contains("no-such-box"),
        "the refusal names the box: {err}"
    );
}

/// `min box show --network` shows the effective egress rules: the four egress fields the session
/// was started with, each unset dimension resolved to its default instead of a bare `null`. The
/// policy is fetched the way the command fetches it (the effective-policy RPC) and rendered by
/// `format_policy`. A host-address box still shows the egress but no ingress block, and a none
/// box shows no blocks, just the note the TUI shows.
#[tokio::test]
async fn policy_shows_effective_egress() {
    let (daemon, args) = setup().await;
    let egress = boxes::EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        allow_dns_hosts: Some(vec!["github.com".to_string()]),
        allow_protocols: Some(vec![boxes::IpProto::Tcp]),
        deny_subnets: Some(vec!["169.254.169.254/32".to_string()]),
    };
    let session_id = create_session_with_policy(
        &daemon,
        "egress-policy",
        boxes::NetworkMode::OwnIp,
        boxes::BoxPolicy::new(Some(egress.clone()), None),
    )
    .await;

    let mut client = connect_daemon(&args).await.unwrap();
    use minimald_rpc::{GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest};
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(session_id))
        .await
        .unwrap();
    let policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    assert_eq!(
        policy.egress,
        boxes::EffectiveEgress::Declared(egress.clone()),
        "the stored egress must survive the record round trip"
    );

    let mut out = Vec::new();
    format_policy(
        &mut out,
        &policy,
        boxes::NetworkMode::OwnIp,
        None,
        &[],
        None,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("subnets  10.0.0.0/8"),
        "allowed subnets missing:\n{text}"
    );
    assert!(
        text.contains("dns hosts  github.com"),
        "allowed hosts missing:\n{text}"
    );
    assert!(
        text.contains("protocols  tcp"),
        "allowed protocols missing:\n{text}"
    );
    assert!(
        text.contains("deny subnets  169.254.169.254/32"),
        "denied subnets missing:\n{text}"
    );

    // A host-address session shares its host's namespace, so minimald applies no per-session
    // ingress to it and a `deny-all` row would claim a rule that does not exist.
    let host_id = create_session_with_policy(
        &daemon,
        "egress-policy-host",
        boxes::NetworkMode::HostNet,
        boxes::BoxPolicy::new(Some(egress.clone()), None),
    )
    .await;
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(host_id))
        .await
        .unwrap();
    let policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    let mut out = Vec::new();
    format_policy(
        &mut out,
        &policy,
        boxes::NetworkMode::HostNet,
        None,
        &[],
        None,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("subnets  10.0.0.0/8"),
        "the host-address egress rules are still shown:\n{text}"
    );
    assert!(
        !text.contains("ingress"),
        "a host-address session has no per-session ingress policy to show:\n{text}"
    );

    // The enforcement state rides a runtime-facts reply beside the rules. The row must match that
    // reply's state, which is the host's to answer.
    use minimald_rpc::{GetSessionRuntimeFacts, GetSessionRuntimeFactsRequest};
    let resp = client
        .oneshot_rpc::<GetSessionRuntimeFacts>(GetSessionRuntimeFactsRequest::Id(host_id))
        .await
        .unwrap();
    let facts = match resp {
        minimald_rpc::Errorable::Ok(facts) => facts,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetSessionRuntimeFacts failed: {error}")
        }
    };
    let host_ip_enforcement = facts
        .host_ip_enforcement
        .expect("a host-address session answers a state");
    let mut out = Vec::new();
    format_policy(
        &mut out,
        &policy,
        boxes::NetworkMode::HostNet,
        Some(host_ip_enforcement),
        &[],
        None,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains(&format!(
            "  per-box enforcement  {}\n",
            host_ip_enforcement.machine_str()
        )),
        "the enforcement row must carry the runtime-facts reply's state, in \
         its own machine spelling:\n{text}"
    );

    // A none box has no network, so the policy is replaced by a one-line note: `egress /
    // allow-all` would claim a reach the box does not have.
    let none_id = create_session_with_policy(
        &daemon,
        "egress-policy-none",
        boxes::NetworkMode::NoNet,
        boxes::BoxPolicy::default(),
    )
    .await;
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(none_id))
        .await
        .unwrap();
    let policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    let mut out = Vec::new();
    format_policy(
        &mut out,
        &policy,
        boxes::NetworkMode::NoNet,
        None,
        &[],
        None,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(
        text, "This box has no network (--network none)\n",
        "a none session prints the note in place of both blocks:\n{text}"
    );
}

/// A bare own-address box shows the deny-all egress once the default is in force. The wire reply
/// is asserted against the phase this build ships (`boxes::EGRESS_DEFAULT_PHASE`), and the
/// deny-all rendering is proven by passing the in-force phase to `effective_egress` explicitly. A
/// declared section still reads as its own rules. A bare host-address box keeps allow-all,
/// because the deny-all gates the session's own address, not its host's namespace.
#[tokio::test]
async fn policy_shows_deny_all_default() {
    let (daemon, args) = setup().await;
    let bare_id = create_session_with_policy(
        &daemon,
        "bare-own-ip",
        boxes::NetworkMode::OwnIp,
        boxes::BoxPolicy::default(),
    )
    .await;

    let mut client = connect_daemon(&args).await.unwrap();
    use minimald_rpc::{GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest};
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(bare_id))
        .await
        .unwrap();
    let policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    assert_eq!(
        policy.egress,
        boxes::effective_egress(
            None,
            boxes::NetworkMode::OwnIp,
            boxes::EGRESS_DEFAULT_PHASE,
            false,
        ),
        "the daemon must answer the shipped phase's resolution for a bare box"
    );

    let in_force = boxes::EffectiveBoxPolicy {
        egress: boxes::effective_egress(
            None,
            boxes::NetworkMode::OwnIp,
            boxes::EgressDefaultPhase::InForce,
            false,
        ),
        ingress: None,
        credentialed_upstream: None,
    };
    assert_eq!(
        in_force.egress,
        boxes::EffectiveEgress::DenyAll,
        "the in-force default for a bare own-address box is deny-all"
    );
    let mut out = Vec::new();
    format_policy(
        &mut out,
        &in_force,
        boxes::NetworkMode::OwnIp,
        None,
        &[],
        None,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("egress\n  deny-all (default)\n"),
        "a bare own-address box must print deny-all once in force, marked \
         as the default it resolved to:\n{text}"
    );
    assert!(
        !text.contains("allow-all"),
        "deny-all must not also print the allow-all row:\n{text}"
    );

    use minimald_rpc::{GetSessionPolicy, GetSessionPolicyRequest};
    let strict = client
        .oneshot_rpc::<GetSessionPolicy>(GetSessionPolicyRequest::Id(bare_id))
        .await
        .unwrap();
    match strict {
        minimald_rpc::Errorable::Ok(strict) => assert_eq!(
            strict.egress, None,
            "the stored policy must keep the absence the box declared"
        ),
        minimald_rpc::Errorable::Err { error } => panic!("GetSessionPolicy failed: {error}"),
    }

    let host_id = create_session_with_policy(
        &daemon,
        "bare-host-net",
        boxes::NetworkMode::HostNet,
        boxes::BoxPolicy::default(),
    )
    .await;
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(host_id))
        .await
        .unwrap();
    let policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    assert_eq!(policy.egress, boxes::EffectiveEgress::AllowAll);
    let mut out = Vec::new();
    format_policy(
        &mut out,
        &policy,
        boxes::NetworkMode::HostNet,
        None,
        &[],
        None,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("egress\n  allow-all (default)\n"),
        "a bare host-address box keeps the shipped allow-all, marked as the \
         default:\n{text}"
    );
}

/// `--deny-all-egress` declares the deny-all section: the record carries
/// `boxes::EgressPolicy::deny_all()`, every allow list present and empty with nothing denied on
/// top. Present-and-empty is the declaration that reaches nothing and `None` is the allow-all
/// default, so a flag-declared deny-all must read in the record exactly like one declared in
/// `minimal.toml`. The host-address classifier decides its deny verdict on this shape.
#[tokio::test]
async fn deny_all_egress_flag_declares_every_allow_list_empty() {
    let (_daemon, args) = setup().await;

    // The `.git` dir marks a VCS root, which skips the non-VCS upload confirmation.
    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();

    start_session(
        &args,
        project.path(),
        "flag-declared-deny-all",
        StartOverrideArgs {
            network: Some(CliNetworkMode::HostNet),
            egress: minimal::EgressArgs {
                deny_all_egress: true,
                ..minimal::EgressArgs::default()
            },
            ..StartOverrideArgs::default()
        },
    )
    .await
    .expect("a deny-all declaration is accepted wherever egress declarations are");

    let mut client = connect_daemon(&args).await.unwrap();
    use minimald_rpc::{GetSessionPolicy, GetSessionPolicyRequest};
    let strict = client
        .oneshot_rpc::<GetSessionPolicy>(GetSessionPolicyRequest::Name(
            "flag-declared-deny-all".to_string(),
        ))
        .await
        .unwrap();
    let strict = match strict {
        minimald_rpc::Errorable::Ok(strict) => strict,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetSessionPolicy failed: {error}")
        }
    };
    assert_eq!(
        strict.egress,
        Some(boxes::EgressPolicy::deny_all()),
        "the flag must declare the deny-all section, every allow list \
         present and empty"
    );

    // A declared section resolves to itself whatever the rollout phase, so it renders as the
    // deny-all name rather than the default's.
    use minimald_rpc::{GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest};
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Name(
            "flag-declared-deny-all".to_string(),
        ))
        .await
        .unwrap();
    let policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    assert_eq!(
        policy.egress,
        boxes::EffectiveEgress::Declared(boxes::EgressPolicy::deny_all()),
        "a declared deny-all box's effective egress is its declaration, never \
         the default"
    );
}

/// An empty value for an egress rule flag stays a typed validation error, never an empty list.
/// `Some(vec![])` on an allow dimension is the deny-all section, so a silently vanished value
/// would turn a typo into deny-all. The CIDR and hostname dimensions are refused by the daemon's
/// policy validation naming the entry, and the protocol dimension by the CLI's own parser.
#[tokio::test]
async fn empty_egress_flag_value_is_a_validation_error() {
    let (_daemon, args) = setup().await;

    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();

    let activate_args = |allow_subnets: Vec<String>,
                         allow_dns_hosts: Vec<String>,
                         allow_protocols: Vec<String>,
                         deny_subnets: Vec<String>| {
        StartOverrideArgs {
            network: Some(CliNetworkMode::HostNet),
            egress: minimal::EgressArgs {
                allow_service: Vec::new(),
                allow_subnets,
                allow_dns_hosts,
                allow_protocols,
                deny_subnets,
                deny_all_egress: false,
            },
            ..StartOverrideArgs::default()
        }
    };

    // `--allow-subnets ""`
    let err = start_session(
        &args,
        project.path(),
        "empty-egress-value",
        activate_args(vec![String::new()], vec![], vec![], vec![]),
    )
    .await
    .expect_err("an empty allow-subnets value is not a CIDR");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("allow_subnets entry"),
        "the refusal must name the dimension: {rendered}"
    );
    assert!(
        rendered.contains("is not a valid CIDR prefix"),
        "the refusal must name the typed reason: {rendered}"
    );

    // `--deny-subnets ""`
    let err = start_session(
        &args,
        project.path(),
        "empty-egress-value",
        activate_args(vec![], vec![], vec![], vec![String::new()]),
    )
    .await
    .expect_err("an empty deny-subnets value is not a CIDR");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("deny_subnets entry"),
        "the refusal must name the dimension: {rendered}"
    );
    assert!(
        rendered.contains("is not a valid CIDR prefix"),
        "the refusal must name the typed reason: {rendered}"
    );

    // `--allow-protocols ""`
    let err = start_session(
        &args,
        project.path(),
        "empty-egress-value",
        activate_args(vec![], vec![], vec![String::new()], vec![]),
    )
    .await
    .expect_err("an empty allow-protocols value is not a protocol");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("unsupported protocol"),
        "the refusal must name the typed reason: {rendered}"
    );

    // `--allow-dns-hosts ""`
    let err = start_session(
        &args,
        project.path(),
        "empty-egress-value",
        activate_args(vec![], vec![String::new()], vec![], vec![]),
    )
    .await
    .expect_err("an empty allow-dns-hosts value is not a hostname");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("allow_dns_hosts entry"),
        "the refusal must name the dimension: {rendered}"
    );
    assert!(
        rendered.contains("is not a valid DNS hostname"),
        "the refusal must name the typed reason: {rendered}"
    );
}

#[tokio::test]
async fn policy_shows_unset_egress_as_named_default() {
    let (daemon, args) = setup().await;
    let mut client = connect_daemon(&args).await.unwrap();
    use minimald_rpc::{GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest};

    let own_id = create_session_with_policy(
        &daemon,
        "unset-own-ip",
        boxes::NetworkMode::OwnIp,
        boxes::BoxPolicy::default(),
    )
    .await;
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(own_id))
        .await
        .unwrap();
    let own_policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    assert_eq!(
        own_policy.egress,
        boxes::effective_egress(
            None,
            boxes::NetworkMode::OwnIp,
            boxes::EGRESS_DEFAULT_PHASE,
            false
        ),
        "a box with no section resolves to the shipped phase's default"
    );
    let mut out = Vec::new();
    format_policy(
        &mut out,
        &own_policy,
        boxes::NetworkMode::OwnIp,
        None,
        &[],
        None,
    )
    .unwrap();
    let own_text = String::from_utf8(out).unwrap();
    let name = match own_policy.egress {
        boxes::EffectiveEgress::DenyAll => "  deny-all (default)\n",
        boxes::EffectiveEgress::AllowAll => "  allow-all (default)\n",
        boxes::EffectiveEgress::Declared(_) => {
            panic!("a box with no section must never resolve to a declaration")
        }
    };
    assert!(
        own_text.contains(&format!("egress\n{name}")),
        "the unset box's default must render by name, marked as the \
         default: {own_text}"
    );
    for row in ["  subnets", "  dns hosts", "  protocols"] {
        assert!(
            !own_text.contains(row),
            "an unset box must not render as declaration rows: {own_text}"
        );
    }
    let mut out = Vec::new();
    write_policy_json(
        &mut out,
        &own_policy,
        boxes::NetworkMode::OwnIp,
        None,
        Ok(Vec::new()),
        &[],
    )
    .unwrap();
    let own_document: Value = serde_json_lenient::from_slice(&out).unwrap();
    let own_name = match own_policy.egress {
        boxes::EffectiveEgress::DenyAll => "deny-all",
        boxes::EffectiveEgress::AllowAll => "allow-all",
        boxes::EffectiveEgress::Declared(_) => {
            panic!("a box with no section must never resolve to a declaration")
        }
    };
    assert_eq!(
        own_document["egress"]["effective"], own_name,
        "the document names the default by the token the text row prints:\n{own_document}"
    );
    assert_eq!(
        own_document["egress"]["source"], "default",
        "a resolved default says so in the document, so no consumer \
         recomputes the rollout rule:\n{own_document}"
    );

    let host_id = create_session_with_policy(
        &daemon,
        "unset-host-ip",
        boxes::NetworkMode::HostNet,
        boxes::BoxPolicy::default(),
    )
    .await;
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(host_id))
        .await
        .unwrap();
    let host_policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    assert_eq!(
        host_policy.egress,
        boxes::EffectiveEgress::AllowAll,
        "a bare host-address box keeps the shipped allow-all"
    );
    use minimald_rpc::{GetSessionRuntimeFacts, GetSessionRuntimeFactsRequest};
    let resp = client
        .oneshot_rpc::<GetSessionRuntimeFacts>(GetSessionRuntimeFactsRequest::Id(host_id))
        .await
        .unwrap();
    let facts = match resp {
        minimald_rpc::Errorable::Ok(facts) => facts,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetSessionRuntimeFacts failed: {error}")
        }
    };
    let enforcement = facts
        .host_ip_enforcement
        .expect("a host-address session answers a state");
    let mut out = Vec::new();
    format_policy(
        &mut out,
        &host_policy,
        boxes::NetworkMode::HostNet,
        Some(enforcement),
        &[],
        None,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains(&format!(
            "egress\n  allow-all (default)\n  per-box enforcement  {}\n",
            enforcement.machine_str()
        )),
        "the host-address default sits beside the per-box enforcement value: {text}"
    );

    let declared_id = create_session_with_policy(
        &daemon,
        "unset-beside-declared-deny-all",
        boxes::NetworkMode::OwnIp,
        boxes::BoxPolicy::new(Some(boxes::EgressPolicy::deny_all()), None),
    )
    .await;
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(declared_id))
        .await
        .unwrap();
    let declared_policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetEffectiveSessionPolicy failed: {error}")
        }
    };
    assert_eq!(
        declared_policy.egress,
        boxes::EffectiveEgress::Declared(boxes::EgressPolicy::deny_all()),
        "a declared deny-all box's effective egress is its declaration"
    );
    let mut out = Vec::new();
    format_policy(
        &mut out,
        &declared_policy,
        boxes::NetworkMode::OwnIp,
        None,
        &[],
        None,
    )
    .unwrap();
    let declared_text = String::from_utf8(out).unwrap();
    assert!(
        declared_text.contains("egress\n  deny-all\n"),
        "the declared box's row is the name, bare:\n{declared_text}"
    );
    assert!(
        !declared_text.contains("deny-all (default)"),
        "the declared row carries no default mark, so it never reads as \
         one:\n{declared_text}"
    );
    assert_ne!(
        own_text, declared_text,
        "the default and the declared renders must differ"
    );
    let mut out = Vec::new();
    write_policy_json(
        &mut out,
        &declared_policy,
        boxes::NetworkMode::OwnIp,
        None,
        Ok(Vec::new()),
        &[],
    )
    .unwrap();
    let declared_document: Value = serde_json_lenient::from_slice(&out).unwrap();
    assert_eq!(
        declared_document["egress"]["effective"], "deny-all",
        "the declared verdict is named by the same token:\n{declared_document}"
    );
    assert_eq!(
        declared_document["egress"]["source"], "declared",
        "the declared box's document says declared:\n{declared_document}"
    );
    assert_ne!(
        own_document["egress"]["source"], declared_document["egress"]["source"],
        "the default and the declared documents must differ in their source"
    );

    use minimald_rpc::{GetSessionPolicy, GetSessionPolicyRequest};
    let strict = client
        .oneshot_rpc::<GetSessionPolicy>(GetSessionPolicyRequest::Id(host_id))
        .await
        .unwrap();
    let strict = match strict {
        minimald_rpc::Errorable::Ok(strict) => strict,
        minimald_rpc::Errorable::Err { error } => {
            panic!("GetSessionPolicy failed: {error}")
        }
    };
    assert_eq!(
        strict.egress, None,
        "the record must keep the absence the render resolved to a default"
    );
}

/// The baseline set renders only where the microVM fabric is named. A host-address box has no
/// switch fabric, and the native daemon has no host-side helper beside its switch.
#[test]
fn policy_shows_baseline_set() {
    let deny_all = boxes::EffectiveBoxPolicy {
        egress: boxes::effective_egress(
            None,
            boxes::NetworkMode::OwnIp,
            boxes::EgressDefaultPhase::InForce,
            false,
        ),
        ingress: None,
        credentialed_upstream: None,
    };
    let fabric = switch::SwitchSubnet::default();
    let mut out = Vec::new();
    format_policy(
        &mut out,
        &deny_all,
        boxes::NetworkMode::OwnIp,
        None,
        &[],
        Some(fabric),
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("egress\n  deny-all (default)\n"),
        "the box's own rules are shown:\n{text}"
    );
    assert!(
        text.contains(
            "destinations for Minimal's own downloads in this VM (not this box's rules): \
             in force\n"
        ),
        "the helper's baseline set is shown beside the box's rules, headed by the \
         gate's in-force posture:\n{text}"
    );
    assert!(
        !text.contains("interim") && !text.contains("bypass"),
        "the posture names no design term and no caveat:\n{text}"
    );

    let rendered_baseline = "  registry  github.com\n  cache  cache.minimal.dev\n";
    assert!(
        text.contains(rendered_baseline),
        "the baseline rows are the enumeration's entries, one per category, \
         each naming its host:\n{text}"
    );

    let mut out = Vec::new();
    write_policy_json(
        &mut out,
        &deny_all,
        boxes::NetworkMode::OwnIp,
        Some(fabric),
        Ok(Vec::new()),
        &[],
    )
    .unwrap();
    let document: Value = serde_json_lenient::from_slice(&out).unwrap();
    assert_eq!(
        document["node_plane_baseline"]["phase"],
        Value::String("in force".to_string()),
        "the JSON view carries the in-force posture:\n{document}"
    );
    let entries = document["node_plane_baseline"]["entries"]
        .as_array()
        .expect("the JSON view carries the baseline entries");
    assert_eq!(entries.len(), 2, "registry and cache:\n{document}");
    for (entry, host) in entries.iter().zip(["github.com", "cache.minimal.dev"]) {
        assert_eq!(
            entry["endpoints"],
            Value::Array(vec![Value::String(host.to_string())]),
            "the JSON view names each entry's host:\n{document}"
        );
    }
    let egress_at = text.find("egress").expect("the egress block renders");
    let baseline_at = text
        .find("Minimal's own downloads in this VM")
        .expect("the baseline set renders");
    let ingress_at = text.find("ingress").expect("the ingress block renders");
    assert!(
        egress_at < baseline_at && baseline_at < ingress_at,
        "the baseline set renders beside the rules, between egress and ingress:\n{text}"
    );

    let mut out = Vec::new();
    format_policy(
        &mut out,
        &deny_all,
        boxes::NetworkMode::HostNet,
        None,
        &[],
        Some(fabric),
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.contains("Minimal's own downloads in this VM"),
        "a host-address box carries no baseline set:\n{text}"
    );

    let mut out = Vec::new();
    format_policy(
        &mut out,
        &deny_all,
        boxes::NetworkMode::OwnIp,
        None,
        &[],
        None,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.contains("Minimal's own downloads in this VM"),
        "an unnamed fabric carries no baseline set:\n{text}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn deny_all_in_force_note_printed() {
    const NOTE: &str = "This box can reach no external address: a --network own_ip box with no \
                        egress rules gets the deny-all default";
    assert_eq!(
        boxes::EGRESS_DEFAULT_PHASE,
        boxes::EgressDefaultPhase::InForce,
        "this build ships the deny-all default in force"
    );
    let (_daemon, args) = setup().await;
    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();
    let activate = |name: &'static str, extra: &'static [&'static str]| {
        let mut argv = vec![
            "-C",
            project.path().to_str().unwrap(),
            "session",
            "start",
            "--detach",
            "--name",
            name,
        ];
        argv.extend_from_slice(extra);
        argv
    };

    let own_ip = run_min(&args, &activate("note-own-ip", &["--network", "own_ip"])).await;
    assert!(
        own_ip.status.success(),
        "activating a bare own-address box must succeed, but the binary \
         exited {}:\n{}",
        own_ip.status,
        String::from_utf8_lossy(&own_ip.stderr),
    );
    let own_ip_stderr = String::from_utf8_lossy(&own_ip.stderr).into_owned();
    assert_eq!(
        own_ip_stderr.matches(NOTE).count(),
        1,
        "a bare own-address activate prints the in-force note once:\n{own_ip_stderr}"
    );
    let line = own_ip_stderr
        .lines()
        .find(|line| line.contains(NOTE))
        .expect("the note is on one line");
    assert!(
        line.contains("--allow-subnets") && line.contains("--allow-dns-hosts"),
        "the note names the flags that declare reach: {line}"
    );
    assert!(
        !own_ip_stderr.contains("Heads-up"),
        "the announcement is retired once the default is in force:\n{own_ip_stderr}"
    );

    let declared_stderr = run_min_stderr(
        &args,
        &activate(
            "note-declared",
            &["--network", "own_ip", "--allow-subnets", "10.0.0.0/8"],
        ),
    )
    .await;
    assert!(
        !declared_stderr.contains(NOTE),
        "a box that declared egress is not noted:\n{declared_stderr}"
    );

    let host_net_stderr =
        run_min_stderr(&args, &activate("note-host-net", &["--network", "host_ip"])).await;
    assert!(
        !host_net_stderr.contains(NOTE),
        "a host-address box the default does not bind is not noted:\n{host_net_stderr}"
    );

    let (_opted_out, opted_out_args, _opted_out_dir) = setup_opted_out().await;
    let opted_out = run_min(
        &opted_out_args,
        &activate("note-opted-out", &["--network", "own_ip"]),
    )
    .await;
    assert!(
        opted_out.status.success(),
        "activating a bare own-address box must succeed on an opted-out \
         daemon, but the binary exited {}:\n{}",
        opted_out.status,
        String::from_utf8_lossy(&opted_out.stderr),
    );
    let opted_out_stderr = String::from_utf8_lossy(&opted_out.stderr).into_owned();
    assert!(
        !opted_out_stderr.contains(NOTE),
        "an opted-out daemon's bare box keeps allow-all and is not noted:\n{opted_out_stderr}"
    );

    assert!(
        deny_all_default_notice(boxes::EgressDefaultPhase::Announced).is_none(),
        "the retired announcement must not print"
    );
}

/// [`setup`] on a daemon that opted out of the deny-all egress default.
///
/// The caller must keep every returned value alive while it talks to the daemon: the server owns
/// the daemon's state and the tempdir holds the socket path.
#[cfg(target_os = "linux")]
async fn setup_opted_out() -> (
    minimald::test_harness::TestServer,
    GlobalArgs,
    tempfile::TempDir,
) {
    let server = minimald::test_harness::TestServer::new_opted_out_in(
        tempfile::TempDir::new().expect("the harness's tempdir for the opted-out daemon"),
    )
    .await;
    let temp = tempfile::TempDir::new().expect("a tempdir for the client side of the test");
    let sock_dir = temp.path().join("providers/local-minimald0");
    std::fs::create_dir_all(&sock_dir).expect("the provider socket dir is a fresh tempdir path");
    server.listen_on_uds(&sock_dir.join("ssh.sock")).await;
    let args = GlobalArgs {
        repo_dir: None,
        minimal_dir: Some(temp.path().to_path_buf()),
        config_dir: None,
        provider: None,
        no_input: false,
        vm: None,
        verbose: false,
    };
    (server, args, temp)
}

// --- hostname routing warning ---
// The startup retry lives in `minimald::server` behind the Linux gate, so this section is
// Linux-only.

/// Runs the compiled `min` against the harness daemon with an empty `--config-dir`, so the
/// developer's own loadouts and policy stay out of the run.
#[cfg(target_os = "linux")]
async fn run_min(args: &GlobalArgs, extra: &[&str]) -> std::process::Output {
    let minimal_dir = args
        .minimal_dir
        .as_ref()
        .expect("setup points at a tempdir");
    let config_dir = tempfile::TempDir::new().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"));
    command.env("MIN_PROVIDER", "local");
    command
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(extra);
    command
        .output()
        .await
        .expect("the min binary should be invocable")
}

#[cfg(target_os = "linux")]
async fn run_min_stderr(args: &GlobalArgs, extra: &[&str]) -> String {
    String::from_utf8_lossy(&run_min(args, extra).await.stderr).into_owned()
}

#[cfg(target_os = "linux")]
async fn wait_for_routing_failure(args: &GlobalArgs) -> String {
    use minimald_rpc::ListSessions;

    let mut client = connect_daemon(args).await.unwrap();
    for _ in 0..200 {
        let resp = client.oneshot_rpc::<ListSessions>(()).await.unwrap();
        if let Some(reason) = resp.hostname_routing_unavailable {
            return reason;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the daemon never reported hostname routing down");
}

/// Starts the hostname-proxy startup retry against a held port, with a compressed backoff, so the
/// failure note is set without holding the production `:7654`. Dropping the listener frees the
/// port, and the task resolves once the proxy serves again.
#[cfg(target_os = "linux")]
async fn hold_proxy_port_and_start_retry(
    state: &minimald::server::ServerStateHandle,
) -> (tokio::net::TcpListener, tokio::task::JoinHandle<()>) {
    use minimald::server::{RetryBackoff, retry_hostname_proxy_until_serving};

    let held = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = held.local_addr().unwrap();
    let retry = tokio::spawn(retry_hostname_proxy_until_serving(
        state.clone(),
        addr,
        RetryBackoff::new(
            std::time::Duration::from_millis(5),
            std::time::Duration::from_millis(40),
        ),
    ));
    (held, retry)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn listener_failure_reported_with_remedy() {
    let (daemon, args) = setup().await;
    let (held, retry) = hold_proxy_port_and_start_retry(&daemon.server.state).await;
    let reason = wait_for_routing_failure(&args).await;

    let ls = run_min(&args, &["ls", "-o", "wide"]).await;
    let ls_stdout = String::from_utf8_lossy(&ls.stdout).into_owned();
    let ls_stderr = String::from_utf8_lossy(&ls.stderr).into_owned();
    let row = format!(
        "HOSTNAME PROXY:  the hostname proxy is not serving: {reason}. Minimal retries on \
         its own. Run `min ls -o wide` again to check."
    );
    assert!(
        ls_stdout.lines().any(|line| line == row),
        "ls must name the cause on its HOSTNAME PROXY row, got: {ls_stdout}"
    );
    assert!(
        reason.contains("Remedy"),
        "the daemon's reason carries the remedy, got: {reason}"
    );
    assert_eq!(
        ls_stdout.matches(&reason).count(),
        1,
        "ls names the cause once, got: {ls_stdout}"
    );
    assert!(
        !ls_stderr.contains("hostname proxy is not serving"),
        "ls prints the cause on stdout only, got stderr: {ls_stderr}"
    );
    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();
    let activate_stderr = run_min_stderr(
        &args,
        &[
            "-C",
            project.path().to_str().unwrap(),
            "session",
            "start",
            "--detach",
            "--name",
            "remedy-report",
        ],
    )
    .await;
    assert!(
        !activate_stderr.contains("warning: the hostname proxy is not serving"),
        "activate prints no separate warning, got: {activate_stderr}"
    );
    assert_eq!(
        activate_stderr.matches(&reason).count(),
        1,
        "activate names the cause once, got: {activate_stderr}"
    );
    // Piped, the result line has no mark.
    assert!(
        activate_stderr.contains(&format!(
            "Started remedy-report  session · remedy-report.min.internal\n  the hostname proxy \
             is not serving: {reason}"
        )),
        "the host line must carry the cause in place of the resolution, got: {activate_stderr}"
    );
    assert!(
        !activate_stderr.contains("opens through the HTTP proxy at"),
        "a down proxy is never named as the route, got: {activate_stderr}"
    );

    drop(held);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), retry).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ls_warning_clears_on_recovery() {
    let (daemon, args) = setup().await;
    let (held, retry) = hold_proxy_port_and_start_retry(&daemon.server.state).await;
    let _reason = wait_for_routing_failure(&args).await;

    let before =
        String::from_utf8_lossy(&run_min(&args, &["ls", "-o", "wide"]).await.stdout).into_owned();
    assert!(
        before.contains("HOSTNAME PROXY:  the hostname proxy is not serving"),
        "ls must name the cause while the port is held, got: {before}"
    );

    // A native daemon has no host-loopback publish gate, so the retry clears the note once it
    // binds.
    drop(held);
    tokio::time::timeout(std::time::Duration::from_secs(5), retry)
        .await
        .expect("the startup retry must finish once the port frees")
        .expect("the startup retry must not panic");

    let after = run_min(&args, &["ls", "-o", "wide"]).await;
    let after = format!(
        "{}{}",
        String::from_utf8_lossy(&after.stdout),
        String::from_utf8_lossy(&after.stderr)
    );
    assert!(
        !after.contains("the hostname proxy is not serving"),
        "the warning must clear without a daemon restart, got: {after}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn min_prints_discovered_proxy_port() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use minimald::server::{
        RetryBackoff, retry_hostname_proxy_until_serving, retry_zone_answerer_until_serving,
    };
    use minimald_rpc::ListSessions;

    let (daemon, args) = setup().await;
    let compressed = RetryBackoff::new(
        std::time::Duration::from_millis(5),
        std::time::Duration::from_millis(40),
    );
    tokio::join!(
        retry_hostname_proxy_until_serving(
            daemon.server.state.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            compressed,
        ),
        retry_zone_answerer_until_serving(
            daemon.server.state.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            compressed,
        ),
    );

    let mut client = connect_daemon(&args).await.unwrap();
    let resp = client.oneshot_rpc::<ListSessions>(()).await.unwrap();
    let port = resp
        .hostname_proxy_port
        .expect("the daemon must report the port its proxy ended up on");
    assert_ne!(port, 0, "port 0 is a request for a port, not an answer");
    let answerer_port = resp
        .zone_answerer_port
        .expect("the daemon must report the port its answerer ended up on");
    assert_ne!(
        answerer_port, 0,
        "port 0 is a request for a port, not an answer"
    );
    assert!(
        resp.hostname_routing_unavailable.is_none(),
        "auto-selecting a port is not a fault, got: {:?}",
        resp.hostname_routing_unavailable
    );

    tokio::net::TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
        .await
        .expect("the discovered port must be listening");

    let out = run_min(&args, &["ls", "-o", "wide"]).await;
    let ls_stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        ls_stdout.contains(&format!("HOSTNAME PROXY:  listening on 127.0.0.1:{port}")),
        "`min ls` must print the discovered port, got: {ls_stdout}"
    );
    assert!(
        ls_stdout.contains("as the HTTP proxy for <box>.min.internal names"),
        "the line must say what the port is for, got: {ls_stdout}"
    );
    assert!(
        ls_stdout.contains(&format!(
            "DNS SERVICE:     listening on 127.0.0.1:{answerer_port} (UDP)"
        )),
        "`min ls` must print the answerer's port beside the proxy's, got: {ls_stdout}"
    );
    assert!(
        ls_stdout.contains("(UDP) for *.min.internal"),
        "the answerer line must say what the port is for, got: {ls_stdout}"
    );
}

/// The native arm cannot be driven through the binary: the verdict reads the host's own resolver
/// files, which a test cannot rewrite. Its decision table runs in `resolver`'s tests, and its
/// wording is checked here by feeding the native verdict to the formatter `cmd_ls` prints from.
/// `resolver`'s `activate_and_ls_report_native_surface_verdict_on_host` runs the positive arm on a
/// real host and shares this name's prefix, so one test filter runs both.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn activate_and_ls_report_native_surface() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use minimald::server::{
        RetryBackoff, retry_hostname_proxy_until_serving, retry_zone_answerer_until_serving,
    };
    use minimald_rpc::ListSessions;

    let (daemon, args) = setup().await;
    let compressed = RetryBackoff::new(
        std::time::Duration::from_millis(5),
        std::time::Duration::from_millis(40),
    );
    tokio::join!(
        retry_hostname_proxy_until_serving(
            daemon.server.state.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            compressed,
        ),
        retry_zone_answerer_until_serving(
            daemon.server.state.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            compressed,
        ),
    );

    let mut client = connect_daemon(&args).await.unwrap();
    let mut resp = client.oneshot_rpc::<ListSessions>(()).await.unwrap();
    let port = resp
        .hostname_proxy_port
        .expect("the proxy must report the port it landed on");
    let _answerer_port = resp
        .zone_answerer_port
        .expect("the answerer must report the port it landed on");
    assert!(
        resp.answerer_bound,
        "a daemon whose answerer serves reports it bound"
    );

    let out = run_min(&args, &["ls", "-o", "wide"]).await;
    let ls_stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        ls_stdout.contains("BOX NAMES:       <box>.min.internal opens through the HTTP proxy at"),
        "`min ls` must report the proxy as the live surface on a hook-less host, got: {ls_stdout}"
    );
    assert!(
        ls_stdout.contains(&format!(
            "opens through the HTTP proxy at 127.0.0.1:{port}; finish setup: min finalize-install"
        )),
        "the surface row must name where the proxy serves and end with the install clause: \
         {ls_stdout}"
    );
    for native in ["resolves on this machine", "at its name on this machine"] {
        assert!(
            !ls_stdout.contains(native),
            "a host with no hook must not be told native DNS is live ({native}): {ls_stdout}"
        );
    }

    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "# test minimal.toml\n[stack]\nuse = \"shell\"\n",
    )
    .unwrap();
    let activate_stderr = run_min_stderr(
        &args,
        &[
            "-C",
            project.path().to_str().unwrap(),
            "session",
            "start",
            "--detach",
            "--name",
            "native-surface",
        ],
    )
    .await;
    assert!(
        activate_stderr.contains(&format!(
            "Started native-surface  session · native-surface.min.internal\n  opens through \
             the HTTP proxy at 127.0.0.1:{port}; finish setup: min finalize-install\n"
        )),
        "activate must name the box, the proxy's port and the install clause, got: \
         {activate_stderr}"
    );
    assert_eq!(
        activate_stderr
            .matches("opens through the HTTP proxy")
            .count(),
        1,
        "a default start says how the name opens once, got: {activate_stderr}"
    );
    assert!(
        !activate_stderr.contains("names: "),
        "no separate names: line prints, got: {activate_stderr}"
    );
    assert!(
        !activate_stderr.contains("on this machine"),
        "a host with no hook must not be told native DNS is live: {activate_stderr}"
    );
    assert!(
        !activate_stderr.contains("HOSTNAME PROXY:") && !activate_stderr.contains("BOX NAMES:"),
        "the two old lines are gone from the start, got: {activate_stderr}"
    );
    assert!(
        !activate_stderr.contains("note:") && !activate_stderr.contains("#!/bin/sh"),
        "a session start prints no advisory and no setup script, got: {activate_stderr}"
    );

    // A box that reports its own range address: the BOX NAMES row reads the own-address form only
    // when a box proves it is off the `127.0.0.1` fallback.
    resp.box_networks.insert(
        boxes::SessionId::parse_str("00000000-0000-0000-0000-000000000001").unwrap(),
        minimald_rpc::BoxNetworkFacts {
            loopback_address: Some(Ipv4Addr::new(127, 0, 64, 2)),
            egress_posture: None,
            at_fallback: Some(false),
        },
    );
    let mut native_out = Vec::new();
    format_ls(
        &mut native_out,
        &resp,
        Some(resolver::LiveSurface::Native),
        None,
    )
    .unwrap();
    let native_ls = String::from_utf8(native_out).unwrap();
    assert!(
        native_ls.contains("BOX NAMES:       <box>.min.internal opens at its name on this machine"),
        "`min ls` must say native DNS is the live surface when the three facts hold, got: \
         {native_ls}"
    );
    assert!(
        native_ls.contains(&format!(
            "; the HTTP proxy at 127.0.0.1:{port} opens it too"
        )),
        "the native arm keeps the proxy's half beside it (NET-019): {native_ls}"
    );
    assert!(
        !native_ls.contains("note:")
            && !native_ls.contains("Configure the host's resolver")
            && !native_ls.contains("min finalize-install"),
        "a host the verdict calls native is a finished one: no advisory and no install \
         clause rides its list, got: {native_ls}"
    );
    let finished = resolver::host_line(
        &resolver::LiveSurface::Native,
        Some(port),
        resolver::HostInstall::default(),
    );
    assert_eq!(
        finished, None,
        "a finished native host's start prints its result line alone, with no clause"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ls_keeps_detail_rows_and_name_surface_clause() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use minimald::server::{
        RetryBackoff, retry_hostname_proxy_until_serving, retry_zone_answerer_until_serving,
    };
    use minimald_rpc::ListSessions;

    let (daemon, args) = setup().await;
    let compressed = RetryBackoff::new(
        std::time::Duration::from_millis(5),
        std::time::Duration::from_millis(40),
    );
    tokio::join!(
        retry_hostname_proxy_until_serving(
            daemon.server.state.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            compressed,
        ),
        retry_zone_answerer_until_serving(
            daemon.server.state.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            compressed,
        ),
    );
    let mut client = connect_daemon(&args).await.unwrap();
    let resp = client.oneshot_rpc::<ListSessions>(()).await.unwrap();
    let port = resp.hostname_proxy_port.expect("the proxy's port");
    let answerer_port = resp.zone_answerer_port.expect("the answerer's port");

    let out = run_min(&args, &["ls", "-o", "wide"]).await;
    let ls_stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let row = |prefix: &str| {
        ls_stdout
            .lines()
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("a `{prefix}` row in:\n{ls_stdout}"))
            .to_string()
    };
    assert!(
        row("HOSTNAME PROXY:").contains(&format!("listening on 127.0.0.1:{port}")),
        "the proxy detail row stays, with the port: {ls_stdout}"
    );
    assert!(
        row("DNS SERVICE:").contains(&format!("listening on 127.0.0.1:{answerer_port} (UDP)")),
        "the answerer detail row stays, with the port: {ls_stdout}"
    );
    let surface = row("BOX NAMES:");
    assert!(
        surface.ends_with("; finish setup: min finalize-install"),
        "the surface row ends with the install clause while the install is unfinished: \
         {surface}"
    );
    assert_eq!(
        ls_stdout.matches("min finalize-install").count(),
        1,
        "the pointer prints once, on the surface row alone: {ls_stdout}"
    );
    let start = resolver::host_line(
        &resolver::LiveSurface::Proxy,
        Some(port),
        resolver::HostInstall::default(),
    )
    .expect("the proxy is the path");
    assert!(
        start.ends_with("; finish setup: min finalize-install"),
        "both verbs end with the same install clause: {start}"
    );
}

// --- the VM-backed host's answerer lines ---

/// `scripts/session-e2e.sh` parses the `DNS SERVICE` line from a real host's `min ls`, so its
/// wording is a contract.
#[test]
fn ls_names_the_vm_host_daemon_as_the_zone_answerer() {
    let resp = ListSessionsResponse {
        box_networks: Default::default(),
        daemon_version: None,
        daemon_epoch: None,
        hostname_routing_unavailable: None,
        hostname_proxy_port: None,
        zone_answerer_port: None,
        answerer_bound: false,
        resource_pool: None,
        sessions: Vec::new(),
    };

    let mut out = Vec::new();
    format_ls(
        &mut out,
        &resp,
        Some(resolver::LiveSurface::Native),
        Some(minimald_rpc::AnswererStatusReply {
            answerer: minimald_rpc::ZoneAnswererStatus::Holder { port: 7_656 },
            proxy_down: None,
        }),
    )
    .unwrap();
    let holder_ls = String::from_utf8(out).unwrap();
    assert!(
        holder_ls.contains("DNS SERVICE:     this VM's host daemon answers its box names"),
        "the list names who answers the zone on a VM-backed host: {holder_ls}"
    );
    assert!(
        holder_ls.contains("answers its box names on 127.0.0.1:7656 (UDP)"),
        "the line names this VM's minvmd as the holder: {holder_ls}"
    );
    // No box is listed, so none proves it is off the `127.0.0.1` fallback, and the row reads the
    // fallback form.
    assert!(
        holder_ls.contains("BOX NAMES:       <box>.min.internal resolves on this machine"),
        "the VM-host verdict rides the list like a native one: {holder_ls}"
    );
    assert!(
        holder_ls.ends_with("\n\n"),
        "the answerer lines are separated from the list body by a blank line: {holder_ls}"
    );

    let mut out = Vec::new();
    format_ls(
        &mut out,
        &resp,
        Some(resolver::LiveSurface::Proxy),
        Some(minimald_rpc::AnswererStatusReply {
            answerer: minimald_rpc::ZoneAnswererStatus::PortHeldNoChannel { port: 7_656 },
            proxy_down: None,
        }),
    )
    .unwrap();
    let held_ls = String::from_utf8(out).unwrap();
    assert!(
        held_ls.contains("DNS SERVICE:     box names are not answered"),
        "a port held by a process no channel reaches is not an answered zone: {held_ls}"
    );
    assert!(
        !held_ls.contains("answers this VM's box names")
            && !held_ls.contains("answers its box names"),
        "the no-channel arm must not claim an answer: {held_ls}"
    );
    assert!(
        held_ls.contains(
            "BOX NAMES:       <box>.min.internal: the hostname proxy is not serving; finish \
             setup: min finalize-install"
        ),
        "the no-channel verdict reads the proxy: {held_ls}"
    );

    let mut out = Vec::new();
    format_ls(
        &mut out,
        &resp,
        None,
        Some(minimald_rpc::AnswererStatusReply {
            answerer: minimald_rpc::ZoneAnswererStatus::Starting,
            proxy_down: None,
        }),
    )
    .unwrap();
    let starting_ls = String::from_utf8(out).unwrap();
    assert_eq!(
        starting_ls, "",
        "a status with nothing to say yet prints nothing: {starting_ls}"
    );
}

#[test]
fn ls_keeps_the_answerer_row_beside_a_down_proxy() {
    let resp = ListSessionsResponse {
        box_networks: Default::default(),
        daemon_version: None,
        daemon_epoch: None,
        hostname_routing_unavailable: None,
        hostname_proxy_port: None,
        zone_answerer_port: None,
        answerer_bound: false,
        resource_pool: None,
        sessions: Vec::new(),
    };

    let mut out = Vec::new();
    format_ls(
        &mut out,
        &resp,
        None,
        Some(minimald_rpc::AnswererStatusReply {
            answerer: minimald_rpc::ZoneAnswererStatus::Holder { port: 7_656 },
            proxy_down: Some(minimald_rpc::ProxyDown {
                port: 19_911,
                cause: minimald_rpc::ProxyDownCause::PortHeld,
            }),
        }),
    )
    .unwrap();
    let held_ls = String::from_utf8(out).unwrap();
    assert!(
        held_ls.contains("DNS SERVICE:     this VM's host daemon answers its box names"),
        "the answerer row prints even while the proxy is down: {held_ls}"
    );
    assert!(
        held_ls.contains("answers its box names on 127.0.0.1:7656 (UDP)"),
        "and it still names the holder: {held_ls}"
    );
    assert!(
        held_ls.contains(
            "HOSTNAME PROXY:  the hostname proxy is not serving: another \
             program on this machine holds 127.0.0.1:19911"
        ),
        "the cause names itself on a row of its own: {held_ls}"
    );
    assert!(
        !held_ls.contains("box names open only through it"),
        "the cause row must not claim to be the surface the names resolve through: {held_ls}"
    );
    assert!(
        held_ls.ends_with("\n\n"),
        "the two rows carry the blank line before the body: {held_ls}"
    );

    let mut out = Vec::new();
    format_ls(
        &mut out,
        &resp,
        None,
        Some(minimald_rpc::AnswererStatusReply {
            answerer: minimald_rpc::ZoneAnswererStatus::Starting,
            proxy_down: Some(minimald_rpc::ProxyDown {
                port: 19_917,
                cause: minimald_rpc::ProxyDownCause::PublishUnconfirmed,
            }),
        }),
    )
    .unwrap();
    let unconfirmed_ls = String::from_utf8(out).unwrap();
    assert!(
        !unconfirmed_ls.contains("DNS SERVICE:"),
        "the pre-acquisition state still prints no answerer row: {unconfirmed_ls}"
    );
    assert!(
        unconfirmed_ls.starts_with("HOSTNAME PROXY:  the hostname proxy is not confirmed yet"),
        "the unconfirmed publish is the row that prints: {unconfirmed_ls}"
    );
    assert!(
        unconfirmed_ls.ends_with("\n\n"),
        "a cause row on its own still separates the header from the body: {unconfirmed_ls}"
    );

    let mut out = Vec::new();
    format_ls(
        &mut out,
        &resp,
        None,
        Some(minimald_rpc::AnswererStatusReply {
            answerer: minimald_rpc::ZoneAnswererStatus::Holder { port: 7_656 },
            proxy_down: None,
        }),
    )
    .unwrap();
    let plain_ls = String::from_utf8(out).unwrap();
    assert!(
        !plain_ls.contains("HOSTNAME PROXY:"),
        "a reply without a cause prints no proxy row: {plain_ls}"
    );

    let reported = ListSessionsResponse {
        box_networks: Default::default(),
        hostname_proxy_port: Some(7_654),
        ..resp.clone()
    };
    let down_reply = minimald_rpc::AnswererStatusReply {
        answerer: minimald_rpc::ZoneAnswererStatus::Holder { port: 7_656 },
        proxy_down: Some(minimald_rpc::ProxyDown {
            port: 19_911,
            cause: minimald_rpc::ProxyDownCause::PortHeld,
        }),
    };
    for surface in [resolver::LiveSurface::Native, resolver::LiveSurface::Proxy] {
        let mut out = Vec::new();
        format_ls(
            &mut out,
            &reported,
            Some(surface.clone()),
            Some(down_reply.clone()),
        )
        .unwrap();
        let ls = String::from_utf8(out).unwrap();
        assert_eq!(
            ls.matches("HOSTNAME PROXY:").count(),
            1,
            "the cause prints on one proxy row: {ls}"
        );
        assert_eq!(
            ls.matches("another program on this machine holds 127.0.0.1:19911")
                .count(),
            1,
            "the cause is named exactly once: {ls}"
        );
        assert!(
            !ls.contains("listening on 127.0.0.1:7654"),
            "a down proxy is not listed as listening: {ls}"
        );
        assert!(
            !ls.contains("also listens") && !ls.contains("opens through the HTTP proxy at"),
            "the surface row does not name a down proxy as serving: {ls}"
        );
        assert!(
            ls.contains("BOX NAMES:") && ls.contains("not serving"),
            "the surface row agrees the proxy is not serving: {ls}"
        );
    }
}

#[test]
fn ls_across_vms_names_one_proxy_verdict_per_vm() {
    let listing = |vm: &str, proxy_port: u16| VmListing {
        vm: vm.to_string(),
        resp: ListSessionsResponse {
            box_networks: Default::default(),
            daemon_version: None,
            daemon_epoch: None,
            hostname_routing_unavailable: None,
            hostname_proxy_port: Some(proxy_port),
            zone_answerer_port: None,
            answerer_bound: false,
            resource_pool: None,
            sessions: Vec::new(),
        },
        control_sock: None,
        running: true,
    };
    let listings = vec![listing("default", 7_654), listing("alpha", 7_655)];
    let answerers = vec![
        Some(minimald_rpc::AnswererStatusReply {
            answerer: minimald_rpc::ZoneAnswererStatus::Holder { port: 7_656 },
            proxy_down: Some(minimald_rpc::ProxyDown {
                port: 19_911,
                cause: minimald_rpc::ProxyDownCause::PortHeld,
            }),
        }),
        Some(minimald_rpc::AnswererStatusReply {
            answerer: minimald_rpc::ZoneAnswererStatus::Registered { port: 7_656 },
            proxy_down: None,
        }),
    ];
    for down_surface in [resolver::LiveSurface::Native, resolver::LiveSurface::Proxy] {
        let mut out = Vec::new();
        format_ls_across_vms(
            &mut out,
            &listings,
            &[
                Some(down_surface.clone()),
                Some(resolver::LiveSurface::Proxy),
            ],
            &answerers,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let rows_of = |prefix: &str, vm: &str| -> Vec<String> {
            text.lines()
                .filter(|l| {
                    l.strip_prefix(prefix)
                        .is_some_and(|rest| rest.trim_start().starts_with(&format!("{vm} ")))
                })
                .map(str::to_string)
                .collect()
        };

        let default_proxy = rows_of("HOSTNAME PROXY:", "default");
        assert_eq!(
            default_proxy.len(),
            1,
            "the down VM's cause prints on one proxy row:\n{text}"
        );
        assert!(
            default_proxy
                .iter()
                .all(|row| row.contains("another program on this machine holds 127.0.0.1:19911")),
            "the down VM's proxy row is its cause row:\n{text}"
        );
        assert!(
            !text.contains("listening on 127.0.0.1:7654"),
            "a down proxy is not listed as listening:\n{text}"
        );
        assert_eq!(
            text.matches("another program on this machine holds 127.0.0.1:19911")
                .count(),
            1,
            "the down VM's cause is named exactly once:\n{text}"
        );
        let default_surface = rows_of("BOX NAMES:", "default");
        assert_eq!(default_surface.len(), 1, "got:\n{text}");
        assert!(
            !default_surface[0].contains("also listens")
                && !default_surface[0].contains("opens through the HTTP proxy at"),
            "the down VM's surface row does not name its proxy as serving:\n{text}"
        );
        assert!(
            !default_surface[0].contains("HTTP proxy"),
            "the down VM's surface row names no proxy to open it through:\n{text}"
        );

        let alpha_proxy = rows_of("HOSTNAME PROXY:", "alpha");
        assert_eq!(alpha_proxy.len(), 1, "got:\n{text}");
        assert!(
            alpha_proxy[0].ends_with(
                "listening on 127.0.0.1:7655 as the HTTP proxy for <box>.min.internal names",
            ),
            "the serving VM's proxy row is unchanged:\n{text}"
        );
        let alpha_surface = rows_of("BOX NAMES:", "alpha");
        assert_eq!(alpha_surface.len(), 1, "got:\n{text}");
        assert!(
            alpha_surface[0].contains("opens through the HTTP proxy at 127.0.0.1:7655"),
            "the serving VM's surface row still names its proxy:\n{text}"
        );
    }
}

// --- retired surfaces ---

/// A client crate cannot reach the daemon's build flags, so this scans the daemon's sources and
/// manifests for the retired mTLS proxy, client-certificate RPC and `ssh-forward` feature.
#[test]
fn retired_surfaces_absent() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/minimal sits two levels below the workspace root");

    let source = |rel: &str| {
        std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("readable source {rel}: {e}"))
    };

    let retired_surfaces: &[(&str, &[&str])] = &[
        (
            "crates/minimald/src/net/proxy.rs",
            &[
                "HTTPS_PROXY_PORT",
                "CertAuthority",
                "serve_https",
                "tokio_rustls",
                "networking-proxy",
            ],
        ),
        (
            "crates/minimald/src/server.rs",
            &["mtls", "7655", "cert_authority", "networking-proxy"],
        ),
        (
            "crates/minimald/src/rpc.rs",
            &[
                "IssueClientCert",
                "mtls_proxy_unavailable",
                "networking-proxy",
            ],
        ),
        ("crates/minimald/src/main.rs", &["networking-proxy", "7655"]),
        (
            "crates/minimald/src/connection.rs",
            &[
                "feature = \"ssh-forward\"",
                "feature = \"networking-proxy\"",
            ],
        ),
        (
            "crates/minimald/Cargo.toml",
            &[
                "networking-proxy",
                "ssh-forward",
                "rcgen",
                "rustls",
                "tokio-rustls",
            ],
        ),
        (
            "crates/minimald-rpc/src/lib.rs",
            &["IssueClientCert", "mtls_proxy_unavailable"],
        ),
        ("Cargo.toml", &["rcgen"]),
        ("justfile", &["networking-proxy", "{{features}}"]),
        ("crates/minimal/src/diag/collect.rs", &["client.pem"]),
        ("crates/minimald/src/net/answerer.rs", &[":7655"]),
        ("crates/minvmd/src/net/answerer.rs", &[":7655"]),
    ];
    for (rel, retired) in retired_surfaces.iter().copied() {
        let text = source(rel);
        for &token in retired {
            assert!(
                !text.contains(token),
                "{rel} still names the retired surface `{token}` (NET-109)"
            );
        }
    }
}

#[test]
fn login_runs_auth_login() {
    use clap::{CommandFactory as _, Parser as _};

    let cli = Cli::try_parse_from(["min", "login", "--device"]).expect("min login --device parses");
    let Some(Command::Login(AuthLoginArgs { device })) = cli.command else {
        panic!("min login must parse into the auth login arguments");
    };
    assert!(device, "--device reaches the sign-in");

    let mut cmd = Cli::command();
    let login = cmd
        .find_subcommand_mut("login")
        .expect("min login is a command");
    assert!(login.is_hide_set(), "min login is hidden from min --help");
    let help = login.render_long_help().to_string();
    assert!(
        help.contains("Sign in to GitHub (the same as min auth login)"),
        "min login --help must describe the GitHub sign-in, got: {help}"
    );
    assert!(
        help.contains("--device"),
        "min login --help lists --device: {help}"
    );
    for retired in ["mint", "certificate", "reverse proxy"] {
        assert!(
            !help.contains(retired),
            "min login --help still names `{retired}`: {help}"
        );
    }

    let Err(err) = Cli::try_parse_from(["min", "login", "--cert-dir", "/tmp/certs"]) else {
        panic!("--cert-dir is retired and must not parse");
    };
    assert!(
        err.to_string().contains("--cert-dir"),
        "the refusal must name the retired flag, got: {err}"
    );
}

#[test]
fn session_list_decodes_without_mtls_field() {
    let resp = ListSessionsResponse {
        box_networks: Default::default(),
        daemon_version: Some("test".to_string()),
        daemon_epoch: None,
        hostname_routing_unavailable: None,
        hostname_proxy_port: None,
        zone_answerer_port: None,
        answerer_bound: false,
        resource_pool: None,
        sessions: vec![],
    };

    let json = serde_json_lenient::to_string(&resp).unwrap();
    assert!(
        !json.contains("mtls_proxy_unavailable"),
        "the serialized reply must not carry the retired field: {json}"
    );

    let decoded: ListSessionsResponse = serde_json_lenient::from_str(&json).unwrap();
    assert_eq!(decoded.daemon_version.as_deref(), Some("test"));
    assert!(decoded.sessions.is_empty());

    let older = r#"{"daemon_version":"old","mtls_proxy_unavailable":"still here","sessions":[]}"#;
    let from_older: ListSessionsResponse = serde_json_lenient::from_str(older).unwrap();
    assert_eq!(from_older.daemon_version.as_deref(), Some("old"));
    assert!(from_older.sessions.is_empty());
}

// --- helpers ---

async fn create_session(daemon: &common::TestDaemon, name: &str) -> SessionId {
    let project_path =
        camino::Utf8PathBuf::from_path_buf(std::env::current_dir().unwrap()).unwrap();
    let abs_path = paths::HostAbsPath::try_new(project_path).unwrap();
    create_session_at(daemon, name, abs_path).await
}

/// Like [`create_session`] but at `project_path`, so smart-attach resolution can match it.
async fn create_session_at(
    daemon: &common::TestDaemon,
    name: &str,
    project_path: paths::HostAbsPath,
) -> SessionId {
    create_session_with(
        daemon,
        name,
        project_path,
        boxes::NetworkMode::NoNet,
        boxes::BoxPolicy::default(),
    )
    .await
}

async fn create_session_with(
    daemon: &common::TestDaemon,
    name: &str,
    project_path: paths::HostAbsPath,
    network: boxes::NetworkMode,
    policy: boxes::BoxPolicy,
) -> SessionId {
    let mut client = daemon.server.connect().await;

    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, CreateSessionRequest,
        FinalizeSession, FinalizeSessionRequest,
    };
    let request = CreateSessionRequest::new(name, project_path, network, policy);
    let id = match client.call::<CreateSession>(&request).await {
        minimald_rpc::CreateSessionReply::Ok(r) => r.id,
        minimald_rpc::CreateSessionReply::Err { error, .. } => {
            panic!("CreateSession failed: {error}")
        }
    };
    // The workspace is empty, so the composition has no patches and finalize skips the marker
    // check.
    match client
        .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
            session_id: id,
            contribution: Default::default(),
        })
        .await
    {
        minimald_rpc::Errorable::Ok(r) => unwrap_ready(r),
        minimald_rpc::Errorable::Err { error } => {
            panic!("ConfigureLoadout failed: {error}")
        }
    }
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        minimald_rpc::Errorable::Ok(_) => {}
        minimald_rpc::Errorable::Err { error } => {
            panic!("FinalizeSession failed: {error}")
        }
    }
    id
}

async fn create_session_with_policy(
    daemon: &common::TestDaemon,
    name: &str,
    network: boxes::NetworkMode,
    policy: boxes::BoxPolicy,
) -> SessionId {
    let project_path =
        camino::Utf8PathBuf::from_path_buf(std::env::current_dir().unwrap()).unwrap();
    let abs_path = paths::HostAbsPath::try_new(project_path).unwrap();
    create_session_with(daemon, name, abs_path, network, policy).await
}

// --- net forward ---

async fn spawn_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        loop {
            let Ok((conn, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(conn);
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (port, server)
}

/// A loopback port nothing is bound to: binds :0, reads the port and drops the socket.
async fn free_loopback_port() -> u16 {
    let probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

/// Connects to `127.0.0.1:port`, retrying: the forward's listener appears a moment after the spawn.
async fn connect_with_retry(port: u16) -> tokio::net::TcpStream {
    let mut last = None;
    for _ in 0..500 {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(stream) => return stream,
            Err(e) => {
                last = Some(e);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
    }
    panic!("nothing ever listened on 127.0.0.1:{port}: {last:?}");
}

fn global_args_for_task(args: &GlobalArgs) -> GlobalArgs {
    GlobalArgs {
        minimal_dir: args.minimal_dir.clone(),
        ..Default::default()
    }
}

/// The session is `host_ip`, so the box shares this process's network namespace and the echo
/// server stands in for the in-box service.
#[tokio::test]
async fn net_forward_relays_over_ssh_channel() {
    let (daemon, args) = setup().await;
    let _id = create_session_with_policy(
        &daemon,
        "web",
        boxes::NetworkMode::HostNet,
        boxes::BoxPolicy::default(),
    )
    .await;

    let (box_port, echo) = spawn_echo_server().await;
    let local_port = free_loopback_port().await;
    let forward_args = global_args_for_task(&args);
    let forward = tokio::spawn(async move {
        cmd_net_forward(
            &forward_args,
            NetForwardArgs {
                session: "web".to_string(),
                spec: format!("{local_port}:{box_port}"),
            },
        )
        .await
    });

    for round in 0..2 {
        let mut conn = connect_with_retry(local_port).await;
        conn.write_all(b"ping").await.expect("write to the forward");
        let mut echoed = [0u8; 4];
        conn.read_exact(&mut echoed)
            .await
            .expect("read the box's answer back through the forward");
        assert_eq!(
            echoed, *b"ping",
            "connection {round} must relay through the box port"
        );
    }

    forward.abort();
    echo.abort();
}

#[tokio::test]
async fn net_forward_survives_a_refused_box_port() {
    let (daemon, args) = setup().await;
    let _id = create_session_with_policy(
        &daemon,
        "web",
        boxes::NetworkMode::HostNet,
        boxes::BoxPolicy::default(),
    )
    .await;

    let box_port = free_loopback_port().await;
    let local_port = free_loopback_port().await;
    let forward_args = global_args_for_task(&args);
    let forward = tokio::spawn(async move {
        cmd_net_forward(
            &forward_args,
            NetForwardArgs {
                session: "web".to_string(),
                spec: format!("{local_port}:{box_port}"),
            },
        )
        .await
    });

    // A refused dial ends in a reset or a clean EOF: a socket dropped with unread data in its
    // receive queue resets, and one dropped after the bytes were read ends cleanly.
    let mut refused = connect_with_retry(local_port).await;
    refused.write_all(b"ping").await.unwrap();
    let mut seen = Vec::new();
    match refused.read_to_end(&mut seen).await {
        Ok(n) => assert_eq!(
            n, 0,
            "a refused dial must close the connection, got: {seen:?}"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => panic!("a refused dial must close the connection, got: {e}"),
    }
    drop(refused);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", box_port))
        .await
        .expect("the box port is free for the service to take");
    let echo = tokio::spawn(async move {
        loop {
            let Ok((conn, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(conn);
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });

    let mut conn = connect_with_retry(local_port).await;
    conn.write_all(b"ping").await.expect("write to the forward");
    let mut echoed = [0u8; 4];
    conn.read_exact(&mut echoed)
        .await
        .expect("read the box's answer back through the forward");
    assert_eq!(echoed, *b"ping", "the forward must relay after a refusal");

    forward.abort();
    echo.abort();
}

#[tokio::test]
async fn net_forward_closes_with_session() {
    let (daemon, args) = setup().await;
    let _id = create_session_with_policy(
        &daemon,
        "web",
        boxes::NetworkMode::HostNet,
        boxes::BoxPolicy::default(),
    )
    .await;

    let (box_port, echo) = spawn_echo_server().await;
    let local_port = free_loopback_port().await;
    let forward_args = global_args_for_task(&args);
    let forward = tokio::spawn(async move {
        cmd_net_forward(
            &forward_args,
            NetForwardArgs {
                session: "web".to_string(),
                spec: format!("{local_port}:{box_port}"),
            },
        )
        .await
    });

    let mut conn = connect_with_retry(local_port).await;
    conn.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    conn.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, *b"ping");
    drop(conn);

    let out = run_min(&args, &["box", "rm", "--force", "web"]).await;
    assert!(
        out.status.success(),
        "min box rm --force: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    tokio::time::timeout(std::time::Duration::from_secs(5), forward)
        .await
        .expect("the forward must end once its session is destroyed")
        .expect("the forward task must not panic")
        .expect("the forward must exit cleanly");
    echo.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn net_forward_announces_the_bound_local_port() {
    let (daemon, args) = setup().await;
    let _id = create_session_with_policy(
        &daemon,
        "web",
        boxes::NetworkMode::HostNet,
        boxes::BoxPolicy::default(),
    )
    .await;

    let (box_port, echo) = spawn_echo_server().await;
    let minimal_dir = args
        .minimal_dir
        .as_ref()
        .expect("setup points at a tempdir");
    let config_dir = tempfile::TempDir::new().unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(["net", "forward", "web", &format!("0:{box_port}")])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("the min binary should be invocable");

    // Tracing also writes to stderr, so skip ahead to the announcement line.
    let mut stderr = tokio::io::BufReader::new(child.stderr.take().expect("stderr is piped"));
    let line = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut line = String::new();
        loop {
            line.clear();
            let n = stderr
                .read_line(&mut line)
                .await
                .expect("reading the forward's stderr");
            assert!(n > 0, "the forward closed stderr before announcing");
            if line.contains("Forwarding localhost:") {
                return line;
            }
        }
    })
    .await
    .expect("the forward must announce its listener");

    let announced = line
        .split_once("localhost:")
        .and_then(|(_, rest)| rest.split_once(' ').map(|(port, _)| port))
        .unwrap_or_else(|| panic!("announcement must name the bound port: {line}"));
    let announced_port: u16 = announced
        .parse()
        .unwrap_or_else(|_| panic!("announced port must be numeric: {line}"));
    assert_ne!(announced_port, 0, "the bound port must be non-zero: {line}");

    let mut conn = connect_with_retry(announced_port).await;
    conn.write_all(b"ping").await.expect("write to the forward");
    let mut echoed = [0u8; 4];
    conn.read_exact(&mut echoed)
        .await
        .expect("read the box's answer back through the forward");
    assert_eq!(echoed, *b"ping", "the forward must relay on the bound port");

    child.kill().await.ok();
    echo.abort();
}

// --- task run stdin pipe ---

/// `min task run` must exit once the task exits, even when its stdin is a pipe whose writer stays
/// open.
///
/// Linux-only for the same reason as [`run_min`]: the spawned binary resolves the native
/// `local-minimald` host socket, which the harness daemon serves on a UDS. macOS resolves
/// `local-minvmd` instead.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn task_run_exits_with_held_open_stdin_pipe() {
    let (daemon, args) = setup().await;
    let minimal_dir = args
        .minimal_dir
        .as_ref()
        .expect("setup points at a tempdir");

    // A VCS root so the headless upload gate passes.
    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "[tasks.e2e-echo]\necho = \"TASK_RUN_STDIN_OK\"\n",
    )
    .unwrap();

    let config_dir = tempfile::TempDir::new().unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .env("MIN_PROVIDER", "local")
        .args(["--minimal-dir".as_ref(), minimal_dir.as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .arg("--no-input")
        .args(["-C".as_ref(), project.path().as_os_str()])
        .args(["task", "run", "e2e-echo"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the min binary should be invocable");

    // Hold the write end open for the whole run: dropping it would EOF the child's stdin and mask
    // the hang.
    let _held_stdin = child.stdin.take().expect("stdin is piped");

    let status = tokio::time::timeout(std::time::Duration::from_secs(30), child.wait())
        .await
        .expect("min task run must exit even though its stdin pipe stays open")
        .expect("waiting for min task run");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(
        &mut child.stdout.take().expect("stdout is piped"),
        &mut stdout,
    )
    .await
    .unwrap();
    tokio::io::AsyncReadExt::read_to_end(
        &mut child.stderr.take().expect("stderr is piped"),
        &mut stderr,
    )
    .await
    .unwrap();

    // This harness has no packages, so the entrypoint cannot start: the daemon refuses it at the
    // spawn and the run exits 125. Every line the client prints goes to stderr, so stdout stays
    // empty.
    assert_eq!(
        status.code(),
        Some(125),
        "a task whose entrypoint never started exits 125: {status:?}"
    );
    assert!(
        stdout.is_empty(),
        "stdout is the task's alone, and the task never ran: {:?}",
        String::from_utf8_lossy(&stdout)
    );
    let stderr = String::from_utf8_lossy(&stderr);
    // A task box with no requested name takes the derived name `<project>-<task>`.
    let root = project.path().to_string_lossy();
    let box_name = boxes::box_name::derived_box_name(
        boxes::box_name::project_name_of_root(&root),
        Some("e2e-echo"),
        None,
    );
    assert!(
        stderr.contains(&format!("Running e2e-echo in box {box_name}")),
        "task run must reach its box's entrypoint as {box_name}: stderr={stderr}"
    );
    assert!(
        stderr.contains(&format!("· box {box_name}\n")),
        "a box whose entrypoint never started is kept: stderr={stderr}"
    );
    let mut client = daemon.server.connect().await;
    let resp = client.call::<minimald_rpc::ListSessions>(&()).await;
    assert_eq!(resp.sessions.len(), 1, "the box whose start failed stays");
    assert_eq!(resp.sessions[0].status, boxes::BoxState::Stopped);
}

// --- fail closed on an unreachable VM host ---
// Under the in-force gate a box with no host row reaches nothing, so an own-address start that
// cannot register its box with the VM host daemon exits 7 when the host cannot be reached, 8 when
// it refused for want of addresses, and 1 for any other refusal.

/// Runs `min session start --network own_ip` against a VM host state dir whose daemon is recorded
/// Running with the alive lock held, so nothing is spawned, beside a real daemon on its ssh
/// socket. `stand_up` places the box control socket, or not, and its return value is held until
/// the binary exits.
async fn activate_own_ip_on_vm_host<G>(
    stand_up: impl FnOnce(&std::path::Path) -> G,
) -> std::process::Output {
    let state = tempfile::TempDir::new().unwrap();
    let host_dir = state.path().join("providers").join("local-minvmd0");
    let state_dir = minvmd::state::StateDir::new(host_dir.clone()).unwrap();
    state_dir
        .write_state(&minvmd::state::State {
            lifecycle: minvmd::lifecycle::Lifecycle::Running,
            ..minvmd::state::State::stopped()
        })
        .unwrap();
    let _alive = state_dir.try_acquire_alive_lock().unwrap();
    let server = minimald::test_harness::TestServer::new().await;
    server.listen_on_uds(&host_dir.join("ssh.sock")).await;
    let _control = stand_up(&host_dir.join("control.sock"));

    let project = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(project.path().join(".git")).unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();
    tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
        .args(["--minimal-dir".as_ref(), state.path().as_os_str()])
        .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
        .args(["--provider", "local-minvmd", "--no-input"])
        .args(["-C".as_ref(), project.path().as_os_str()])
        .args(["session", "start", "--detach"])
        .args(["--name", "web", "--network", "own_ip"])
        .output()
        .await
        .expect("the min binary should be invocable")
}

/// A box control socket that answers every request with `reply`, one line
/// per connection.
fn answering_control_sock(path: &std::path::Path, reply: impl Into<String>) {
    let reply = reply.into();
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut lines = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            if lines.read_line(&mut line).await.is_err() {
                return;
            }
            let mut writer = lines.into_inner();
            let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
        }
    });
}

#[tokio::test]
async fn activate_exits_7_when_the_vm_host_is_unreachable() {
    let out = activate_own_ip_on_vm_host(|_| ()).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(7), "stderr: {stderr}");
    assert!(
        stderr.contains("control socket") && stderr.contains("control.sock"),
        "the error names the socket it could not reach: {stderr}"
    );
    assert!(
        out.stdout.is_empty(),
        "no session id for an activation that failed"
    );
}

#[tokio::test]
async fn activate_exits_7_when_the_vm_host_does_not_answer_in_time() {
    let out = activate_own_ip_on_vm_host(|path| {
        // Bound and never accepted: the connect lands in the backlog and no reply comes.
        std::os::unix::net::UnixListener::bind(path).unwrap()
    })
    .await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(7), "stderr: {stderr}");
    assert!(
        stderr.contains("did not answer the box registration"),
        "the error names the deadline: {stderr}"
    );
}

#[tokio::test]
async fn activate_exits_1_when_the_vm_host_refuses_the_box() {
    let out = activate_own_ip_on_vm_host(|path| {
        answering_control_sock(path, r#"{"error":"the declaration names no box"}"#);
    })
    .await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("refused the box registration: the declaration names no box"),
        "the error carries the daemon's reason: {stderr}"
    );
}

#[tokio::test]
async fn activate_exits_8_when_the_vm_host_is_out_of_addresses() {
    let out = activate_own_ip_on_vm_host(|path| {
        answering_control_sock(
            path,
            r#"{"error":"the switch's address plan is exhausted: 0 live, 0 quarantined, 0 capacity"}"#,
        );
    })
    .await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(8), "stderr: {stderr}");
    assert!(
        stderr.contains("address plan is exhausted"),
        "the error carries the daemon's reason: {stderr}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_unknown_min_provider_refuses_flagless_commands_only() {
    let state = tempfile::TempDir::new().unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();
    let min = |args: &[&str]| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"));
        command
            .env("MIN_PROVIDER", "vm")
            .args(["--minimal-dir".as_ref(), state.path().as_os_str()])
            .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
            .arg("--no-input")
            .args(args);
        command
    };
    let refused = min(&["ls"]).output().await.unwrap();
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .lines()
            .any(|line| line
                == "error: MIN_PROVIDER=vm names no provider. Set MIN_PROVIDER to local or \
         local-minvmd, or unset it."),
        "{refused:?}"
    );
    let completion = min(&["complete-session-str"]).output().await.unwrap();
    assert!(completion.status.success(), "{completion:?}");
    assert!(completion.stdout.is_empty(), "{completion:?}");
    let flagged = min(&["--provider", "local", "version"])
        .output()
        .await
        .unwrap();
    assert!(flagged.status.success(), "{flagged:?}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_config_provider_key_decides_a_flagless_command() {
    let home = tempfile::TempDir::new().unwrap();
    let config = home.path().join("xdg-config/minimal/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    let dirs = || async {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"))
            .env_remove("MIN_PROVIDER")
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join("xdg-config"))
            .env("XDG_STATE_HOME", home.path().join("xdg-state"))
            .args(["--no-input", "dirs"])
            .output()
            .await
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    std::fs::write(&config, "provider = \"local\"\n").unwrap();
    let native = dirs().await;
    assert!(
        native.contains("providers/local-minimald0/ssh.sock"),
        "provider = \"local\" keeps the native provider: {native}"
    );
    std::fs::write(&config, "provider = \"local-minvmd\"\n").unwrap();
    let vm = dirs().await;
    assert!(
        vm.contains("providers/local-minvmd0/ssh.sock"),
        "provider = \"local-minvmd\" picks the VM provider: {vm}"
    );
}

/// `finalize-install --undo` runs here as `--show --script`, which prints the removal script and
/// runs nothing.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_unknown_min_provider_spares_commands_that_need_no_provider() {
    let state = tempfile::TempDir::new().unwrap();
    let config_dir = tempfile::TempDir::new().unwrap();
    let loadouts_dir = tempfile::TempDir::new().unwrap();
    let min = |args: &[&std::ffi::OsStr]| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_min"));
        command
            .env("MIN_PROVIDER", "bogus")
            .args(["--minimal-dir".as_ref(), state.path().as_os_str()])
            .args(["--config-dir".as_ref(), config_dir.path().as_os_str()])
            .arg("--no-input")
            .args(args);
        command
    };
    let offline = min(&[
        "loadout".as_ref(),
        "list".as_ref(),
        "--dir".as_ref(),
        loadouts_dir.path().as_os_str(),
    ])
    .output()
    .await
    .unwrap();
    assert!(offline.status.success(), "{offline:?}");
    let refusal = "error: MIN_PROVIDER=bogus names no provider. Set MIN_PROVIDER to local or \
                   local-minvmd, or unset it.";
    // The refusal comes before the command runs, so `finalize-install`
    // never reaches its root step here.
    for args in [
        &["ls"][..],
        &["finalize-install"],
        &["finalize-install", "--show"],
    ] {
        let args: Vec<&std::ffi::OsStr> = args.iter().map(|a| a.as_ref()).collect();
        let refused = min(&args).output().await.unwrap();
        assert!(!refused.status.success(), "{args:?}: {refused:?}");
        assert!(
            String::from_utf8_lossy(&refused.stderr)
                .lines()
                .any(|line| line == refusal),
            "{args:?}: {refused:?}"
        );
    }
    let undo = min(&[
        "finalize-install".as_ref(),
        "--undo".as_ref(),
        "--show".as_ref(),
        "--script".as_ref(),
    ])
    .output()
    .await
    .unwrap();
    assert!(
        !String::from_utf8_lossy(&undo.stderr)
            .lines()
            .any(|line| line == refusal),
        "{undo:?}"
    );
}
